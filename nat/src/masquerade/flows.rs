// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

use crate::NatPort;
use crate::masquerade::allocation::{AllocationResult, AllocatorError};
use crate::masquerade::apalloc::{Allocation, AnyReservation, NatAllocator};
use crate::masquerade::nf::{dst_nat_port, src_nat_port};
use crate::masquerade::state::MasqueradeStateExt;
use net::flows::nat_state::NatAction;

use concurrency::sync::Weak;
use config::GenId;
use flow_entry::flow_table::{FlowTable, FlowTableReadGuard, Schedule};
use net::FlowKey;
use net::flows::FlowInfo;
use std::net::IpAddr;
use tracing::{debug, error};

/// Invalidate all masquerading flows
pub(crate) fn invalidate_masquerade_flows(flow_table: &FlowTable) {
    debug!("INVALIDATING all masquerading flows...");
    flow_table.for_each_flow(|_key, flow_info| {
        if flow_info.locked.read().nat.is_masquerade() {
            flow_info.invalidate_pair();
        }
    });
    debug!("INVALIDATING all masquerading flows COMPLETED");
}

/// Upgrade to genid `GenId` all of the active masquerading flows
pub(crate) fn upgrade_all_masquerading_flows(flow_table: &FlowTable, genid: GenId) {
    debug!("UPGRADING all masquerading flows to gen {genid}...");
    let mut count = 0;
    flow_table.for_each_flow_filtered(
        |_key, flow_info: &FlowInfo| flow_info.is_active(),
        |_, flow_info| {
            let locked = flow_info.locked.read();
            if locked.nat.is_masquerade() {
                flow_info.set_genid(genid);
                count += 1;
            }
        },
    );
    debug!("Upgraded {count} flows");
}

fn get_flow_masquerading_allocation(flow_info: &FlowInfo) -> Option<(IpAddr, NatPort)> {
    let locked = flow_info.locked.read();
    let alloc = locked.nat.masquerade()?.allocation()?;

    debug_assert!(flow_info.get_flags().is_initiator());
    Some((alloc.ip(), alloc.port()))
}

#[derive(Debug, thiserror::Error)]
enum ReReserveError {
    #[error("BUG: flow has no VPC discriminant")]
    MissingDiscriminant,
    #[error("{0}")]
    Allocator(#[from] AllocatorError),
    #[error("BUG: flow key {0} has no usable source port/identifier, cannot be carried over")]
    NoSrcPortOrId(FlowKey),
    #[error("BUG: flow's NAT state is not masquerade")]
    NotMasquerade,
    #[error("Masquerading flow lacks reverse flow")]
    ReverseMissing,
}

// Set the `reserved` allocation on the flow (snat direction) and refresh the
// timeout since it could have changed with the new config, in both directions.
// If this function fails, caller should invalidate the flow pair.
fn update_flow_allocation(
    flow_info: &FlowInfo,
    reserved: AllocationResult<Allocation>,
) -> Result<(), ReReserveError> {
    // update the allocation of the flow for the initiating side (src nat)
    let mut guard = flow_info.locked.write();
    let Some(masq_state) = guard.nat.masquerade_mut() else {
        return Err(ReReserveError::NotMasquerade);
    };
    masq_state.set_allocation(reserved.allocation);
    masq_state.nat.idle_timeout = reserved.idle_timeout;
    debug_assert!(matches!(masq_state.nat.action, NatAction::SrcNat));

    // never hold the locks of both flows of a pair at once
    drop(guard);

    // update the reverse flow: if not there or if it has no masq state, err to invalidate
    let Some(related) = flow_info.related.as_ref().and_then(Weak::upgrade) else {
        return Err(ReReserveError::ReverseMissing);
    };
    let mut guard = related.locked.write();
    let Some(nat_related) = guard.nat.masquerade_mut() else {
        return Err(ReReserveError::NotMasquerade);
    };
    nat_related.nat.idle_timeout = reserved.idle_timeout;

    Ok(())
}

fn re_reserve_ip_and_port(
    new_allocator: &NatAllocator,
    flow_info: &FlowInfo,
    ip: IpAddr,
    port: NatPort,
    timers: &dyn Schedule,
) -> Result<(), ReReserveError> {
    let flow_key = flow_info.flowkey();
    let proto = flow_key.proto();
    // A flow without both VPC identities cannot be carried into the replacement allocator.
    let (Some(src_vpcd), Some(dst_vpcd)) = (flow_key.src_vpcd(), flow_info.get_dst_vpcd()) else {
        return Err(ReReserveError::MissingDiscriminant);
    };
    let src_ip = flow_key.src_ip();
    let Ok(src_port) = src_nat_port(flow_key) else {
        return Err(ReReserveError::NoSrcPortOrId(*flow_key));
    };
    let dst_ip = flow_key.dst_ip();
    let dst_port = dst_nat_port(flow_key);
    let port_u16 = port.as_u16();
    debug!("Attempting to re-reserve {ip} {proto}:{port_u16} for flow {flow_key}");

    let reservation = AnyReservation::new(src_ip, src_port, dst_ip, dst_port, ip)?;
    let reserved =
        new_allocator.reserve_mapping(src_vpcd, dst_vpcd, reservation, proto, port, timers)?;

    debug!("Successfully re-reserved ip {ip} port/Id {port_u16} ({proto})");

    // set the new allocation on the flow and update the timeout
    update_flow_allocation(flow_info, reserved)?;

    debug!("Successfully associated ip {ip}, {proto}:{port_u16} to flow {flow_key}");
    Ok(())
}

fn check_masquerading_flow(
    flow_key: &FlowKey,
    flow_info: &FlowInfo,
    allocator: &NatAllocator,
    timers: &dyn Schedule,
) {
    // Skip flows that are up-to-date (this could be done by iterator)
    let config = allocator.config();
    let genid = allocator.genid();
    if flow_info.genid() == genid {
        return;
    }

    // get ip + port allocated to flow. If flow does not have allocated port, skip it since we will
    // invalidate (or upgrade it) from the related flow that has an allocation.
    let Some((ip, port)) = get_flow_masquerading_allocation(flow_info) else {
        return;
    };

    // Flows without VPC identity cannot be validated against the replacement config.
    let (Some(dst_vpcd), Some(src_vpcd)) = (flow_info.get_dst_vpcd(), flow_key.src_vpcd()) else {
        error!("Flow {flow_key} has no VPC discriminant, so it cannot be checked. This is a bug");
        flow_info.invalidate_pair();
        return;
    };

    // Check if there exists a peering with masquerading between the two VPCs of the flow
    debug!("Checking flow {}", flow_info.logfmt());
    let Some(masq_peering) = config.find_masquerade_peering(src_vpcd, dst_vpcd) else {
        debug!("Invalidating flow: there is no masquerading peering for {src_vpcd} -- {dst_vpcd}");
        flow_info.invalidate_pair();
        return;
    };
    let pname = masq_peering.peering.name();
    debug!("Found peering between {src_vpcd} and {dst_vpcd}: {pname}");

    // We've found a peering with masquerade between the VPCs that this flow is exchanged.
    // Check if such a peering has ANY expose with masquerading that includes the address currently
    // used to masquerade the flow (ip) and if the originator of the flow (src_ip) is still allowed
    // over the peering.
    let src_ip = flow_key.src_ip(); // source of flow
    let mut compatible_expose_found = false;
    let mut alloced_ip_valid = false;
    for expose in masq_peering.peering.local().valexp() {
        if let Some(nat) = expose.nat()
            && nat.is_masquerade()
            && nat.as_range.iter().any(|pfx| pfx.prefix().covers_addr(&ip))
        {
            alloced_ip_valid = true;
            debug!("Masquerade address {ip} is allowed over peering {pname}");

            if expose
                .ips()
                .iter()
                .any(|pfx| pfx.prefix().covers_addr(&src_ip))
            {
                debug!("Flow source {src_ip} is still allowed over peering {pname}");
                compatible_expose_found = true;
                break;
            }
        }
    }

    if !alloced_ip_valid {
        debug!("Masquerade ip {ip} is no longer allowed over peering {pname}");
        flow_info.invalidate_pair();
        return;
    }
    if !compatible_expose_found {
        debug!("Flow is no longer valid for masquerading over peering {pname}");
        flow_info.invalidate_pair();
        return;
    }

    // Reserve the tuple in the replacement before advancing the flow generation.
    match re_reserve_ip_and_port(allocator, flow_info, ip, port, timers) {
        Ok(()) => {
            debug!("Upgrading flow {} to gen id {genid}...", flow_info.logfmt());
            flow_info.set_genid_pair(genid);
        }
        Err(e @ ReReserveError::ReverseMissing) => {
            debug!("Invalidating flow {}: {e}", flow_info.logfmt());
            flow_info.invalidate_pair();
        }
        Err(e) => {
            error!(
                "Cannot carry flow {} into the new allocator: {e}. Invalidating it",
                flow_info.logfmt()
            );
            flow_info.invalidate_pair();
        }
    }
}

/// Migrate active masquerading flows. Flows that get checked and retained, get their
/// ip/port reserved in the new allocator.
pub(crate) fn check_masquerading_flows<'a>(
    flow_table: &'a FlowTable,
    new_allocator: &NatAllocator,
    timers: &dyn Schedule,
) -> FlowTableReadGuard<'a> {
    let genid = new_allocator.genid();
    debug!("CHECKING flows against new masquerade configuration with genid {genid}...");
    let guard = flow_table.for_each_flow_filtered(
        |_, f| f.is_active() && f.locked.read().nat.is_masquerade(),
        |flow_key, flow_info| check_masquerading_flow(flow_key, flow_info, new_allocator, timers),
    );
    debug!("CHECKING flows against new masquerade configuration COMPLETED");
    guard
}
