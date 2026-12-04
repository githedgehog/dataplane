// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Migrate live port-forwarded flows across configuration changes.

use crate::nat_flows::NatData;
use concurrency::sync::{Arc, Weak};
use config::GenId;
use flow_entry::flow_table::FlowInfo;
use flow_entry::flow_table::table::{FlowTable, FlowTableReadGuard};
use net::FlowKey;

use crate::portfw::flow_state::revalidate_port_fw_state;
use crate::portfw::{PortFwEntry, PortFwKey, PortFwState, PortFwTable};
use net::flows::nat_state::{NatAction, NatPort};

#[allow(unused)]
use tracing::{debug, error, warn};

/// Revalidate live port-forwarded flows against `table` and advance them to `genid`. Invalidate
/// pairs whose published tuple, backend, or VPC no longer matches.
///
/// Run before publishing the generation: the ACL stage checks it before port forwarding can
/// revalidate a stale flow. Each pair needs only a rule lookup, so this also handles unchanged
/// tables.
pub(crate) fn migrate_port_forwarded_flows<'a>(
    flow_table: &'a FlowTable,
    table: &PortFwTable,
    genid: GenId,
) -> FlowTableReadGuard<'a> {
    debug!("MIGRATING port-forwarded flows to gen {genid}...");
    let (mut carried, mut dropped) = (0u64, 0u64);
    let guard = flow_table.for_each_flow_filtered(
        |_, flow_info| flow_info.is_active(),
        |flow_key, flow_info| {
            // Inspect the reverse half: its PortFwState stores the published tuple the rule
            // matched. The forward state stores the backend, and its key may precede static NAT
            // translation. Migrating either half updates the pair.
            let Some(state) = reverse_state(flow_info) else {
                return;
            };
            if let Some(entry) = rule_for(&state, flow_key, flow_info, table) {
                // Stamp the new table version to avoid stale-rule revalidation on the next packet.
                revalidate_port_fw_state(flow_info, &entry, table.version());
                if let Some(forward) = flow_info.related.as_ref().and_then(Weak::upgrade) {
                    revalidate_port_fw_state(&forward, &entry, table.version());
                }
                flow_info.set_genid_pair(genid);
                carried += 1;
            } else {
                debug!("Port-forwarded flow {flow_key} is not opened by the new configuration");
                flow_info.invalidate_pair();
                dropped += 1;
            }
        },
    );
    debug!("MIGRATING port-forwarded flows COMPLETED: carried {carried}, invalidated {dropped}");
    guard
}

/// Clone the reverse flow's port-forwarding state and release its read guard before migration
/// takes write guards.
fn reverse_state(flow_info: &FlowInfo) -> Option<PortFwState> {
    let locked = flow_info.locked.read();
    let state = PortFwState::try_get(&locked)?;
    (state.nat.action == NatAction::SrcNat).then_some(*state)
}

/// Find the new rule matching this flow's published tuple and backend.
///
/// Use the reverse flow's key as `PortForwarder::get_rule_from_pkt_rev_path` uses a reply
/// packet, allowing migration before the new generation is published.
fn rule_for(
    state: &PortFwState,
    reverse_key: &FlowKey,
    reverse_flow: &FlowInfo,
    table: &PortFwTable,
) -> Option<Arc<PortFwEntry>> {
    let published_ip = state.nat.use_ip.inner();
    let NatPort::Port(published_port) = state.nat.use_port else {
        return None;
    };

    let key = PortFwKey::new(reverse_flow.get_dst_vpcd()?, reverse_key.proto());
    let entry = table.lookup_matching_rule(key, published_ip, published_port)?;

    // The matching rule must still target this flow's backend and VPC.
    let (target_ip, target_port) = entry.map_address_port(published_ip, published_port)?;
    (target_ip.inner() == reverse_key.src_ip()
        && Some(target_port) == reverse_key.src_port()
        && Some(entry.dst_vpcd) == reverse_key.src_vpcd())
    .then(|| entry.clone())
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::portfw::probe::{Arrival, Fabric};
    use crate::static_nat::probe::build;
    use config::external::overlay::vpcpeering::VpcExpose;
    use lpm::prefix::{L4Protocol, PortRange, PrefixWithOptionalPorts};
    use net::buffer::TestBuffer;
    use net::packet::{Packet, VpcDiscriminant};
    use pipeline::NetworkFunction;
    use std::net::IpAddr;

    const NEXT_GENID: GenId = 7;

    fn side(prefix: &str, first: u16, last: u16) -> PrefixWithOptionalPorts {
        PrefixWithOptionalPorts::new(
            prefix.parse().unwrap_or_else(|_| unreachable!()),
            Some(PortRange::new(first, last).unwrap_or_else(|_| unreachable!())),
        )
    }

    /// `10.0.0.0/30:9000-9003` published as `published`.
    fn publishing(published: &str) -> Vec<VpcExpose> {
        vec![
            VpcExpose::empty()
                .make_port_forwarding(None, Some(L4Protocol::Tcp))
                .unwrap_or_else(|e| unreachable!("{e}"))
                .ip(side("10.0.0.0/30", 9000, 9003))
                .as_range(side(published, 8000, 8003))
                .unwrap_or_else(|e| unreachable!("{e}")),
        ]
    }

    /// Send one request to create a live port-forwarded pair.
    fn open_a_flow(fabric: &Fabric, published: &str) {
        let (mut lookup, mut pfw) = fabric.stages();
        let arrival = Arrival::inbound();
        let peer: IpAddr = "3.3.3.1".parse().unwrap_or_else(|_| unreachable!());
        let published: IpAddr = published.parse().unwrap_or_else(|_| unreachable!());

        let mut packet: Packet<TestBuffer> = build(peer, published, true, 1234, 8001);
        arrival.stamp(&mut packet);
        let mut stamped = lookup.process(std::iter::once(packet));
        let mut packet = stamped.next().unwrap_or_else(|| unreachable!());
        drop(stamped);
        packet.meta_mut().dst_vpcd = arrival.dst_vpcd.map(VpcDiscriminant::from_vni);
        pfw.process(std::iter::once(packet)).for_each(drop);

        assert_eq!(
            live(fabric).len(),
            2,
            "fixture failed to create a port-forwarded pair"
        );
    }

    fn live(fabric: &Fabric) -> Vec<Arc<FlowInfo>> {
        fabric
            .flows()
            .snapshot(|_, flow| flow.is_active())
            .collect()
    }

    #[tokio::test]
    async fn a_flow_the_new_rules_still_open_is_carried_onto_the_new_generation() {
        let mut fabric = Fabric::build(&publishing("172.16.0.0/30"))
            .unwrap_or_else(|| unreachable!("a fixed expose builds"));
        open_a_flow(&fabric, "172.16.0.1");

        fabric.re_enact(&publishing("172.16.0.0/30"), NEXT_GENID);

        let carried = live(&fabric);
        assert_eq!(
            carried.len(),
            2,
            "re-enacting the configuration that opened a flow invalidated it"
        );
        for flow in &carried {
            assert_eq!(
                flow.genid(),
                NEXT_GENID,
                "migrated flow kept its old generation and will fail the ACL check"
            );
        }
    }

    #[tokio::test]
    async fn a_flow_the_new_rules_no_longer_open_is_invalidated() {
        let mut fabric = Fabric::build(&publishing("172.16.0.0/30"))
            .unwrap_or_else(|| unreachable!("a fixed expose builds"));
        open_a_flow(&fabric, "172.16.0.1");

        // Move the publication so no rule matches this flow's original public tuple.
        fabric.re_enact(&publishing("172.16.1.0/30"), NEXT_GENID);

        assert!(
            live(&fabric).is_empty(),
            "flow survived removal of its published tuple; rule_for must match a rule in the \
             new table"
        );
    }
}
