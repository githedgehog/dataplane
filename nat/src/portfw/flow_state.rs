// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Port forwarding flow state

use net::buffer::PacketBufferMut;
use net::flow_key::FlowKeyError;
use net::flows::FlowStatus;
use net::flows::nat_state::{Nat, NatFlowState, NatPort, PortFwState};
use net::ip::UnicastIpAddr;
use net::packet::{Packet, VpcDiscriminant};
use net::{FlowKey, IpProtoKey};

use std::num::NonZero;

use flow_entry::flow_table::FlowInfo;

use crate::nat_flows::packet_flow_keys;
use crate::portfw::PortFwEntry;
use net::flows::ConnState;
use net::flows::conn_tracking::{advance_flow, cap_pair_expiry};
use net::flows::nat_state::NatAction;

#[allow(unused)]
use tracing::{debug, error, warn};

#[derive(Debug, thiserror::Error)]
pub(crate) enum PortFwKeyError {
    #[error("packet has no flow key: {0}")]
    NoFlowKey(FlowKeyError),
    #[error("packet has no source port to forward")]
    NoSourcePort,
    #[error("forward target {0} is not of the flow's address family")]
    TargetFamilyMismatch(UnicastIpAddr),
}

/// Build the keys for a pair of port-forwarding flows (forward and reverse)
pub(crate) fn build_portfw_flow_keys<Buf: PacketBufferMut>(
    packet: &mut Packet<Buf>, // packet to be port-forwarded (in the forward path)
    new_dst_ip: UnicastIpAddr, // destination ip to forward to
    new_dst_port: NonZero<u16>, // destination port to forward to
    dst_vpcd: VpcDiscriminant, // destination VPC to forward to
) -> Result<(FlowKey, FlowKey), PortFwKeyError> {
    let (initial_flow_key, current_flow_key) =
        packet_flow_keys(packet).map_err(PortFwKeyError::NoFlowKey)?;

    // Build the key for the reverse path
    let proto = current_flow_key.proto();
    let src_port = current_flow_key
        .src_port()
        .ok_or(PortFwKeyError::NoSourcePort)?;

    let mut key_forward_dnated = current_flow_key
        .with_dst_ip(new_dst_ip)
        .ok_or(PortFwKeyError::TargetFamilyMismatch(new_dst_ip))?;
    key_forward_dnated.set_ip_proto_key(IpProtoKey::from((proto, src_port, new_dst_port)));
    let key_reverse = key_forward_dnated.reverse(Some(dst_vpcd));

    Ok((initial_flow_key, key_reverse))
}

/// Build port-forwarding state for a flow for a given direction, ip and port.
/// The timeouts are taken from the entry and the state is labeled with the given version.
fn port_fw_state(
    version: u64,
    entry: &PortFwEntry,
    action: NatAction,
    use_ip: UnicastIpAddr,
    use_port: NonZero<u16>,
) -> PortFwState {
    let nat = Nat::new(
        action,
        use_ip,
        NatPort::Port(use_port),
        entry.idle_timeout(),
    );
    PortFwState::new(nat, version)
}

/// Build the port-forwarding states for the forward and reverse flows of a pair, validated
/// against version `version` of the table holding `entry`.
pub(crate) fn new_port_fw_states(
    entry: &PortFwEntry,
    version: u64,
    dst_ip: UnicastIpAddr,
    dst_port: NonZero<u16>,
    new_dst_ip: UnicastIpAddr,
    new_dst_port: NonZero<u16>,
) -> (PortFwState, PortFwState) {
    let forward = port_fw_state(version, entry, NatAction::DstNat, new_dst_ip, new_dst_port);
    let reverse = port_fw_state(version, entry, NatAction::SrcNat, dst_ip, dst_port);
    (forward, reverse)
}

/// Update the port-forwarding state for a flow, setting the version and its timeouts.
/// It is assumed that the flow conformed to the port-forwarding table version.
/// This is used in: 1) config migration (checking all flows) 2) when a packet hits a flow
/// whose port-forwarding state has an older version compared to the current table.
pub(crate) fn update_port_fw_state(flow_info: &FlowInfo, entry: &PortFwEntry, version: u64) {
    let mut locked = flow_info.locked.write();
    if let NatFlowState::PortForward(state) = &mut locked.nat
        && state.version <= version
    {
        state.nat.idle_timeout = entry.idle_timeout();
        state.version = version;
    }
}

/// Copy the port-forwarding state of the active flow a packet was annotated with, if any.
pub(crate) fn get_packet_port_fw_state<Buf: PacketBufferMut>(
    packet: &Packet<Buf>,
) -> Option<PortFwState> {
    let Some(flow) = packet.meta().flow_info.as_ref() else {
        debug!("Packet has no flow-info associated");
        return None;
    };
    let status = flow.status();
    if status != FlowStatus::Active {
        debug!("Packet flow-info is not active (status:{status})");
        return None;
    }
    // Release the guard before logging: displaying the flow takes the lock again, and a recursive
    // read blocks if a writer (flow migration) is waiting.
    let Some(state) = flow.locked.read().nat.port_forward().copied() else {
        debug!("Packet flow-info does not contain port-forwarding state");
        return None;
    };
    debug!("Packet hit entry with port-forwarding state: {flow}");
    Some(state)
}

/// Refresh a port-forwarded flow after processing a packet.
/// This updates the connection status shared by the flows of the pair.
/// We use the status of the flow to determine the extent to which the lifetime
/// of a flow entry will be extended. Entries in status established get
/// extended by a large period, and those of a closing connection by a shorter one
/// (see [`PortFwEntry::CLOSING_TOUT`]). In other states, the entries are kept alive with
/// the initial timeout just to give enough time to transition to the next status.
///
/// Note: currently, in the case of TCP, we don't penalize entries for which packets
/// are unexpectedly received. This will be done later when introducing a more
/// elaborate TCP state machine with ack & seqn numbers.
pub(crate) fn refresh_port_fw_flow<Buf: PacketBufferMut>(
    packet: &Packet<Buf>,
    nat: &Nat,
    genid: i64,
) {
    let Some(flow) = packet.meta().flow_info.as_ref() else {
        return;
    };

    // Update the flow status and extend the lifetime of the flows. In case of TCP, if the
    // connection was reset or closed, invalidate the flows in both directions. In either case,
    // the packet is let through.
    let closing = nat.idle_timeout.min(PortFwEntry::CLOSING_TOUT).into();
    let new_status = advance_flow(packet, flow, |status| match status {
        ConnState::Established => Some(nat.idle_timeout.into()),
        status if status.is_closing() => Some(closing),
        _ => Some(PortFwEntry::INITIAL_TOUT.into()),
    });

    // advance_flow() only moves the deadline later: once the connection is closing, bring it in,
    // or a close that never completes keeps the flows for the rest of the idle timeout. Go by the
    // status as it is now, as masquerade does (see refresh_masquerade_state()).
    if flow
        .conn_state()
        .is_some_and(|status| status.load().is_closing())
    {
        cap_pair_expiry(flow, closing);
    }

    if new_status.is_some_and(|status| !status.is_terminal()) {
        // update flow info generation
        flow.set_genid(genid);
    }
}

#[cfg(test)]
mod test {
    use super::{build_portfw_flow_keys, new_port_fw_states, update_port_fw_state};
    use crate::portfw::{PortFwEntry, PortFwKey};
    use crate::static_nat::probe::build;
    use flow_entry::flow_table::FlowInfo;
    use net::FlowKey;
    use net::buffer::TestBuffer;
    use net::flows::ConnState;
    use net::flows::conn_tracking::{FlowSide, next_status};
    use net::flows::nat_state::FlowTimeout;
    use net::flows::nat_state::NatFlowState;
    use net::headers::TryTcp;
    use net::ip::NextHeader;
    use net::ip::UnicastIpAddr;
    use net::packet::{Packet, VpcDiscriminant};
    use net::vxlan::Vni;
    use std::net::IpAddr;
    use std::num::NonZero;

    fn vni(raw: u32) -> Vni {
        Vni::new_checked(raw).unwrap_or_else(|_| unreachable!())
    }

    fn addr(raw: &str) -> IpAddr {
        raw.parse().unwrap_or_else(|_| unreachable!())
    }

    // A worker still on the previous table must not take a flow back to it
    #[test]
    fn revalidation_against_an_older_table_keeps_the_newer_state() {
        let rule = |idle_timeout| {
            PortFwEntry::new(
                PortFwKey::new(VpcDiscriminant::from_vni(vni(1000)), NextHeader::TCP),
                VpcDiscriminant::from_vni(vni(3000)),
                "172.16.0.1/32".parse().unwrap(),
                "192.168.1.1/32".parse().unwrap(),
                (8001, 8001),
                (80, 80),
                Some(idle_timeout),
            )
            .unwrap()
        };
        let older = rule(FlowTimeout::from_secs(300));
        let newer = rule(FlowTimeout::from_secs(600));
        let unicast = |raw| UnicastIpAddr::try_from(addr(raw)).unwrap();
        let (state, _) = new_port_fw_states(
            &newer,
            2,
            unicast("172.16.0.1"),
            NonZero::new(8001).unwrap(),
            unicast("192.168.1.1"),
            NonZero::new(80).unwrap(),
        );
        let mut packet: Packet<TestBuffer> =
            build(addr("10.0.0.5"), addr("172.16.0.1"), true, 1234, 8001);
        packet.meta_mut().src_vpcd = Some(VpcDiscriminant::from_vni(vni(1000)));
        let flow = FlowInfo::new(FlowKey::try_from(&packet).unwrap(), clock::now());
        flow.locked.write().nat = NatFlowState::PortForward(state);

        update_port_fw_state(&flow, &older, 1);

        let kept = *flow.locked.read().nat.port_forward().unwrap();
        assert_eq!(kept.version, 2);
        assert_eq!(kept.nat.idle_timeout, newer.idle_timeout());
    }

    fn hash_of(key: &FlowKey) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        key.hash(&mut hasher);
        hasher.finish()
    }

    /// Two tenant VPCs reaching one shared backend, each through its own published tuple.
    ///
    /// Overlapping private address space is what a VPC is for, so both clients can hold the same
    /// address. Neither `validate_ruleset` nor `VpcManifest::validate` rejects this: the former
    /// groups rules by `PortFwKey`, which carries the source VPC, so two tenants' rules are never
    /// compared, and it checks published ranges rather than backends; the latter runs per
    /// manifest, and Tenant1<->Service and Tenant2<->Service are two peerings.
    fn two_tenants_one_backend() -> ((FlowKey, FlowKey), (FlowKey, FlowKey)) {
        let backend_vpcd = VpcDiscriminant::from_vni(vni(3000));
        let backend_ip = UnicastIpAddr::try_from(addr("192.168.1.1"))
            .unwrap_or_else(|_| unreachable!("the backend address is unicast"));
        let backend_port = NonZero::new(80).unwrap_or_else(|| unreachable!());

        let client = addr("10.0.0.5");
        let client_port = 1234;

        let mut first: Packet<TestBuffer> =
            build(client, addr("172.16.0.1"), true, client_port, 8001);
        first.meta_mut().src_vpcd = Some(VpcDiscriminant::from_vni(vni(1000)));

        let mut second: Packet<TestBuffer> =
            build(client, addr("172.16.1.1"), true, client_port, 9001);
        second.meta_mut().src_vpcd = Some(VpcDiscriminant::from_vni(vni(2000)));

        let keys = |packet: &mut Packet<TestBuffer>| {
            build_portfw_flow_keys(packet, backend_ip, backend_port, backend_vpcd)
                .unwrap_or_else(|e| unreachable!("{e}"))
        };
        (keys(&mut first), keys(&mut second))
    }

    /// The property port forwarding would need in order to drop its reverse-key arbitration.
    ///
    /// **This test fails.** It is the statement of a known defect, kept as an instrument rather
    /// than deleted, because the alternative is that nothing in the tree records the problem.
    ///
    /// `FlowTable::insert_pair_if_absent` claims both halves of a flow pair under the table's
    /// write lock so that no competing creator can observe a half-installed pair. That write lock
    /// serializes every flow creation in the dataplane, and `lookup` -- which runs per packet --
    /// takes the read side of the same lock, so under `parking_lot`'s task-fair policy a waiting
    /// pair insert also stalls every worker's next lookup. Replacing it with cheaper single-key
    /// admission requires knowing that a forward key determines the reverse key it will be paired
    /// with, so that the two claims cannot disagree.
    ///
    /// For masquerade that holds: its reverse key is built from an allocated public tuple, and one
    /// allocator cannot issue the same tuple twice. (Across an allocator *swap* it can -- see
    /// `masquerade::nf::race::a_reissued_public_tuple_does_not_take_over_the_replies_of_the_flow_holding_it`
    /// -- but that is fixable by carrying reservations across the swap.)
    ///
    /// For port forwarding it does not hold, and cannot be made to hold by construction. Both
    /// halves of the reverse key are given rather than allocated: the backend comes from the
    /// rule's deterministic mapping, the client tuple from the client. `build_portfw_flow_keys`
    /// stamps the reverse key with the *destination* VPC, so the source VPC -- the only thing
    /// distinguishing the two conversations in [`two_tenants_one_backend`] -- is erased.
    ///
    /// The collision is genuinely ambiguous rather than merely inconvenient: a reply from the
    /// backend to the shared client tuple carries nothing that says which tenant opened the
    /// conversation. Today `PairInsertion::ReverseOccupied` refuses the second flow and drops the
    /// packet with `NatNotPortForwarded`, which is a defensible answer, but it is an unannounced
    /// one -- the configuration is accepted and the second tenant intermittently cannot reach the
    /// service, depending on the first tenant's ephemeral port.
    ///
    /// Deciding what *should* happen is a design question, not a bug fix, and the three candidate
    /// answers differ in what they cost:
    ///
    /// 1. Treat it as unsupported and reject it during configuration validation, with a
    ///    cross-peering check on port-forwarding backends. Nothing performs such a check today.
    /// 2. Treat it as supported and source-NAT the port-forwarded path, allocating a unique source
    ///    tuple in the backend's VPC. The reverse key becomes unique by construction, by the same
    ///    argument masquerade already relies on, at the cost of the backend no longer seeing the
    ///    client's address.
    /// 3. Treat it as supported and accept that the ambiguity is irreducible, in which case
    ///    two-key arbitration is permanent and only its *cost* can be reduced -- by claiming the
    ///    reverse key with a pending marker, so both claims are ordinary single-key operations and
    ///    the global write lock goes away.
    #[test]
    #[ignore = "instrument: port forwarding's forward key does not determine its reverse key"]
    fn a_forward_key_determines_its_reverse_key() {
        let ((first_forward, first_reverse), (second_forward, second_reverse)) =
            two_tenants_one_backend();

        assert_ne!(
            first_forward, second_forward,
            "the two tenants share a forward key, so this models nothing"
        );
        assert_ne!(
            first_reverse, second_reverse,
            "two conversations that are told apart on the way out are merged on the way back"
        );
    }

    /// Pin the collision [`a_forward_key_determines_its_reverse_key`] describes.
    ///
    /// This one passes, and is deliberately not ignored: an ignored test reports as a pass, so the
    /// instrument above records the problem for a reader but would not notice it being solved.
    /// This will fail the day the reverse key gains something that separates the two tenants,
    /// which is the point at which the arbitration could be revisited.
    #[test]
    fn distinct_forward_keys_derive_one_reverse_key() {
        let ((first_forward, first_reverse), (second_forward, second_reverse)) =
            two_tenants_one_backend();

        assert_ne!(
            first_forward, second_forward,
            "the two tenants share a forward key, so this models nothing"
        );
        assert_eq!(
            first_reverse, second_reverse,
            "the reverse keys differ, so a forward key does determine its partner after all"
        );

        // `FlowKey`'s `PartialEq` is symmetric in the ports while its `Hash` is directional, so
        // equality alone would not prove that the two keys land on one another in the flow table.
        assert_eq!(
            hash_of(&first_reverse),
            hash_of(&second_reverse),
            "the reverse keys compare equal but hash apart, so they would not collide in the table"
        );
    }

    /// A non-first fragment carries no transport header, even if its payload looks like one. It
    /// must not move the status of the flow it hits.
    ///
    /// Port forwarding currently drops such packets when it fails to translate them, before
    /// updating the flow status. This test checks the state machine directly, in case we
    /// translate fragments in the future.
    #[test]
    fn a_non_first_fragment_does_not_move_the_flow_status() {
        use etherparse::{IpNumber, Ipv4Header, TcpHeader};
        use net::headers::TryIpv4Mut;
        use net::ipv4::frag_offset::FragOffset;

        // A TCP ACK, which would establish a two-way flow.
        let mut tcp = TcpHeader::new(1234, 8001, 0, 0);
        tcp.ack = true;
        let mut payload = Vec::new();
        tcp.write(&mut payload).unwrap_or_else(|_| unreachable!());

        #[allow(clippy::cast_possible_truncation)]
        let ip = Ipv4Header::new(
            payload.len() as u16,
            64,
            IpNumber::TCP,
            [3, 3, 3, 1],
            [172, 16, 0, 1],
        )
        .unwrap_or_else(|_| unreachable!());

        let mut bytes = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
        ip.write(&mut bytes).unwrap_or_else(|_| unreachable!());
        bytes.extend_from_slice(&payload);
        let mut packet: Packet<TestBuffer> =
            Packet::new(TestBuffer::from_raw_data(&bytes)).unwrap_or_else(|_| unreachable!());
        // The parser reads no TCP header from a non-first fragment. Make the packet one after
        // parsing, so it still has the TCP ACK to ignore.
        packet
            .try_ipv4_mut()
            .unwrap_or_else(|| unreachable!())
            .set_fragment_offset(FragOffset::new(185).unwrap_or_else(|_| unreachable!()));
        assert!(packet.try_tcp().is_some_and(net::tcp::Tcp::ack));

        assert_eq!(
            next_status(&packet, FlowSide::Initiator, ConnState::TwoWay),
            ConnState::TwoWay
        );
    }
}
