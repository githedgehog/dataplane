// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Masquerade NF

use crate::NatPort;
use crate::masquerade::NatAllocatorWriter;
use crate::masquerade::allocation::{AllocationResult, AllocatorError};
use crate::masquerade::allocator_writer::NatAllocatorReader;
use crate::masquerade::apalloc::{Allocation, NatAllocator};
use crate::masquerade::state::MasqueradeStateExt;
use crate::nat_flows::{HalfFlow, InstallError, NewFlow, install_pair, packet_flow_keys};
use crate::nat_flows::{NatPacketError, nat_packet};
use clock::Duration;
use concurrency::sync::Arc;
use flow_entry::flow_table::WorkerFlowTable;
use flow_entry::flow_table::table::FlowTable;
use net::buffer::PacketBufferMut;
use net::flow_key::{FlowAddrs, IcmpProtoKey};
use net::flows::ConnState;
use net::flows::conn_tracking::{FlowSide, advance_flow, cap_pair_expiry, transport_proto};
use net::flows::nat_state::MasqueradeState;
use net::flows::nat_state::{FlowTimeout, Nat, NatFlowState};
use net::flows::{FlowInfo, FlowInfoError};
use net::headers::{TryHeaders, TryIp, TryTcp};
use net::ip::{NextHeader, UnicastIpAddr};
use net::packet::{DoneReason, Packet, VpcDiscriminant};
use net::tcp::Tcp;
use net::{FlowKey, IpProtoKey};
use pipeline::{NetworkFunction, PipelineData};
use std::fmt::Debug;
use std::net::IpAddr;

#[allow(unused)]
use tracing::{debug, error, warn};

#[derive(Debug, thiserror::Error)]
pub(crate) enum MasqueradeError {
    #[error("Unexpected failure: {0}")]
    Bug(&'static str),
    #[error("failure to get transport header")]
    BadTransportHeader,
    #[error("failure to build flow key")]
    FlowKeyError,
    #[error("pool handed out {0}, which cannot be a source address")]
    PoolAddressNotUnicast(IpAddr),
    #[error("no allocator available")]
    NoAllocator,
    #[error("packet reached masquerade without a VPC discriminant")]
    MissingDiscriminant,
    #[error("allocation failed: {0}")]
    AllocationFailure(AllocatorError),
    #[error("invalid port {0}")]
    InvalidPort(u16),
    #[error("unexpected IP protocol key variant")]
    UnexpectedKeyVariant,
    #[error("flow table capacity exceeded")]
    CapacityExceeded,
    #[error("the allocated public tuple already serves a live flow")]
    ReverseTupleInUse,
    #[error("the NAT allocator was replaced before the flow could be installed")]
    AllocatorReplaced,
    #[error("unsupported ICMP message category")]
    IcmpUnsupportedCategory,
    #[error("attempted to masquerade ICMP error message")]
    IcmpError,
    #[error("dropped the packet, reason: {0}")]
    IntendedDrop(&'static str),
    #[error("Failed to NAT packet: {0}")]
    NatError(#[from] NatPacketError),
    #[error("Failed to create flow state: {0}")]
    FlowError(#[from] FlowInfoError),
    #[error("unsupported protocol: {0:?}")]
    UnsupportedProtocol(NextHeader),
}

/// A stateful NAT processor, implementing the [`NetworkFunction`] trait. [`Masquerade`] processes
/// packets to run source or destination Network Address Translation (NAT) on their IP addresses.
#[derive(Debug)]
pub struct Masquerade {
    name: String,
    flow_table: WorkerFlowTable,
    allocator: NatAllocatorReader,
    pipeline_data: Arc<PipelineData>,
}

impl Masquerade {
    // Use the shared emulation timeout multiplier for masquerade and port forwarding.
    const TIMEOUT_SCALE: u16 = crate::TIMEOUT_SCALE;

    // Internal flow timeouts for masquerading
    //= https://www.rfc-editor.org/rfc/rfc5382#section-5
    //= type=exception
    //= reason=the established idle timeout is the operator's to configure, and defaults to 2 minutes, well below the 2 hours 4 minutes floor; the transitory (closing) timeout is the 4 minutes asked for, but never longer than the configured idle timeout, so it is shorter too when that is
    //# REQ-5:  If a NAT cannot determine whether the endpoints of a TCP
    //# connection are active, it MAY abandon the session if it has been
    //# idle for some time.  In such cases, the value of the "established
    //# connection idle-timeout" MUST NOT be less than 2 hours 4 minutes.
    //# The value of the "transitory connection idle-timeout" MUST NOT be
    //# less than 4 minutes.
    //= https://www.rfc-editor.org/rfc/rfc4787#section-4.3
    //= type=todo
    //# REQ-5:  A NAT UDP mapping timer MUST NOT expire in less than two
    //# minutes, unless REQ-5a applies.
    //= https://www.rfc-editor.org/rfc/rfc4787#section-4.3
    //= type=todo
    //# c) A default value of five minutes or more for the NAT UDP mapping
    //# timer is RECOMMENDED.
    pub const MASQUERADE_ONEWAY_TIMEOUT: FlowTimeout =
        FlowTimeout::from_secs(5 * Self::TIMEOUT_SCALE);
    pub const MASQUERADE_TWOWAY_TIMEOUT: FlowTimeout =
        FlowTimeout::from_secs(3 * Self::TIMEOUT_SCALE);
    /// How long a TCP flow is kept without a packet once its connection is closing (a FIN was seen,
    /// and the close is not complete), or the idle timeout if that is shorter. A close that never
    /// completes (the peer is gone, say) ends the flow after this long, and not after the rest of
    /// the idle timeout. Not shorter: a half-closed connection is still open the other way, and
    /// its peer may take a while to answer (a client that sends its request and shuts down its
    /// side, say, then waits for the reply); RFC 5382 REQ-5 asks for at least 4 minutes for such
    /// a "transitory" connection.
    pub const MASQUERADE_CLOSING_TIMEOUT: FlowTimeout =
        FlowTimeout::from_secs(4 * 60 * Self::TIMEOUT_SCALE);

    /// How long, at most, a TCP mapping is kept once the last flow on it is gone (its connection
    /// closed or reset, by either side, or idle past the flow's own timeout), instead of for the
    /// rest of its idle timeout. Long enough for a `TIME_WAIT` on either end (2 MSL, at most 4
    /// minutes) to pass before the public port is handed out again. Not scaled for emulation:
    /// mappings' idle timeouts are not either.
    pub const MASQUERADE_CLOSED_HOLD: Duration = Duration::from_mins(4);

    /// Return the VPC identities required for masquerading, or drop malformed input.
    fn discriminants<Buf: PacketBufferMut>(
        packet: &Packet<Buf>,
    ) -> Result<(VpcDiscriminant, VpcDiscriminant), MasqueradeError> {
        let (Some(src), Some(dst)) = (packet.meta().src_vpcd, packet.meta().dst_vpcd) else {
            error!("Masqueraded packet without a VPC discriminant. This is a bug");
            return Err(MasqueradeError::MissingDiscriminant);
        };
        Ok((src, dst))
    }

    /// Creates a new [`Masquerade`] processor from provided parameters.
    #[must_use]
    pub fn new(name: &str, flow_table: WorkerFlowTable, allocator: NatAllocatorReader) -> Self {
        Self {
            name: name.to_string(),
            flow_table,
            allocator,
            pipeline_data: Arc::from(PipelineData::default()),
        }
    }

    /// Creates a new [`Masquerade`] processor with empty allocator and session table, returning a
    /// [`NatAllocatorWriter`] object.
    #[must_use]
    pub fn new_with_defaults() -> (Self, NatAllocatorWriter) {
        let allocator_writer = NatAllocatorWriter::new();
        let allocator_reader = allocator_writer.get_reader();
        (
            Self::new(
                "masquerade",
                WorkerFlowTable::new(Arc::new(FlowTable::default())),
                allocator_reader,
            ),
            allocator_writer,
        )
    }

    /// Get the name of this instance
    #[must_use]
    pub fn name(&self) -> &String {
        &self.name
    }

    /// This NF's (its worker's) handle on the flow table, which also drives flow expiry.
    #[cfg(test)]
    pub(crate) fn flows(&self) -> &WorkerFlowTable {
        &self.flow_table
    }

    #[cfg(test)]
    /// Get session table
    #[must_use]
    pub fn sessions(&self) -> &Arc<FlowTable> {
        self.flow_table.shared()
    }

    fn get_src_vpc_id<Buf: PacketBufferMut>(packet: &Packet<Buf>) -> Option<VpcDiscriminant> {
        packet.meta().src_vpcd
    }

    fn get_dst_vpc_id<Buf: PacketBufferMut>(packet: &Packet<Buf>) -> Option<VpcDiscriminant> {
        packet.meta().dst_vpcd
    }

    fn refreshes_while_unanswered<Buf: PacketBufferMut>(packet: &Packet<Buf>) -> bool {
        // Resolve extension headers as in conn_tracking::next_status().
        matches!(
            transport_proto(packet),
            Some(NextHeader::UDP | NextHeader::ICMP | NextHeader::ICMP6)
        )
    }

    /// Tell if `packet` opens a new connection on the tuple of `flow_info`, whose connection is
    /// closing. The private host may reuse a port while the flow of its last connection from it is
    /// still kept: a half-closed connection whose peer never closes in turn, say, and that the
    /// private host has given up on. The state machine knows nothing of a new connection on a
    /// closing one: left to it, the new connection would be tracked as closing, and its flow kept
    /// only for the closing timeout. Only a SYN from the private host, which is trusted, so that
    /// nobody outside can end a connection this way.
    fn reopens<Buf: PacketBufferMut>(packet: &Packet<Buf>, flow_info: &FlowInfo) -> bool {
        packet.try_tcp().is_some_and(Tcp::is_first_segment)
            && FlowSide::from(flow_info.get_flags()) == FlowSide::Initiator
            && flow_info
                .conn_state()
                .is_some_and(|status| status.load().is_closing())
    }

    fn closing_timeout(state: &MasqueradeState) -> Duration {
        state
            .nat
            .estab_timeout
            .min(Self::MASQUERADE_CLOSING_TIMEOUT)
            .into()
    }

    /// Update the `FlowStatus` of a masqueraded flow with a packet, depending on the direction of the
    /// communication and the protocol and extend the lifetime of the flow (or invalidate it) accordingly.
    fn refresh_masquerade_state<Buf: PacketBufferMut>(
        packet: &Packet<Buf>,
        flow_info: &FlowInfo,
        state: &MasqueradeState,
    ) {
        let new_status = advance_flow(packet, flow_info, |status| match status {
            ConnState::TwoWay => Some(Self::MASQUERADE_TWOWAY_TIMEOUT.into()),
            ConnState::Established => Some(state.nat.estab_timeout.into()),
            // advance_flow() invalidates the pair
            ConnState::Closed | ConnState::Reset => None,
            ConnState::CClosing
            | ConnState::SClosing
            | ConnState::CHalfClose
            | ConnState::SHalfClose
            | ConnState::LastAck => Some(Self::closing_timeout(state)),
            //= https://www.rfc-editor.org/rfc/rfc4787#section-4.3
            //= type=implementation
            //# REQ-6:  The NAT mapping Refresh Direction MUST have a "NAT Outbound
            //# refresh behavior" of "True".
            ConnState::OneWay => Self::refreshes_while_unanswered(packet)
                .then_some(Self::MASQUERADE_ONEWAY_TIMEOUT.into()),
        });

        // advance_flow() only moves a flow's deadline later, and the flow of an established
        // connection has the whole idle timeout ahead of it. Once the connection is closing, bring
        // the deadline in: otherwise a close that never completes keeps the flow, and with it the
        // mapping, for the rest of the idle timeout. Go by the status as it is now, not by the one
        // this packet led to: another worker, with a packet of the other direction, may have seen
        // the FIN while this one was extending the flow for an established connection. If this
        // extension landed after that worker's cap, the load below sees its status (see
        // FlowInfo::cap_expiry); if before, its cap brings this extension in.
        if flow_info
            .conn_state()
            .is_some_and(|status| status.load().is_closing())
        {
            cap_pair_expiry(flow_info, Self::closing_timeout(state));
        }

        //= https://www.rfc-editor.org/rfc/rfc4787#section-4.3
        //= type=implementation
        //# REQ-6:  The NAT mapping Refresh Direction MUST have a "NAT Outbound
        //# refresh behavior" of "True".
        //
        // Any outbound packet on any flow sharing a mapping refreshes it, independent of that
        // flow's own idle timer: the packet pushes the flow's hold on the mapping, which the flow
        // publishes to the mapping when it lets go (see MappingHold). Not a packet that tears the
        // flow down, though: the flow declines to extend its own expiry there, and extending the
        // mapping's would hold the public tuple for a further idle timeout past the close, which
        // is how a pool ends up exhausted by churn rather than by concurrent flows. For TCP, the
        // mapping is cut short once the last flow on it is gone, too: see MASQUERADE_CLOSED_HOLD.
        if new_status.is_some_and(|status| !status.is_terminal()) {
            state.refresh_mapping();
        }
    }

    // Get the flow info referred to by the packet and, if found, check its masquerade state.
    // Refresh the flow status and update the flow or invalidate it
    fn get_masquerade_state<Buf: PacketBufferMut>(&self, packet: &Packet<Buf>) -> Option<Nat> {
        if let Some(stamped) = packet.meta().flow_info.as_ref()
            && let Some(xlate) = Self::masquerade_state_of(packet, stamped)
        {
            return Some(xlate);
        }

        let looked_up = FlowKey::try_from(packet)
            .ok()
            .and_then(|current| self.flow_table.lookup(&current))
            .or_else(|| {
                let initial = packet.meta().flow_key.as_deref().copied()?;
                self.flow_table.lookup(&initial)
            })?;
        Self::masquerade_state_of(packet, &looked_up)
    }

    fn masquerade_state_of<Buf: PacketBufferMut>(
        packet: &Packet<Buf>,
        flow_info: &Arc<FlowInfo>,
    ) -> Option<Nat> {
        if !flow_info.is_active() {
            debug!("Hit INACTIVE flow: {}", flow_info.logfmt());
            return None;
        }
        debug!("Hit ACTIVE flow: {}", flow_info.logfmt());
        let locked = flow_info.locked.read();
        let Some(state) = locked.nat.masquerade() else {
            debug!("Unable to access masquerade state");
            return None;
        };
        // Only once the flow is known to be masquerade's own: a flow another NF keeps is not ours
        // to end.
        if Self::reopens(packet, flow_info) {
            drop(locked);
            debug!(
                "SYN from the private host on closing flow {}: a new connection, ending the old one",
                flow_info.logfmt()
            );
            flow_info.invalidate_pair();
            return None;
        }
        let nat = state.nat;
        Self::refresh_masquerade_state(packet, flow_info, state);
        Some(nat)
    }

    // Look up for a session by passing the parameters that make up a flow key.
    // Do NOT update session timeout.
    //
    // Used for tests only at the moment.
    #[cfg(test)]
    pub(crate) fn get_session(
        &self,
        src_vpcd: Option<VpcDiscriminant>,
        addrs: FlowAddrs,
        proto_key_info: IpProtoKey,
    ) -> Option<(Nat, Duration)> {
        let flow_key = FlowKey::new(src_vpcd, addrs, proto_key_info);
        let flow_info = self.flow_table.lookup(&flow_key)?;
        let value = flow_info.locked.read();
        let state = value.nat.masquerade()?;
        Some((state.nat, state.nat.estab_timeout.into()))
    }

    fn get_reverse_mapping(
        flow_key: &FlowKey,
    ) -> Result<(UnicastIpAddr, NatPort), MasqueradeError> {
        Ok((flow_key.addrs().src_unicast(), src_nat_port(flow_key)?))
    }

    fn get_icmp_query_id(key: &IcmpProtoKey) -> Result<u16, MasqueradeError> {
        match key {
            IcmpProtoKey::QueryMsgData(id) => Ok(*id),
            IcmpProtoKey::ErrorMsgData(_) => Err(MasqueradeError::IcmpError),
            IcmpProtoKey::Unsupported => Err(MasqueradeError::IcmpUnsupportedCategory),
        }
    }

    fn create_flow_pair<Buf: PacketBufferMut>(
        &self,
        packet: &mut Packet<Buf>,
        initial_flow_key: &FlowKey,
        current_flow_key: &FlowKey,
        alloc: AllocationResult<Allocation>,
        allocator: &Arc<NatAllocator>,
    ) -> Result<NewFlow, MasqueradeError> {
        let idle_timeout = alloc.idle_timeout;

        // src and dst vpc of this packet
        let (src_vpc_id, dst_vpc_id) = Self::discriminants(packet)?;

        // build key for reverse flow, based on the current packet headers: if we use masquerading
        // with static NAT, we assume we've already been through static destination NAT and we'll
        // receive replies with the translated source address, not the initial destination for this
        // packet
        let reverse_key = Self::new_reverse_session(current_flow_key, &alloc, dst_vpc_id)?;

        // get original src address and port/Id
        let (src_ip, src_port) = Self::get_reverse_mapping(initial_flow_key)?;

        // build NAT state for both flows
        let (forward_state, reverse_state) =
            MasqueradeState::new_pair(alloc.allocation, src_ip, src_port, idle_timeout)?;

        let forward = HalfFlow {
            key: *initial_flow_key,
            state: NatFlowState::Masquerade(forward_state),
            dst_vpcd: dst_vpc_id,
        };
        let reverse = HalfFlow {
            key: reverse_key,
            state: NatFlowState::Masquerade(reverse_state),
            dst_vpcd: src_vpc_id,
        };

        // Only publish the pair if the allocator we used is still the installed one.
        // On configuration change, the replacement allocator migrates the flows it finds in the
        // table while holding a table guard, and becomes the new allocator before dropping the
        // guard. So by checking while we hold the write lock from the table, we have two
        // possibilities:
        //
        // - the replacement allocator sees this pair and all is fine, or
        // - we see that there is a replacement allocator, and we give up the tuple so that it may
        //   be handed out again without conflict.
        //
        // Similarly, read the genid while we hold the write lock for the table.
        let admit = || {
            self.allocator
                .is_current(allocator)
                .then(|| allocator.genid())
        };

        let (meta, timeout) = (packet.meta(), Self::MASQUERADE_ONEWAY_TIMEOUT.into());
        install_pair(&self.flow_table, meta, timeout, forward, reverse, admit).map_err(
            |e| match e {
                InstallError::NotAdmitted => MasqueradeError::AllocatorReplaced,
                InstallError::ReverseOccupied => MasqueradeError::ReverseTupleInUse,
                InstallError::CapacityExceeded => MasqueradeError::CapacityExceeded,
                InstallError::SynProxyConflict => {
                    MasqueradeError::IntendedDrop("another proxied handshake holds the flow")
                }
                InstallError::Flow(e) => MasqueradeError::FlowError(e),
            },
        )
    }

    fn new_reverse_session(
        flow_key: &FlowKey,
        alloc: &AllocationResult<Allocation>,
        dst_vpc_id: VpcDiscriminant,
    ) -> Result<FlowKey, MasqueradeError> {
        // Forward session:
        //   f.init:(src: a, dst: B) -> f.nated:(src: A, dst: b)
        //
        // We want to create the following session:
        //   r.init:(src: b, dst: A) -> r.nated:(src: B, dst: a)
        //
        // So we want:
        // - tuple r.init = (src: f.nated.dst, dst: f.nated.src)
        // - mapping r.nated = (src: f.init.dst, dst: f.init.src)
        let reverse_src_addr = flow_key.addrs().dst_unicast();
        let reverse_dst_addr = alloc.allocation.ip();
        let dst_port = alloc.allocation.port();

        // Reverse the forward protocol key and adjust ports to use the allocated values.
        let mut reverse_proto_key = flow_key.proto_key_info().reverse();
        match reverse_proto_key {
            IpProtoKey::Tcp(_) | IpProtoKey::Udp(_) => {
                reverse_proto_key
                    .try_set_dst_port(
                        dst_port
                            .try_into()
                            .map_err(|_| MasqueradeError::InvalidPort(dst_port.as_u16()))?,
                    )
                    .map_err(|_| MasqueradeError::BadTransportHeader)?;
            }
            IpProtoKey::Icmp(IcmpProtoKey::QueryMsgData(_)) => {
                reverse_proto_key
                    .try_set_identifier(dst_port.as_u16())
                    .map_err(|_| MasqueradeError::BadTransportHeader)?;
            }
            IpProtoKey::Icmp(_) => {
                return Err(MasqueradeError::UnexpectedKeyVariant);
            }
        }

        Ok(FlowKey::new(
            Some(dst_vpc_id),
            FlowAddrs::new(
                reverse_src_addr,
                UnicastIpAddr::try_from(reverse_dst_addr)
                    .map_err(|_| MasqueradeError::FlowKeyError)?,
            )
            .ok_or(MasqueradeError::FlowKeyError)?,
            reverse_proto_key,
        ))
    }

    /// Tell if a protocol can be masqueraded
    fn can_be_masqueraded(next_header: NextHeader) -> bool {
        matches!(
            next_header,
            NextHeader::TCP | NextHeader::UDP | NextHeader::ICMP | NextHeader::ICMP6
        )
    }

    /// Allocate a public tuple for a new flow and install the flow pair
    fn allocate_flow_pair<Buf: PacketBufferMut>(
        &self,
        packet: &mut Packet<Buf>,
        allocator: &Arc<NatAllocator>,
        (src_vpcd, dst_vpcd): (VpcDiscriminant, VpcDiscriminant),
        initial_flow_key: &FlowKey,
        current_flow_key: &FlowKey,
    ) -> Result<NewFlow, MasqueradeError> {
        let nfi = self.name();

        // allocate an ip and port for this flow
        let src_ip = initial_flow_key.src_ip();
        let src_port = src_nat_port(initial_flow_key)?;
        let dst_ip = initial_flow_key.dst_ip();
        let dst_port = dst_nat_port(initial_flow_key);
        let proto = initial_flow_key.proto();
        let alloc = match allocator.allocate(
            src_vpcd,
            dst_vpcd,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            proto,
            &self.flow_table,
        ) {
            Ok(alloc) => alloc,
            Err(e) => {
                warn!(
                    "{nfi}: Ip/port allocation failed for flow {initial_flow_key} towards VPC {dst_vpcd}: {e}"
                );
                return Err(MasqueradeError::AllocationFailure(e));
            }
        };
        debug!("{nfi}: Allocated: {alloc}");

        self.create_flow_pair(packet, initial_flow_key, current_flow_key, alloc, allocator)
    }

    /// Main entry point for masquerading logic
    fn masquerade_packet<Buf: PacketBufferMut>(
        &self,
        packet: &mut Packet<Buf>,
    ) -> Result<(), MasqueradeError> {
        // Fragment payload must not reuse or create a transport flow.
        if packet.headers().is_non_first_fragment() {
            return Err(MasqueradeError::BadTransportHeader);
        }

        // Hot path: if we have a session with masquerade state, translate the packet
        if let Some(translate) = self.get_masquerade_state(packet) {
            nat_packet(packet, &translate)?;
            return Ok(());
        }

        // If no allocator has been configured, drop the packet
        let Some(allocator) = self.allocator.get() else {
            return Err(MasqueradeError::NoAllocator);
        };

        // if packet contains TCP, do not create flows nor translate state unless it is a first segment
        if let Some(tcp) = packet.try_tcp()
            && !tcp.is_first_segment()
        {
            return Err(MasqueradeError::IntendedDrop("TCP without SYN"));
        }

        let discriminants = Self::discriminants(packet)?;

        let (initial_flow_key, current_flow_key) =
            packet_flow_keys(packet).map_err(|_| MasqueradeError::FlowKeyError)?;

        // check if the flow can be masqueraded
        let proto = initial_flow_key.proto();
        if !Self::can_be_masqueraded(proto) {
            return Err(MasqueradeError::UnsupportedProtocol(proto));
        }

        let create = |packet: &mut Packet<Buf>, allocator: &Arc<NatAllocator>| {
            let (initial, current) = (&initial_flow_key, &current_flow_key);
            self.allocate_flow_pair(packet, allocator, discriminants, initial, current)
        };
        let outcome = match create(packet, &allocator) {
            Err(MasqueradeError::AllocatorReplaced) => {
                // The allocator got replaced since we loaded it, try again with the replacement
                let allocator = self.allocator.get().ok_or(MasqueradeError::NoAllocator)?;
                create(packet, &allocator)?
            }
            outcome => outcome?,
        };

        // check that the masquerade state is readable
        let translate = outcome
            .with_state(|state| state.masquerade().map(|state| state.nat))
            .ok_or(MasqueradeError::Bug("Unexpected masquerade state miss"))?;

        // translate the packet
        if let Err(e) = nat_packet(packet, &translate) {
            outcome.abandon();
            return Err(e.into());
        }
        Ok(())
    }

    /// Processes one packet. This is the main entry point for processing a packet. This is also the
    /// function that we pass to [`Masquerade::process`] to iterate over packets.
    fn process_packet<Buf: PacketBufferMut>(&self, packet: &mut Packet<Buf>) {
        // In order to NAT a packet for which a session does not exist, we
        // need (and expect) the packet to be annotated with both src & dst discriminants.
        // A packet without those should have never made it here.
        if Self::get_src_vpc_id(packet).is_none() {
            let emsg = "Packet has no source VPC discriminant!. This is a bug. Will drop...";
            warn!(emsg);
            debug_assert!(false, "{emsg}");
            packet.done(DoneReason::Unroutable);
            return;
        }
        if Self::get_dst_vpc_id(packet).is_none() {
            let emsg = "Packet has no destination VPC discriminant!. This is a bug. Will drop...";
            warn!(emsg);
            debug_assert!(false, "{emsg}");
            packet.done(DoneReason::Unroutable);
            return;
        }

        // packet must be ip
        if packet.try_ip().is_none() {
            error!("Failed to get IP headers!");
            packet.done(DoneReason::NotIp);
            return;
        }

        //= https://www.rfc-editor.org/rfc/rfc4787#section-11
        //= type=todo
        //# REQ-14:  A NAT MUST support receiving in-order and out-of-order
        //# fragments, so it MUST have "Received Fragment Out of Order"
        //# behavior.
        // TODO: Support fragmented datagrams through reassembly or fragment tracking.
        if let Err(error) = self.masquerade_packet(packet) {
            packet.done((&error).into());
            debug!("Did not masquerade packet: {error}");
        }
        // The translation helpers request checksum refresh only when needed.
    }
}

impl From<&MasqueradeError> for DoneReason {
    fn from(error: &MasqueradeError) -> Self {
        match error {
            MasqueradeError::BadTransportHeader | MasqueradeError::UnsupportedProtocol(_) => {
                DoneReason::NatUnsupportedProto
            }
            MasqueradeError::FlowKeyError | MasqueradeError::InvalidPort(_) => {
                DoneReason::Malformed
            }
            MasqueradeError::CapacityExceeded => DoneReason::FlowCapacityExceeded,
            // The allocated tuple is occupied, so this flow has no usable resource.
            MasqueradeError::ReverseTupleInUse => DoneReason::NatOutOfResources,
            MasqueradeError::MissingDiscriminant => DoneReason::Unroutable,
            MasqueradeError::NoAllocator
            | MasqueradeError::AllocatorReplaced
            | MasqueradeError::PoolAddressNotUnicast(_)
            | MasqueradeError::UnexpectedKeyVariant
            | MasqueradeError::IcmpUnsupportedCategory
            | MasqueradeError::IcmpError
            | MasqueradeError::NatError(_) => DoneReason::NatFailure,
            MasqueradeError::Bug(_) | MasqueradeError::IntendedDrop(_) => DoneReason::Filtered,
            MasqueradeError::AllocationFailure(inner) => inner.into(),
            MasqueradeError::FlowError(_) => DoneReason::InternalFailure,
        }
    }
}

impl<Buf: PacketBufferMut> NetworkFunction<Buf> for Masquerade {
    fn process_burst(&mut self, burst: &mut Vec<Packet<Buf>>) {
        for packet in burst.iter_mut() {
            if !packet.is_done() && packet.meta().requires_masquerade() && !packet.is_icmp_error() {
                // Packet should never be marked for NAT and reach this point if it is not overlay
                debug_assert!(packet.meta().is_overlay());
                // Packet should never go through both masquerading and port forwarding
                debug_assert!(!packet.meta().requires_port_forwarding());

                self.process_packet(packet);
            }
        }
    }

    fn set_data(&mut self, data: Arc<PipelineData>) {
        self.pipeline_data = data;
    }
}

// The private port/identifier a mapping is keyed on: the source port for TCP/UDP, the query
// identifier for ICMP.
//
// This and dst_nat_port are the only derivations of a MappingKey's port halves. Both the
// allocation path (Masquerade) and the config-migration path (flows) go through them, so a flow
// cannot be re-reserved under a different key than the one it was allocated under.
pub(crate) fn src_nat_port(flow_key: &FlowKey) -> Result<NatPort, MasqueradeError> {
    Ok(match flow_key.proto_key_info() {
        IpProtoKey::Tcp(tcp) => tcp.src_port.into(),
        IpProtoKey::Udp(udp) => udp.src_port.into(),
        IpProtoKey::Icmp(icmp) => NatPort::Identifier(Masquerade::get_icmp_query_id(icmp)?),
    })
}

// The destination port/identifier for mapping-scope purposes (RFC 4787 Address-Dependent /
// Address-and-Port-Dependent Mapping). For traffic with no port or identifier, the mapping scope
// is address-only (under APDM).
pub(crate) fn dst_nat_port(flow_key: &FlowKey) -> Option<NatPort> {
    match flow_key.proto_key_info() {
        IpProtoKey::Tcp(tcp) => Some(tcp.dst_port.into()),
        IpProtoKey::Udp(udp) => Some(udp.dst_port.into()),
        IpProtoKey::Icmp(IcmpProtoKey::QueryMsgData(id)) => Some(NatPort::Identifier(*id)),
        IpProtoKey::Icmp(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::NatPort;
    use net::headers::Transport;
    use net::tcp::Tcp;
    use net::tcp::port::TcpPort;
    use net::udp::Udp;
    use net::udp::port::UdpPort;

    #[test]
    fn test_set_tcp_ports() {
        let mut transport = Transport::Tcp(Tcp::new(
            TcpPort::try_from(80).expect("Invalid port"),
            TcpPort::try_from(443).expect("Invalid port"),
        ));
        let target_port = NatPort::new_port_checked(1234).expect("Invalid port");

        transport
            .try_set_source(target_port.try_into().unwrap())
            .unwrap();
        let Transport::Tcp(ref mut tcp) = transport else {
            unreachable!()
        };
        assert_eq!(tcp.source(), TcpPort::try_from(1234).unwrap());

        transport
            .try_set_destination(target_port.try_into().unwrap())
            .unwrap();
        let Transport::Tcp(ref mut tcp) = transport else {
            unreachable!()
        };
        assert_eq!(tcp.destination(), TcpPort::try_from(1234).unwrap());
    }

    #[test]
    fn test_set_udp_port() {
        let mut transport = Transport::Udp(Udp::new(
            UdpPort::try_from(80).expect("Invalid port"),
            UdpPort::try_from(443).expect("Invalid port"),
        ));
        let target_port = NatPort::new_port_checked(1234).expect("Invalid port");

        transport
            .try_set_source(target_port.try_into().unwrap())
            .unwrap();
        let Transport::Udp(ref mut udp) = transport else {
            unreachable!()
        };
        assert_eq!(udp.source(), UdpPort::try_from(1234).unwrap());

        transport
            .try_set_destination(target_port.try_into().unwrap())
            .unwrap();
        let Transport::Udp(ref mut udp) = transport else {
            unreachable!()
        };
        assert_eq!(udp.destination(), UdpPort::try_from(1234).unwrap());
    }
}

#[cfg(test)]
mod race {
    use super::*;
    use crate::masquerade::probe::{Fabric, masquerade_expose, outbound_probe};
    use crate::static_nat::probe::{build, vni};
    use concurrency::sync::Weak;
    use config::external::overlay::vpcpeering::contract::{LOCAL_VNI, REMOTE_VNI};
    use net::buffer::TestBuffer;

    fn fabric() -> Fabric {
        let exposes = [masquerade_expose("10.0.0.0/24", "172.16.0.0/24")];
        Fabric::build(&exposes).unwrap_or_else(|| unreachable!("a fixed expose builds"))
    }

    fn probe(source: &str, sport: u16) -> Packet<TestBuffer> {
        let source: IpAddr = source.parse().unwrap_or_else(|_| unreachable!());
        let destination: IpAddr = "3.3.3.1".parse().unwrap_or_else(|_| unreachable!());
        outbound_probe(source, destination, sport, 80)
    }

    /// A flow drawn from an allocator that got replaced before the flow was installed must not be
    /// published: the replacement did not see the flow when migrating, and may hand its public
    /// tuple to another flow. Processing the packet again draws from the replacement.
    #[tokio::test]
    async fn an_allocation_from_a_replaced_allocator_is_not_published() {
        let mut fabric = fabric();
        let (_lookup, mut masq) = fabric.stages();
        let replaced = masq
            .allocator
            .get()
            .unwrap_or_else(|| unreachable!("the fabric installed an allocator"));

        let mut packet = probe("10.0.0.1", 4000);
        let key = FlowKey::try_from(&packet).unwrap_or_else(|_| unreachable!("the probe keys"));
        let (src_vpcd, dst_vpcd) =
            Masquerade::discriminants(&packet).unwrap_or_else(|_| unreachable!());
        let stale = replaced
            .allocate(
                src_vpcd,
                dst_vpcd,
                key.src_ip(),
                key.src_port().map(NatPort::new_port).unwrap(),
                key.dst_ip(),
                key.dst_port().map(NatPort::new_port),
                key.proto(),
                &flow_entry::flow_table::TimerRegistry::new(),
            )
            .unwrap_or_else(|e| unreachable!("the pool has room: {e}"));

        let genid = replaced.genid() + 1;
        let exposes = [
            masquerade_expose("10.0.0.0/24", "172.16.0.0/24"),
            masquerade_expose("10.0.1.0/24", "172.16.1.0/24"),
        ];
        assert!(
            fabric.reconfigure(&exposes, genid),
            "the new config validates"
        );

        let outcome = masq.create_flow_pair(&mut packet, &key, &key, stale, &replaced);
        assert!(
            matches!(outcome, Err(MasqueradeError::AllocatorReplaced)),
            "a flow from the replaced allocator was not declined: {outcome:?}"
        );
        assert!(masq.flow_table.lookup(&key).is_none());

        let out: Vec<_> = masq
            .process(std::iter::once(probe("10.0.0.1", 4000)))
            .collect();
        assert_eq!(
            out.len(),
            1,
            "the packet did not go through the replacement"
        );
        let flow = masq
            .flow_table
            .lookup(&key)
            .unwrap_or_else(|| unreachable!("the packet installed its flow"));
        assert!(flow.is_active());
        assert_eq!(flow.genid(), genid);
    }

    /// A reissued public tuple must not replace a live flow's reverse mapping.
    ///
    /// Install a flow, then allocate from a fresh allocator without reserving the first flow's
    /// tuple, so that the second flow receives the same tuple. Its reverse-key collision must leave
    /// the first flow's replies intact.
    #[tokio::test]
    async fn a_reissued_public_tuple_does_not_take_over_the_replies_of_the_flow_holding_it() {
        let fabric = fabric();
        let (_lookup, masq) = fabric.stages();
        let running = masq
            .allocator
            .get()
            .unwrap_or_else(|| unreachable!("the fabric installed an allocator"));

        let mut first = probe("10.0.0.1", 4000);
        let mut second = probe("10.0.0.1", 4001);
        let first_key =
            FlowKey::try_from(&first).unwrap_or_else(|_| unreachable!("the probe keys"));
        let second_key =
            FlowKey::try_from(&second).unwrap_or_else(|_| unreachable!("the probe keys"));
        assert_ne!(first_key, second_key, "the two probes are the same flow");
        let (src_vpcd, dst_vpcd) =
            Masquerade::discriminants(&first).unwrap_or_else(|_| unreachable!());

        let held = running
            .allocate(
                src_vpcd,
                dst_vpcd,
                first_key.src_ip(),
                first_key.src_port().map(NatPort::new_port).unwrap(),
                first_key.dst_ip(),
                first_key.dst_port().map(NatPort::new_port),
                first_key.proto(),
                &flow_entry::flow_table::TimerRegistry::new(),
            )
            .unwrap_or_else(|e| unreachable!("the pool has room: {e}"));

        // Build a replacement with no reservations to model a migration that missed this flow.
        let replacement = NatAllocator::new(running.config().clone(), running.genid() + 1);
        let reissued = replacement
            .allocate(
                src_vpcd,
                dst_vpcd,
                second_key.src_ip(),
                second_key.src_port().map(NatPort::new_port).unwrap(),
                second_key.dst_ip(),
                second_key.dst_port().map(NatPort::new_port),
                second_key.proto(),
                &flow_entry::flow_table::TimerRegistry::new(),
            )
            .unwrap_or_else(|e| unreachable!("the pool has room: {e}"));

        let tuple = (held.allocation.ip(), held.allocation.port());
        assert_eq!(
            (reissued.allocation.ip(), reissued.allocation.port()),
            tuple,
            "the replacement did not reissue the tuple, so this reproduces nothing"
        );

        let reverse_key = Masquerade::new_reverse_session(&first_key, &held, dst_vpcd)
            .unwrap_or_else(|e| unreachable!("{e}"));

        let installed = masq
            .create_flow_pair(&mut first, &first_key, &first_key, held, &running)
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(
            matches!(installed, NewFlow::Installed(_)),
            "the first conversation did not install its flow"
        );

        // The replacement is not installed, so pass the running allocator to get past admission
        // and reach the reverse-key check
        let refused =
            masq.create_flow_pair(&mut second, &second_key, &second_key, reissued, &running);
        assert!(
            matches!(refused, Err(MasqueradeError::ReverseTupleInUse)),
            "a second conversation was allowed over the live reverse tuple {reverse_key}: {}",
            match &refused {
                Ok(flow) => format!("it installed {}", flow.flow().flowkey()),
                Err(e) => format!("it was refused, but for the wrong reason -- {e}"),
            }
        );

        let reverse = masq
            .flow_table
            .lookup(&reverse_key)
            .unwrap_or_else(|| unreachable!("the winner's reverse half is in the table"));
        let locked = reverse.locked.read();
        let answers = locked
            .nat
            .masquerade()
            .unwrap_or_else(|| unreachable!("the reverse half carries masquerade state"))
            .nat;
        drop(locked);
        assert_eq!(
            (answers.use_ip.inner(), answers.use_port),
            (
                first_key.src_ip(),
                NatPort::new_port_checked(4000).unwrap_or_else(|_| unreachable!())
            ),
            "reply tuple {tuple:?} maps to a different conversation"
        );

        assert!(
            masq.flow_table
                .lookup(&second_key)
                .is_none_or(|forward| !forward.is_active()),
            "rejected flow left an active forward entry without a reverse entry"
        );
    }

    #[tokio::test]
    async fn the_loser_of_a_race_masquerades_with_the_winners_flow() {
        let fabric = fabric();
        let (_lookup, masq) = fabric.stages();
        let allocator = masq
            .allocator
            .get()
            .unwrap_or_else(|| unreachable!("the fabric installed an allocator"));

        let source: IpAddr = "10.0.0.1".parse().unwrap_or_else(|_| unreachable!());
        let destination: IpAddr = "3.3.3.1".parse().unwrap_or_else(|_| unreachable!());
        let mut packet: Packet<TestBuffer> = build(source, destination, false, 4000, 80);
        let meta = packet.meta_mut();
        meta.set_overlay(true);
        meta.set_masquerade(true);
        meta.src_vpcd = Some(VpcDiscriminant::from_vni(vni(LOCAL_VNI)));
        meta.dst_vpcd = Some(VpcDiscriminant::from_vni(vni(REMOTE_VNI)));

        let key = FlowKey::try_from(&packet).unwrap_or_else(|_| unreachable!("the probe keys"));
        let (src_vpcd, dst_vpcd) =
            Masquerade::discriminants(&packet).unwrap_or_else(|_| unreachable!());

        let allocate = || {
            allocator
                .allocate(
                    src_vpcd,
                    dst_vpcd,
                    key.src_ip(),
                    key.src_port().map(NatPort::new_port).unwrap(),
                    key.dst_ip(),
                    key.dst_port().map(NatPort::new_port),
                    key.proto(),
                    &flow_entry::flow_table::TimerRegistry::new(),
                )
                .unwrap_or_else(|e| unreachable!("the pool has room: {e}"))
        };
        let winning = allocate();
        let losing = allocate();
        // Same private tuple toward the same peer: under Endpoint-Independent Mapping the
        // allocator itself dedupes on that, so both racers share one mapping before either touches
        // the flow table. What's racing below is which packet's flow gets installed (not which
        // allocation "wins").
        assert_eq!(
            (winning.allocation.ip(), winning.allocation.port()),
            (losing.allocation.ip(), losing.allocation.port()),
            "the two racers should share one EIM mapping for the same private tuple"
        );
        let shared_tuple = (winning.allocation.ip(), winning.allocation.port());
        let reverse_key = Masquerade::new_reverse_session(&key, &losing, dst_vpcd)
            .unwrap_or_else(|e| unreachable!("{e}"));

        let winner = masq
            .create_flow_pair(&mut packet, &key, &key, winning, &allocator)
            .unwrap_or_else(|e| unreachable!("{e}"));
        let NewFlow::Installed(winner) = winner else {
            unreachable!("the first packet did not install the flow");
        };

        let outcome = masq
            .create_flow_pair(&mut packet, &key, &key, losing, &allocator)
            .unwrap_or_else(|e| unreachable!("{e}"));
        let NewFlow::Held(held) = outcome else {
            panic!("the second packet installed a pair of its own over a live flow");
        };
        assert!(
            Arc::ptr_eq(&held, &winner),
            "the loser was handed a flow that is not the one holding the key"
        );

        // Sharing one mapping means the loser's would-be reverse key is the winner's own reverse
        // key, not a distinct, dangling one. The table must hold exactly the winner's pair, no
        // phantom duplicate that the loser's abandoned (never-inserted) flow pair would have left
        // behind.
        let winner_reverse = winner
            .related
            .as_ref()
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| unreachable!("the winner has a related reverse flow"));
        let found_reverse = masq
            .flow_table
            .lookup(&reverse_key)
            .unwrap_or_else(|| unreachable!("the winner's reverse flow must be in the table"));
        assert!(
            Arc::ptr_eq(&found_reverse, &winner_reverse),
            "the table's reverse entry is not the winner's own: the loser left something behind"
        );

        // The shared mapping is still exactly the one both racers drew: the loser's redundant,
        // never-installed reference to it dropped harmlessly (the winner's flow and the
        // subscriber table still hold it) rather than corrupting or freeing it.
        let next = allocate();
        assert_eq!(
            (next.allocation.ip(), next.allocation.port()),
            shared_tuple,
            "the mapping did not survive the race intact"
        );
    }

    /// A SYN from the private host on a closing flow ends the old connection only if the flow is
    /// masquerade's own. A flow without masquerade state belongs to another NF, which this one has
    /// no business ending.
    #[test]
    fn a_syn_leaves_a_closing_flow_of_another_nf_alone() {
        use net::flows::{FlowInfoFlags, FlowStatus};
        use net::headers::TryTcpMut;
        use net::tcp::TcpFlags;

        let source: IpAddr = "10.0.0.1".parse().unwrap_or_else(|_| unreachable!());
        let destination: IpAddr = "3.3.3.1".parse().unwrap_or_else(|_| unreachable!());
        let mut packet: Packet<TestBuffer> = build(source, destination, true, 4000, 80);
        packet
            .try_tcp_mut()
            .unwrap_or_else(|| unreachable!())
            .set_flags(TcpFlags::SYN);
        let key = FlowKey::try_from(&packet).unwrap_or_else(|_| unreachable!("the probe keys"));
        let (forward, reverse) = FlowInfo::related_pair(
            clock::deadline(Duration::from_secs(60)),
            key,
            FlowInfoFlags::INITIATOR,
            key.reverse(None),
            FlowInfoFlags::empty(),
        )
        .unwrap_or_else(|e| unreachable!("{e}"));
        for flow in [&forward, &reverse] {
            flow.update_status(FlowStatus::Active);
        }
        forward
            .conn_state()
            .unwrap_or_else(|| unreachable!("a pair tracks its connection"))
            .store(ConnState::CClosing);
        assert!(
            Masquerade::reopens(&packet, &forward),
            "the SYN would reopen a masquerade flow"
        );

        assert!(Masquerade::masquerade_state_of(&packet, &forward).is_none());
        assert!(
            forward.is_active() && reverse.is_active(),
            "a SYN ended a flow that is not masquerade's"
        );
    }
}
