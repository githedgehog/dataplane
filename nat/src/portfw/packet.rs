// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Port forwarding packet helpers. These helpers are only meaningful
//! in a port-forwarding context since they expect packets to be IPv4/IPv6
//! with UDP/TCP payloads.

use net::buffer::PacketBufferMut;
use net::packet::Packet;

use crate::common::NatAction;
use crate::portfw::PortFwState;
pub(crate) use crate::translate::NatPacketError;
use crate::translate::{dnat_packet, snat_packet};

/// Perform src or dst nat for a packet, depending on the action indicated in state
pub(crate) fn nat_packet<Buf: PacketBufferMut>(
    packet: &mut Packet<Buf>,
    state: &PortFwState,
) -> Result<bool, NatPacketError> {
    match state.action() {
        NatAction::DstNat => dnat_packet(packet, state.use_ip().inner(), state.use_port()),
        NatAction::SrcNat => snat_packet(packet, state.use_ip(), state.use_port()),
    }
}
