// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Handling of ICMP errors in masquerade

use crate::NatTranslationData;
use crate::icmp_handler::flow_state::IcmpErrorTranslation;
use crate::masquerade::state::MasqueradeStateExt;
use crate::nat_flows::{NatPacketError, nat_packet};
use net::buffer::PacketBufferMut;
use net::flows::nat_state::{MasqueradeState, NatFlowState};
use net::packet::Packet;

impl IcmpErrorTranslation for MasqueradeState {
    const MODE: &'static str = "masquerade";

    type Error = NatPacketError;

    fn of(nat: &NatFlowState) -> Option<&Self> {
        nat.masquerade()
    }

    fn quoted_translation(&self) -> NatTranslationData {
        self.reverse_translation_data()
    }

    fn translate<Buf: PacketBufferMut>(&self, packet: &mut Packet<Buf>) -> Result<(), Self::Error> {
        nat_packet(packet, &self.nat).map(|_| ())
    }
}
