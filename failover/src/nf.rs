// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! NF to map peerings to groups and learn which
//! gateway is currently leading it.

use crate::overlay::OverlayMap;

use concurrency::slot::Slot;
use concurrency::sync::Arc;

use net::buffer::PacketBufferMut;
use net::packet::Packet;
use pipeline::NetworkFunction;

#[allow(dead_code)]
pub struct OverlayMapper(Arc<Slot<OverlayMap>>);
impl OverlayMapper {
    #[must_use]
    pub fn new(map: Arc<Slot<OverlayMap>>) -> Self {
        Self(map)
    }
}

impl<Buf: PacketBufferMut> NetworkFunction<Buf> for OverlayMapper {
    fn process_burst(&mut self, burst: &mut Vec<Packet<Buf>>) {
        // TODO
        for _packet in burst {
            // TODO
        }
    }
}
