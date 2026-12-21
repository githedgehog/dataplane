// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The state of load-balanced flows

use nat::nat_flows::{NatData, packet_flow_keys};
use net::buffer::PacketBufferMut;
use net::flow_key::FlowKeyError;
use net::flows::{FlowInfoLocked, FlowStatus};
use net::ip::UnicastIpAddr;
use net::packet::Packet;
use net::{FlowKey, IpProtoKey};
use std::fmt::Display;
use std::num::NonZero;

use crate::table::{LbBackend, ListenerKey};

/// Which way the packets of a flow go
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LbDirection {
    /// From the client, to be sent to the backend
    ToBackend,
    /// From the backend, to look as coming from the address the client reached
    FromBackend,
}

/// What a load-balanced flow rewrites, and the listener and backend it was opened for
#[derive(Clone, Debug)]
pub struct LbState {
    direction: LbDirection,
    // The destination to rewrite to (to the backend), or the source (from the backend)
    use_ip: UnicastIpAddr,
    use_port: NonZero<u16>,
    listener: ListenerKey,
    backend: LbBackend,
}

impl LbState {
    /// The states of the forward and reverse flows of a connection to `backend`, from a client that
    /// reached the listener at `presented`
    #[must_use]
    pub fn pair(
        listener: ListenerKey,
        backend: LbBackend,
        presented: (UnicastIpAddr, NonZero<u16>),
    ) -> (Self, Self) {
        let forward = Self {
            direction: LbDirection::ToBackend,
            use_ip: backend.ip,
            use_port: backend.port,
            listener,
            backend,
        };
        let reverse = Self {
            direction: LbDirection::FromBackend,
            use_ip: presented.0,
            use_port: presented.1,
            listener,
            backend,
        };
        (forward, reverse)
    }

    /// Which way the packets of the flow go
    #[must_use]
    pub fn direction(&self) -> LbDirection {
        self.direction
    }

    /// The address to rewrite the destination (to the backend) or the source (from it) to
    #[must_use]
    pub fn use_ip(&self) -> UnicastIpAddr {
        self.use_ip
    }

    /// The port to rewrite the destination (to the backend) or the source (from it) to
    #[must_use]
    pub fn use_port(&self) -> NonZero<u16> {
        self.use_port
    }

    /// The listener the connection was opened to
    #[must_use]
    pub fn listener(&self) -> &ListenerKey {
        &self.listener
    }

    /// The backend of the connection
    #[must_use]
    pub fn backend(&self) -> &LbBackend {
        &self.backend
    }
}

impl NatData for LbState {
    fn try_get(locked: &FlowInfoLocked) -> Option<&Self> {
        locked.lb_data.as_deref()?.downcast_ref::<Self>()
    }

    fn try_get_mut(locked: &mut FlowInfoLocked) -> Option<&mut Self> {
        locked.lb_data.as_deref_mut()?.downcast_mut::<Self>()
    }

    fn set(self, locked: &mut FlowInfoLocked) {
        locked.lb_data = Some(Box::new(self));
    }
}

impl Display for LbState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let what = match self.direction {
            LbDirection::ToBackend => "to",
            LbDirection::FromBackend => "from",
        };
        write!(
            f,
            " {what} {}:{} ({}, backend {})",
            self.use_ip, self.use_port, self.listener, self.backend
        )
    }
}

/// Why the flow keys of a new connection could not be built
#[derive(Debug, thiserror::Error)]
pub(crate) enum LbKeyError {
    #[error("packet has no flow key: {0}")]
    NoFlowKey(FlowKeyError),
    #[error("packet has no source port")]
    NoSourcePort,
    #[error("backend {0} is not of the flow's address family")]
    BackendFamilyMismatch(UnicastIpAddr),
}

/// The keys of the flows of a new connection to `backend`: the packet's key before any translation
/// for the forward flow, the key of the backend's replies for the reverse one
pub(crate) fn flow_keys<Buf: PacketBufferMut>(
    packet: &Packet<Buf>,
    backend: &LbBackend,
) -> Result<(FlowKey, FlowKey), LbKeyError> {
    let (initial, current) = packet_flow_keys(packet).map_err(LbKeyError::NoFlowKey)?;
    let proto = current.proto();
    let src_port = current.src_port().ok_or(LbKeyError::NoSourcePort)?;
    let mut to_backend = current
        .with_dst_ip(backend.ip)
        .ok_or(LbKeyError::BackendFamilyMismatch(backend.ip))?;
    to_backend.set_ip_proto_key(IpProtoKey::from((proto, src_port, backend.port)));
    Ok((initial, to_backend.reverse(Some(backend.vpcd))))
}

/// The load-balancing state of the active flow of a packet, if any
pub(crate) fn packet_state<Buf: PacketBufferMut>(packet: &Packet<Buf>) -> Option<LbState> {
    let flow = packet.meta().flow_info.as_ref()?;
    if flow.status() != FlowStatus::Active {
        return None;
    }
    let locked = flow.locked.read();
    LbState::try_get(&locked).cloned()
}
