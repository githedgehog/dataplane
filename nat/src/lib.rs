// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

// Required for `self: Arc<Self>` methods under loom's Arc newtype.
#![cfg_attr(feature = "loom", feature(arbitrary_self_types))]
#![deny(clippy::all, clippy::pedantic)]
#![deny(rustdoc::all)]
#![allow(clippy::missing_errors_doc)]

//! Network Address Translation (NAT) for the dataplane
//!
//! This package implements a [`pipeline::NetworkFunction`] that provides Network Address
//! Translation (NAT) functionality, source or destination.
//!
//! # Limitations
//!
//! The package is subject to the following limitations:
//!
//! - Only NAT44 is supported (no NAT46, NAT64, or NAT66)
//! - "Expose" objects mixing IPv4 and IPv6 endpoints or list of exposed IPs are not supported

mod flow_tracker;
mod icmp_handler;
pub mod masquerade;
mod nat_flows;
pub mod portfw;
mod ranges;
pub mod static_nat;
#[cfg(test)]
mod test;

pub use flow_tracker::{FlowTracker, migrate_tracked_flows};
pub use icmp_handler::nf::IcmpErrorHandler;
pub use masquerade::Masquerade;
pub use net::flows::nat_state::NatPort;
pub use static_nat::StaticNat;

use net::flows::nat_state::NatAction;
use std::net::IpAddr;

/// Timeout multiplier for flows in emulated tests.
///
/// Emulation increases the wall-clock time between packet refreshes. Masquerade, port forwarding
/// and flow tracking share this multiplier so all scale their lifetimes under emulation.
/// The scaled timeouts are `FlowTimeout`s: a scale that takes one past `u16::MAX` seconds fails
/// to compile.
pub(crate) const TIMEOUT_SCALE: u16 = cfg_select! {
    emulated => 30,
    _ => 1,
};

#[derive(Debug, Clone, Copy)]
struct NatEndpoint {
    addr: IpAddr,
    port: Option<NatPort>,
}

impl NatEndpoint {
    #[must_use]
    pub(crate) fn new(addr: IpAddr, port: Option<NatPort>) -> Self {
        Self { addr, port }
    }

    #[must_use]
    pub(crate) fn with_port(addr: IpAddr, port: NatPort) -> Self {
        Self::new(addr, Some(port))
    }
}

#[derive(Debug, Default)]
struct NatTranslationData {
    src: Option<NatEndpoint>,
    dst: Option<NatEndpoint>,
}

impl NatTranslationData {
    #[must_use]
    pub(crate) fn with_src(mut self, endpoint: NatEndpoint) -> Self {
        self.src = Some(endpoint);
        self
    }

    #[must_use]
    pub(crate) fn with_dst(mut self, endpoint: NatEndpoint) -> Self {
        self.dst = Some(endpoint);
        self
    }

    /// Translation to `endpoint`, applied in the direction opposite to `action`: a source NAT
    /// becomes a destination NAT, and conversely.
    #[must_use]
    pub(crate) fn reverse_of(action: NatAction, endpoint: NatEndpoint) -> Self {
        match action {
            NatAction::SrcNat => Self::default().with_dst(endpoint),
            NatAction::DstNat => Self::default().with_src(endpoint),
        }
    }
}
