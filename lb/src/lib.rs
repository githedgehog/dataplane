// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

#![deny(
    unsafe_code,
    missing_docs,
    clippy::all,
    clippy::pedantic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]
#![deny(rustdoc::all)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

//! The load balancer: spreads the TCP connections to its listeners across their backends.
//!
//! Packets reach it with a load balancer as destination VPC. It picks a backend for each new
//! connection, round robin, and translates the packets of the connection both ways: to the backend,
//! and back to the address the client reached.

mod flow_state;
mod flows;
mod nf;
mod table;
#[cfg(test)]
mod tests;

pub use flow_state::{LbDirection, LbState};
pub use nf::LoadBalancer;
pub use table::{
    DuplicateListener, LbBackend, LbListener, LbTable, LbTableReader, LbTableReaderFactory,
    LbTableWriter, ListenerKey,
};

use tracectl::trace_target;
trace_target!("load-balancer", LevelFilter::INFO, &["pipeline"]);
