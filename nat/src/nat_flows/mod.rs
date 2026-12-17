// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Helpers to build flow pairs with the state of a translating stage, and a trait for common
//! access to that state

mod helpers;
mod nat_state;

pub use helpers::{HalfFlow, InstallError, NewFlow, install_pair, packet_flow_keys};
pub use nat_state::NatData;

use tracectl::trace_target;
trace_target!("nat-state", LevelFilter::INFO, &["nat", "pipeline"]);
