// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Helpers to build flow pairs with NAT state, and to translate their packets

mod helpers;
mod packet;

pub(crate) use helpers::{HalfFlow, InstallError, NewFlow, install_pair, packet_flow_keys};
pub(crate) use packet::{NatPacketError, nat_packet};

use tracectl::trace_target;
trace_target!("nat-state", LevelFilter::INFO, &["nat", "pipeline"]);
