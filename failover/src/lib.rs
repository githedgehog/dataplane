// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Dataplane failover and scale-out

#![deny(clippy::all, clippy::pedantic)]

pub mod ids;
pub mod launch;
pub mod nf;
pub mod overlay;
pub mod raft;
pub mod setup;
