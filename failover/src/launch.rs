// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Dataplane failover and scale-out service launch

use crate::overlay::collector;
use crate::raft::{Transport, controller};

use crate::overlay::{FailoverConfigInput, OverlayState};

use lifecycle::CancellationToken;
use std::path::PathBuf;
use tokio::sync::watch;

/// Start the raft controller and the overlay collector.
pub async fn gateway_coordination(
    state: OverlayState,          // publish state from the raft election
    configs: FailoverConfigInput, // configuration
    raft_dir: Option<PathBuf>,    // path to store the election state
    transport: Transport,         // type of transport
    cancel: CancellationToken,    // cancels all
) {
    // channel to drive the raft controller (the collector will configure it)
    let (controller_in, config_in) = watch::channel(None);

    // create the raft controller (as a future) and get a receiver for its events
    let (controller, events) = controller(config_in, raft_dir, transport, cancel);

    let collector = collector(configs, controller_in, events, state);
    tokio::join!(controller, collector);
}
