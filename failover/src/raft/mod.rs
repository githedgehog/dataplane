// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Gateway election controller
//!
//!
//! ```text
//!        controller   IN                                    (one per cluster)
//!        config  --------+                             +---------------+
//!                        |            +--------------->| raft instance |
//!                        |            |                +---------------+
//!                        |            |                +---------------+
//!                  +-----v------+     |        +------>| raft instance |
//!                  | controller +-----+        |       +---------------+
//!                  |            +--------------+       +---------------+
//!                  +-----+----+-+                      | raft instance |
//!               OUT      |    |                        +---------------+
//!              <---------+    |                        +---------------+
//!               ClusterEvent  +------+                 | raft instance |
//!               channel              |                 +---------------+
//!                                    |
//!                                +---+----+
//!                                | server |
//!                                +--------+
//!                          (inbound communications)
//! ```
//! Notes:
//!  1) the controller is the entity to manage Raft clusters, based on a controller config.
//!  2) For each cluster (group of gateways), a Raft instance is configured and started. The instance
//!     is built on top of openraft. Each instance listens for config changes and reports the state
//!     of the cluster back to the controller. Each cluster is identified by a `ClusterId`.
//!  3) Clusters are independent and independently managed.
//!  4) the controller config has all the configuration about what clusters are to be run and the
//!     addressing information of the local node. It embeds a network server to accept connections
//!     from cluster peers over which messages may be sent. The server also has a map of clusterid-to-
//!     instance objects to be able to dispatch messages to the right Raft instance.
//!  5) This module does not know about gateway groups. It just knows about "clusters". It is agnostic
//!     to the purpose of the clusters.
//!  6) Once clusters are configured, an event channel reports status changes for each of them; like
//!     which member is the leader and the role of the local node. Events also propagate gateway
//!     specific data for the leader like its vtep ip and rmac. These are the only purpose-specific
//!     data that this module produces in the form of cluster events (per cluster).

mod cluster;
mod control;
pub(crate) mod display;
mod model;
mod network;
mod reconcile;
mod store;
mod transport;

#[cfg(test)]
mod tests;

pub use control::{ClusterConfig, ConfigInput, ControllerConfig, Node, controller};
pub use model::{ClusterEvent, ClusterReport, LeadAdv};
pub use transport::Transport;

// main trace target for routing
use tracectl::trace_target;
trace_target!("raft", LevelFilter::DEBUG, &[]);
