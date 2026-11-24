// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Use of the raft module to elect a leader per gateway group, for the overlay.
//!
//! The collector is the only writer of the overlay map. It gets from mgmt what the
//! failover services need from each gateway config: it gives the controller its clusters (one per
//! gateway group we are a member of) and maps the peerings to their groups. It gets the events of the controller: from them, it learns
//! the leader of each group. It publishes the map for the data path, and the last report of each
//! cluster for diagnostics.
//!
//! ```text
//!   mgmt --- FailoverConfigInput ---> +-----------+ --- ConfigInput ---> +------------+
//!                                     | collector |                      | controller |
//!                                     +-----------+ <-- ClusterEvent --- +------------+
//!                                        |      |
//!                                publish |      | publish
//!                                        |      |
//!                                        |      |-----> Slot<Reports> (diagnostics per group)
//!                                        v
//!                               Slot<OverlayMap>
//! ```
//!
//! The maps change only when the config changes or when the leader of a group changes.

mod display;
mod masq;
mod overlaymap;
mod peermap;

use crate::ids::ClusterId;
use crate::raft::ClusterReport;
pub use overlaymap::{GwIps, OverlayMap, OverlayMapEntry};
pub use peermap::PeeringId;

use concurrency::slot::Slot;
use concurrency::sync::Arc;

use std::collections::BTreeMap;

/// The last report of each cluster, for diagnostics
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reports(BTreeMap<ClusterId, ClusterReport>);

impl Reports {
    /// The last report of `cluster`, if it's running
    #[must_use]
    pub fn get(&self, cluster: &ClusterId) -> Option<&ClusterReport> {
        self.0.get(cluster)
    }

    /// The reports, by cluster
    pub fn iter(&self) -> impl Iterator<Item = &ClusterReport> {
        self.0.values()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The overlay map and the reports published to the data path
#[derive(Clone)]
pub struct OverlayState {
    reports: Arc<Slot<Reports>>, // published for diagnostics (CLI)
    map: Arc<Slot<OverlayMap>>,  // published to the data path (pipeline)
}

/// An overlay with no peerings and no reports yet
impl Default for OverlayState {
    fn default() -> Self {
        Self {
            reports: Arc::new(Slot::from_pointee(Reports::default())),
            map: Arc::new(Slot::from_pointee(OverlayMap::default())),
        }
    }
}

impl OverlayState {
    /// Share the overlay map (e.g. with data path)
    #[must_use]
    pub fn map(&self) -> Arc<Slot<OverlayMap>> {
        self.map.clone()
    }

    /// Share the reports
    #[must_use]
    pub fn reports(&self) -> Arc<Slot<Reports>> {
        self.reports.clone()
    }
}
