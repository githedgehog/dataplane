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

#[cfg(test)]
mod tests;

use crate::ids::ClusterId;
use crate::raft::{ClusterEvent, ClusterReport, ControllerConfig};
use crate::setup::FailoverConfig;
pub use overlaymap::{GwIps, OverlayMap, OverlayMapEntry};
pub use peermap::PeeringId;

use concurrency::slot::Slot;
use concurrency::sync::Arc;

use crate::raft::display::or_dash;
use std::collections::BTreeMap;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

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

/// Where the collector gets the failover config from, as mgmt builds it from each gateway config
pub type FailoverConfigInput = watch::Receiver<Arc<FailoverConfig>>;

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

/// The state of the collector: what it publishes, and where it sends the controller its config
struct Collector {
    reports: Reports,        // internal copy
    map: OverlayMap,         // internal copy
    published: OverlayState, // published
    controller: watch::Sender<Option<Arc<ControllerConfig>>>,
}

impl Collector {
    /// Configure the controller from `config`, and map its peerings to their groups. The groups
    /// keep their leaders: the map is published with them.
    fn apply_config(&mut self, config: &FailoverConfig) {
        let ctl_config = config.controller.clone().map(Arc::new);

        // send config to raft controller, if it changed
        self.controller.send_if_modified(|current| {
            if *current == ctl_config {
                return false;
            }
            *current = ctl_config;
            true
        });

        // build the maps from the config and refresh them with the state we kept
        let mut map = OverlayMap::new(
            config.peerings.iter().cloned(),
            &config.masq,
            &config.gw_ips,
        );
        for report in self.reports.iter() {
            map.update(report);
        }

        // publish to data path
        self.published.map.store(Arc::new(map.clone()));
        self.map = map;
    }

    /// Update the state of a gateway group with an event from the controller
    fn apply_event(&mut self, event: ClusterEvent) {
        let report = match event {
            ClusterEvent::Report(report) => {
                self.reports
                    .0
                    .insert(report.clusterid.clone(), report.clone());
                report
            }
            ClusterEvent::Stopped(cluster) => {
                self.reports.0.remove(&cluster);
                ClusterReport::empty(cluster)
            }
        };
        if self.map.update(&report) {
            info!(
                "group {}: leader {} at {} ({:?} here, term {})",
                report.clusterid,
                or_dash(report.leader.as_ref()),
                or_dash(report.leader_vtep_ip),
                report.role,
                report.term
            );
            self.published.map.store(Arc::new(self.map.clone()));
        }
        self.published.reports.store(Arc::new(self.reports.clone()));
    }
}

/// Apply the failover configs from `config_in` and the events of the controller from `events` to
/// the overlay map in `state`, and configure the controller through `controller`. It ends with the
/// events, once the controller has stopped, or when mgmt goes away.
pub async fn collector(
    mut config_in: FailoverConfigInput,
    controller: watch::Sender<Option<Arc<ControllerConfig>>>,
    mut events: mpsc::UnboundedReceiver<ClusterEvent>,
    state: OverlayState,
) {
    let mut collector = Collector {
        reports: Reports::default(),
        map: OverlayMap::default(),
        published: state,
        controller,
    };
    let config = config_in.borrow_and_update().clone();
    collector.apply_config(&config);

    loop {
        tokio::select! {
            changed = config_in.changed() => {
                if changed.is_err() {
                    warn!("Channel from mgmt is gone!");
                    break; // mgmt is gone
                }
                let config = config_in.borrow_and_update().clone();
                collector.apply_config(&config);
            }
            event = events.recv() => {
                let Some(event) = event else {
                    warn!("Channel from raft controller was closed!");
                    break;
                };
                debug!("{event:?}");
                collector.apply_event(event);
            }
        }
    }
    info!("Overlay collector is no longer running");
}
