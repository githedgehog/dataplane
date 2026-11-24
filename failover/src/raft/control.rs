// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The Raft controller

use crate::ids::{ClusterId, NodeId};
use crate::raft::cluster::start_instance;
use crate::raft::model::{
    ClusterEvent, ClusterInstance, InstanceConfig, LeadAdv, TypeConfig, sock_addr_raft,
};
use crate::raft::network::Server;
use crate::raft::store::StateFile;
use crate::raft::transport::Transport;
use clock::{Duration, Instant};
use concurrency::sync::Arc;
use lifecycle::CancellationToken;
use net::ip::UnicastIpAddr;
use openraft::async_runtime::WatchReceiver;
use openraft::{RaftMetrics, ServerState};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::sync::{mpsc, watch};
use tokio::time::interval;
use tracing::{info, warn};

/// How often we check on the clusters we are leaving
const DEPARTING_CHECK: Duration = Duration::from_millis(250);
/// How long we stay in a cluster once its membership excludes us, for the leader to get our ack
const DEPARTING_GRACE: Duration = Duration::from_secs(1);
/// How long we stay at most in a cluster we leave, e.g. if no member remains to remove us
const DEPARTING_TIMEOUT: Duration = Duration::from_secs(30);

/// A node of our clusters
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub id: NodeId,            // Unique id of the node
    pub ipaddr: UnicastIpAddr, // address where the node serves raft
}
impl Node {
    #[must_use]
    pub fn new(id: NodeId, ipaddr: UnicastIpAddr) -> Self {
        Self { id, ipaddr }
    }
}

/// A cluster we take part in: by definition, we are one of its members
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterConfig {
    pub members: BTreeMap<NodeId, UnicastIpAddr>, // where each serves raft, us included
}

/// The controller configuration: who we are, and the clusters we take part in.
/// Validation ensures that we're a member in each of the clusters, at our address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerConfig {
    pub local: Node,
    pub advertised: LeadAdv,
    pub clusters: BTreeMap<ClusterId, ClusterConfig>,
}

impl ControllerConfig {
    /// Create a config with our id and advertise data, without any cluster
    #[must_use]
    pub fn new(local: Node, advertised: LeadAdv) -> Self {
        Self {
            local,
            clusters: BTreeMap::new(),
            advertised,
        }
    }
    /// Add the configuration for a cluster to the controller config.
    pub fn add_cluster(&mut self, id: ClusterId, cluster: ClusterConfig) {
        self.clusters.insert(id, cluster);
    }

    /// The config of the instance of `cluster`, whose id is `id`
    #[must_use]
    fn instance_config(&self, id: &ClusterId, cluster: &ClusterConfig) -> InstanceConfig {
        let members = cluster
            .members
            .iter()
            .map(|(id, ipaddr)| (id.clone(), sock_addr_raft(*ipaddr)))
            .collect();

        InstanceConfig::new(
            id.clone(),
            self.local.id.clone(),
            members,
            self.advertised.clone(),
        )
    }
}

/// The state of the controller (owned by its task)
struct Controller {
    server: Option<Server>, // serves all our clusters at our address, once we know it
    clusters: BTreeMap<ClusterId, Cluster>, // one per cluster in the config
    raft_dir: Option<PathBuf>, // the directory where clusters keep their state, if any
    transport: Transport,   // how our clusters talk to their peers
    cancel: CancellationToken, // stops it
    events: mpsc::UnboundedSender<ClusterEvent>, // where our clusters send their events
}

/// A cluster that the controller runs and a sender to update its config
struct Cluster {
    instance: ClusterInstance,
    config: watch::Sender<Arc<InstanceConfig>>, // feeds its instance
    departing: Option<Departing>,               // set if we are leaving the cluster
}

/// We may be leading a cluster that we leave on a config change.
/// A cluster we are leaving: since when, and since when its membership excludes us
struct Departing {
    since: Instant,                  // when we started leaving the cluster
    excluded_since: Option<Instant>, // when the latest membership stopped listing us, if it does
    handovers: usize,                // how many times we handed over our leadership
}
impl Departing {
    #[must_use]
    fn new() -> Self {
        Self {
            since: clock::now(),
            excluded_since: None,
            handovers: 0,
        }
    }
}

/// The type used by the controller to receive configurations
pub type ConfigInput = watch::Receiver<Option<Arc<ControllerConfig>>>;

/// The controller, to be spawned, and the receiver of its cluster events. The controller:
///   1) listens for new configs
///   2) runs until `cancel` is cancelled, and then stops all its clusters before returning
///   3) gets a path (`raft_dir`) for the local instances to store their state (vote and membership),
///      so that they don't vote twice after a restart, and still know their members.
///   4) runs all its clusters over `transport`
pub fn controller(
    config_in: ConfigInput,
    raft_dir: Option<PathBuf>,
    transport: Transport,
    cancel: CancellationToken,
) -> (
    impl Future<Output = ()> + Send + 'static,
    mpsc::UnboundedReceiver<ClusterEvent>,
) {
    // unbounded: an instance must never wait to send its last event, as `stop` waits for it
    let (events, received) = mpsc::unbounded_channel();
    let controller = Controller::new(raft_dir, transport, events, cancel);
    (controller.run(config_in), received)
}

impl Controller {
    #[must_use]
    fn new(
        raft_dir: Option<PathBuf>,
        transport: Transport,
        events: mpsc::UnboundedSender<ClusterEvent>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            server: None,
            clusters: BTreeMap::new(),
            raft_dir,
            transport,
            cancel,
            events,
        }
    }

    /// Start the server at the given address if none was running, or migrate the current server
    /// to that address.
    fn start_server(&mut self, addr: SocketAddr) -> std::io::Result<()> {
        if let Some(server) = &self.server {
            server.rebind(addr)
        } else {
            self.server = Some(Server::start(self.transport.clone(), addr, &self.cancel)?);
            Ok(())
        }
    }

    /// Run the raft controller, which applies the provided configs.
    /// When cancelled, all instances and the server are stopped.
    async fn run(mut self, mut config_in: ConfigInput) {
        let mut check = interval(DEPARTING_CHECK);
        let config = config_in.borrow_and_update().clone();
        self.apply(config).await;
        loop {
            let departing = self.clusters.values().any(|c| c.departing.is_some());
            tokio::select! {
                () = self.cancel.cancelled() => break,
                r = config_in.changed() => {
                    if r.is_err() {
                        // the source is gone: keep running what we have, until stopped
                        self.cancel.cancelled().await;
                        break;
                    }
                    let config = config_in.borrow_and_update().clone();
                    self.apply(config).await;
                }
                _ = check.tick(), if departing => self.check_departing().await,
            }
        }
        self.stop_all().await;
    }

    async fn apply(&mut self, config: Option<Arc<ControllerConfig>>) {
        match config {
            Some(config) => self.apply_config(config).await,
            None => self.stop_all().await, // no clusters
        }
    }

    /// Apply the given configuration in `config`
    async fn apply_config(&mut self, config: Arc<ControllerConfig>) {
        // Start server if it was not running at the given address.
        // If it was running and the address changed, rebind it. Instances will keep running.
        let addr = sock_addr_raft(config.local.ipaddr);
        if let Err(e) = self.start_server(addr) {
            warn!("could not serve at {addr}: {e}"); // retried at the next config
            if self.server.is_none() {
                return;
            }
        }

        // depart the clusters that were removed from the config
        for (id, cluster) in &mut self.clusters {
            if !config.clusters.contains_key(id) && cluster.departing.is_none() {
                // new config does not include cluster
                cluster.depart(id);
            }
        }

        // update the desired clusters and start them if not there yet
        for (id, cluster) in &config.clusters {
            // build the config for an instance, from the latest config
            let instance_config = Arc::new(config.instance_config(id, cluster));

            // if we were running an instance already, update it. Else, start it
            if let Some(running) = self.clusters.get_mut(id) {
                if running.departing.take().is_some() {
                    running.instance.raft.runtime_config().elect(true); // we're back
                }
                running.config.send_if_modified(|c| {
                    let changed = **c != *instance_config;
                    *c = instance_config;
                    changed
                });
            } else {
                self.start_cluster(id, instance_config).await;
            }
        }
    }

    // start a cluster with the given `id` and `config`
    async fn start_cluster(&mut self, id: &ClusterId, config: Arc<InstanceConfig>) {
        let Some(server) = &self.server else {
            return;
        };
        // channel to send new configs to the instance
        let (tx, rx) = watch::channel(config);

        // state file for that instance/cluster
        let state = self.raft_dir.as_deref().map(|dir| StateFile::new(dir, id));

        match start_instance(rx, state, self.transport.clone(), self.events.clone()).await {
            Ok(instance) => {
                info!("started cluster {id}");
                // register instance in server
                server.register(id.clone(), instance.raft.clone(), instance.shared.clone());
                let cluster = Cluster {
                    instance,
                    config: tx,
                    departing: None,
                };
                self.clusters.insert(id.clone(), cluster);
            }
            Err(e) => warn!("could not start cluster {id}: {e}"), // retried at the next config
        }
    }

    /// Check on the clusters we are leaving: hand over their leadership, and stop them once they
    /// can do without us
    async fn check_departing(&mut self) {
        let mut done = Vec::new();
        for (id, cluster) in &mut self.clusters {
            if cluster.check_departing(id).await {
                done.push(id.clone());
            }
        }
        // stop the clusters we successfully departed from
        for id in done {
            self.stop_cluster(&id).await;
        }
    }

    // stop the cluster with the given id
    async fn stop_cluster(&mut self, id: &ClusterId) {
        if let Some(cluster) = self.clusters.remove(id) {
            info!("Stopping cluster {id}..");
            // hand over our leadership, if any: else the others wait for our lease to end to elect
            // another. We are still served, for the new leader to tell us.
            if cluster.instance.hand_over().await {
                cluster.instance.wait_not_leading().await;
            }
            if let Some(server) = &self.server {
                server.unregister(id);
            }
            cluster.instance.stop().await;
        }
    }

    // stop all clusters
    async fn stop_all(&mut self) {
        info!("Stopping all clusters ...");
        let all: Vec<ClusterId> = self.clusters.keys().cloned().collect();
        for id in all {
            self.stop_cluster(&id).await;
        }
    }
}

/// Leaving a cluster: we can't just stop. The remaining members may need us, as a majority of the
/// old membership, to remove us from it or to elect a leader: e.g. B, left alone in {A, B} if A
/// stopped. So we stay until the membership excludes us, handing over the leadership if we lead.
/// We don't know the new members: the leader of those that remain changes the membership.
impl Cluster {
    fn depart(&mut self, id: &ClusterId) {
        info!("Leaving cluster {id}..");

        // set departing mode
        self.departing = Some(Departing::new());

        // we don't campaign: we lead only if handed the leadership
        self.instance.raft.runtime_config().elect(false);

        // tell our instance to no longer change membership by sending config with leaving = true
        self.config.send_modify(|config| {
            let mut leaving = (**config).clone();
            leaving.leaving = true;
            *config = Arc::new(leaving);
        });
    }

    /// Hand over the leadership if we lead, and tell if we are done
    async fn check_departing(&mut self, id: &ClusterId) -> bool {
        // do nothing if the cluster is not being departed
        let Some(departing) = &mut self.departing else {
            return false;
        };
        // if we departed, report done after timeout no matter what
        if clock::elapsed(departing.since) >= DEPARTING_TIMEOUT {
            warn!("Timed out leaving cluster {id}. Will leave it.");
            return true;
        }
        let local = self.config.borrow().localid.clone();
        let m: RaftMetrics<TypeConfig> = self.instance.raft.metrics().borrow_watched().clone();

        // we're needed in any config we're in with others: we don't know if they're leaving too,
        // and the change that removes us needs a majority of its old voters
        let joint = m.membership_config.get_joint_config();
        let needed = joint
            .iter()
            .any(|voters| voters.contains(&local) && voters.len() > 1);

        if !needed {
            return true;
        }

        // excluded from the (latest) membership: done, once the leader had time to get our ack
        let latest = joint.last();
        if latest.is_some_and(|voters| !voters.contains(&local)) {
            let excluded_since = *departing.excluded_since.get_or_insert_with(clock::now);
            return clock::elapsed(excluded_since) >= DEPARTING_GRACE;
        }
        departing.excluded_since = None;

        // If we were leader, hand over the leadership, for a remaining member to change the membership.
        // We don't know which nodes will remain: we try each other voter in turn, else gws leaving could
        // hand it back and forth
        if m.state == ServerState::Leader {
            let others: Vec<_> = m
                .membership_config
                .voter_ids()
                .filter(|v| *v != local)
                .collect();

            if !others.is_empty() {
                let to = others[departing.handovers % others.len()].clone();
                departing.handovers += 1;
                self.instance.hand_over_to(to).await;
            }
        }
        false
    }
}
