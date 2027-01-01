// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The raft instance of a cluster: starting it, and reporting who leads the cluster.

use crate::ids::ClusterId;
use crate::raft::model::{
    ClusterEvent, ClusterInstance, ClusterReport, InstanceConfig, LeadAdv, RaftNode, StartError,
    TypeConfig,
};
use crate::raft::network::{Heard, Network, Shared};
use crate::raft::reconcile;
use crate::raft::store::{LogStore, StateFile, StateMachine};
use crate::raft::transport::Transport;

use clock::Duration;
use concurrency::sync::Arc;
use openraft::async_runtime::WatchReceiver;
use openraft::{Config, ConfigError, RaftMetrics, ServerState, SnapshotPolicy};
use std::sync::Arc as StdArc; // nosemgrep: rust-no-direct-std-sync-import (openraft takes a std Arc)
use tokio::sync::{mpsc, watch};
use tokio::time::interval;

/// Timings of all instances, in milliseconds.
pub(crate) const HEARTBEAT_INTERVAL: u64 = 100;
pub(crate) const ELECTION_TIMEOUT_MIN: u64 = 500;
pub(crate) const ELECTION_TIMEOUT_MAX: u64 = 1000;

// Build a raft config for a raft instance. An instance is run per cluster.
fn raft_config(clusterid: &ClusterId) -> Result<StdArc<Config>, ConfigError> {
    let config = Config {
        cluster_name: clusterid.to_string(),
        heartbeat_interval: HEARTBEAT_INTERVAL,
        election_timeout_min: ELECTION_TIMEOUT_MIN,
        election_timeout_max: ELECTION_TIMEOUT_MAX,
        enable_pre_vote: Some(true), // a node that can't win doesn't raise its term
        enable_leader_restore: Some(false), // a restarted former leader goes through pre-vote too
        // a follower may come back with less log than we knew it had: if it keeps no state file
        // (or it was removed), it restarts with none
        allow_log_reversion: Some(true),
        // a leader without quorum goes quiet in turns: followers it still reaches stop being held
        // by its lease, and can elect another (the minimum: lease + election_timeout_max)
        quorum_loss_probe_interval: Some(2 * ELECTION_TIMEOUT_MAX),
        enable_elect: true,
        enable_heartbeat: true,
        enable_tick: true,
        // no snapshots: they would purge the log, and we'd have to keep them too. The log grows
        // only with elections and membership changes
        snapshot_policy: SnapshotPolicy::Never,
        ..Default::default()
    }
    .validate()?;
    Ok(StdArc::new(config))
}

/// Build the report of the cluster from the instance metrics, `heard`: the leader we last accepted
/// appends from, and `advertised`: what we advertise while we lead. The leader is raft's view, if
/// fresh, with what it advertises:
/// - We claim leadership while raft has us leader, even without quorum (stickiness): we stop only
///   on seeing a higher term.
/// - We name another leader only if we heard from it within `election_timeout_max`: a leader that
///   is gone, or that we can't hear from, is no longer reported.
fn get_leader_info(
    raft: &RaftNode,
    clusterid: ClusterId,
    metrics: &RaftMetrics<TypeConfig>,
    heard: Option<&Heard>,
    advertised: &LeadAdv, // needed in case we lead
) -> ClusterReport {
    let timeout = Duration::from_millis(raft.config().election_timeout_max);

    // the leader of the cluster and what it advertises. It may be us
    let leading = metrics.current_leader.as_ref().and_then(|leader| {
        if *leader == metrics.id {
            // we lead: a vote restored after a restart may name us without us leading
            (metrics.state == ServerState::Leader).then(|| (leader.clone(), advertised.clone()))
        } else {
            heard
                .filter(|h| h.leader == *leader && clock::elapsed(h.at) < timeout)
                .map(|h| (leader.clone(), h.advertised.clone()))
        }
    });
    let (leader, advertised) = leading.unzip();

    // list of voters if there is a leader, empty otherwise
    let followers = leader.as_ref().map_or_else(Vec::new, |leader| {
        metrics
            .membership_config
            .voter_ids()
            .filter(|v| v != leader)
            .collect()
    });

    // build report
    ClusterReport {
        clusterid,
        role: metrics.state,
        leader,
        leader_vtep_ip: advertised.as_ref().map(|a| a.vtep_ip),
        leader_rmac: advertised.as_ref().map(|a| a.rmac),
        term: metrics.current_term,
        followers,
        changed: clock::system_now(),
    }
}

/// Task that checks the status of an instance and publishes it if it changed
async fn publish(
    raft: RaftNode, // raft instance
    clusterid: ClusterId,
    shared: Arc<Shared>,
    config_in: watch::Receiver<Arc<InstanceConfig>>, // the config for this instance
    events_out: mpsc::UnboundedSender<ClusterEvent>, // where we send our report changes
) {
    let mut last: Option<ClusterReport> = None; // last report sent
    let mut tick = interval(Duration::from_millis(raft.config().heartbeat_interval));
    let mut metrics = raft.metrics();

    loop {
        // get the latest leadership information for this instance
        let mut new = get_leader_info(
            &raft,
            clusterid.clone(),
            &metrics.borrow_watched(),
            shared.heard().as_ref(),
            &config_in.borrow().advertised,
        );

        // send report if the instance status changed, stamped with when it did
        if let Some(last) = &last {
            new.changed = last.changed;
        }
        if last.as_ref() != Some(&new) {
            new.changed = clock::system_now();
            let _ = events_out.send(ClusterEvent::Report(new.clone()));
            last = Some(new);
        }

        tokio::select! {
            r = metrics.changed() => {
                if r.is_err() {
                    let _ = events_out.send(ClusterEvent::Stopped(clusterid));
                    return;
                }
            }
            _ = tick.tick() => {}
        }
    }
}

/// Start the raft instance for a cluster and let it follow the config until stopped.
/// To reach it, its peers need a server serving it and it uses `transport` to reach peers.
/// The status of the instance is reported in `events_out`.
/// The `state` file keeps the log (the vote and the membership) so that, if it restarts, the node
/// does not vote twice on the same term, and knows the members to elect a leader with.
///
/// # Errors
/// Fails if the state file can't be read, or if raft can't be started.
pub async fn start_instance(
    mut config_in: watch::Receiver<Arc<InstanceConfig>>,
    state: Option<StateFile>,
    transport: Transport,
    events_out: mpsc::UnboundedSender<ClusterEvent>,
) -> Result<ClusterInstance, StartError> {
    let initial = config_in.borrow_and_update().clone();
    let id = initial.localid.clone();
    let clusterid = initial.clusterid.clone();

    // recover the log from persisted folder
    let store = match state {
        Some(file) => LogStore::open(file).await.map_err(StartError::Storage)?,
        None => LogStore::default(),
    };

    // create network object required by open-raft
    let network = Network::new(id.clone(), clusterid.clone(), config_in.clone(), transport);

    // create open-raft instance
    let raft = RaftNode::build(
        id,
        raft_config(&clusterid)?,
        network,
        store,
        StateMachine::default(),
    )
    .await?;

    // start the open-raft instance
    raft.run();

    // data shared between this instance, the server and the publish task
    let shared = Arc::new(Shared::default());

    // spawn the publishing task to send reports
    let publisher = tokio::spawn(publish(
        raft.clone(),
        clusterid.clone(),
        shared.clone(),
        config_in.clone(),
        events_out,
    ));

    // initialize the cluster, then keep its membership in line with the config
    let reconciler = tokio::spawn(reconcile::reconciler(raft.clone(), config_in));

    // provide cluster instance: the instance holds the open-raft object and the tasks
    Ok(ClusterInstance {
        raft,
        shared,
        tasks: vec![publisher, reconciler],
    })
}
