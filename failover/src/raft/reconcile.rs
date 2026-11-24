// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Keeps the cluster membership (in the raft log) in line with the configured one.
//!
//! Every node initializes the cluster with its first config: any majority of nodes that come up
//! can then form it. This requires that they all start with the same members.
//! From then on, only the leader acts: it changes the membership when it differs from the config.

use crate::ids::NodeId;
use crate::raft::model::{InstanceConfig, Members, RaftNode, TypeConfig};
use clock::Duration;
use concurrency::sync::Arc;
use openraft::ChangeMembers;
use openraft::RaftMetrics;
use openraft::async_runtime::WatchReceiver;
use openraft::error::{InitializeError, RaftError};
use std::collections::BTreeSet;
use tokio::sync::watch;
use tokio::time::sleep;
use tracing::{debug, info, warn};

/// How long to wait before retrying a failed membership change
const RETRY_INTERVAL: Duration = Duration::from_secs(1);
/// How long to wait for a membership change to commit. Without a quorum it never does: we must
/// not stop following the config meanwhile
const CHANGE_TIMEOUT: Duration = Duration::from_secs(5);

/// Whether the membership in `m` differs from `desired`: all nodes must be voters, with the
/// desired addresses, and there must be no other node.
fn differs(m: &RaftMetrics<TypeConfig>, desired: &Members) -> bool {
    let membership = &m.membership_config;
    let voters: BTreeSet<_> = membership.voter_ids().collect();
    let nodes: Members = membership
        .nodes()
        .map(|(id, addr)| (id.clone(), *addr))
        .collect();
    nodes != *desired || !voters.iter().eq(desired.keys())
}

/// Make the membership match the config, if we are the leader. Returns false if that failed.
async fn do_reconcile(raft: &RaftNode, config: &InstanceConfig) -> bool {
    let cluster = &config.clusterid;
    let desired = config.members();
    if config.leaving {
        return true; // the members that remain change the membership
    }
    let m = raft.metrics().borrow_watched().clone();

    // if we're not the leader or the config does not change, we're done
    if m.current_leader.as_ref() != Some(&config.localid) || !differs(&m, &desired) {
        return true;
    }

    let members: Vec<_> = desired.keys().map(NodeId::as_str).collect();
    let members = members.join(" ");
    info!("changing membership of cluster {cluster} to: {members}");

    let voters = desired.keys().cloned().collect();
    let change = ChangeMembers::Batch(vec![
        ChangeMembers::SetNodes(desired),
        ChangeMembers::ReplaceAllVoters(voters),
    ]);
    // We lead: propose cluster config change
    match tokio::time::timeout(CHANGE_TIMEOUT, raft.change_membership(change, false)).await {
        Ok(Ok(_)) => true,
        Ok(Err(e)) => {
            warn!("membership change of cluster {cluster} failed: {e}");
            false
        }
        Err(_) => {
            warn!("membership change of cluster {cluster} did not commit: is there a quorum?");
            false
        }
    }
}

async fn initialize(raft: &RaftNode, config: &InstanceConfig) {
    let cluster = &config.clusterid;
    match raft.initialize(config.members()).await {
        Ok(()) => info!("initialized cluster {cluster}"),
        Err(RaftError::APIError(InitializeError::NotAllowed(_))) => {
            debug!("cluster {cluster} already initialized");
        }
        Err(e) => warn!("could not initialize cluster {cluster}: {e}"),
    }
}

/// Run until raft is shut down, reacting to config and raft changes
pub(crate) async fn reconciler(raft: RaftNode, mut config: watch::Receiver<Arc<InstanceConfig>>) {
    let mut current = config.borrow_and_update().clone();

    // initialize the cluster
    initialize(&raft, &current).await;

    let mut metrics = raft.metrics();
    loop {
        let retry = !do_reconcile(&raft, &current).await;
        tokio::select! {
            r = config.changed() => {
                if r.is_err() {
                    return;
                }
                current = config.borrow_and_update().clone();
            }
            r = metrics.changed() => {
                if r.is_err() {
                    return; // raft is shut down
                }
            }
            () = sleep(RETRY_INTERVAL), if retry => {}
        }
    }
}
