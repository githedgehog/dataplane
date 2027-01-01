// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Tests of the election.
//!
//! Node `i` is "node-i". It serves raft at 127.0.<net>.<host> (all of 127/8 is local on Linux),
//! by default with host `i`, and advertises 10.0.<net>.i and 02:00:00:00:<net>:i. Each test uses its
//! own `net`, so that tests can run in parallel.

use crate::ids::{ClusterId, NodeId};
use crate::raft::model::{ClusterEvent, ClusterReport, InstanceConfig, LeadAdv, Members};
use crate::raft::model::{TypeConfig, sock_addr_raft};
use crate::raft::network::Network;
use crate::raft::transport::Transport;
use concurrency::slot::Slot;
use concurrency::sync::Arc;
use config::external::names::{GatewayName, GroupName};
use net::eth::mac::{Mac, SourceMac};
use net::ip::UnicastIpAddr;
use openraft::alias::VoteOf;
use openraft::network::RPCOption;
use openraft::raft::VoteRequest;
use openraft::{RaftNetworkFactory, RaftNetworkV2};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

const TIMEOUT: Duration = Duration::from_secs(10);
/// The longest election timeout: also the leader lease, and how long followers trust a leader
const ELECTION_TIMEOUT: Duration = Duration::from_millis(super::cluster::ELECTION_TIMEOUT_MAX);

fn nid(i: u8) -> NodeId {
    NodeId::from(&GatewayName::new(&format!("node-{i}")).unwrap())
}

fn cid(name: &str) -> ClusterId {
    ClusterId::from(&GroupName::new(name).unwrap())
}

fn ip(net: u8, host: u8) -> UnicastIpAddr {
    UnicastIpAddr::try_from(IpAddr::V4(Ipv4Addr::new(127, 0, net, host))).unwrap()
}

fn raft_addr(net: u8, host: u8) -> SocketAddr {
    sock_addr_raft(ip(net, host))
}

/// What node `i` advertises
fn advertised(net: u8, i: u8) -> LeadAdv {
    LeadAdv {
        vtep_ip: UnicastIpAddr::try_from(IpAddr::V4(Ipv4Addr::new(10, 0, net, i))).unwrap(),
        rmac: SourceMac::new(Mac([0x02, 0, 0, 0, net, i])).unwrap(),
    }
}

/// Nodes `ids`, at their default addresses
fn members(net: u8, ids: &[u8]) -> Members {
    ids.iter().map(|&i| (nid(i), raft_addr(net, i))).collect()
}

/// Whether `f` holds within `timeout`. Nothing notifies us: we check every 10 ms.
async fn eventually(timeout: Duration, f: impl Fn() -> bool) -> bool {
    let check = async {
        while !f() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(timeout, check).await.is_ok()
}

/// What a user of the events of the election saw: the last report of each running cluster, and
/// the clusters that stopped, in order
#[derive(Clone, Default)]
struct Seen {
    reports: BTreeMap<ClusterId, ClusterReport>,
    stopped: Vec<ClusterId>,
}

/// Keep what `events` show in `seen`, until they end, as a user of the events would
async fn collect(mut events: mpsc::UnboundedReceiver<ClusterEvent>, seen: Arc<Slot<Seen>>) {
    let mut current = Seen::default();
    while let Some(event) = events.recv().await {
        match event {
            ClusterEvent::Report(report) => {
                current.reports.insert(report.clusterid.clone(), report);
            }
            ClusterEvent::Stopped(cluster) => {
                current.reports.remove(&cluster);
                current.stopped.push(cluster);
            }
        }
        seen.store(Arc::new(current.clone()));
    }
}

/// Ask the server at `addr`, on behalf of `from`, for `to`'s vote in `term` of `cluster`.
/// Returns whether it was granted, or why there was no answer.
async fn request_vote(
    addr: SocketAddr,
    cluster: &str,
    from: NodeId,
    to: NodeId,
    term: u64,
) -> Result<bool, String> {
    let members = BTreeMap::from([(to.clone(), addr)]);
    let config = InstanceConfig::new(cid(cluster), from.clone(), members, advertised(0, 0));
    let (_config_in, config) = watch::channel(Arc::new(config));
    let mut client = Network::new(from.clone(), cid(cluster), config, Transport::Tcp)
        .new_client(to, &addr)
        .await;
    let request = VoteRequest::new(VoteOf::<TypeConfig>::new(term, from), None);
    client
        .vote(request, RPCOption::new(Duration::from_secs(1)))
        .await
        .map(|response| response.vote_granted)
        .map_err(|e| e.to_string())
}

mod store {
    use super::{cid, nid};
    use crate::raft::model::TypeConfig;
    use crate::raft::store::{LogStore, StateFile};
    use openraft::alias::VoteOf;
    use openraft::storage::{RaftLogReader, RaftLogStorage};
    use std::fs;

    #[tokio::test]
    async fn vote_survives_reopening() {
        let dir = std::env::temp_dir().join(format!("raft-vote-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = || StateFile::new(&dir, &cid("g"));

        let mut store = LogStore::open(file()).await.unwrap();
        assert_eq!(store.read_vote().await.unwrap(), None);
        let vote = VoteOf::<TypeConfig>::new_committed(3, nid(1));
        store.save_vote(&vote).await.unwrap();

        let mut store = LogStore::open(file()).await.unwrap();
        assert_eq!(store.read_vote().await.unwrap(), Some(vote));

        // a corrupt file is refused: we can't tell what we voted
        fs::write(dir.join("67.raft"), b"garbage").unwrap(); // "g" is 0x67
        let Err(e) = LogStore::open(file()).await else {
            panic!("opened a store with a corrupt state file");
        };
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);

        fs::remove_dir_all(dir).unwrap();
    }
}

mod transport {
    use super::raft_addr;
    use crate::raft::transport::{KEEPALIVE_IDLE, Transport};
    use nix::sys::socket::{getsockopt, sockopt};

    #[tokio::test]
    async fn connections_are_kept_alive() {
        let addr = raft_addr(31, 1);
        let listener = Transport::Tcp.listen(addr).unwrap();
        let (ours, theirs) = tokio::join!(Transport::Tcp.connect(addr, None), listener.accept());

        // both ends probe their peer while idle: one that is gone is noticed
        for conn in [ours.unwrap(), theirs.unwrap()] {
            assert!(getsockopt(&conn.stream, sockopt::KeepAlive).unwrap());
            assert_eq!(
                getsockopt(&conn.stream, sockopt::TcpKeepIdle).unwrap(),
                KEEPALIVE_IDLE
            );
        }
    }
}

/// Instances of clusters, as the controller runs them: a server per node, an instance per cluster
mod cluster {
    use super::{
        ELECTION_TIMEOUT, Seen, TIMEOUT, advertised, cid, collect, eventually, ip, members, nid,
        raft_addr, request_vote,
    };
    use crate::ids::NodeId;
    use crate::raft::cluster::start_instance;
    use crate::raft::model::TypeConfig;
    use crate::raft::model::{
        ClusterEvent, ClusterInstance, ClusterReport, InstanceConfig, LeadAdv, Members, RaftNode,
    };
    use crate::raft::network::Network;
    use crate::raft::network::Server;
    use crate::raft::store::StateFile;
    use crate::raft::transport::Transport;
    use concurrency::slot::Slot;
    use concurrency::sync::Arc;
    use concurrency::sync::Mutex;
    use net::ip::UnicastIpAddr;
    use openraft::alias::VoteOf;
    use openraft::async_runtime::WatchReceiver;
    use openraft::network::RPCOption;
    use openraft::raft::VoteRequest;
    use openraft::{ChangeMembers, RaftNetworkFactory, RaftNetworkV2, ServerState};
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::IpAddr;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::time::Duration;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{mpsc, watch};
    use tokio_util::sync::CancellationToken;

    /// The instance of a cluster on a node, and its config
    struct Running {
        instance: ClusterInstance,
        config: watch::Sender<Arc<InstanceConfig>>,
    }

    /// A node: its server, its instances, and what their events show
    struct Node {
        net: u8,
        local: u8,
        id: NodeId,
        server: Server,
        cancel: CancellationToken,
        clusters: BTreeMap<String, Running>,
        raft_dir: Option<PathBuf>, // where its instances keep their state, if anywhere
        events: mpsc::UnboundedSender<ClusterEvent>,
        seen: Arc<Slot<Seen>>,
    }

    impl Node {
        fn spawn(net: u8, local: u8) -> Self {
            let cancel = CancellationToken::new();
            let server = Server::start(Transport::Tcp, raft_addr(net, local), &cancel).unwrap();
            let (events, received) = mpsc::unbounded_channel();
            let seen = Arc::new(Slot::from_pointee(Seen::default()));
            tokio::spawn(collect(received, seen.clone()));
            Node {
                net,
                local,
                id: nid(local),
                server,
                cancel,
                clusters: BTreeMap::new(),
                raft_dir: None,
                events,
                seen,
            }
        }

        fn config(&self, cluster: &str, members: Members) -> Arc<InstanceConfig> {
            let advertised = advertised(self.net, self.local);
            let config = InstanceConfig::new(cid(cluster), self.id.clone(), members, advertised);
            Arc::new(config)
        }

        /// Start our instance of `cluster`, with `ids` as members, as the controller does
        async fn join(&mut self, cluster: &str, ids: &[u8]) {
            let (config, config_in) = watch::channel(self.config(cluster, members(self.net, ids)));
            let state = self
                .raft_dir
                .as_deref()
                .map(|dir| StateFile::new(dir, &cid(cluster)));
            let instance = start_instance(config_in, state, Transport::Tcp, self.events.clone())
                .await
                .unwrap();
            let raft = instance.raft.clone();
            self.server
                .register(cid(cluster), raft, instance.shared.clone());
            let running = Running { instance, config };
            self.clusters.insert(cluster.to_string(), running);
        }

        /// Stop our instance of `cluster`, as the controller does
        async fn leave(&mut self, cluster: &str) {
            let running = self.clusters.remove(cluster).unwrap();
            self.server.unregister(&cid(cluster));
            running.instance.stop().await;
        }

        /// Refuse all the requests to `cluster`, as if cut off, or serve them again
        fn cut(&self, cluster: &str, cut: bool) {
            if cut {
                self.server.unregister(&cid(cluster));
            } else {
                let instance = &self.clusters[cluster].instance;
                let (raft, shared) = (instance.raft.clone(), instance.shared.clone());
                self.server.register(cid(cluster), raft, shared);
            }
        }

        /// Give our instance of `cluster` a new config
        fn configure(&self, cluster: &str, config: Arc<InstanceConfig>) {
            self.clusters[cluster].config.send_replace(config);
        }

        /// Advertise `advertised` in `cluster`, as a new config says
        fn advertise(&self, cluster: &str, advertised: LeadAdv) {
            let mut config = (*self.clusters[cluster].config.borrow().clone()).clone();
            config.advertised = advertised;
            self.configure(cluster, Arc::new(config));
        }

        fn raft(&self, cluster: &str) -> &RaftNode {
            &self.clusters[cluster].instance.raft
        }

        /// Our last report of `cluster`
        fn report(&self, cluster: &str) -> ClusterReport {
            self.seen.load().reports[&cid(cluster)].clone()
        }

        /// Wait until our report of `cluster` satisfies `f`
        async fn wait_report(&self, cluster: &str, f: impl Fn(&ClusterReport) -> bool) {
            let cluster = cid(cluster);
            let satisfied = || self.seen.load().reports.get(&cluster).is_some_and(&f);
            assert!(
                eventually(TIMEOUT, satisfied).await,
                "{}: {cluster}",
                self.id
            );
        }

        async fn stop(mut self) {
            let clusters: Vec<String> = self.clusters.keys().cloned().collect();
            for cluster in clusters {
                self.leave(&cluster).await;
            }
            self.cancel.cancel();
        }
    }

    /// Listen at `addr` and pass what we receive on to `to`, and its answers back, except to
    /// `lossy`: those are lost. Returns where the connections came from, as they come.
    async fn proxy(
        addr: SocketAddr,
        to: SocketAddr,
        lossy: Option<UnicastIpAddr>,
    ) -> Arc<Mutex<Vec<IpAddr>>> {
        let listener = eventually_bind(addr).await;
        let sources = Arc::new(Mutex::new(Vec::new()));
        let seen = sources.clone();
        tokio::spawn(async move {
            while let Ok((mut from, peer)) = listener.accept().await {
                seen.lock().push(peer.ip());
                tokio::spawn(async move {
                    let Ok(mut server) = TcpStream::connect(to).await else {
                        return;
                    };
                    if lossy.is_none_or(|ip| peer.ip() != ip.inner()) {
                        let _ = tokio::io::copy_bidirectional(&mut from, &mut server).await;
                        return;
                    }
                    let ((mut from, _keep_open), (mut answers, mut to)) =
                        (from.into_split(), server.into_split());
                    let mut lost = tokio::io::sink();
                    let _ = tokio::join!(
                        tokio::io::copy(&mut from, &mut to),
                        tokio::io::copy(&mut answers, &mut lost)
                    );
                });
            }
        });
        sources
    }

    /// Listen at `addr`, once whoever listened there has stopped
    async fn eventually_bind(addr: SocketAddr) -> TcpListener {
        for _ in 0..100 {
            if let Ok(listener) = TcpListener::bind(addr).await {
                return listener;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("can't listen at {addr}");
    }

    /// Spawn nodes 1..=`n`, each a member of the `clusters` that list it
    async fn spawn_all(net: u8, n: u8, clusters: &[(&str, &[u8])]) -> Vec<Node> {
        let mut nodes = Vec::new();
        for i in 1..=n {
            let mut node = Node::spawn(net, i);
            for (cluster, ids) in clusters {
                if ids.contains(&i) {
                    node.join(cluster, ids).await;
                }
            }
            nodes.push(node);
        }
        nodes
    }

    async fn stop_all(nodes: Vec<Node>) {
        for node in nodes {
            node.stop().await;
        }
    }

    /// The node with id `id`
    fn node<'a>(nodes: &'a [Node], id: &NodeId) -> &'a Node {
        nodes.iter().find(|n| n.id == *id).unwrap()
    }

    /// A node other than `id`
    fn other<'a>(nodes: &'a [Node], id: &NodeId) -> &'a Node {
        nodes.iter().find(|n| n.id != *id).unwrap()
    }

    /// Remove the node with id `id` from `nodes`
    fn take(nodes: &mut Vec<Node>, id: &NodeId) -> Node {
        let i = nodes.iter().position(|n| n.id == *id).unwrap();
        nodes.remove(i)
    }

    /// The nodes that run `cluster`
    fn running<'a>(nodes: &'a [Node], cluster: &str) -> Vec<&'a Node> {
        nodes
            .iter()
            .filter(|n| n.clusters.contains_key(cluster))
            .collect()
    }

    /// Wait until the nodes running `cluster` agree in raft on a leader other than `not`, and have
    /// applied its log (the leader is known from the vote, before its log is replicated)
    async fn raft_leader(nodes: &[Node], cluster: &str, not: Option<&NodeId>) -> NodeId {
        let nodes = running(nodes, cluster);
        let first = nodes[0]
            .raft(cluster)
            .wait(Some(TIMEOUT))
            .metrics(
                |m| m.current_leader.is_some() && m.current_leader.as_ref() != not,
                "leader elected",
            )
            .await
            .unwrap();
        let leader = first.current_leader.unwrap();
        for node in nodes {
            node.raft(cluster)
                .wait(Some(TIMEOUT))
                .metrics(
                    |m| {
                        m.current_leader.as_ref() == Some(&leader)
                            && m.last_applied
                                .as_ref()
                                .is_some_and(|l| l.leader_id.term == m.current_term)
                    },
                    "leader agreed and its log applied",
                )
                .await
                .unwrap();
        }
        leader
    }

    /// Wait until all `nodes` report that `leader` leads `cluster`
    async fn wait_reported_leader(nodes: &[&Node], cluster: &str, leader: &NodeId) {
        for node in nodes {
            node.wait_report(cluster, |r| r.leader.as_ref() == Some(leader))
                .await;
        }
    }

    /// Wait until `cluster` has a leader other than `not`, that all its nodes report
    async fn elected(nodes: &[Node], cluster: &str, not: Option<&NodeId>) -> NodeId {
        let leader = raft_leader(nodes, cluster, not).await;
        wait_reported_leader(&running(nodes, cluster), cluster, &leader).await;
        leader
    }

    /// Wait until the nodes running `cluster` have the voters `ids`
    async fn wait_voters(nodes: &[Node], cluster: &str, ids: &[u8]) {
        let expected: BTreeSet<NodeId> = ids.iter().map(|&i| nid(i)).collect();
        for node in running(nodes, cluster) {
            node.raft(cluster)
                .wait(Some(TIMEOUT))
                .metrics(
                    |m| m.membership_config.voter_ids().collect::<BTreeSet<_>>() == expected,
                    "voters",
                )
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn dead_leader_is_replaced() {
        let mut nodes = spawn_all(1, 3, &[("g", &[1, 2, 3])]).await;
        let leader = elected(&nodes, "g", None).await;

        // heartbeats keep renewing the lease: the leader keeps claiming leadership
        let leading = node(&nodes, &leader);
        let lost = || leading.report("g").leader.as_ref() != Some(&leader);
        assert!(!eventually(2 * ELECTION_TIMEOUT, lost).await);

        // the leader dies, with its instance and its report: the others (a quorum) elect another
        let dead = take(&mut nodes, &leader);
        let seen = dead.seen.clone();
        dead.stop().await;
        assert!(eventually(TIMEOUT, || seen.load().stopped == [cid("g")]).await);
        elected(&nodes, "g", Some(&leader)).await;

        stop_all(nodes).await;
    }

    #[tokio::test]
    async fn all_report_what_the_leader_advertises() {
        let net = 14;
        let nodes = spawn_all(net, 3, &[("g", &[1, 2, 3])]).await;
        let leader = elected(&nodes, "g", None).await;

        // what the leader advertises, not where it serves raft
        let expected = advertised(net, node(&nodes, &leader).local);
        for node in &nodes {
            let report = node.report("g");
            assert_eq!(report.leader_vtep_ip, Some(expected.vtep_ip));
            assert_eq!(report.leader_rmac, Some(expected.rmac));
        }

        // the leader advertises something else: all learn it from its heartbeats
        let changed = advertised(net, 100);
        node(&nodes, &leader).advertise("g", changed.clone());
        for node in &nodes {
            node.wait_report("g", |r| {
                r.leader_vtep_ip == Some(changed.vtep_ip) && r.leader_rmac == Some(changed.rmac)
            })
            .await;
        }

        // a follower advertising something else changes nothing: it doesn't lead
        other(&nodes, &leader).advertise("g", advertised(net, 101));
        tokio::time::sleep(Duration::from_millis(500)).await;
        for node in &nodes {
            assert_eq!(node.report("g").leader_vtep_ip, Some(changed.vtep_ip));
        }

        stop_all(nodes).await;
    }

    #[tokio::test]
    async fn leader_without_quorum_keeps_leading() {
        let mut nodes = spawn_all(6, 3, &[("g", &[1, 2, 3])]).await;
        let leader = elected(&nodes, "g", None).await;
        let term = node(&nodes, &leader).report("g").term;

        // both followers die: the leader loses its lease, but keeps leading
        let alone = take(&mut nodes, &leader);
        stop_all(nodes).await;
        tokio::time::sleep(2 * ELECTION_TIMEOUT).await;
        let report = alone.report("g");
        assert_eq!(report.leader.as_ref(), Some(&leader));
        assert_eq!(report.term, term);

        alone.stop().await;
    }

    #[tokio::test]
    async fn returning_node_does_not_depose_leader() {
        let nodes = spawn_all(7, 3, &[("g", &[1, 2, 3])]).await;
        let leader = elected(&nodes, "g", None).await;
        let term = node(&nodes, &leader).report("g").term;

        // a follower is cut off for several election timeouts: it misses the heartbeats and
        // tries to get elected, but its pre-votes fail, so it doesn't raise its term
        let cut = other(&nodes, &leader);
        cut.cut("g", true);
        tokio::time::sleep(3 * ELECTION_TIMEOUT).await;
        cut.cut("g", false);

        // once back, it rejoins without deposing the leader
        tokio::time::sleep(2 * ELECTION_TIMEOUT).await;
        for node in &nodes {
            let report = node.report("g");
            assert_eq!(report.leader.as_ref(), Some(&leader));
            assert_eq!(report.term, term);
        }

        stop_all(nodes).await;
    }

    #[tokio::test]
    async fn leader_reaching_a_minority_does_not_block_election() {
        let net = 10;
        let nodes = spawn_all(net, 3, &[("g", &[1, 2, 3])]).await;
        let leader = elected(&nodes, "g", None).await;
        let mut followers = nodes.iter().filter(|n| n.id != leader);
        let (f1, f2) = (followers.next().unwrap(), followers.next().unwrap());

        // the leader reaches f1, which keeps being held by its lease, but loses f1's replies (so
        // it has no quorum): f1 is reached through a proxy, at its address, that loses its replies
        // to the leader. Neither f2 nor the leader can be reached.
        let moved = raft_addr(net, 100 + f1.local);
        f1.server.rebind(moved).unwrap();
        let leader_ip = ip(net, node(&nodes, &leader).local);
        proxy(raft_addr(net, f1.local), moved, Some(leader_ip)).await;
        f2.server.unregister(&cid("g"));
        node(&nodes, &leader).server.unregister(&cid("g"));

        // the leader goes quiet in turns: f1's lease ends, and f2 gets elected with f1's vote
        wait_reported_leader(&[f1, f2], "g", &f2.id).await;

        stop_all(nodes).await;
    }

    #[tokio::test]
    async fn cut_off_follower_reports_no_leader() {
        let nodes = spawn_all(12, 3, &[("g", &[1, 2, 3])]).await;
        let leader = elected(&nodes, "g", None).await;

        // a follower stops hearing from the leader: it reports no leader, although raft still
        // names the one it followed (its pre-votes fail, so nothing changes its view)
        let cut = other(&nodes, &leader);
        cut.cut("g", true);
        cut.wait_report("g", |r| r.leader.is_none()).await;
        let metrics = cut.raft("g").metrics().borrow_watched().clone();
        assert_eq!(metrics.current_leader.as_ref(), Some(&leader));

        // back in touch: it reports the leader again
        cut.cut("g", false);
        wait_reported_leader(&[cut], "g", &leader).await;

        stop_all(nodes).await;
    }

    #[tokio::test]
    async fn servers_listen_at_addresses_not_ours_yet() {
        // e.g. the address FRR has yet to add to the loopback: here, one on no interface
        let addr = SocketAddr::from(([192, 0, 2, 1], 7777));
        let server = Server::start(Transport::Tcp, addr, &CancellationToken::new()).unwrap();
        assert_eq!(server.bind_addr(), addr);
    }

    #[tokio::test]
    async fn clients_reconnect_from_our_new_address() {
        let net = 15;
        let nodes = spawn_all(net, 1, &[("g", &[1])]).await;
        let peer = &nodes[0];

        // the peer is behind a proxy that tells where connections come from
        let (at, moved) = (raft_addr(net, peer.local), raft_addr(net, 101));
        peer.server.rebind(moved).unwrap();
        let sources = proxy(at, moved, None).await;

        // a client of node 2 asks for votes, from its address and then from another
        let members =
            |ours| BTreeMap::from([(peer.id.clone(), at), (nid(2), raft_addr(net, ours))]);
        let config = |ours| {
            Arc::new(InstanceConfig::new(
                cid("g"),
                nid(2),
                members(ours),
                advertised(net, 2),
            ))
        };
        let (configs, config_in) = watch::channel(config(2));
        let mut client = Network::new(nid(2), cid("g"), config_in, Transport::Tcp)
            .new_client(peer.id.clone(), &at)
            .await;
        let vote = || VoteRequest::new(VoteOf::<TypeConfig>::new(1, nid(2)), None);
        let option = || RPCOption::new(Duration::from_secs(1));
        client.vote(vote(), option()).await.unwrap();
        configs.send_replace(config(102));
        client.vote(vote(), option()).await.unwrap();

        // it reconnected from the new one: the peer couldn't have answered it at the old one
        assert_eq!(*sources.lock(), [ip(net, 2).inner(), ip(net, 102).inner()]);

        stop_all(nodes).await;
    }

    #[tokio::test]
    async fn follower_moves_to_another_address() {
        let net = 13;
        let nodes = spawn_all(net, 3, &[("g", &[1, 2, 3])]).await;
        let leader = elected(&nodes, "g", None).await;
        let term = node(&nodes, &leader).report("g").term;

        // a follower moves: its server listens at the new address, and all configs say so
        let moved = other(&nodes, &leader);
        let addr = raft_addr(net, 100 + moved.local);
        moved.server.rebind(addr).unwrap();
        let mut moved_members = members(net, &[1, 2, 3]);
        moved_members.insert(moved.id.clone(), addr);
        for node in &nodes {
            node.configure("g", node.config("g", moved_members.clone()));
        }

        // the membership gets the new address, and the leader reaches the follower there
        for node in &nodes {
            node.raft("g")
                .wait(Some(TIMEOUT))
                .metrics(
                    |m| {
                        m.membership_config
                            .nodes()
                            .any(|(id, a)| *id == moved.id && *a == addr)
                    },
                    "new address in the membership",
                )
                .await
                .unwrap();
        }
        tokio::time::sleep(2 * ELECTION_TIMEOUT).await; // past the freshness of old contact
        wait_reported_leader(&running(&nodes, "g"), "g", &leader).await;
        for node in &nodes {
            assert_eq!(node.report("g").term, term);
        }

        stop_all(nodes).await;
    }

    #[tokio::test]
    async fn membership_follows_config() {
        let net = 2;
        let mut nodes = spawn_all(net, 3, &[("g", &[1, 2, 3])]).await;
        raft_leader(&nodes, "g", None).await;

        // node 4 joins
        let mut joining = Node::spawn(net, 4);
        joining.join("g", &[1, 2, 3, 4]).await;
        nodes.push(joining);
        for node in &nodes {
            node.configure("g", node.config("g", members(net, &[1, 2, 3, 4])));
        }
        wait_voters(&nodes, "g", &[1, 2, 3, 4]).await;

        // node 1 leaves: the others get the new config and node 1 stops (it can't be given a config
        // without itself, so if it led, it would keep the old membership)
        let gone = take(&mut nodes, &nid(1));
        for node in &nodes {
            node.configure("g", node.config("g", members(net, &[2, 3, 4])));
        }
        gone.stop().await;
        wait_voters(&nodes, "g", &[2, 3, 4]).await;
        raft_leader(&nodes, "g", Some(&nid(1))).await;

        stop_all(nodes).await;
    }

    #[tokio::test]
    async fn leader_removes_itself() {
        let net = 34;
        let mut nodes = spawn_all(net, 3, &[("g", &[1, 2, 3])]).await;
        let leader = raft_leader(&nodes, "g", None).await;
        let others: Vec<u8> = (1..=3).filter(|&i| nid(i) != leader).collect();

        // the others are configured without the leader; the leader stops following its config, as
        // when it leaves
        for node in nodes.iter().filter(|n| n.id != leader) {
            node.configure("g", node.config("g", members(net, &others)));
        }
        let leading = take(&mut nodes, &leader);
        let mut config = (**leading.clusters["g"].config.borrow()).clone();
        config.leaving = true;
        leading.configure("g", Arc::new(config));

        // the leader removes itself: the change commits, and the leader steps down
        let voters = others.iter().map(|&i| nid(i)).collect();
        let change = ChangeMembers::ReplaceAllVoters(voters);
        leading.raft("g").change_membership(change, false).await.unwrap();
        leading
            .raft("g")
            .wait(Some(TIMEOUT))
            .metrics(|m| m.state != ServerState::Leader, "stepped down")
            .await
            .unwrap();

        // the others elect a leader among themselves, while the old one still runs
        wait_voters(&nodes, "g", &others).await;
        elected(&nodes, "g", Some(&leader)).await;

        leading.stop().await;
        stop_all(nodes).await;
    }

    #[tokio::test]
    async fn overlapping_clusters_elect_their_own_leaders() {
        let mut nodes = spawn_all(3, 4, &[("a", &[1, 2, 3]), ("b", &[2, 3, 4])]).await;
        elected(&nodes, "a", None).await;
        elected(&nodes, "b", None).await;

        // node 2, in both clusters, dies: both still have a quorum and a leader
        take(&mut nodes, &nid(2)).stop().await;
        elected(&nodes, "a", Some(&nid(2))).await;
        elected(&nodes, "b", Some(&nid(2))).await;

        stop_all(nodes).await;
    }

    #[tokio::test]
    async fn restarted_follower_keeps_leader() {
        let mut nodes = spawn_all(8, 3, &[("g", &[1, 2, 3])]).await;
        let leader = elected(&nodes, "g", None).await;
        let term = node(&nodes, &leader).report("g").term;

        // a follower restarts, with an empty log: the leader replicates it again
        let i = nodes.iter().position(|n| n.id != leader).unwrap();
        nodes[i].leave("g").await;
        nodes[i].join("g", &[1, 2, 3]).await;
        wait_reported_leader(&running(&nodes, "g"), "g", &leader).await;
        tokio::time::sleep(Duration::from_secs(1)).await; // the leader keeps replicating to it
        for node in &nodes {
            let metrics = node.raft("g").metrics().borrow_watched().clone();
            assert!(metrics.running_state.is_ok(), "raft failed: {metrics}");
            let report = node.report("g");
            assert_eq!(report.leader.as_ref(), Some(&leader));
            assert_eq!(report.term, term);
        }

        stop_all(nodes).await;
    }

    #[tokio::test]
    async fn complete_restart_elects_again() {
        // a group of node 1 alone, and one of three, all keeping their state
        let net = 28;
        let dir = std::env::temp_dir().join(format!("raft-restart-{}", std::process::id()));
        let clusters: [(&str, &[u8]); 2] = [("a", &[1]), ("b", &[1, 2, 3])];
        let ours = |i| {
            clusters
                .into_iter()
                .filter(move |(_, ids)| ids.contains(&i))
        };
        let mut nodes = Vec::new();
        for i in 1..=3 {
            let mut node = Node::spawn(net, i);
            let state = dir.join(format!("node-{i}"));
            std::fs::create_dir_all(&state).unwrap();
            node.raft_dir = Some(state);
            for (cluster, ids) in ours(i) {
                node.join(cluster, ids).await;
            }
            nodes.push(node);
        }
        elected(&nodes, "a", None).await;
        elected(&nodes, "b", None).await;
        let term = |cluster| {
            node(&nodes, &nid(1))
                .raft(cluster)
                .metrics()
                .borrow_watched()
                .current_term
        };
        let terms = [("a", term("a")), ("b", term("b"))];

        // all stop, then start again: they elect leaders again, with the membership they kept
        for node in &mut nodes {
            for (cluster, _) in ours(node.local) {
                node.leave(cluster).await;
            }
        }
        for node in &mut nodes {
            for (cluster, ids) in ours(node.local) {
                node.join(cluster, ids).await;
            }
        }
        // in new terms: until then, the votes they restored name the leaders they had
        for (cluster, term) in terms {
            for node in running(&nodes, cluster) {
                node.raft(cluster)
                    .wait(Some(TIMEOUT))
                    .metrics(|m| m.current_term > term, "new term")
                    .await
                    .unwrap();
            }
            elected(&nodes, cluster, None).await;
        }

        stop_all(nodes).await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn restarted_node_remembers_its_vote() {
        let net = 11;
        let dir = std::env::temp_dir().join(format!("raft-votes-{}", std::process::id()));
        let mut nodes = Vec::new();
        for i in 1..=3 {
            let mut node = Node::spawn(net, i);
            let state = dir.join(format!("node-{i}"));
            std::fs::create_dir_all(&state).unwrap();
            node.raft_dir = Some(state);
            node.join("g", &[1, 2, 3]).await;
            nodes.push(node);
        }
        let leader = elected(&nodes, "g", None).await;
        let term = node(&nodes, &leader).report("g").term;

        // a follower restarts: it answers votes at once, and remembers it voted in this term
        let i = nodes.iter().position(|n| n.id != leader).unwrap();
        nodes[i].leave("g").await;
        nodes[i].join("g", &[1, 2, 3]).await;
        let restarted = &nodes[i];
        let asking = nodes
            .iter()
            .find(|n| n.id != leader && n.id != restarted.id)
            .unwrap();
        let addr = raft_addr(net, restarted.local);
        let granted = request_vote(addr, "g", asking.id.clone(), restarted.id.clone(), term).await;
        assert_eq!(granted, Ok(false));

        stop_all(nodes).await;
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn stopped_cluster_starts_again() {
        let mut nodes = vec![Node::spawn(4, 1)];
        nodes[0].join("g", &[1]).await;

        // once stopped, the cluster can be started again right away
        nodes[0].leave("g").await;
        nodes[0].join("g", &[1]).await;
        elected(&nodes, "g", None).await;

        stop_all(nodes).await;
    }
}

/// The controller, through `controller`: what it serves, and what its events show
mod control {
    use super::{
        ELECTION_TIMEOUT, Seen, TIMEOUT, advertised, cid, collect, eventually, ip, nid, raft_addr,
        request_vote,
    };
    use crate::ids::NodeId;
    use crate::raft::{ClusterConfig, ConfigInput, ControllerConfig, Node, Transport, controller};
    use concurrency::slot::Slot;
    use concurrency::sync::Arc;
    use lifecycle::{CancellationToken, Subsystem};
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::sync::watch;
    use tokio::task::JoinHandle;

    /// No cluster
    const NONE: Vec<String> = Vec::new();

    /// The config of node `local`: `nodes` are (node, host) pairs, `clusters` their members
    fn config(
        net: u8,
        local: u8,
        nodes: &[(u8, u8)],
        clusters: &[(&str, &[u8])],
    ) -> Arc<ControllerConfig> {
        let addr = |i: u8| {
            let &(_, host) = nodes.iter().find(|&&(n, _)| n == i).unwrap();
            ip(net, host)
        };
        let clusters = clusters
            .iter()
            .map(|(name, ids)| {
                let members = ids.iter().map(|&i| (nid(i), addr(i))).collect();
                (cid(name), ClusterConfig { members })
            })
            .collect();
        Arc::new(ControllerConfig {
            local: Node {
                id: nid(local),
                ipaddr: addr(local),
            },
            clusters,
            advertised: advertised(net, local),
        })
    }

    /// A controller, spawned as `launch` does, with its input and what its events show
    struct Control {
        input: watch::Sender<Option<Arc<ControllerConfig>>>,
        subsystem: Subsystem,
        seen: Arc<Slot<Seen>>,
        collected: JoinHandle<()>,
    }

    impl Control {
        fn start(config: Option<Arc<ControllerConfig>>) -> Self {
            let subsystem = Subsystem::new("failover", CancellationToken::new());
            let (input, config_in): (_, ConfigInput) = watch::channel(config);
            let (controller, events) =
                controller(config_in, None, Transport::Tcp, subsystem.cancel_token());
            subsystem.spawn_on(controller, &tokio::runtime::Handle::current());
            let seen = Arc::new(Slot::from_pointee(Seen::default()));
            let collected = tokio::spawn(collect(events, seen.clone()));
            Self {
                input,
                subsystem,
                seen,
                collected,
            }
        }

        fn configure(&self, config: Option<Arc<ControllerConfig>>) {
            self.input.send_replace(config);
        }

        /// Wait until what the events show satisfies `f`
        async fn wait_seen(&self, f: impl Fn(&Seen) -> bool) {
            assert!(eventually(TIMEOUT, || f(&self.seen.load())).await);
        }

        /// Wait until the running clusters are `clusters`, with `leader` leading them all
        async fn wait_leading(&self, clusters: &[&str], leader: &NodeId) {
            let clusters: Vec<_> = clusters.iter().map(|c| cid(c)).collect();
            self.wait_seen(|seen| {
                seen.reports.keys().eq(clusters.iter())
                    && seen
                        .reports
                        .values()
                        .all(|r| r.leader.as_ref() == Some(leader))
            })
            .await;
        }

        /// The clusters stopped so far
        fn stopped(&self) -> Vec<String> {
            let seen = self.seen.load();
            seen.stopped
                .iter()
                .map(|c| c.as_str().to_string())
                .collect()
        }

        /// Drain the subsystem: it stops all clusters and the server, which ends the events
        async fn stop(self) -> Seen {
            self.subsystem.drain(Duration::from_secs(5)).await.unwrap();
            self.collected.await.unwrap();
            (*self.seen.load_full()).clone()
        }
    }

    /// Whether the server at `addr` runs an instance of `cluster`: anything but "unknown cluster"
    /// or no server at all (it may not grant the vote)
    async fn serves(addr: SocketAddr, cluster: &str) -> bool {
        match request_vote(addr, cluster, nid(99), nid(1), 1).await {
            Ok(_) => true,
            Err(e) => !e.contains("unknown cluster") && !e.contains("refused"),
        }
    }

    /// Wait until whether the server at `addr` runs `cluster` is `expected`
    async fn wait_serves(addr: SocketAddr, cluster: &str, expected: bool) {
        let wait = async {
            while serves(addr, cluster).await != expected {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(TIMEOUT, wait).await.unwrap();
    }

    #[tokio::test]
    async fn control_follows_its_input() {
        let net = 24;
        let nodes = [(1, 1), (2, 2)];
        let addr = raft_addr(net, 1);
        let control = Control::start(None);

        // no config yet: we don't know our address, so we serve nothing
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!serves(addr, "a").await);

        // a first config, then none: the cluster comes and goes, the server stays
        control.configure(Some(config(net, 1, &nodes, &[("a", &[1, 2])])));
        wait_serves(addr, "a", true).await;
        control
            .wait_seen(|seen| seen.reports.contains_key(&cid("a")))
            .await;
        control.configure(None);
        wait_serves(addr, "a", false).await;
        control.configure(Some(config(net, 1, &nodes, &[("b", &[1, 2])])));
        wait_serves(addr, "b", true).await;

        // stopping stops it all: nothing is served nor reported
        let seen = control.stop().await;
        assert!(!serves(addr, "b").await);
        assert!(seen.reports.is_empty());
    }

    #[tokio::test]
    async fn clusters_follow_the_config() {
        let net = 20;
        let nodes = [(1, 1)];
        let control = Control::start(Some(config(net, 1, &nodes, &[("a", &[1]), ("b", &[1])])));
        control.wait_leading(&["a", "b"], &nid(1)).await;

        // a goes, c comes, b stays as it was
        control.configure(Some(config(net, 1, &nodes, &[("b", &[1]), ("c", &[1])])));
        control.wait_leading(&["b", "c"], &nid(1)).await;
        assert_eq!(control.stopped(), ["a"]);

        control.stop().await;
    }

    #[tokio::test]
    async fn members_change_in_place() {
        let net = 21;
        let nodes = [(1, 1), (2, 2), (3, 3)];
        let a = |local, ids: &[u8]| Some(config(net, local, &nodes, &[("a", ids)]));
        let leader = |seen: &Seen| seen.reports.get(&cid("a")).and_then(|r| r.leader.clone());
        let (one, two) = (Control::start(a(1, &[1, 2])), Control::start(a(2, &[1, 2])));
        one.wait_seen(|seen| leader(seen).is_some()).await;
        let leading = leader(&one.seen.load()).unwrap();

        // node 3 joins: the others take it in, without restarting the cluster
        let three = Control::start(a(3, &[1, 2, 3]));
        one.configure(a(1, &[1, 2, 3]));
        two.configure(a(2, &[1, 2, 3]));
        three
            .wait_seen(|seen| leader(seen) == Some(leading.clone()))
            .await;
        assert_eq!((one.stopped(), two.stopped()), (NONE, NONE));

        for control in [one, two, three] {
            control.stop().await;
        }
    }

    #[tokio::test]
    async fn stopped_leader_hands_over() {
        let net = 30;
        let nodes = [(1, 1), (2, 2), (3, 3)];
        let a = |local| Some(config(net, local, &nodes, &[("a", &[1, 2, 3])]));
        let leader = |seen: &Seen| seen.reports.get(&cid("a")).and_then(|r| r.leader.clone());
        let mut controls: Vec<_> = (1..=3).map(|i| (nid(i), Control::start(a(i)))).collect();
        controls[0].1.wait_seen(|seen| leader(seen).is_some()).await;
        let old = leader(&controls[0].1.seen.load()).unwrap();

        // the leader stops: it hands over, so the others elect another well before its lease ends
        let i = controls.iter().position(|(id, _)| *id == old).unwrap();
        controls.remove(i).1.stop().await;
        for (_, control) in &controls {
            let replaced = || leader(&control.seen.load()).is_some_and(|l| l != old);
            assert!(eventually(ELECTION_TIMEOUT / 2, replaced).await);
        }

        for (_, control) in controls {
            control.stop().await;
        }
    }

    #[tokio::test]
    async fn group_of_two_shrinks_to_one() {
        let net = 27;
        let nodes = [(1, 1), (2, 2)];
        let a = |local, ids: &[u8]| Some(config(net, local, &nodes, &[("a", ids)]));
        let leader = |seen: &Seen| seen.reports.get(&cid("a")).and_then(|r| r.leader.clone());
        let (one, two) = (Control::start(a(1, &[1, 2])), Control::start(a(2, &[1, 2])));
        one.wait_seen(|seen| leader(seen).is_some()).await;

        // the leader leaves the group, and gets its config first: the other is left alone
        let ((departing, d), (staying, s)) = if leader(&one.seen.load()) == Some(nid(1)) {
            ((one, 1), (two, 2))
        } else {
            ((two, 2), (one, 1))
        };
        departing.configure(Some(config(net, d, &nodes, &[])));
        staying.configure(a(s, &[s]));
        staying.wait_seen(|seen| leader(seen) == Some(nid(s))).await;

        departing.stop().await;
        staying.stop().await;
    }

    #[tokio::test]
    async fn group_of_three_shrinks_to_one() {
        let net = 32;
        let nodes = [(1, 1), (2, 2), (3, 3)];
        let a = |local, ids: &[u8]| Some(config(net, local, &nodes, &[("a", ids)]));
        let leader = |seen: &Seen| seen.reports.get(&cid("a")).and_then(|r| r.leader.clone());
        let controls: Vec<_> = (1..=3)
            .map(|i| (i, Control::start(a(i, &[1, 2, 3]))))
            .collect();
        controls[0].1.wait_seen(|seen| leader(seen).is_some()).await;
        let led = leader(&controls[0].1.seen.load()).unwrap();

        // a follower stays: the leader and the other follower leave, and get their configs first.
        // Together, they are the majority of the old membership: the change needs them.
        let s = (1..=3).find(|&i| nid(i) != led).unwrap();
        for (i, control) in &controls {
            if *i != s {
                control.configure(Some(config(net, *i, &nodes, &[])));
            }
        }
        let staying = &controls.iter().find(|(i, _)| *i == s).unwrap().1;
        staying.configure(a(s, &[s]));
        staying.wait_seen(|seen| leader(seen) == Some(nid(s))).await;

        // once removed, the others leave the cluster
        for (i, control) in &controls {
            if *i != s {
                control
                    .wait_seen(|seen| seen.stopped.contains(&cid("a")))
                    .await;
            }
        }

        for (_, control) in controls {
            control.stop().await;
        }
    }

    #[tokio::test]
    async fn clusters_follow_our_address() {
        let net = 22;
        let (old, new) = (raft_addr(net, 1), raft_addr(net, 101));
        let control = Control::start(Some(config(net, 1, &[(1, 1)], &[("a", &[1])])));
        control.wait_leading(&["a"], &nid(1)).await;
        wait_serves(old, "a", true).await;

        // we move: the server follows, the cluster keeps running and we keep leading it
        control.configure(Some(config(net, 1, &[(1, 101)], &[("a", &[1])])));
        wait_serves(new, "a", true).await;
        wait_serves(old, "a", false).await;
        control.wait_leading(&["a"], &nid(1)).await;
        assert_eq!(control.stopped(), NONE);

        control.stop().await;
    }

    #[tokio::test]
    async fn clusters_follow_what_we_advertise() {
        let net = 25;
        let mut changed = (*config(net, 1, &[(1, 1)], &[("a", &[1])])).clone();
        let control = Control::start(Some(Arc::new(changed.clone())));
        let advertising = |seen: &Seen, vtep_ip| {
            seen.reports
                .get(&cid("a"))
                .is_some_and(|r| r.leader_vtep_ip == Some(vtep_ip))
        };
        control
            .wait_seen(|seen| advertising(seen, advertised(net, 1).vtep_ip))
            .await;

        // what we advertise changes: we advertise it as we lead, without restarting
        changed.advertised = advertised(net, 99);
        control.configure(Some(Arc::new(changed)));
        control
            .wait_seen(|seen| advertising(seen, advertised(net, 99).vtep_ip))
            .await;
        assert_eq!(control.stopped(), NONE);

        control.stop().await;
    }
}
