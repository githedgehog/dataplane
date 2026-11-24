// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Network abstraction using some `Transport`. openraft issues the RPCs of a client one at a time, so each
//! client keeps a single connection where every request is followed by its response.
//! A node runs a raft instance per cluster, all served by a single `Server` but
//! each instance has its own clients (and connections) to its peers.
//! Messages are postcard-encoded in length-delimited frames.

use crate::ids::{ClusterId, NodeId};
use crate::raft::model::{InstanceConfig, LeadAdv, RaftNode, TypeConfig};
use crate::raft::transport::{Listener, TpConnection, Transport};
use bytes::Bytes;
use concurrency::sync::{Arc, Mutex};
use futures_util::{SinkExt, StreamExt};
use openraft::alias::{LogIdOf, SnapshotOf, VoteOf};
use openraft::error::{
    NetworkError, RPCError, ReplicationClosed, StreamingError, Timeout, Unreachable,
};
use openraft::network::RPCOption;
use openraft::raft::{
    AppendEntriesRequest, AppendError, AppendResult, ConflictHint, SnapshotResponse,
    TransferLeaderRequest, TransferLeaderResponse, VoteRequest, VoteResponse,
};
use openraft::{OptionalSend, RPCTypes, RaftNetworkFactory, RaftNetworkV2};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

/// Upper bound for a frame: log entries are tiny, but they may be sent in batches
const MAX_FRAME_LEN: usize = 1024 * 1024;

#[derive(Serialize, Deserialize)]
enum Request {
    Append(AppendEntriesRequest<TypeConfig>, LeadAdv),
    Vote(VoteRequest<TypeConfig>),
    PreVote(VoteRequest<TypeConfig>),
    TransferLeader(TransferLeaderRequest<TypeConfig>),
}

#[derive(Serialize, Deserialize)]
enum Response {
    Append(AppendReply),
    Vote(VoteResponse<TypeConfig>),
    TransferLeader(TransferLeaderResponse<TypeConfig>),
    Failed(String), // the remote node failed to handle the request
}

/// Wire form of `AppendResult`, which is not serializable. Unlike openraft's own
/// `AppendEntriesResponse`, it keeps the conflict hint, without which the leader may stall.
#[derive(Serialize, Deserialize)]
enum AppendReply {
    Ok(Option<LogIdOf<TypeConfig>>),
    Conflict {
        log_id: LogIdOf<TypeConfig>,
        hint: Option<Vec<LogIdOf<TypeConfig>>>,
    },
    HigherVote(VoteOf<TypeConfig>),
}

impl From<AppendResult<TypeConfig>> for AppendReply {
    fn from(result: AppendResult<TypeConfig>) -> Self {
        match result {
            Ok(log_id) => Self::Ok(log_id),
            Err(AppendError::Conflict { log_id, hint }) => Self::Conflict {
                log_id,
                hint: hint.map(|h| h.log_ids),
            },
            Err(AppendError::HigherVote(vote)) => Self::HigherVote(vote),
        }
    }
}

impl AppendReply {
    fn into_result(self) -> AppendResult<TypeConfig> {
        match self {
            Self::Ok(log_id) => Ok(log_id),
            Self::Conflict { log_id, hint } => Err(AppendError::Conflict {
                log_id,
                hint: hint.map(ConflictHint::new),
            }),
            Self::HigherVote(vote) => Err(AppendError::HigherVote(vote)),
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum CallError {
    #[error("remote node failed: {0}")]
    Remote(String),
    #[error("unexpected response")]
    Unexpected,
    #[error("snapshots are not used")]
    NoSnapshots,
    #[error("unknown cluster {0}")]
    UnknownCluster(ClusterId),
}

/// A connection with some peer over a transport, with framed messages
struct Connection {
    peer: SocketAddr,
    local_ip: Option<IpAddr>, // where we are, as the peer sees us
    framed: Framed<TcpStream, LengthDelimitedCodec>,
}
impl Connection {
    #[must_use]
    // Create a new connection object
    fn new(tpconn: TpConnection) -> Self {
        let codec = LengthDelimitedCodec::builder()
            .max_frame_length(MAX_FRAME_LEN)
            .new_codec();

        Connection {
            peer: tpconn.peer,
            local_ip: tpconn.local_ip,
            framed: Framed::new(tpconn.stream, codec),
        }
    }

    // send any T that can be serialized over this connection
    async fn send<T: Serialize>(&mut self, msg: &T) -> io::Result<()> {
        let buf = postcard::to_allocvec(msg).map_err(io::Error::other)?;
        self.framed.send(Bytes::from(buf)).await
    }

    // Receive a framed chunk over the connection and attempt to deserialize it as T
    async fn recv<T: DeserializeOwned>(&mut self) -> io::Result<T> {
        let frame = self
            .framed
            .next()
            .await
            .ok_or(io::Error::from(io::ErrorKind::UnexpectedEof))??;

        postcard::from_bytes(&frame).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

// ============= client side ================= //

/// Creates the clients of a node to its peers in a cluster
pub struct Network {
    id: NodeId,                                   // our id
    cluster: ClusterId,                           // the cluster we participate in
    config: watch::Receiver<Arc<InstanceConfig>>, // our peers' addresses, what we advertise
    transport: Transport,                         // how we reach our peers
}

impl Network {
    /// Clients reach peers at their addresses in `config` over `transport`, and send what it says
    /// we advertise with the appends, as it changes
    #[must_use]
    pub fn new(
        id: NodeId,
        cluster: ClusterId,
        config: watch::Receiver<Arc<InstanceConfig>>,
        transport: Transport,
    ) -> Self {
        Self {
            id,
            cluster,
            config,
            transport,
        }
    }
}

impl RaftNetworkFactory<TypeConfig> for Network {
    type Network = Client;

    #[allow(clippy::unused_async_trait_impl)] // connecting is deferred to the first RPC
    async fn new_client(&mut self, target: NodeId, addr: &SocketAddr) -> Client {
        Client {
            id: self.id.clone(),
            cluster: self.cluster.clone(),
            target,
            addr: *addr,
            config: self.config.clone(),
            transport: self.transport.clone(),
            conn: None,
        }
    }
}

/// A client of one peer in a cluster: connects on demand and reconnects after any failure
pub struct Client {
    id: NodeId,                                   // our id
    cluster: ClusterId,                           // the cluster we participate in
    target: NodeId,                               // the peer we talk to
    addr: SocketAddr,                             // the peer's address when we were created
    config: watch::Receiver<Arc<InstanceConfig>>, // the peer's current address, what we advertise
    transport: Transport,                         // how we reach the peer
    conn: Option<Connection>,                     // the connection to the peer
}

impl Client {
    /// Where the peer is now. openraft keeps a client across membership changes, so its address
    /// may have changed since: we take it from our config, unless the peer is no longer in it.
    fn addr(&self) -> SocketAddr {
        self.config.borrow().addr(&self.target).unwrap_or(self.addr)
    }

    /// Our address, as our peers know it
    fn local_ip(&self) -> Option<IpAddr> {
        self.config.borrow().addr(&self.id).map(|a| a.ip())
    }

    // Send a request to the peer, connecting if needed
    async fn call(
        &mut self,
        req: Request,
        action: RPCTypes,
        ttl: Duration,
    ) -> Result<Response, RPCError<TypeConfig>> {
        let result = match tokio::time::timeout(ttl, self.exchange(&req)).await {
            Err(_) => Err(RPCError::Timeout(Timeout {
                action,
                id: self.id.clone(),
                target: self.target.clone(),
                timeout: ttl,
            })),
            Ok(r) => r,
        };
        match result {
            Ok(Response::Failed(e)) => Err(Unreachable::new(&CallError::Remote(e)).into()),
            Ok(response) => Ok(response),
            Err(e) => {
                self.conn = None;
                Err(e)
            }
        }
    }

    // do the actual sending of the request, connecting if needed, and receive the response
    async fn exchange(&mut self, req: &Request) -> Result<Response, RPCError<TypeConfig>> {
        let (addr, local) = (self.addr(), self.local_ip());
        if self
            .conn
            .as_ref()
            .is_some_and(|c| c.peer != addr || local.is_some_and(|ip| c.local_ip != Some(ip)))
        {
            self.conn = None; // the peer moved, or we did: it could no longer answer us
        }
        let conn = if let Some(conn) = &mut self.conn {
            conn
        } else {
            let tpconn = self
                .transport
                .connect(addr, local)
                .await
                .map_err(|e| Unreachable::new(&e))?;

            self.conn.insert(Connection::new(tpconn))
        };
        conn.send(&(&self.cluster, req))
            .await
            .map_err(|e| NetworkError::new(&e))?;
        Ok(conn.recv().await.map_err(|e| NetworkError::new(&e))?)
    }
}

fn unexpected() -> RPCError<TypeConfig> {
    NetworkError::new(&CallError::Unexpected).into()
}

// implement open-raft's network trait
impl RaftNetworkV2<TypeConfig> for Client {
    type SnapshotData = ();

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
        let ttl = option.soft_ttl();
        let advertised = self.config.borrow().advertised.clone(); // only leaders send appends
        match self
            .call(
                Request::Append(rpc, advertised),
                RPCTypes::AppendEntries,
                ttl,
            )
            .await?
        {
            Response::Append(r) => Ok(r.into_result()),
            _ => Err(unexpected()),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        let ttl = option.soft_ttl();
        match self.call(Request::Vote(rpc), RPCTypes::Vote, ttl).await? {
            Response::Vote(r) => Ok(r),
            _ => Err(unexpected()),
        }
    }

    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        let ttl = option.soft_ttl();
        match self
            .call(Request::PreVote(rpc), RPCTypes::Vote, ttl)
            .await?
        {
            Response::Vote(r) => Ok(r),
            _ => Err(unexpected()),
        }
    }

    async fn transfer_leader(
        &mut self,
        rpc: TransferLeaderRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<TransferLeaderResponse<TypeConfig>, RPCError<TypeConfig>> {
        let ttl = option.soft_ttl();
        match self
            .call(Request::TransferLeader(rpc), RPCTypes::TransferLeader, ttl)
            .await?
        {
            Response::TransferLeader(r) => Ok(r),
            _ => Err(unexpected()),
        }
    }

    /// Never called: there are no snapshots (see `SnapshotPolicy::Never`), so the log is never
    /// purged, and a follower that lags behind gets the entries it lacks
    #[allow(clippy::unused_async_trait_impl)]
    async fn full_snapshot(
        &mut self,
        _vote: VoteOf<TypeConfig>,
        _snapshot: SnapshotOf<TypeConfig, ()>,
        _cancel: impl Future<Output = ReplicationClosed> + OptionalSend + 'static,
        _option: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        Err(Unreachable::new(&CallError::NoSnapshots).into())
    }
}

// ============= server side ================= //

/// Server that awaits for incoming connections for raft, across all clusters.
/// The server accepts connections and spawns a task to handle each. Each
/// handling task receives data over the connection, dispatches it to the
/// corresponding raft instance and uses the connection to reply back.
#[derive(Clone)]
pub struct Server {
    transport: Transport,                             // how peers reach us
    listening: Arc<Mutex<Listening>>,                 // where we listen
    clusters: Arc<Mutex<HashMap<ClusterId, Served>>>, // raft instances(one per cluster) to deliver data to
    cancel: CancellationToken,                        // cancel
}

/// The endpoint used by the server to accept connections
struct Listening {
    addr: SocketAddr,
    cancel: CancellationToken,
}

/// What a raft instance shares with the server that serves it
#[derive(Default)]
pub(crate) struct Shared {
    heard: Mutex<Option<Heard>>, // the leader it last accepted appends from
}

/// Data for the leader that a raft instance last accepted appends (heartbeats) from
#[derive(Clone)]
pub(crate) struct Heard {
    pub(crate) leader: NodeId,
    pub(crate) at: Instant,         // when
    pub(crate) advertised: LeadAdv, // what it advertised then
}

impl Shared {
    pub(crate) fn heard(&self) -> Option<Heard> {
        self.heard.lock().clone()
    }
}

/// A raft instance, as served
#[derive(Clone)]
struct Served {
    raft: RaftNode,
    shared: Arc<Shared>,
}

impl Server {
    #[must_use]
    // create a server. This is private
    fn new(transport: Transport, addr: SocketAddr, cancel: CancellationToken) -> Self {
        let listening = Listening {
            addr,
            cancel: cancel.child_token(),
        };
        Self {
            transport,
            listening: Arc::new(Mutex::new(listening)),
            clusters: Arc::default(),
            cancel,
        }
    }

    /// Listen at `addr` over `transport` and serve until cancelled.
    /// Address `addr` does not need to be configured yet. We'll serve once it is.
    ///
    /// # Errors
    /// Fails if we can't listen at `addr`.
    pub fn start(
        transport: Transport,
        addr: SocketAddr,
        cancel: &CancellationToken,
    ) -> io::Result<Self> {
        let listener = transport.listen(addr)?;
        let server = Server::new(transport, addr, cancel.child_token());
        let stop = server.listening.lock().cancel.clone();
        tokio::spawn(server.clone().serve(listener, addr, stop));
        Ok(server)
    }

    /// Listen at the (new) address `addr`
    ///
    /// # Errors
    /// Fails if we can't listen at `addr`. We then keep listening where we did.
    pub fn rebind(&self, addr: SocketAddr) -> io::Result<()> {
        if addr == self.bind_addr() {
            return Ok(());
        }
        let listener = self.transport.listen(addr)?;
        let stop = self.cancel.child_token();
        let old = std::mem::replace(
            &mut *self.listening.lock(),
            Listening {
                addr,
                cancel: stop.clone(),
            },
        );
        old.cancel.cancel();
        tokio::spawn(self.clone().serve(listener, addr, stop));
        Ok(())
    }

    #[must_use]
    /// get our address
    pub fn bind_addr(&self) -> SocketAddr {
        self.listening.lock().addr
    }

    /// register a raft instance (for a cluster) in the server: there must be none for it already.
    pub(crate) fn register(&self, cluster: ClusterId, raft: RaftNode, shared: Arc<Shared>) {
        let previous = self
            .clusters
            .lock()
            .insert(cluster, Served { raft, shared });
        debug_assert!(previous.is_none(), "a cluster is served by one instance");
    }

    /// unregister the raft instance from the server. The raft instance will continue to
    /// run, but won't get data received from this server.
    pub(crate) fn unregister(&self, cluster: &ClusterId) {
        self.clusters.lock().remove(cluster);
    }

    /// Get the raft instance for the given cluster id
    fn get(&self, cluster: &ClusterId) -> Option<Served> {
        self.clusters.lock().get(cluster).cloned()
    }

    // Run the server
    async fn serve(self, listener: Listener, addr: SocketAddr, stop: CancellationToken) {
        let mut conns = JoinSet::new(); // dropping it closes all connections
        info!("Started server for Raft on {addr}");
        loop {
            tokio::select! {
                () = stop.cancelled() => break,
                r = listener.accept() => match r {
                    Ok(tpconn) => {
                        conns.spawn(self.clone().handle(Connection::new(tpconn)));
                    }
                    Err(e) => warn!("accept failed: {e}"),
                },
                Some(_) = conns.join_next() => {}
            }
        }
        info!("Raft server listening at {addr} shut down");
    }

    /// Delegate the accepted connection `conn` to its own task that receives from it,
    /// processes the requests received and sends the response back. The request is
    /// dispatched to the local raft instance corresponding to the cluster that
    /// the request targets. The task runs until the connection is closed.
    async fn handle(self, mut conn: Connection) {
        let peer = conn.peer;
        debug!("Handling connection from {peer}");

        loop {
            let (cluster, req): (ClusterId, Request) = match conn.recv().await {
                Ok(msg) => msg,
                Err(e) => {
                    debug!("connection with {peer} closed: {e}");
                    return;
                }
            };
            let Some(served) = self.get(&cluster) else {
                debug!("closing connection from {peer}: unknown cluster {cluster}");
                let response = Response::Failed(CallError::UnknownCluster(cluster).to_string());
                let _ = conn.send(&response).await;
                return;
            };
            let response = process(&served, req).await;
            if let Err(e) = conn.send(&response).await {
                debug!("could not respond to {peer}: {e}");
                return;
            }
        }
    }
}

/// Answer a received request
async fn process(served: &Served, req: Request) -> Response {
    answer(served, req).await
}

/// Pass a received request to the raft instance of its cluster
async fn answer(served: &Served, req: Request) -> Response {
    let raft = &served.raft;
    match req {
        Request::Append(rpc, advertised) => {
            let leader = rpc.vote.leader_id.voted_for.clone();
            match raft.append_entries(rpc).await {
                Ok(r) => {
                    // raft accepted the leader, so get what the leader advertises
                    if !matches!(r, Err(AppendError::HigherVote(_))) {
                        *served.shared.heard.lock() = Some(Heard {
                            leader,
                            at: clock::now(),
                            advertised,
                        });
                    }
                    Response::Append(r.into())
                }
                Err(e) => Response::Failed(e.to_string()),
            }
        }
        Request::Vote(rpc) => match raft.vote(rpc).await {
            Ok(r) => Response::Vote(r),
            Err(e) => Response::Failed(e.to_string()),
        },
        Request::PreVote(rpc) => match raft.pre_vote(rpc).await {
            Ok(r) => Response::Vote(r),
            Err(e) => Response::Failed(e.to_string()),
        },
        Request::TransferLeader(rpc) => match raft.handle_transfer_leader(rpc).await {
            Ok(r) => Response::TransferLeader(r),
            Err(e) => Response::Failed(e.to_string()),
        },
    }
}
