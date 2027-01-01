// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The transport used by nodes for raft.
//! Nodes connect to each other and await connnections using a given transport,
//! which provides byte streams.

use nix::sys::socket::{setsockopt, sockopt};
use std::io;
use std::net::{IpAddr, SocketAddr};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

/// Keepalive probing of idle connections, in seconds: a peer that is gone is noticed within
/// `KEEPALIVE_IDLE + KEEPALIVE_COUNT * KEEPALIVE_INTERVAL`
pub(crate) const KEEPALIVE_IDLE: u32 = 5;
const KEEPALIVE_INTERVAL: u32 = 1;
const KEEPALIVE_COUNT: u32 = 3;

/// Type to implement the transport to use for raft networking
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Transport {
    #[default]
    Tcp,
}

/// A stream to a peer, with the address of each end
pub(crate) struct TpConnection {
    pub(crate) stream: TcpStream,
    pub(crate) peer: SocketAddr,
    pub(crate) local_ip: Option<IpAddr>,
}

impl TpConnection {
    /// A transport connection over a TCP `stream` with `peer`
    fn tcp(stream: TcpStream, peer: SocketAddr) -> Self {
        Self {
            local_ip: stream.local_addr().ok().map(|a| a.ip()),
            stream,
            peer,
        }
    }
}

/// Where a transport accepts links from peers
pub(crate) enum Listener {
    Tcp(TcpListener),
}

impl Transport {
    /// Connect to `addr` from `local`, if given, even if it isn't ours yet. We need to source
    /// connections from addresses that we know will be reachable from our peers (e.g. loopback)
    pub(crate) async fn connect(
        &self,
        addr: SocketAddr,
        local: Option<IpAddr>,
    ) -> io::Result<TpConnection> {
        match self {
            Transport::Tcp => {
                let socket = tcp_socket(addr)?;
                if let Some(local) = local {
                    socket.bind(SocketAddr::new(local, 0))?;
                }
                let stream = socket.connect(addr).await?;
                stream.set_nodelay(true)?;
                stream.set_zero_linger()?;
                set_keepalive(&stream)?;
                Ok(TpConnection::tcp(stream, addr))
            }
        }
    }

    /// Listen at `addr`, even if it is not yet configured.
    /// Connections will be accepted once the address is there.
    pub(crate) fn listen(&self, addr: SocketAddr) -> io::Result<Listener> {
        match self {
            Transport::Tcp => {
                let socket = tcp_socket(addr)?;
                socket.set_reuseaddr(true)?;
                socket.bind(addr)?;
                Ok(Listener::Tcp(socket.listen(1024)?))
            }
        }
    }
}

impl Listener {
    /// The next transport connection from a peer
    pub(crate) async fn accept(&self) -> io::Result<TpConnection> {
        match self {
            Listener::Tcp(listener) => {
                let (stream, peer) = listener.accept().await?;
                stream.set_nodelay(true)?;
                stream.set_zero_linger()?;
                set_keepalive(&stream)?;
                Ok(TpConnection::tcp(stream, peer))
            }
        }
    }
}

/// Create a socket that allows it to be bound to a non-existent address
fn tcp_socket(addr: SocketAddr) -> io::Result<TcpSocket> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    // set IP_FREEBIND so that we can bind to an address we don't have yet
    // this allows the server to run independently of the routing/addressing config.
    setsockopt(&socket, sockopt::IpFreebind, &true)?;
    Ok(socket)
}

/// Have the kernel probe the peer of `stream` while idle, and close the connection if it is gone
/// (e.g. its host died without closing it): else whoever waits on it would wait forever
fn set_keepalive(stream: &TcpStream) -> io::Result<()> {
    setsockopt(stream, sockopt::KeepAlive, &true)?;
    setsockopt(stream, sockopt::TcpKeepIdle, &KEEPALIVE_IDLE)?;
    setsockopt(stream, sockopt::TcpKeepInterval, &KEEPALIVE_INTERVAL)?;
    setsockopt(stream, sockopt::TcpKeepCount, &KEEPALIVE_COUNT)?;
    Ok(())
}
