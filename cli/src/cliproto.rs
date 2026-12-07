// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Defines the cli protocol for the dataplane

use crate::iocache::IoCache;
use rkyv::util::AlignedVec;
use std::os::unix::net::SocketAddr;

/// The [`AlignedVec`] flavour returned by [`rkyv::to_bytes`] (i.e. with its
/// default alignment).  Deserialization buffers must use the same alignment
/// because the serializer inserts padding that assumes the buffer's base
/// address satisfies this alignment; a misaligned base shifts every interior
/// field, causing `bytecheck` validation to reject the archive.
///
/// Using a type alias rather than a bare constant keeps us in lockstep with
/// rkyv: if the crate ever changes its default `AlignedVec` alignment, this
/// alias picks it up automatically.
type SerializerVec = AlignedVec;

// `rkyv::from_bytes` only validates archived data when rkyv's `bytecheck`
// feature is active.  If it were ever disabled, deserialization of IPC
// messages would silently skip validation -- a safety hole.
// This import fails at compile time if the feature is missing.
const _: () = {
    #[allow(unused_imports)]
    use rkyv::bytecheck::CheckBytes as _;
};

use clock::Duration;
use std::net::IpAddr;
use std::os::unix::net::UnixDatagram;

use strum::{AsRefStr, EnumIter, EnumString};
use thiserror::Error;

// Size of a chunk. Messages may be split into chunks of this size if they exceed it.
// Public so that a test asserting an answer spans several chunks measures the real size
// rather than a copy of the number that silently stops tracking it.
pub const CLI_MSG_CHUNK_SIZE: usize = 2048;

// Socket snd/rx size. This is a recommendation as it can't be enforced 100%
pub const CLI_RX_BUFF_SIZE: usize = CLI_MSG_CHUNK_SIZE * 8192;

#[derive(
    AsRefStr,
    EnumString,
    Debug,
    Clone,
    EnumIter,
    PartialEq,
    Eq,
    rkyv::Archive,
    rkyv::Serialize,
    rkyv::Deserialize,
)]
#[strum(ascii_case_insensitive)]
pub enum RouteProtocol {
    Local,
    Connected,
    Static,
    Ospf,
    Isis,
    Bgp,
}

/// Arguments to a cli request
#[derive(
    Debug, Default, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize,
)]
#[allow(unused)]
pub struct RequestArgs {
    pub address: Option<IpAddr>,             /* an IP address */
    pub prefix: Option<(IpAddr, u8)>,        /* an IP prefix */
    pub prefix_len: Option<u8>,              /* an IP prefix length */
    pub vpc: Option<String>,                 /* vpc name */
    pub vrfid: Option<u32>,                  /* Id of a VRF */
    pub vni: Option<u32>,                    /* Vxlan vni */
    pub ifname: Option<String>,              /* name of interface */
    pub protocol: Option<RouteProtocol>,     /* a type of route or routing protocol */
    pub mac: Option<String>,                 /* a eth MAC address as a string */
    pub selector: Option<PrefetchSelector>,  /* selector to prefetch data for completion */
    pub capture_ingress: Option<CaptureVpc>, /* capture packets arriving from this VPC */
    pub capture_egress: Option<CaptureVpc>,  /* capture packets leaving towards this VPC */
    pub capture_packets: Option<u64>,        /* capture budget in packets */
    pub capture_seconds: Option<u32>,        /* capture duration */
    pub capture_sample: Option<u32>,         /* capture one packet in this many */
    pub capture_file: Option<String>,        /* write the capture to this file */
    pub capture_dir: Option<String>,         /* write the capture into this directory */
    pub capture_snaplen: Option<u32>,        /* keep this many bytes of each frame; 0 for all */
}

/// One end of a capture filter, as typed: `*` or a VPC name.
#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub enum CaptureVpc {
    /// `*`: any VPC, or none.
    Any,
    /// A VPC by name, resolved against the applied configuration by the dataplane.
    Named(String),
}

impl CaptureVpc {
    /// How `*` is spelled.
    pub const ANY: &str = "*";
}

impl std::fmt::Display for CaptureVpc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CaptureVpc::Any => f.write_str(Self::ANY),
            CaptureVpc::Named(name) => f.write_str(name),
        }
    }
}
impl RequestArgs {
    #[must_use]
    pub fn with_selector(selector: PrefetchSelector) -> Self {
        Self {
            selector: Some(selector),
            ..Default::default()
        }
    }
}

/// The kind of identifiers requested by a prefetch. `Hash` is required because
/// the prefetched data is cached.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize,
)]
pub enum PrefetchSelector {
    Vpcs,
    Vnis,
    Interfaces,
    RmacIp,
    RmacMac,
}

/// A Cli request
#[derive(Debug, Clone, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
#[allow(unused)]
pub struct CliRequest {
    pub action: CliAction,
    pub args: RequestArgs,
}

#[derive(Error, Debug)]
pub enum CliSerdeError {
    #[error("Serialize error: {0}")]
    Serialize(String),
    #[error("Deserialize error: {0}")]
    Deserialize(String),
}

/// Convenience trait for serializing / deserializing CLI protocol messages
/// using [`rkyv`].
pub trait CliSerialize: Sized {
    /// Serialize `self` into a byte vector.
    fn serialize(&self) -> Result<Vec<u8>, CliSerdeError>;

    /// Deserialize an instance from a byte slice.
    fn deserialize(buf: &[u8]) -> Result<Self, CliSerdeError>;
}

impl CliSerialize for CliRequest {
    fn serialize(&self) -> Result<Vec<u8>, CliSerdeError> {
        rkyv::to_bytes::<rkyv::rancor::Error>(self)
            .map(|aligned| aligned.to_vec())
            .map_err(|e| CliSerdeError::Serialize(e.to_string()))
    }

    fn deserialize(buf: &[u8]) -> Result<Self, CliSerdeError> {
        let mut aligned = SerializerVec::with_capacity(buf.len());
        aligned.extend_from_slice(buf);
        rkyv::from_bytes::<Self, rkyv::rancor::Error>(&aligned)
            .map_err(|e| CliSerdeError::Deserialize(e.to_string()))
    }
}

impl CliSerialize for CliResponse {
    fn serialize(&self) -> Result<Vec<u8>, CliSerdeError> {
        rkyv::to_bytes::<rkyv::rancor::Error>(self)
            .map(|aligned| aligned.to_vec())
            .map_err(|e| CliSerdeError::Serialize(e.to_string()))
    }

    fn deserialize(buf: &[u8]) -> Result<Self, CliSerdeError> {
        let mut aligned = SerializerVec::with_capacity(buf.len());
        aligned.extend_from_slice(buf);
        rkyv::from_bytes::<Self, rkyv::rancor::Error>(&aligned)
            .map_err(|e| CliSerdeError::Deserialize(e.to_string()))
    }
}

/// The type of errors returned by dataplane. These errors get serialized and are part of the protocol
#[derive(Error, Debug, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub enum CliError {
    #[error("Internal error: {0}")]
    InternalError(String),
    #[error("Could not find: {0}")]
    NotFound(String),
    #[error("Not supported: {0}")]
    NotSupported(String),
    #[error("Inaccessible")]
    Inaccessible,
    #[error("Wrong filter: {0}")]
    WrongFilter(String),
    #[error("Invalid prefix length: {0}")]
    InvalidPrefixLength(u8),
    #[error("Capture failed: {0}")]
    Capture(String),
}

/// The type of errors that can happen in the cli or dataplane due to serialization or communications
#[derive(Error, Debug)]
pub enum CliLocalError {
    #[error("Serialization error: {0}")]
    Serialization(#[from] CliSerdeError),

    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("Timed out")]
    TimedOut,
}

/// A Cli response
#[derive(Debug, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct CliResponse {
    pub request: CliRequest,
    // TODO: replace this String with a proper enum of response types
    // once all CLI-visible objects derive the rkyv traits.
    pub result: Result<String, CliError>,
    pub prefetched: PrefetchedData,
}

/// A struct conveying pre-fetched data for autocompletion.
/// A single vector is used at the moment since we get only one type of ids,
/// for a single selector. The selector is, therefore, informational.
#[derive(Debug, Default, PartialEq, Eq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
pub struct PrefetchedData {
    pub selector: Option<PrefetchSelector>,
    pub data: Vec<String>,
}
impl PrefetchedData {
    #[must_use]
    pub fn with_data(selector: PrefetchSelector, data: Vec<String>) -> Self {
        Self {
            selector: Some(selector),
            data,
        }
    }
}

#[allow(unused)]
impl CliRequest {
    #[must_use]
    pub fn new(action: CliAction, args: RequestArgs) -> Self {
        Self { action, args }
    }
    pub fn send(&self, sock: &UnixDatagram) -> Result<usize, CliLocalError> {
        let serialized = self.serialize()?;
        sock.send(&serialized).map_err(std::convert::Into::into)
    }
    pub fn recv(sock: &UnixDatagram) -> Result<((SocketAddr, Self)), CliLocalError> {
        let mut rx_buf = vec![0u8; CLI_MSG_CHUNK_SIZE];
        let (len, peer) = sock.recv_from(rx_buf.as_mut())?;
        let request = CliRequest::deserialize(&rx_buf[0..len])?;
        Ok((peer, request))
    }
}

#[allow(unused)]
impl CliResponse {
    #[must_use]
    pub fn from_request_ok(request: CliRequest, data: String) -> Self {
        Self {
            request,
            result: Ok(data),
            prefetched: PrefetchedData::default(),
        }
    }

    #[must_use]
    pub fn from_request_fail(request: CliRequest, error: CliError) -> Self {
        Self {
            request,
            result: Err(error),
            prefetched: PrefetchedData::default(),
        }
    }

    #[must_use]
    pub fn with_prefetch_data(request: CliRequest, prefetched: PrefetchedData) -> Self {
        Self {
            request,
            result: Ok("".into()),
            prefetched,
        }
    }

    pub fn send(
        &self,
        peer: &SocketAddr,
        sock: &UnixDatagram,
        cache: &mut IoCache,
    ) -> Result<(), CliLocalError> {
        let serialized = self.serialize()?;
        let total_len = serialized.len();
        let num_chunks = total_len.div_ceil(CLI_MSG_CHUNK_SIZE);

        // attempt to send any cached data first
        if !cache.is_empty() {
            cache.drain(sock);
        }
        // if we did not clear the cache, cache the messages
        let mut use_cache = !cache.is_empty();

        // Partition the serialized response in chunks and attempt to send them.
        // Each chunk is appended one octet indicating if more chunks follow. If send returns
        // WouldBlock, cache the chunk and all the remaining ones. On any other error,
        // clear the cache for the recipient and return.
        for (num, chunk) in serialized.chunks(CLI_MSG_CHUNK_SIZE).enumerate() {
            let more = num < num_chunks - 1;
            let mut raw = chunk.to_vec();
            raw.push(more.into());

            if use_cache {
                cache.push(peer.clone(), raw.as_slice());
            } else if let Err(e) = sock.send_to_addr(raw.as_slice(), peer) {
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    cache.push(peer.clone(), raw.as_slice());
                    use_cache = true;
                } else {
                    cache.clear_peer(peer);
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }

    // receive a chunk of data and the following "more" octet
    fn recv_chunk(sock: &UnixDatagram) -> Result<(Vec<u8>, bool), std::io::Error> {
        let mut rx_buff = vec![0u8; CLI_MSG_CHUNK_SIZE + 1];
        let rx_len = sock.recv(rx_buff.as_mut())?;
        // fail if we get zero data
        let last = rx_len.checked_sub(1).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "empty datagram carries no continuation flag",
            )
        })?;
        Ok((rx_buff[..last].to_vec(), rx_buff[last] != 0))
    }

    // receive data from the socket until a message is complete. Data is made
    // of chunks, each followed by an octet indicating if more chunks follow.
    // This blocks the caller until a full message is received.
    pub fn recv_sync(sock: &UnixDatagram) -> Result<Self, CliLocalError> {
        let mut raw_data = vec![];
        loop {
            let (chunk, more) = Self::recv_chunk(sock)?;
            raw_data.extend(chunk);
            if !more {
                break;
            }
        }
        Ok(CliResponse::deserialize(raw_data.as_slice())?)
    }

    /// Same as [`CliResponse::recv_sync`], but fails with [`CliLocalError::TimedOut`]
    /// if the complete message does not arrive after `timeout`.
    /// The socket must be blocking: on a non-blocking socket the read timeout is
    /// ignored and every recv fails at once, so this returns without waiting.
    /// A message may be split into chunks, each of which needs a timeout.
    /// We track the amount of time left with `ReadTimeout`. On exit, dropping of the
    /// `ReadTimeout` restores the original timeout (None) in the socket
    pub fn recv_sync_timeout(
        sock: &UnixDatagram,
        timeout: Duration,
    ) -> Result<Self, CliLocalError> {
        if timeout.is_zero() {
            return Err(CliLocalError::TimedOut);
        }
        // reject a timeout so large that it has no deadline
        let deadline = clock::now().checked_add(timeout).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "timeout too large")
        })?;
        let guard = ReadTimeout::arm(sock, timeout)?;

        let mut raw_data = vec![];
        loop {
            let (chunk, more) = match Self::recv_chunk(sock) {
                Ok(chunk) => chunk,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    return Err(CliLocalError::TimedOut);
                }
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                    return Err(CliLocalError::TimedOut);
                }
                Err(e) => return Err(e.into()),
            };
            raw_data.extend(chunk);
            if !more {
                break;
            }
            let remaining = deadline.saturating_duration_since(clock::now());
            if remaining.is_zero() {
                return Err(CliLocalError::TimedOut);
            }
            guard.rearm(remaining)?;
        }
        Ok(CliResponse::deserialize(raw_data.as_slice())?)
    }
}

/// Auxiliary type to support recv timeouts.
struct ReadTimeout<'a> {
    sock: &'a UnixDatagram,
    previous: Option<Duration>,
}
impl<'a> ReadTimeout<'a> {
    /// Build a `ReadTimeout` that stores the current socket read timeout and
    /// sets it to the provided one. Passing `None` to set_read_timeout
    /// disables the timeout.
    fn arm(sock: &'a UnixDatagram, timeout: Duration) -> Result<Self, std::io::Error> {
        let previous = sock.read_timeout()?;
        sock.set_read_timeout(Some(timeout))?;
        Ok(Self { sock, previous })
    }
    /// Adjust the socket read timeout, depending on the time left
    /// This method returns an error if timeout is zero.
    fn rearm(&self, timeout: Duration) -> Result<(), std::io::Error> {
        self.sock.set_read_timeout(Some(timeout))
    }
}
impl Drop for ReadTimeout<'_> {
    fn drop(&mut self) {
        // restore original value
        let _ = self.sock.set_read_timeout(self.previous);
    }
}

#[repr(u16)]
#[derive(
    Debug,
    Clone,
    Copy,
    EnumIter,
    PartialEq,
    Eq,
    strum::FromRepr,
    rkyv::Archive,
    rkyv::Serialize,
    rkyv::Deserialize,
)]
pub enum CliAction {
    Clear = 0,
    Connect,
    Disconnect,
    Help,
    Quit,

    // config
    ShowConfigSummary,

    // config: gateways & communities
    ShowGatewayGroups,
    ShowGatewayCommunities,
    ShowGatewayGroupStatus,
    ShowOverlayMap,

    // config: tracing
    ShowTracingTargets,
    ShowTracingTagGroups,

    // config: vpcs & peerings
    ShowVpc,
    ShowVpcPeerings,
    ShowVpcRouting,

    // router: Eventlog
    RouterEventLog,

    // router: cpi
    ShowCpiStats,
    CpiRequestRefresh,

    // router: frrmi
    ShowFrrmiStats,
    ShowFrrmiLastConfig,
    FrrmiApplyLastConfig,

    // router: internal state
    ShowRouterInterfaces,
    ShowRouterInterfaceAddresses,
    ShowRouterVrfs,
    ShowRouterIpv4Routes,
    ShowRouterIpv6Routes,
    ShowRouterIpv4NextHops,
    ShowRouterIpv6NextHops,
    ShowRouterEvpnVrfs,
    ShowRouterEvpnRmacStore,
    ShowRouterEvpnVtep,
    ShowNeighCache,
    ShowRouterIpv4FibEntries,
    ShowRouterIpv6FibEntries,
    ShowRouterIpv4FibGroups,
    ShowRouterIpv6FibGroups,

    // NF: nat
    ShowPortForwarding,
    ShowStaticNat,
    ShowMasquerading,

    // NF: flow table
    ShowFlowTable,

    // NF: flow filter
    ShowFlowFilter,

    // NF: Packet stats
    ShowPacketStats,

    // internal config
    ShowConfigInternal,

    // packet driver status
    ShowDriverStatus,

    ShowTech,

    /* == Not supported: not in the command tree == */
    // pipelines
    ShowPipeline,
    ShowPipelineStages,
    ShowPipelineStats,

    // kernel
    ShowKernelInterfaces,

    /* == Supported again == */
    // DPDK
    ShowDpdkPort,
    ShowDpdkPortStats,

    // auto Prefetch
    Prefetch,

    // packet capture
    CaptureStart,
    CaptureStop,
    ShowCapture,

    // LLDP
    ShowLldpNeighbors,

    // Pluggable modules
    ShowTransceivers,

    // Port links (mstlink)
    ShowLink,

    // Rate limits
    ShowRateLimits,

    // NF: flow table, how full it is
    ShowFlowTableSummary,

    SynProxyOn,
    SynProxyOff,
    ShowSynProxy,
    SynProxyAuto,
}
impl CliAction {
    #[must_use]
    // Tell if a `CliAction` is local
    pub fn is_local(&self) -> bool {
        matches!(
            self,
            Self::Clear | Self::Connect | Self::Disconnect | Self::Help | Self::Quit
        )
    }

    /// Tell if the action can be run as part of `show tech`.
    ///
    /// This match lists all variants to make sure every new action is explicitly classified.
    #[must_use]
    pub const fn is_show_tech_compatible(&self) -> bool {
        match self {
            // Do not run the action recursively
            Self::ShowTech => false,

            // Client-side actions
            Self::Clear | Self::Connect | Self::Disconnect | Self::Help | Self::Quit => false,

            // Internal: for completion data
            Self::Prefetch => false,

            // These actions are not read-only: they change the state of the gateway, or start work
            // that outlives the request
            Self::CpiRequestRefresh
            | Self::FrrmiApplyLastConfig
            | Self::CaptureStart
            | Self::CaptureStop
            | Self::SynProxyOn
            | Self::SynProxyOff
            | Self::SynProxyAuto => false,

            // Views
            Self::ShowSynProxy
            | Self::ShowFlowTableSummary
            | Self::ShowConfigSummary
            | Self::ShowGatewayGroups
            | Self::ShowGatewayCommunities
            | Self::ShowGatewayGroupStatus
            | Self::ShowOverlayMap
            | Self::ShowTracingTargets
            | Self::ShowTracingTagGroups
            | Self::ShowVpc
            | Self::ShowVpcPeerings
            | Self::ShowVpcRouting
            | Self::ShowRouterInterfaces
            | Self::ShowRouterInterfaceAddresses
            | Self::ShowRouterVrfs
            | Self::ShowRouterIpv4Routes
            | Self::ShowRouterIpv6Routes
            | Self::ShowRouterIpv4NextHops
            | Self::ShowRouterIpv6NextHops
            | Self::ShowRouterEvpnVrfs
            | Self::ShowRouterEvpnRmacStore
            | Self::ShowRouterEvpnVtep
            | Self::ShowNeighCache
            | Self::ShowRouterIpv4FibEntries
            | Self::ShowRouterIpv6FibEntries
            | Self::ShowRouterIpv4FibGroups
            | Self::ShowRouterIpv6FibGroups
            | Self::ShowPortForwarding
            | Self::ShowStaticNat
            | Self::ShowMasquerading
            | Self::ShowFlowTable
            | Self::ShowFlowFilter
            | Self::ShowPacketStats
            | Self::ShowConfigInternal
            | Self::ShowDriverStatus
            | Self::ShowPipeline
            | Self::ShowPipelineStages
            | Self::ShowPipelineStats
            | Self::ShowKernelInterfaces
            | Self::ShowDpdkPort
            | Self::ShowDpdkPortStats
            | Self::ShowLldpNeighbors
            | Self::ShowTransceivers
            | Self::ShowLink
            | Self::ShowRateLimits
            | Self::ShowFrrmiStats
            | Self::ShowFrrmiLastConfig
            | Self::ShowCpiStats
            | Self::RouterEventLog => true,

            // Not strictly read-only: it may collect a capture writer that has finished, but that's
            // acceptable; in particular, CaptureStop still returns its report even if we ran
            // ShowCapture as part of "show tech"
            Self::ShowCapture => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clock::Duration;
    use rand::RngExt;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::linux::net::SocketAddrExt;
    use std::thread;

    /// Build a `CliRequest` that exercises every `RequestArgs` field so the
    /// round-trip covers `Option`, `String`, `IpAddr`, `u32`, and enum
    /// variants — the types most likely to contain alignment-sensitive
    /// archived representations.
    fn sample_request() -> CliRequest {
        CliRequest::new(
            CliAction::ShowRouterIpv4Routes,
            RequestArgs {
                address: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                prefix: Some((IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 24)),
                prefix_len: Some(24),
                vpc: Some("vpc-1".into()),
                vrfid: Some(42),
                vni: Some(10_100),
                ifname: Some("eth0".into()),
                protocol: Some(RouteProtocol::Bgp),
                mac: Some("02:00:00:00:00:01".into()),
                selector: Some(PrefetchSelector::Vpcs),
                capture_ingress: Some(CaptureVpc::Named("vpc-1".into())),
                capture_egress: Some(CaptureVpc::Any),
                capture_packets: Some(1_000),
                capture_seconds: Some(30),
                capture_sample: Some(10),
                capture_file: Some("/var/tmp/gw.pcapng".into()),
                capture_dir: Some("/var/tmp".into()),
                capture_snaplen: Some(256),
            },
        )
    }

    /// Build a `CliResponse` that carries both the nested `CliRequest` and a
    /// non-trivial `Ok(String)` result.
    fn sample_response() -> CliResponse {
        CliResponse::from_request_ok(sample_request(), "some result data".into())
    }

    #[test]
    fn request_round_trip() {
        let original = sample_request();
        let bytes = original.serialize().expect("serialize");
        let got = CliRequest::deserialize(&bytes).expect("deserialize");
        assert_eq!(got, original);
    }

    #[test]
    fn response_round_trip() {
        let original = sample_response();
        let bytes = original.serialize().expect("serialize");
        let got = CliResponse::deserialize(&bytes).expect("deserialize");
        assert_eq!(got, original);
    }

    /// Simulate the misalignment that `BytesMut::split_to` caused: prepend
    /// between 1 and `SerializerVec::ALIGNMENT - 1` junk bytes so the rkyv
    /// payload starts at every possible sub-alignment offset.  The
    /// `AlignedVec` copy in `deserialize` must correct each one.
    #[test]
    fn request_deserialize_from_misaligned_buffer() {
        let bytes = sample_request().serialize().expect("serialize");
        for offset in 1..SerializerVec::ALIGNMENT {
            let mut shifted = vec![0xFFu8; offset];
            shifted.extend_from_slice(&bytes);
            let got = CliRequest::deserialize(&shifted[offset..])
                .unwrap_or_else(|_| panic!("deserialize failed at offset {offset}"));
            assert_eq!(got, sample_request());
        }
    }

    /// Same misalignment sweep for `CliResponse`.
    #[test]
    fn response_deserialize_from_misaligned_buffer() {
        let bytes = sample_response().serialize().expect("serialize");
        for offset in 1..SerializerVec::ALIGNMENT {
            let mut shifted = vec![0xFFu8; offset];
            shifted.extend_from_slice(&bytes);
            let got = CliResponse::deserialize(&shifted[offset..])
                .unwrap_or_else(|_| panic!("deserialize failed at offset {offset}"));
            assert_eq!(got, sample_response());
        }
    }

    fn generate_big_response_data(random: usize) -> String {
        let data = "DATA";
        data.repeat(random)
    }

    fn generate_big_response(data: String) -> CliResponse {
        CliResponse::from_request_ok(sample_request(), data)
    }

    /// Open 2 sockets, one for dataplane and one for cli. Spawn a thread representing dataplane.
    /// Send dataplane a request and receive a big response from it.
    #[test]
    #[cfg_attr(
        emulated,
        ignore = "Unix sockets unsupported under miri / flaky under qemu-user"
    )]
    fn test_communications() {
        const DP_PATH: &str = "/tmp/dpsock";
        const CLI_PATH: &str = "/tmp/clisock";
        let _ = std::fs::remove_file(DP_PATH);
        let _ = std::fs::remove_file(CLI_PATH);

        let dpsock = UnixDatagram::bind(DP_PATH).unwrap();
        dpsock.set_nonblocking(true).unwrap();

        let clisock = UnixDatagram::bind(CLI_PATH).unwrap();
        clisock.set_nonblocking(false).unwrap();
        clisock.connect(DP_PATH).unwrap();

        // generate reponse data with random length
        let mut rng = rand::rng();
        let random_repeat = rng.random_range(100 * CLI_MSG_CHUNK_SIZE..CLI_MSG_CHUNK_SIZE * 10_000);
        let response_data = generate_big_response_data(random_repeat);
        let response_data_len = response_data.len();

        thread::spawn(move || {
            let mut cache = IoCache::new();
            let mut send_attempted = false;
            let response = generate_big_response(response_data.clone());
            loop {
                if send_attempted {
                    // send from cache if we already called send()
                    cache.drain(&dpsock);
                    thread::sleep(Duration::from_millis(10));
                } else {
                    match CliRequest::recv(&dpsock) {
                        Ok((peer, _request)) => {
                            response.send(&peer, &dpsock, &mut cache).unwrap();
                            send_attempted = true;
                            // from now on, send from cache
                        }
                        Err(_) => thread::sleep(Duration::from_millis(100)),
                    }
                }
                if send_attempted && cache.is_empty() {
                    break;
                }
            }
        });

        // send request
        let request = sample_request();
        request.send(&clisock).unwrap();

        // receive response
        let response = CliResponse::recv_sync(&clisock).unwrap();
        let data = response.result.unwrap();
        assert_eq!(data.len(), response_data_len);
    }

    /// Send `num` chunks, `every` apart, all flagged as "more chunks follow",
    /// so that the receiver never sees the end of the message.
    fn chunk_sender(sock: UnixDatagram, num: usize, every: Duration) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            for n in 0..num {
                let mut raw = vec![0xAAu8; 16];
                raw.push(1);
                println!("Sending chunk {n}");
                if let Err(e) = sock.send(&raw) {
                    println!("Failed to send chunk: {e}");
                    break;
                }
                thread::sleep(every);
            }
        })
    }

    #[test]
    #[cfg_attr(emulated, ignore = "Unix sockets unsupported under miri")]
    // Test that recv with timeout expires after the timeout and not before
    fn recv_with_timeout_unblocks_on_timeout() {
        let addr = std::os::unix::net::SocketAddr::from_abstract_name("sock-1").unwrap();
        let sock = UnixDatagram::bind_addr(&addr).expect("cli sock should bind");
        let timeout = Duration::from_millis(200);

        let start = clock::now();
        let err = CliResponse::recv_sync_timeout(&sock, timeout).expect_err("should time out");
        let elapsed = clock::elapsed(start);

        assert!(matches!(err, CliLocalError::TimedOut));
        assert!(elapsed >= timeout, "gave up after only {elapsed:?}");
        assert!(elapsed < timeout * 10, "overshot the budget: {elapsed:?}");
    }

    /// The budget covers the whole message, not each chunk: a peer that keeps
    /// sending "more chunks follow" just under the timeout must not be able to
    /// stretch the call indefinitely.  It also must not disturb the read
    /// timeout the socket already carried.
    #[test]
    #[cfg_attr(emulated, ignore = "Unix sockets unsupported under miri")]
    fn recv_timeout_budget_is_not_renewed_per_chunk() {
        const PREVIOUS: Duration = Duration::from_secs(7); // initial timeout set on receiving socket

        let cli_addr = std::os::unix::net::SocketAddr::from_abstract_name("sock-2").unwrap();
        let clisock = UnixDatagram::bind_addr(&cli_addr).expect("cli sock should bind");
        clisock
            .set_read_timeout(Some(PREVIOUS))
            .expect("should succeed");

        let dataplane = UnixDatagram::unbound().expect("peer sock should open");
        dataplane
            .connect_addr(&cli_addr)
            .expect("peer should connect");

        let sender = chunk_sender(dataplane, 10, Duration::from_millis(100));

        let timeout = Duration::from_millis(350);
        let start = clock::now();
        let err = CliResponse::recv_sync_timeout(&clisock, timeout).expect_err("should time out");
        let elapsed = clock::elapsed(start);

        assert!(matches!(err, CliLocalError::TimedOut), "got {err}");
        assert!(elapsed >= timeout, "gave up after only {elapsed:?}");
        assert!(
            elapsed < timeout * 2,
            "budget renewed per chunk: {elapsed:?}"
        );
        assert_eq!(
            clisock.read_timeout().expect("read timeout should be read"),
            Some(PREVIOUS),
            "the read timeout of the socket should be restored"
        );

        drop(clisock);
        sender.join().expect("chunk sender should not panic");
    }

    /// A multi-chunk response that arrives inside the budget is returned whole,
    /// and the socket is left without a read timeout, as it was found.
    #[test]
    #[cfg_attr(emulated, ignore = "Unix sockets unsupported under miri")]
    fn recv_timeout_returns_response_within_budget() {
        let cli_addr = std::os::unix::net::SocketAddr::from_abstract_name("sock-3").unwrap();
        let dp_addr = std::os::unix::net::SocketAddr::from_abstract_name("dpsock").unwrap();

        let clisock = UnixDatagram::bind_addr(&cli_addr).expect("cli sock should bind");
        let dpsock = UnixDatagram::bind_addr(&dp_addr).expect("dp sock should bind");

        let response_data = generate_big_response_data(10 * CLI_MSG_CHUNK_SIZE);
        let response_data_len = response_data.len();

        let sender = thread::spawn(move || {
            let mut cache = IoCache::new();
            generate_big_response(response_data)
                .send(&cli_addr, &dpsock, &mut cache)
                .expect("response should be sent");
        });

        let timeout = Duration::from_secs(10);
        let response = CliResponse::recv_sync_timeout(&clisock, timeout);
        sender.join().expect("sender should not panic");
        let response = response.expect("response should arrive before the timeout");

        assert_eq!(
            response.result.expect("ok response").len(),
            response_data_len
        );

        // check that the read timeout on the socket remains as it was
        assert_eq!(
            clisock
                .read_timeout()
                .expect("read timeout should remain unset"),
            None,
        );
    }
}
