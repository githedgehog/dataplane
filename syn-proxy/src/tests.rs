// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Connections through the SYN proxy stages, with the ICMP error handler, flow lookup and flow
//! tracking stages around them, as in the gateway's pipeline.

use crate::FlowTableThresholds;
use crate::{SynCookieChecker, SynProxy, SynProxyControl, SynProxyMode};
use concurrency::sync::Arc;
use concurrency::sync::atomic::{AtomicBool, Ordering};
use flow_entry::flow_table::{FlowLookup, FlowTable, WorkerFlowTable};
use nat::{FlowTracker, IcmpErrorHandler};
use net::buffer::{PacketBufferMut, TestBuffer};
use net::checksum::Checksum;
use net::flows::{AtomicConnState, ConnState};
use net::headers::builder::HeaderStack;
use net::headers::{EmbeddedTransport, TryEmbeddedTransport, TryIpv4Mut, TryTcp};
use net::icmp4::Icmp4DestUnreachable;
use net::packet::test_utils::assert_checksum_current_or_refresh_requested;
use net::packet::{DoneReason, Packet, VpcDiscriminant};
use net::tcp::{Tcp, TcpFlags, TcpMss, TcpOption, TcpPort, TruncatedTcp};
use net::vxlan::Vni;
use pipeline::{DynNetworkFunction, DynPipeline, NetworkFunction};

// The rate limiter pulls in dpdk-sys, which does not build for miri
#[cfg(not(miri))]
mod with_rate_limiter;

const CLIENT: &str = "10.0.0.1";
const SERVER: &str = "10.1.0.2";
const CLIENT_ROUTER: &str = "10.0.0.254";
const SERVER_ROUTER: &str = "10.1.0.254";
const CLIENT_PORT: u16 = 40000;
const SERVER_PORT: u16 = 80;
const CLIENT_ISN: u32 = 1000;
const SERVER_ISN: u32 = 0xffff_fff0; // wraps around while the server sends
const MSS: u16 = 1460;

fn vpcd(vni: u32) -> VpcDiscriminant {
    VpcDiscriminant::from_vni(Vni::new_checked(vni).unwrap())
}

fn client_vpcd() -> VpcDiscriminant {
    vpcd(100)
}

fn server_vpcd() -> VpcDiscriminant {
    vpcd(200)
}

// Stand-in for the flow filter: route packets of the client to the server's VPC and back, and
// request flow tracking if the peering is tracked.
struct Peering {
    tracked: Arc<AtomicBool>,
}

impl<Buf: PacketBufferMut> NetworkFunction<Buf> for Peering {
    fn process_burst(&mut self, burst: &mut Vec<Packet<Buf>>) {
        for packet in burst.iter_mut() {
            let meta = packet.meta_mut();
            if meta.dst_vpcd.is_none() {
                meta.dst_vpcd = if meta.src_vpcd == Some(client_vpcd()) {
                    Some(server_vpcd())
                } else {
                    Some(client_vpcd())
                };
                meta.set_forced_flow_tracking(self.tracked.load(Ordering::Relaxed));
            }
        }
    }
}

// Stand-in for the ACL stage, between the two stages of the proxy: drop all packets if told so.
struct Acl {
    drops: Arc<AtomicBool>,
}

impl<Buf: PacketBufferMut> NetworkFunction<Buf> for Acl {
    fn process_burst(&mut self, burst: &mut Vec<Packet<Buf>>) {
        if self.drops.load(Ordering::Relaxed) {
            for packet in burst.iter_mut() {
                packet.done(DoneReason::AclDropped);
            }
        }
    }
}

struct Gateway {
    proxy: SynProxyControl,
    table: Arc<FlowTable>,
    tracked: Arc<AtomicBool>,
    acl_drops: Arc<AtomicBool>,
    pipeline: DynPipeline<'static, TestBuffer>,
}

impl Gateway {
    fn new() -> Self {
        Self::build(None, SynProxyMode::On)
    }

    // A gateway with the proxy in auto mode
    fn auto() -> Self {
        Self::build(None, SynProxyMode::Auto)
    }

    // A gateway with the proxy in `mode`, and `rate_limiter`, if any, between the ACL stage and the
    // proxy, as in the gateway's pipeline.
    fn build(
        rate_limiter: Option<Box<dyn DynNetworkFunction<TestBuffer>>>,
        mode: SynProxyMode,
    ) -> Self {
        let table = Arc::new(FlowTable::default());
        let proxy = SynProxyControl::with_flow_table(table.clone());
        proxy.set_mode(mode, "for the test");
        let tracked = Arc::new(AtomicBool::new(true));
        let acl_drops = Arc::new(AtomicBool::new(false));
        let pipeline = DynPipeline::new()
            .add_stage(IcmpErrorHandler::new(table.clone()))
            .add_stage(FlowLookup::new("flow-lookup", table.clone()))
            .add_stage(Peering {
                tracked: tracked.clone(),
            })
            .add_stage(SynCookieChecker::new("syn-cookie-checker", proxy.clone()))
            .add_stage(Acl {
                drops: acl_drops.clone(),
            });
        let pipeline = match rate_limiter {
            Some(rate_limiter) => pipeline.add_stage_dyn(rate_limiter),
            None => pipeline,
        };
        let pipeline = pipeline
            .add_stage(SynProxy::new("syn-proxy", proxy.clone()))
            .add_stage(FlowTracker::new(
                "flow-tracker",
                WorkerFlowTable::new(table.clone()),
            ));
        Self {
            proxy,
            table,
            tracked,
            acl_drops,
            pipeline,
        }
    }

    // Change whether the peering between the client and the server is tracked.
    fn set_tracked(&self, tracked: bool) {
        self.tracked.store(tracked, Ordering::Relaxed);
    }

    // Process a packet, and return what the gateway sends, without dropped packets.
    fn process(&mut self, packet: Packet<TestBuffer>) -> Vec<Packet<TestBuffer>> {
        self.process_burst(vec![packet])
    }

    // Process packets in one burst, and return what the gateway sends, without dropped packets.
    fn process_burst(&mut self, packets: Vec<Packet<TestBuffer>>) -> Vec<Packet<TestBuffer>> {
        let out: Vec<_> = self.pipeline.process(packets).collect();
        for packet in &out {
            assert_checksum_current_or_refresh_requested(packet);
        }
        out.into_iter()
            .filter(|packet| {
                packet.get_done().is_none() || packet.get_done() == Some(DoneReason::Delivered)
            })
            .collect()
    }

    // Process a packet, and return the single packet the gateway sends.
    fn process_one(&mut self, packet: Packet<TestBuffer>) -> Packet<TestBuffer> {
        let mut out = self.process(packet);
        assert_eq!(out.len(), 1, "expected one packet, got {out:?}");
        out.remove(0)
    }

    fn flows(&self) -> usize {
        self.table.len().unwrap()
    }

    // The connection states of the flows in the table.
    fn conn_states(&self) -> Vec<ConnState> {
        let mut states = Vec::new();
        drop(self.table.for_each_flow(|_, flow| {
            states.extend(flow.conn_state().map(AtomicConnState::load));
        }));
        states
    }
}

fn segment(
    from_client: bool,
    flags: TcpFlags,
    seq: u32,
    ack: u32,
    window: u16,
    options: &[TcpOption],
    data: &[u8],
) -> Packet<TestBuffer> {
    segment_on_port(
        CLIENT_PORT,
        from_client,
        flags,
        seq,
        ack,
        window,
        options,
        data,
    )
}

// A segment of a connection from another port of the client.
#[allow(clippy::too_many_arguments)]
fn segment_on_port(
    client_port: u16,
    from_client: bool,
    flags: TcpFlags,
    seq: u32,
    ack: u32,
    window: u16,
    options: &[TcpOption],
    data: &[u8],
) -> Packet<TestBuffer> {
    let (src, dst, sport, dport, vpcd) = if from_client {
        (CLIENT, SERVER, client_port, SERVER_PORT, client_vpcd())
    } else {
        (SERVER, CLIENT, SERVER_PORT, client_port, server_vpcd())
    };
    let mut packet = HeaderStack::new()
        .eth_macs([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4_addrs(src, dst)
        .tcp_ports(sport, dport)
        .with(|tcp| {
            tcp.set_flags(flags)
                .set_sequence_number(seq)
                .set_ack_number(ack)
                .set_window_size(window)
                .set_options(options)
                .unwrap();
        })
        .build_packet_with_payload(data)
        .unwrap();
    packet.meta_mut().src_vpcd = Some(vpcd);
    packet.meta_mut().set_overlay(true);
    packet
}

fn client_syn() -> Packet<TestBuffer> {
    let options = [
        TcpOption::Mss(TcpMss::new(MSS).unwrap()),
        TcpOption::SackPermitted,
        TcpOption::WindowScale(7),
    ];
    segment(true, TcpFlags::SYN, CLIENT_ISN, 0, 64000, &options, &[])
}

fn tcp(packet: &Packet<TestBuffer>) -> &Tcp {
    packet.try_tcp().unwrap()
}

fn assert_segment(
    packet: &Packet<TestBuffer>,
    to_client: bool,
    flags: TcpFlags,
    seq: u32,
    ack: u32,
    window: u16,
) {
    let (src, dst, vpcd) = if to_client {
        (SERVER, CLIENT, client_vpcd())
    } else {
        (CLIENT, SERVER, server_vpcd())
    };
    assert_eq!(packet.ip_source(), Some(src.parse().unwrap()));
    assert_eq!(packet.ip_destination(), Some(dst.parse().unwrap()));
    assert_eq!(packet.meta().dst_vpcd, Some(vpcd));
    let tcp = tcp(packet);
    assert_eq!(tcp.flags(), flags, "{tcp:?}");
    assert_eq!(tcp.sequence_number(), seq, "{tcp:?}");
    assert_eq!(tcp.ack_number(), ack, "{tcp:?}");
    assert_eq!(tcp.window_size(), window, "{tcp:?}");
}

// The ACK with which the client echoes the cookie.
fn client_ack(cookie: u32) -> Packet<TestBuffer> {
    client_ack_on_port(CLIENT_PORT, cookie)
}

// The proxy answers the SYN with a cookie, and creates no flow. Return the cookie.
fn handshake_with_client(gw: &mut Gateway) -> u32 {
    let syn_ack = gw.process_one(client_syn());
    let cookie = tcp(&syn_ack).sequence_number();
    let ack = CLIENT_ISN + 1;
    assert_segment(
        &syn_ack,
        true,
        TcpFlags::SYN | TcpFlags::ACK,
        cookie,
        ack,
        0,
    );
    assert_eq!(tcp(&syn_ack).mss(), Some(TcpMss::new(MSS).unwrap()));
    assert!(syn_ack.meta().flow_info.is_none());
    assert_eq!(gw.flows(), 0);
    cookie
}

// The client echoes the cookie, and the proxy sends the SYN to the server, with flows.
fn handshake_with_server(gw: &mut Gateway, cookie: u32) {
    let syn = gw.process_one(client_ack(cookie));
    assert_segment(&syn, false, TcpFlags::SYN, CLIENT_ISN, 0, 512);
    assert_eq!(tcp(&syn).mss(), Some(TcpMss::new(MSS).unwrap()));
    assert_eq!(gw.flows(), 2);
}

// The server accepts: the proxy acknowledges its SYN-ACK, and gives its window to the client.
fn server_accepts(gw: &mut Gateway, cookie: u32) {
    let syn_ack = segment(
        false,
        TcpFlags::SYN | TcpFlags::ACK,
        SERVER_ISN,
        CLIENT_ISN + 1,
        30000,
        &[TcpOption::Mss(TcpMss::new(MSS).unwrap())],
        &[],
    );
    let out = gw.process(syn_ack);
    assert_eq!(out.len(), 2, "{out:?}");
    let ack = CLIENT_ISN + 1;
    assert_segment(&out[0], true, TcpFlags::ACK, cookie + 1, ack, 30000);
    let server_ack = SERVER_ISN.wrapping_add(1);
    assert_segment(&out[1], false, TcpFlags::ACK, ack, server_ack, 512);
    assert_eq!(gw.proxy.counters().connections.load(Ordering::Relaxed), 1);
    // Both handshakes are complete, without another ACK from the client
    assert_eq!(gw.conn_states(), [ConnState::Established; 2]);
}

#[tokio::test]
async fn connection_through_the_proxy() {
    let mut gw = Gateway::new();
    let cookie = handshake_with_client(&mut gw);
    handshake_with_server(&mut gw, cookie);
    server_accepts(&mut gw, cookie);
    let ack = CLIENT_ISN + 1;
    let server_ack = SERVER_ISN.wrapping_add(1);

    // Data from the client: its acknowledgment number moves to the server's sequence space
    let data = segment(true, TcpFlags::ACK, ack, cookie + 1, 512, &[], b"GET /");
    let out = gw.process_one(data);
    assert_segment(&out, false, TcpFlags::ACK, ack, server_ack, 512);
    assert_eq!(out.payload_len(), 5);

    // Data from the server: its sequence number moves to the client's sequence space
    let flags = TcpFlags::ACK | TcpFlags::PSH;
    let data = segment(
        false,
        flags,
        server_ack,
        ack + 5,
        30000,
        &[],
        b"200 OK, and more",
    );
    let out = gw.process_one(data);
    assert_segment(&out, true, flags, cookie + 1, ack + 5, 30000);
    let data = segment(
        false,
        flags,
        server_ack.wrapping_add(16),
        ack + 5,
        30000,
        &[],
        b"!",
    );
    let out = gw.process_one(data);
    assert_segment(&out, true, flags, cookie + 17, ack + 5, 30000);

    // Our ACK to the server got lost: the server sends its SYN-ACK again, and we answer again
    let syn_ack = segment(
        false,
        TcpFlags::SYN | TcpFlags::ACK,
        SERVER_ISN,
        CLIENT_ISN + 1,
        30000,
        &[],
        &[],
    );
    let out = gw.process_one(syn_ack);
    assert_segment(&out, false, TcpFlags::ACK, ack, server_ack, 512);

    // A SYN-ACK with another initial sequence number is not a retransmission: drop it
    let syn_ack = segment(
        false,
        TcpFlags::SYN | TcpFlags::ACK,
        SERVER_ISN.wrapping_add(100),
        CLIENT_ISN + 1,
        30000,
        &[],
        &[],
    );
    assert!(gw.process(syn_ack).is_empty());
    assert_eq!(gw.proxy.counters().connections.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn server_refuses_connection() {
    let mut gw = Gateway::new();
    let cookie = handshake_with_client(&mut gw);
    handshake_with_server(&mut gw, cookie);

    let flags = TcpFlags::RST | TcpFlags::ACK;
    let rst = segment(false, flags, 0, CLIENT_ISN + 1, 0, &[], &[]);
    let rst = gw.process_one(rst);
    assert_segment(&rst, true, TcpFlags::RST, cookie + 1, 0, 0);
    let refused = &gw.proxy.counters().connections_refused;
    assert_eq!(refused.load(Ordering::Relaxed), 1);
}

// While the server has not answered, packets from the client make the proxy send the SYN again,
// and unexpected packets from the server go nowhere.
#[tokio::test]
async fn pending_connection() {
    let mut gw = Gateway::new();
    let cookie = handshake_with_client(&mut gw);
    handshake_with_server(&mut gw, cookie);

    let probe = segment(true, TcpFlags::ACK, CLIENT_ISN, cookie + 1, 512, &[], &[]);
    let syn = gw.process_one(probe);
    assert_segment(&syn, false, TcpFlags::SYN, CLIENT_ISN, 0, 512);

    let stray = segment(
        false,
        TcpFlags::ACK,
        SERVER_ISN,
        CLIENT_ISN + 1,
        0,
        &[],
        &[],
    );
    assert!(gw.process(stray).is_empty());
    let wrong_ack = segment(
        false,
        TcpFlags::SYN | TcpFlags::ACK,
        SERVER_ISN,
        CLIENT_ISN + 2,
        0,
        &[],
        &[],
    );
    assert!(gw.process(wrong_ack).is_empty());
}

// An ACK without a valid cookie is none of the proxy's business: it may belong to a connection
// that nothing tracks. The proxy lets it through, unchanged, and creates no flow.
#[tokio::test]
async fn ack_without_cookie() {
    let mut gw = Gateway::new();
    let cookie = handshake_with_client(&mut gw);
    let ack = segment(
        true,
        TcpFlags::ACK,
        CLIENT_ISN + 1,
        cookie + 2,
        512,
        &[],
        b"x",
    );
    let out = gw.process_one(ack);
    assert_segment(&out, false, TcpFlags::ACK, CLIENT_ISN + 1, cookie + 2, 512);
    assert_eq!(out.payload_len(), 1);
    assert_eq!(gw.flows(), 0);
}

// With the proxy off, SYNs go through. Cookies sent before remain valid for a while.
#[tokio::test]
async fn proxy_off() {
    let mut gw = Gateway::new();
    let cookie = handshake_with_client(&mut gw);
    gw.proxy.set_mode(SynProxyMode::Off, "for the test");
    handshake_with_server(&mut gw, cookie);

    // The flow tracker creates flows for the SYN, as without the proxy
    let mut gw = Gateway::new();
    gw.proxy.set_mode(SynProxyMode::Off, "for the test");
    let syn = gw.process_one(client_syn());
    assert_segment(&syn, false, TcpFlags::SYN, CLIENT_ISN, 0, 64000);
    assert_eq!(gw.flows(), 2);
}

// The proxy leaves alone connections that get no flows: they put no pressure on the flow table.
#[tokio::test]
async fn untracked_peering() {
    let mut gw = Gateway::new();
    gw.set_tracked(false);
    let syn = gw.process_one(client_syn());
    assert_segment(&syn, false, TcpFlags::SYN, CLIENT_ISN, 0, 64000);
    assert_eq!(gw.flows(), 0);
    let sent = gw.proxy.counters().cookies_sent.load(Ordering::Relaxed);
    assert_eq!(sent, 0);
}

// If the peering stops being tracked between the SYN and the ACK, the proxy no longer checks the
// cookie: the ACK goes to the server, which resets the connection, and the client tries again.
#[tokio::test]
async fn peering_untracked_after_the_syn() {
    let mut gw = Gateway::new();
    let cookie = handshake_with_client(&mut gw);
    gw.set_tracked(false);
    let out = gw.process_one(client_ack(cookie));
    assert_segment(&out, false, TcpFlags::ACK, CLIENT_ISN + 1, cookie + 1, 512);
    assert_eq!(gw.flows(), 0);
    let accepted = gw.proxy.counters().cookies_accepted.load(Ordering::Relaxed);
    assert_eq!(accepted, 0);
}

// If the flow table is full, the proxy cannot keep the state of the connection: it drops the SYN
// for the server, and the client tries again while its cookie is valid.
#[tokio::test]
async fn flow_table_full() {
    let mut gw = Gateway::new();
    let cookie = handshake_with_client(&mut gw);
    gw.table.set_capacity(0);
    assert!(gw.process(client_ack(cookie)).is_empty());
    assert_eq!(gw.flows(), 0);

    gw.table.set_capacity(FlowTable::DEFAULT_CAPACITY);
    handshake_with_server(&mut gw, cookie);
}

// Two handshakes for one 5-tuple, with different initial sequence numbers, complete in the same
// burst. The first one opens the connection, the second one cannot use its flows.
#[tokio::test]
async fn two_handshakes_in_one_burst() {
    let mut gw = Gateway::new();
    let cookie = handshake_with_client(&mut gw);
    let isn = CLIENT_ISN + 1000;
    let options = [TcpOption::Mss(TcpMss::new(MSS).unwrap())];
    let syn = segment(true, TcpFlags::SYN, isn, 0, 64000, &options, &[]);
    let other_cookie = tcp(&gw.process_one(syn)).sequence_number();
    let other_ack = segment(
        true,
        TcpFlags::ACK,
        isn + 1,
        other_cookie + 1,
        512,
        &[],
        &[],
    );

    let out = gw.process_burst(vec![client_ack(cookie), other_ack]);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_segment(&out[0], false, TcpFlags::SYN, CLIENT_ISN, 0, 512);
    assert_eq!(gw.flows(), 2);
    server_accepts(&mut gw, cookie);
}

// Cookies count as accepted only once the ACL and rate-limit stages let the connection through.
#[tokio::test]
async fn cookie_dropped_by_acl() {
    let mut gw = Gateway::new();
    let proxy = gw.proxy.clone();
    let accepted = || proxy.counters().cookies_accepted.load(Ordering::Relaxed);
    let cookie = handshake_with_client(&mut gw);
    gw.acl_drops.store(true, Ordering::Relaxed);
    assert!(gw.process(client_ack(cookie)).is_empty());
    assert_eq!(accepted(), 0);
    assert_eq!(gw.flows(), 0);

    gw.acl_drops.store(false, Ordering::Relaxed);
    handshake_with_server(&mut gw, cookie);
    assert_eq!(accepted(), 1);
}

// The proxy cannot answer a SYN in a fragment, it lets it through.
#[tokio::test]
async fn fragmented_syn() {
    let mut gw = Gateway::new();
    let mut syn = client_syn();
    syn.try_ipv4_mut().unwrap().set_more_fragments(true);
    let syn = gw.process_one(syn);
    assert_segment(&syn, false, TcpFlags::SYN, CLIENT_ISN, 0, 64000);
    let sent = gw.proxy.counters().cookies_sent.load(Ordering::Relaxed);
    assert_eq!(sent, 0);
}

// An ICMP error from a router next to the receiver of a quoted segment, which carries `seq`, `ack`
// and `flags`.
fn icmp_error(quoted_from_client: bool, flags: TcpFlags, seq: u32, ack: u32) -> Packet<TestBuffer> {
    let (src, dst, sport, dport) = if quoted_from_client {
        (CLIENT, SERVER, CLIENT_PORT, SERVER_PORT)
    } else {
        (SERVER, CLIENT, SERVER_PORT, CLIENT_PORT)
    };
    let (router, vpcd) = if quoted_from_client {
        (SERVER_ROUTER, server_vpcd())
    } else {
        (CLIENT_ROUTER, client_vpcd())
    };
    let mut packet = HeaderStack::new()
        .eth_macs([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4_addrs(router, src)
        .icmp4(|_| {})
        .dest_unreachable(|unreachable| *unreachable = Icmp4DestUnreachable::Host)
        .embedded(|inner| {
            inner
                .ipv4(|ip| {
                    ip.set_source(src.parse().unwrap())
                        .set_destination(dst.parse().unwrap());
                })
                .tcp(
                    TcpPort::new_checked(sport).unwrap(),
                    TcpPort::new_checked(dport).unwrap(),
                    |tcp| {
                        tcp.set_flags(flags)
                            .set_sequence_number(seq)
                            .set_ack_number(ack);
                    },
                )
        })
        .build_packet()
        .unwrap();
    packet.meta_mut().src_vpcd = Some(vpcd);
    packet.meta_mut().set_overlay(true);
    packet
}

fn quoted_tcp(packet: &Packet<TestBuffer>) -> &Tcp {
    match packet.try_embedded_transport() {
        Some(EmbeddedTransport::Tcp(TruncatedTcp::FullHeader(tcp))) => tcp,
        other => panic!("no quoted TCP header: {other:?}"),
    }
}

// Process an ICMP error quoting a segment with `seq` and `ack`, and check that its sender gets the
// quote back with `expected_seq` and `expected_ack`, with a valid checksum.
fn check_icmp_error(
    gw: &mut Gateway,
    quoted_from_client: bool,
    flags: TcpFlags,
    (seq, ack): (u32, u32),
    (expected_seq, expected_ack): (u32, u32),
) {
    let out = gw.process_one(icmp_error(quoted_from_client, flags, seq, ack));
    let quoted = quoted_tcp(&out);
    assert_eq!(quoted.sequence_number(), expected_seq, "{quoted:?}");
    assert_eq!(quoted.ack_number(), expected_ack, "{quoted:?}");
    let expected = icmp_error(quoted_from_client, flags, expected_seq, expected_ack);
    assert_eq!(quoted.checksum(), quoted_tcp(&expected).checksum());
}

// ICMP errors quote segments with the numbers that the proxy wrote: the proxy translates them back,
// for the sender of each segment to recognize it.
#[tokio::test]
async fn icmp_errors_quote_the_senders_numbers() {
    let mut gw = Gateway::new();
    let cookie = handshake_with_client(&mut gw);
    handshake_with_server(&mut gw, cookie);
    server_accepts(&mut gw, cookie);
    let client_seq = CLIENT_ISN + 1;
    let server_seq = SERVER_ISN.wrapping_add(1);

    // About a segment from the server, which the proxy moved to the client's sequence space
    let flags = TcpFlags::ACK | TcpFlags::PSH;
    let numbers = (cookie + 1, client_seq);
    check_icmp_error(&mut gw, false, flags, numbers, (server_seq, client_seq));

    // About a segment from the client, whose acknowledgment the proxy moved to the server's space
    let numbers = (client_seq, server_seq);
    check_icmp_error(
        &mut gw,
        true,
        TcpFlags::ACK,
        numbers,
        (client_seq, cookie + 1),
    );

    // Without the ACK flag, the acknowledgment field holds no number to translate
    let numbers = (client_seq, 12345);
    check_icmp_error(&mut gw, true, TcpFlags::RST, numbers, numbers);
}

// Before the server answers, the proxy translates nothing, in quotes either.
#[tokio::test]
async fn icmp_error_on_pending_connection() {
    let mut gw = Gateway::new();
    let cookie = handshake_with_client(&mut gw);
    handshake_with_server(&mut gw, cookie);
    let numbers = (CLIENT_ISN, 0);
    check_icmp_error(&mut gw, true, TcpFlags::SYN, numbers, numbers);
}

// The SYN of a connection from another port of the client.
fn client_syn_on_port(port: u16) -> Packet<TestBuffer> {
    let options = [TcpOption::Mss(TcpMss::new(MSS).unwrap())];
    segment_on_port(
        port,
        true,
        TcpFlags::SYN,
        CLIENT_ISN,
        0,
        64000,
        &options,
        &[],
    )
}

// The ACK with which the client echoes a cookie, from another port.
fn client_ack_on_port(port: u16, cookie: u32) -> Packet<TestBuffer> {
    segment_on_port(
        port,
        true,
        TcpFlags::ACK,
        CLIENT_ISN + 1,
        cookie + 1,
        512,
        &[],
        &[],
    )
}

// Tell if the gateway answered a SYN with a cookie, and return the cookie, or sent it on.
fn answered(gw: &mut Gateway, syn: Packet<TestBuffer>) -> Option<u32> {
    let out = gw.process_one(syn);
    let flags = tcp(&out).flags();
    if flags == TcpFlags::SYN | TcpFlags::ACK {
        assert_segment(
            &out,
            true,
            flags,
            tcp(&out).sequence_number(),
            CLIENT_ISN + 1,
            0,
        );
        Some(tcp(&out).sequence_number())
    } else {
        assert_segment(&out, false, TcpFlags::SYN, CLIENT_ISN, 0, 64000);
        None
    }
}

fn counter(counter: &concurrency::sync::atomic::AtomicU64) -> u64 {
    counter.load(Ordering::Relaxed)
}

// In auto mode, the proxy answers all SYNs while the flow table is nearly full, and stays on for
// a while after the table empties. Cookies it sent remain valid after it turns off.
#[tokio::test(start_paused = true)]
async fn auto_mode_follows_the_flow_table() {
    let mut gw = Gateway::auto();
    gw.table.set_capacity(2);

    // The table is empty: the SYN goes through, and its flows fill the table
    assert_eq!(answered(&mut gw, client_syn_on_port(40001)), None);
    assert_eq!(gw.flows(), 2);

    // The table is full: the proxy answers
    let cookie = answered(&mut gw, client_syn_on_port(40002)).unwrap();
    assert_eq!(gw.flows(), 2);
    assert!(gw.proxy.is_active());
    let counters = gw.proxy.counters();
    assert_eq!(counter(&counters.activations), 1);
    assert_eq!(counter(&counters.cookies_over_rate), 0);

    // The table empties, but the proxy stays on for a while
    gw.table.set_capacity(100);
    assert!(answered(&mut gw, client_syn_on_port(40003)).is_some());
    tokio::time::advance(FlowTableThresholds::DEFAULT.min_active()).await;
    assert_eq!(answered(&mut gw, client_syn_on_port(40004)), None);
    assert!(!gw.proxy.is_active());

    // The cookie sent while the proxy was on is still valid
    let syn = gw.process_one(client_ack_on_port(40002, cookie));
    assert_eq!(tcp(&syn).flags(), TcpFlags::SYN);
    assert_eq!(tcp(&syn).sequence_number(), CLIENT_ISN);
    assert_eq!(counter(&gw.proxy.counters().cookies_accepted), 1);
}

// In auto mode, the proxy answers the SYNs that a rate limiter flagged as over a committed rate,
// and lets the others through.
#[tokio::test(start_paused = true)]
async fn auto_mode_answers_syns_over_rate() {
    let mut gw = Gateway::auto();
    let mut syn = client_syn();
    syn.meta_mut().set_syn_over_rate(true);
    let syn_ack = gw.process_one(syn);
    let cookie = tcp(&syn_ack).sequence_number();
    let flags = TcpFlags::SYN | TcpFlags::ACK;
    assert_segment(&syn_ack, true, flags, cookie, CLIENT_ISN + 1, 0);
    assert_eq!(gw.flows(), 0);
    let counters = gw.proxy.counters();
    assert_eq!(counter(&counters.cookies_over_rate), 1);
    assert_eq!(counter(&counters.activations), 0);

    // The handshake completes through the proxy, although the proxy is not on
    handshake_with_server(&mut gw, cookie);
    server_accepts(&mut gw, cookie);

    // A SYN within the committed rate goes through
    assert_eq!(answered(&mut gw, client_syn_on_port(40001)), None);
}
