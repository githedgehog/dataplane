// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! A stage keeping from the kernel what the underlay has no business sending it.
//!
//! The kernel behind the dataplane's ports runs the control plane, but it is also the host's
//! stack: anything listening on a wildcard address (SSH, metrics, ...) would answer on the
//! traffic-bearing interfaces too. Only the protocols the control plane runs over those
//! interfaces get through.

use net::buffer::PacketBufferMut;
use net::eth::Eth;
use net::eth::ethtype::EthType;
use net::headers::{Headers, Net, Transport, TryHeaders};
use net::packet::{DoneReason, Packet};
use net::vlan::Vlan;
use pipeline::NetworkFunction;
#[allow(unused)]
use tracing::{debug, trace};
use traffic_control::{BFD_MULTIHOP, BFD_SINGLE_HOP, BGP, RAFT_TCP_PORT};

use tracectl::trace_target;
trace_target!("local-filter", LevelFilter::WARN, &["pipeline"]);

/// Whether the kernel may receive the packet `headers` were parsed from, once the datapath has
/// found it addressed to the gateway.
///
/// Admitted are:
///
/// - ARP and LLDP, judged by the innermost Ethernet type the parser reached;
/// - `ICMP` and `ICMPv6`: neighbour discovery, path MTU discovery, ping;
/// - BGP: TCP to port 179, or from port 179 for sessions the gateway opened, except for connection
///   requests (SYN without ACK), which could otherwise reach any port from source port 179;
/// - Raft between gateways, like BGP but on port [`RAFT_TCP_PORT`];
/// - BFD control packets, single hop and multihop.
///
/// Everything else is refused, including fragments that are not the first of their packet (whose
/// transport header is in another fragment) and any packet whose transport header did not parse.
/// So is any frame whose IP header did not parse, whatever the reason: a VLAN tag with ID 0, which
/// the parser rejects but Linux accepts as a priority tag, would otherwise carry anything.
///
/// A new protocol for the control plane to run over the ports must be added here, as well as to the
/// classes of the traffic-control crate, which steer control traffic to the control queues. A test
/// checks that whatever those classes take is admitted here.
///
/// The check is stateless, on purpose: it keeps no flows, and a packet is judged on its own
/// headers. Unlike the traffic-control classes, it does not look at addresses: neighbours a listen
/// range admits, or reached over an interface, are not known in advance. Being stateless, it also
/// drops the replies to anything the host starts over the ports, other than BGP sessions and BFD.
/// The host's own traffic (Kubernetes, NTP, image pulls) goes to the control node over the
/// management interface.
#[must_use]
pub fn admits(headers: &Headers) -> bool {
    let Some(net) = headers.net() else {
        let ether_type = headers
            .vlan()
            .last()
            .map(Vlan::inner_ethtype)
            .or_else(|| headers.eth().map(Eth::ether_type));
        return ether_type.is_some_and(|t| t == EthType::ARP || t == EthType::LLDP);
    };
    if headers.is_non_first_fragment() {
        return false;
    }
    match (net, headers.transport()) {
        (Net::Ipv4(_), Some(Transport::Icmp4(_))) | (Net::Ipv6(_), Some(Transport::Icmp6(_))) => {
            true
        }
        (_, Some(Transport::Tcp(tcp))) => {
            let (src, dst) = (tcp.source().as_u16(), tcp.destination().as_u16());
            let connection_request = tcp.syn() && !tcp.ack();
            [BGP, RAFT_TCP_PORT]
                .iter()
                .any(|&port| dst == port || (src == port && !connection_request))
        }
        (_, Some(Transport::Udp(udp))) => {
            let dst = udp.destination().as_u16();
            dst == BFD_SINGLE_HOP || dst == BFD_MULTIHOP
        }
        _ => false,
    }
}

/// Drops the packets the pipeline would hand to the kernel, but which are for none of the
/// protocols the control plane runs over the dataplane's ports.
///
/// Packets addressed to the gateway are punted to the kernel, where any service listening on a
/// wildcard address (SSH for one) would otherwise answer them. Only BGP, Raft, BFD, `ICMP`,
/// `ICMPv6`, ARP and LLDP get through. The verdict of a refused packet is [`DoneReason::LocalFiltered`], for
/// it to be counted.
///
/// This must come after every stage that may give a packet the [`DoneReason::Local`] verdict.
#[derive(Debug)]
pub struct LocalFilter {
    name: String,
}

impl LocalFilter {
    /// Creates a new [`LocalFilter`] stage
    #[must_use]
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
        }
    }
}

impl<Buf: PacketBufferMut> NetworkFunction<Buf> for LocalFilter {
    fn process_burst(&mut self, burst: &mut Vec<Packet<Buf>>) {
        for packet in burst.iter_mut() {
            if packet.get_done() == Some(DoneReason::Local) && !admits(packet.headers()) {
                trace!("{}: not handing packet to the kernel: {packet}", self.name);
                packet.done_force(DoneReason::LocalFiltered);
            }
        }
    }
}

#[cfg(test)]
mod test {
    use net::buffer::TestBuffer;
    use net::eth::Eth;
    use net::eth::ethtype::EthType;
    use net::eth::mac::{DestinationMac, Mac, SourceMac};
    use net::headers::builder::HeaderStack;
    use net::headers::{Headers, HeadersBuilder, Net, ShapedHeaders, Transport, TryHeaders};
    use net::packet::{DoneReason, Packet};
    use net::tcp::{Tcp, TcpPort};
    use net::udp::UdpPort;
    use pipeline::NetworkFunction;
    use traffic_control::{BGP, ClassTable, ControlPlane, Frame, Key, RAFT_TCP_PORT};

    use std::net::IpAddr;

    use net::vlan::Vlan;

    use super::{LocalFilter, admits};

    /// The innermost Ethernet type the parser reached in `headers`.
    fn innermost_ether_type(headers: &Headers) -> Option<EthType> {
        headers
            .vlan()
            .last()
            .map(Vlan::inner_ethtype)
            .or_else(|| headers.eth().map(Eth::ether_type))
    }

    /// An IPv4 TCP packet from port `src` to port `dst`, with the SYN and ACK flags as given.
    fn tcp(src: u16, dst: u16, syn: bool, ack: bool) -> Headers {
        HeaderStack::new()
            .eth(|_| {})
            .ipv4(|_| {})
            .tcp(|tcp: &mut Tcp| {
                tcp.set_source(TcpPort::new_checked(src).unwrap());
                tcp.set_destination(TcpPort::new_checked(dst).unwrap());
                tcp.set_syn(syn);
                tcp.set_ack(ack);
            })
            .build_headers()
            .unwrap()
    }

    /// An IPv6 UDP packet from port 49152 to port `dst`.
    fn udp(dst: u16) -> Headers {
        HeaderStack::new()
            .eth(|_| {})
            .ipv6(|_| {})
            .udp(|udp| {
                udp.set_source(UdpPort::new_checked(49152).unwrap());
                udp.set_destination(UdpPort::new_checked(dst).unwrap());
            })
            .build_headers()
            .unwrap()
    }

    #[test]
    fn bgp_gets_through_both_ways() {
        // A neighbour opens a session to us...
        assert!(admits(&tcp(40000, 179, true, false)));
        assert!(admits(&tcp(40000, 179, false, true)));
        // ... or answers the session we opened.
        assert!(admits(&tcp(179, 40000, true, true)));
        assert!(admits(&tcp(179, 40000, false, true)));
    }

    #[test]
    fn other_services_cannot_be_reached() {
        assert!(!admits(&tcp(40000, 22, true, false)));
        assert!(!admits(&tcp(40000, 22, false, true)));
        // Not even from BGP's port.
        assert!(!admits(&tcp(179, 22, true, false)));
        assert!(!admits(&udp(53)));
        assert!(!admits(&udp(4789)));
    }

    #[test]
    fn bfd_gets_through() {
        assert!(admits(&udp(3784)));
        assert!(admits(&udp(4784)));
    }

    #[test]
    fn icmp_gets_through() {
        let headers = HeaderStack::new()
            .eth(|_| {})
            .ipv4(|_| {})
            .icmp4(|_| {})
            .build_headers()
            .unwrap();
        assert!(admits(&headers));
    }

    /// A frame with only an Ethernet header, of type `ether_type`.
    fn frame(ether_type: EthType) -> Headers {
        let eth = Eth::new(
            SourceMac::new(Mac([0x02, 0, 0, 0, 0, 1])).unwrap(),
            DestinationMac::new(Mac::BROADCAST).unwrap(),
            ether_type,
        );
        HeadersBuilder::default().eth(Some(eth)).build().unwrap()
    }

    #[test]
    fn arp_and_lldp_get_through() {
        assert!(admits(&frame(EthType::ARP)));
        assert!(admits(&frame(EthType::LLDP)));
    }

    #[test]
    fn other_non_ip_frames_do_not() {
        assert!(!admits(&frame(EthType::new(0x1234))));
        // An IP header that failed to parse is not "not IP".
        assert!(!admits(&frame(EthType::IPV4)));
        assert!(!admits(&frame(EthType::IPV6)));
    }

    /// A TCP SYN to port 22 behind a VLAN tag with ID 0: the parser rejects the tag and stops
    /// there, but Linux takes it as a priority tag and delivers the packet.
    #[test]
    fn a_priority_tag_does_not_hide_tcp() {
        let mut bytes = Vec::new();
        bytes.extend([0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2]); // MACs
        bytes.extend([0x81, 0x00, 0x00, 0x00, 0x08, 0x00]); // 802.1Q, VID 0, IPv4
        bytes.extend([
            0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1,
        ]); // IPv4, TCP
        bytes.extend([
            0x9c, 0x40, 0, 22, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
        ]); // TCP 40000 -> 22, SYN
        let packet = Packet::new(TestBuffer::from_raw_data(&bytes)).unwrap();
        assert!(
            packet.headers().net().is_none(),
            "the parser now goes past the tag"
        );
        assert!(!admits(packet.headers()));
    }

    /// Whatever the packet, the kernel never gets a connection request to a port other than BGP's,
    /// UDP to a port other than BFD's, an IP packet without a transport header to judge, or a frame
    /// without IP other than ARP and LLDP.
    #[test]
    fn nothing_but_the_control_plane_gets_through() {
        bolero::check!()
            .with_generator(ShapedHeaders)
            .for_each(|headers: &Headers| {
                if !admits(headers) {
                    return;
                }
                if headers.net().is_none() {
                    let ether_type = innermost_ether_type(headers);
                    assert!(
                        matches!(ether_type, Some(t) if t == EthType::ARP || t == EthType::LLDP)
                    );
                    return;
                }
                assert!(!headers.is_non_first_fragment());
                match headers.transport() {
                    Some(Transport::Tcp(tcp)) => {
                        let bgp = [tcp.source().as_u16(), tcp.destination().as_u16()];
                        assert!(bgp.contains(&179));
                        if tcp.syn() && !tcp.ack() {
                            assert_eq!(tcp.destination().as_u16(), 179);
                        }
                    }
                    Some(Transport::Udp(udp)) => {
                        assert!([3784, 4784].contains(&udp.destination().as_u16()));
                    }
                    Some(Transport::Icmp4(_)) => {
                        assert!(matches!(headers.net(), Some(Net::Ipv4(_))));
                    }
                    Some(Transport::Icmp6(_)) => {
                        assert!(matches!(headers.net(), Some(Net::Ipv6(_))));
                    }
                    None => panic!("admitted an IP packet without a transport header"),
                }
            });
    }

    /// Frames the control plane needs are never refused: ARP, LLDP, and whole ICMP packets.
    #[test]
    fn neighbour_discovery_and_friends_get_through() {
        bolero::check!()
            .with_generator(ShapedHeaders)
            .for_each(|headers: &Headers| {
                let icmp = matches!(
                    (headers.net(), headers.transport()),
                    (Some(Net::Ipv4(_)), Some(Transport::Icmp4(_)))
                        | (Some(Net::Ipv6(_)), Some(Transport::Icmp6(_)))
                );
                let arp_or_lldp = headers.net().is_none()
                    && innermost_ether_type(headers)
                        .is_some_and(|t| t == EthType::ARP || t == EthType::LLDP);
                if arp_or_lldp || (icmp && !headers.is_non_first_fragment()) {
                    assert!(admits(headers));
                }
            });
    }

    /// Whatever the traffic-control classes steer to the control queues is admitted, but for
    /// connection requests from BGP's or Raft's port: those classes take TCP from or to their port,
    /// without looking at the flags.
    #[test]
    fn what_the_control_queues_take_gets_through() {
        // Ports drawn from these, for the control plane's ports to show up at all.
        const PORTS: [u16; 5] = [179, 3784, 4784, RAFT_TCP_PORT, 40000];
        bolero::check!()
            .with_generator((ShapedHeaders, bolero::produce::<(u8, u8, bool)>()))
            .for_each(|(headers, (src, dst, raft)): &(Headers, (u8, u8, bool))| {
                // The ICMPv6 class trusts the IPv6 header's next header, which on the wire says
                // what follows it, unlike in some generated stacks.
                if !headers.net_ext().is_empty() {
                    return;
                }
                let (src, dst) = (PORTS[usize::from(*src) % 5], PORTS[usize::from(*dst) % 5]);
                let mut headers = headers.clone();
                match headers.transport_mut() {
                    Some(Transport::Tcp(tcp)) => {
                        tcp.set_source(TcpPort::new_checked(src).unwrap());
                        tcp.set_destination(TcpPort::new_checked(dst).unwrap());
                    }
                    Some(Transport::Udp(udp)) => {
                        udp.set_source(UdpPort::new_checked(src).unwrap());
                        udp.set_destination(UdpPort::new_checked(dst).unwrap());
                    }
                    _ => {}
                }
                let Ok(key) = Key::of(&headers) else {
                    return;
                };
                // The best chance for a class: the packet is to us, from a neighbour or, as raft
                // peers can't be neighbours, from a raft peer to our VTEP address.
                let (src, dst): (Option<IpAddr>, Option<IpAddr>) = match key.frame {
                    Frame::Ipv4(ip) => (Some(ip.src.into()), Some(ip.dst.into())),
                    Frame::Ipv6(ip) => (Some(ip.src.into()), Some(ip.dst.into())),
                    Frame::Other(_) => (None, None),
                };
                let control = if *raft {
                    ControlPlane::new(dst, None, None, src)
                } else {
                    ControlPlane::new(None, dst, src, None)
                };
                let table = ClassTable::new(control);
                let Some(class) = table.classify(&key) else {
                    return;
                };
                if let Some(Transport::Tcp(tcp)) = headers.transport()
                    && tcp.syn()
                    && !tcp.ack()
                    && ![BGP, RAFT_TCP_PORT].contains(&tcp.destination().as_u16())
                {
                    return;
                }
                assert!(admits(&headers), "{class} refused: {headers:?}");
            });
    }

    /// A TCP packet to port `dst`, with the verdict `done`.
    fn tcp_to(dst: u16, done: DoneReason) -> Packet<TestBuffer> {
        let mut packet = HeaderStack::new()
            .eth(|_| {})
            .ipv4(|_| {})
            .tcp(|tcp| {
                tcp.set_source(TcpPort::new_checked(40000).unwrap());
                tcp.set_destination(TcpPort::new_checked(dst).unwrap());
                tcp.set_syn(true);
            })
            .build_packet()
            .unwrap();
        packet.done(done);
        packet
    }

    #[test]
    fn only_packets_for_the_kernel_are_judged() {
        let burst = vec![
            tcp_to(22, DoneReason::Local),
            tcp_to(179, DoneReason::Local),
            // Forwarded, not for the gateway: none of this stage's business.
            tcp_to(22, DoneReason::Delivered),
        ];
        let verdicts: Vec<_> = LocalFilter::new("local-filter")
            .process(burst)
            .map(|packet| packet.get_done())
            .collect();
        assert_eq!(
            verdicts,
            [
                Some(DoneReason::LocalFiltered),
                Some(DoneReason::Local),
                Some(DoneReason::Delivered),
            ]
        );
    }
}
