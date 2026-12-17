// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Packet translation helpers for IPv4/IPv6 packets with UDP/TCP payloads, shared by the stages
//! that rewrite addresses and ports.

use net::buffer::PacketBufferMut;
use net::headers::Net;
use net::headers::{
    NetError, Transport, TransportError, TryHeaders, TryHeadersMut, UpperLayerProto,
};
use net::ip::{NextHeader, UnicastIpAddr};
use net::packet::Packet;
use std::net::IpAddr;
use std::num::NonZero;

/// Why a packet could not be translated
#[derive(Debug, thiserror::Error)]
pub enum NatPacketError {
    #[error("Failed to update ip header")]
    UpdateNet(#[from] NetError),
    #[error("Failed to update transport header")]
    UpdateTransport(#[from] TransportError),
    #[error("Failed to NAT packet: unsupported traffic")]
    UnsupportedTraffic,
}

#[inline]
fn is_port_forwardable(proto: UpperLayerProto) -> bool {
    matches!(
        proto,
        UpperLayerProto::Carried(NextHeader::UDP | NextHeader::TCP)
    )
}

#[inline]
fn is_icmp(proto: UpperLayerProto, net: &Net) -> bool {
    matches!(
        (proto, net),
        (UpperLayerProto::Carried(NextHeader::ICMP), Net::Ipv4(_))
            | (UpperLayerProto::Carried(NextHeader::ICMP6), Net::Ipv6(_))
    )
}

/// Perform source-nat/pat for a packet: IP and UDP/TCP port, or IP only for ICMP errors
///
/// Returns whether the packet changed.
#[inline]
pub fn snat_packet<Buf: PacketBufferMut>(
    packet: &mut Packet<Buf>,
    new_src_ip: UnicastIpAddr,
    new_src_port: NonZero<u16>,
) -> Result<bool, NatPacketError> {
    debug_assert!(
        !packet.meta().is_src_natted(),
        "Trying to apply double source NAT to packet!"
    );

    let mut modified = false;
    let proto = packet.upper_layer_proto();
    // Request a full recomputation when a checksum delta cannot be applied, including to an IPv6
    // UDP checksum of zero.
    let mut needs_full_recompute = packet.headers().has_zero_ipv6_udp_checksum();
    match packet
        .headers_mut()
        .pat_mut()
        .eth()
        .net()
        .transport()
        .done()
    {
        // traffic can be port forwarded: it's Ip + UDP/TCP
        Some((_, ip, tp)) if is_port_forwardable(proto) => {
            if ip.src_addr() != new_src_ip.inner() {
                ip.try_set_source_updating_checksum(new_src_ip, Some(tp))?;
                modified = true;
            }
            if let Some(p) = tp.src_port()
                && p != new_src_port
            {
                tp.try_set_source(new_src_port)?;
                if !tp.increment_checksum_for_u16(p.get(), new_src_port.get()) {
                    needs_full_recompute = true;
                }
                modified = true;
            }
        }
        // Translate ICMP error addresses using each version's pseudo-header rules.
        Some((_, ip, tp))
            if matches!(tp, Transport::Icmp4(_) | Transport::Icmp6(_)) && is_icmp(proto, ip) =>
        {
            if ip.src_addr() != new_src_ip.inner() {
                ip.try_set_source_updating_checksum(new_src_ip, Some(tp))?;
                modified = true;
            }
        }
        _ => {
            return Err(NatPacketError::UnsupportedTraffic);
        }
    }
    if modified {
        if needs_full_recompute {
            // Preserve refresh requests from earlier stages.
            packet.meta_mut().set_checksum_refresh(true);
        }
        packet.meta_mut().src_natted(true);
    }
    Ok(modified)
}

/// Perform dst-nat/pat for a packet: IP and UDP/TCP port, or IP only for ICMP errors
///
/// Returns whether the packet changed.
#[inline]
pub fn dnat_packet<Buf: PacketBufferMut>(
    packet: &mut Packet<Buf>,
    new_dst_ip: IpAddr,
    new_dst_port: NonZero<u16>,
) -> Result<bool, NatPacketError> {
    debug_assert!(
        !packet.meta().is_dst_natted(),
        "Trying to apply double destination NAT to packet!"
    );

    let mut modified = false;
    let proto = packet.upper_layer_proto();
    let mut needs_full_recompute = packet.headers().has_zero_ipv6_udp_checksum();
    match packet
        .headers_mut()
        .pat_mut()
        .eth()
        .net()
        .transport()
        .done()
    {
        Some((_, ip, tp)) if is_port_forwardable(proto) => {
            if ip.dst_addr() != new_dst_ip {
                ip.try_set_destination_updating_checksum(new_dst_ip, Some(tp))?;
                modified = true;
            }
            if let Some(p) = tp.dst_port()
                && p != new_dst_port
            {
                tp.try_set_destination(new_dst_port)?;
                if !tp.increment_checksum_for_u16(p.get(), new_dst_port.get()) {
                    needs_full_recompute = true;
                }
                modified = true;
            }
        }
        // Translate the outer address of an ICMP error.
        Some((_, ip, tp))
            if matches!(tp, Transport::Icmp4(_) | Transport::Icmp6(_)) && is_icmp(proto, ip) =>
        {
            if ip.dst_addr() != new_dst_ip {
                ip.try_set_destination_updating_checksum(new_dst_ip, Some(tp))?;
                modified = true;
            }
        }
        _ => {
            return Err(NatPacketError::UnsupportedTraffic);
        }
    }
    if modified {
        if needs_full_recompute {
            // Preserve refresh requests from earlier stages.
            packet.meta_mut().set_checksum_refresh(true);
        }
        packet.meta_mut().dst_natted(true);
    }
    Ok(modified)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod checksum_test {
    use super::*;
    use net::buffer::TestBuffer;
    use net::checksum::Checksum;
    use net::headers::{TryHeaders, TryIpv4, TryTransport};
    use net::ip::NextHeader;
    use net::packet::test_utils::{
        build_test_ipv4_packet_with_transport, build_test_ipv6_packet_with_transport,
        build_test_tcp_ipv4_packet,
    };

    fn transport_checksum(packet: &Packet<TestBuffer>) -> Option<u16> {
        packet.headers().try_transport().and_then(|tp| match tp {
            Transport::Tcp(tcp) => tcp.checksum().map(u16::from),
            Transport::Udp(udp) => udp.checksum().map(u16::from),
            Transport::Icmp4(icmp) => icmp.checksum().map(u16::from),
            Transport::Icmp6(icmp) => icmp.checksum().map(u16::from),
        })
    }

    /// Check checksum correctness and that no full recomputation was requested.
    fn agrees_with_recompute(mut packet: Packet<TestBuffer>, source: bool) {
        let new_ip = UnicastIpAddr::try_from(IpAddr::from([9, 9, 9, 9])).unwrap();
        let new_port = NonZero::new(4321).unwrap();
        let modified = if source {
            snat_packet(&mut packet, new_ip, new_port).expect("snat_packet")
        } else {
            dnat_packet(&mut packet, new_ip.inner(), new_port).expect("dnat_packet")
        };
        assert!(modified, "the test packet was not actually translated");
        assert!(
            !packet.meta().checksum_refresh(),
            "port forwarding asked for a full payload recompute; the incremental path was skipped"
        );
        packet
            .headers()
            .try_ipv4()
            .expect("an IPv4 header")
            .validate_checksum(&())
            .expect("translation left the IPv4 header checksum stale");

        let incremental = transport_checksum(&packet);
        packet.update_checksums();
        assert_eq!(
            incremental,
            transport_checksum(&packet),
            "the incremental checksum disagrees with a full recompute"
        );
    }

    #[test]
    fn tcp_snat_agrees_with_a_recompute() {
        agrees_with_recompute(
            build_test_tcp_ipv4_packet("1.2.3.4", "5.6.7.8", 1234, 80),
            true,
        );
    }

    #[test]
    fn tcp_dnat_agrees_with_a_recompute() {
        agrees_with_recompute(
            build_test_tcp_ipv4_packet("1.2.3.4", "5.6.7.8", 1234, 80),
            false,
        );
    }

    /// An IPv6 UDP checksum of zero cannot take a delta, so translation must request a recompute.
    #[test]
    fn a_zero_ipv6_udp_checksum_asks_for_a_recompute() {
        use net::headers::TryTransportMut;

        for source in [true, false] {
            let mut packet: Packet<TestBuffer> =
                build_test_ipv6_packet_with_transport(64, Some(NextHeader::UDP)).unwrap();
            match packet.headers_mut().try_transport_mut() {
                Some(Transport::Udp(udp)) => {
                    udp.set_checksum(net::udp::UdpChecksum::new(0)).unwrap();
                }
                _ => unreachable!(),
            }
            let new_ip = UnicastIpAddr::try_from(IpAddr::from([
                0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9,
            ]))
            .unwrap();
            let new_port = NonZero::new(4321).unwrap();
            let modified = if source {
                snat_packet(&mut packet, new_ip, new_port).expect("snat_packet")
            } else {
                dnat_packet(&mut packet, new_ip.inner(), new_port).expect("dnat_packet")
            };
            assert!(modified, "the test packet was not actually translated");
            assert!(
                packet.meta().checksum_refresh(),
                "a zero IPv6 UDP checksum was translated without requesting a recompute"
            );
        }
    }

    /// `ICMPv4` has no pseudo-header, so address translation must preserve its checksum.
    #[test]
    fn icmp4_address_translation_does_not_move_the_checksum() {
        let mut packet: Packet<TestBuffer> =
            build_test_ipv4_packet_with_transport(64, Some(NextHeader::ICMP)).unwrap();
        let before = transport_checksum(&packet);

        let new_ip = UnicastIpAddr::try_from(IpAddr::from([9, 9, 9, 9])).unwrap();
        snat_packet(&mut packet, new_ip, NonZero::new(4321).unwrap()).expect("snat_packet");

        assert_eq!(
            transport_checksum(&packet),
            before,
            "an ICMPv4 checksum moved when only the IP address changed; ICMPv4 has no \
             pseudo-header, so the address is not covered"
        );
        packet.update_checksums();
        assert_eq!(transport_checksum(&packet), before);
    }

    /// `ICMPv6` includes addresses in its pseudo-header, so translation must update its checksum.
    #[test]
    fn icmp6_address_translation_does_move_the_checksum() {
        let mut packet: Packet<TestBuffer> =
            build_test_ipv6_packet_with_transport(64, Some(NextHeader::ICMP6)).unwrap();
        let before = transport_checksum(&packet);

        let new_ip = UnicastIpAddr::try_from(IpAddr::from([
            0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9,
        ]))
        .unwrap();
        snat_packet(&mut packet, new_ip, NonZero::new(4321).unwrap()).expect("snat_packet");

        let incremental = transport_checksum(&packet);
        assert_ne!(
            incremental, before,
            "an ICMPv6 checksum did not move when the address changed; ICMPv6 has a \
             pseudo-header, so the address is covered"
        );
        packet.update_checksums();
        assert_eq!(
            incremental,
            transport_checksum(&packet),
            "the incremental ICMPv6 checksum disagrees with a full recompute"
        );
    }
}
