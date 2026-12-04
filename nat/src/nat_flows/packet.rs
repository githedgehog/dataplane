// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Packet translation for masqueraded and port-forwarded flows

use crate::NatPort;
use net::buffer::PacketBufferMut;
use net::flows::nat_state::{Nat, NatAction};
use net::headers::{
    Net, NetError, Transport, TransportError, TryHeaders, TryHeadersMut, UpperLayerProto,
};
use net::icmp4::Icmp4Error;
use net::icmp6::Icmp6Error;
use net::ip::{NextHeader, UnicastIpAddr};
use net::packet::Packet;
use std::net::IpAddr;

use tracing::debug;

#[derive(Debug, thiserror::Error)]
pub(crate) enum NatPacketError {
    #[error("Failed to update ip header")]
    UpdateNet(#[from] NetError),
    #[error("Failed to update transport header")]
    UpdateTransport(#[from] TransportError),
    #[error("Failed to update `ICMPv4` header")]
    UpdateIcmpv4(#[from] Icmp4Error),
    #[error("Failed to update `ICMPv6` header")]
    UpdateIcmpv6(#[from] Icmp6Error),
    #[error("Failed to NAT packet: unsupported traffic")]
    UnsupportedTraffic,
}

// Go by the upper-layer protocol, not by the transport header: the body of a non-first fragment
// may parse as one.
fn is_tcp_or_udp(proto: UpperLayerProto) -> bool {
    matches!(
        proto,
        UpperLayerProto::Carried(NextHeader::UDP | NextHeader::TCP)
    )
}

fn is_icmp(proto: UpperLayerProto, net: &Net) -> bool {
    matches!(
        (proto, net),
        (UpperLayerProto::Carried(NextHeader::ICMP), Net::Ipv4(_))
            | (UpperLayerProto::Carried(NextHeader::ICMP6), Net::Ipv6(_))
    )
}

/// Source-NAT a packet. Ports are only rewritten for TCP/UDP, identifiers only for ICMP queries.
/// Tell if the packet was modified.
fn snat<Buf: PacketBufferMut>(
    packet: &mut Packet<Buf>,
    new_src: UnicastIpAddr,
    natport: NatPort,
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
        Some((_, ip, tp)) if is_tcp_or_udp(proto) => {
            if ip.src_addr() != new_src.inner() {
                ip.try_set_source_updating_checksum(new_src, Some(tp))?;
                modified = true;
            }
            if let NatPort::Port(port) = natport {
                // Capture the old value before applying its checksum delta.
                let old_port = tp.src_port();
                if old_port != Some(port) {
                    tp.try_set_source(port)?;
                    if !old_port
                        .is_some_and(|old| tp.increment_checksum_for_u16(old.get(), port.get()))
                    {
                        needs_full_recompute = true;
                    }
                    modified = true;
                }
            }
        }
        // Keep `Transport` to apply the checksum rules for each ICMP version.
        Some((_, ip, tp))
            if matches!(tp, Transport::Icmp4(_) | Transport::Icmp6(_)) && is_icmp(proto, ip) =>
        {
            if ip.src_addr() != new_src.inner() {
                // Only ICMPv6 includes the address in its checksum.
                ip.try_set_source_updating_checksum(new_src, Some(tp))?;
                modified = true;
            }
            if let NatPort::Identifier(id) = natport
                && let Some(current) = tp.identifier()
                && current != id
            {
                tp.try_set_identifier(id)?;
                if !tp.increment_checksum_for_u16(current, id) {
                    // ICMPv4 zero results require full recomputation.
                    needs_full_recompute = true;
                }
                modified = true;
            }
        }
        _ => return Err(NatPacketError::UnsupportedTraffic),
    }
    if modified {
        packet.meta_mut().src_natted(true);
        if needs_full_recompute {
            // Preserve refresh requests from earlier stages.
            packet.meta_mut().set_checksum_refresh(true);
        }
    }
    Ok(modified)
}

/// Destination-NAT a packet. Ports are only rewritten for TCP/UDP, identifiers only for ICMP
/// queries. Tell if the packet was modified.
fn dnat<Buf: PacketBufferMut>(
    packet: &mut Packet<Buf>,
    new_dst: IpAddr,
    natport: NatPort,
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
        Some((_, ip, tp)) if is_tcp_or_udp(proto) => {
            if ip.dst_addr() != new_dst {
                ip.try_set_destination_updating_checksum(new_dst, Some(tp))?;
                modified = true;
            }
            if let NatPort::Port(port) = natport {
                let old_port = tp.dst_port();
                if old_port != Some(port) {
                    tp.try_set_destination(port)?;
                    if !old_port
                        .is_some_and(|old| tp.increment_checksum_for_u16(old.get(), port.get()))
                    {
                        needs_full_recompute = true;
                    }
                    modified = true;
                }
            }
        }
        // Keep `Transport` to apply the checksum rules for each ICMP version.
        Some((_, ip, tp))
            if matches!(tp, Transport::Icmp4(_) | Transport::Icmp6(_)) && is_icmp(proto, ip) =>
        {
            if ip.dst_addr() != new_dst {
                ip.try_set_destination_updating_checksum(new_dst, Some(tp))?;
                modified = true;
            }
            if let NatPort::Identifier(id) = natport
                && let Some(current) = tp.identifier()
                && current != id
            {
                tp.try_set_identifier(id)?;
                if !tp.increment_checksum_for_u16(current, id) {
                    // ICMPv4 zero results require full recomputation.
                    needs_full_recompute = true;
                }
                modified = true;
            }
        }
        _ => return Err(NatPacketError::UnsupportedTraffic),
    }
    if modified {
        packet.meta_mut().dst_natted(true);
        if needs_full_recompute {
            // Preserve refresh requests from earlier stages.
            packet.meta_mut().set_checksum_refresh(true);
        }
    }
    Ok(modified)
}

/// Translate a packet as `nat` says. Tell if the packet was modified.
pub(crate) fn nat_packet<Buf: PacketBufferMut>(
    packet: &mut Packet<Buf>,
    nat: &Nat,
) -> Result<bool, NatPacketError> {
    debug!("Translating packet: {nat}");
    match nat.action {
        NatAction::SrcNat => snat(packet, nat.use_ip, nat.use_port),
        NatAction::DstNat => dnat(packet, nat.use_ip.inner(), nat.use_port),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod checksum_test {
    use super::*;
    use net::buffer::TestBuffer;
    use net::checksum::Checksum;
    use net::headers::{TryIpv4, TryTransport};
    use net::packet::test_utils::{
        build_test_ipv4_packet_with_transport, build_test_ipv6_packet_with_transport,
        build_test_tcp_ipv4_packet,
    };
    use std::num::NonZero;

    fn port() -> NatPort {
        NatPort::Port(NonZero::new(4321).unwrap())
    }

    fn v4() -> UnicastIpAddr {
        UnicastIpAddr::try_from(IpAddr::from([9, 9, 9, 9])).unwrap()
    }

    fn v6() -> UnicastIpAddr {
        UnicastIpAddr::try_from(IpAddr::from([
            0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9,
        ]))
        .unwrap()
    }

    fn translate(
        packet: &mut Packet<TestBuffer>,
        source: bool,
        ip: UnicastIpAddr,
        natport: NatPort,
    ) -> bool {
        if source {
            snat(packet, ip, natport).expect("snat")
        } else {
            dnat(packet, ip.inner(), natport).expect("dnat")
        }
    }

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
        let modified = translate(&mut packet, source, v4(), port());
        assert!(modified, "the test packet was not actually translated");
        assert!(
            !packet.meta().checksum_refresh(),
            "translation asked for a full payload recompute; the incremental path was skipped"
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
            let modified = translate(&mut packet, source, v6(), port());
            assert!(modified, "the test packet was not actually translated");
            assert!(
                packet.meta().checksum_refresh(),
                "a zero IPv6 UDP checksum was translated without requesting a recompute"
            );
        }
    }

    /// Check address and identifier updates for both ICMP versions.
    /// Only `ICMPv6` includes addresses in its checksum.
    fn icmp_translation_agrees_with_a_recompute(next_header: NextHeader, ipv6: bool, source: bool) {
        let (mut packet, ip): (Packet<TestBuffer>, _) = if ipv6 {
            let packet = build_test_ipv6_packet_with_transport(64, Some(next_header)).unwrap();
            (packet, v6())
        } else {
            let packet = build_test_ipv4_packet_with_transport(64, Some(next_header)).unwrap();
            (packet, v4())
        };
        translate(&mut packet, source, ip, NatPort::Identifier(4321));

        let before = transport_checksum(&packet);
        if packet.meta().checksum_refresh() {
            // ICMPv4 zero results may require full recomputation.
            return;
        }
        packet.update_checksums();
        assert_eq!(
            before,
            transport_checksum(&packet),
            "after an ICMP translation the checksum disagrees with a full recompute, and \
             checksum_refresh was not set either -- so nothing would ever fix it"
        );
    }

    #[test]
    fn icmp4_snat_agrees_with_a_recompute() {
        icmp_translation_agrees_with_a_recompute(NextHeader::ICMP, false, true);
    }

    #[test]
    fn icmp6_snat_agrees_with_a_recompute() {
        icmp_translation_agrees_with_a_recompute(NextHeader::ICMP6, true, true);
    }

    #[test]
    fn icmp4_dnat_agrees_with_a_recompute() {
        icmp_translation_agrees_with_a_recompute(NextHeader::ICMP, false, false);
    }

    #[test]
    fn icmp6_dnat_agrees_with_a_recompute() {
        icmp_translation_agrees_with_a_recompute(NextHeader::ICMP6, true, false);
    }

    /// `ICMPv4` has no pseudo-header, so address translation must preserve its checksum.
    #[test]
    fn icmp4_address_translation_does_not_move_the_checksum() {
        let mut packet: Packet<TestBuffer> =
            build_test_ipv4_packet_with_transport(64, Some(NextHeader::ICMP)).unwrap();
        let before = transport_checksum(&packet);

        translate(&mut packet, true, v4(), port());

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

        translate(&mut packet, true, v6(), port());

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
