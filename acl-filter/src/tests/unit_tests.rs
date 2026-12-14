// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Tests for the ACL filter.
//!
//! ACLs are attached to a peering and evaluated in the order the user provides them: the first
//! matching rule decides the action, and if no rule matches, the peering's default action is used
//! (if no ACL is configured at all, traffic is allowed). A rule's scope ('flow' or 'packet')
//! decides whether reply traffic is allowed once the corresponding request is allowed.

#![cfg(test)]

use crate::{AclFilter, AclFilterContext, AclFilterContextWriter};

use config::external::overlay::acl::{
    Acl, AclAction, AclPattern, AclProtoMatch, AclRule, AclScope, AclTcpFlagsMatch,
};
use config::external::overlay::vpc::{Vpc, VpcTable};
use config::external::overlay::vpcpeering::{VpcExpose, VpcManifest, VpcPeering, VpcPeeringTable};
use config::external::overlay::{Overlay, ValidatedOverlay};

use lpm::prefix::{Prefix, PrefixPortsSet, PrefixWithOptionalPorts};

use net::FlowKey;
use net::buffer::{DeepCopy, TestBuffer};
use net::flows::{FlowInfo, FlowInfoFlags, FlowStatus};
use net::headers::Headers;
use net::headers::builder::HeaderStack;
use net::ipv4::UnicastIpv4Addr;
use net::ipv4::frag_offset::FragOffset;
use net::ipv6::UnicastIpv6Addr;
use net::packet::{DoneReason, Packet, VpcDiscriminant};
use net::parse::DeParse;
use net::tcp::{TcpFlags, TcpPort};
use net::udp::UdpPort;
use net::vxlan::Vni;

use concurrency::sync::Arc;
use pipeline::NetworkFunction;

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

// VNIs and IP ranges used by the standard two-VPC peering (vpc1 <-> vpc2). The manifest names
// ("vpc1"/"vpc2") double as the ACL rule `from`/`to` endpoints.
const VNI1: u32 = 100;
const VNI2: u32 = 200;
const V1_IPS: &str = "10.0.0.0/24";
const V2_IPS: &str = "20.0.0.0/24";
const V1_IPS_V6: &str = net::ipv6_doc!("::/64");
const V2_IPS_V6: &str = "2001:db9::/64";

// -------------------------------------------------------------------------------------------------
// Identifiers and address parsing

fn vni(id: u32) -> Vni {
    Vni::new_checked(id).unwrap()
}

fn vpcd(id: u32) -> VpcDiscriminant {
    VpcDiscriminant::from_vni(vni(id))
}

fn v4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn v6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

// -------------------------------------------------------------------------------------------------
// Expose / peering / overlay builders

/// Plain expose (no NAT): the listed prefix is both private and public.
fn expose(ip: &str) -> VpcExpose {
    VpcExpose::empty().ip(ip.into())
}

/// Static-NAT expose: `private` addresses are translated 1:1 to `public`.
fn expose_static(private: &str, public: &str) -> VpcExpose {
    VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip(private.into())
        .as_range(public.into())
        .unwrap()
}

/// Masquerade expose: `private` addresses are masqueraded behind `public`.
fn expose_masquerade(private: &str, public: &str) -> VpcExpose {
    VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip(private.into())
        .as_range(public.into())
        .unwrap()
}

/// Build a peering between `local` and `remote`, each given as `(vpc_name, exposes)`, with an
/// optional ACL attached.
fn peering(
    name: &str,
    local: (&str, Vec<VpcExpose>),
    remote: (&str, Vec<VpcExpose>),
    acl: Option<Acl>,
) -> VpcPeering {
    let mut peering = VpcPeering::with_default_group(
        name,
        VpcManifest::with_exposes(local.0, local.1),
        VpcManifest::with_exposes(remote.0, remote.1),
    );
    peering.acl = acl;
    peering
}

/// Assemble a `VpcTable` from `(name, vni)` pairs, generating valid 5-char ids.
fn vpc_table(vpcs: &[(&str, u32)]) -> VpcTable {
    let mut table = VpcTable::new();
    for (i, (name, vni_id)) in vpcs.iter().enumerate() {
        let id = format!("VPC{:02}", i + 1); // VpcId must be exactly 5 chars
        table.add(Vpc::new(name, &id, *vni_id).unwrap()).unwrap();
    }
    table
}

/// Build and validate an overlay from a set of VPCs and peerings.
fn overlay(vpcs: &[(&str, u32)], peerings: Vec<VpcPeering>) -> ValidatedOverlay {
    let mut peering_table = VpcPeeringTable::new();
    for p in peerings {
        peering_table.add(p).unwrap();
    }
    Overlay::new(vpc_table(vpcs), peering_table)
        .validate()
        .unwrap()
}

/// Build an `AclFilter` network function from a validated overlay.
fn acl_filter(overlay: &ValidatedOverlay) -> AclFilter {
    let writer = AclFilterContextWriter::new();
    // Use the reference backend so the semantic suite stays fast and EAL-free; the rte_acl backend
    // is exercised separately (see the `dpdk_backend` differential module).
    writer.store(AclFilterContext::for_test(overlay));
    AclFilter::new("test-acl-filter", writer.get_reader())
}

// Build an `AclFilter` for the standard vpc1 <-> vpc2 peering with plain exposes and the given ACL
fn build_filter(local_ips: &str, remote_ips: &str, acl: Option<Acl>) -> AclFilter {
    acl_filter(&overlay(
        &[("vpc1", VNI1), ("vpc2", VNI2)],
        vec![peering(
            "vpc1-to-vpc2",
            ("vpc1", vec![expose(local_ips)]),
            ("vpc2", vec![expose(remote_ips)]),
            acl,
        )],
    ))
}

fn build_filter_v4(acl: Option<Acl>) -> AclFilter {
    build_filter(V1_IPS, V2_IPS, acl)
}

fn build_filter_v4_masquerade(acl: Option<Acl>) -> AclFilter {
    acl_filter(&overlay(
        &[("vpc1", VNI1), ("vpc2", VNI2)],
        vec![peering(
            "vpc1-to-vpc2",
            ("vpc1", vec![expose(V1_IPS)]),
            ("vpc2", vec![expose_masquerade(V2_IPS, V2_IPS)]),
            acl,
        )],
    ))
}

// -------------------------------------------------------------------------------------------------
// ACL rule builders

fn prefixes(entries: &[&str]) -> PrefixPortsSet {
    entries
        .iter()
        .map(|p| PrefixWithOptionalPorts::new(Prefix::from(*p), None))
        .collect()
}

fn pattern(src: &[&str], dst: &[&str], proto: AclProtoMatch) -> AclPattern {
    AclPattern {
        src: prefixes(src),
        dst: prefixes(dst),
        src_any_ports: Vec::new(),
        dst_any_ports: Vec::new(),
        proto,
    }
}

// A TCP pattern matching the given flags, for all traffic in the rule's direction
fn tcp_flags_pattern(flags: AclTcpFlagsMatch) -> AclPattern {
    pattern(&[], &[], AclProtoMatch::Tcp(flags))
}

// A TCP pattern matching connection-opening segments only (SYN set, ACK clear), for all traffic
// in the rule's direction
fn syn_no_ack_pattern() -> AclPattern {
    tcp_flags_pattern(
        AclTcpFlagsMatch::ANY
            .require(TcpFlags::SYN, true)
            .require(TcpFlags::ACK, false),
    )
}

// A rule in the given direction (`from`/`to` are the peering's VPC manifest names)
fn directional_rule(
    name: &str,
    from: &str,
    to: &str,
    action: AclAction,
    scope: AclScope,
    pattern: AclPattern,
) -> AclRule {
    AclRule {
        name: name.to_owned(),
        from: from.to_owned(),
        to: to.to_owned(),
        action,
        pattern,
        scope,
        log: true,
    }
}

// A rule in the request direction, from "vpc1" to "vpc2" (the standard peering's manifest names)
fn rule(name: &str, action: AclAction, scope: AclScope, pattern: AclPattern) -> AclRule {
    directional_rule(name, "vpc1", "vpc2", action, scope, pattern)
}

// -------------------------------------------------------------------------------------------------
// Packet-header builders (via the HeaderStack builder) and packet assembly

fn build_tcp_packet(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Headers {
    build_tcp_packet_with_flags(src, dst, sport, dport, TcpFlags::empty())
}

fn build_tcp_packet_with_flags(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    flags: TcpFlags,
) -> Headers {
    HeaderStack::new()
        .eth(|_| {})
        .ipv4(|ip| {
            ip.set_source(UnicastIpv4Addr::new(src).unwrap());
            ip.set_destination(dst);
        })
        .tcp(|tcp| {
            tcp.set_source(TcpPort::try_from(sport).unwrap());
            tcp.set_destination(TcpPort::try_from(dport).unwrap());
            tcp.set_flags(flags);
        })
        .build_headers()
        .unwrap()
}

fn build_udp_packet(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Headers {
    HeaderStack::new()
        .eth(|_| {})
        .ipv4(|ip| {
            ip.set_source(UnicastIpv4Addr::new(src).unwrap());
            ip.set_destination(dst);
        })
        .udp(|udp| {
            udp.set_source(UdpPort::try_from(sport).unwrap());
            udp.set_destination(UdpPort::try_from(dport).unwrap());
        })
        .build_headers()
        .unwrap()
}

fn build_tcp_packet_v6(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16) -> Headers {
    HeaderStack::new()
        .eth(|_| {})
        .ipv6(|ip| {
            ip.set_source(UnicastIpv6Addr::new(src).unwrap());
            ip.set_destination(dst);
        })
        .tcp(|tcp| {
            tcp.set_source(TcpPort::try_from(sport).unwrap());
            tcp.set_destination(TcpPort::try_from(dport).unwrap());
        })
        .build_headers()
        .unwrap()
}

fn build_tcp_packet_v6_with_hop_by_hop(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
) -> Headers {
    HeaderStack::new()
        .eth(|_| {})
        .ipv6(|ip| {
            ip.set_source(UnicastIpv6Addr::new(src).unwrap());
            ip.set_destination(dst);
        })
        .hop_by_hop(|_| {})
        .tcp(|tcp| {
            tcp.set_source(TcpPort::try_from(sport).unwrap());
            tcp.set_destination(TcpPort::try_from(dport).unwrap());
        })
        .build_headers()
        .unwrap()
}

// Build a non-first fragment with TCP-shaped payload; the builder cannot set its offset.
fn non_first_fragment_v6_bytes(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16) -> Vec<u8> {
    non_first_fragment_v6_bytes_at(src, dst, sport, dport, 185)
}

// Same as non_first_fragment_v6_bytes(), at the given offset (in 8-octet units)
fn non_first_fragment_v6_bytes_at(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    offset: u16,
) -> Vec<u8> {
    const FRAGMENT: u8 = 44;
    const TCP: u8 = 6;
    // Offset in the top 13 bits, and no more fragments
    let offset_and_flags: u16 = offset << 3;

    let mut fragment = Vec::new();
    fragment.push(TCP);
    fragment.push(0);
    fragment.extend_from_slice(&offset_and_flags.to_be_bytes());
    fragment.extend_from_slice(&1u32.to_be_bytes());

    let mut body = vec![0u8; 20];
    body[0..2].copy_from_slice(&sport.to_be_bytes());
    body[2..4].copy_from_slice(&dport.to_be_bytes());
    body[12] = 0x50;
    body[13] = 0x02;

    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
    bytes.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    bytes.extend_from_slice(&0x86DDu16.to_be_bytes());
    bytes.extend_from_slice(&[0x60, 0, 0, 0]);
    #[allow(clippy::cast_possible_truncation)]
    bytes.extend_from_slice(&((fragment.len() + body.len()) as u16).to_be_bytes());
    bytes.push(FRAGMENT);
    bytes.push(64);
    bytes.extend_from_slice(&src.octets());
    bytes.extend_from_slice(&dst.octets());
    bytes.extend_from_slice(&fragment);
    bytes.extend_from_slice(&body);
    bytes
}

// An IPv6 packet announcing TCP as its next header, but too short to hold a TCP header.
fn truncated_tcp_v6_bytes(src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
    const TCP: u8 = 6;
    let body = [0u8; 4];

    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
    bytes.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    bytes.extend_from_slice(&0x86DDu16.to_be_bytes());
    bytes.extend_from_slice(&[0x60, 0, 0, 0]);
    #[allow(clippy::cast_possible_truncation)]
    bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
    bytes.push(TCP);
    bytes.push(64);
    bytes.extend_from_slice(&src.octets());
    bytes.extend_from_slice(&dst.octets());
    bytes.extend_from_slice(&body);
    bytes
}

fn packet_from_bytes(
    src_vpcd: VpcDiscriminant,
    dst_vpcd: Option<VpcDiscriminant>,
    bytes: &[u8],
) -> Packet<TestBuffer> {
    let buffer = TestBuffer::from_raw_data(bytes);
    let mut packet = Packet::new(buffer).unwrap();
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().src_vpcd = Some(src_vpcd);
    packet.meta_mut().dst_vpcd = dst_vpcd;
    packet
}

// ICMP (IP protocol 1): a non-TCP/UDP protocol, used to exercise the `Other(n)` and `Any` tables.
fn build_icmp_packet(src: Ipv4Addr, dst: Ipv4Addr) -> Headers {
    HeaderStack::new()
        .eth(|_| {})
        .ipv4(|ip| {
            ip.set_source(UnicastIpv4Addr::new(src).unwrap());
            ip.set_destination(dst);
        })
        .icmp4(|_| {})
        .build_headers()
        .unwrap()
}

// Serialize built headers into a parseable overlay test packet with the given source and (optional)
// destination VPC. By the time a packet reaches the ACL filter both discriminants are set, so unit
// tests provide `dst_vpcd`; in the end-to-end pipeline the flow filter sets it, so `None` is used.
fn packet(
    src_vpcd: VpcDiscriminant,
    dst_vpcd: Option<VpcDiscriminant>,
    headers: Headers,
) -> Packet<TestBuffer> {
    let mut buffer = TestBuffer::new();
    headers.deparse(buffer.as_mut()).unwrap();
    let mut packet = Packet::new(buffer).unwrap();
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().src_vpcd = Some(src_vpcd);
    packet.meta_mut().dst_vpcd = dst_vpcd;
    packet
}

fn run(filter: &mut AclFilter, packet: Packet<TestBuffer>) -> Packet<TestBuffer> {
    filter.process(std::iter::once(packet)).next().unwrap()
}

fn is_allowed(packet: &Packet<TestBuffer>) -> bool {
    packet.get_done().is_none()
}

fn is_denied(packet: &Packet<TestBuffer>) -> bool {
    packet.get_done() == Some(DoneReason::AclDropped)
}

// -------------------------------------------------------------------------------------------------
// Packet-scope tests: ordering, default action, protocol matching

#[test]
fn no_acl_allows_all() {
    let mut filter = build_filter_v4(None);
    let pkt = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
    );
    assert!(is_allowed(&run(&mut filter, pkt)));
}

// A rule that only covers the upper half of vpc2 (20.0.0.128/25), so a packet destined to the
// lower half matches no rule and hits the peering's default action
fn acl_with_nonmatching_rule(default: AclAction) -> Acl {
    Acl::new(
        default,
        vec![rule(
            "narrow-allow",
            AclAction::Allow,
            AclScope::Packet,
            pattern(&[V1_IPS], &["20.0.0.128/25"], AclProtoMatch::tcp()),
        )],
    )
}

#[test]
fn default_deny_when_no_rule_matches() {
    let mut filter = build_filter_v4(Some(acl_with_nonmatching_rule(AclAction::Deny)));
    // Destination 20.0.0.5 is in the lower half, not covered by the rule -> default Deny
    let pkt = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
    );
    assert!(is_denied(&run(&mut filter, pkt)));
}

#[test]
fn default_allow_when_no_rule_matches() {
    let mut filter = build_filter_v4(Some(acl_with_nonmatching_rule(AclAction::Allow)));
    // Destination 20.0.0.5 is not covered by the rule -> default Allow
    let pkt = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
    );
    assert!(is_allowed(&run(&mut filter, pkt)));
}

#[test]
fn explicit_allow_over_default_deny() {
    let acl = Acl::new(
        AclAction::Deny,
        vec![rule(
            "allow-tcp",
            AclAction::Allow,
            AclScope::Packet,
            pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::tcp()),
        )],
    );
    let mut filter = build_filter_v4(Some(acl));

    // Matches the allow rule
    let allowed = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
    );
    assert!(is_allowed(&run(&mut filter, allowed)));

    // Destination outside the rule's dst prefix -> falls through to the default Deny
    let denied = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet(v4("10.0.0.5"), v4("20.0.1.5"), 1234, 80),
    );
    assert!(is_denied(&run(&mut filter, denied)));
}

// The first matching rule wins: a narrow Allow placed before a broad Deny lets matching traffic
// through, while traffic that only hits the later Deny is dropped
#[test]
fn first_matching_rule_wins() {
    let acl = Acl::new(
        AclAction::Deny,
        vec![
            rule(
                "allow-lower-half",
                AclAction::Allow,
                AclScope::Packet,
                pattern(&["10.0.0.0/25"], &[V2_IPS], AclProtoMatch::tcp()),
            ),
            rule(
                "deny-whole-range",
                AclAction::Deny,
                AclScope::Packet,
                pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::tcp()),
            ),
        ],
    );
    let mut filter = build_filter_v4(Some(acl));

    // 10.0.0.5 is in the /25 -> hits the Allow rule first
    let allowed = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
    );
    assert!(is_allowed(&run(&mut filter, allowed)));

    // 10.0.0.200 is outside the /25 but inside the /24 -> only the Deny rule matches
    let denied = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet(v4("10.0.0.200"), v4("20.0.0.5"), 1234, 80),
    );
    assert!(is_denied(&run(&mut filter, denied)));
}

// A rule matching only TCP must not affect UDP traffic, which falls through to the default
#[test]
fn protocol_specific_rule_does_not_match_other_protocol() {
    let acl = Acl::new(
        AclAction::Deny,
        vec![rule(
            "allow-tcp-only",
            AclAction::Allow,
            AclScope::Packet,
            pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::tcp()),
        )],
    );
    let mut filter = build_filter_v4(Some(acl));

    let tcp = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
    );
    assert!(is_allowed(&run(&mut filter, tcp)));

    // Same addresses, UDP -> the TCP-only rule doesn't apply, default Deny drops it
    let udp = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_udp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
    );
    assert!(is_denied(&run(&mut filter, udp)));
}

// A rule matching any protocol must match both TCP and UDP traffic
#[test]
fn protocol_any_rule_matches_both_tcp_and_udp() {
    let acl = Acl::new(
        AclAction::Deny,
        vec![rule(
            "allow-any-proto",
            AclAction::Allow,
            AclScope::Packet,
            pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::Any),
        )],
    );
    let mut filter = build_filter_v4(Some(acl));

    let tcp = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
    );
    assert!(is_allowed(&run(&mut filter, tcp)));

    // Same addresses, UDP -> the TCP-only rule doesn't apply, default Deny drops it
    let udp = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_udp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
    );
    assert!(is_allowed(&run(&mut filter, udp)));
}

// An 'any protocol' rule also covers non-TCP/UDP traffic (matched via the proto-agnostic table)
#[test]
fn protocol_any_rule_matches_icmp() {
    let acl = Acl::new(
        AclAction::Deny,
        vec![rule(
            "allow-any-proto",
            AclAction::Allow,
            AclScope::Packet,
            pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::Any),
        )],
    );
    let mut filter = build_filter_v4(Some(acl));

    let icmp = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_icmp_packet(v4("10.0.0.5"), v4("20.0.0.5")),
    );
    assert!(is_allowed(&run(&mut filter, icmp)));
}

// A numeric-protocol rule matches only packets carrying that exact IP protocol number
#[test]
fn protocol_other_rule_matches_only_its_protocol_number() {
    // ICMP is IP protocol 1: an Other(1) rule must match ICMP traffic.
    let acl = Acl::new(
        AclAction::Deny,
        vec![rule(
            "allow-icmp",
            AclAction::Allow,
            AclScope::Packet,
            pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::Other(1)),
        )],
    );
    let mut filter = build_filter_v4(Some(acl));
    let icmp = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_icmp_packet(v4("10.0.0.5"), v4("20.0.0.5")),
    );
    assert!(is_allowed(&run(&mut filter, icmp)));

    // A rule for a different protocol number (2 = IGMP) must not match ICMP traffic; it falls
    // through to the default Deny.
    let acl = Acl::new(
        AclAction::Deny,
        vec![rule(
            "allow-igmp",
            AclAction::Allow,
            AclScope::Packet,
            pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::Other(2)),
        )],
    );
    let mut filter = build_filter_v4(Some(acl));
    let icmp = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_icmp_packet(v4("10.0.0.5"), v4("20.0.0.5")),
    );
    assert!(is_denied(&run(&mut filter, icmp)));
}

// A numeric-protocol rule for a non-TCP/UDP protocol must not leak onto TCP traffic
#[test]
fn protocol_other_rule_does_not_match_tcp() {
    let acl = Acl::new(
        AclAction::Deny,
        vec![rule(
            "allow-icmp-only",
            AclAction::Allow,
            AclScope::Packet,
            pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::Other(1)),
        )],
    );
    let mut filter = build_filter_v4(Some(acl));

    let tcp = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
    );
    assert!(is_denied(&run(&mut filter, tcp)));
}

// For a non-TCP/UDP packet, a numeric-protocol rule and an 'any protocol' rule can both match, so
// first-match ordering must still decide (they share a single proto-range table). Both rules below
// match the ICMP packet, so the peering default never applies; only their relative order matters.
#[test]
fn protocol_any_and_other_rules_respect_order() {
    // Other(1) (ICMP) Allow placed before Any Deny -> ICMP is allowed.
    let acl = Acl::new(
        AclAction::Deny,
        vec![
            rule(
                "allow-icmp",
                AclAction::Allow,
                AclScope::Packet,
                pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::Other(1)),
            ),
            rule(
                "deny-any",
                AclAction::Deny,
                AclScope::Packet,
                pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::Any),
            ),
        ],
    );
    let mut filter = build_filter_v4(Some(acl));
    let icmp = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_icmp_packet(v4("10.0.0.5"), v4("20.0.0.5")),
    );
    assert!(is_allowed(&run(&mut filter, icmp)));

    // Any Deny placed before Other(1) Allow -> ICMP is denied (the earlier rule wins).
    let acl = Acl::new(
        AclAction::Allow,
        vec![
            rule(
                "deny-any",
                AclAction::Deny,
                AclScope::Packet,
                pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::Any),
            ),
            rule(
                "allow-icmp",
                AclAction::Allow,
                AclScope::Packet,
                pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::Other(1)),
            ),
        ],
    );
    let mut filter = build_filter_v4(Some(acl));
    let icmp = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_icmp_packet(v4("10.0.0.5"), v4("20.0.0.5")),
    );
    assert!(is_denied(&run(&mut filter, icmp)));
}

#[test]
fn ipv6_allow_and_default_deny() {
    let acl = Acl::new(
        AclAction::Deny,
        vec![rule(
            "allow-v6",
            AclAction::Allow,
            AclScope::Packet,
            pattern(&[V1_IPS_V6], &[V2_IPS_V6], AclProtoMatch::tcp()),
        )],
    );
    let mut filter = build_filter(V1_IPS_V6, V2_IPS_V6, Some(acl));

    let allowed = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet_v6(v6(net::ipv6_doc!("::5")), v6("2001:db9::5"), 1234, 80),
    );
    assert!(is_allowed(&run(&mut filter, allowed)));

    let denied = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet_v6(v6(net::ipv6_doc!("::5")), v6("2001:dbf::5"), 1234, 80),
    );
    assert!(is_denied(&run(&mut filter, denied)));
}

// -------------------------------------------------------------------------------------------------
// Flow-scope tests
//
// These exercise the reply logic in isolation by faking the flow relation that masquerade or port
// forwarding would otherwise establish: a reply packet carries flow info whose `related` flow is
// the original request. See `end_to_end` below for the same behavior through a full NAT pipeline.

// Attach flow info to `reply` linking it to the request described by `fwd_key`, mimicking an
// established session. Returns the request-side flow, which the caller must keep alive so the
// reply's weak `related` reference can still be upgraded.
fn attach_related_flow(reply: &mut Packet<TestBuffer>, fwd_key: FlowKey) -> Arc<FlowInfo> {
    let reply_key = FlowKey::try_from(&*reply).unwrap();
    let expiry = clock::now() + Duration::from_secs(60);
    let (fwd_flow, reply_flow) = FlowInfo::related_pair(
        expiry,
        fwd_key,
        FlowInfoFlags::default() | FlowInfoFlags::INITIATOR,
        reply_key,
        FlowInfoFlags::default(),
    )
    .unwrap();
    reply_flow.update_status(FlowStatus::Active);
    reply.meta_mut().flow_info = Some(reply_flow);
    fwd_flow
}

#[test]
fn flow_scope_allows_reply_for_allowed_request() {
    let acl = Acl::new(
        AclAction::Deny,
        vec![rule(
            "allow-flow",
            AclAction::Allow,
            AclScope::Flow,
            pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::tcp()),
        )],
    );
    let mut filter = build_filter_v4_masquerade(Some(acl));

    // The request is allowed by the rule directly
    let request = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
    );
    let fwd_key = FlowKey::try_from(&request).unwrap();
    assert!(is_allowed(&run(&mut filter, request)));

    // The reply doesn't match any rule directly, but is allowed because it belongs to an allowed
    // flow (scope == Flow)
    let mut reply = packet(
        vpcd(VNI2),
        Some(vpcd(VNI1)),
        build_tcp_packet(v4("20.0.0.5"), v4("10.0.0.5"), 80, 1234),
    );
    let _request_flow = attach_related_flow(&mut reply, fwd_key);
    assert!(is_allowed(&run(&mut filter, reply)));
}

#[test]
fn packet_scope_denies_reply_for_allowed_request() {
    let acl = Acl::new(
        AclAction::Deny,
        vec![rule(
            "allow-packet",
            AclAction::Allow,
            AclScope::Packet,
            pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::tcp()),
        )],
    );
    let mut filter = build_filter_v4(Some(acl));

    let request = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
    );
    let fwd_key = FlowKey::try_from(&request).unwrap();
    assert!(is_allowed(&run(&mut filter, request)));

    // With a 'packet' scope rule, the reply is not covered by the request's authorization: it
    // matches no rule directly and falls through to the default Deny
    let mut reply = packet(
        vpcd(VNI2),
        Some(vpcd(VNI1)),
        build_tcp_packet(v4("20.0.0.5"), v4("10.0.0.5"), 80, 1234),
    );
    let _request_flow = attach_related_flow(&mut reply, fwd_key);
    assert!(is_denied(&run(&mut filter, reply)));
}

// An explicit Deny rule matching the reply direction takes precedence over any flow authorization:
// the reply is dropped even though it belongs to an allowed flow. (A direct rule match is decided
// before the reply's flow relation is ever consulted.)
#[test]
fn explicit_deny_rule_drops_reply_despite_matching_flow() {
    let acl = Acl::new(
        // Default Allow, so the drop can only come from the explicit Deny rule, not the default
        AclAction::Allow,
        vec![
            // Request direction (vpc1 -> vpc2): allowed, with 'flow' scope
            rule(
                "allow-request",
                AclAction::Allow,
                AclScope::Flow,
                pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::tcp()),
            ),
            // Reply direction (vpc2 -> vpc1): explicitly denied
            directional_rule(
                "deny-reply",
                "vpc2",
                "vpc1",
                AclAction::Deny,
                AclScope::Packet,
                pattern(&[V2_IPS], &[V1_IPS], AclProtoMatch::tcp()),
            ),
        ],
    );
    let mut filter = build_filter_v4_masquerade(Some(acl));

    // The request is allowed by the request-direction rule
    let request = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
    );
    let fwd_key = FlowKey::try_from(&request).unwrap();
    assert!(is_allowed(&run(&mut filter, request)));

    // The reply belongs to the established (allowed) flow, but matches the reply-direction Deny
    // rule directly, so it is dropped regardless of the flow
    let mut reply = packet(
        vpcd(VNI2),
        Some(vpcd(VNI1)),
        build_tcp_packet(v4("20.0.0.5"), v4("10.0.0.5"), 80, 1234),
    );
    let _request_flow = attach_related_flow(&mut reply, fwd_key);
    assert!(is_denied(&run(&mut filter, reply)));
}

// A rule's validated src/dst prefixes are bound to its `from`/`to` VPCs. Make sure we process the
// source and destination manifests correctly when building the rule, and that the rule only applies
// to the correct direction.
//
// Here the rule is `vpc1 -> vpc2 Deny` over a default-Allow ACL. A reverse (vpc2 -> vpc1) packet
// carrying addresses that land in the forward rule's prefixes must NOT be denied by that rule; it
// must fall through to the peering default (Allow).
#[test]
fn directional_rule_only_applies_to_correct_direction() {
    let acl = Acl::new(
        // Default Allow: only the explicit Deny rule can drop a packet, so a denied reverse packet
        // could only come from the forward rule "leaking" into the reverse direction.
        AclAction::Allow,
        vec![rule(
            "deny-forward",
            AclAction::Deny,
            AclScope::Packet,
            pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::tcp()),
        )],
    );
    let mut filter = build_filter_v4(Some(acl));

    // Forward direction (vpc1 -> vpc2) matches the Deny rule.
    let forward = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
    );
    assert!(is_denied(&run(&mut filter, forward)));

    // Reverse direction (vpc2 -> vpc1) with addresses that fall in the forward rule's prefixes
    // (the overlapping-address-space case). The forward Deny rule must not apply; the peering
    // default (Allow) does.
    let reverse = packet(
        vpcd(VNI2),
        Some(vpcd(VNI1)),
        build_tcp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 80, 1234),
    );
    assert!(is_allowed(&run(&mut filter, reverse)));
}

// -------------------------------------------------------------------------------------------------
// End-to-end flow-scope test
//
// This runs a real NAT pipeline so the `related` flow link is established by masquerade (rather
// than faked). The ACL filter sits right after the flow filter, i.e. where the packet still
// carries pre-NAT addresses that ACL rules are written against. A 'flow'-scoped Allow rule
// authorizes the request; the reply matches no rule directly but must be allowed because it belongs
// to the established flow.

// The flow filter requests flow tracking for all packets of a peering with flow-scoped rules. Only
// the packets allowed by a flow-scoped rule, or hitting a valid flow, keep the request.
#[test]
fn only_flow_scoped_allow_rules_keep_flow_tracking() {
    let acl = Acl::new(
        AclAction::Allow,
        vec![
            rule(
                "allow-flow",
                AclAction::Allow,
                AclScope::Flow,
                pattern(&[V1_IPS], &["20.0.0.0/25"], AclProtoMatch::Udp),
            ),
            rule(
                "allow-packet",
                AclAction::Allow,
                AclScope::Packet,
                pattern(&[V1_IPS], &["20.0.0.128/26"], AclProtoMatch::Udp),
            ),
        ],
    );
    let mut filter = build_filter_v4_masquerade(Some(acl));
    let tracked = |src_vni, dst_vni, headers| {
        let mut p = packet(vpcd(src_vni), Some(vpcd(dst_vni)), headers);
        p.meta_mut().set_forced_flow_tracking(true);
        p
    };

    for (dst, rule, keeps) in [
        ("20.0.0.5", "a flow-scoped rule", true),
        ("20.0.0.130", "a packet-scoped rule", false),
        ("20.0.0.200", "the default action", false),
    ] {
        let request = tracked(
            VNI1,
            VNI2,
            build_udp_packet(v4("10.0.0.5"), v4(dst), 1234, 80),
        );
        let out = run(&mut filter, request);
        assert!(is_allowed(&out), "packet allowed by {rule} was dropped");
        assert_eq!(
            out.meta().has_forced_flow_tracking(),
            keeps,
            "wrong flow tracking request for a packet allowed by {rule}"
        );
    }

    // A reply on a valid flow keeps the request, whatever the rule that allows it
    let request = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_udp_packet(v4("10.0.0.5"), v4("20.0.0.130"), 1234, 80),
    );
    let fwd_key = FlowKey::try_from(&request).unwrap();
    let mut reply = tracked(
        VNI2,
        VNI1,
        build_udp_packet(v4("20.0.0.130"), v4("10.0.0.5"), 80, 1234),
    );
    let _request_flow = attach_related_flow(&mut reply, fwd_key);
    let out = run(&mut filter, reply);
    assert!(is_allowed(&out), "the reply was dropped");
    assert!(
        out.meta().has_forced_flow_tracking(),
        "a reply on a valid flow lost its flow tracking request"
    );
}

mod end_to_end {
    use super::{
        Acl, AclAction, AclFilterContext, AclFilterContextWriter, AclProtoMatch, AclScope,
        AclTcpFlagsMatch, build_tcp_packet_with_flags, build_udp_packet, directional_rule, expose,
        expose_masquerade, expose_static, is_allowed, is_denied, overlay, packet, pattern, peering,
        rule, syn_no_ack_pattern, tcp_flags_pattern, v4, vpcd,
    };
    use crate::AclFilter;
    use flow_entry::flow_table::WorkerFlowTable;

    use net::tcp::TcpFlags;
    use std::net::Ipv4Addr;

    use config::external::overlay::ValidatedOverlay;
    use config::external::overlay::vpcpeering::VpcExpose;

    use flow_entry::flow_table::{FlowLookup, FlowTable};
    use flow_filter::{FlowFilter, FlowFilterContext, FlowFilterContextWriter};
    use nat::masquerade::{MasqueradeConfig, NatAllocatorWriter};
    use nat::portfw::{PortForwarder, PortFwTableWriter};
    use nat::static_nat::setup::build_nat_configuration;
    use nat::static_nat::{NatTablesWriter, invalidate_stale_static_nat_flows};
    use nat::{FlowTracker, IcmpErrorHandler, Masquerade, StaticNat, migrate_tracked_flows};

    use net::FlowKey;
    use net::buffer::TestBuffer;
    use net::packet::Packet;

    use concurrency::sync::Arc;
    use pipeline::{DynPipeline, NetworkFunction, PipelineData};
    use tracing_test::traced_test;

    // Keep every writer handle alive for the lifetime of the pipeline: dropping one would tear down
    // the data it published
    struct PipelineHandles {
        flow_filter: FlowFilterContextWriter,
        static_nat: NatTablesWriter,
        _portfw: PortFwTableWriter,
        masquerade: NatAllocatorWriter,
        acl: AclFilterContextWriter,
        pipeline_data: Arc<PipelineData>,
    }

    // vpc1 masquerades (1.2.3.0/24 -> 5.5.5.5/32); vpc2 uses static NAT (`vpc2_private` <->
    // 5.6.7.0/24). An ACL allows vpc1 -> vpc2 UDP with 'flow' scope, and denies by default.
    fn build_overlay(vpc2_private: &str) -> ValidatedOverlay {
        let acl = Acl::new(
            AclAction::Deny,
            vec![rule(
                "allow-flow-udp",
                AclAction::Allow,
                AclScope::Flow,
                // Empty src/dst: match all traffic of the peering in this direction
                pattern(&[], &[], AclProtoMatch::Udp),
            )],
        );
        overlay(
            &[("vpc1", 100), ("vpc2", 200)],
            vec![peering(
                "vpc1-to-vpc2",
                ("vpc1", vec![expose_masquerade("1.2.3.0/24", "5.5.5.5/32")]),
                ("vpc2", vec![expose_static(vpc2_private, "5.6.7.0/24")]),
                Some(acl),
            )],
        )
    }

    fn setup_pipeline(
        overlay: &ValidatedOverlay,
    ) -> (
        DynPipeline<'static, TestBuffer>,
        Arc<FlowTable>,
        PipelineHandles,
    ) {
        let flow_table = Arc::new(FlowTable::default());
        let pipeline_data = Arc::new(PipelineData::new(1));

        let mut pipeline = DynPipeline::new().with_data(pipeline_data.clone());
        pipeline = pipeline.add_stage(IcmpErrorHandler::new(flow_table.clone()));
        pipeline = pipeline.add_stage(FlowLookup::new("flow-lookup", flow_table.clone()));

        // Flow filter (determines destination VPC and NAT requirements)
        let flow_filter_writer = FlowFilterContextWriter::new();
        flow_filter_writer.store(FlowFilterContext::try_from(overlay).unwrap());
        pipeline = pipeline.add_stage(FlowFilter::new(
            "flow-filter",
            flow_filter_writer.get_reader(),
        ));

        // ACL filter: placed here so packets still carry VPC-internal addresses
        let acl_writer = AclFilterContextWriter::new();
        acl_writer.store(AclFilterContext::for_test(overlay));
        pipeline = pipeline.add_stage(AclFilter::new("acl-filter", acl_writer.get_reader()));

        // Static NAT
        let mut static_nat_writer = NatTablesWriter::new();
        static_nat_writer.update_nat_tables(build_nat_configuration(overlay.vpc_table()).unwrap());
        pipeline = pipeline.add_stage(StaticNat::with_reader(
            "static-nat",
            static_nat_writer.get_reader(),
            WorkerFlowTable::new(flow_table.clone()),
        ));

        // Share the allocator between port forwarding and masquerade.
        let mut allocator = NatAllocatorWriter::new();
        allocator.update_nat_allocator(MasqueradeConfig::new(overlay.vpc_table()), 1, &flow_table);

        // Port forwarding
        let mut portfw_writer = PortFwTableWriter::new();
        portfw_writer
            .update_from_vpc_table(overlay.vpc_table(), &flow_table, 1)
            .unwrap();
        pipeline = pipeline.add_stage(PortForwarder::new(
            "port-forwarder",
            portfw_writer.reader(),
            WorkerFlowTable::new(flow_table.clone()),
        ));

        // Masquerade (creates the related flow pair used by 'flow'-scoped replies)
        pipeline = pipeline.add_stage(Masquerade::new(
            "masquerade",
            WorkerFlowTable::new(flow_table.clone()),
            allocator.get_reader(),
        ));

        // Flow tracking (creates the related flow pair for static NAT or no NAT)
        pipeline = pipeline.add_stage(FlowTracker::new(
            "flow-tracker",
            WorkerFlowTable::new(flow_table.clone()),
        ));

        let handles = PipelineHandles {
            flow_filter: flow_filter_writer,
            static_nat: static_nat_writer,
            _portfw: portfw_writer,
            masquerade: allocator,
            acl: acl_writer,
            pipeline_data,
        };
        (pipeline, flow_table, handles)
    }

    #[traced_test]
    #[tokio::test]
    #[dpdk::with_eal] // Required for flow-filter
    async fn flow_scope_end_to_end() {
        let overlay = build_overlay("192.168.0.0/24");
        let (mut pipeline, _flow_table, _handles) = setup_pipeline(&overlay);

        // Request: 1.2.3.4:1234 -> 5.6.7.8:5678 (vpc1 -> vpc2). Allowed by the flow-scoped rule and
        // NAT'd on the way out. Only the source VPC is set: the flow filter fills in the rest.
        let request = packet(
            vpcd(100),
            None,
            build_udp_packet(v4("1.2.3.4"), v4("5.6.7.8"), 1234, 5678),
        );
        let out: Vec<_> = pipeline.process(std::iter::once(request)).collect();
        let request_out = out.first().unwrap();
        assert!(
            is_allowed(request_out),
            "request should be allowed and forwarded"
        );
        assert_eq!(request_out.ip_source(), Some(v4("5.5.5.5").into()));
        assert_eq!(request_out.ip_destination(), Some(v4("192.168.0.8").into()));
        let masq_src_port = request_out.transport_src_port().unwrap().get();

        // Reply: 192.168.0.8:5678 -> 5.5.5.5:<masq port> (vpc2 -> vpc1). Matches no ACL rule
        // directly, but belongs to the established flow, so the 'flow' scope authorizes it.
        let reply = packet(
            vpcd(200),
            None,
            build_udp_packet(v4("192.168.0.8"), v4("5.5.5.5"), 5678, masq_src_port),
        );
        let out: Vec<_> = pipeline.process(std::iter::once(reply)).collect();
        let reply_out = out.first().unwrap();
        assert!(
            is_allowed(reply_out),
            "reply of an allowed flow should be allowed"
        );
        // De-NAT'd back to the original request's endpoints
        assert_eq!(reply_out.ip_source(), Some(v4("5.6.7.8").into()));
        assert_eq!(reply_out.ip_destination(), Some(v4("1.2.3.4").into()));
    }

    // vpc1 (10.0.0.0/24) <-> vpc2, with `vpc2` as the exposes of vpc2. An ACL allows vpc1 -> vpc2
    // UDP with the given scope, and denies by default.
    fn build_overlay_with(vpc2: Vec<VpcExpose>, scope: AclScope) -> ValidatedOverlay {
        let acl = Acl::new(
            AclAction::Deny,
            vec![rule(
                "allow-udp",
                AclAction::Allow,
                scope,
                pattern(&[], &[], AclProtoMatch::Udp),
            )],
        );
        overlay(
            &[("vpc1", 100), ("vpc2", 200)],
            vec![peering(
                "vpc1-to-vpc2",
                ("vpc1", vec![expose("10.0.0.0/24")]),
                ("vpc2", vpc2),
                Some(acl),
            )],
        )
    }

    fn process(
        pipeline: &mut DynPipeline<TestBuffer>,
        packet: Packet<TestBuffer>,
    ) -> Packet<TestBuffer> {
        pipeline.process(std::iter::once(packet)).next().unwrap()
    }

    // Send a request from vpc1 and its reply from vpc2, without NAT, and return the reply.
    fn request_and_reply(pipeline: &mut DynPipeline<TestBuffer>) -> Packet<TestBuffer> {
        let request = packet(
            vpcd(100),
            None,
            build_udp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 5678),
        );
        assert!(
            is_allowed(&process(pipeline, request)),
            "the request was dropped"
        );
        reply(pipeline)
    }

    fn reply(pipeline: &mut DynPipeline<TestBuffer>) -> Packet<TestBuffer> {
        let reply = packet(
            vpcd(200),
            None,
            build_udp_packet(v4("20.0.0.5"), v4("10.0.0.5"), 5678, 1234),
        );
        process(pipeline, reply)
    }

    #[traced_test]
    #[tokio::test]
    #[dpdk::with_eal] // Required for flow-filter
    async fn flow_scope_allows_replies_without_nat() {
        let overlay = build_overlay_with(vec![expose("20.0.0.0/24")], AclScope::Flow);
        let (mut pipeline, _flow_table, _handles) = setup_pipeline(&overlay);
        assert!(is_allowed(&request_and_reply(&mut pipeline)));
    }

    #[traced_test]
    #[tokio::test]
    #[dpdk::with_eal] // Required for flow-filter
    async fn packet_scope_denies_replies_without_nat() {
        let overlay = build_overlay_with(vec![expose("20.0.0.0/24")], AclScope::Packet);
        let (mut pipeline, _flow_table, _handles) = setup_pipeline(&overlay);
        assert!(is_denied(&request_and_reply(&mut pipeline)));
    }

    #[traced_test]
    #[tokio::test]
    #[dpdk::with_eal] // Required for flow-filter
    async fn flow_scope_allows_replies_with_static_nat() {
        let overlay = build_overlay_with(
            vec![expose_static("192.168.0.0/24", "5.6.7.0/24")],
            AclScope::Flow,
        );
        let (mut pipeline, _flow_table, _handles) = setup_pipeline(&overlay);

        let request = packet(
            vpcd(100),
            None,
            build_udp_packet(v4("10.0.0.5"), v4("5.6.7.8"), 1234, 5678),
        );
        let request_out = process(&mut pipeline, request);
        assert!(is_allowed(&request_out), "the request was dropped");
        assert_eq!(request_out.ip_destination(), Some(v4("192.168.0.8").into()));

        let reply = packet(
            vpcd(200),
            None,
            build_udp_packet(v4("192.168.0.8"), v4("10.0.0.5"), 5678, 1234),
        );
        let reply_out = process(&mut pipeline, reply);
        assert!(
            is_allowed(&reply_out),
            "the reply of an allowed flow was dropped"
        );
        assert_eq!(reply_out.ip_source(), Some(v4("5.6.7.8").into()));
    }

    // vpc1 (10.0.0.0/24) <-> vpc2, with `vpc2` as the exposes of vpc2. Packet-scoped rules let vpc1
    // open TCP connections to vpc2, and let vpc2 send any TCP segment to vpc1 except those opening
    // connections (SYN set, ACK clear).
    fn build_overlay_syn_no_ack(vpc2: Vec<VpcExpose>) -> ValidatedOverlay {
        let acl = Acl::new(
            AclAction::Deny,
            vec![
                rule(
                    "allow-tcp-out",
                    AclAction::Allow,
                    AclScope::Packet,
                    pattern(&[], &[], AclProtoMatch::tcp()),
                ),
                directional_rule(
                    "deny-tcp-syn-no-ack-in",
                    "vpc2",
                    "vpc1",
                    AclAction::Deny,
                    AclScope::Packet,
                    syn_no_ack_pattern(),
                ),
                directional_rule(
                    "allow-tcp-in",
                    "vpc2",
                    "vpc1",
                    AclAction::Allow,
                    AclScope::Packet,
                    pattern(&[], &[], AclProtoMatch::tcp()),
                ),
            ],
        );
        overlay(
            &[("vpc1", 100), ("vpc2", 200)],
            vec![peering(
                "vpc1-to-vpc2",
                ("vpc1", vec![expose("10.0.0.0/24")]),
                ("vpc2", vpc2),
                Some(acl),
            )],
        )
    }

    // vpc1 opens a connection to `dst` (vpc2's advertised address), vpc2 replies from `private`
    // (its native address), then tries to open a connection of its own.
    fn connections_open_from_one_side_only(
        pipeline: &mut DynPipeline<TestBuffer>,
        dst: Ipv4Addr,
        private: Ipv4Addr,
    ) {
        let client = v4("10.0.0.5");
        let tcp = |vni, src, dst, sport, dport, flags| {
            packet(
                vpcd(vni),
                None,
                build_tcp_packet_with_flags(src, dst, sport, dport, flags),
            )
        };

        let syn = tcp(100, client, dst, 1234, 80, TcpFlags::SYN);
        assert!(
            is_allowed(&process(pipeline, syn)),
            "vpc1's SYN was dropped"
        );

        let syn_ack = tcp(
            200,
            private,
            client,
            80,
            1234,
            TcpFlags::SYN | TcpFlags::ACK,
        );
        assert!(
            is_allowed(&process(pipeline, syn_ack)),
            "vpc2's SYN-ACK was dropped"
        );

        let ack = tcp(100, client, dst, 1234, 80, TcpFlags::ACK);
        assert!(
            is_allowed(&process(pipeline, ack)),
            "vpc1's ACK was dropped"
        );

        let data = tcp(
            200,
            private,
            client,
            80,
            1234,
            TcpFlags::PSH | TcpFlags::ACK,
        );
        assert!(
            is_allowed(&process(pipeline, data)),
            "vpc2's data segment was dropped"
        );

        let syn_in = tcp(200, private, client, 4321, 22, TcpFlags::SYN);
        assert!(
            is_denied(&process(pipeline, syn_in)),
            "vpc2 opened a connection to vpc1"
        );
    }

    #[traced_test]
    #[tokio::test]
    #[dpdk::with_eal] // Required for flow-filter
    async fn syn_no_ack_is_denied_from_one_side_without_nat() {
        let overlay = build_overlay_syn_no_ack(vec![expose("20.0.0.0/24")]);
        let (mut pipeline, _flow_table, _handles) = setup_pipeline(&overlay);
        connections_open_from_one_side_only(&mut pipeline, v4("20.0.0.5"), v4("20.0.0.5"));
    }

    #[traced_test]
    #[tokio::test]
    #[dpdk::with_eal] // Required for flow-filter
    async fn syn_no_ack_is_denied_from_one_side_with_static_nat() {
        let overlay = build_overlay_syn_no_ack(vec![expose_static("192.168.0.0/24", "5.6.7.0/24")]);
        let (mut pipeline, _flow_table, _handles) = setup_pipeline(&overlay);
        connections_open_from_one_side_only(&mut pipeline, v4("5.6.7.8"), v4("192.168.0.8"));
    }

    // vpc1 (10.0.0.0/24) <-> vpc2 (20.0.0.0/24), with default deny. A packet-scoped rule allowing
    // TCP segments matching `flags` comes before a flow-scoped rule allowing all TCP from vpc1 to
    // vpc2.
    fn build_overlay_mixed_scopes(flags: AclTcpFlagsMatch) -> ValidatedOverlay {
        let acl = Acl::new(
            AclAction::Deny,
            vec![
                rule(
                    "allow-tcp-packet",
                    AclAction::Allow,
                    AclScope::Packet,
                    tcp_flags_pattern(flags),
                ),
                rule(
                    "allow-tcp-flow",
                    AclAction::Allow,
                    AclScope::Flow,
                    pattern(&[], &[], AclProtoMatch::tcp()),
                ),
            ],
        );
        overlay(
            &[("vpc1", 100), ("vpc2", 200)],
            vec![peering(
                "vpc1-to-vpc2",
                ("vpc1", vec![expose("10.0.0.0/24")]),
                ("vpc2", vec![expose("20.0.0.0/24")]),
                Some(acl),
            )],
        )
    }

    // vpc1 opens a connection with a segment carrying `opening` flags, which the flow-scoped rule
    // allows, and vpc2 replies with `reply` flags. The replies must pass: classifying the opening
    // segment again for them must not select the packet-scoped rule instead.
    fn replies_pass_with_mixed_scopes(flags: AclTcpFlagsMatch, opening: TcpFlags, reply: TcpFlags) {
        let overlay = build_overlay_mixed_scopes(flags);
        let (mut pipeline, _flow_table, _handles) = setup_pipeline(&overlay);
        let (client, server) = (v4("10.0.0.5"), v4("20.0.0.5"));
        let tcp = |vni, src, dst, sport, dport, flags| {
            packet(
                vpcd(vni),
                None,
                build_tcp_packet_with_flags(src, dst, sport, dport, flags),
            )
        };

        let syn = tcp(100, client, server, 1234, 80, opening);
        assert!(
            is_allowed(&process(&mut pipeline, syn)),
            "vpc1's opening segment was dropped"
        );
        let syn_ack = tcp(200, server, client, 80, 1234, reply);
        assert!(
            is_allowed(&process(&mut pipeline, syn_ack)),
            "vpc2's reply to the opening segment was dropped"
        );
        let ack = tcp(100, client, server, 1234, 80, TcpFlags::ACK);
        assert!(
            is_allowed(&process(&mut pipeline, ack)),
            "vpc1's ACK was dropped"
        );
        let data = tcp(200, server, client, 80, 1234, TcpFlags::PSH | TcpFlags::ACK);
        assert!(
            is_allowed(&process(&mut pipeline, data)),
            "vpc2's data segment was dropped"
        );
    }

    // The packet-scoped rule matches segments with SYN clear: it does not match vpc1's SYN, but it
    // would match it with empty flags
    #[traced_test]
    #[tokio::test]
    #[dpdk::with_eal] // Required for flow-filter
    async fn replies_pass_after_packet_scoped_rule_requiring_syn_clear() {
        replies_pass_with_mixed_scopes(
            AclTcpFlagsMatch::ANY.require(TcpFlags::SYN, false),
            TcpFlags::SYN,
            TcpFlags::SYN | TcpFlags::ACK,
        );
    }

    // The packet-scoped rule matches segments with ECE clear: it does not match vpc1's ECN-setup
    // SYN (see RFC 3168), but it would match it with empty flags, or with SYN alone
    #[traced_test]
    #[tokio::test]
    #[dpdk::with_eal] // Required for flow-filter
    async fn replies_pass_after_packet_scoped_rule_requiring_ece_clear() {
        replies_pass_with_mixed_scopes(
            AclTcpFlagsMatch::ANY.require(TcpFlags::ECE, false),
            TcpFlags::SYN | TcpFlags::ECE | TcpFlags::CWR,
            TcpFlags::SYN | TcpFlags::ACK | TcpFlags::ECE,
        );
    }

    // Apply `overlay` as generation `genid`, as the management plane does, optionally migrating the
    // tracked flows.
    fn reconfigure(
        overlay: &ValidatedOverlay,
        flow_table: &FlowTable,
        handles: &mut PipelineHandles,
        genid: i64,
        migrate: bool,
    ) {
        handles
            .flow_filter
            .store(FlowFilterContext::try_from(overlay).unwrap());
        handles.acl.store(AclFilterContext::for_test(overlay));
        handles
            .static_nat
            .update_nat_tables(build_nat_configuration(overlay.vpc_table()).unwrap());
        handles.pipeline_data.open_generation(genid);
        handles.masquerade.update_nat_allocator(
            MasqueradeConfig::new(overlay.vpc_table()),
            genid,
            flow_table,
        );
        if migrate {
            let context = handles.flow_filter.get_reader().load();
            let nat_tables_reader = handles.static_nat.get_reader();
            let nat_tables = nat_tables_reader.enter().unwrap();
            migrate_tracked_flows(flow_table, &nat_tables, genid, |flow| {
                context.keeps_tracked_flow(flow)
            });
            invalidate_stale_static_nat_flows(flow_table, &nat_tables);
        }
        handles.pipeline_data.set_genid(genid);
    }

    #[traced_test]
    #[tokio::test]
    #[dpdk::with_eal] // Required for flow-filter
    async fn replies_are_allowed_across_a_config_change() {
        let overlay = build_overlay_with(vec![expose("20.0.0.0/24")], AclScope::Flow);
        let (mut pipeline, flow_table, mut handles) = setup_pipeline(&overlay);
        assert!(is_allowed(&request_and_reply(&mut pipeline)));

        reconfigure(&overlay, &flow_table, &mut handles, 2, true);
        assert!(
            is_allowed(&reply(&mut pipeline)),
            "the reply of a migrated flow was dropped"
        );
    }

    // A static NAT request from vpc1 to 5.6.7.8, translated to `private`, and its reply
    fn static_nat_request_and_reply(
        pipeline: &mut DynPipeline<TestBuffer>,
        private: &str,
    ) -> Packet<TestBuffer> {
        let request = packet(
            vpcd(100),
            None,
            build_udp_packet(v4("10.0.0.5"), v4("5.6.7.8"), 1234, 5678),
        );
        let request_out = process(pipeline, request);
        assert!(is_allowed(&request_out), "the request was dropped");
        assert_eq!(request_out.ip_destination(), Some(v4(private).into()));

        let reply = packet(
            vpcd(200),
            None,
            build_udp_packet(v4(private), v4("10.0.0.5"), 5678, 1234),
        );
        process(pipeline, reply)
    }

    #[traced_test]
    #[tokio::test]
    #[dpdk::with_eal] // Required for flow-filter
    async fn static_nat_replies_are_allowed_across_a_config_change() {
        let overlay = build_overlay_with(
            vec![expose_static("192.168.0.0/24", "5.6.7.0/24")],
            AclScope::Flow,
        );
        let (mut pipeline, flow_table, mut handles) = setup_pipeline(&overlay);
        assert!(is_allowed(&static_nat_request_and_reply(
            &mut pipeline,
            "192.168.0.8"
        )));

        reconfigure(&overlay, &flow_table, &mut handles, 2, true);
        let reply = packet(
            vpcd(200),
            None,
            build_udp_packet(v4("192.168.0.8"), v4("10.0.0.5"), 5678, 1234),
        );
        assert!(
            is_allowed(&process(&mut pipeline, reply)),
            "the reply of a migrated static NAT flow was dropped"
        );
    }

    /// When the static NAT mapping changes, but the flow is still routed with static NAT, the
    /// migration must not keep the pair: the next requests would keep it alive, while replies
    /// come back from the new address and do not hit it.
    #[traced_test]
    #[tokio::test]
    #[dpdk::with_eal] // Required for flow-filter
    async fn a_changed_static_nat_mapping_does_not_keep_a_stale_flow() {
        let before = build_overlay_with(
            vec![expose_static("192.168.0.0/24", "5.6.7.0/24")],
            AclScope::Flow,
        );
        let after = build_overlay_with(
            vec![expose_static("192.168.1.0/24", "5.6.7.0/24")],
            AclScope::Flow,
        );
        let (mut pipeline, flow_table, mut handles) = setup_pipeline(&before);
        assert!(is_allowed(&static_nat_request_and_reply(
            &mut pipeline,
            "192.168.0.8"
        )));

        reconfigure(&after, &flow_table, &mut handles, 2, true);
        let reply = static_nat_request_and_reply(&mut pipeline, "192.168.1.8");
        assert!(
            is_allowed(&reply),
            "the reply from the new static NAT address was dropped"
        );
        assert_eq!(reply.ip_source(), Some(v4("5.6.7.8").into()));
    }

    // A masqueraded request from vpc1 to 5.6.7.8, translated to `private`, and its reply
    fn masquerade_request_and_reply(
        pipeline: &mut DynPipeline<TestBuffer>,
        private: &str,
    ) -> Packet<TestBuffer> {
        let request = packet(
            vpcd(100),
            None,
            build_udp_packet(v4("1.2.3.4"), v4("5.6.7.8"), 1234, 5678),
        );
        let request_out = process(pipeline, request);
        assert!(is_allowed(&request_out), "the request was dropped");
        assert_eq!(request_out.ip_destination(), Some(v4(private).into()));
        let masq_src_port = request_out.transport_src_port().unwrap().get();

        let reply = packet(
            vpcd(200),
            None,
            build_udp_packet(v4(private), v4("5.5.5.5"), 5678, masq_src_port),
        );
        process(pipeline, reply)
    }

    /// Masquerade does not check the static NAT end of its flows when migrating them. When the
    /// static NAT mapping changes, the pair must not be kept: the next requests would keep it
    /// alive, while replies come back from the new address and do not hit it.
    #[traced_test]
    #[tokio::test]
    #[dpdk::with_eal] // Required for flow-filter
    async fn a_changed_static_nat_mapping_does_not_keep_a_stale_masquerade_flow() {
        let (mut pipeline, flow_table, mut handles) =
            setup_pipeline(&build_overlay("192.168.0.0/24"));
        assert!(is_allowed(&masquerade_request_and_reply(
            &mut pipeline,
            "192.168.0.8"
        )));

        reconfigure(
            &build_overlay("192.168.1.0/24"),
            &flow_table,
            &mut handles,
            2,
            true,
        );
        let reply = masquerade_request_and_reply(&mut pipeline, "192.168.1.8");
        assert!(
            is_allowed(&reply),
            "the reply from the new static NAT address was dropped"
        );
        assert_eq!(reply.ip_source(), Some(v4("5.6.7.8").into()));
    }

    /// Only the requests allowed by a flow-scoped rule take room in the flow table.
    #[traced_test]
    #[tokio::test]
    #[dpdk::with_eal] // Required for flow-filter
    async fn only_flow_scoped_allow_rules_open_tracked_flows() {
        let acl = Acl::new(
            AclAction::Allow,
            vec![
                rule(
                    "allow-flow",
                    AclAction::Allow,
                    AclScope::Flow,
                    pattern(&[], &["20.0.0.0/25"], AclProtoMatch::Udp),
                ),
                rule(
                    "allow-packet",
                    AclAction::Allow,
                    AclScope::Packet,
                    pattern(&[], &["20.0.0.128/26"], AclProtoMatch::Udp),
                ),
            ],
        );
        let overlay = overlay(
            &[("vpc1", 100), ("vpc2", 200)],
            vec![peering(
                "vpc1-to-vpc2",
                ("vpc1", vec![expose("10.0.0.0/24")]),
                ("vpc2", vec![expose("20.0.0.0/24")]),
                Some(acl),
            )],
        );
        let (mut pipeline, flow_table, _handles) = setup_pipeline(&overlay);

        for (dst, rule, tracked) in [
            ("20.0.0.5", "a flow-scoped rule", true),
            ("20.0.0.130", "a packet-scoped rule", false),
            ("20.0.0.200", "the default action", false),
        ] {
            let request = packet(
                vpcd(100),
                None,
                build_udp_packet(v4("10.0.0.5"), v4(dst), 1234, 5678),
            );
            let key = FlowKey::try_from(&request).unwrap();
            assert!(
                is_allowed(&process(&mut pipeline, request)),
                "request allowed by {rule} was dropped"
            );
            assert_eq!(
                flow_table.lookup(&key).is_some(),
                tracked,
                "wrong flow table entry for a request allowed by {rule}"
            );
        }
    }

    /// Instrument for `replies_are_allowed_across_a_config_change`: without migration, the ACL
    /// stage ignores the flow, now from an older generation, and drops the reply.
    #[traced_test]
    #[tokio::test]
    #[dpdk::with_eal] // Required for flow-filter
    async fn replies_are_dropped_across_a_config_change_without_migration() {
        let overlay = build_overlay_with(vec![expose("20.0.0.0/24")], AclScope::Flow);
        let (mut pipeline, flow_table, mut handles) = setup_pipeline(&overlay);
        assert!(is_allowed(&request_and_reply(&mut pipeline)));

        reconfigure(&overlay, &flow_table, &mut handles, 2, false);
        assert!(is_denied(&reply(&mut pipeline)));
    }
}

// -------------------------------------------------------------------------------------------------
// rte_acl backend differential test
//
// The semantic suite above runs on the reference backend (fast, no EAL). This module builds the
// same overlay on BOTH backends and asserts they return the same verdict for a spread of packets:
// since the reference backend's verdicts are pinned by the suite above, agreement proves the
// production rte_acl path (rule install, positional priority, per-version tables, mask-proto and
// range fields) is correct. Requires the EAL (`#[dpdk::with_eal]`).

mod dpdk_backend {
    use super::{
        Acl, AclAction, AclFilter, AclFilterContext, AclFilterContextWriter, AclProtoMatch,
        AclScope, Packet, TcpFlags, TestBuffer, V1_IPS, V2_IPS, VNI1, VNI2, ValidatedOverlay,
        build_icmp_packet, build_tcp_packet, build_tcp_packet_with_flags, build_udp_packet, expose,
        is_allowed, overlay, packet, pattern, peering, rule, run, syn_no_ack_pattern, v4, vpcd,
    };

    fn filter_with(overlay: &ValidatedOverlay, dpdk: bool) -> AclFilter {
        let writer = AclFilterContextWriter::new();
        let ctx = if dpdk {
            AclFilterContext::for_test_dpdk(overlay).expect("rte_acl backend build")
        } else {
            AclFilterContext::for_test(overlay)
        };
        writer.store(ctx);
        AclFilter::new("diff-acl-filter", writer.get_reader())
    }

    // Run a freshly built packet through a reference-backed and an rte_acl-backed filter and assert
    // both reach the same allow/deny verdict.
    fn assert_backends_agree(
        overlay: &ValidatedOverlay,
        label: &str,
        make_packet: impl Fn() -> Packet<TestBuffer>,
    ) {
        let mut reference = filter_with(overlay, false);
        let mut dpdk = filter_with(overlay, true);
        let reference_allowed = is_allowed(&run(&mut reference, make_packet()));
        let dpdk_allowed = is_allowed(&run(&mut dpdk, make_packet()));
        assert_eq!(
            reference_allowed, dpdk_allowed,
            "reference and rte_acl backends disagree on {label}"
        );
    }

    /// Retained typed rules must render identically across backends.
    #[test]
    #[dpdk::with_eal]
    fn display_is_identical_across_backends() {
        let acl = Acl::new(
            AclAction::Deny,
            vec![rule(
                "allow-tcp",
                AclAction::Allow,
                AclScope::Packet,
                pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::tcp()),
            )],
        );
        let overlay = overlay(
            &[("vpc1", VNI1), ("vpc2", VNI2)],
            vec![peering(
                "vpc1-to-vpc2",
                ("vpc1", vec![expose(V1_IPS)]),
                ("vpc2", vec![expose(V2_IPS)]),
                Some(acl),
            )],
        );

        let reference = AclFilterContext::for_test(&overlay);
        let dpdk = AclFilterContext::for_test_dpdk(&overlay).expect("rte_acl backend build");
        assert_eq!(reference.to_string(), dpdk.to_string());

        // Assert cell values without pinning widths, which depend on every value in the table.
        let dump = dpdk.to_string();
        let rule_row = dump
            .lines()
            .find(|line| line.trim_start().starts_with("[0]"))
            .unwrap_or_else(|| panic!("no rule row in:\n{dump}"));
        let cells: Vec<&str> = rule_row.split_whitespace().collect();
        assert_eq!(
            cells,
            [
                "[0]",
                "TCP",
                &VNI1.to_string(),
                &VNI2.to_string(),
                V1_IPS,
                V2_IPS,
                "*",
                "*",
                "*",
                "|",
                "Allow",
                "Packet",
                "log",
            ],
            "unexpected rule rendering:\n{dump}"
        );

        // The heading row names the same columns, in the same order, so a reader can tell which
        // value is which without counting fields against the key definition.
        let headings = dump
            .lines()
            .find(|line| line.trim_start().starts_with("rank"))
            .unwrap_or_else(|| panic!("no heading row in:\n{dump}"));
        assert_eq!(
            headings.split_whitespace().collect::<Vec<_>>(),
            [
                "rank",
                "proto",
                "src-vni",
                "dst-vni",
                "source",
                "destination",
                "src-port",
                "dst-port",
                "tcp-flags",
                "|",
                "action",
                "scope",
                "log",
            ],
            "unexpected heading row:\n{dump}"
        );
    }

    /// Both backends must agree on TCP flags matching, for every set of flags.
    #[test]
    #[dpdk::with_eal]
    fn dpdk_agrees_with_reference_on_tcp_flags() {
        let acl = Acl::new(
            AclAction::Deny,
            vec![
                rule(
                    "deny-syn-no-ack",
                    AclAction::Deny,
                    AclScope::Packet,
                    syn_no_ack_pattern(),
                ),
                rule(
                    "allow-tcp",
                    AclAction::Allow,
                    AclScope::Packet,
                    pattern(&[], &[], AclProtoMatch::tcp()),
                ),
            ],
        );
        let overlay = overlay(
            &[("vpc1", VNI1), ("vpc2", VNI2)],
            vec![peering(
                "vpc1-to-vpc2",
                ("vpc1", vec![expose(V1_IPS)]),
                ("vpc2", vec![expose(V2_IPS)]),
                Some(acl),
            )],
        );

        let dump = AclFilterContext::for_test_dpdk(&overlay)
            .expect("rte_acl backend build")
            .to_string();
        let rule_row = dump
            .lines()
            .find(|line| line.trim_start().starts_with("[0]"))
            .unwrap_or_else(|| panic!("no rule row in:\n{dump}"));
        assert!(
            rule_row.contains(" 0x02/0x12 "),
            "unexpected rule rendering:\n{dump}"
        );

        for bits in 0..=u8::MAX {
            let flags = TcpFlags::from_bits_retain(bits);
            assert_backends_agree(&overlay, &format!("tcp with flags {flags}"), || {
                packet(
                    vpcd(VNI1),
                    Some(vpcd(VNI2)),
                    build_tcp_packet_with_flags(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80, flags),
                )
            });
        }
    }

    #[test]
    #[dpdk::with_eal]
    fn dpdk_agrees_with_reference() {
        // A representative ACL exercising first-match ordering, TCP/UDP/ICMP protocol matching, and
        // the peering default. The overlapping allow-before-deny pair pins the priority wiring.
        let acl = Acl::new(
            AclAction::Deny,
            vec![
                rule(
                    "allow-lower-half",
                    AclAction::Allow,
                    AclScope::Packet,
                    pattern(&["10.0.0.0/25"], &[V2_IPS], AclProtoMatch::tcp()),
                ),
                rule(
                    "deny-whole-range",
                    AclAction::Deny,
                    AclScope::Packet,
                    pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::tcp()),
                ),
                rule(
                    "allow-icmp",
                    AclAction::Allow,
                    AclScope::Packet,
                    pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::Other(1)),
                ),
            ],
        );
        let overlay = overlay(
            &[("vpc1", VNI1), ("vpc2", VNI2)],
            vec![peering(
                "vpc1-to-vpc2",
                ("vpc1", vec![expose(V1_IPS)]),
                ("vpc2", vec![expose(V2_IPS)]),
                Some(acl),
            )],
        );

        // First-match: 10.0.0.5 is in the /25 (allow wins); 10.0.0.200 only hits the deny.
        assert_backends_agree(&overlay, "tcp in /25 (allow wins)", || {
            packet(
                vpcd(VNI1),
                Some(vpcd(VNI2)),
                build_tcp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
            )
        });
        assert_backends_agree(&overlay, "tcp outside /25 (deny)", || {
            packet(
                vpcd(VNI1),
                Some(vpcd(VNI2)),
                build_tcp_packet(v4("10.0.0.200"), v4("20.0.0.5"), 1234, 80),
            )
        });
        // UDP matches neither the TCP nor the ICMP rule -> peering default (deny).
        assert_backends_agree(&overlay, "udp (default deny)", || {
            packet(
                vpcd(VNI1),
                Some(vpcd(VNI2)),
                build_udp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
            )
        });
        // ICMP matches the Other(1) allow.
        assert_backends_agree(&overlay, "icmp (Other(1) allow)", || {
            packet(
                vpcd(VNI1),
                Some(vpcd(VNI2)),
                build_icmp_packet(v4("10.0.0.5"), v4("20.0.0.5")),
            )
        });
        // Destination outside the peering's remote range -> default deny for every protocol.
        assert_backends_agree(&overlay, "tcp to foreign dst (default deny)", || {
            packet(
                vpcd(VNI1),
                Some(vpcd(VNI2)),
                build_tcp_packet(v4("10.0.0.5"), v4("30.0.0.5"), 1234, 80),
            )
        });
    }
}

#[test]
fn a_vlan_tagged_overlay_frame_is_refused() {
    use net::vlan::Vid;

    let acl = Acl::new(
        AclAction::Deny,
        vec![rule(
            "allow-tcp",
            AclAction::Allow,
            AclScope::Packet,
            pattern(&[V1_IPS], &[V2_IPS], AclProtoMatch::tcp()),
        )],
    );
    let mut filter = build_filter_v4(Some(acl));

    let plain = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
    );
    assert!(is_allowed(&run(&mut filter, plain)));

    let tagged = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        HeaderStack::new()
            .eth(|_| {})
            .vlan(|v| {
                v.set_vid(Vid::new(4000).unwrap());
            })
            .ipv4(|ip| {
                ip.set_source(UnicastIpv4Addr::new(v4("10.0.0.5")).unwrap());
                ip.set_destination(v4("20.0.0.5"));
            })
            .tcp(|tcp| {
                tcp.set_source(TcpPort::try_from(1234u16).unwrap());
                tcp.set_destination(TcpPort::try_from(80u16).unwrap());
            })
            .build_headers()
            .unwrap(),
    );
    let out = run(&mut filter, tagged);
    assert_eq!(
        out.get_done(),
        Some(DoneReason::Unhandled),
        "a VLAN-tagged overlay frame was forwarded on the strength of its inner headers"
    );
}

#[test]
fn an_extension_header_does_not_evade_a_protocol_rule() {
    let acl = Acl::new(
        AclAction::Allow,
        vec![rule(
            "deny-tcp",
            AclAction::Deny,
            AclScope::Packet,
            pattern(&[V1_IPS_V6], &[V2_IPS_V6], AclProtoMatch::tcp()),
        )],
    );
    let mut filter = build_filter(V1_IPS_V6, V2_IPS_V6, Some(acl));

    let plain = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet_v6(v6("2001:db8::5"), v6("2001:db9::5"), 1234, 80),
    );
    assert!(is_denied(&run(&mut filter, plain)));

    let stuffed = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_tcp_packet_v6_with_hop_by_hop(v6("2001:db8::5"), v6("2001:db9::5"), 1234, 80),
    );
    assert!(
        is_denied(&run(&mut filter, stuffed)),
        "a Hop-by-Hop header carried TCP past a rule denying TCP"
    );
}

#[test]
fn a_chain_past_the_parser_limit_is_dropped_rather_than_guessed() {
    const HOP_BY_HOP: u8 = 0;
    const TCP: u8 = 6;

    let mut chain = Vec::new();
    for i in 0..4 {
        let next = if i == 3 { TCP } else { HOP_BY_HOP };
        chain.extend_from_slice(&[next, 0, 1, 4, 0, 0, 0, 0]);
    }

    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&1234u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x02;

    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0x02, 0, 0, 0, 0, 2]);
    bytes.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    bytes.extend_from_slice(&0x86DDu16.to_be_bytes());
    bytes.extend_from_slice(&[0x60, 0, 0, 0]);
    #[allow(clippy::cast_possible_truncation)]
    bytes.extend_from_slice(&((chain.len() + tcp.len()) as u16).to_be_bytes());
    bytes.push(HOP_BY_HOP);
    bytes.push(64);
    bytes.extend_from_slice(&v6("2001:db8::5").octets());
    bytes.extend_from_slice(&v6("2001:db9::5").octets());
    bytes.extend_from_slice(&chain);
    bytes.extend_from_slice(&tcp);

    let mut buffer = TestBuffer::from_raw_data(&bytes);
    let mut over_limit = Packet::new(buffer.deep_copy().unwrap()).unwrap();
    assert_eq!(
        over_limit.upper_layer_proto(),
        net::headers::UpperLayerProto::Indeterminate,
        "the parser stopped mid-chain but a protocol was reported anyway"
    );
    let _ = &mut buffer;

    over_limit.meta_mut().set_overlay(true);
    over_limit.meta_mut().src_vpcd = Some(vpcd(VNI1));
    over_limit.meta_mut().dst_vpcd = Some(vpcd(VNI2));

    let acl = Acl::new(
        AclAction::Allow,
        vec![rule(
            "allow-tcp",
            AclAction::Allow,
            AclScope::Packet,
            pattern(&[V1_IPS_V6], &[V2_IPS_V6], AclProtoMatch::tcp()),
        )],
    );
    let mut filter = build_filter(V1_IPS_V6, V2_IPS_V6, Some(acl));
    let out = run(&mut filter, over_limit);
    assert!(
        out.is_done(),
        "a packet whose header chain was never fully read went through"
    );
}

#[test]
fn a_non_first_fragment_survives_an_unrestricted_peering() {
    let mut filter = build_filter(V1_IPS_V6, V2_IPS_V6, None);

    let fragment = packet_from_bytes(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        &non_first_fragment_v6_bytes(v6(net::ipv6_doc!("::5")), v6("2001:db9::5"), 1234, 80),
    );
    let out = run(&mut filter, fragment);
    assert!(
        !out.is_done(),
        "a non-first fragment was dropped ({:?}) by a peering that restricts nothing",
        out.get_done()
    );
}

#[test]
fn a_non_first_fragment_does_not_match_a_protocol_rule() {
    let acl = Acl::new(
        AclAction::Deny,
        vec![rule(
            "permit-tcp",
            AclAction::Allow,
            AclScope::Packet,
            pattern(&[V1_IPS_V6], &[V2_IPS_V6], AclProtoMatch::tcp()),
        )],
    );
    let mut filter = build_filter(V1_IPS_V6, V2_IPS_V6, Some(acl));

    let fragment = packet_from_bytes(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        &non_first_fragment_v6_bytes(v6(net::ipv6_doc!("::5")), v6("2001:db9::5"), 1234, 80),
    );
    assert!(
        is_denied(&run(&mut filter, fragment)),
        "a fragment carrying no TCP header was admitted by a TCP-only permit"
    );
}

// -------------------------------------------------------------------------------------------------
// TCP flags matching

// A rule matching SYN set and ACK clear matches exactly these segments, whatever the other flags
#[test]
fn syn_no_ack_rule_matches_syn_without_ack_only() {
    let acl = Acl::new(
        AclAction::Deny,
        vec![rule(
            "allow-syn-no-ack",
            AclAction::Allow,
            AclScope::Packet,
            syn_no_ack_pattern(),
        )],
    );
    let mut filter = build_filter_v4(Some(acl));

    for bits in 0..=u8::MAX {
        let flags = TcpFlags::from_bits_retain(bits);
        let tcp = packet(
            vpcd(VNI1),
            Some(vpcd(VNI2)),
            build_tcp_packet_with_flags(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80, flags),
        );
        let opening = flags.contains(TcpFlags::SYN) && !flags.contains(TcpFlags::ACK);
        let out = run(&mut filter, tcp);
        assert_eq!(is_allowed(&out), opening, "flags {flags}");
        assert_eq!(is_denied(&out), !opening, "flags {flags}");
    }
}

// Denying SYN without ACK from one side leaves that side free to answer connections, but not to
// open its own
#[test]
fn syn_no_ack_deny_rule_only_blocks_connection_opening() {
    let acl = Acl::new(
        AclAction::Deny,
        vec![
            directional_rule(
                "deny-syn-no-ack-in",
                "vpc2",
                "vpc1",
                AclAction::Deny,
                AclScope::Packet,
                syn_no_ack_pattern(),
            ),
            directional_rule(
                "allow-tcp-in",
                "vpc2",
                "vpc1",
                AclAction::Allow,
                AclScope::Packet,
                pattern(&[], &[], AclProtoMatch::tcp()),
            ),
        ],
    );
    let mut filter = build_filter_v4(Some(acl));

    for (flags, allowed) in [
        (TcpFlags::SYN, false),
        (TcpFlags::SYN | TcpFlags::ECE | TcpFlags::CWR, false),
        (TcpFlags::SYN | TcpFlags::ACK, true),
        (TcpFlags::ACK, true),
        (TcpFlags::PSH | TcpFlags::ACK, true),
        (TcpFlags::FIN | TcpFlags::ACK, true),
        (TcpFlags::RST, true),
        (TcpFlags::empty(), true),
    ] {
        let tcp = packet(
            vpcd(VNI2),
            Some(vpcd(VNI1)),
            build_tcp_packet_with_flags(v4("20.0.0.5"), v4("10.0.0.5"), 80, 1234, flags),
        );
        assert_eq!(is_allowed(&run(&mut filter, tcp)), allowed, "flags {flags}");
    }
}

// A rule matching TCP flags never matches other protocols
#[test]
fn tcp_flags_rule_does_not_match_other_protocols() {
    let acl = Acl::new(
        AclAction::Deny,
        vec![
            rule(
                "deny-syn-no-ack",
                AclAction::Deny,
                AclScope::Packet,
                syn_no_ack_pattern(),
            ),
            rule(
                "allow-all",
                AclAction::Allow,
                AclScope::Packet,
                pattern(&[], &[], AclProtoMatch::Any),
            ),
        ],
    );
    let mut filter = build_filter_v4(Some(acl));

    let udp = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_udp_packet(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80),
    );
    assert!(is_allowed(&run(&mut filter, udp)));

    let icmp = packet(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        build_icmp_packet(v4("10.0.0.5"), v4("20.0.0.5")),
    );
    assert!(is_allowed(&run(&mut filter, icmp)));
}

// A non-first fragment carries no TCP header, so it never matches a TCP flags rule, whatever the
// parser read from its payload
#[test]
fn a_non_first_fragment_does_not_match_a_tcp_flags_rule() {
    let acl = Acl::new(
        AclAction::Allow,
        vec![rule(
            "deny-syn-no-ack",
            AclAction::Deny,
            AclScope::Packet,
            syn_no_ack_pattern(),
        )],
    );
    let mut filter = build_filter(V1_IPS_V6, V2_IPS_V6, Some(acl));

    let fragment = packet_from_bytes(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        &non_first_fragment_v6_bytes(v6(net::ipv6_doc!("::5")), v6("2001:db9::5"), 1234, 80),
    );
    assert!(is_allowed(&run(&mut filter, fragment)));
}

// A TCP fragment at offset 1 starts at byte 8 of the TCP header, and can overwrite the flags of the
// first fragment when the receiver reassembles them (see RFC 1858 and RFC 3128). Here, a first
// fragment with ACK set would pass, and an offset-1 fragment would set SYN and clear ACK on
// reassembly. Fragments at offset 2 or more start past the flags, and get no special treatment.
fn tcp_fragment_v4(offset: u16) -> Packet<TestBuffer> {
    let headers = HeaderStack::new()
        .eth(|_| {})
        .ipv4(|ip| {
            ip.set_source(UnicastIpv4Addr::new(v4("10.0.0.5")).unwrap());
            ip.set_destination(v4("20.0.0.5"));
            ip.set_fragment_offset(FragOffset::new(offset).unwrap());
        })
        .tcp(|tcp| {
            // Payload bytes shaped as the TCP header of a SYN
            tcp.set_source(TcpPort::try_from(1234).unwrap());
            tcp.set_destination(TcpPort::try_from(80).unwrap());
            tcp.set_flags(TcpFlags::SYN);
        })
        .build_headers()
        .unwrap();
    packet(vpcd(VNI1), Some(vpcd(VNI2)), headers)
}

fn deny_syn_no_ack_then_allow_tcp() -> Acl {
    Acl::new(
        AclAction::Allow,
        vec![
            rule(
                "deny-syn-no-ack",
                AclAction::Deny,
                AclScope::Packet,
                syn_no_ack_pattern(),
            ),
            rule(
                "allow-tcp",
                AclAction::Allow,
                AclScope::Packet,
                tcp_flags_pattern(AclTcpFlagsMatch::ANY),
            ),
        ],
    )
}

#[test]
fn a_tcp_fragment_at_offset_one_is_malformed_v4() {
    let mut filter = build_filter_v4(Some(deny_syn_no_ack_then_allow_tcp()));
    assert_eq!(
        run(&mut filter, tcp_fragment_v4(1)).get_done(),
        Some(DoneReason::Malformed)
    );
    assert!(is_allowed(&run(&mut filter, tcp_fragment_v4(2))));
}

#[test]
fn a_tcp_fragment_at_offset_one_is_malformed_v6() {
    let mut filter = build_filter(V1_IPS_V6, V2_IPS_V6, Some(deny_syn_no_ack_then_allow_tcp()));
    let fragment = |offset| {
        packet_from_bytes(
            vpcd(VNI1),
            Some(vpcd(VNI2)),
            &non_first_fragment_v6_bytes_at(
                v6(net::ipv6_doc!("::5")),
                v6("2001:db9::5"),
                1234,
                80,
                offset,
            ),
        )
    };
    assert_eq!(
        run(&mut filter, fragment(1)).get_done(),
        Some(DoneReason::Malformed)
    );
    assert!(is_allowed(&run(&mut filter, fragment(2))));
}

// The drop does not depend on the rules: it also applies to peerings without ACL
#[test]
fn a_tcp_fragment_at_offset_one_is_malformed_without_acl() {
    let mut filter = build_filter_v4(None);
    assert_eq!(
        run(&mut filter, tcp_fragment_v4(1)).get_done(),
        Some(DoneReason::Malformed)
    );
}

// A TCP packet with no TCP header has no flags we can match: it must be dropped before it reaches
// a rule that only requires flags to be clear
#[test]
fn a_tcp_packet_without_tcp_header_is_malformed() {
    let acl = Acl::new(
        AclAction::Deny,
        vec![rule(
            "allow-no-syn",
            AclAction::Allow,
            AclScope::Packet,
            tcp_flags_pattern(AclTcpFlagsMatch::ANY.require(TcpFlags::SYN, false)),
        )],
    );
    let mut filter = build_filter(V1_IPS_V6, V2_IPS_V6, Some(acl));

    let truncated = packet_from_bytes(
        vpcd(VNI1),
        Some(vpcd(VNI2)),
        &truncated_tcp_v6_bytes(v6(net::ipv6_doc!("::5")), v6("2001:db9::5")),
    );
    assert_eq!(
        run(&mut filter, truncated).get_done(),
        Some(DoneReason::Malformed)
    );
}

// Each flag can be required set or clear, independently from the others
#[test]
fn tcp_flags_rule_matches_required_flags_only() {
    let matches = [
        AclTcpFlagsMatch::ANY.require(TcpFlags::ACK, true),
        AclTcpFlagsMatch::ANY.require(TcpFlags::SYN, false),
        AclTcpFlagsMatch::ANY
            .require(TcpFlags::RST, true)
            .require(TcpFlags::FIN, false),
        AclTcpFlagsMatch::ANY
            .require(TcpFlags::FIN | TcpFlags::PSH | TcpFlags::URG, true)
            .require(TcpFlags::SYN | TcpFlags::RST | TcpFlags::ACK, false)
            .require(TcpFlags::ECE | TcpFlags::CWR, true),
    ];
    for flags_match in matches {
        let acl = Acl::new(
            AclAction::Deny,
            vec![rule(
                "allow-flags",
                AclAction::Allow,
                AclScope::Packet,
                tcp_flags_pattern(flags_match),
            )],
        );
        let mut filter = build_filter_v4(Some(acl));

        for bits in 0..=u8::MAX {
            let flags = TcpFlags::from_bits_retain(bits);
            let tcp = packet(
                vpcd(VNI1),
                Some(vpcd(VNI2)),
                build_tcp_packet_with_flags(v4("10.0.0.5"), v4("20.0.0.5"), 1234, 80, flags),
            );
            let expected = flags_match.matches(flags);
            assert_eq!(
                is_allowed(&run(&mut filter, tcp)),
                expected,
                "match {flags_match:?}, flags {flags}"
            );
        }
    }
}

// -------------------------------------------------------------------------------------------------

use std::fs::File;
use std::io::{self, BufRead};
use std::path::Path;

fn read_lines<P>(path: P) -> io::Result<io::Lines<io::BufReader<File>>>
where
    P: AsRef<Path>,
{
    let file = File::open(path)?;
    Ok(io::BufReader::new(file).lines())
}

fn load_prefixes(filename: &str) -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/tests")
        .join(filename);
    let lines: Vec<String> = read_lines(&path)
        .unwrap_or_else(|e| panic!("cannot open {}: {e}", path.display()))
        .map_while(Result::ok)
        .filter(|l| !l.trim().is_empty())
        .map(|l| if l.contains('/') { l } else { format!("{l}/32") })
        .take(
            std::env::var("BLOCKLIST_N")
                .ok()
                .and_then(|n| n.parse().ok())
                .unwrap_or(usize::MAX),
        )
        .collect();
    assert!(!lines.is_empty(), "no prefixes loaded from {}", path.display());
    lines
}

// The block list use case: a tenant VPC peers with an "internet" VPC that has a default expose,
// and an ACL on the peering drops all traffic coming from the listed prefixes. The rule's
// destination is left empty, meaning all addresses exposed by the tenant VPC.
fn blocklist_overlay(filename: &str) -> ValidatedOverlay {
    let src = load_prefixes(filename);
    let src: Vec<&str> = src.iter().map(String::as_str).collect();
    println!("loaded {} prefixes", src.len());
    let acl = Acl::new(
        AclAction::Allow,
        vec![directional_rule(
            "blocklist",
            "internet",
            "vpc1",
            AclAction::Deny,
            AclScope::Packet,
            pattern(&src, &[], AclProtoMatch::Any),
        )],
    );
    let t = std::time::Instant::now();
    let overlay = overlay(
        &[("vpc1", VNI1), ("internet", VNI2)],
        vec![peering(
            "vpc1-to-internet",
            ("vpc1", vec![expose(V1_IPS)]),
            ("internet", vec![VpcExpose::empty().set_default()]),
            Some(acl),
        )],
    );
    println!("overlay validation: {:?}", t.elapsed());
    overlay
}

fn blocklist_file() -> String {
    std::env::var("BLOCKLIST_FILE").unwrap_or_else(|_| "ipsum_cidr.txt".into())
}

#[test]
fn blocklist_reference() {
    let overlay = blocklist_overlay(&blocklist_file());
    let t = std::time::Instant::now();
    let ctx = AclFilterContext::for_test(&overlay);
    println!("reference build: {:?}", t.elapsed());
    println!("{} IPv4 rules", ctx.acls.v4().len());
}

#[test]
#[dpdk::with_eal]
fn blocklist_dpdk() {
    let overlay = blocklist_overlay(&blocklist_file());
    let t = std::time::Instant::now();
    let ctx = AclFilterContext::for_test_dpdk(&overlay).expect("rte_acl backend build");
    println!("rte_acl build: {:?}", t.elapsed());
    println!("{} IPv4 rules", ctx.acls.v4().len());
}
