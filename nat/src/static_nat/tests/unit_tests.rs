// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! NAT configuration tests

#![cfg(test)]

use config::external::ExternalConfigBuilder;
use config::external::communities::PriorityCommunityTable;
use config::external::gwgroup::{GwGroup, GwGroupTable};
use config::external::names::GroupName;
use config::external::overlay::Overlay;
use config::external::overlay::vpc::{Peering, Vpc, VpcTable};
use config::external::overlay::vpcpeering::{VpcExpose, VpcManifest, VpcPeering, VpcPeeringTable};
use config::external::underlay::Underlay;
use config::internal::device::DeviceConfig;
use config::internal::interfaces::interface::InterfaceConfig;
use config::internal::interfaces::interface::{IfVtepConfig, InterfaceType};
use config::internal::routing::bgp::BgpConfig;
use config::internal::routing::vrf::VrfConfig;
use config::{ExternalConfig, ValidatedGwConfig};

use crate::StaticNat;
use crate::static_nat::setup::build_nat_configuration;
use crate::static_nat::setup::tables::{NatTables, PerVniTable};

use lpm::prefix::{PortRange, PrefixWithOptionalPorts};
use net::buffer::PacketBufferMut;
use net::eth::mac::Mac;
use net::headers::{TryHeaders, TryHeadersMut, TryInnerIpv4, TryIpv4, TryIpv4Mut};
use net::interface::InterfaceName;
use net::ip::NextHeader;
use net::packet::test_utils::{
    build_test_icmp4_destination_unreachable_packet, build_test_ipv4_packet,
    build_test_ipv4_packet_with_transport,
};
use net::packet::{DoneReason, Packet, VpcDiscriminant};
use net::tcp::TcpPort;
use net::udp::UdpPort;
use net::vxlan::Vni;
use pipeline::NetworkFunction;
use std::assert_matches;
use std::net::Ipv4Addr;
use std::str::FromStr;
use tracing_test::traced_test;

#[track_caller]
fn ifname(name: &str) -> InterfaceName {
    name.try_into().expect("Bad ifname")
}

fn addr_v4(addr: &str) -> Ipv4Addr {
    Ipv4Addr::from_str(addr).expect("Failed to create IPv4 address")
}

fn vni(vni: u32) -> Vni {
    Vni::new_checked(vni).expect("Failed to create VNI")
}

fn get_src_ip_v4<Buf: PacketBufferMut>(packet: &Packet<Buf>) -> Ipv4Addr {
    packet
        .headers()
        .try_ipv4()
        .expect("Failed to get IPv4 header")
        .source()
        .inner()
}

fn get_dst_ip_v4<Buf: PacketBufferMut>(packet: &Packet<Buf>) -> Ipv4Addr {
    packet
        .headers()
        .try_ipv4()
        .expect("Failed to get IPv4 header")
        .destination()
}

fn get_src_port<Buf: PacketBufferMut>(packet: &Packet<Buf>) -> u16 {
    packet
        .tcp_source_port()
        .map(TcpPort::as_u16)
        .or_else(|| packet.udp_source_port().map(UdpPort::as_u16))
        .expect("Failed to get source port")
}

fn get_dst_port<Buf: PacketBufferMut>(packet: &Packet<Buf>) -> u16 {
    packet
        .tcp_destination_port()
        .map(TcpPort::as_u16)
        .or_else(|| packet.udp_destination_port().map(UdpPort::as_u16))
        .expect("Failed to get destination port")
}

fn set_addresses_v4<Buf: PacketBufferMut>(
    packet: &mut Packet<Buf>,
    src_addr: Ipv4Addr,
    dst_addr: Ipv4Addr,
) -> &Packet<Buf> {
    let hdr = packet
        .headers_mut()
        .try_ipv4_mut()
        .expect("Failed to get IPv4 header");
    hdr.set_source(src_addr.try_into().expect("Invalid Unicast IPv4 address"));
    hdr.set_destination(dst_addr);
    packet
}

fn set_ports<Buf: PacketBufferMut>(packet: &mut Packet<Buf>, src_port: u16, dst_port: u16) {
    if packet.is_tcp() {
        packet
            .set_tcp_source_port(TcpPort::new_checked(src_port).unwrap())
            .unwrap();
        packet
            .set_tcp_destination_port(TcpPort::new_checked(dst_port).unwrap())
            .unwrap();
    } else if packet.is_udp() {
        packet
            .set_udp_source_port(UdpPort::new_checked(src_port).unwrap())
            .unwrap();
        packet
            .set_udp_destination_port(UdpPort::new_checked(dst_port).unwrap())
            .unwrap();
    } else {
        panic!("Packet is not TCP or UDP");
    }
}

// Address translation

fn build_context() -> NatTables {
    // Build VpcExpose objects
    //
    //     expose:
    //       - ips:
    //         - cidr: 1.1.0.0/16
    //         - cidr: 1.2.0.0/16 # <- 1.2.3.4 will match here
    //         - not: 1.1.5.0/24  # to account for when computing the offset
    //         - not: 1.1.3.0/24  # to account for when computing the offset
    //         - not: 1.1.1.0/24  # to account for when computing the offset
    //         - not: 1.2.2.0/24  # to account for when computing the offset
    //         as:
    //         - cidr: 2.2.0.0/16
    //         - cidr: 2.1.0.0/16 # <- corresp. target range, initially
    //                            # (prefixes in BTreeSet are sorted)
    //                            # offset for 2.1.255.4, before applying exclusions
    //                            # final offset is for 2.2.0.4 after accounting for the one
    //                            # relevant exclusion prefix
    //         - not: 2.1.8.0/24  # to account for when fetching the address in range
    //         - not: 2.2.10.0/24
    //         - not: 2.2.1.0/24  # ignored, offset too low
    //         - not: 2.2.2.0/24  # ignored, offset too low
    //       - ips:
    //         - cidr: 3.0.0.0/16
    //         as:
    //         - cidr: 4.0.0.0/16
    let expose1 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("1.1.0.0/16".into())
        .not("1.1.5.0/24".into())
        .not("1.1.3.0/24".into())
        .not("1.1.1.0/24".into())
        .ip("1.2.0.0/16".into())
        .not("1.2.2.0/24".into())
        .as_range("2.2.0.0/16".into())
        .unwrap()
        .not_as("2.1.8.0/24".into())
        .unwrap()
        .not_as("2.2.10.0/24".into())
        .unwrap()
        .not_as("2.2.1.0/24".into())
        .unwrap()
        .not_as("2.2.2.0/24".into())
        .unwrap()
        .as_range("2.1.0.0/16".into())
        .unwrap();
    let expose2 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("3.0.0.0/16".into())
        .as_range("4.0.0.0/16".into())
        .unwrap();

    let manifest1 = VpcManifest::with_exposes("VPC-1", vec![expose1, expose2]);

    //     expose:
    //       - ips:
    //         - cidr: 8.0.0.0/17
    //         - cidr: 9.0.0.0/17
    //         - not: 8.0.0.0/24
    //         as:
    //         - cidr: 3.0.0.0/16
    //         - not: 3.0.1.0/24
    //       - ips:
    //         - cidr: 10.0.0.0/16 # <- corresponding target range
    //         - not: 10.0.1.0/24  # to account for when fetching the address in range
    //         - not: 10.0.2.0/24  # to account for when fetching the address in range
    //         as:
    //         - cidr: 5.5.0.0/17
    //         - cidr: 5.6.0.0/17  # <- 5.6.7.8 will match here
    //         - not: 5.6.0.0/24   # to account for when computing the offset
    //         - not: 5.6.8.0/24
    let expose3 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("8.0.0.0/17".into())
        .not("8.0.0.0/24".into())
        .ip("9.0.0.0/17".into())
        .as_range("3.0.0.0/16".into())
        .unwrap()
        .not_as("3.0.1.0/24".into())
        .unwrap();
    let expose4 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("10.0.0.0/16".into())
        .not("10.0.1.0/24".into())
        .not("10.0.2.0/24".into())
        .as_range("5.5.0.0/17".into())
        .unwrap()
        .as_range("5.6.0.0/17".into())
        .unwrap()
        .not_as("5.6.0.0/24".into())
        .unwrap()
        .not_as("5.6.8.0/24".into())
        .unwrap();

    let manifest2 = VpcManifest::with_exposes("VPC-2", vec![expose3, expose4]);

    // This code is extremely convoluted
    let mut vpctable = VpcTable::new();

    // vpc-1
    let vni1 = Vni::new_checked(100).unwrap();
    let mut vpc1 = Vpc::new("VPC-1", "67890", vni1.as_u32()).unwrap();

    // vpc-2
    let vni2 = Vni::new_checked(200).unwrap();
    let mut vpc2 = Vpc::new("VPC-2", "12345", vni2.as_u32()).unwrap();

    let peering1 = Peering {
        name: "test_peering1".into(),
        local: manifest1.clone(),
        remote: manifest2.clone(),
        remote_id: "12345".try_into().expect("Failed to create VPC ID"),
        remote_vni: vpc2.vni,
        gwgroup: GroupName::default_group(),
        acl: None,
        no_multipath: false,
    };
    let peering2 = Peering {
        name: "test_peering2".into(),
        local: manifest2,
        remote: manifest1,
        remote_id: "67890".try_into().expect("Failed to create VPC ID"),
        remote_vni: vpc1.vni,
        gwgroup: GroupName::default_group(),
        acl: None,
        no_multipath: false,
    };

    // Add peerings to vpcs
    vpc1.peerings.push(peering1.clone());
    vpc2.peerings.push(peering2.clone());

    // add vpcs to table
    vpctable.add(vpc1).unwrap();
    vpctable.add(vpc2).unwrap();

    let mut nat_table = NatTables::new();

    let mut vni_table1 = PerVniTable::new();
    vni_table1
        .add_peering(&peering1.validate().unwrap(), vni2)
        .expect("Failed to build NAT tables");

    let mut vni_table2 = PerVniTable::new();
    vni_table2
        .add_peering(&peering2.validate().unwrap(), vni1)
        .expect("Failed to build NAT tables");

    nat_table.add_table(vni_table1, vni1);
    nat_table.add_table(vni_table2, vni2);

    nat_table
}

#[test]
fn test_dst_nat_static_44() {
    const TARGET_SRC_IP: Ipv4Addr = Ipv4Addr::new(2, 2, 0, 4);
    const TARGET_DST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 136, 8);

    let nat_tables = build_context();
    let (mut nat, mut tablesw) = StaticNat::new("static-nat");
    tablesw.update_nat_tables(nat_tables);

    let mut packet = build_test_ipv4_packet(u8::MAX).unwrap();
    let mut packet_reply = packet.deep_copy().unwrap();
    packet.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(vni(100)));
    packet.meta_mut().dst_vpcd = Some(VpcDiscriminant::VNI(vni(200)));
    packet_reply.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(vni(200)));
    packet_reply.meta_mut().dst_vpcd = Some(VpcDiscriminant::VNI(vni(100)));
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().set_static_nat_src(true);
    packet.meta_mut().set_static_nat_dst(true);
    packet_reply.meta_mut().set_overlay(true);
    packet_reply.meta_mut().set_static_nat_src(true);
    packet_reply.meta_mut().set_static_nat_dst(true);

    let orig_src_ip = get_src_ip_v4(&packet);
    let orig_dst_ip = get_dst_ip_v4(&packet);

    // Check request. We expect:
    //
    // {orig_src_ip, orig_dst_ip} -> {orig_src_ip, TARGET_DST_IP}
    let packets_out: Vec<_> = nat.process(vec![packet]).collect();
    assert_eq!(packets_out.len(), 1);
    assert_eq!(packets_out[0].get_done(), None);

    let hdr_out = &packets_out[0]
        .try_ipv4()
        .expect("Failed to get IPv4 header");
    println!("L3 header: {hdr_out:?}");
    assert_eq!(hdr_out.source().inner(), TARGET_SRC_IP);
    assert_eq!(hdr_out.destination(), TARGET_DST_IP);

    // Check that reply gets reverse source NAT. We expect:
    //
    // {TARGET_DST_IP, orig_src_ip} -> {orig_dst_ip, orig_src_ip}
    set_addresses_v4(&mut packet_reply, TARGET_DST_IP, TARGET_SRC_IP);

    let packets_out_reply: Vec<_> = nat.process(vec![packet_reply]).collect();
    assert_eq!(packets_out_reply.len(), 1);
    assert_eq!(packets_out_reply[0].get_done(), None);

    let hdr_out_reply = &packets_out_reply[0]
        .try_ipv4()
        .expect("Failed to get IPv4 header");
    println!("L3 header: {hdr_out_reply:?}");
    assert_eq!(hdr_out_reply.source().inner(), orig_dst_ip);
    assert_eq!(hdr_out_reply.destination(), orig_src_ip);
}

#[test]
fn test_nat_icmp_error_msg_static_44() {
    let nat_tables = build_context();
    let (mut nat, mut tablesw) = StaticNat::new("static-nat");
    tablesw.update_nat_tables(nat_tables);

    // Imaginary request was:
    // (1.1.0.1 -> 5.5.0.1) translated as (2.1.0.1 -> 10.0.0.1)
    //
    // Reply (this packet):
    // - Destination unreachable contains inner packet with (2.1.0.1 -> 10.0.0.1)
    // - Outer IP header: (10.0.0.1 -> 2.1.0.1) should be translated as (5.5.0.1 -> 1.1.0.1)
    // - Inner IP header should be translated back to (1.1.0.1 -> 5.5.0.1)

    let mut packet = build_test_icmp4_destination_unreachable_packet(
        addr_v4("10.0.0.1"),
        addr_v4("2.1.0.1"),
        addr_v4("2.1.0.1"),
        addr_v4("10.0.0.1"),
        NextHeader::TCP,
        1234,
        5678,
    )
    .unwrap();

    packet.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(vni(200)));
    packet.meta_mut().dst_vpcd = Some(VpcDiscriminant::VNI(vni(100)));
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().set_static_nat_src(true);
    packet.meta_mut().set_static_nat_dst(true);

    let packets_out: Vec<_> = nat.process(vec![packet]).collect();
    assert_eq!(packets_out.len(), 1);
    assert_eq!(packets_out[0].get_done(), None);

    let outer_ip = packets_out[0].try_ipv4().unwrap();
    assert_eq!(outer_ip.source().inner(), addr_v4("5.5.0.1"));
    assert_eq!(outer_ip.destination(), addr_v4("1.1.0.1"));
    let inner_ip = packets_out[0].try_inner_ipv4().unwrap();
    assert_eq!(inner_ip.source().inner(), addr_v4("1.1.0.1"));
    assert_eq!(inner_ip.destination(), addr_v4("5.5.0.1"));
}

#[allow(clippy::too_many_lines)]
fn build_sample_config() -> ValidatedGwConfig {
    fn add_expose(manifest: &mut VpcManifest, expose: VpcExpose) {
        manifest.add_expose(expose);
    }

    let mut vpc_table = VpcTable::new();
    let _ = vpc_table.add(Vpc::new("VPC-1", "AAAAA", 100).expect("Failed to add VPC"));
    let _ = vpc_table.add(Vpc::new("VPC-2", "BBBBB", 200).expect("Failed to add VPC"));
    let _ = vpc_table.add(Vpc::new("VPC-3", "CCCCC", 300).expect("Failed to add VPC"));
    let _ = vpc_table.add(Vpc::new("VPC-4", "DDDDD", 400).expect("Failed to add VPC"));

    // VPC1 --------- VPC 2
    //  |    \           |
    //  |      \         |
    //  |        \       |
    //  |          \     |
    //  |            \   |
    // VPC3 --------- VPC 4

    // VPC1 <-> VPC2
    let expose121 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("1.1.0.0/16".into())
        .as_range("10.12.0.0/16".into())
        .unwrap();
    let expose122 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("1.2.0.0/16".into())
        .as_range("10.98.128.0/17".into())
        .unwrap()
        .as_range("10.99.0.0/17".into())
        .unwrap();
    let expose123 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("1.3.0.0/24".into())
        .as_range("10.100.0.0/24".into())
        .unwrap();
    let expose211 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("1.2.2.0/24".into())
        .as_range("10.201.201.0/24".into())
        .unwrap();
    let expose212 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("1.2.3.0/24".into())
        .as_range("10.201.202.0/24".into())
        .unwrap();
    let expose213 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("2.0.0.0/24".into())
        .as_range("10.201.203.0/24".into())
        .unwrap();
    let expose214 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("2.0.1.0/28".into())
        .as_range("10.201.204.192/28".into())
        .unwrap();

    // VPC1 <-> VPC3
    let expose131 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("1.1.0.0/16".into())
        .as_range("3.3.0.0/16".into())
        .unwrap();
    let expose132 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("1.2.0.0/16".into())
        .as_range("3.1.0.0/16".into())
        .unwrap()
        .not_as("3.1.128.0/17".into())
        .unwrap()
        .as_range("3.2.0.0/17".into())
        .unwrap();
    let expose311 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("192.168.128.0/24".into())
        .as_range("3.3.3.0/24".into())
        .unwrap();

    // VPC1 <-> VPC4
    let expose141 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("1.1.0.0/16".into())
        .as_range("4.4.0.0/16".into())
        .unwrap();
    let expose411 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("1.1.0.0/16".into())
        .as_range("4.5.0.0/16".into())
        .unwrap();

    // VPC2 <-> VPC4
    let expose241 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("2.4.0.0/16".into())
        .not("2.4.1.0/24".into())
        .as_range("44.0.0.0/16".into())
        .unwrap()
        .not_as("44.0.200.0/24".into())
        .unwrap();
    let expose421 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("4.4.0.0/16".into())
        .not("4.4.128.0/18".into())
        .as_range("44.4.0.0/16".into())
        .unwrap()
        .not_as("44.4.64.0/18".into())
        .unwrap();

    // VPC3 <-> VPC4
    let expose341 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("192.168.100.0/24".into())
        .as_range("34.34.34.0/24".into())
        .unwrap();
    let expose431 = VpcExpose::empty().ip("4.4.0.0/24".into());

    // VPC1 <-> VPC2
    let mut manifest12 = VpcManifest::new("VPC-1");
    add_expose(&mut manifest12, expose121);
    add_expose(&mut manifest12, expose122);
    add_expose(&mut manifest12, expose123);
    let mut manifest21 = VpcManifest::new("VPC-2");
    add_expose(&mut manifest21, expose211);
    add_expose(&mut manifest21, expose212);
    add_expose(&mut manifest21, expose213);
    add_expose(&mut manifest21, expose214);

    // VPC1 <-> VPC3
    let mut manifest13 = VpcManifest::new("VPC-1");
    add_expose(&mut manifest13, expose131);
    add_expose(&mut manifest13, expose132);
    let mut manifest31 = VpcManifest::new("VPC-3");
    add_expose(&mut manifest31, expose311);

    // VPC1 <-> VPC4
    let mut manifest14 = VpcManifest::new("VPC-1");
    add_expose(&mut manifest14, expose141);
    let mut manifest41 = VpcManifest::new("VPC-4");
    add_expose(&mut manifest41, expose411);

    // VPC2 <-> VPC4
    let mut manifest24 = VpcManifest::new("VPC-2");
    add_expose(&mut manifest24, expose241);
    let mut manifest42 = VpcManifest::new("VPC-4");
    add_expose(&mut manifest42, expose421);

    // VPC3 <-> VPC4
    let mut manifest34 = VpcManifest::new("VPC-3");
    add_expose(&mut manifest34, expose341);
    let mut manifest43 = VpcManifest::new("VPC-4");
    add_expose(&mut manifest43, expose431);

    let peering12 = VpcPeering::with_default_group("VPC-1--VPC-2", manifest12, manifest21);
    let peering31 = VpcPeering::with_default_group("VPC-3--VPC-1", manifest31, manifest13);
    let peering14 = VpcPeering::with_default_group("VPC-1--VPC-4", manifest14, manifest41);
    let peering24 = VpcPeering::with_default_group("VPC-2--VPC-4", manifest24, manifest42);
    let peering34 = VpcPeering::with_default_group("VPC-3--VPC-4", manifest34, manifest43);

    let mut peering_table = VpcPeeringTable::new();
    peering_table.add(peering12).expect("Failed to add peering");
    peering_table.add(peering31).expect("Failed to add peering");
    peering_table.add(peering14).expect("Failed to add peering");
    peering_table.add(peering24).expect("Failed to add peering");
    peering_table.add(peering34).expect("Failed to add peering");

    let overlay = Overlay::new(vpc_table, peering_table);

    build_gwconfig_from_overlay(overlay).validate().unwrap()
}

// Use the provided overlay with some default configuration to build a valid `ExternalConfig`. This
// configuration is not really relevant to our tests, we just want a valid `ExternalConfig` object to
// work with.
pub(crate) fn build_gwconfig_from_overlay(overlay: Overlay) -> ExternalConfig {
    let device_config = DeviceConfig::new();

    let vtep = InterfaceConfig::new(
        ifname("vtep"),
        InterfaceType::Vtep(IfVtepConfig {
            mac: Some(Mac::from([0xca, 0xfe, 0xba, 0xbe, 0x00, 0x01])),
            local: Ipv4Addr::from_str("127.0.0.1").expect("Failed to create local address"),
            ttl: None,
            vni: None,
        }),
        false,
    );
    let mut vrf_config = VrfConfig::new("default", None, true);
    vrf_config.add_interface_config(vtep);
    let bgp = BgpConfig::new(1);
    vrf_config.set_bgp(bgp);
    let underlay = Underlay {
        vrf: vrf_config,
        vtep: None,
    };

    let mut group_table = GwGroupTable::new();
    group_table
        .add_group(GwGroup::new(GroupName::default_group()))
        .unwrap();

    let mut external_builder = ExternalConfigBuilder::default();
    external_builder.gwname("test-gw".to_string());
    external_builder.genid(1);
    external_builder.device(device_config);
    external_builder.underlay(underlay);
    external_builder.overlay(overlay);
    external_builder.gwgroups(group_table);
    external_builder.communities(PriorityCommunityTable::new());
    external_builder
        .build()
        .expect("Failed to build external config")
}

fn check_packet(
    nat: &mut StaticNat,
    src_vni: Vni,
    dst_vni: Vni,
    orig_src_ip: Ipv4Addr,
    orig_dst_ip: Ipv4Addr,
) -> (Ipv4Addr, Ipv4Addr, Option<DoneReason>) {
    let mut packet = build_test_ipv4_packet(u8::MAX).unwrap();
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().set_static_nat_src(true);
    packet.meta_mut().set_static_nat_dst(true);
    packet.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(src_vni));
    packet.meta_mut().dst_vpcd = Some(VpcDiscriminant::VNI(dst_vni));
    set_addresses_v4(&mut packet, orig_src_ip, orig_dst_ip);

    let packets_out: Vec<_> = nat.process([packet]).collect();
    let hdr_out = packets_out[0]
        .try_ipv4()
        .expect("Failed to get IPv4 header");
    let done_reason = packets_out[0].get_done();

    (hdr_out.source().inner(), hdr_out.destination(), done_reason)
}

#[test]
#[cfg_attr(not(miri), traced_test)]
#[allow(clippy::too_many_lines)]
fn test_full_config() {
    let config = build_sample_config();

    let nat_tables = build_nat_configuration(config.external().overlay().vpc_table()).unwrap();
    #[cfg(not(miri))]
    println!("Nat tables: {nat_tables:#?}");

    let (mut nat, mut tablesw) = StaticNat::new("static-nat");
    tablesw.update_nat_tables(nat_tables.clone());

    // No NAT
    let (orig_src, orig_dst) = (addr_v4("8.8.8.8"), addr_v4("9.9.9.9"));
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(100), vni(200), orig_src, orig_dst);
    assert_eq!(output_src, orig_src);
    assert_eq!(output_dst, orig_dst);
    assert_eq!(done_reason, None);

    // expose121 <-> expose211
    let (orig_src, orig_dst) = (addr_v4("1.1.2.3"), addr_v4("10.201.201.18"));
    let (target_src, target_dst) = (addr_v4("10.12.2.3"), addr_v4("1.2.2.18"));
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(100), vni(200), orig_src, orig_dst);
    assert_eq!(output_src, target_src);
    assert_eq!(output_dst, target_dst);
    assert_eq!(done_reason, None);
    // Reverse path
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(200), vni(100), target_dst, target_src);
    assert_eq!(output_src, orig_dst);
    assert_eq!(output_dst, orig_src);
    assert_eq!(done_reason, None);

    // expose122 <-> expose211
    let (orig_src, orig_dst) = (addr_v4("1.2.129.3"), addr_v4("10.201.201.22"));
    let (target_src, target_dst) = (addr_v4("10.99.1.3"), addr_v4("1.2.2.22"));
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(100), vni(200), orig_src, orig_dst);
    assert_eq!(output_src, target_src);
    assert_eq!(output_dst, target_dst);
    assert_eq!(done_reason, None);
    // Reverse path
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(200), vni(100), target_dst, target_src);
    assert_eq!(output_src, orig_dst);
    assert_eq!(output_dst, orig_src);
    assert_eq!(done_reason, None);

    // expose123 <-> expose214
    let (orig_src, orig_dst) = (addr_v4("1.3.0.7"), addr_v4("10.201.204.193"));
    let (target_src, target_dst) = (addr_v4("10.100.0.7"), addr_v4("2.0.1.1"));
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(100), vni(200), orig_src, orig_dst);
    assert_eq!(output_src, target_src);
    assert_eq!(output_dst, target_dst);
    assert_eq!(done_reason, None);
    // Reverse path
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(200), vni(100), target_dst, target_src);
    assert_eq!(output_src, orig_dst);
    assert_eq!(output_dst, orig_src);
    assert_eq!(done_reason, None);

    // expose131 <-> expose311 (reusing expose121 private IPs)
    let (orig_src, orig_dst) = (addr_v4("1.1.3.3"), addr_v4("3.3.3.3"));
    let (target_src, target_dst) = (addr_v4("3.3.3.3"), addr_v4("192.168.128.3"));
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(100), vni(300), orig_src, orig_dst);
    assert_eq!(output_src, target_src);
    assert_eq!(output_dst, target_dst);
    assert_eq!(done_reason, None);
    // Reverse path
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(300), vni(100), target_dst, target_src);
    assert_eq!(output_src, orig_dst);
    assert_eq!(output_dst, orig_src);
    assert_eq!(done_reason, None);

    // expose132 <-> expose311
    let (orig_src, orig_dst) = (addr_v4("1.2.130.1"), addr_v4("3.3.3.3"));
    let (target_src, target_dst) = (addr_v4("3.2.2.1"), addr_v4("192.168.128.3"));
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(100), vni(300), orig_src, orig_dst);
    assert_eq!(output_src, target_src);
    assert_eq!(output_dst, target_dst);
    assert_eq!(done_reason, None);
    // Reverse path
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(300), vni(100), target_dst, target_src);
    assert_eq!(output_src, orig_dst);
    assert_eq!(output_dst, orig_src);
    assert_eq!(done_reason, None);

    // expose141 <-> expose411
    let (orig_src, orig_dst) = (addr_v4("1.1.1.1"), addr_v4("4.5.1.1"));
    let (target_src, target_dst) = (addr_v4("4.4.1.1"), addr_v4("1.1.1.1"));
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(100), vni(400), orig_src, orig_dst);
    assert_eq!(output_src, target_src);
    assert_eq!(output_dst, target_dst);
    assert_eq!(done_reason, None);
    // Reverse path
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(400), vni(100), target_dst, target_src);
    assert_eq!(output_src, orig_dst);
    assert_eq!(output_dst, orig_src);
    assert_eq!(done_reason, None);

    // expose241 <-> expose421 (first/last addresses of ranges)
    let (orig_src, orig_dst) = (addr_v4("2.4.255.255"), addr_v4("44.4.0.0"));
    let (target_src, target_dst) = (addr_v4("44.0.255.255"), addr_v4("4.4.0.0"));
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(200), vni(400), orig_src, orig_dst);
    assert_eq!(output_src, target_src);
    assert_eq!(output_dst, target_dst);
    assert_eq!(done_reason, None);
    // Reverse path
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(400), vni(200), target_dst, target_src);
    assert_eq!(output_src, orig_dst);
    assert_eq!(output_dst, orig_src);
    assert_eq!(done_reason, None);

    // expose241 <-> expose421 (playing with not/not_as)
    let (orig_src, orig_dst) = (addr_v4("2.4.2.1"), addr_v4("44.4.136.2"));
    let (target_src, target_dst) = (addr_v4("44.0.1.1"), addr_v4("4.4.72.2"));
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(200), vni(400), orig_src, orig_dst);
    assert_eq!(output_src, target_src);
    assert_eq!(output_dst, target_dst);
    assert_eq!(done_reason, None);
    // Reverse path
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(400), vni(200), target_dst, target_src);
    assert_eq!(output_src, orig_dst);
    assert_eq!(output_dst, orig_src);
    assert_eq!(done_reason, None);

    // expose341 <-> expose431 (one-side NAT)
    let (orig_src, orig_dst) = (addr_v4("192.168.100.34"), addr_v4("4.4.0.43"));
    let (target_src, target_dst) = (addr_v4("34.34.34.34"), addr_v4("4.4.0.43"));
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(300), vni(400), orig_src, orig_dst);
    assert_eq!(output_src, target_src);
    assert_eq!(output_dst, target_dst);
    assert_eq!(done_reason, None);
    // Reverse path
    let (output_src, output_dst, done_reason) =
        check_packet(&mut nat, vni(400), vni(300), target_dst, target_src);
    assert_eq!(output_src, orig_dst);
    assert_eq!(output_dst, orig_src);
    assert_eq!(done_reason, None);
}

// Address + port translation

fn build_gwconfig_from_exposes(
    exposes_left: Vec<VpcExpose>,
    exposes_right: Vec<VpcExpose>,
) -> ValidatedGwConfig {
    fn add_expose(manifest: &mut VpcManifest, expose: VpcExpose) {
        manifest.add_expose(expose);
    }

    let mut vpc_table = VpcTable::new();
    let _ = vpc_table.add(Vpc::new("VPC-1", "VPC01", 100).unwrap());
    let _ = vpc_table.add(Vpc::new("VPC-2", "VPC02", 200).unwrap());

    let mut manifest12 = VpcManifest::new("VPC-1");
    for expose in exposes_left {
        add_expose(&mut manifest12, expose);
    }
    let mut manifest21 = VpcManifest::new("VPC-2");
    for expose in exposes_right {
        add_expose(&mut manifest21, expose);
    }

    let peering12 = VpcPeering::with_default_group("VPC-1--VPC-2", manifest12, manifest21);

    let mut peering_table = VpcPeeringTable::new();
    peering_table.add(peering12).expect("Failed to add peering");

    let overlay = Overlay::new(vpc_table, peering_table);

    build_gwconfig_from_overlay(overlay.clone())
        .validate()
        .unwrap()
}

fn check_packet_with_ports(
    nat: &mut StaticNat,
    src_vni: Vni,
    dst_vni: Vni,
    orig_src_ip: Ipv4Addr,
    orig_src_port: u16,
    orig_dst_ip: Ipv4Addr,
    orig_dst_port: u16,
) -> (Ipv4Addr, u16, Ipv4Addr, u16, Option<DoneReason>) {
    let mut packet = build_test_ipv4_packet_with_transport(u8::MAX, Some(NextHeader::TCP)).unwrap();
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().set_static_nat_src(true);
    packet.meta_mut().set_static_nat_dst(true);
    packet.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(src_vni));
    packet.meta_mut().dst_vpcd = Some(VpcDiscriminant::VNI(dst_vni));
    set_addresses_v4(&mut packet, orig_src_ip, orig_dst_ip);
    set_ports(&mut packet, orig_src_port, orig_dst_port);

    let packets_out: Vec<_> = nat.process(vec![packet]).collect();
    let pkt_out = &packets_out[0];

    (
        get_src_ip_v4(pkt_out),
        get_src_port(pkt_out),
        get_dst_ip_v4(pkt_out),
        get_dst_port(pkt_out),
        pkt_out.get_done(),
    )
}

#[test]
#[cfg_attr(not(emulated), traced_test)]
fn test_config_with_port_ranges_basic() {
    let expose1 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip(PrefixWithOptionalPorts::new(
            "1.1.0.0/16".into(),
            Some(PortRange::new(4001, 5000).unwrap()),
        ))
        .as_range(PrefixWithOptionalPorts::new(
            "10.1.0.0/16".into(),
            Some(PortRange::new(8001, 9000).unwrap()),
        ))
        .unwrap();
    let expose2 = VpcExpose::empty().ip(PrefixWithOptionalPorts::new(
        "10.2.0.0/16".into(),
        Some(PortRange::new(1, 5).unwrap()),
    ));

    let gw_config = build_gwconfig_from_exposes(vec![expose1], vec![expose2]);
    let nat_tables = build_nat_configuration(gw_config.external().overlay().vpc_table()).unwrap();
    let (mut nat, mut tablesw) = StaticNat::new("static-nat");
    tablesw.update_nat_tables(nat_tables);

    let (orig_src_addr, orig_src_port, orig_dst_addr, orig_dst_port) =
        (addr_v4("1.1.2.3"), 4024, addr_v4("10.2.2.18"), 1);
    let (target_src_addr, target_src_port) = (addr_v4("10.1.2.3"), 8024);
    let (output_src_addr, output_src_port, output_dst_addr, output_dst_port, done_reason) =
        check_packet_with_ports(
            &mut nat,
            vni(100),
            vni(200),
            orig_src_addr,
            orig_src_port,
            orig_dst_addr,
            orig_dst_port,
        );
    assert_eq!(output_src_addr, target_src_addr);
    assert_eq!(output_src_port, target_src_port);
    assert_eq!(output_dst_addr, orig_dst_addr);
    assert_eq!(output_dst_port, orig_dst_port);
    assert_eq!(done_reason, None);
    // Reverse path
    let (output_src_addr, output_src_port, output_dst_addr, output_dst_port, done_reason) =
        check_packet_with_ports(
            &mut nat,
            vni(200),
            vni(100),
            output_dst_addr,
            output_dst_port,
            output_src_addr,
            output_src_port,
        );
    assert_eq!(output_src_addr, orig_dst_addr);
    assert_eq!(output_src_port, orig_dst_port);
    assert_eq!(output_dst_addr, orig_src_addr);
    assert_eq!(output_dst_port, orig_src_port);
    assert_eq!(done_reason, None);
}

#[test]
#[cfg_attr(not(emulated), traced_test)]
#[allow(clippy::too_many_lines)]
fn test_config_with_port_ranges_complex() {
    let expose1 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip(PrefixWithOptionalPorts::new(
            "1.1.1.0/24".into(),
            Some(PortRange::new(4001, 5000).unwrap()), // 256 IPs, 1000 ports
        ))
        .not(PrefixWithOptionalPorts::new(
            "1.1.1.64/26".into(),
            Some(PortRange::new(4001, 5000).unwrap()), // 64 IPs, 1000 ports (exclusion)
        ))
        .not(PrefixWithOptionalPorts::new(
            "1.1.1.128/25".into(),
            Some(PortRange::new(4501, 5000).unwrap()), // 128 IPs, 500 ports (exclusion)
        ))
        .ip(PrefixWithOptionalPorts::new(
            "1.1.2.0/25".into(),
            Some(PortRange::new(4001, 5000).unwrap()), // 128 IPs, 1000 ports
        ))
        .ip(PrefixWithOptionalPorts::new(
            "1.1.3.0/25".into(),
            Some(PortRange::new(5001, 5500).unwrap()), // 128 IPs, 500 ports
        ))
        // Total: (256 * 1000 + 128 * 1000 + 128 * 500) - (64 * 1000 + 128 * 500)
        //     = 320,000 ip/port combinations
        //
        // End of exposed prefixes, beginning of translated prefixes
        .as_range(PrefixWithOptionalPorts::new(
            "10.1.0.0/30".into(),
            Some(PortRange::new(2001, 2300).unwrap()), // 4 IPs, 300 ports
        ))
        .unwrap()
        .as_range(PrefixWithOptionalPorts::new(
            "10.1.0.128/25".into(),
            Some(PortRange::new(2001, 3000).unwrap()), // 128 IPs, 1000 ports
        ))
        .unwrap()
        .as_range(PrefixWithOptionalPorts::new(
            "10.1.1.0/25".into(),
            Some(PortRange::new(2501, 3000).unwrap()), // 128 IPs, 500 ports
        ))
        .unwrap()
        .as_range(PrefixWithOptionalPorts::new(
            "10.1.1.128/25".into(),
            Some(PortRange::new(3001, 4000).unwrap()), // 128 IPs, 1000 ports
        ))
        .unwrap()
        .not_as(PrefixWithOptionalPorts::new(
            "10.1.1.128/25".into(),
            Some(PortRange::new(3456, 3755).unwrap()), // 128 IPs, 300 ports (exclusion)
        ))
        .unwrap()
        .as_range(PrefixWithOptionalPorts::new(
            "10.1.2.3/32".into(),
            Some(PortRange::new(1, 37200).unwrap()), // 1 IP, 37200 ports
        ))
        .unwrap();
    // Total: (4 * 300 + 128 * 1000 + 128 * 500 + 128 * 1000 + 1 * 37200) - (128 * 300)
    //     = 320,000 ip/port combinations

    let expose2 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip(PrefixWithOptionalPorts::new(
            "2.1.0.0/32".into(),
            Some(PortRange::new(1, 32768).unwrap()), // 1 IP, 32768 ports
        ))
        .ip(PrefixWithOptionalPorts::new(
            "2.1.0.1/32".into(),
            Some(PortRange::new(1, 32768).unwrap()), // 1 IP, 32768 ports
        ))
        .as_range(PrefixWithOptionalPorts::new(
            "10.2.0.0/30".into(),
            Some(PortRange::new(1, 16384).unwrap()), // 4 IPs, 16384 ports
        ))
        .unwrap();

    // First address/port (assuming ordered ranges)

    let gw_config = build_gwconfig_from_exposes(vec![expose1], vec![expose2]);
    let nat_tables = build_nat_configuration(gw_config.external().overlay().vpc_table()).unwrap();
    let (mut nat, mut tablesw) = StaticNat::new("static-nat");
    tablesw.update_nat_tables(nat_tables);

    let (orig_src_addr, orig_src_port, orig_dst_addr, orig_dst_port) =
        (addr_v4("1.1.1.0"), 4001, addr_v4("10.2.0.0"), 1);
    let (target_src_addr, target_src_port, target_dst_addr, target_dst_port) =
        (addr_v4("10.1.0.0"), 2001, addr_v4("2.1.0.0"), 1);
    let (output_src_addr, output_src_port, output_dst_addr, output_dst_port, done_reason) =
        check_packet_with_ports(
            &mut nat,
            vni(100),
            vni(200),
            orig_src_addr,
            orig_src_port,
            orig_dst_addr,
            orig_dst_port,
        );
    assert_eq!(output_src_addr, target_src_addr);
    assert_eq!(output_src_port, target_src_port);
    assert_eq!(output_dst_addr, target_dst_addr);
    assert_eq!(output_dst_port, target_dst_port);
    assert_eq!(done_reason, None);
    // Reverse path
    let (output_src_addr, output_src_port, output_dst_addr, output_dst_port, done_reason) =
        check_packet_with_ports(
            &mut nat,
            vni(200),
            vni(100),
            output_dst_addr,
            output_dst_port,
            output_src_addr,
            output_src_port,
        );
    assert_eq!(output_src_addr, orig_dst_addr);
    assert_eq!(output_src_port, orig_dst_port);
    assert_eq!(output_dst_addr, orig_src_addr);
    assert_eq!(output_dst_port, orig_src_port);
    assert_eq!(done_reason, None);

    // Last address/port (assuming ordered ranges)

    let (orig_src_addr, orig_src_port, orig_dst_addr, orig_dst_port) =
        (addr_v4("1.1.3.127"), 5500, addr_v4("10.2.0.3"), 16384);
    let (target_src_addr, target_src_port, target_dst_addr, target_dst_port) =
        (addr_v4("10.1.2.3"), 37200, addr_v4("2.1.0.1"), 32768);
    let (output_src_addr, output_src_port, output_dst_addr, output_dst_port, done_reason) =
        check_packet_with_ports(
            &mut nat,
            vni(100),
            vni(200),
            orig_src_addr,
            orig_src_port,
            orig_dst_addr,
            orig_dst_port,
        );
    assert_eq!(output_src_addr, target_src_addr);
    assert_eq!(output_src_port, target_src_port);
    assert_eq!(output_dst_addr, target_dst_addr);
    assert_eq!(output_dst_port, target_dst_port);
    assert_eq!(done_reason, None);
    // Reverse path
    let (output_src_addr, output_src_port, output_dst_addr, output_dst_port, done_reason) =
        check_packet_with_ports(
            &mut nat,
            vni(200),
            vni(100),
            output_dst_addr,
            output_dst_port,
            output_src_addr,
            output_src_port,
        );
    assert_eq!(output_src_addr, orig_dst_addr);
    assert_eq!(output_src_port, orig_dst_port);
    assert_eq!(output_dst_addr, orig_src_addr);
    assert_eq!(output_dst_port, orig_src_port);
    assert_eq!(done_reason, None);

    // Something in the middle

    let (orig_src_addr, orig_src_port, orig_dst_addr, orig_dst_port) =
        (addr_v4("1.1.1.255"), 4500, addr_v4("10.2.0.1"), 16384);
    let (target_src_addr, target_src_port, target_dst_addr, target_dst_port) =
        (addr_v4("10.1.0.254"), 2800, addr_v4("2.1.0.0"), 32768);
    let (output_src_addr, output_src_port, output_dst_addr, output_dst_port, done_reason) =
        check_packet_with_ports(
            &mut nat,
            vni(100),
            vni(200),
            orig_src_addr,
            orig_src_port,
            orig_dst_addr,
            orig_dst_port,
        );
    assert_eq!(output_src_addr, target_src_addr);
    assert_eq!(output_src_port, target_src_port);
    assert_eq!(output_dst_addr, target_dst_addr);
    assert_eq!(output_dst_port, target_dst_port);
    assert_eq!(done_reason, None);
    // Reverse path
    let (output_src_addr, output_src_port, output_dst_addr, output_dst_port, done_reason) =
        check_packet_with_ports(
            &mut nat,
            vni(200),
            vni(100),
            output_dst_addr,
            output_dst_port,
            output_src_addr,
            output_src_port,
        );
    assert_eq!(output_src_addr, orig_dst_addr);
    assert_eq!(output_src_port, orig_dst_port);
    assert_eq!(output_dst_addr, orig_src_addr);
    assert_eq!(output_dst_port, orig_src_port);
    assert_eq!(done_reason, None);

    // Same, moving one port forward in the list

    let (orig_src_addr, orig_src_port, orig_dst_addr, orig_dst_port) =
        (addr_v4("1.1.2.0"), 4001, addr_v4("10.2.0.2"), 1);
    let (target_src_addr, target_src_port, target_dst_addr, target_dst_port) =
        (addr_v4("10.1.0.254"), 2801, addr_v4("2.1.0.1"), 1);
    let (output_src_addr, output_src_port, output_dst_addr, output_dst_port, done_reason) =
        check_packet_with_ports(
            &mut nat,
            vni(100),
            vni(200),
            orig_src_addr,
            orig_src_port,
            orig_dst_addr,
            orig_dst_port,
        );
    assert_eq!(output_src_addr, target_src_addr);
    assert_eq!(output_src_port, target_src_port);
    assert_eq!(output_dst_addr, target_dst_addr);
    assert_eq!(output_dst_port, target_dst_port);
    assert_eq!(done_reason, None);
    // Reverse path
    let (output_src_addr, output_src_port, output_dst_addr, output_dst_port, done_reason) =
        check_packet_with_ports(
            &mut nat,
            vni(200),
            vni(100),
            output_dst_addr,
            output_dst_port,
            output_src_addr,
            output_src_port,
        );
    assert_eq!(output_src_addr, orig_dst_addr);
    assert_eq!(output_src_port, orig_dst_port);
    assert_eq!(output_dst_addr, orig_src_addr);
    assert_eq!(output_dst_port, orig_src_port);
    assert_eq!(done_reason, None);
}

#[test]
#[cfg_attr(not(emulated), traced_test)]
fn test_config_with_port_ranges_with_default() {
    let expose1 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip(PrefixWithOptionalPorts::new(
            "1.1.0.0/16".into(),
            Some(PortRange::new(4001, 5000).unwrap()),
        ))
        .as_range(PrefixWithOptionalPorts::new(
            "10.1.0.0/16".into(),
            Some(PortRange::new(8001, 9000).unwrap()),
        ))
        .unwrap();
    let expose2 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip(PrefixWithOptionalPorts::new(
            "1.2.0.0/16".into(),
            Some(PortRange::new(2001, 3000).unwrap()),
        ))
        .as_range(PrefixWithOptionalPorts::new(
            "10.2.0.0/16".into(),
            Some(PortRange::new(6001, 7000).unwrap()),
        ))
        .unwrap();
    let expose3 = VpcExpose::empty().set_default();

    let gw_config = build_gwconfig_from_exposes(vec![expose1], vec![expose2, expose3]);
    let nat_tables = build_nat_configuration(gw_config.external().overlay().vpc_table()).unwrap();
    let (mut nat, mut tablesw) = StaticNat::new("static-nat");
    tablesw.update_nat_tables(nat_tables);

    // Using the expose with a prefix
    let (orig_src_addr, orig_src_port, orig_dst_addr, orig_dst_port) =
        (addr_v4("1.1.2.3"), 4024, addr_v4("10.2.2.18"), 7000);
    let (target_src_addr, target_src_port, target_dst_addr, target_dst_port) =
        (addr_v4("10.1.2.3"), 8024, addr_v4("1.2.2.18"), 3000);
    let (output_src_addr, output_src_port, output_dst_addr, output_dst_port, done_reason) =
        check_packet_with_ports(
            &mut nat,
            vni(100),
            vni(200),
            orig_src_addr,
            orig_src_port,
            orig_dst_addr,
            orig_dst_port,
        );
    assert_eq!(output_src_addr, target_src_addr);
    assert_eq!(output_src_port, target_src_port);
    assert_eq!(output_dst_addr, target_dst_addr);
    assert_eq!(output_dst_port, target_dst_port);
    assert_eq!(done_reason, None);
    // Reverse path
    let (output_src_addr, output_src_port, output_dst_addr, output_dst_port, done_reason) =
        check_packet_with_ports(
            &mut nat,
            vni(200),
            vni(100),
            output_dst_addr,
            output_dst_port,
            output_src_addr,
            output_src_port,
        );
    assert_eq!(output_src_addr, orig_dst_addr);
    assert_eq!(output_src_port, orig_dst_port);
    assert_eq!(output_dst_addr, orig_src_addr);
    assert_eq!(output_dst_port, orig_src_port);
    assert_eq!(done_reason, None);

    // Using the default expose
    let (orig_src_addr, orig_src_port, orig_dst_addr, orig_dst_port) =
        (addr_v4("1.1.2.3"), 4024, addr_v4("123.123.123.123"), 7000);
    let (target_src_addr, target_src_port) = (addr_v4("10.1.2.3"), 8024);
    let (output_src_addr, output_src_port, output_dst_addr, output_dst_port, done_reason) =
        check_packet_with_ports(
            &mut nat,
            vni(100),
            vni(200),
            orig_src_addr,
            orig_src_port,
            orig_dst_addr,
            orig_dst_port,
        );
    assert_eq!(output_src_addr, target_src_addr);
    assert_eq!(output_src_port, target_src_port);
    assert_eq!(output_dst_addr, orig_dst_addr);
    assert_eq!(output_dst_port, orig_dst_port);
    assert_eq!(done_reason, None);
    // Reverse path
    let (output_src_addr, output_src_port, output_dst_addr, output_dst_port, done_reason) =
        check_packet_with_ports(
            &mut nat,
            vni(200),
            vni(100),
            output_dst_addr,
            output_dst_port,
            output_src_addr,
            output_src_port,
        );
    assert_eq!(output_src_addr, orig_dst_addr);
    assert_eq!(output_src_port, orig_dst_port);
    assert_eq!(output_dst_addr, orig_src_addr);
    assert_eq!(output_dst_port, orig_src_port);
    assert_eq!(done_reason, None);
}

/// Check address and port checksum updates through `StaticNat::process`.
#[test]
#[cfg_attr(not(emulated), traced_test)]
fn static_nat_leaves_a_checksum_a_full_recompute_would_agree_with() {
    use net::checksum::Checksum;
    use net::headers::{Transport, TryHeaders, TryTransport};

    let expose1 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip(PrefixWithOptionalPorts::new(
            "1.1.0.0/16".into(),
            Some(PortRange::new(4001, 5000).unwrap()),
        ))
        .as_range(PrefixWithOptionalPorts::new(
            "10.1.0.0/16".into(),
            Some(PortRange::new(8001, 9000).unwrap()),
        ))
        .unwrap();
    let expose2 = VpcExpose::empty().ip(PrefixWithOptionalPorts::new(
        "10.2.0.0/16".into(),
        Some(PortRange::new(1, 5).unwrap()),
    ));

    let gw_config = build_gwconfig_from_exposes(vec![expose1], vec![expose2]);
    let nat_tables = build_nat_configuration(gw_config.external().overlay().vpc_table()).unwrap();
    let (mut nat, mut tablesw) = StaticNat::new("static-nat");
    tablesw.update_nat_tables(nat_tables);

    let src_vni = Vni::new_checked(100).unwrap();
    let dst_vni = Vni::new_checked(200).unwrap();

    let mut packet = build_test_ipv4_packet_with_transport(u8::MAX, Some(NextHeader::TCP)).unwrap();
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().set_static_nat_src(true);
    packet.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(src_vni));
    packet.meta_mut().dst_vpcd = Some(VpcDiscriminant::VNI(dst_vni));
    set_addresses_v4(
        &mut packet,
        Ipv4Addr::new(1, 1, 0, 1),
        Ipv4Addr::new(10, 2, 0, 1),
    );
    set_ports(&mut packet, 4001, 1);
    // Incremental updates require a valid starting checksum.
    packet.update_checksums();

    let mut out = nat.process([packet]);
    let mut pkt_out = out.next().expect("one packet out");
    assert_matches!(out.next(), None, "expected only one packet");

    // Require a translation so the checksum check is meaningful.
    assert_ne!(
        get_src_ip_v4(&pkt_out),
        Ipv4Addr::new(1, 1, 0, 1),
        "the packet was not translated; the test is not exercising anything"
    );

    let checksum_of = |p: &_| -> Option<u16> {
        TryHeaders::headers(p)
            .try_transport()
            .and_then(|tp| match tp {
                Transport::Tcp(tcp) => tcp.checksum().map(u16::from),
                Transport::Udp(udp) => udp.checksum().map(u16::from),
                _ => None,
            })
    };

    assert!(
        !pkt_out.meta().checksum_refresh(),
        "static NAT asked for a full payload recompute; the incremental path was not taken"
    );
    pkt_out
        .headers()
        .try_ipv4()
        .expect("an IPv4 header")
        .validate_checksum(&())
        .expect("static NAT left the IPv4 header checksum stale");
    let incremental = checksum_of(&pkt_out);
    pkt_out.update_checksums();
    assert_eq!(
        incremental,
        checksum_of(&pkt_out),
        "the incremental checksum after static NAT disagrees with a full recompute"
    );
}

/// A non-first fragment carries no transport header. Static NAT translates its addresses and
/// leaves the fragment body alone, even where it looks like ports.
#[test]
fn static_nat_leaves_the_payload_of_a_non_first_fragment_alone() {
    use net::headers::{TryHeaders, TryTransport};
    use net::ipv4::frag_offset::FragOffset;

    // Address-only translation, which applies to a fragment, and one with ports, which can't.
    let address_only = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip("1.1.0.0/16".into())
        .as_range("10.1.0.0/16".into())
        .unwrap();
    let with_ports = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip(PrefixWithOptionalPorts::new(
            "1.3.0.0/16".into(),
            Some(PortRange::new(4001, 5000).unwrap()),
        ))
        .as_range(PrefixWithOptionalPorts::new(
            "10.3.0.0/16".into(),
            Some(PortRange::new(8001, 9000).unwrap()),
        ))
        .unwrap();
    let remote = VpcExpose::empty().ip("10.2.0.0/16".into());
    let gw_config = build_gwconfig_from_exposes(vec![address_only, with_ports], vec![remote]);
    let nat_tables = build_nat_configuration(gw_config.external().overlay().vpc_table()).unwrap();
    let (mut nat, mut tablesw) = StaticNat::new("static-nat");
    tablesw.update_nat_tables(nat_tables);

    for (src, proto) in [
        (Ipv4Addr::new(1, 1, 0, 1), NextHeader::TCP),
        (Ipv4Addr::new(1, 1, 0, 1), NextHeader::UDP),
        (Ipv4Addr::new(1, 3, 0, 1), NextHeader::TCP),
        (Ipv4Addr::new(1, 3, 0, 1), NextHeader::UDP),
    ] {
        let mut packet = build_test_ipv4_packet_with_transport(u8::MAX, Some(proto)).unwrap();
        packet.meta_mut().set_overlay(true);
        packet.meta_mut().set_static_nat_src(true);
        packet.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(vni(100)));
        packet.meta_mut().dst_vpcd = Some(VpcDiscriminant::VNI(vni(200)));
        set_addresses_v4(&mut packet, src, Ipv4Addr::new(10, 2, 0, 1));
        set_ports(&mut packet, 4001, 1);
        packet.update_checksums();
        packet
            .try_ipv4_mut()
            .unwrap()
            .set_fragment_offset(FragOffset::new(185).unwrap());
        // Reparse: the parser stops at a non-first fragment, so the transport bytes become payload.
        let meta = packet.meta().clone();
        let mut packet = Packet::new(packet.serialize().unwrap()).unwrap();
        *packet.meta_mut() = meta;
        assert_eq!(packet.headers().try_transport(), None);
        let body = packet.payload().as_ref().to_vec();

        let mut out = nat.process([packet]);
        let pkt_out = out.next().expect("one packet out");
        assert_matches!(out.next(), None, "expected only one packet");

        assert_eq!(
            pkt_out.payload().as_ref(),
            body.as_slice(),
            "static NAT rewrote the payload of a non-first fragment from {src} ({proto:?})"
        );
        if src.octets()[1] == 1 {
            assert_eq!(
                get_src_ip_v4(&pkt_out),
                Ipv4Addr::new(10, 1, 0, 1),
                "an address-only translation applies to a fragment too"
            );
        }
    }
}

/// An IPv6 UDP checksum of zero cannot take a delta, so static NAT must request a recompute.
#[test]
fn a_zero_ipv6_udp_checksum_asks_for_a_recompute() {
    use net::checksum::Checksum;
    use net::headers::{Transport, TryIpMut, TryTransportMut};
    use net::ip::UnicastIpAddr;
    use net::packet::test_utils::build_test_ipv6_packet_with_transport;
    use net::udp::UdpChecksum;
    use std::net::{IpAddr, Ipv6Addr};

    let expose1 = VpcExpose::empty()
        .make_static_nat()
        .unwrap()
        .ip(PrefixWithOptionalPorts::new("2001:db8:1::/64".into(), None))
        .as_range(PrefixWithOptionalPorts::new("2001:db8:a::/64".into(), None))
        .unwrap();
    let expose2 =
        VpcExpose::empty().ip(PrefixWithOptionalPorts::new("2001:db8:2::/64".into(), None));

    let gw_config = build_gwconfig_from_exposes(vec![expose1], vec![expose2]);
    let nat_tables = build_nat_configuration(gw_config.external().overlay().vpc_table()).unwrap();
    let (mut nat, mut tablesw) = StaticNat::new("static-nat");
    tablesw.update_nat_tables(nat_tables);

    let src = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1);
    let mut packet = build_test_ipv6_packet_with_transport(u8::MAX, Some(NextHeader::UDP)).unwrap();
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().set_static_nat_src(true);
    packet.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(Vni::new_checked(100).unwrap()));
    packet.meta_mut().dst_vpcd = Some(VpcDiscriminant::VNI(Vni::new_checked(200).unwrap()));
    let net = packet.try_ip_mut().unwrap();
    net.try_set_source(UnicastIpAddr::try_from(IpAddr::V6(src)).unwrap())
        .unwrap();
    net.try_set_destination(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 1)))
        .unwrap();
    match packet.headers_mut().try_transport_mut() {
        Some(Transport::Udp(udp)) => {
            udp.set_checksum(UdpChecksum::new(0)).unwrap();
        }
        _ => unreachable!(),
    }

    let mut out = nat.process([packet]);
    let pkt_out = out.next().expect("one packet out");
    assert_matches!(out.next(), None, "expected only one packet");

    assert_ne!(
        pkt_out.ip_source(),
        Some(IpAddr::V6(src)),
        "the packet was not translated; the test is not exercising anything"
    );
    assert!(
        pkt_out.meta().checksum_refresh(),
        "a zero IPv6 UDP checksum was translated without requesting a recompute"
    );
}

mod flow_tracking {
    use super::{build_context, vni};
    use crate::StaticNat;
    use crate::static_nat::NatTablesWriter;
    use concurrency::sync::Arc;
    use flow_entry::flow_table::FlowTable;
    use flow_entry::flow_table::WorkerFlowTable;
    use net::FlowKey;
    use net::buffer::TestBuffer;
    use net::flows::nat_state::NatFlowState;
    use net::ip::NextHeader;
    use net::packet::test_utils::build_test_ipv4_packet_with_transport;
    use net::packet::{Packet, VpcDiscriminant};
    use pipeline::NetworkFunction;

    fn setup() -> (StaticNat, NatTablesWriter, Arc<FlowTable>) {
        let flow_table = Arc::new(FlowTable::default());
        let mut tablesw = NatTablesWriter::new();
        tablesw.update_nat_tables(build_context());
        let nat = StaticNat::with_reader(
            "static-nat",
            tablesw.get_reader(),
            WorkerFlowTable::new(flow_table.clone()),
        );
        (nat, tablesw, flow_table)
    }

    // A TCP SYN from VNI 100 to VNI 200, with static NAT on both ends
    fn syn(tracked: bool) -> Packet<TestBuffer> {
        let mut packet = build_test_ipv4_packet_with_transport(u8::MAX, Some(NextHeader::TCP))
            .unwrap_or_else(|_| unreachable!());
        let meta = packet.meta_mut();
        meta.src_vpcd = Some(VpcDiscriminant::VNI(vni(100)));
        meta.dst_vpcd = Some(VpcDiscriminant::VNI(vni(200)));
        meta.set_overlay(true);
        meta.set_static_nat_src(true);
        meta.set_static_nat_dst(true);
        meta.set_forced_flow_tracking(tracked);
        packet
    }

    /// The next packets of the connection hit the flow table with their headers from before
    /// translation, and replies come back to the translated addresses.
    #[tokio::test]
    async fn a_tracked_flow_uses_the_initial_key_and_the_translated_reply() {
        let (mut nat, _tablesw, flow_table) = setup();
        let packet = syn(true);
        let initial_key = FlowKey::try_from(&packet).unwrap_or_else(|_| unreachable!());

        let out = nat
            .process(vec![packet])
            .next()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(out.get_done(), None);
        let translated_key = FlowKey::try_from(&out).unwrap_or_else(|_| unreachable!());
        assert_ne!(
            initial_key, translated_key,
            "the fixture was not translated"
        );

        let forward = flow_table
            .lookup(&initial_key)
            .unwrap_or_else(|| unreachable!("no flow for the headers from before static NAT"));
        assert!(matches!(forward.locked.read().nat, NatFlowState::StaticNat));
        let reverse_key = translated_key.reverse(Some(VpcDiscriminant::VNI(vni(200))));
        let reverse = flow_table
            .lookup(&reverse_key)
            .unwrap_or_else(|| unreachable!("no flow for the translated headers, reversed"));
        assert!(matches!(reverse.locked.read().nat, NatFlowState::StaticNat));
    }

    #[tokio::test]
    async fn an_untracked_flow_gets_no_flow_pair() {
        let (mut nat, _tablesw, flow_table) = setup();
        let packet = syn(false);
        let initial_key = FlowKey::try_from(&packet).unwrap_or_else(|_| unreachable!());

        let out = nat
            .process(vec![packet])
            .next()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(out.get_done(), None);
        assert!(flow_table.lookup(&initial_key).is_none());
    }
}
