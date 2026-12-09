// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

#![cfg(test)]
use flow_entry::flow_table::WorkerFlowTable;

use crate::masquerade::{MasqueradeConfig, NatAllocatorWriter};
use crate::{IcmpErrorHandler, Masquerade};
use ahash::HashMap;
use common::cliprovider::Frame;
use concurrency::sync::{Arc, Weak};
use config::GenId;
use config::external::overlay::Overlay;
use config::external::overlay::vpc::{Vpc, VpcTable};
use config::external::overlay::vpcpeering::{
    MappingPolicy, VpcExpose, VpcManifest, VpcPeering, VpcPeeringTable,
};
use flow_entry::flow_table::{FlowLookup, FlowTable, TimerRegistry};
use net::flows::nat_state::MasqueradeState;
use net::flows::nat_state::NatAction;
use net::flows::{AtomicConnState, ConnState};
// The real flow-filter links dpdk-sys, which cannot build under miri; it is only used by tests with
// #[dpdk::with_eal] below. The miri-eligible tests use the local TestFlowFilter mock instead.
#[cfg(not(miri))]
use flow_filter::{FlowFilter, FlowFilterContext, FlowFilterContextWriter};
use net::buffer::{PacketBufferMut, TestBuffer};
use net::eth::mac::Mac;
use net::flows::{FlowInfo, FlowStatus};
use net::headers::{
    EmbeddedTransport, TryEmbeddedTransport as _, TryIcmp4, TryInnerIpv4, TryIpv4, TryUdp,
};
use net::headers::{TryIcmp6, TryTcpMut};
use net::icmp4::TruncatedIcmp4;
use net::icmp4::{Icmp4DestUnreachable, Icmp4Type};
use net::icmp6::{Icmp6DestUnreachable, Icmp6PacketTooBig, Icmp6Type};
use net::ip::NextHeader;
use net::packet::test_utils::build_test_ipv6_packet_with_transport;
use net::packet::test_utils::build_test_tcp_ipv4_packet;
use net::packet::test_utils::{
    Icmp6ErrorAddrs, IcmpEchoDirection, IcmpErrorAddrs,
    assert_checksum_current_or_refresh_requested, build_test_icmp4_destination_unreachable_packet,
    build_test_icmp4_destination_unreachable_packet_with_code, build_test_icmp4_echo,
    build_test_icmp6_echo, build_test_icmp6_error_packet, build_test_udp_ipv4_frame,
};
use net::packet::{DoneReason, Packet, VpcDiscriminant};
use net::tcp::TruncatedTcp;
use net::udp::{TruncatedUdp, UdpPort};
use net::vxlan::Vni;
use net::{FlowKey, IpProtoKey, UdpProtoKey};
use pipeline::DynPipeline;
use pipeline::NetworkFunction;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::time::Duration;
use tracectl::get_trace_ctl;
use tracing::debug;
use tracing_test::traced_test;

const ONE_MINUTE: Duration = Duration::from_mins(1);
use crate::static_nat::tests::build_gwconfig_from_overlay;

fn test_case(msg: &str) {
    println!("{}", Frame(msg));
}

#[derive(Default)]
struct TestFlowFilter(HashMap<VpcDiscriminant, VpcDiscriminant>);
impl TestFlowFilter {
    fn with_peerings(peerings: Vec<(VpcDiscriminant, VpcDiscriminant)>) -> Self {
        let mut new = TestFlowFilter::default();
        for (src_vpcd, dst_vpcd) in peerings {
            new.0.insert(src_vpcd, dst_vpcd);
            new.0.insert(dst_vpcd, src_vpcd);
        }
        new
    }
}
impl NetworkFunction<TestBuffer> for TestFlowFilter {
    fn process_burst(&mut self, burst: &mut Vec<Packet<TestBuffer>>) {
        for packet in burst.iter_mut() {
            let src_vpcd = packet.meta().src_vpcd.unwrap(); // packets must have src vpcd
            debug!("packet comes from {src_vpcd}");
            let Some(dst_vpcd) = self.0.get(&src_vpcd) else {
                panic!("Did not find dst vpcd for source  vpcd: {src_vpcd}");
            };
            debug!(" ... and goes to {dst_vpcd}");
            packet.meta_mut().dst_vpcd = Some(*dst_vpcd);
        }
    }
}

// build pipeline: icmp-error-handler|flow-lookup|masquerade
fn setup_pipeline_masquerade(
    flow_filter: TestFlowFilter,
) -> (
    Arc<FlowTable>,
    DynPipeline<'static, TestBuffer>,
    NatAllocatorWriter,
) {
    let alloc_writer = NatAllocatorWriter::new();
    let alloc_reader = alloc_writer.get_reader_factory().handle();

    let flow_table = Arc::new(FlowTable::default());
    let flow_lookup = FlowLookup::new("flow-lookup", flow_table.clone());
    let icmp_error_handler = IcmpErrorHandler::new(flow_table.clone());
    let nat = Masquerade::new(
        "masq",
        WorkerFlowTable::new(flow_table.clone()),
        alloc_reader,
    );
    let pipeline: DynPipeline<'static, TestBuffer> = DynPipeline::new()
        .add_stage(icmp_error_handler)
        .add_stage(flow_lookup)
        .add_stage(flow_filter)
        .add_stage(nat);

    (flow_table, pipeline, alloc_writer)
}

fn test_setup(
    genid: GenId,
    overlay: &Overlay,
) -> (
    Arc<FlowTable>,
    DynPipeline<'static, TestBuffer>,
    NatAllocatorWriter,
) {
    let overlay = overlay.validate().unwrap();

    // build the configuration for the nat allocator
    let nat_config = MasqueradeConfig::new(overlay.vpc_table());

    // build the config for the test flow filter and the flow filter
    let peerings: Vec<_> = nat_config
        .iter()
        .map(|p| (p.src_vpcd, p.dst_vpcd))
        .collect();
    let flow_filter = TestFlowFilter::with_peerings(peerings);

    // build pipeline: icmp-error-handler|flow-lookup|TestFlowFilter|masquerade
    let (flow_table, pipeline, mut alloc_writer) = setup_pipeline_masquerade(flow_filter);

    // setup the NAT allocator
    alloc_writer.update_nat_allocator(nat_config, genid, &flow_table);

    (flow_table, pipeline, alloc_writer)
}

fn addr_v4(addr: &str) -> Ipv4Addr {
    Ipv4Addr::from_str(addr).expect("Failed to create IPv4 address")
}

fn v4_addrs(src: &str, dst: &str) -> net::flow_key::FlowAddrs {
    net::flow_key::FlowAddrs::V4 {
        src: net::ipv4::UnicastIpv4Addr::new(addr_v4(src)).expect("fixture sources are unicast"),
        dst: net::ipv4::UnicastIpv4Addr::new(addr_v4(dst))
            .expect("fixture destinations are unicast"),
    }
}

fn vni(vni: u32) -> Vni {
    Vni::new_checked(vni).expect("Failed to create VNI")
}

fn vpcd(vni_id: u32) -> VpcDiscriminant {
    VpcDiscriminant::from_vni(vni(vni_id))
}

#[allow(clippy::too_many_lines)]
fn build_overlay_4vpcs() -> Overlay {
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
        .make_masquerade(Some(ONE_MINUTE))
        .unwrap()
        .ip("1.1.0.0/16".into())
        .as_range("10.12.0.0/16".into())
        .unwrap();
    let expose122 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.2.0.0/16".into())
        .as_range("10.98.128.0/17".into())
        .unwrap()
        .as_range("10.99.0.0/17".into())
        .unwrap();
    let expose123 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.3.0.0/24".into())
        .as_range("10.100.0.0/24".into())
        .unwrap();
    let expose211 = VpcExpose::empty().ip("10.201.201.0/24".into());
    let expose212 = VpcExpose::empty().ip("10.201.202.0/24".into());
    let expose213 = VpcExpose::empty().ip("10.201.203.0/24".into());
    let expose214 = VpcExpose::empty().ip("10.201.204.192/28".into());

    // VPC1 <-> VPC3
    let expose131 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.1.0.0/16".into())
        .as_range("3.3.0.0/16".into())
        .unwrap();
    let expose132 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.2.0.0/16".into())
        .as_range("3.1.0.0/16".into())
        .unwrap()
        .not_as("3.1.128.0/17".into())
        .unwrap()
        .as_range("3.2.0.0/17".into())
        .unwrap();
    let expose311 = VpcExpose::empty().ip("3.3.3.0/24".into());

    // VPC1 <-> VPC4
    let expose141 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.1.0.0/16".into())
        .as_range("4.4.0.0/16".into())
        .unwrap();
    let expose411 = VpcExpose::empty().ip("4.5.0.0/16".into());

    // VPC2 <-> VPC4
    let expose241 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("2.4.0.0/16".into())
        .not("2.4.1.0/24".into())
        .as_range("44.0.0.0/16".into())
        .unwrap()
        .not_as("44.0.200.0/24".into())
        .unwrap();
    let expose421 = VpcExpose::empty()
        .ip("44.4.0.0/16".into())
        .not("44.4.64.0/18".into());

    // VPC3 <-> VPC4
    let expose341 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("192.168.100.0/24".into())
        .as_range("34.34.34.0/24".into())
        .unwrap();
    let expose431 = VpcExpose::empty().ip("4.4.0.0/24".into());

    // VPC1 <-> VPC2
    let manifest12 = VpcManifest::new("VPC-1")
        .exposing(expose121)
        .exposing(expose122)
        .exposing(expose123);

    let manifest21 = VpcManifest::new("VPC-2")
        .exposing(expose211)
        .exposing(expose212)
        .exposing(expose213)
        .exposing(expose214);

    // VPC1 <-> VPC3
    let manifest13 = VpcManifest::new("VPC-1")
        .exposing(expose131)
        .exposing(expose132);
    let manifest31 = VpcManifest::new("VPC-3").exposing(expose311);

    // VPC1 <-> VPC4
    let manifest14 = VpcManifest::new("VPC-1").exposing(expose141);
    let manifest41 = VpcManifest::new("VPC-4").exposing(expose411);

    // VPC2 <-> VPC4
    let manifest24 = VpcManifest::new("VPC-2").exposing(expose241);
    let manifest42 = VpcManifest::new("VPC-4").exposing(expose421);

    // VPC3 <-> VPC4
    let manifest34 = VpcManifest::new("VPC-3").exposing(expose341);
    let manifest43 = VpcManifest::new("VPC-4").exposing(expose431);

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

    Overlay::new(vpc_table, peering_table)
}

fn build_overlay_2vpcs_with(
    policy: MappingPolicy,
    idle_timeout: Option<Duration>,
    private: &str,
    public: &str,
    peer: &str,
) -> Overlay {
    let mut vpc_table = VpcTable::new();
    let _ = vpc_table.add(Vpc::new("VPC-1", "AAAAA", 100).expect("Failed to add VPC"));
    let _ = vpc_table.add(Vpc::new("VPC-2", "BBBBB", 200).expect("Failed to add VPC"));

    let expose121 = VpcExpose::empty()
        .make_masquerade_with_policy(idle_timeout, policy)
        .unwrap()
        .ip(private.into())
        .as_range(public.into())
        .unwrap();
    let expose211 = VpcExpose::empty().ip(peer.into());

    let manifest12 = VpcManifest::new("VPC-1").exposing(expose121);
    let manifest21 = VpcManifest::new("VPC-2").exposing(expose211);
    let peering12 = VpcPeering::with_default_group("VPC-1--VPC-2", manifest12, manifest21);

    let mut peering_table = VpcPeeringTable::new();
    peering_table.add(peering12).expect("Failed to add peering");

    Overlay::new(vpc_table, peering_table)
}

fn build_overlay_2vpcs() -> Overlay {
    build_overlay_2vpcs_with(
        MappingPolicy::default(),
        None,
        "1.1.0.0/16",
        "2.2.0.0/16",
        "3.3.3.0/24",
    )
}

fn build_overlay_2vpcs_v6() -> Overlay {
    build_overlay_2vpcs_with(
        MappingPolicy::default(),
        None,
        "2001:db8:1::/48",
        "2001:db8:2::/48",
        "2001:db8:3::/48",
    )
}

fn build_overlay_2vpcs_modified() -> Overlay {
    let mut vpc_table = VpcTable::new();
    let _ = vpc_table.add(Vpc::new("VPC-1", "AAAAA", 100).expect("Failed to add VPC"));
    let _ = vpc_table.add(Vpc::new("VPC-2", "BBBBB", 200).expect("Failed to add VPC"));

    let expose121 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.1.0.0/16".into())
        .as_range("4.4.0.0/16".into())
        .unwrap();
    let expose211 = VpcExpose::empty().ip("3.3.3.0/24".into());

    let manifest12 = VpcManifest::new("VPC-1").exposing(expose121);
    let manifest21 = VpcManifest::new("VPC-2").exposing(expose211);
    let peering12 = VpcPeering::with_default_group("VPC-1--VPC-2", manifest12, manifest21);

    let mut peering_table = VpcPeeringTable::new();
    peering_table.add(peering12).expect("Failed to add peering");

    Overlay::new(vpc_table, peering_table)
}

// Two VPCs reuse one private prefix but masquerade onto separate public ranges.
fn build_overlay_shared_private_prefix() -> Overlay {
    let mut vpc_table = VpcTable::new();
    let _ = vpc_table.add(Vpc::new("VPC-1", "AAAAA", 100).expect("Failed to add VPC"));
    let _ = vpc_table.add(Vpc::new("VPC-2", "BBBBB", 200).expect("Failed to add VPC"));
    let _ = vpc_table.add(Vpc::new("VPC-3", "CCCCC", 300).expect("Failed to add VPC"));

    let expose13 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.1.0.0/16".into())
        .as_range("2.2.0.0/16".into())
        .unwrap();
    // The same private space as VPC-1, onto a different public range.
    let expose23 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.1.0.0/16".into())
        .as_range("4.4.0.0/16".into())
        .unwrap();

    let peering13 = VpcPeering::with_default_group(
        "VPC-1--VPC-3",
        VpcManifest::new("VPC-1").exposing(expose13),
        VpcManifest::new("VPC-3").exposing(VpcExpose::empty().ip("3.3.3.0/24".into())),
    );
    let peering23 = VpcPeering::with_default_group(
        "VPC-2--VPC-3",
        VpcManifest::new("VPC-2").exposing(expose23),
        VpcManifest::new("VPC-3").exposing(VpcExpose::empty().ip("3.3.3.0/24".into())),
    );

    let mut peering_table = VpcPeeringTable::new();
    peering_table.add(peering13).expect("Failed to add peering");
    peering_table.add(peering23).expect("Failed to add peering");

    Overlay::new(vpc_table, peering_table)
}

// Add a disjoint expose to force allocator replacement without invalidating existing flows.
fn build_overlay_shared_private_prefix_extended() -> Overlay {
    let mut vpc_table = VpcTable::new();
    let _ = vpc_table.add(Vpc::new("VPC-1", "AAAAA", 100).expect("Failed to add VPC"));
    let _ = vpc_table.add(Vpc::new("VPC-2", "BBBBB", 200).expect("Failed to add VPC"));
    let _ = vpc_table.add(Vpc::new("VPC-3", "CCCCC", 300).expect("Failed to add VPC"));

    let expose13 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.1.0.0/16".into())
        .as_range("2.2.0.0/16".into())
        .unwrap();
    let expose13_extra = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.9.0.0/16".into())
        .as_range("9.9.0.0/16".into())
        .unwrap();
    let expose23 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.1.0.0/16".into())
        .as_range("4.4.0.0/16".into())
        .unwrap();

    let peering13 = VpcPeering::with_default_group(
        "VPC-1--VPC-3",
        VpcManifest::new("VPC-1")
            .exposing(expose13)
            .exposing(expose13_extra),
        VpcManifest::new("VPC-3").exposing(VpcExpose::empty().ip("3.3.3.0/24".into())),
    );
    let peering23 = VpcPeering::with_default_group(
        "VPC-2--VPC-3",
        VpcManifest::new("VPC-2").exposing(expose23),
        VpcManifest::new("VPC-3").exposing(VpcExpose::empty().ip("3.3.3.0/24".into())),
    );

    let mut peering_table = VpcPeeringTable::new();
    peering_table.add(peering13).expect("Failed to add peering");
    peering_table.add(peering23).expect("Failed to add peering");

    Overlay::new(vpc_table, peering_table)
}

// Stop exposing VPC-1's original private source while retaining its public range.
fn build_overlay_shared_private_prefix_narrowed() -> Overlay {
    let mut vpc_table = VpcTable::new();
    let _ = vpc_table.add(Vpc::new("VPC-1", "AAAAA", 100).expect("Failed to add VPC"));
    let _ = vpc_table.add(Vpc::new("VPC-2", "BBBBB", 200).expect("Failed to add VPC"));
    let _ = vpc_table.add(Vpc::new("VPC-3", "CCCCC", 300).expect("Failed to add VPC"));

    let expose13 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.7.0.0/16".into()) // no longer covers 1.1.0.1
        .as_range("2.2.0.0/16".into())
        .unwrap();
    let expose23 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.1.0.0/16".into())
        .as_range("4.4.0.0/16".into())
        .unwrap();

    let peering13 = VpcPeering::with_default_group(
        "VPC-1--VPC-3",
        VpcManifest::new("VPC-1").exposing(expose13),
        VpcManifest::new("VPC-3").exposing(VpcExpose::empty().ip("3.3.3.0/24".into())),
    );
    let peering23 = VpcPeering::with_default_group(
        "VPC-2--VPC-3",
        VpcManifest::new("VPC-2").exposing(expose23),
        VpcManifest::new("VPC-3").exposing(VpcExpose::empty().ip("3.3.3.0/24".into())),
    );

    let mut peering_table = VpcPeeringTable::new();
    peering_table.add(peering13).expect("Failed to add peering");
    peering_table.add(peering23).expect("Failed to add peering");

    Overlay::new(vpc_table, peering_table)
}

// Remove masquerading while retaining the peering.
fn build_overlay_without_masquerade() -> Overlay {
    let mut vpc_table = VpcTable::new();
    let _ = vpc_table.add(Vpc::new("VPC-1", "AAAAA", 100).expect("Failed to add VPC"));
    let _ = vpc_table.add(Vpc::new("VPC-3", "CCCCC", 300).expect("Failed to add VPC"));

    let peering13 = VpcPeering::with_default_group(
        "VPC-1--VPC-3",
        VpcManifest::new("VPC-1").exposing(VpcExpose::empty().ip("1.1.0.0/16".into())),
        VpcManifest::new("VPC-3").exposing(VpcExpose::empty().ip("3.3.3.0/24".into())),
    );

    let mut peering_table = VpcPeeringTable::new();
    peering_table.add(peering13).expect("Failed to add peering");

    Overlay::new(vpc_table, peering_table)
}

// Build a TCP packet towards VPC-3 from the given private endpoint.
fn tcp_from(src_vni_id: u32, src_ip: &str, sport: u16, syn: bool) -> Packet<TestBuffer> {
    let mut packet = build_test_tcp_ipv4_packet(src_ip, "3.3.3.1", sport, 80);
    {
        let tcp = packet.try_tcp_mut().unwrap();
        tcp.set_syn(syn);
        tcp.set_ack(false);
        tcp.set_fin(false);
        tcp.set_rst(false);
    }
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().src_vpcd = Some(vpcd(src_vni_id));
    packet.meta_mut().set_masquerade(true);
    packet
}

fn translated_source(packet: &Packet<TestBuffer>) -> Ipv4Addr {
    packet.try_ipv4().unwrap().source().inner()
}

// The public address and port a flow has been masqueraded onto.
fn translation(packet: &Packet<TestBuffer>) -> (Ipv4Addr, u16) {
    (
        translated_source(packet),
        packet.transport_src_port().unwrap().into(),
    )
}

/// Check that forwarded TCP/UDP translations have valid checksums without a refresh request.
fn assert_masquerade_checksum_is_incremental(packet: &mut Packet<TestBuffer>) {
    use net::checksum::Checksum;
    use net::headers::{Transport, TryHeaders, TryTransport};

    if packet.get_done().is_some() {
        return; // dropped or filtered; nothing was translated
    }
    if !packet.meta().is_src_natted() && !packet.meta().is_dst_natted() {
        return; // no translation happened, so there is no delta to check
    }
    let checksum_of = |p: &Packet<TestBuffer>| -> Option<u16> {
        TryHeaders::headers(p)
            .try_transport()
            .and_then(|tp| match tp {
                Transport::Tcp(tcp) => tcp.checksum().map(u16::from),
                Transport::Udp(udp) => udp.checksum().map(u16::from),
                _ => None,
            })
    };
    assert!(
        !packet.meta().checksum_refresh(),
        "a masqueraded packet asked for a full payload recompute; the incremental path was \
         overridden somewhere above `snat`/`dnat`"
    );
    let incremental = checksum_of(packet);
    packet.update_checksums();
    assert_eq!(
        incremental,
        checksum_of(packet),
        "a masqueraded packet's incremental checksum disagrees with a full recompute"
    );
}

fn check_packet(
    nat: &mut Masquerade,
    src_vni: Vni,
    dst_vni: Vni,
    src_ip: &str,
    dst_ip: &str,
    sport: u16,
    dport: u16,
) -> (Ipv4Addr, Ipv4Addr, u16, u16, Option<DoneReason>) {
    let mut packet: Packet<TestBuffer> = build_test_udp_ipv4_frame(
        Mac([0x2, 0, 0, 0, 0, 1]),
        Mac([0x2, 0, 0, 0, 0, 2]),
        src_ip,
        dst_ip,
        sport,
        dport,
    );
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().set_masquerade(true);
    packet.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(src_vni));
    packet.meta_mut().dst_vpcd = Some(VpcDiscriminant::VNI(dst_vni));

    flow_lookup(nat.sessions(), &mut packet);

    let mut packets_out: Vec<_> = nat.process(vec![packet]).collect();
    assert_masquerade_checksum_is_incremental(&mut packets_out[0]);
    let hdr_out = packets_out[0].try_ipv4().unwrap();
    let udp_out = packets_out[0].try_udp().unwrap();
    let done_reason = packets_out[0].get_done();

    (
        hdr_out.source().inner(),
        hdr_out.destination(),
        udp_out.source().into(),
        udp_out.destination().into(),
        done_reason,
    )
}

fn flow_lookup<Buf: PacketBufferMut>(flow_table: &FlowTable, packet: &mut Packet<Buf>) {
    let flow_key = FlowKey::try_from(&*packet).unwrap();
    if let Some(flow_info) = flow_table.lookup(&flow_key) {
        packet.meta_mut().flow_info = Some(flow_info);
    }
}

#[tokio::test]
#[cfg_attr(not(miri), traced_test)]
#[allow(clippy::too_many_lines)]
async fn test_full_config() {
    let config = build_gwconfig_from_overlay(build_overlay_4vpcs())
        .validate()
        .unwrap();

    let flow_table = FlowTable::new(16);

    // Check that we can validate the allocator
    let (mut nat, mut allocator) = Masquerade::new_with_defaults();
    let nat_config = MasqueradeConfig::new(config.external().overlay().vpc_table());
    allocator.update_nat_allocator(nat_config, 1, &flow_table);

    // No NAT
    let (orig_src, orig_dst) = ("8.8.8.8", "9.9.9.9");
    let (output_src, output_dst, output_src_port, output_dst_port, done_reason) =
        check_packet(&mut nat, vni(100), vni(200), orig_src, orig_dst, 9998, 443);
    assert_eq!(output_src, addr_v4(orig_src));
    assert_eq!(output_dst, addr_v4(orig_dst));
    assert_eq!(output_src_port, 9998);
    assert_eq!(output_dst_port, 443);
    assert_eq!(done_reason, Some(DoneReason::Filtered));

    // NAT: expose121 <-> expose211
    let (orig_src, orig_dst) = ("1.1.2.3", "10.201.201.18");
    let target_src = "10.12.0.0";
    let (output_src, output_dst, output_src_port, output_dst_port, done_reason) =
        check_packet(&mut nat, vni(100), vni(200), orig_src, orig_dst, 9998, 443);
    assert_eq!(done_reason, None);

    assert_eq!(output_src, addr_v4(target_src));
    assert_eq!(output_dst, addr_v4(orig_dst));
    // Reverse path
    let (
        return_output_src,
        return_output_dst,
        return_output_src_port,
        return_output_dst_port,
        done_reason,
    ) = check_packet(
        &mut nat,
        vni(200),
        vni(100),
        orig_dst,
        target_src,
        output_dst_port,
        output_src_port,
    );
    assert_eq!(return_output_src, addr_v4(orig_dst));
    assert_eq!(return_output_dst, addr_v4(orig_src));
    assert_eq!(return_output_src_port, 443);
    assert_eq!(return_output_dst_port, 9998);
    assert_eq!(done_reason, None);

    // Get corresponding session table entries and check idle timeout
    let Some((_, idle_timeout)) = nat.get_session(
        Some(vpcd(100)),
        v4_addrs(orig_src, orig_dst),
        IpProtoKey::Udp(UdpProtoKey {
            src_port: UdpPort::new_checked(9998).unwrap(),
            dst_port: UdpPort::new_checked(443).unwrap(),
        }),
    ) else {
        unreachable!()
    };
    assert_eq!(idle_timeout, ONE_MINUTE);
    // Reverse path
    let Some((_, idle_timeout)) = nat.get_session(
        Some(vpcd(200)),
        v4_addrs(orig_dst, target_src),
        IpProtoKey::Udp(UdpProtoKey {
            src_port: UdpPort::new_checked(output_dst_port).unwrap(),
            dst_port: UdpPort::new_checked(output_src_port).unwrap(),
        }),
    ) else {
        unreachable!()
    };
    assert_eq!(idle_timeout, ONE_MINUTE);

    // Update config and allocator
    let new_config = build_gwconfig_from_overlay(build_overlay_2vpcs())
        .validate()
        .unwrap();
    let nat_config = MasqueradeConfig::new(new_config.external().overlay().vpc_table());
    allocator.update_nat_allocator(nat_config, 2, &flow_table);

    // Check existing connection
    // TODO: We should drop this connection after updating the allocator in the future, as a
    // result these steps should fail
    let (orig_src, orig_dst) = ("1.1.2.3", "10.201.201.18");
    let target_src = "10.12.0.0";
    let (output_src, output_dst, output_src_port, output_dst_port, done_reason) =
        check_packet(&mut nat, vni(100), vni(200), orig_src, orig_dst, 9998, 443);
    assert_eq!(output_src, addr_v4(target_src));
    assert_eq!(output_dst, addr_v4(orig_dst));
    assert_eq!(done_reason, None);
    // Reverse path
    let (
        return_output_src,
        return_output_dst,
        return_output_src_port,
        return_output_dst_port,
        done_reason,
    ) = check_packet(
        &mut nat,
        vni(200),
        vni(100),
        orig_dst,
        target_src,
        output_dst_port,
        output_src_port,
    );
    assert_eq!(return_output_src, addr_v4(orig_dst));
    assert_eq!(return_output_dst, addr_v4(orig_src));
    assert_eq!(return_output_src_port, 443);
    assert_eq!(return_output_dst_port, 9998);
    assert_eq!(done_reason, None);

    // Check new valid connection
    let (orig_src, orig_dst) = ("1.1.2.3", "3.3.3.3");
    let target_src = "2.2.0.0";
    let (output_src, output_dst, output_src_port, output_dst_port, done_reason) =
        check_packet(&mut nat, vni(100), vni(200), orig_src, orig_dst, 9998, 80);
    assert_eq!(output_src, addr_v4(target_src));
    assert_eq!(output_dst, addr_v4(orig_dst));
    assert_eq!(done_reason, None);
    // Reverse path
    let (
        return_output_src,
        return_output_dst,
        return_output_src_port,
        return_output_dst_port,
        done_reason,
    ) = check_packet(
        &mut nat,
        vni(200),
        vni(100),
        orig_dst,
        target_src,
        output_dst_port,
        output_src_port,
    );
    assert_eq!(return_output_src, addr_v4(orig_dst));
    assert_eq!(return_output_dst, addr_v4(orig_src));
    assert_eq!(return_output_src_port, 80);
    assert_eq!(return_output_dst_port, 9998);
    assert_eq!(done_reason, None);
}

fn build_overlay_2vpcs_no_nat() -> Overlay {
    let mut vpc_table = VpcTable::new();
    let _ = vpc_table.add(Vpc::new("VPC-1", "AAAAA", 100).expect("Failed to add VPC"));
    let _ = vpc_table.add(Vpc::new("VPC-2", "BBBBB", 200).expect("Failed to add VPC"));

    let expose121 = VpcExpose::empty().ip("1.1.0.0/16".into());
    let expose211 = VpcExpose::empty().ip("2.2.0.0/16".into());

    let manifest12 = VpcManifest::new("VPC-1").exposing(expose121);
    let manifest21 = VpcManifest::new("VPC-2").exposing(expose211);
    let peering12 = VpcPeering::with_default_group("VPC-1--VPC-2", manifest12, manifest21);

    let mut peering_table = VpcPeeringTable::new();
    peering_table.add(peering12).expect("Failed to add peering");

    Overlay::new(vpc_table, peering_table)
}

#[test]
#[cfg_attr(not(miri), traced_test)]
fn test_full_config_no_nat() {
    let config = build_gwconfig_from_overlay(build_overlay_2vpcs_no_nat())
        .validate()
        .unwrap();

    // Check that we can validate the allocator
    let (_, mut allocator) = Masquerade::new_with_defaults();
    let nat_config = MasqueradeConfig::new(config.external().overlay().vpc_table());
    allocator.update_nat_allocator(nat_config, 1, &FlowTable::new(16));
}

fn check_packet_icmp_echo(
    nat: &mut Masquerade,
    src_vni: Vni,
    dst_vni: Vni,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    direction: IcmpEchoDirection,
    identifier: u16,
) -> (Ipv4Addr, Ipv4Addr, u16, Option<DoneReason>) {
    let mut packet: Packet<TestBuffer> =
        build_test_icmp4_echo(src_ip, dst_ip, identifier, direction).unwrap();
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().set_masquerade(true);
    packet.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(src_vni));
    packet.meta_mut().dst_vpcd = Some(VpcDiscriminant::VNI(dst_vni));

    flow_lookup(nat.sessions(), &mut packet);

    let packets_out: Vec<_> = nat.process(vec![packet]).collect();
    let hdr_out = packets_out[0].try_ipv4().unwrap();
    let icmp_out = packets_out[0].try_icmp4().unwrap();
    let done_reason = packets_out[0].get_done();

    (
        hdr_out.source().inner(),
        hdr_out.destination(),
        icmp_out.identifier().unwrap(),
        done_reason,
    )
}

fn check_packet_icmp_echo_new(
    pipeline: &mut DynPipeline<'static, TestBuffer>,
    src_vni: Vni,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    direction: IcmpEchoDirection,
    identifier: u16,
) -> (Ipv4Addr, Ipv4Addr, u16, Option<DoneReason>) {
    let mut packet: Packet<TestBuffer> =
        build_test_icmp4_echo(src_ip, dst_ip, identifier, direction).unwrap();
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().set_masquerade(true);
    packet.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(src_vni));

    let packets_out: Vec<_> = pipeline.process(vec![packet]).collect();
    let hdr_out = packets_out[0].try_ipv4().unwrap();
    let icmp_out = packets_out[0].try_icmp4().unwrap();
    let done_reason = packets_out[0].get_done();

    (
        hdr_out.source().inner(),
        hdr_out.destination(),
        icmp_out.identifier().unwrap(),
        done_reason,
    )
}

#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_icmp_echo_nat() {
    let config = build_gwconfig_from_overlay(build_overlay_2vpcs())
        .validate()
        .unwrap();

    // Check that we can validate the allocator
    let (mut nat, mut allocator) = Masquerade::new_with_defaults();
    let nat_config = MasqueradeConfig::new(config.external().overlay().vpc_table());
    allocator.update_nat_allocator(nat_config, 1, &FlowTable::new(16));

    // No NAT
    let (orig_src, orig_dst, orig_identifier) = (addr_v4("8.8.8.8"), addr_v4("9.9.9.9"), 1337);
    let (output_src, output_dst, output_identifier, done_reason) = check_packet_icmp_echo(
        &mut nat,
        vni(100),
        vni(200),
        orig_src,
        orig_dst,
        IcmpEchoDirection::Request,
        orig_identifier,
    );
    assert_eq!(output_src, orig_src);
    assert_eq!(output_dst, orig_dst);
    assert_eq!(output_identifier, orig_identifier);
    assert_eq!(done_reason, Some(DoneReason::Filtered));

    // NAT: expose121 <-> expose211
    let (orig_src, orig_dst, orig_identifier) = (addr_v4("1.1.2.3"), addr_v4("3.3.3.3"), 1337);
    let target_src = addr_v4("2.2.0.0");
    let (output_src, output_dst, output_identifier_1, done_reason) = check_packet_icmp_echo(
        &mut nat,
        vni(100),
        vni(200),
        orig_src,
        orig_dst,
        IcmpEchoDirection::Request,
        orig_identifier,
    );
    assert_eq!(output_src, target_src);
    assert_eq!(output_dst, orig_dst);
    assert!(output_identifier_1.is_multiple_of(256)); // First port of a 256-port "port block" from allocator
    assert_eq!(done_reason, None);

    // Reverse path
    let (return_output_src, return_output_dst, return_output_identifier, done_reason) =
        check_packet_icmp_echo(
            &mut nat,
            vni(200),
            vni(100),
            orig_dst,
            target_src,
            IcmpEchoDirection::Reply,
            output_identifier_1,
        );
    assert_eq!(return_output_src, orig_dst);
    assert_eq!(return_output_dst, orig_src);
    assert_eq!(return_output_identifier, orig_identifier);
    assert_eq!(done_reason, None);

    // Second request with same identifier: no reallocation
    let (orig_src, orig_dst) = (addr_v4("1.1.2.3"), addr_v4("3.3.3.3"));
    let target_src = addr_v4("2.2.0.0");
    let (output_src, output_dst, output_identifier_2, done_reason) = check_packet_icmp_echo(
        &mut nat,
        vni(100),
        vni(200),
        orig_src,
        orig_dst,
        IcmpEchoDirection::Request,
        orig_identifier,
    );
    assert_eq!(output_src, target_src);
    assert_eq!(output_dst, orig_dst);
    assert_eq!(output_identifier_2, output_identifier_1); // Same identifier as before
    assert_eq!(done_reason, None);

    // NAT: expose121 <-> expose211 again, but with identifier 0 (corner case)
    let (orig_src, orig_dst, orig_identifier) = (addr_v4("1.1.2.3"), addr_v4("3.3.3.3"), 0);
    let target_src = addr_v4("2.2.0.0");
    let (output_src, output_dst, output_identifier_3, done_reason) = check_packet_icmp_echo(
        &mut nat,
        vni(100),
        vni(200),
        orig_src,
        orig_dst,
        IcmpEchoDirection::Request,
        orig_identifier,
    );

    assert_eq!(output_src, target_src);
    assert_eq!(output_dst, orig_dst);
    assert_eq!(output_identifier_3, output_identifier_1 + 1); // Second port of the same 256-port "port block" from allocator
    assert_eq!(done_reason, None);
}

#[allow(clippy::too_many_arguments)]
fn check_packet_icmp_error(
    pipeline: &mut DynPipeline<'static, TestBuffer>,
    src_vni: Vni,
    dst_vni: Vni,
    outer_src_ip: Ipv4Addr,
    outer_dst_ip: Ipv4Addr,
    inner_src_ip: Ipv4Addr,
    inner_dst_ip: Ipv4Addr,
    next_header: NextHeader,
    inner_param_1: u16,
    inner_param_2: u16,
) -> (
    Ipv4Addr,
    Ipv4Addr,
    Ipv4Addr,
    Ipv4Addr,
    u16,
    u16,
    Option<DoneReason>,
) {
    let mut packet: Packet<TestBuffer> = build_test_icmp4_destination_unreachable_packet(
        outer_src_ip,
        outer_dst_ip,
        inner_src_ip,
        inner_dst_ip,
        next_header,
        inner_param_1,
        inner_param_2,
    )
    .unwrap();
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().set_masquerade(false); // set to false since ICMP error handler will take care
    packet.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(src_vni));
    packet.meta_mut().dst_vpcd = Some(VpcDiscriminant::VNI(dst_vni));
    packet.meta_mut().dst_vpcd.take(); // remove to force processing by masquerade

    let packets_out: Vec<_> = pipeline.process(std::iter::once(packet)).collect();
    if packets_out[0].get_done().is_none() {
        // The outer ICMP checksum covers the quote the error handler rewrote.
        assert_checksum_current_or_refresh_requested(&packets_out[0]);
    }

    let hdr_out = packets_out[0].try_ipv4().unwrap();
    let inner_ip_out = packets_out[0].try_inner_ipv4().unwrap();
    let inner_transport_out = packets_out[0].try_embedded_transport().unwrap();
    let (out_inner_param_1, out_inner_param_2) = match inner_transport_out {
        EmbeddedTransport::Tcp(TruncatedTcp::FullHeader(tcp)) => {
            (tcp.source().into(), tcp.destination().into())
        }
        EmbeddedTransport::Udp(TruncatedUdp::FullHeader(udp)) => {
            (udp.source().into(), udp.destination().into())
        }
        EmbeddedTransport::Icmp4(TruncatedIcmp4::FullHeader(icmp)) => {
            let Icmp4Type::EchoRequest(echo) = icmp.icmp_type() else {
                unreachable!();
            };
            (echo.id, echo.seq)
        }
        _ => unreachable!(),
    };
    let done_reason = packets_out[0].get_done();

    (
        hdr_out.source().inner(),
        hdr_out.destination(),
        inner_ip_out.source().inner(),
        inner_ip_out.destination(),
        out_inner_param_1,
        out_inner_param_2,
        done_reason,
    )
}

#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_icmp_error_nat() {
    // build setup: 2 vpcs with masquerading, vni 100 -> vni 200
    let (flow_table, mut pipeline, _allocw) = test_setup(1, &build_overlay_2vpcs());

    // ICMP Error msg: expose211 -> expose121, no previous session for inner packet
    test_case("Processing icmp error with no prior state");
    let (
        router_src,
        orig_outer_dst,
        orig_inner_src,
        orig_inner_dst,
        orig_echo_identifier,
        orig_echo_seq_number,
    ) = (
        // Host 1.1.2.3 in VPC1 sent imaginary ICMP Echo packet to 3.3.3.3 in VPC2,
        // which imaginarily got translated as 2.2.0.0 -> 3.3.3.3.
        // Router 1.2.2.18 from VPC2 returns Destination Unreachable to 2.2.0.0 with initial
        // datagram embedded in it
        addr_v4("1.2.2.18"),
        addr_v4("2.2.0.0"),
        addr_v4("2.2.0.0"),
        addr_v4("3.3.3.3"),
        1337,
        0,
    );
    let (
        output_outer_src,
        output_outer_dst,
        output_inner_src,
        output_inner_dst,
        output_inner_identifier,
        output_inner_seq_number,
        done_reason,
    ) = check_packet_icmp_error(
        &mut pipeline,
        vni(200),
        vni(100),
        router_src,
        orig_outer_dst,
        orig_inner_src,
        orig_inner_dst,
        NextHeader::ICMP,
        orig_echo_identifier,
        orig_echo_seq_number,
    );
    assert_eq!(output_outer_src, router_src);
    assert_eq!(output_outer_dst, orig_outer_dst);
    assert_eq!(output_inner_src, orig_inner_src);
    assert_eq!(output_inner_dst, orig_inner_dst);
    assert_eq!(output_inner_identifier, orig_echo_identifier);
    assert_eq!(output_inner_seq_number, orig_echo_seq_number);
    assert_eq!(done_reason, None);

    // ICMP Echo Request expose121 -> expose211
    test_case("Processing ICMP echo request");
    let (orig_echo_src, orig_echo_dst, target_echo_src, target_echo_dst) = (
        addr_v4("1.1.2.3"),
        addr_v4("3.3.3.3"),
        addr_v4("2.2.0.0"),
        addr_v4("3.3.3.3"),
    );
    let (output_echo_src, output_echo_dst, output_echo_identifier, done_reason) =
        check_packet_icmp_echo_new(
            &mut pipeline,
            vni(100),
            orig_echo_src,
            orig_echo_dst,
            IcmpEchoDirection::Request,
            orig_echo_identifier,
        );
    assert_eq!(output_echo_src, target_echo_src);
    assert_eq!(output_echo_dst, target_echo_dst);
    assert!(output_echo_identifier.is_multiple_of(256)); // First port of a 256-port "port block" from allocator
    assert_eq!(done_reason, None);

    debug!("Flow table contents:\n{flow_table}");

    // ICMP Error message: expose211 -> expose121, after establishing session for inner packet
    //
    // Same IPs as before, this time we've actually sent the ICMP Echo Request from 1.1.2.3 to
    // 3.3.3.3 and we have a session for the inner packet
    //
    // Output packet received by Echo Request emitter should be:
    // - Outer source IP: 3.3.3.3 (original destination for Echo Request)
    // - Outer destination IP: 1.1.2.3 (original emitter of Echo Request)
    // - Inner source IP: 1.1.2.3 (original emitter of Echo Request)
    // - Inner destination IP: 3.3.3.3 (original destination for Echo Request)
    // - Inner identifier: original identifier from Echo Request
    // - Inner sequence number: always unchanged
    test_case("Processing icmp error after establishing state");
    let (
        output_outer_src,
        output_outer_dst,
        output_inner_src,
        output_inner_dst,
        output_inner_identifier,
        output_inner_seq_number,
        done_reason,
    ) = check_packet_icmp_error(
        &mut pipeline,
        vni(200),
        vni(100),
        router_src,
        target_echo_src,
        target_echo_src,
        target_echo_dst,
        NextHeader::ICMP,
        output_echo_identifier,
        orig_echo_seq_number,
    );

    // Outer source remains unchanged, see comments in deal_with_icmp_error_msg()
    assert_eq!(output_outer_src, router_src);
    assert_eq!(output_outer_dst, orig_echo_src);
    assert_eq!(output_inner_src, orig_echo_src);
    assert_eq!(output_inner_dst, orig_echo_dst);
    assert_eq!(output_inner_identifier, orig_echo_identifier);
    assert_eq!(output_inner_seq_number, orig_echo_seq_number);
    assert_eq!(done_reason, None);
}

fn build_overlay_2vpcs_with_default() -> Overlay {
    let mut vpc_table = VpcTable::new();
    let _ = vpc_table.add(Vpc::new("VPC-1", "AAAAA", 100).expect("Failed to add VPC"));
    let _ = vpc_table.add(Vpc::new("VPC-2", "BBBBB", 200).expect("Failed to add VPC"));

    let expose121 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.1.0.0/16".into())
        .as_range("2.2.0.0/16".into())
        .unwrap();
    let expose211 = VpcExpose::empty().ip("3.3.3.0/24".into());
    let expose212 = VpcExpose::empty().set_default();

    let manifest12 = VpcManifest::new("VPC-1").exposing(expose121);
    let manifest21 = VpcManifest::new("VPC-2")
        .exposing(expose211)
        .exposing(expose212);
    let peering12 = VpcPeering::with_default_group("VPC-1--VPC-2", manifest12, manifest21);

    let mut peering_table = VpcPeeringTable::new();
    peering_table.add(peering12).expect("Failed to add peering");

    Overlay::new(vpc_table, peering_table)
}

#[tokio::test]
async fn test_default_expose() {
    let config = build_gwconfig_from_overlay(build_overlay_2vpcs_with_default())
        .validate()
        .unwrap();

    // Check that we can validate the allocator
    let (mut nat, mut allocator) = Masquerade::new_with_defaults();
    let nat_config = MasqueradeConfig::new(config.external().overlay().vpc_table());
    allocator.update_nat_allocator(nat_config, 1, &FlowTable::new(16));

    // Using the expose with a prefix
    let (orig_src, orig_dst, orig_src_port, orig_dst_port) = ("1.1.0.1", "3.3.3.3", 9999, 443);
    let target_src = "2.2.0.0";
    let (output_src, output_dst, output_src_port, output_dst_port, done_reason) = check_packet(
        &mut nat,
        vni(100),
        vni(200),
        orig_src,
        orig_dst,
        orig_src_port,
        orig_dst_port,
    );
    assert_eq!(done_reason, None);
    assert_eq!(output_src, addr_v4(target_src));
    assert_eq!(output_dst, addr_v4(orig_dst));

    // Reverse path
    let (
        return_output_src,
        return_output_dst,
        return_output_src_port,
        return_output_dst_port,
        done_reason,
    ) = check_packet(
        &mut nat,
        vni(200),
        vni(100),
        orig_dst,
        target_src,
        output_dst_port,
        output_src_port,
    );
    assert_eq!(done_reason, None);
    assert_eq!(return_output_src, addr_v4(orig_dst));
    assert_eq!(return_output_dst, addr_v4(orig_src));
    assert_eq!(return_output_src_port, orig_dst_port);
    assert_eq!(return_output_dst_port, orig_src_port);

    // Using the default expose
    let (orig_src, orig_dst, orig_src_port, orig_dst_port) = ("1.1.0.1", "10.11.12.13", 9999, 443);
    let target_src = "2.2.0.0";
    let (output_src, output_dst, output_src_port, output_dst_port, done_reason) = check_packet(
        &mut nat,
        vni(100),
        vni(200),
        orig_src,
        orig_dst,
        orig_src_port,
        orig_dst_port,
    );
    assert_eq!(done_reason, None);
    assert_eq!(output_src, addr_v4(target_src));
    assert_eq!(output_dst, addr_v4(orig_dst));

    // Reverse path
    let (
        return_output_src,
        return_output_dst,
        return_output_src_port,
        return_output_dst_port,
        done_reason,
    ) = check_packet(
        &mut nat,
        vni(200),
        vni(100),
        orig_dst,
        target_src,
        output_dst_port,
        output_src_port,
    );
    assert_eq!(done_reason, None);
    assert_eq!(return_output_src, addr_v4(orig_dst));
    assert_eq!(return_output_dst, addr_v4(orig_src));
    assert_eq!(return_output_src_port, orig_dst_port);
    assert_eq!(return_output_dst_port, orig_src_port);
}

fn build_overlay_3vpcs_unidirectional_nat_overlapping_addr() -> Overlay {
    let mut vpc_table = VpcTable::new();
    let _ = vpc_table.add(Vpc::new("VPC-1", "AAAAA", 100).unwrap());
    let _ = vpc_table.add(Vpc::new("VPC-2", "BBBBB", 200).unwrap());
    let _ = vpc_table.add(Vpc::new("VPC-3", "CCCCC", 300).unwrap());

    // VPC-1 <-> VPC-2 <-> VPC-3; No connection between VPC-1 and VPC-3

    // VPC-1 (NAT) <-> VPC-2 (no NAT)
    let expose12 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.0.0.0/24".into())
        .as_range("2.0.0.0/24".into())
        .unwrap();
    let expose21 = VpcExpose::empty().ip("5.0.0.0/24".into());

    let manifest12 = VpcManifest::new("VPC-1").exposing(expose12);
    let manifest21 = VpcManifest::new("VPC-2").exposing(expose21);
    let peering12 = VpcPeering::with_default_group("VPC-1--VPC-2", manifest12, manifest21);

    // VPC-2 (no NAT) <-> VPC-3 (NAT)
    let expose32 = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.0.0.0/24".into())
        .as_range("2.0.0.0/24".into())
        .unwrap();
    let expose23 = VpcExpose::empty().ip("5.0.0.0/24".into());

    let manifest23 = VpcManifest::new("VPC-2").exposing(expose23);
    let manifest32 = VpcManifest::new("VPC-3").exposing(expose32);
    let peering23 = VpcPeering::with_default_group("VPC-2--VPC-3", manifest23, manifest32);

    let mut peering_table = VpcPeeringTable::new();
    peering_table.add(peering12).unwrap();
    peering_table.add(peering23).unwrap();

    Overlay::new(vpc_table, peering_table)
}

#[cfg(not(miri))]
#[allow(clippy::too_many_arguments)]
fn check_packet_with_vpcd_lookup(
    nat: &mut Masquerade,
    vpcdlookup: &mut FlowFilter,
    flow_lookup_stage: Option<&mut FlowLookup>,
    src_vni: Vni,
    src_ip: &str,
    dst_ip: &str,
    sport: u16,
    dport: u16,
) -> (
    Option<VpcDiscriminant>,
    Ipv4Addr,
    Ipv4Addr,
    u16,
    u16,
    Option<DoneReason>,
) {
    let mut packet: Packet<TestBuffer> = build_test_udp_ipv4_frame(
        Mac([0x2, 0, 0, 0, 0, 1]),
        Mac([0x2, 0, 0, 0, 0, 2]),
        src_ip,
        dst_ip,
        sport,
        dport,
    );
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(src_vni));

    // Flow table lookup
    let packets_from_flow_lookup: Vec<_> = if let Some(stage) = flow_lookup_stage {
        // Use dedicated stage, which attaches the destination VPC discriminant to the packet,
        // if any is found from the flow table.
        stage.process(vec![packet]).collect()
    } else {
        // Simple flow lookup, without attaching the destination VPC discriminant to the packet.
        flow_lookup(nat.sessions(), &mut packet.deep_copy().unwrap());
        vec![packet]
    };

    // VPC discriminant lookup
    let packets_from_vpcd_lookup: Vec<_> = vpcdlookup.process(packets_from_flow_lookup).collect();

    // NAT
    let packets_out: Vec<_> = nat.process(packets_from_vpcd_lookup).collect();

    let dst_vpcd = packets_out[0].meta().dst_vpcd;
    let hdr_out = packets_out[0].try_ipv4().unwrap();
    let udp_out = packets_out[0].try_udp().unwrap();
    let done_reason = packets_out[0].get_done();

    (
        dst_vpcd,
        hdr_out.source().inner(),
        hdr_out.destination(),
        udp_out.source().into(),
        udp_out.destination().into(),
        done_reason,
    )
}

#[cfg(not(miri))]
#[tokio::test]
#[dpdk::with_eal]
#[allow(clippy::too_many_lines)]
async fn test_full_config_unidirectional_nat_overlapping_destination() {
    #[cfg(not(miri))]
    {
        // linkme's distributed_slice uses link_section, which miri can't load,
        // so the trace targets registry is empty under miri; skip the filter setup.
        let tctl = get_trace_ctl();
        let _ = tctl.setup_from_string("vpc-routing=debug,flow-lookup=debug,masquerade=debug");
    }

    let config =
        build_gwconfig_from_overlay(build_overlay_3vpcs_unidirectional_nat_overlapping_addr())
            .validate()
            .unwrap();

    // Build VPC discriminant lookup stage
    let vpcd_context = FlowFilterContext::try_from(config.external().overlay()).unwrap();
    let vpcd_context_writer = FlowFilterContextWriter::new();
    vpcd_context_writer.store(vpcd_context);
    let mut vpcdlookup = FlowFilter::new("vpcd-lookup", vpcd_context_writer.get_reader());

    /////////////////////////////////////////////////////////////////
    // First NAT stage: We do not search for the destination VPC discriminant in the flow table.
    // We expect return packets to fail to find a destination VPC ID due to the conflicts
    // between the IPs exposed by VPC-2 for both VPC-1 and VPC-3, and to be dropped.

    // Build NAT stage
    let (mut nat, mut allocator) = Masquerade::new_with_defaults();
    let nat_config = MasqueradeConfig::new(config.external().overlay().vpc_table());

    // Check that we can validate the allocator
    allocator.update_nat_allocator(nat_config, 1, &FlowTable::new(16));

    // NAT: expose12 <-> expose21
    let (orig_src, orig_dst, orig_src_port, orig_dst_port) = ("1.0.0.18", "5.0.0.5", 9998, 443);
    let target_src = "2.0.0.0";
    let (dst_vpcd, output_src, output_dst, output_src_port, output_dst_port, done_reason) =
        check_packet_with_vpcd_lookup(
            &mut nat,
            &mut vpcdlookup,
            // Simple lookup without attaching the destination VPC ID to the packet.
            None,
            vni(100),
            orig_src,
            orig_dst,
            orig_src_port,
            orig_dst_port,
        );
    assert_eq!(dst_vpcd, Some(VpcDiscriminant::VNI(vni(200))));
    assert_eq!(output_src, addr_v4(target_src));
    assert_eq!(output_dst, addr_v4(orig_dst));
    assert!(
        output_src_port.is_multiple_of(256) || output_src_port == 1,
        "{output_src_port}"
    ); // We never use port 0
    assert_eq!(output_dst_port, orig_dst_port);
    assert_eq!(done_reason, None);

    // Reverse path - 5.0.0.5 -> 2.0.0.0, destination is ambiguous (could be VPC-1 or VPC-3)
    let (
        return_vpcd,
        return_output_src,
        return_output_dst,
        return_output_src_port,
        return_output_dst_port,
        return_done_reason,
    ) = check_packet_with_vpcd_lookup(
        &mut nat,
        &mut vpcdlookup,
        // Simple lookup without attaching the destination VPC ID to the packet.
        None,
        vni(200),
        orig_dst,
        target_src,
        output_dst_port,
        output_src_port,
    );
    assert_eq!(return_vpcd, None);
    assert_eq!(return_output_src, addr_v4(orig_dst));
    assert_eq!(return_output_dst, addr_v4(target_src));
    assert_eq!(return_output_src_port, output_dst_port);
    assert_eq!(return_output_dst_port, output_src_port);
    assert_eq!(return_done_reason, Some(DoneReason::Filtered));

    /////////////////////////////////////////////////////////////////
    // Second NAT stage: We update the VPC discriminant lookup table.
    // Check that we can NAT and route the return packet.

    // Build flow table lookup stage
    let flow_table = Arc::new(FlowTable::default());
    let mut flow_lookup = FlowLookup::new("flow-lookup", flow_table.clone());

    // Build a new NAT stage
    let mut allocator = NatAllocatorWriter::new();
    let mut nat = Masquerade::new(
        "masquerade",
        WorkerFlowTable::new(flow_table.clone()),
        allocator.get_reader(),
    );
    let nat_config =
        MasqueradeConfig::new(config.external().overlay().vpc_table()).set_randomize(false);

    // Check that we can validate the allocator
    //
    // When we build the allocator, turn off randomness to check whether we may get collisions
    // for port allocation
    allocator.update_nat_allocator(nat_config, 2, &flow_table);

    // NAT: expose12 <-> expose21
    let (orig_src, orig_dst, orig_src_port, orig_dst_port) = ("1.0.0.18", "5.0.0.5", 9998, 443);
    let target_src = "2.0.0.0";
    let (dst_vpcd, output_src, output_dst, output_src_port, output_dst_port, done_reason) =
        check_packet_with_vpcd_lookup(
            &mut nat,
            &mut vpcdlookup,
            Some(&mut flow_lookup),
            vni(100),
            orig_src,
            orig_dst,
            orig_src_port,
            orig_dst_port,
        );
    assert_eq!(dst_vpcd, Some(VpcDiscriminant::VNI(vni(200))));
    assert_eq!(output_src, addr_v4(target_src));
    assert_eq!(output_dst, addr_v4(orig_dst));
    assert!(
        output_src_port.is_multiple_of(256) || output_src_port == 1,
        "{output_src_port}"
    );
    assert_eq!(output_dst_port, orig_dst_port);
    assert_eq!(done_reason, None);

    // Reverse path - 5.0.0.5 -> 2.0.0.0, destination is ambiguous (could be VPC-1 or VPC-3) but
    // the flow table lookup should resolve it to VPC-1
    let (
        return_vpcd,
        return_output_src,
        return_output_dst,
        return_output_src_port,
        return_output_dst_port,
        return_done_reason,
    ) = check_packet_with_vpcd_lookup(
        &mut nat,
        &mut vpcdlookup,
        Some(&mut flow_lookup),
        vni(200),
        orig_dst,
        target_src,
        output_dst_port,
        output_src_port,
    );
    println!("{flow_table}");
    assert_eq!(return_vpcd, Some(VpcDiscriminant::VNI(vni(100))));
    assert_eq!(return_output_src, addr_v4(orig_dst));
    assert_eq!(return_output_dst, addr_v4(orig_src));
    assert_eq!(return_output_src_port, orig_dst_port);
    assert_eq!(return_output_dst_port, orig_src_port);
    assert_eq!(return_done_reason, None);

    /////////////////////////////////////////////////////////////////
    // Still with the second NAT stage, send a packet from VPC-3 to VPC-2, using same IPs and
    // ports as for VPC-1 to VPC-2.
    // Check that updating the flow table for this new connection does not affect destination
    // VPC discriminant lookup from the flow table for the previous connection; in other words,
    // check that there's no session or allocation conflict.

    // Reverse path from previous connection: 5.0.0.5 -> 2.0.0.0, session is still valid
    let (
        return_vpcd,
        return_output_src,
        return_output_dst,
        return_output_src_port,
        return_output_dst_port,
        return_done_reason,
    ) = check_packet_with_vpcd_lookup(
        &mut nat,
        &mut vpcdlookup,
        Some(&mut flow_lookup),
        vni(200),
        orig_dst,
        target_src,
        output_dst_port,
        output_src_port,
    );
    println!("{flow_table}");
    assert_eq!(return_vpcd, Some(VpcDiscriminant::VNI(vni(100))));
    assert_eq!(return_output_src, addr_v4(orig_dst));
    assert_eq!(return_output_dst, addr_v4(orig_src));
    assert_eq!(return_output_src_port, orig_dst_port);
    assert_eq!(return_output_dst_port, orig_src_port);
    assert_eq!(return_done_reason, None);

    // NAT: expose32 <-> expose23 - Connection from VPC-3 to VPC-2, using the same IPs and ports
    // as for VPC-1 to VPC-2 connection
    let (orig_src_32, orig_dst_32, orig_src_port_32, orig_dst_port_32) =
        ("1.0.0.18", "5.0.0.5", 9998, 443);
    let target_src_32 = "2.0.0.0";
    let (
        dst_vpcd_32,
        output_src_32,
        output_dst_32,
        output_src_port_32,
        output_dst_port_32,
        done_reason_32,
    ) = check_packet_with_vpcd_lookup(
        &mut nat,
        &mut vpcdlookup,
        Some(&mut flow_lookup),
        vni(300), // from VPC-3
        orig_src_32,
        orig_dst_32,
        orig_src_port_32,
        orig_dst_port_32,
    );
    println!("{flow_table}");
    assert_eq!(dst_vpcd_32, Some(VpcDiscriminant::VNI(vni(200))));
    assert_eq!(output_src_32, addr_v4(target_src_32));
    assert_eq!(output_dst_32, addr_v4(orig_dst_32));
    assert!(
        output_src_port_32 % 256 == 1 || output_src_port_32 != 1 && output_src_port_32 == 2,
        "{output_src_port_32}"
    );
    assert_eq!(output_dst_port_32, orig_dst_port_32);
    assert_eq!(done_reason_32, None);

    // Back to 5.0.0.5 -> 2.0.0.0 from VPC-2 to VPC-1
    let (
        return_vpcd,
        return_output_src,
        return_output_dst,
        return_output_src_port,
        return_output_dst_port,
        return_done_reason,
    ) = check_packet_with_vpcd_lookup(
        &mut nat,
        &mut vpcdlookup,
        Some(&mut flow_lookup),
        vni(200), // from VPC-2 again
        orig_dst,
        target_src,
        output_dst_port,
        output_src_port,
    );

    println!("{flow_table}");
    assert_eq!(return_vpcd, Some(VpcDiscriminant::VNI(vni(100))));
    assert_eq!(return_output_src, addr_v4(orig_dst));
    assert_eq!(return_output_dst, addr_v4(orig_src));
    assert_eq!(return_output_src_port, orig_dst_port);
    assert_eq!(return_output_dst_port, orig_src_port);
    assert_eq!(return_done_reason, None);
}

fn tcp_packet_to_masquerade() -> Packet<TestBuffer> {
    let mut packet = build_test_tcp_ipv4_packet("1.1.0.1", "3.3.3.1", 4321, 80);
    packet.try_tcp_mut().unwrap().set_syn(false);
    packet.try_tcp_mut().unwrap().set_ack(false);
    packet.try_tcp_mut().unwrap().set_fin(false);
    packet.try_tcp_mut().unwrap().set_rst(false);

    packet.meta_mut().set_overlay(true);
    packet.meta_mut().src_vpcd = Some(vpcd(100));
    packet.meta_mut().set_masquerade(true);
    packet
}
fn flow_status(packet: &Packet<TestBuffer>) -> Option<FlowStatus> {
    packet
        .meta()
        .flow_info
        .as_ref()
        .map(|flow_info| flow_info.status())
}
fn flow_genid(packet: &Packet<TestBuffer>) -> Option<i64> {
    packet
        .meta()
        .flow_info
        .as_ref()
        .map(|flow_info| flow_info.genid())
}
fn nat_flow_status(packet: &Packet<TestBuffer>) -> Option<ConnState> {
    let flow_info = packet.meta().flow_info.as_ref()?;
    flow_info.locked.read().nat.masquerade()?;
    flow_info.conn_state().map(AtomicConnState::load)
}

// Read something out of a flow's masquerade state, under the lock.
//
// Deliberately not a clone of the state: it owns the allocation, and a copy of it is a second
// owner of the same public address and port. Nothing in a test needs that.
fn with_masquerade_state<T>(
    packet: &Packet<TestBuffer>,
    read: impl FnOnce(&MasqueradeState) -> T,
) -> Option<T> {
    let locked = packet.meta().flow_info.as_ref()?.locked.read();
    let state = locked.nat.masquerade()?;
    Some(read(state))
}

fn build_reply(packet: &Packet<TestBuffer>) -> Packet<TestBuffer> {
    let dst_vpcd = packet.meta().dst_vpcd;
    let src_mac = packet.eth_source().unwrap();
    let dst_mac = packet.eth_destination().unwrap();
    let src_ip = packet.ip_source().unwrap();
    let dst_ip = packet.ip_destination().unwrap();
    let src_port = packet.transport_src_port().unwrap();
    let dst_port = packet.transport_dst_port().unwrap();

    let mut reply = packet.deep_copy().unwrap();
    reply.meta_reset();
    reply.meta_mut().src_vpcd = dst_vpcd;
    reply.meta_mut().set_masquerade(true);
    reply.meta_mut().set_overlay(true);

    reply.set_eth_source(dst_mac).unwrap();
    reply.set_eth_destination(src_mac).unwrap();
    reply.set_ip_source(dst_ip.try_into().unwrap()).unwrap();
    reply.set_ip_destination(src_ip).unwrap();
    reply.set_source_port(dst_port).unwrap();
    reply.set_destination_port(src_port).unwrap();

    if reply.is_tcp() {
        let tcp = reply.try_tcp_mut().unwrap();
        if tcp.syn() && tcp.ack() {
            tcp.set_syn(false);
        }
        tcp.set_ack(true);
    }
    reply
}

fn process_packet(
    pipeline: &mut DynPipeline<'static, TestBuffer>,
    packet: Packet<TestBuffer>,
) -> Packet<TestBuffer> {
    println!("INPUT:{packet}");
    let output: Vec<_> = pipeline.process(std::iter::once(packet)).collect();
    let output = output.first().unwrap();
    println!("OUTPUT:{output}");
    output.deep_copy().unwrap()
}

fn establish_tcp_connection(pipeline: &mut DynPipeline<'static, TestBuffer>) {
    // process TCP SYN packet: flow state should be created in both directions
    let mut packet = tcp_packet_to_masquerade();
    packet.try_tcp_mut().unwrap().set_syn(true);

    let output = process_packet(pipeline, packet);
    assert!(!output.is_done());

    // process TCP SYN|ACK packet in reverse direction: flow entry should be found. State should become twoway
    let reply = build_reply(&output);
    let output: Packet<TestBuffer> = process_packet(pipeline, reply);
    assert!(output.meta().flow_info.is_some());
    assert_eq!(flow_status(&output), Some(FlowStatus::Active));
    assert_eq!(nat_flow_status(&output), Some(ConnState::TwoWay));

    // process TCP ACK packet in forward direction
    let mut packet = tcp_packet_to_masquerade();
    packet.try_tcp_mut().unwrap().set_ack(true);

    // state should transition to established
    let output = process_packet(pipeline, packet);
    assert!(!output.is_done());
    assert_eq!(flow_status(&output), Some(FlowStatus::Active));
    assert_eq!(nat_flow_status(&output), Some(ConnState::Established));

    // configured timeout for the flow
    let timeout = with_masquerade_state(&output, |state| state.nat.idle_timeout).unwrap();

    // check that flow timeouts "match" the ones configured, allowing for 5 second error (for the test)
    let flow_info_ack = output.meta().flow_info.as_ref().unwrap();
    let related = flow_info_ack.related.as_ref().unwrap().upgrade().unwrap();
    let valid_until = (clock::now() + Duration::from(timeout))
        .checked_sub(Duration::from_secs(5))
        .unwrap();
    assert!(flow_info_ack.expires_at() >= valid_until);
    assert!(related.expires_at() >= valid_until);
}

#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_tcp_establish() {
    // build setup: 2 vpcs with masquerading (vni 100 -> vni 200)
    let (flow_table, mut pipeline, _allocw) = test_setup(1, &build_overlay_2vpcs());
    establish_tcp_connection(&mut pipeline);
    assert_eq!(flow_table.active_len(), Some(2));
}

#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_check() {
    // build setup: 2 vpcs with masquerading (vni 100 -> vni 200)
    let (flow_table, mut pipeline, _allocw) = test_setup(1, &build_overlay_2vpcs());

    test_case("Establish TCP over masquerade peering");
    establish_tcp_connection(&mut pipeline);
    assert_eq!(flow_table.active_len(), Some(2));

    test_case("Process packet masquerade source nat");
    // process one packet in src nat direction
    let packet = tcp_packet_to_masquerade();
    let out = process_packet(&mut pipeline, packet);

    // packet hit flow with SRC nat rule
    let action = with_masquerade_state(&out, |state| state.nat.action)
        .expect("Must have flow info w/ masquerade state");
    assert_eq!(action, NatAction::SrcNat);

    test_case("Process packet masquerade dest nat");
    // process packet in dst nat direction
    let reply = build_reply(&out);
    let out = process_packet(&mut pipeline, reply);

    // packet hit flow with dst nat rule
    let action = with_masquerade_state(&out, |state| state.nat.action)
        .expect("Must have flow info w/ masquerade state");
    assert_eq!(action, NatAction::DstNat);
    assert_eq!(nat_flow_status(&out).unwrap(), ConnState::Established);
    assert_eq!(flow_status(&out).unwrap(), FlowStatus::Active);

    // packet should make it to tcp source
    assert_eq!(out.ip_source().unwrap(), addr_v4("3.3.3.1"));
    assert_eq!(out.ip_destination().unwrap(), addr_v4("1.1.0.1"));
    assert_eq!(out.transport_src_port().unwrap().get(), 80);
    assert_eq!(out.transport_dst_port().unwrap().get(), 4321);

    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(flow_table.active_len(), Some(2));
}

// The deadline the flow's outbound traffic gives its mapping: published to the mapping when the flow
// lets go of it.
fn mapping_deadline(packet: &Packet<TestBuffer>) -> Option<std::time::Instant> {
    with_masquerade_state(packet, |state| {
        state
            .mapping
            .as_ref()
            .map(net::flows::nat_state::MappingHold::expires_at)
    })
    .flatten()
}

// A packet that tears a flow down must not extend the mapping it is tearing down. The flow
// declines to extend its own expiry there, and holding the public tuple for a further idle
// timeout past every close is how a pool is exhausted by connection churn rather than by
// concurrent flows.
#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_teardown_does_not_extend_the_mapping() {
    tokio::time::pause();
    let (_flow_table, mut pipeline, _allocw) = test_setup(1, &build_overlay_2vpcs());
    establish_tcp_connection(&mut pipeline);

    let out = process_packet(&mut pipeline, tcp_packet_to_masquerade());
    let first = mapping_deadline(&out).expect("the forward flow holds the allocation");

    // Control: an ordinary outbound packet does push the deadline out (RFC 4787 REQ-6)
    tokio::time::advance(Duration::from_secs(30)).await;
    let out = process_packet(&mut pipeline, tcp_packet_to_masquerade());
    let refreshed = mapping_deadline(&out).expect("the forward flow holds the allocation");
    assert!(
        refreshed > first,
        "an ordinary outbound packet should refresh the mapping, so this test cannot tell the teardown case apart"
    );

    // The packet under test: an outbound RST, which tears the flow down
    tokio::time::advance(Duration::from_secs(30)).await;
    let mut rst = tcp_packet_to_masquerade();
    rst.try_tcp_mut().unwrap().set_rst(true);
    let out = process_packet(&mut pipeline, rst);
    assert_eq!(nat_flow_status(&out).unwrap(), ConnState::Reset);

    let after_teardown = mapping_deadline(&out).expect("the forward flow holds the allocation");
    assert_eq!(
        after_teardown, refreshed,
        "the RST that tore the flow down also extended its mapping by a full idle timeout"
    );
}

#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_tcp_reset() {
    // build setup: 2 vpcs with masquerading (vni 100 -> vni 200)
    let (flow_table, mut pipeline, _allocw) = test_setup(1, &build_overlay_2vpcs());
    establish_tcp_connection(&mut pipeline);
    assert_eq!(flow_table.active_len(), Some(2));

    // process one packet in src nat direction
    let packet = tcp_packet_to_masquerade();
    let out = process_packet(&mut pipeline, packet);

    // process packet in dst nat direction with RST flag set
    let mut reply = build_reply(&out);
    reply.try_tcp_mut().unwrap().set_rst(true);
    reply.try_tcp_mut().unwrap().set_ack(false);
    let reply_out = process_packet(&mut pipeline, reply);

    // packet hits flow with dst nat rule. Nat flow status becomes reset and flow is cancelled
    let action = with_masquerade_state(&reply_out, |state| state.nat.action)
        .expect("Must have flow info w/ masquerade state");
    assert_eq!(action, NatAction::DstNat);
    assert_eq!(nat_flow_status(&out).unwrap(), ConnState::Reset);
    assert_eq!(flow_status(&reply_out).unwrap(), FlowStatus::Cancelled);

    // packet (RST) should make it to tcp source
    assert_eq!(reply_out.ip_source().unwrap(), addr_v4("3.3.3.1"));
    assert_eq!(reply_out.ip_destination().unwrap(), addr_v4("1.1.0.1"));
    assert_eq!(reply_out.transport_src_port().unwrap().get(), 80);
    assert_eq!(reply_out.transport_dst_port().unwrap().get(), 4321);

    // flows get expired
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(flow_table.active_len(), Some(0));
}

fn one_way_tcp_flow(
    pipeline: &mut DynPipeline<'static, TestBuffer>,
) -> (Arc<FlowInfo>, Ipv4Addr, u16, Ipv4Addr) {
    let mut syn = tcp_packet_to_masquerade();
    syn.try_tcp_mut().unwrap().set_syn(true);
    let out = process_packet(pipeline, syn);
    assert!(!out.is_done());
    let (public, public_port) = translation(&out);
    let target = out.try_ipv4().unwrap().destination();

    let mut syn = tcp_packet_to_masquerade();
    syn.try_tcp_mut().unwrap().set_syn(true);
    let out = process_packet(pipeline, syn);
    let flow = out.meta().flow_info.clone().expect("no flow for the SYN");
    assert!(flow.is_active());
    assert_eq!(nat_flow_status(&out), Some(ConnState::OneWay));

    (flow, public, public_port, target)
}

fn icmp_unreachable_about_tcp(
    pipeline: &mut DynPipeline<'static, TestBuffer>,
    unreachable: Icmp4DestUnreachable,
    public: Ipv4Addr,
    public_port: u16,
    target: Ipv4Addr,
) -> Option<DoneReason> {
    let mut packet = build_test_icmp4_destination_unreachable_packet_with_code(
        unreachable,
        IcmpErrorAddrs {
            outer_src: addr_v4("1.2.2.18"),
            outer_dst: public,
            inner_src: public,
            inner_dst: target,
        },
        NextHeader::TCP,
        public_port,
        80,
    )
    .unwrap();
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().set_masquerade(false);
    packet.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(vni(200)));

    let out: Vec<_> = pipeline.process(std::iter::once(packet)).collect();
    out[0].get_done()
}

#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn path_mtu_discovery_does_not_tear_down_the_flow_that_triggered_it() {
    let (_flow_table, mut pipeline, _allocw) = test_setup(1, &build_overlay_2vpcs());
    let (flow, public, public_port, target) = one_way_tcp_flow(&mut pipeline);

    let done = icmp_unreachable_about_tcp(
        &mut pipeline,
        Icmp4DestUnreachable::FragmentationNeeded {
            next_hop_mtu: Some(1400.try_into().unwrap()),
        },
        public,
        public_port,
        target,
    );
    assert_eq!(done, None);
    assert!(
        flow.is_active(),
        "Fragmentation Needed tore down the flow that is about to retry"
    );

    let done = icmp_unreachable_about_tcp(
        &mut pipeline,
        Icmp4DestUnreachable::Network,
        public,
        public_port,
        target,
    );
    assert_eq!(done, None);
    assert!(
        !flow.is_active(),
        "Network Unreachable no longer tears the flow down"
    );
}

// Walk the client-initiated graceful-close states.
#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_tcp_close_initiated_by_the_client() {
    let (_flow_table, mut pipeline, _allocw) = test_setup(1, &build_overlay_2vpcs());
    establish_tcp_connection(&mut pipeline);

    // The client closes its side.
    let mut fin = tcp_packet_to_masquerade();
    fin.try_tcp_mut().unwrap().set_fin(true);
    let closing = process_packet(&mut pipeline, fin);
    assert_eq!(
        nat_flow_status(&closing),
        Some(ConnState::CClosing),
        "a FIN from the client should start the close"
    );

    // The server acknowledges it and keeps sending: half closed, not closed.
    let mut ack = build_reply(&closing);
    ack.try_tcp_mut().unwrap().set_fin(false);
    let half = process_packet(&mut pipeline, ack);
    assert_eq!(
        nat_flow_status(&half),
        Some(ConnState::CHalfClose),
        "an ack of the client's FIN should leave the connection half closed"
    );

    // Then the server closes its own side.
    let mut server_fin = build_reply(&closing);
    server_fin.try_tcp_mut().unwrap().set_fin(true);
    let last = process_packet(&mut pipeline, server_fin);
    assert_eq!(
        nat_flow_status(&last),
        Some(ConnState::LastAck),
        "the server's FIN should leave only the last ack outstanding"
    );

    // And the client acknowledges that.
    let mut final_ack = tcp_packet_to_masquerade();
    final_ack.try_tcp_mut().unwrap().set_ack(true);
    let closed = process_packet(&mut pipeline, final_ack);
    assert_eq!(
        nat_flow_status(&closed),
        Some(ConnState::Closed),
        "the last ack should close the connection"
    );
}

// Walk the server-initiated graceful-close states.
#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_tcp_close_initiated_by_the_server() {
    let (_flow_table, mut pipeline, _allocw) = test_setup(1, &build_overlay_2vpcs());
    establish_tcp_connection(&mut pipeline);

    // A packet out, so there is something to build the server's replies from.
    let out = process_packet(&mut pipeline, tcp_packet_to_masquerade());

    // The server closes first.
    let mut server_fin = build_reply(&out);
    server_fin.try_tcp_mut().unwrap().set_fin(true);
    let closing = process_packet(&mut pipeline, server_fin);
    assert_eq!(
        nat_flow_status(&closing),
        Some(ConnState::SClosing),
        "a FIN from the server should start the close"
    );

    // The client acknowledges it and keeps sending.
    let mut ack = tcp_packet_to_masquerade();
    ack.try_tcp_mut().unwrap().set_ack(true);
    let half = process_packet(&mut pipeline, ack);
    assert_eq!(
        nat_flow_status(&half),
        Some(ConnState::SHalfClose),
        "an ack of the server's FIN should leave the connection half closed"
    );

    // Then closes its own side.
    let mut client_fin = tcp_packet_to_masquerade();
    client_fin.try_tcp_mut().unwrap().set_fin(true);
    let last = process_packet(&mut pipeline, client_fin);
    assert_eq!(
        nat_flow_status(&last),
        Some(ConnState::LastAck),
        "the client's FIN should leave only the last ack outstanding"
    );

    // And the server acknowledges that.
    let mut final_ack = build_reply(&out);
    final_ack.try_tcp_mut().unwrap().set_fin(false);
    let closed = process_packet(&mut pipeline, final_ack);
    assert_eq!(
        nat_flow_status(&closed),
        Some(ConnState::Closed),
        "the last ack should close the connection"
    );
}

#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_reconfig_keep_flow() {
    let genid = 1;
    // build setup: 2 vpcs with masquerading (vni 100 -> vni 200)
    let (flow_table, mut pipeline, mut allocw) = test_setup(genid, &build_overlay_2vpcs());
    establish_tcp_connection(&mut pipeline);
    assert_eq!(flow_table.active_len(), Some(2));

    // process one packet in src nat direction
    let packet = tcp_packet_to_masquerade();
    let out = process_packet(&mut pipeline, packet);

    // process packet in dst nat direction
    let reply = build_reply(&out);
    let out = process_packet(&mut pipeline, reply);
    assert_eq!(nat_flow_status(&out).unwrap(), ConnState::Established);
    assert_eq!(flow_status(&out).unwrap(), FlowStatus::Active);
    assert_eq!(flow_genid(&out).unwrap(), genid);

    // update the NAT allocator with an identical config
    let overlay = build_overlay_2vpcs().validate().unwrap();
    let nat_config = MasqueradeConfig::new(overlay.vpc_table());
    allocw.update_nat_allocator(nat_config, genid + 1, &flow_table);

    // process a packet: it should hit identical flows, except for genid
    let packet = tcp_packet_to_masquerade();
    let out = process_packet(&mut pipeline, packet);
    assert_eq!(nat_flow_status(&out).unwrap(), ConnState::Established);
    assert_eq!(flow_status(&out).unwrap(), FlowStatus::Active);
    assert_eq!(flow_genid(&out).unwrap(), genid + 1);

    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(flow_table.active_len(), Some(2));
}

// A flow carried into a new configuration ages with that configuration's idle timeout, both
// halves of it, as does the mapping it holds.
#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_reconfig_updates_the_idle_timeout() {
    let genid = 1;
    let overlay = |idle| {
        build_overlay_2vpcs_with(
            MappingPolicy::default(),
            Some(idle),
            "1.1.0.0/16",
            "2.2.0.0/16",
            "3.3.3.0/24",
        )
    };
    let (flow_table, mut pipeline, mut allocw) =
        test_setup(genid, &overlay(Duration::from_mins(5)));
    establish_tcp_connection(&mut pipeline);

    let longer = Duration::from_mins(10);
    let nat_config = MasqueradeConfig::new(overlay(longer).validate().unwrap().vpc_table());
    allocw.update_nat_allocator(nat_config, genid + 1, &flow_table);

    let out = process_packet(&mut pipeline, tcp_packet_to_masquerade());
    assert_eq!(flow_genid(&out).unwrap(), genid + 1);
    let flow = out.meta().flow_info.as_ref().unwrap();
    let reverse = flow.related.as_ref().unwrap().upgrade().unwrap();
    for half in [flow, &reverse] {
        let locked = half.locked.read();
        let state = locked.nat.masquerade().unwrap();
        assert_eq!(Duration::from(state.nat.idle_timeout), longer);
    }

    // The packet after the reconfig extended the pair and the mapping with the new timeout: past
    // what the old one could give (allowing 5 seconds for the test)
    let valid_until = (clock::now() + longer)
        .checked_sub(Duration::from_secs(5))
        .unwrap();
    assert!(flow.expires_at() >= valid_until);
    let locked = flow.locked.read();
    let snat = locked.nat.masquerade().unwrap();
    assert!(matches!(snat.nat.action, NatAction::SrcNat));
    let hold = snat
        .mapping
        .as_ref()
        .expect("the SNAT half holds the mapping");
    assert_eq!(hold.deadline().idle_timeout(), longer);
    assert!(hold.expires_at() >= valid_until);
}

// Private addresses shared across VPCs must retain their VPC-specific translations.
#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_reconfig_two_vpcs_sharing_a_private_prefix() {
    let genid = 1;
    let (flow_table, mut pipeline, mut allocw) =
        test_setup(genid, &build_overlay_shared_private_prefix());

    // The SYN opens each flow; a follow-up packet exposes its state.
    process_packet(&mut pipeline, tcp_from(100, "1.1.0.1", 4321, true));
    process_packet(&mut pipeline, tcp_from(200, "1.1.0.1", 4321, true));

    let from_vpc1 = process_packet(&mut pipeline, tcp_from(100, "1.1.0.1", 4321, false));
    let from_vpc2 = process_packet(&mut pipeline, tcp_from(200, "1.1.0.1", 4321, false));

    let public1 = translated_source(&from_vpc1);
    let public2 = translated_source(&from_vpc2);
    assert_eq!(
        public1.octets()[0..2],
        [2, 2],
        "VPC-1 was not masqueraded onto the range its own expose declares, got {public1}"
    );
    assert_eq!(
        public2.octets()[0..2],
        [4, 4],
        "VPC-2 was not masqueraded onto the range its own expose declares, got {public2}"
    );
    assert_eq!(flow_genid(&from_vpc1).unwrap(), genid);
    assert_eq!(flow_genid(&from_vpc2).unwrap(), genid);

    // An identical config keeps the allocator and advances only the flow generation.
    let overlay = build_overlay_shared_private_prefix().validate().unwrap();
    let nat_config = MasqueradeConfig::new(overlay.vpc_table());
    allocw.update_nat_allocator(nat_config, genid + 1, &flow_table);

    // Both survive, each still translated exactly as before.
    let from_vpc1 = process_packet(&mut pipeline, tcp_from(100, "1.1.0.1", 4321, false));
    let from_vpc2 = process_packet(&mut pipeline, tcp_from(200, "1.1.0.1", 4321, false));

    assert_eq!(
        translated_source(&from_vpc1),
        public1,
        "VPC-1's flow did not keep its public address across the config change"
    );
    assert_eq!(
        translated_source(&from_vpc2),
        public2,
        "VPC-2's flow did not keep its public address across the config change"
    );
    assert_eq!(flow_genid(&from_vpc1).unwrap(), genid + 1);
    assert_eq!(flow_genid(&from_vpc2).unwrap(), genid + 1);

    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(flow_table.active_len(), Some(4));
}

// Replacement must reserve each surviving tuple in its source VPC's pool before publication.
#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_reconfig_carries_flows_into_a_new_allocator() {
    let genid = 1;
    let (flow_table, mut pipeline, mut allocw) =
        test_setup(genid, &build_overlay_shared_private_prefix());

    process_packet(&mut pipeline, tcp_from(100, "1.1.0.1", 4321, true));
    process_packet(&mut pipeline, tcp_from(200, "1.1.0.1", 4321, true));
    let before_vpc1 = translation(&process_packet(
        &mut pipeline,
        tcp_from(100, "1.1.0.1", 4321, false),
    ));
    let before_vpc2 = translation(&process_packet(
        &mut pipeline,
        tcp_from(200, "1.1.0.1", 4321, false),
    ));
    assert_eq!(before_vpc1.0.octets()[0..2], [2, 2]);
    assert_eq!(before_vpc2.0.octets()[0..2], [4, 4]);

    // Rebuild the allocator without invalidating either flow.
    let overlay = build_overlay_shared_private_prefix_extended()
        .validate()
        .unwrap();
    let nat_config = MasqueradeConfig::new(overlay.vpc_table());
    allocw.update_nat_allocator(nat_config, genid + 1, &flow_table);

    let after_vpc1 = translation(&process_packet(
        &mut pipeline,
        tcp_from(100, "1.1.0.1", 4321, false),
    ));
    let after_vpc2 = translation(&process_packet(
        &mut pipeline,
        tcp_from(200, "1.1.0.1", 4321, false),
    ));
    assert_eq!(
        after_vpc1, before_vpc1,
        "VPC-1's flow was not carried into the new allocator unchanged"
    );
    assert_eq!(
        after_vpc2, before_vpc2,
        "VPC-2's flow was not carried into the new allocator unchanged"
    );

    // New flows must not reuse carried tuples.
    process_packet(&mut pipeline, tcp_from(100, "1.1.0.1", 5555, true));
    let fresh = translation(&process_packet(
        &mut pipeline,
        tcp_from(100, "1.1.0.1", 5555, false),
    ));
    assert_ne!(
        fresh, before_vpc1,
        "a flow created after the change was given what a carried-over flow still holds"
    );
    assert_ne!(fresh, before_vpc2);
}

// The control plane carries a live flow's mapping into a new allocator, and it has no wheel of its
// own: the mapping's new reaper goes to a worker through the registry, the old pool's reaper is
// cancelled, and the carried mapping is reaped on the worker once it goes idle.
#[tokio::test(start_paused = true)]
async fn test_masquerade_reconfig_hands_carried_reapers_to_a_worker() {
    let registry = TimerRegistry::new();
    let mut allocw = NatAllocatorWriter::with_timers(registry.clone());
    let flow_table = Arc::new(FlowTable::default());
    let worker = WorkerFlowTable::registered(flow_table.clone(), &registry);

    let overlay = build_overlay_shared_private_prefix().validate().unwrap();
    let nat_config = MasqueradeConfig::new(overlay.vpc_table());
    let peerings: Vec<_> = nat_config
        .iter()
        .map(|p| (p.src_vpcd, p.dst_vpcd))
        .collect();
    allocw.update_nat_allocator(nat_config, 1, &flow_table);
    let mut pipeline: DynPipeline<'static, TestBuffer> = DynPipeline::new()
        .add_stage(FlowLookup::new("flow-lookup", flow_table.clone()))
        .add_stage(TestFlowFilter::with_peerings(peerings))
        .add_stage(Masquerade::new(
            "masq",
            worker.clone(),
            allocw.get_reader_factory().handle(),
        ));

    process_packet(&mut pipeline, tcp_from(100, "1.1.0.1", 4321, true));
    assert_eq!(
        worker.timers(),
        3,
        "two flow timers and the mapping's reaper"
    );

    let overlay = build_overlay_shared_private_prefix_extended()
        .validate()
        .unwrap();
    allocw.update_nat_allocator(MasqueradeConfig::new(overlay.vpc_table()), 2, &flow_table);
    worker.expire_all(clock::now());
    assert_eq!(registry.parked(), 0);
    assert_eq!(
        worker.timers(),
        3,
        "after the change the worker holds the same flows and one reaper: the carried mapping's, \
         adopted from the control plane, and not the old pool's, which was cancelled"
    );

    // Long past every timeout: the flows expire, then the carried mapping is reaped.
    tokio::time::sleep(Duration::from_hours(1)).await;
    worker.expire_all(clock::now());
    assert_eq!(flow_table.live_len(), 0);
    assert_eq!(
        worker.timers(),
        0,
        "the carried mapping's reaper did not finish"
    );
}

// Remove one peering without disturbing flows on another.
#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_reconfig_drops_a_flow_whose_peering_is_gone() {
    let genid = 1;
    let (flow_table, mut pipeline, mut allocw) =
        test_setup(genid, &build_overlay_shared_private_prefix());

    process_packet(&mut pipeline, tcp_from(100, "1.1.0.1", 4321, true));
    process_packet(&mut pipeline, tcp_from(200, "1.1.0.1", 4321, true));
    let vpc2_before = translation(&process_packet(
        &mut pipeline,
        tcp_from(200, "1.1.0.1", 4321, false),
    ));

    // VPC-1 loses its peering with VPC-3; VPC-2 keeps both.
    let mut vpc_table = VpcTable::new();
    let _ = vpc_table.add(Vpc::new("VPC-1", "AAAAA", 100).expect("Failed to add VPC"));
    let _ = vpc_table.add(Vpc::new("VPC-2", "BBBBB", 200).expect("Failed to add VPC"));
    let _ = vpc_table.add(Vpc::new("VPC-3", "CCCCC", 300).expect("Failed to add VPC"));
    let mut peering_table = VpcPeeringTable::new();
    peering_table
        .add(VpcPeering::with_default_group(
            "VPC-2--VPC-3",
            VpcManifest::new("VPC-2").exposing(
                VpcExpose::empty()
                    .make_masquerade(None)
                    .unwrap()
                    .ip("1.1.0.0/16".into())
                    .as_range("4.4.0.0/16".into())
                    .unwrap(),
            ),
            VpcManifest::new("VPC-3").exposing(VpcExpose::empty().ip("3.3.3.0/24".into())),
        ))
        .expect("Failed to add peering");
    let overlay = Overlay::new(vpc_table, peering_table).validate().unwrap();
    allocw.update_nat_allocator(
        MasqueradeConfig::new(overlay.vpc_table()),
        genid + 1,
        &flow_table,
    );

    let out = process_packet(&mut pipeline, tcp_from(100, "1.1.0.1", 4321, false));
    assert_eq!(
        out.get_done(),
        Some(DoneReason::Filtered),
        "traffic kept flowing over a peering that no longer exists"
    );

    // VPC-2's flow survives.
    assert_eq!(
        translation(&process_packet(
            &mut pipeline,
            tcp_from(200, "1.1.0.1", 4321, false)
        )),
        vpc2_before,
        "a flow whose peering still exists was invalidated too"
    );
}

// Stop exposing one flow's private source while retaining its public range.
#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_reconfig_drops_a_flow_whose_source_is_no_longer_exposed() {
    let genid = 1;
    let (flow_table, mut pipeline, mut allocw) =
        test_setup(genid, &build_overlay_shared_private_prefix());

    process_packet(&mut pipeline, tcp_from(100, "1.1.0.1", 4321, true));
    process_packet(&mut pipeline, tcp_from(200, "1.1.0.1", 4321, true));
    let vpc2_before = translation(&process_packet(
        &mut pipeline,
        tcp_from(200, "1.1.0.1", 4321, false),
    ));

    let overlay = build_overlay_shared_private_prefix_narrowed()
        .validate()
        .unwrap();
    let nat_config = MasqueradeConfig::new(overlay.vpc_table());
    allocw.update_nat_allocator(nat_config, genid + 1, &flow_table);

    let out = process_packet(&mut pipeline, tcp_from(100, "1.1.0.1", 4321, false));
    assert_eq!(
        out.get_done(),
        Some(DoneReason::Filtered),
        "traffic from a source that is no longer masqueraded was let through"
    );

    // VPC-2's flow survives.
    let vpc2_after = translation(&process_packet(
        &mut pipeline,
        tcp_from(200, "1.1.0.1", 4321, false),
    ));
    assert_eq!(
        vpc2_after, vpc2_before,
        "a flow of the VPC whose configuration did not change was disturbed"
    );
}

// Taking masquerade out of the configuration entirely drops every masqueraded flow.
#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_reconfig_without_masquerade_drops_every_flow() {
    let genid = 1;
    let (flow_table, mut pipeline, mut allocw) =
        test_setup(genid, &build_overlay_shared_private_prefix());

    process_packet(&mut pipeline, tcp_from(100, "1.1.0.1", 4321, true));
    process_packet(&mut pipeline, tcp_from(200, "1.1.0.1", 4321, true));

    let overlay = build_overlay_without_masquerade().validate().unwrap();
    let nat_config = MasqueradeConfig::new(overlay.vpc_table());
    allocw.update_nat_allocator(nat_config, genid + 1, &flow_table);

    for vni in [100, 200] {
        let out = process_packet(&mut pipeline, tcp_from(vni, "1.1.0.1", 4321, false));
        assert_eq!(
            out.get_done(),
            Some(DoneReason::NatFailure),
            "traffic from VNI {vni} was let through after masquerade was removed"
        );
    }

    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(flow_table.active_len(), Some(0));
}

#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_reconfig_drop_flow() {
    let genid = 1;
    // build setup: 2 vpcs with masquerading (vni 100 -> vni 200)
    let (flow_table, mut pipeline, mut allocw) = test_setup(genid, &build_overlay_2vpcs());
    establish_tcp_connection(&mut pipeline);
    assert_eq!(flow_table.active_len(), Some(2));

    // process one packet in src nat direction
    let packet = tcp_packet_to_masquerade();
    let out = process_packet(&mut pipeline, packet);

    // process packet in dst nat direction
    let reply = build_reply(&out);
    let out = process_packet(&mut pipeline, reply);
    assert_eq!(nat_flow_status(&out).unwrap(), ConnState::Established);
    assert_eq!(flow_status(&out).unwrap(), FlowStatus::Active);
    assert_eq!(flow_genid(&out).unwrap(), genid);

    // update the NAT allocator with an identical config
    let overlay = build_overlay_2vpcs_modified().validate().unwrap();
    let nat_config = MasqueradeConfig::new(overlay.vpc_table());
    allocw.update_nat_allocator(nat_config, genid + 1, &flow_table);

    // process a packet: it should hit identical flows
    let packet = tcp_packet_to_masquerade();
    let out = process_packet(&mut pipeline, packet);
    assert_eq!(nat_flow_status(&out).unwrap(), ConnState::Established);
    assert_ne!(flow_status(&out).unwrap(), FlowStatus::Active);
    assert_eq!(flow_genid(&out).unwrap(), genid); // genid not upgraded
    assert_eq!(out.get_done(), Some(DoneReason::Filtered)); // packet is not let through

    // flows should have been removed
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(flow_table.active_len(), Some(0));
}

#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
// tests that on a new config the genid is updated, whether the allocator changed or not
async fn test_genid_updated_on_reconfig() {
    // build some config with genid 1
    let genid = 1;
    let (flow_table, _pipeline, mut allocw) = test_setup(genid, &build_overlay_2vpcs());

    // check that allocator's genid matches
    let observed_genid = allocw.get_reader().get().unwrap().genid();
    assert_eq!(observed_genid, genid);

    // update the masquerade config, but with NO change so that allocator is the same
    let overlay = &build_overlay_2vpcs().validate().unwrap();
    let nat_config = MasqueradeConfig::new(overlay.vpc_table());
    allocw.update_nat_allocator(nat_config, genid + 1, &flow_table);

    let observed_genid = allocw.get_reader().get().unwrap().genid();
    assert_eq!(observed_genid, genid + 1);

    // update the NAT allocator with a distinct config, causing allocator to be updated
    let overlay = build_overlay_2vpcs_modified().validate().unwrap();
    let nat_config = MasqueradeConfig::new(overlay.vpc_table());
    allocw.update_nat_allocator(nat_config, genid + 2, &flow_table);

    let observed_genid = allocw.get_reader().get().unwrap().genid();
    assert_eq!(observed_genid, genid + 2);
}

fn icmp_echo_through(
    pipeline: &mut DynPipeline<'static, TestBuffer>,
    src_vni: Vni,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    direction: IcmpEchoDirection,
    identifier: u16,
) -> Packet<TestBuffer> {
    let mut packet: Packet<TestBuffer> =
        build_test_icmp4_echo(src_ip, dst_ip, identifier, direction).unwrap();
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().set_masquerade(true);
    packet.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(src_vni));

    let packets_out: Vec<_> = pipeline.process(std::iter::once(packet)).collect();
    packets_out.into_iter().next().unwrap()
}

//= https://www.rfc-editor.org/rfc/rfc5508#section-4.3
//= type=test
//# REQ-6: While processing an ICMP Error packet pertaining to an ICMP
//# Query or Query response message, a NAT device MUST NOT refresh
//# or delete the NAT Session that pertains to the embedded
//# payload within the ICMP Error packet.
#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn an_icmp_error_does_not_tear_down_the_query_session_it_reports_on() {
    let (flow_table, mut pipeline, _allocw) = test_setup(1, &build_overlay_2vpcs());

    let (host, target) = (addr_v4("1.1.2.3"), addr_v4("3.3.3.3"));
    let identifier = 1337;

    let echo = icmp_echo_through(
        &mut pipeline,
        vni(100),
        host,
        target,
        IcmpEchoDirection::Request,
        identifier,
    );
    let public = echo.try_ipv4().unwrap().source().inner();
    let translated_identifier = echo.try_icmp4().unwrap().identifier().unwrap();

    let echo = icmp_echo_through(
        &mut pipeline,
        vni(100),
        host,
        target,
        IcmpEchoDirection::Request,
        identifier,
    );
    let flow = echo
        .meta()
        .flow_info
        .clone()
        .expect("no flow for the Query");
    assert_eq!(flow_status(&echo), Some(FlowStatus::Active));

    let (_, _, _, _, _, _, done_reason) = check_packet_icmp_error(
        &mut pipeline,
        vni(200),
        vni(100),
        addr_v4("1.2.2.18"),
        public,
        public,
        target,
        NextHeader::ICMP,
        translated_identifier,
        0,
    );
    assert_eq!(done_reason, None);

    assert!(
        flow.is_active(),
        "the Query session was torn down by the Error message reporting on it"
    );
    let related = flow.related.as_ref().and_then(Weak::upgrade);
    assert!(
        related.is_none_or(|related| related.is_active()),
        "the Query session's reverse flow was torn down by the Error message"
    );
    assert_eq!(flow_table.active_len(), Some(2));
}

#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn an_icmp_error_about_a_tcp_flow_still_tears_it_down() {
    let (flow_table, mut pipeline, _allocw) = test_setup(1, &build_overlay_2vpcs());

    let mut syn = tcp_packet_to_masquerade();
    syn.try_tcp_mut().unwrap().set_syn(true);
    let out = process_packet(&mut pipeline, syn);
    assert!(!out.is_done());
    let (public, public_port) = translation(&out);
    let target = out.try_ipv4().unwrap().destination();

    let mut syn = tcp_packet_to_masquerade();
    syn.try_tcp_mut().unwrap().set_syn(true);
    let out = process_packet(&mut pipeline, syn);
    let flow = out.meta().flow_info.clone().expect("no flow for the SYN");
    assert!(flow.is_active());
    assert_eq!(nat_flow_status(&out), Some(ConnState::OneWay));

    let (_, _, _, _, _, _, done_reason) = check_packet_icmp_error(
        &mut pipeline,
        vni(200),
        vni(100),
        addr_v4("1.2.2.18"),
        public,
        public,
        target,
        NextHeader::TCP,
        public_port,
        80,
    );
    assert_eq!(done_reason, None);

    assert!(
        !flow.is_active(),
        "an ICMP error about a one-way TCP flow no longer invalidates it"
    );
    assert_eq!(flow_table.active_len(), Some(0));
}

fn addr_v6(addr: &str) -> Ipv6Addr {
    Ipv6Addr::from_str(addr).expect("Failed to create IPv6 address")
}

fn tcp_v6_to_masquerade(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
) -> Packet<TestBuffer> {
    let mut packet =
        build_test_ipv6_packet_with_transport(64, Some(NextHeader::TCP)).expect("bad fixture");
    packet
        .set_ip_source(IpAddr::V6(src).try_into().unwrap())
        .unwrap();
    packet.set_ip_destination(IpAddr::V6(dst)).unwrap();
    packet.set_source_port(sport.try_into().unwrap()).unwrap();
    packet
        .set_destination_port(dport.try_into().unwrap())
        .unwrap();

    let tcp = packet.try_tcp_mut().unwrap();
    tcp.set_syn(true);
    tcp.set_ack(false);
    tcp.set_fin(false);
    tcp.set_rst(false);

    packet.meta_mut().set_overlay(true);
    packet.meta_mut().src_vpcd = Some(vpcd(100));
    packet.meta_mut().set_masquerade(true);
    packet
}

#[tokio::test]
#[cfg_attr(emulated, ignore = "too slow under emulation")]
#[cfg_attr(not(emulated), traced_test)]
async fn masquerade_translates_ipv6() {
    let (_flow_table, mut pipeline, _allocw) = test_setup(1, &build_overlay_2vpcs_v6());

    let (host, target) = (addr_v6("2001:db8:1::1"), addr_v6("2001:db8:3::1"));
    let public_range = "2001:db8:2::".parse::<Ipv6Addr>().unwrap();

    let out = process_packet(&mut pipeline, tcp_v6_to_masquerade(host, target, 4321, 80));
    assert!(
        !out.is_done(),
        "the packet was dropped: {:?}",
        out.get_done()
    );

    let IpAddr::V6(src) = out.ip_source().unwrap() else {
        panic!("the packet came out IPv4");
    };
    let IpAddr::V6(dst) = out.ip_destination().unwrap() else {
        panic!("the packet came out IPv4");
    };

    assert_ne!(src, host, "the source was not translated");
    assert_eq!(
        src.segments()[..3],
        public_range.segments()[..3],
        "the source was translated outside the configured public range"
    );
    assert_eq!(dst, target, "the destination was translated");

    let reply = build_reply(&out);
    let back = process_packet(&mut pipeline, reply);
    assert!(!back.is_done());
    assert_eq!(back.ip_destination().unwrap(), IpAddr::V6(host));
    assert_eq!(back.ip_source().unwrap(), IpAddr::V6(target));
    assert_eq!(nat_flow_status(&back), Some(ConnState::TwoWay));
}

fn icmp6_echo_through(
    pipeline: &mut DynPipeline<'static, TestBuffer>,
    src_vni: Vni,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    identifier: u16,
) -> Packet<TestBuffer> {
    let mut packet: Packet<TestBuffer> =
        build_test_icmp6_echo(src_ip, dst_ip, identifier, IcmpEchoDirection::Request).unwrap();
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().set_masquerade(true);
    packet.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(src_vni));
    pipeline
        .process(std::iter::once(packet))
        .next()
        .unwrap_or_else(|| unreachable!())
}

fn icmp6_error_through(
    pipeline: &mut DynPipeline<'static, TestBuffer>,
    src_vni: Vni,
    icmp_type: Icmp6Type,
    addrs: Icmp6ErrorAddrs,
    next_header: NextHeader,
    inner_param_1: u16,
    inner_param_2: u16,
) -> Packet<TestBuffer> {
    let mut packet =
        build_test_icmp6_error_packet(icmp_type, addrs, next_header, inner_param_1, inner_param_2)
            .unwrap();
    packet.meta_mut().set_overlay(true);
    packet.meta_mut().set_masquerade(false);
    packet.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(src_vni));
    pipeline
        .process(std::iter::once(packet))
        .next()
        .unwrap_or_else(|| unreachable!())
}

//= https://www.rfc-editor.org/rfc/rfc5508#section-4.3
//= type=test
//# REQ-6: While processing an ICMP Error packet pertaining to an ICMP
//# Query or Query response message, a NAT device MUST NOT refresh
//# or delete the NAT Session that pertains to the embedded
//# payload within the ICMP Error packet.
#[tokio::test]
#[cfg_attr(emulated, ignore = "too slow under emulation")]
#[cfg_attr(not(emulated), traced_test)]
async fn an_icmp6_error_does_not_tear_down_the_query_session_it_reports_on() {
    let (_flow_table, mut pipeline, _allocw) = test_setup(1, &build_overlay_2vpcs_v6());

    let (host, target) = (addr_v6("2001:db8:1::1"), addr_v6("2001:db8:3::1"));
    let identifier = 1337;

    let echo = icmp6_echo_through(&mut pipeline, vni(100), host, target, identifier);
    assert!(
        !echo.is_done(),
        "the echo was dropped: {:?}",
        echo.get_done()
    );
    let IpAddr::V6(public) = echo.ip_source().unwrap() else {
        panic!("the echo came out IPv4");
    };
    let translated_identifier = echo.try_icmp6().unwrap().identifier().unwrap();

    let echo = icmp6_echo_through(&mut pipeline, vni(100), host, target, identifier);
    let flow = echo
        .meta()
        .flow_info
        .clone()
        .expect("no flow for the Query");
    assert!(flow.is_active());

    let out = icmp6_error_through(
        &mut pipeline,
        vni(200),
        Icmp6Type::DestUnreachable(Icmp6DestUnreachable::Address),
        Icmp6ErrorAddrs {
            outer_src: addr_v6("2001:db8:3::fe"),
            outer_dst: public,
            inner_src: public,
            inner_dst: target,
        },
        NextHeader::ICMP6,
        translated_identifier,
        0,
    );
    assert_eq!(out.get_done(), None, "the error was dropped");

    assert!(
        flow.is_active(),
        "the Query session was torn down by the Error message reporting on it"
    );
}

#[tokio::test]
#[cfg_attr(emulated, ignore = "too slow under emulation")]
#[cfg_attr(not(emulated), traced_test)]
async fn ipv6_path_mtu_discovery_does_not_tear_down_the_flow_that_triggered_it() {
    let (_flow_table, mut pipeline, _allocw) = test_setup(1, &build_overlay_2vpcs_v6());

    let (host, target) = (addr_v6("2001:db8:1::1"), addr_v6("2001:db8:3::1"));
    let out = process_packet(&mut pipeline, tcp_v6_to_masquerade(host, target, 4321, 80));
    assert!(!out.is_done());
    let IpAddr::V6(public) = out.ip_source().unwrap() else {
        panic!("the packet came out IPv4");
    };
    let public_port: u16 = out.transport_src_port().unwrap().into();

    let out = process_packet(&mut pipeline, tcp_v6_to_masquerade(host, target, 4321, 80));
    let flow = out.meta().flow_info.clone().expect("no flow for the SYN");
    assert!(flow.is_active());
    assert_eq!(nat_flow_status(&out), Some(ConnState::OneWay));

    let addrs = Icmp6ErrorAddrs {
        outer_src: addr_v6("2001:db8:3::fe"),
        outer_dst: public,
        inner_src: public,
        inner_dst: target,
    };

    let out = icmp6_error_through(
        &mut pipeline,
        vni(200),
        Icmp6Type::PacketTooBig(Icmp6PacketTooBig::new(1400).unwrap()),
        addrs,
        NextHeader::TCP,
        public_port,
        80,
    );
    assert_eq!(out.get_done(), None);
    assert!(
        flow.is_active(),
        "Packet Too Big tore down the flow that is about to retry"
    );

    let out = icmp6_error_through(
        &mut pipeline,
        vni(200),
        Icmp6Type::DestUnreachable(Icmp6DestUnreachable::Address),
        addrs,
        NextHeader::TCP,
        public_port,
        80,
    );
    assert_eq!(out.get_done(), None);
    assert!(
        !flow.is_active(),
        "Address Unreachable no longer tears the flow down"
    );
}

mod fragments {
    use super::*;
    use etherparse::{
        IpFragOffset, IpNumber, Ipv4Header, Ipv6FragmentHeader, Ipv6Header, UdpHeader,
    };
    use net::headers::TryHeaders;

    fn cases() -> [(Overlay, IpAddr, IpAddr); 2] {
        [
            (
                build_overlay_2vpcs(),
                "1.1.0.1".parse().unwrap(),
                "3.3.3.1".parse().unwrap(),
            ),
            (
                build_overlay_2vpcs_v6(),
                "2001:db8:1::1".parse().unwrap(),
                "2001:db8:3::1".parse().unwrap(),
            ),
        ]
    }

    // At nonzero offsets these UDP-shaped bytes are fragment payload.
    fn packet(
        src: IpAddr,
        dst: IpAddr,
        ports: (u16, u16),
        offset: u16,
        more: bool,
    ) -> Packet<TestBuffer> {
        let mut bytes = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
        match (src, dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                bytes.extend_from_slice(&0x0800u16.to_be_bytes());
                let mut ip =
                    Ipv4Header::new(8, 64, IpNumber::UDP, src.octets(), dst.octets()).unwrap();
                ip.dont_fragment = false;
                ip.fragment_offset = IpFragOffset::try_new(offset).unwrap();
                ip.more_fragments = more;
                ip.write(&mut bytes).unwrap();
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                bytes.extend_from_slice(&0x86ddu16.to_be_bytes());
                Ipv6Header {
                    payload_length: 16,
                    next_header: IpNumber::IPV6_FRAGMENTATION_HEADER,
                    hop_limit: 64,
                    source: src.octets(),
                    destination: dst.octets(),
                    ..Ipv6Header::default()
                }
                .write(&mut bytes)
                .unwrap();
                bytes.extend_from_slice(
                    &Ipv6FragmentHeader::new(
                        IpNumber::UDP,
                        IpFragOffset::try_new(offset).unwrap(),
                        more,
                        1,
                    )
                    .to_bytes(),
                );
            }
            _ => unreachable!(),
        }
        bytes.extend_from_slice(
            &UdpHeader {
                source_port: ports.0,
                destination_port: ports.1,
                length: 8,
                checksum: 1,
            }
            .to_bytes(),
        );
        let mut packet = Packet::new(TestBuffer::from_raw_data(&bytes)).unwrap();
        packet.meta_mut().set_overlay(true);
        packet.meta_mut().src_vpcd = Some(vpcd(100));
        packet
    }

    fn setup(overlay: &Overlay) -> (Masquerade, NatAllocatorWriter) {
        let overlay = overlay.clone().validate().unwrap();
        let (nat, mut allocator) = Masquerade::new_with_defaults();
        allocator.update_nat_allocator(
            MasqueradeConfig::new(overlay.vpc_table()),
            1,
            nat.sessions(),
        );
        (nat, allocator)
    }

    fn for_flow(flow: &FlowInfo, offset: u16) -> Packet<TestBuffer> {
        let key = flow.flowkey();
        let (sport, dport) = key.ports().unwrap();
        let mut packet = packet(
            key.src_ip(),
            key.dst_ip(),
            (sport.get(), dport.get()),
            offset,
            false,
        );
        packet.meta_mut().src_vpcd = key.src_vpcd();
        packet.meta_mut().dst_vpcd = flow.locked.read().dst_vpcd;
        packet.meta_mut().set_masquerade(true);
        packet
    }

    #[cfg(not(miri))]
    #[tokio::test]
    #[dpdk::with_eal]
    async fn non_first_fragments_do_not_create_masquerade_flows() {
        for (overlay, src, dst) in cases() {
            let (mut nat, _allocator) = setup(&overlay);
            let overlay = overlay.validate().unwrap();
            let writer = FlowFilterContextWriter::new();
            writer.store(FlowFilterContext::try_from(&overlay).unwrap());
            let mut filter = FlowFilter::new("flow-filter", writer.get_reader());

            for (offset, more) in [(1, true), (1, false), (185, false)] {
                let packet = packet(src, dst, (1234, 80), offset, more);
                let original = packet.headers().clone();
                let packet = filter.process(std::iter::once(packet)).next().unwrap();
                assert!(!packet.is_done());
                assert!(packet.meta().requires_masquerade());

                let out = nat.process(std::iter::once(packet)).next().unwrap();
                assert_eq!(out.get_done(), Some(DoneReason::NatUnsupportedProto));
                assert_eq!(out.headers(), &original);
                assert!(!out.meta().is_src_natted());
                assert!(!out.meta().checksum_refresh());
                assert_eq!(nat.sessions().snapshot(|_, _| true).count(), 0);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    #[cfg_attr(emulated, ignore = "too slow under emulation")]
    async fn non_first_fragments_do_not_reuse_masquerade_flows() {
        for (overlay, src, dst) in cases() {
            let (mut nat, _allocator) = setup(&overlay);
            let mut initial = packet(src, dst, (1234, 80), 0, false);
            initial.meta_mut().dst_vpcd = Some(vpcd(200));
            initial.meta_mut().set_masquerade(true);
            let key = FlowKey::try_from(&initial).unwrap();
            let out = nat.process(std::iter::once(initial)).next().unwrap();
            assert!(!out.is_done());
            let forward = nat.sessions().lookup(&key).unwrap();
            let reverse = forward.related.as_ref().and_then(Weak::upgrade).unwrap();

            // Establish the UDP flow so a misplaced guard could refresh its timeout.
            for flow in [&reverse, &forward] {
                let out = nat
                    .process(std::iter::once(for_flow(flow, 0)))
                    .next()
                    .unwrap();
                assert!(!out.is_done());
            }
            assert_eq!(
                forward.conn_state().map(AtomicConnState::load),
                Some(ConnState::Established)
            );
            let deadlines = (forward.expires_at(), reverse.expires_at());
            tokio::time::advance(Duration::from_secs(1)).await;

            for flow in [&forward, &reverse] {
                for attached in [false, true] {
                    let mut packet = for_flow(flow, 185);
                    if attached {
                        packet.meta_mut().flow_info = Some(flow.clone());
                    }
                    let original = packet.headers().clone();
                    let out = nat.process(std::iter::once(packet)).next().unwrap();
                    assert_eq!(out.get_done(), Some(DoneReason::NatUnsupportedProto));
                    assert_eq!(out.headers(), &original);
                    assert!(!out.meta().is_src_natted());
                    assert!(!out.meta().is_dst_natted());
                    assert!(!out.meta().checksum_refresh());
                    assert_eq!((forward.expires_at(), reverse.expires_at()), deadlines);
                    assert!(forward.is_active() && reverse.is_active());
                    assert_eq!(nat.sessions().active_len(), Some(2));
                }
            }
        }
    }

    #[tokio::test]
    #[cfg_attr(emulated, ignore = "too slow under emulation")]
    async fn offset_zero_packets_can_still_be_masqueraded() {
        for (overlay, src, dst) in cases() {
            for more in [false, true] {
                let (mut nat, _allocator) = setup(&overlay);
                let mut packet = packet(src, dst, (1234, 80), 0, more);
                packet.meta_mut().dst_vpcd = Some(vpcd(200));
                packet.meta_mut().set_masquerade(true);
                let out = nat.process(std::iter::once(packet)).next().unwrap();
                assert!(!out.is_done());
                assert_ne!(out.ip_source(), Some(src));
                assert!(out.meta().is_src_natted());
                assert_eq!(nat.sessions().active_len(), Some(2));
            }
        }
    }
}

// Otherwise identical to build_overlay_2vpcs(), masquerading with Address-Dependent Mapping
fn build_overlay_2vpcs_address_dependent() -> Overlay {
    build_overlay_2vpcs_with(
        MappingPolicy::AddressDependent,
        None,
        "1.1.0.0/16",
        "2.2.0.0/16",
        "3.3.3.0/24",
    )
}

// Two separate connections from one private IP must land on the same public IP, even though each
// draws its own port (RFC 4787 "Paired" IP address pooling)
#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_paired_pooling_reuses_the_same_public_ip() {
    let (mut nat, mut allocw) = Masquerade::new_with_defaults();
    let flow_table = nat.sessions().clone();
    let overlay = build_overlay_2vpcs().validate().unwrap();
    let nat_config = MasqueradeConfig::new(overlay.vpc_table());
    allocw.update_nat_allocator(nat_config, 1, &flow_table);

    let (src_a, _, _, _, done_a) =
        check_packet(&mut nat, vni(100), vni(200), "1.1.0.1", "3.3.3.1", 1111, 80);
    assert_eq!(done_a, None);
    let (src_b, _, _, _, done_b) =
        check_packet(&mut nat, vni(100), vni(200), "1.1.0.1", "3.3.3.1", 2222, 80);
    assert_eq!(done_b, None);

    assert_eq!(
        src_a, src_b,
        "two connections from the same private IP were not paired onto the same public IP"
    );
}

// EIM, Endpoint-Independent Mapping: the same private tuple must reuse the same public tuple
// regardless of destination
#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_endpoint_independent_mapping_reuses_the_same_public_tuple_toward_two_peers()
 {
    let (mut nat, mut allocw) = Masquerade::new_with_defaults();
    let flow_table = nat.sessions().clone();
    let overlay = build_overlay_2vpcs().validate().unwrap();
    let nat_config = MasqueradeConfig::new(overlay.vpc_table());
    allocw.update_nat_allocator(nat_config, 1, &flow_table);

    let (src_a, _, port_a, _, done_a) =
        check_packet(&mut nat, vni(100), vni(200), "1.1.0.1", "3.3.3.1", 4321, 80);
    assert_eq!(done_a, None);
    let (src_b, _, port_b, _, done_b) =
        check_packet(&mut nat, vni(100), vni(200), "1.1.0.1", "3.3.3.2", 4321, 80);
    assert_eq!(done_b, None);

    assert_eq!(
        (src_a, port_a),
        (src_b, port_b),
        "Endpoint-Independent Mapping must reuse the same public tuple toward a different peer"
    );
}

// ADM, Address-Dependent Mapping: a different destination address must draw a distinct mapping,
// even though "Paired" pooling still keeps both on the same public IP
#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_address_dependent_mapping_creates_distinct_mappings_per_peer_address() {
    let (mut nat, mut allocw) = Masquerade::new_with_defaults();
    let flow_table = nat.sessions().clone();
    let overlay = build_overlay_2vpcs_address_dependent().validate().unwrap();
    let nat_config = MasqueradeConfig::new(overlay.vpc_table());
    allocw.update_nat_allocator(nat_config, 1, &flow_table);

    let (src_a, _, port_a, _, done_a) =
        check_packet(&mut nat, vni(100), vni(200), "1.1.0.1", "3.3.3.1", 4321, 80);
    assert_eq!(done_a, None);
    let (src_b, _, port_b, _, done_b) =
        check_packet(&mut nat, vni(100), vni(200), "1.1.0.1", "3.3.3.2", 4321, 80);
    assert_eq!(done_b, None);

    assert_ne!(
        (src_a, port_a),
        (src_b, port_b),
        "AddressDependent must draw a distinct mapping for a different peer address"
    );
    assert_eq!(
        src_a, src_b,
        "Paired pooling should still keep both mappings on the same public IP"
    );
}

// A config change can merge two mapping keys that used to be distinct (if the mapping policy moves
// from ADM to EIM, for example), and then the second flow's tuple is not the one the merged mapping
// names. Carrying it over anyway would leave that flow rewriting to a public tuple nothing reserved
// in the replacement, that the allocator would hand over to the next subscriber that asks. The flow
// has to be invalidated instead.
#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_config_migration_drops_a_flow_whose_tuple_the_merged_mapping_lost() {
    let genid = 1;
    let (mut nat, mut allocw) = Masquerade::new_with_defaults();
    let flow_table = nat.sessions().clone();

    // Address-Dependent Mapping: one private tuple toward two peers draws two distinct mappings
    let overlay = build_overlay_2vpcs_address_dependent().validate().unwrap();
    allocw.update_nat_allocator(
        MasqueradeConfig::new(overlay.vpc_table()),
        genid,
        &flow_table,
    );

    let peers = ["3.3.3.1", "3.3.3.2"];
    let mut before = Vec::new();
    for peer in peers {
        let (src, _, port, _, done) =
            check_packet(&mut nat, vni(100), vni(200), "1.1.0.1", peer, 4321, 80);
        assert_eq!(done, None);
        before.push((src, port));
    }
    assert_ne!(
        before[0], before[1],
        "AddressDependent should give the two flows distinct public tuples"
    );

    // Switch the same exposes to Endpoint-Independent Mapping. Both flows now key on the same
    // mapping, which can only name one of the two tuples, so exactly one of them survives.
    let merged = build_overlay_2vpcs().validate().unwrap();
    allocw.update_nat_allocator(
        MasqueradeConfig::new(merged.vpc_table()),
        genid + 1,
        &flow_table,
    );

    let dropped = peers
        .into_iter()
        .zip(&before)
        .filter(|(peer, (src, port))| {
            let (new_src, _, new_port, _, done) =
                check_packet(&mut nat, vni(100), vni(200), "1.1.0.1", peer, 4321, 80);
            // A carried flow keeps answering on the very tuple it was carried with.
            done.is_some() || (new_src, new_port) != (*src, *port)
        })
        .count();

    assert_eq!(
        dropped, 1,
        "exactly one of the two flows should have been carried over; \
         the other's tuple is not the one the merged mapping names, \
         so carrying it would leave it rewriting to a tuple the replacement allocator considers free"
    );
}

// Merging APDM into EIM: under APDM, one destination address splits into a mapping per destination
// port, so moving to EIM collapses several mappings at once. The surviving flow keeps its tuple and
// the rest are invalidated, for the same reason as above.
#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_config_migration_collapses_address_and_port_dependent_mappings() {
    let genid = 1;
    let (mut nat, mut allocw) = Masquerade::new_with_defaults();
    let flow_table = nat.sessions().clone();

    let overlay = build_overlay_2vpcs_with(
        MappingPolicy::AddressAndPortDependent,
        None,
        "1.1.0.0/16",
        "2.2.0.0/16",
        "3.3.3.0/24",
    )
    .validate()
    .unwrap();
    allocw.update_nat_allocator(
        MasqueradeConfig::new(overlay.vpc_table()),
        genid,
        &flow_table,
    );

    // One private tuple toward one peer address, on 3 destination ports: only APDM tells them apart
    let dports = [80u16, 443, 8080];
    let mut before = Vec::new();
    for dport in dports {
        let (src, _, port, _, done) = check_packet(
            &mut nat,
            vni(100),
            vni(200),
            "1.1.0.1",
            "3.3.3.1",
            4321,
            dport,
        );
        assert_eq!(done, None);
        before.push((src, port));
    }
    let distinct: std::collections::BTreeSet<_> = before.iter().collect();
    assert_eq!(
        distinct.len(),
        dports.len(),
        "AddressAndPortDependent should give a distinct public tuple per destination port"
    );

    let merged = build_overlay_2vpcs().validate().unwrap();
    allocw.update_nat_allocator(
        MasqueradeConfig::new(merged.vpc_table()),
        genid + 1,
        &flow_table,
    );

    let carried = dports
        .into_iter()
        .zip(&before)
        .filter(|(dport, (src, port))| {
            let (new_src, _, new_port, _, done) = check_packet(
                &mut nat,
                vni(100),
                vni(200),
                "1.1.0.1",
                "3.3.3.1",
                4321,
                *dport,
            );
            done.is_none() && (new_src, new_port) == (*src, *port)
        })
        .count();

    assert_eq!(
        carried, 1,
        "the merged mapping names one tuple, so exactly one of the three flows can be carried; \
         the others must be invalidated rather than left rewriting to a tuple the replacement allocator considers free"
    );
}

// Two flows sharing one EIM mapping must both survive a config change that keeps their public
// tuple valid. Naive per-flow re-reservation of a shared mapping would fail the second flow with
// PortReservationFailed, since the tuple is already reserved by the first.
#[tokio::test]
#[cfg_attr(not(emulated), traced_test)]
async fn test_masquerade_config_migration_two_flows_sharing_one_mapping_both_survive() {
    let genid = 1;
    let (mut nat, mut allocw) = Masquerade::new_with_defaults();
    let flow_table = nat.sessions().clone();
    let overlay = build_overlay_shared_private_prefix().validate().unwrap();
    let nat_config = MasqueradeConfig::new(overlay.vpc_table());
    allocw.update_nat_allocator(nat_config, genid, &flow_table);

    // Two flows from the same private tuple toward two different peers behind VPC-3 share one
    // EIM mapping: only the first draws a fresh public tuple, the second joins it.
    let peers = ["3.3.3.1", "3.3.3.2"];
    let mut before = Vec::new();
    for peer in peers {
        let (src, dst, port, _, done) =
            check_packet(&mut nat, vni(100), vni(300), "1.1.0.1", peer, 4321, 80);
        assert_eq!(done, None);
        before.push((src, dst, port));
    }
    assert_eq!(
        before[0].0, before[1].0,
        "both flows should share one EIM mapping before the migration"
    );
    assert_eq!(before[0].2, before[1].2);

    // Adding an unrelated expose forces the allocator to be rebuilt (rather than reused in
    // place), exercising check_masquerading_flow/re-reservation for both flows.
    let new_overlay = build_overlay_shared_private_prefix_extended()
        .validate()
        .unwrap();
    let new_nat_config = MasqueradeConfig::new(new_overlay.vpc_table());
    allocw.update_nat_allocator(new_nat_config, genid + 1, &flow_table);

    for (peer, (src, dst, port)) in peers.into_iter().zip(before) {
        let (new_src, new_dst, new_port, _, done) =
            check_packet(&mut nat, vni(100), vni(300), "1.1.0.1", peer, 4321, 80);
        assert_eq!(
            done, None,
            "the flow toward {peer} did not survive the config migration"
        );
        assert_eq!(
            (new_src, new_port),
            (src, port),
            "the flow toward {peer}'s public tuple changed across the config migration"
        );
        assert_eq!(new_dst, dst);
    }
}
