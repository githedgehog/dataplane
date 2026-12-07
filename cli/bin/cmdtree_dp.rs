// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Builds our command tree for dataplane

use crate::cmdtree::{Node, NodeArg};

use crate::argsparse::CliArgId;
use dataplane_cli::cliproto::{CaptureVpc, CliAction, PrefetchSelector, RouteProtocol};
use std::convert::AsRef;
use strum::IntoEnumIterator;

fn cmd_show_router_cpi() -> Node {
    let mut root = Node::new("cpi");
    root += Node::new("stats")
        .desc("Show control-plane interface")
        .action(CliAction::ShowCpiStats);
    root
}
fn cmd_show_router_frrmi() -> Node {
    let mut root = Node::new("frrmi");
    root += Node::new("stats")
        .desc("Show frr management interface")
        .action(CliAction::ShowFrrmiStats);
    root += Node::new("last-config")
        .desc("Show last frr config applied over the frrmi")
        .action(CliAction::ShowFrrmiLastConfig);

    root
}
fn cmd_show_router_eventlog() -> Node {
    Node::new("events")
        .desc("Show relevant router events")
        .action(CliAction::RouterEventLog)
}
fn cmd_show_router() -> Node {
    let mut root = Node::new("router");
    root += cmd_show_router_frrmi();
    root += cmd_show_router_cpi();
    root += cmd_show_router_eventlog();
    root
}

fn cmd_show_gateway() -> Node {
    let mut root = Node::new("gateway");

    let mut groups = Node::new("group")
        .desc("Show gateway group settings")
        .action(CliAction::ShowGatewayGroups);

    groups += Node::new("status")
        .desc("Show the status of gateway groups and their current leaders")
        .action(CliAction::ShowGatewayGroupStatus);

    root += groups;

    root += Node::new("communities")
        .desc("Show BGP communities used by gateways")
        .action(CliAction::ShowGatewayCommunities);

    root += Node::new("overlay-map")
        .desc("Show the gateway group serving each peering and its leader")
        .action(CliAction::ShowOverlayMap);

    root
}
fn cmd_show_vpc() -> Node {
    let mut root = Node::new("vpc");
    root += Node::new("summary")
        .desc("Show a summary of VPCs")
        .action(CliAction::ShowVpc);

    root += Node::new("peerings")
        .desc("Show the peerings of each vpc")
        .action(CliAction::ShowVpcPeerings);

    root += Node::new("routing")
        .desc("Show the routing table of each vpc")
        .action(CliAction::ShowVpcRouting);

    root
}

fn vpc_arg() -> NodeArg {
    NodeArg::new(CliArgId::Vpc.as_str()).selector(PrefetchSelector::Vpcs)
}
fn vni_arg() -> NodeArg {
    NodeArg::new(CliArgId::Vni.as_str()).selector(PrefetchSelector::Vnis)
}
fn rmac_ip_arg() -> NodeArg {
    NodeArg::new(CliArgId::Address.as_str()).selector(PrefetchSelector::RmacIp)
}
fn rmac_mac_arg() -> NodeArg {
    NodeArg::new(CliArgId::Mac.as_str()).selector(PrefetchSelector::RmacMac)
}
#[allow(unused)]
fn ifname_arg() -> NodeArg {
    NodeArg::new(CliArgId::Ifname.as_str()).selector(PrefetchSelector::Interfaces)
}

fn cmd_show_ip() -> Node {
    let mut root = Node::new("ip");
    let mut routes = Node::new("route")
        .desc("Display IPv4 routes")
        .action(CliAction::ShowRouterIpv4Routes)
        .arg(CliArgId::VrfId.as_str())
        .arg(CliArgId::Prefix.as_str())
        .arg(CliArgId::PrefixLen.as_str())
        .arg_add(vni_arg())
        .arg_add(vpc_arg());

    let mut arg = NodeArg::new(CliArgId::Protocol.as_str());
    RouteProtocol::iter().for_each(|proto| arg.add_choice(proto.as_ref()));
    routes = routes.arg_add(arg);

    routes += Node::new("summary").action(CliAction::ShowRouterIpv4Routes);

    root += routes;

    root += Node::new("next-hop")
        .desc("Display IPv4 next-hops")
        .action(CliAction::ShowRouterIpv4NextHops)
        .arg(CliArgId::VrfId.as_str())
        .arg_add(vni_arg())
        .arg_add(vpc_arg());

    let mut fib = Node::new("fib")
        .desc("Display IPv4 forwarding entries")
        .action(CliAction::ShowRouterIpv4FibEntries)
        .arg(CliArgId::VrfId.as_str())
        .arg(CliArgId::Prefix.as_str())
        .arg(CliArgId::PrefixLen.as_str())
        .arg_add(vni_arg())
        .arg_add(vpc_arg());

    fib += Node::new("group")
        .desc("Display IPv4 FIB groups")
        .action(CliAction::ShowRouterIpv4FibGroups)
        .arg_add(vni_arg())
        .arg_add(vpc_arg());

    root += fib;

    root
}
fn cmd_show_ipv6() -> Node {
    let mut root = Node::new("ipv6");
    let mut routes = Node::new("route")
        .desc("Display IPv6 routes")
        .action(CliAction::ShowRouterIpv6Routes)
        .arg(CliArgId::VrfId.as_str())
        .arg(CliArgId::Prefix.as_str())
        .arg(CliArgId::PrefixLen.as_str())
        .arg_add(vni_arg())
        .arg_add(vpc_arg());

    let mut arg = NodeArg::new(CliArgId::Protocol.as_str());
    RouteProtocol::iter().for_each(|proto| arg.add_choice(proto.as_ref()));
    routes = routes.arg_add(arg);
    root += routes;

    root += Node::new("next-hop")
        .desc("Display IPv6 next-hops")
        .action(CliAction::ShowRouterIpv6NextHops)
        .arg(CliArgId::VrfId.as_str())
        .arg_add(vni_arg())
        .arg_add(vpc_arg());

    let mut fib = Node::new("fib")
        .desc("Display IPv6 forwarding entries")
        .action(CliAction::ShowRouterIpv6FibEntries)
        .arg(CliArgId::VrfId.as_str())
        .arg(CliArgId::Prefix.as_str())
        .arg(CliArgId::PrefixLen.as_str())
        .arg_add(vni_arg())
        .arg_add(vpc_arg());

    fib += Node::new("group")
        .desc("Display IPv6 FIB groups")
        .action(CliAction::ShowRouterIpv6FibGroups)
        .arg_add(vni_arg())
        .arg_add(vpc_arg());

    root += fib;

    root
}
fn cmd_show_vrf() -> Node {
    Node::new("vrf")
        .desc("Show a summary of the VRFs")
        .action(CliAction::ShowRouterVrfs)
}
fn cmd_show_evpn() -> Node {
    let mut root = Node::new("evpn");

    root += Node::new("vrfs")
        .desc("Show EVPN VRFs")
        .action(CliAction::ShowRouterEvpnVrfs);

    root += Node::new("rmac")
        .desc("Show the EVPN router macs")
        .action(CliAction::ShowRouterEvpnRmacStore)
        .arg_add(rmac_ip_arg())
        .arg_add(vni_arg())
        .arg_add(rmac_mac_arg());

    root += Node::new("vtep")
        .desc("Show EVPN VTEP configuration")
        .action(CliAction::ShowRouterEvpnVtep);

    root
}
fn cmd_show_neigh_cache() -> Node {
    let mut root = Node::new("neigh");
    root += Node::new("cache")
        .desc("Show the neighbor cache")
        .action(CliAction::ShowNeighCache);
    root
}
fn cmd_show_interface() -> Node {
    let mut root = Node::new("interface")
        .desc("show network interfaces")
        .action(CliAction::ShowRouterInterfaces)
        .arg(CliArgId::Ifname.as_str());

    root += Node::new("address")
        .desc("Display interface IP addresses")
        .action(CliAction::ShowRouterInterfaceAddresses);

    root
}
fn cmd_show_routing() -> Node {
    let mut root = Node::new("");
    root += cmd_show_neigh_cache();
    root += cmd_show_interface();
    root += cmd_show_evpn();
    root += cmd_show_vrf();
    root += cmd_show_ip();
    root += cmd_show_ipv6();

    root
}
fn cmd_show_dpdk() -> Node {
    let mut root = Node::new("dpdk");
    let mut ports = Node::new("port")
        .desc("Show each DPDK port: what it is, its link and its buffer pools")
        .action(CliAction::ShowDpdkPort);
    ports += Node::new("stats")
        .desc("Show each DPDK port's counters and its driver's drop and error statistics")
        .action(CliAction::ShowDpdkPortStats);
    root += ports;
    root
}
fn cmd_show_tracing() -> Node {
    let mut root = Node::new("tracing");
    root += Node::new("targets")
        .desc("Show tracing target configuration")
        .action(CliAction::ShowTracingTargets);
    root += Node::new("tag-groups")
        .desc("Show tracing targets organized by tag groups")
        .action(CliAction::ShowTracingTagGroups);
    root
}
fn cmd_show_flow_table() -> Node {
    let mut root = Node::new("flow-table");
    root += Node::new("entries")
        .desc("Show entries in the flow table, up to a limit")
        .action(CliAction::ShowFlowTable);
    root += Node::new("summary")
        .desc("Show how many entries the flow table holds, and how many it admits")
        .action(CliAction::ShowFlowTableSummary);

    root
}
fn cmd_show_flow_filter() -> Node {
    let mut root = Node::new("flow-filter");
    root += Node::new("table")
        .desc("Show the flow-filter table")
        .action(CliAction::ShowFlowFilter);

    root
}
fn cmd_show_port_forwarding_rules() -> Node {
    let mut root = Node::new("port-forwarding");
    root += Node::new("rules")
        .desc("Show configured port-forwarding rules")
        .action(CliAction::ShowPortForwarding);
    root
}
fn cmd_show_masquerading() -> Node {
    let mut root = Node::new("masquerading");
    root += Node::new("state")
        .desc("Show the state of IP and port allocation for masquerading")
        .action(CliAction::ShowMasquerading);
    root
}
fn cmd_show_static_nat() -> Node {
    let mut root = Node::new("static-nat");
    root += Node::new("rules")
        .desc("Show configured static NAT rules")
        .action(CliAction::ShowStaticNat);
    root
}
fn cmd_show_nat() -> Node {
    let mut root = Node::new("");
    root += cmd_show_static_nat();
    root += cmd_show_port_forwarding_rules();
    root += cmd_show_masquerading();
    root
}
fn cmd_show_config_summary() -> Node {
    let mut root = Node::new("config");
    root += Node::new("summary")
        .desc("Show a summary of configuration changes")
        .action(CliAction::ShowConfigSummary);
    root += Node::new("internal")
        .desc("Show the internal configuration")
        .action(CliAction::ShowConfigInternal);
    root
}

fn cmd_show_packet_stats() -> Node {
    let mut root = Node::new("packet");
    root += Node::new("stats")
        .desc("Show packet stats")
        .action(CliAction::ShowPacketStats);
    root
}

fn cmd_show_lldp() -> Node {
    let mut root = Node::new("lldp");
    root += Node::new("neighbors")
        .desc("Show what the gateway's LLDP neighbours advertise")
        .action(CliAction::ShowLldpNeighbors);
    root
}

fn cmd_show_transceivers() -> Node {
    Node::new("transceivers")
        .desc("Show each port's pluggable module: what it is, its readings, limits and alarms")
        .action(CliAction::ShowTransceivers)
}

fn cmd_show_link() -> Node {
    Node::new("link")
        .desc("Show each NVIDIA/Mellanox port's physical layer and PCIe link, as mstlink reports them")
        .action(CliAction::ShowLink)
}

fn cmd_show_rate_limits() -> Node {
    Node::new("rate-limits")
        .desc("Show rate limits and per-color packet and byte counts")
        .action(CliAction::ShowRateLimits)
}

fn cmd_show_capture() -> Node {
    Node::new("capture")
        .desc("Show the running or most recent packet capture")
        .action(CliAction::ShowCapture)
}

fn cmd_show_syn_proxy() -> Node {
    Node::new("syn-proxy")
        .desc("Show whether the SYN proxy is on, and what it did")
        .action(CliAction::ShowSynProxy)
}

fn cmd_show_driver_status() -> Node {
    let mut root = Node::new("driver");
    root += Node::new("status")
        .desc("Show the status of the packet driver")
        .action(CliAction::ShowDriverStatus);
    root
}

fn cmd_show_tech() -> Node {
    Node::new("tech")
        .desc("Dump dataplanes state")
        .action(CliAction::ShowTech)
}

fn cmd_show() -> Node {
    let mut root: Node = Node::new("show");
    root += cmd_show_router();
    root += cmd_show_vpc();
    root += cmd_show_nat();
    root += cmd_show_routing();
    root += cmd_show_dpdk();
    root += cmd_show_tracing();
    root += cmd_show_flow_table();
    root += cmd_show_flow_filter();
    root += cmd_show_gateway();
    root += cmd_show_config_summary();
    root += cmd_show_packet_stats();
    root += cmd_show_driver_status();
    root += cmd_show_capture();
    root += cmd_show_lldp();
    root += cmd_show_transceivers();
    root += cmd_show_link();
    root += cmd_show_rate_limits();
    root += cmd_show_syn_proxy();
    root += cmd_show_tech();
    root
}
fn cmd_local() -> Node {
    let mut root = Node::new("");
    root += Node::new("clear")
        .desc("Clears the screen")
        .action(CliAction::Clear);
    root += Node::new("help")
        .desc("Shows this help")
        .action(CliAction::Help);
    root += Node::new("connect")
        .desc("Connect to dataplane")
        .action(CliAction::Connect)
        .arg(CliArgId::Path.as_str())
        .arg(CliArgId::BindAddr.as_str());
    root += Node::new("disconnect")
        .desc("Disconnect from dataplane")
        .action(CliAction::Disconnect);
    root += Node::new("exit")
        .desc("Exits this program")
        .action(CliAction::Quit);
    root += Node::new("quit")
        .desc("Exits this program")
        .action(CliAction::Quit);

    root += Node::new("q").action(CliAction::Quit).hidden();
    root += Node::new("?").action(CliAction::Help).hidden();
    root
}

fn cmd_frrmi_apply_last() -> Node {
    let mut root = Node::new("apply");
    root += Node::new("last-config")
        .desc("Apply the last config in FRR")
        .action(CliAction::FrrmiApplyLastConfig);
    root
}
fn cmd_frrmi() -> Node {
    let mut root = Node::new("frrmi");
    root += cmd_frrmi_apply_last();
    root
}

fn cmd_cpi_request_refresh() -> Node {
    let mut root = Node::new("request");
    root += Node::new("refresh")
        .desc("Request routing state")
        .action(CliAction::CpiRequestRefresh);
    root
}
fn cmd_cpi() -> Node {
    let mut root = Node::new("cpi");
    root += cmd_cpi_request_refresh();
    root
}

/// A capture filter end: `*` or a VPC name.
fn capture_vpc_arg(id: &CliArgId) -> NodeArg {
    NodeArg::new(id.as_str())
        .choice(CaptureVpc::ANY)
        .selector(PrefetchSelector::Vpcs)
}

fn cmd_capture() -> Node {
    let mut root = Node::new("capture");
    root += Node::new("start")
        .desc(
            "Capture packets into a pcapng file on the gateway: ingress=VPC|* from a VPC, \
             egress=VPC|* to a VPC, both for the conversation between them; file=PATH or \
             dir=PATH for where (default: the dataplane's --capture-dir); snaplen=N bytes of \
             each frame (default 256, 0 for whole frames)",
        )
        .action(CliAction::CaptureStart)
        .arg_add(capture_vpc_arg(&CliArgId::Ingress))
        .arg_add(capture_vpc_arg(&CliArgId::Egress))
        .arg(CliArgId::Packets.as_str())
        .arg(CliArgId::Seconds.as_str())
        .arg(CliArgId::Sample.as_str())
        .arg(CliArgId::File.as_str())
        .arg(CliArgId::Dir.as_str())
        .arg(CliArgId::Snaplen.as_str());
    root += Node::new("stop")
        .desc("Stop the running packet capture")
        .action(CliAction::CaptureStop);
    root
}

fn cmd_syn_proxy() -> Node {
    let mut root = Node::new("syn-proxy");
    root += Node::new("on")
        .desc(
            "Answer the SYNs of new TCP connections with SYN cookies, and only open connections \
             to servers for clients that complete the handshake",
        )
        .action(CliAction::SynProxyOn);
    root += Node::new("off")
        .desc("Stop answering SYNs; connections set up through the SYN proxy keep working")
        .action(CliAction::SynProxyOff);
    root += Node::new("auto")
        .desc(
            "Answer SYNs with SYN cookies under pressure only: while the flow table is nearly \
             full, or for SYNs over a committed rate",
        )
        .action(CliAction::SynProxyAuto);
    root
}

pub fn gw_cmd_tree() -> Node {
    let mut root = Node::new("");
    root += cmd_local();
    root += cmd_show();
    root += cmd_frrmi();
    root += cmd_cpi();
    root += cmd_capture();
    root += cmd_syn_proxy();
    root
}
