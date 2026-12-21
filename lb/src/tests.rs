// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

use concurrency::sync::Arc;
use flow_entry::flow_table::table::FlowTable;
use flow_entry::flow_table::{FlowLookup, WorkerFlowTable};
use net::buffer::TestBuffer;
use net::headers::TryTcpMut;
use net::ip::UnicastIpAddr;
use net::packet::test_utils::build_test_tcp_ipv4_packet;
use net::packet::{DoneReason, LbId, Packet, VpcDiscriminant};
use net::vxlan::Vni;
use pipeline::NetworkFunction;
use std::net::IpAddr;
use std::num::NonZero;
use std::time::Duration;

use crate::{
    DuplicateListener, LbBackend, LbListener, LbTable, LbTableWriter, ListenerKey, LoadBalancer,
};

const CLIENT_VNI: u32 = 1000;
const CLIENT: &str = "10.0.1.5";
const PRESENTED: &str = "144.100.0.5";
const LISTENER_PORT: u16 = 80;

fn vpcd(vni: u32) -> VpcDiscriminant {
    VpcDiscriminant::from_vni(Vni::new_checked(vni).unwrap())
}

fn lb() -> LbId {
    LbId::new_checked(1).unwrap()
}

fn port(port: u16) -> NonZero<u16> {
    NonZero::new(port).unwrap()
}

fn ip(ip: &str) -> UnicastIpAddr {
    UnicastIpAddr::try_from(ip.parse::<IpAddr>().unwrap()).unwrap()
}

fn backend(vni: u32, address: &str) -> LbBackend {
    LbBackend {
        vpcd: vpcd(vni),
        ip: ip(address),
        port: port(8080),
    }
}

fn backends() -> Vec<LbBackend> {
    vec![
        backend(3000, "10.0.2.5"),
        backend(3000, "10.0.2.6"),
        backend(4000, "10.0.3.5"),
    ]
}

fn listener() -> ListenerKey {
    ListenerKey {
        lb: lb(),
        port: port(LISTENER_PORT),
    }
}

fn table(backends: Vec<LbBackend>) -> LbTable {
    let mut table = LbTable::new();
    table
        .add(
            listener(),
            LbListener::new(backends, Duration::from_secs(120)),
        )
        .unwrap();
    table
}

/// A flow table, the flow-lookup stage and a load balancer over `table`
struct Fixture {
    flows: Arc<FlowTable>,
    writer: LbTableWriter,
    lookup: FlowLookup,
    lb: LoadBalancer,
}

impl Fixture {
    fn new(table: LbTable) -> Self {
        let flows = Arc::new(FlowTable::new(16));
        let writer = LbTableWriter::new();
        writer.update(table, &flows, 1);
        let lookup = FlowLookup::new("flow-lookup", flows.clone());
        let lb = LoadBalancer::new(
            "load-balancer",
            writer.reader(),
            WorkerFlowTable::new(flows.clone()),
        );
        Self {
            flows,
            writer,
            lookup,
            lb,
        }
    }

    /// Run a packet from `src_vni` through flow lookup and the load balancer. `dst_vpcd` stands
    /// for what the flow filter decides, after flow lookup.
    fn run(
        &mut self,
        mut packet: Packet<TestBuffer>,
        src_vni: u32,
        dst_vpcd: Option<VpcDiscriminant>,
    ) -> Packet<TestBuffer> {
        packet.meta_mut().src_vpcd = Some(vpcd(src_vni));
        packet.meta_mut().set_overlay(true);
        let mut packet = self.lookup.process(std::iter::once(packet)).next().unwrap();
        // the flow filter takes the destination from the flow, when there is one
        let from_flow = packet
            .meta()
            .flow_info
            .as_ref()
            .and_then(|flow| flow.get_dst_vpcd());
        packet.meta_mut().dst_vpcd = from_flow.or(dst_vpcd);
        self.lb.process(std::iter::once(packet)).next().unwrap()
    }

    /// A packet from the client to the presented address, opening a connection if `syn`
    fn from_client(&mut self, src_port: u16, dst_port: u16, syn: bool) -> Packet<TestBuffer> {
        let mut packet = build_test_tcp_ipv4_packet(CLIENT, PRESENTED, src_port, dst_port);
        if !syn {
            let tcp = packet.headers_mut().try_tcp_mut().unwrap();
            tcp.set_syn(false);
            tcp.set_ack(true);
        }
        self.run(
            packet,
            CLIENT_VNI,
            Some(VpcDiscriminant::LoadBalancer(lb())),
        )
    }

    /// A reply from `backend` to the client
    fn from_backend(&mut self, backend: &LbBackend, client_port: u16) -> Packet<TestBuffer> {
        let mut packet = build_test_tcp_ipv4_packet(
            &backend.ip.to_string(),
            CLIENT,
            backend.port.get(),
            client_port,
        );
        let tcp = packet.headers_mut().try_tcp_mut().unwrap();
        tcp.set_ack(true);
        let VpcDiscriminant::VNI(vni) = backend.vpcd else {
            unreachable!()
        };
        self.run(packet, vni.as_u32(), None)
    }

    fn live_flows(&self) -> usize {
        self.flows.snapshot(|_, flow| flow.is_active()).count()
    }
}

fn destination(packet: &Packet<TestBuffer>) -> (IpAddr, u16, Option<VpcDiscriminant>) {
    (
        packet.ip_destination().unwrap(),
        packet.transport_dst_port().unwrap().get(),
        packet.meta().dst_vpcd,
    )
}

fn sent_to(backend: &LbBackend) -> (IpAddr, u16, Option<VpcDiscriminant>) {
    (backend.ip.inner(), backend.port.get(), Some(backend.vpcd))
}

#[test]
fn new_connections_go_to_the_backends_round_robin() {
    let mut fixture = Fixture::new(table(backends()));
    let backends = backends();
    for (n, client_port) in (40000..40004).enumerate() {
        let packet = fixture.from_client(client_port, LISTENER_PORT, true);
        assert!(!packet.is_done(), "{:?}", packet.get_done());
        assert_eq!(destination(&packet), sent_to(&backends[n % backends.len()]));
    }
    assert_eq!(fixture.live_flows(), 8, "one flow pair per connection");
}

#[test]
fn a_connection_stays_with_its_backend() {
    let mut fixture = Fixture::new(table(backends()));
    let first = fixture.from_client(40000, LISTENER_PORT, true);
    // another connection moves the cursor
    fixture.from_client(40001, LISTENER_PORT, true);

    let next = fixture.from_client(40000, LISTENER_PORT, false);
    assert!(!next.is_done(), "{:?}", next.get_done());
    assert_eq!(destination(&next), destination(&first));
}

#[test]
fn a_reply_looks_as_coming_from_the_address_the_client_reached() {
    let mut fixture = Fixture::new(table(backends()));
    fixture.from_client(40000, LISTENER_PORT, true);

    let reply = fixture.from_backend(&backends()[0], 40000);
    assert!(!reply.is_done(), "{:?}", reply.get_done());
    assert_eq!(
        (
            reply.ip_source().unwrap(),
            reply.transport_src_port().unwrap().get()
        ),
        (PRESENTED.parse::<IpAddr>().unwrap(), LISTENER_PORT)
    );
    assert_eq!(reply.meta().dst_vpcd, Some(vpcd(CLIENT_VNI)));
}

#[test]
fn only_a_syn_opens_a_connection() {
    let mut fixture = Fixture::new(table(backends()));
    let packet = fixture.from_client(40000, LISTENER_PORT, false);
    assert_eq!(packet.get_done(), Some(DoneReason::NotLoadBalanced));
    assert_eq!(fixture.live_flows(), 0);
}

#[test]
fn a_port_without_a_listener_is_refused() {
    let mut fixture = Fixture::new(table(backends()));
    let packet = fixture.from_client(40000, LISTENER_PORT + 1, true);
    assert_eq!(packet.get_done(), Some(DoneReason::NotLoadBalanced));
    assert_eq!(fixture.live_flows(), 0);
}

#[test]
fn a_listener_without_backends_is_refused() {
    let mut fixture = Fixture::new(table(vec![]));
    let packet = fixture.from_client(40000, LISTENER_PORT, true);
    assert_eq!(packet.get_done(), Some(DoneReason::NotLoadBalanced));
}

#[test]
fn other_traffic_is_left_alone() {
    let mut fixture = Fixture::new(table(backends()));
    let packet = build_test_tcp_ipv4_packet(CLIENT, "10.0.2.5", 40000, 8080);
    let headers = packet.headers().clone();
    let packet = fixture.run(packet, CLIENT_VNI, Some(vpcd(3000)));
    assert!(!packet.is_done());
    assert_eq!(packet.headers(), &headers);
    assert_eq!(fixture.live_flows(), 0);
}

#[test]
fn a_new_configuration_keeps_the_connections_it_still_serves() {
    let mut fixture = Fixture::new(table(backends()));
    fixture.from_client(40000, LISTENER_PORT, true);

    fixture.writer.update(table(backends()), &fixture.flows, 7);
    let flows: Vec<_> = fixture.flows.snapshot(|_, flow| flow.is_active()).collect();
    assert_eq!(flows.len(), 2);
    assert!(flows.iter().all(|flow| flow.genid() == 7));
}

#[test]
fn a_new_configuration_drops_the_connections_to_removed_backends() {
    let mut fixture = Fixture::new(table(backends()));
    fixture.from_client(40000, LISTENER_PORT, true); // to the first backend

    fixture
        .writer
        .update(table(backends()[1..].to_vec()), &fixture.flows, 7);
    assert_eq!(fixture.live_flows(), 0);

    // later packets of the connection have no flow, and do not open one
    let packet = fixture.from_client(40000, LISTENER_PORT, false);
    assert_eq!(packet.get_done(), Some(DoneReason::NotLoadBalanced));
}

/// Connections take the backends in turn and keep them, and replies come back from the address
/// the client reached, whatever the backends and the connections
#[test]
fn connections_take_the_backends_in_turn_and_keep_them() {
    bolero::check!()
        .with_type()
        .for_each(|(count, ports): &(u8, Vec<u16>)| {
            let backends: Vec<LbBackend> = (0..=count % 8)
                .map(|n| backend(3000 + u32::from(n % 2), &format!("10.0.2.{}", n + 1)))
                .collect();
            let mut ports: Vec<u16> = ports.iter().copied().filter(|port| *port != 0).collect();
            ports.sort_unstable();
            ports.dedup();
            ports.truncate(32);
            let mut fixture = Fixture::new(table(backends.clone()));

            for (n, client_port) in ports.iter().enumerate() {
                let packet = fixture.from_client(*client_port, LISTENER_PORT, true);
                assert!(!packet.is_done(), "{:?}", packet.get_done());
                assert_eq!(destination(&packet), sent_to(&backends[n % backends.len()]));
            }
            assert_eq!(fixture.live_flows(), 2 * ports.len());

            for (n, client_port) in ports.iter().enumerate() {
                let backend = &backends[n % backends.len()];
                let next = fixture.from_client(*client_port, LISTENER_PORT, false);
                assert_eq!(destination(&next), sent_to(backend));
                let reply = fixture.from_backend(backend, *client_port);
                assert_eq!(
                    (
                        reply.ip_source(),
                        reply.transport_src_port().map(NonZero::get)
                    ),
                    (PRESENTED.parse().ok(), Some(LISTENER_PORT))
                );
            }
        });
}

#[test]
fn a_listener_is_added_once() {
    let mut table = table(backends());
    let again = table.add(
        listener(),
        LbListener::new(backends(), Duration::from_secs(1)),
    );
    assert!(matches!(again, Err(DuplicateListener(key)) if key == listener()));
    assert_eq!(table.len(), 1);
}
