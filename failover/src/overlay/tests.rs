// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Tests of the overlay's use of the election

use crate::ids::{ClusterId, NodeId};
use crate::overlay::PeeringId;
use crate::raft::ClusterReport;
use config::external::names::{GatewayName, GroupName};
use net::eth::mac::{Mac, SourceMac};
use net::ip::UnicastIpAddr;
use net::packet::VpcDiscriminant;
use net::vxlan::Vni;
use openraft::ServerState;
use std::net::IpAddr;

fn nid(i: u8) -> NodeId {
    NodeId::from(&GatewayName::new(&format!("node-{i}")).unwrap())
}

/// The address of node `i`
fn ip(i: u8) -> UnicastIpAddr {
    UnicastIpAddr::try_from(IpAddr::from([10, 0, 0, i])).unwrap()
}

fn gid(name: &str) -> ClusterId {
    ClusterId::from(&GroupName::new(name).unwrap())
}

/// The peering of the VPCs with VNIs `a` and `b`
fn peering(a: u32, b: u32) -> PeeringId {
    PeeringId::from_pair(vpc(a), vpc(b))
}

/// The VPC with VNI `vni`
fn vpc(vni: u32) -> VpcDiscriminant {
    VpcDiscriminant::from_vni(Vni::new_checked(vni).unwrap())
}

/// The router MAC of leader `i`
fn rmac(i: u8) -> SourceMac {
    SourceMac::new(Mac([0x02, 0, 0, 0, 0, i])).unwrap()
}

/// A report of `group`, led by node `i`, in `term`
fn led(group: &ClusterId, i: u8, term: u64) -> ClusterReport {
    ClusterReport {
        role: ServerState::Follower,
        leader: Some(nid(i)),
        leader_vtep_ip: Some(ip(i)),
        leader_rmac: Some(rmac(i)),
        term,
        ..ClusterReport::empty(group.clone())
    }
}

mod overlay_map {
    use super::{gid, led, peering, rmac, vpc};
    use crate::ids::ClusterId;
    use crate::overlay::{GwIps, OverlayMap, OverlayMapEntry};
    use crate::raft::ClusterReport;
    use lpm::prefix::{PortRange, Prefix, PrefixPortsSet, PrefixWithOptionalPorts};

    /// Masquerade endpoints: prefixes, each with its port range, if any
    fn endpoints(entries: &[(&str, Option<(u16, u16)>)]) -> PrefixPortsSet {
        entries
            .iter()
            .map(|(prefix, ports)| {
                let prefix = prefix.parse::<Prefix>().unwrap();
                let ports = ports.map(|(s, e)| PortRange::new(s, e).unwrap());
                PrefixWithOptionalPorts::new(prefix, ports)
            })
            .collect()
    }

    /// Whether `entry` is that of `group`, with no leader
    fn leaderless(entry: Option<&OverlayMapEntry>, group: &ClusterId) -> bool {
        entry.is_some_and(|e| {
            e.group == *group && e.leader_vtep_ip.is_none() && e.leader_rmac.is_none()
        })
    }

    #[test]
    fn peerings_of_a_group_share_its_leader() {
        let (g1, g2) = (gid("g1"), gid("g2"));
        let (p1, p2, p3) = (peering(1, 2), peering(3, 1), peering(2, 3));
        let mut map = OverlayMap::new(
            [(p1, g1.clone()), (p2, g1.clone()), (p3, g2.clone())],
            &[],
            &GwIps::default(),
        );

        // a peering is the same either way; unknown peerings have no entry
        assert_eq!(map.lookup_peering(peering(2, 1)), map.lookup_peering(p1));
        assert_eq!(map.lookup_peering(peering(4, 1)), None);

        // no leader until reported
        assert!(leaderless(map.lookup_peering(p1), &g1));

        // a leader of g1: all its peerings have it, the others don't
        assert!(map.update(&led(&g1, 1, 1)));
        for p in [p1, p2] {
            assert_eq!(map.lookup_peering(p).unwrap().leader_rmac, Some(rmac(1)));
        }
        assert!(leaderless(map.lookup_peering(p3), &g2));

        // only the leader matters: a new term with the same leader changes nothing
        assert!(!map.update(&led(&g1, 1, 2)));

        // groups without peerings are not kept
        assert!(!map.update(&led(&gid("g3"), 1, 1)));

        // an empty report clears the leader
        assert!(map.update(&ClusterReport::empty(g1.clone())));
        assert!(leaderless(map.lookup_peering(p2), &g1));
    }

    #[test]
    fn addresses_and_ports_map_to_the_group_owning_them() {
        let (g1, g2) = (gid("g1"), gid("g2"));
        let p1 = endpoints(&[("10.0.0.0/24", Some((1000, 1999))), ("2001:db8::/64", None)]);
        let p2 = endpoints(&[
            ("10.0.0.0/24", Some((2000, 2999))),
            ("10.0.0.5/32", Some((3000, 3999))),
        ]);
        let map = OverlayMap::new(
            [],
            &[(g1.clone(), vpc(1), p1), (g2.clone(), vpc(1), p2)],
            &GwIps::default(),
        );

        let group = |addr: &str, port| {
            map.lookup_masq(vpc(1), addr.parse().unwrap(), port)
                .map(|e| &e.group)
        };
        assert_eq!(group("10.0.0.7", 1500), Some(&g1));
        assert_eq!(group("10.0.0.7", 2500), Some(&g2));
        assert_eq!(group("10.0.0.7", 3000), None);
        assert_eq!(group("10.0.0.5", 3500), Some(&g2));
        assert_eq!(group("10.0.0.5", 1500), Some(&g1));
        assert_eq!(group("2001:db8::1", 7), Some(&g1));
        assert_eq!(group("10.0.1.7", 1500), None);

        // they are masquerade endpoints only for traffic from the vpc they are seen from
        let from_vpc2 = map.lookup_masq(vpc(2), "10.0.0.7".parse().unwrap(), 1500);
        assert!(from_vpc2.is_none());
    }

    #[test]
    fn the_same_endpoints_seen_from_distinct_vpcs_may_belong_to_distinct_groups() {
        let (g1, g2) = (gid("g1"), gid("g2"));
        let pool = endpoints(&[("10.0.0.0/24", None)]);
        let map = OverlayMap::new(
            [],
            &[
                (g1.clone(), vpc(1), pool.clone()),
                (g2.clone(), vpc(2), pool),
            ],
            &GwIps::default(),
        );
        let group = |src, addr: &str| {
            map.lookup_masq(src, addr.parse().unwrap(), 80)
                .map(|e| &e.group)
        };
        assert_eq!(group(vpc(1), "10.0.0.1"), Some(&g1));
        assert_eq!(group(vpc(2), "10.0.0.1"), Some(&g2));
        assert_eq!(group(vpc(3), "10.0.0.1"), None);
    }

    #[test]
    fn peerings_and_masquerade_endpoints_of_a_group_share_its_leader() {
        let (g1, g2) = (gid("g1"), gid("g2"));
        let p1 = peering(1, 2);
        let masq1 = endpoints(&[("10.0.0.0/24", None)]);
        let masq2 = endpoints(&[("10.0.1.0/24", None)]);
        let mut map = OverlayMap::new(
            [(p1, g1.clone())],
            &[(g1.clone(), vpc(2), masq1), (g2, vpc(2), masq2)],
            &GwIps::default(),
        );
        let addr = "10.0.0.1".parse().unwrap();

        // the group of the peering and of the endpoints are the same
        assert_eq!(map.lookup_peering(p1), map.lookup_masq(vpc(2), addr, 80));
        assert!(leaderless(map.lookup_masq(vpc(2), addr, 80), &g1));

        // a single report updates both
        assert!(map.update(&led(&g1, 1, 1)));
        assert_eq!(map.lookup_peering(p1).unwrap().leader_rmac, Some(rmac(1)));
        assert_eq!(map.lookup_masq(vpc(2), addr, 80), map.lookup_peering(p1));

        // groups with masquerade endpoints only are kept
        assert!(map.update(&led(&gid("g2"), 2, 1)));
        let other = map.lookup_masq(vpc(2), "10.0.1.1".parse().unwrap(), 80);
        assert_eq!(other.unwrap().leader_rmac, Some(rmac(2)));
    }
}

mod collector {
    use super::{gid, ip, led, nid, peering, rmac};
    use crate::overlay::{GwIps, OverlayMap, OverlayState, PeeringId, collector};
    use crate::raft::{ClusterConfig, ClusterEvent, ControllerConfig, LeadAdv, Node};
    use crate::setup::FailoverConfig;
    use concurrency::sync::Arc;
    use std::collections::BTreeMap;
    use std::thread;
    use std::time::Duration;
    use tokio::sync::{mpsc, watch};

    /// The failover config of node 1, running group g1 alone, which serves `peerings`
    fn failover_config(peerings: &[PeeringId]) -> Arc<FailoverConfig> {
        let g1 = gid("g1");
        let node = Node::new(nid(1), ip(1));
        let mut controller = ControllerConfig::new(node, LeadAdv::new(ip(1), rmac(1)));
        let members = BTreeMap::from([(nid(1), ip(1))]);
        controller.add_cluster(g1.clone(), ClusterConfig { members });
        let peerings = peerings.iter().map(|&p| (p, g1.clone())).collect();
        Arc::new(FailoverConfig {
            controller: Some(controller),
            peerings,
            masq: vec![],
            gw_ips: GwIps::default(),
        })
    }

    /// Whether `peering` is led by node `i` in `map`
    fn led_by(map: &OverlayMap, peering: PeeringId, i: u8) -> bool {
        map.lookup_peering(peering)
            .is_some_and(|e| e.leader_rmac == Some(rmac(i)))
    }

    /// Wait until `f` holds. Nothing notifies us: we check every 10 ms.
    async fn wait(f: impl Fn() -> bool) {
        let wait = async {
            while !f() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn map_follows_events_and_configs() {
        let g1 = gid("g1");
        let (p1, p2, p3) = (peering(1, 2), peering(1, 3), peering(2, 3));
        let (configs, configs_in) = watch::channel(Arc::default());
        let (controller, controller_in) = watch::channel(None);
        let (events, received) = mpsc::unbounded_channel();
        let state = OverlayState::default();
        let (reports, map) = (state.reports(), state.map());
        let task = tokio::spawn(collector(configs_in, controller, received, state));

        // a leader before any config: it's reported, but no peering has it
        let report = led(&g1, 1, 3);
        events.send(ClusterEvent::Report(report.clone())).unwrap();
        wait(|| reports.load().get(&g1) == Some(&report)).await;
        assert!(map.load().lookup_peering(p1).is_none());

        // a config: the controller runs its groups, and its peerings get their group's leader
        let config = failover_config(&[p1, p2]);
        configs.send_replace(config.clone());
        wait(|| led_by(&map.load(), p1, 1) && led_by(&map.load(), p2, 1)).await;
        assert_eq!(
            controller_in.borrow().as_deref(),
            config.controller.as_ref()
        );

        // new peerings: those that remain keep the leader, the new ones get it
        configs.send_replace(failover_config(&[p1, p3]));
        wait(|| led_by(&map.load(), p3, 1)).await;
        assert!(led_by(&map.load(), p1, 1));
        assert!(map.load().lookup_peering(p2).is_none());

        // the group stops: its peerings have no leader, and it's no longer reported
        events.send(ClusterEvent::Stopped(g1.clone())).unwrap();
        wait(|| {
            map.load()
                .lookup_peering(p1)
                .is_some_and(|e| e.leader_rmac.is_none())
        })
        .await;
        assert!(reports.load().is_empty());

        // the collector ends with the events
        drop(events);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn threads_look_up_the_map_as_leaders_change() {
        let g1 = gid("g1");
        let p1 = peering(1, 2);
        let (_configs, configs_in) = watch::channel(failover_config(&[p1]));
        let (controller, _controller_in) = watch::channel(None);
        let (events, received) = mpsc::unbounded_channel();
        let state = OverlayState::default();
        let task = tokio::spawn(collector(configs_in, controller, received, state.clone()));
        let map = state.map();
        wait(|| map.load().lookup_peering(p1).is_some()).await;

        // each reader sees the leaders in the order they were reported, up to the last one
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let map = state.map();
                thread::spawn(move || {
                    let mut last = 0;
                    while last < 100 {
                        let entry = map.load().lookup_peering(p1).unwrap().clone();
                        let leader = entry.leader_rmac.map_or(0, |mac| mac.inner().0[5]);
                        assert!(leader >= last);
                        last = leader;
                    }
                })
            })
            .collect();
        for i in 1..=100 {
            events.send(ClusterEvent::Report(led(&g1, i, 1))).unwrap();
        }
        drop(events);
        task.await.unwrap();
        for reader in readers {
            reader.join().unwrap();
        }
    }
}
