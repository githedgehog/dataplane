// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Tests of the translation of the gateway config into the config of the failover services, from
//! the configs of gateway gw1: a member of groups g1 and g2, but not of g3

use super::build_config;
use crate::ids::{ClusterId, NodeId};
use crate::overlay::PeeringId;
use crate::raft::{ClusterConfig, LeadAdv, Node};
use config::external::communities::PriorityCommunityTable;
use config::external::gwgroup::{GwGroup, GwGroupMember, GwGroupTable};
use config::external::names::{GatewayName, GroupName};
use config::external::overlay::Overlay;
use config::external::overlay::vpc::{Vpc, VpcTable};
use config::external::overlay::vpcpeering::{VpcExpose, VpcManifest, VpcPeering, VpcPeeringTable};
use config::external::underlay::Underlay;
use config::internal::interfaces::interface::{IfVtepConfig, InterfaceConfig, InterfaceType};
use config::internal::routing::vrf::VrfConfig;
use config::{ExternalConfig, ValidatedGwConfig};
use lpm::prefix::Prefix;
use net::eth::mac::{Mac, SourceMac};
use net::ip::UnicastIpAddr;
use net::packet::VpcDiscriminant;
use net::vxlan::Vni;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

fn nid(name: &str) -> NodeId {
    NodeId::from(&GatewayName::new(name).unwrap())
}

fn cid(name: &str) -> ClusterId {
    ClusterId::from(&GroupName::new(name).unwrap())
}

/// The peering of the VPCs with VNIs `a` and `b`
fn peering(a: u32, b: u32) -> PeeringId {
    let vpc = |vni| VpcDiscriminant::from_vni(Vni::new_checked(vni).unwrap());
    PeeringId::from_pair(vpc(a), vpc(b))
}

/// The MAC of our VTEP, whose address is that of host 1
const VTEP_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 1];

/// The address of host `host`
fn ip(host: u8) -> UnicastIpAddr {
    UnicastIpAddr::try_from(IpAddr::V4(Ipv4Addr::new(10, 0, 0, host))).unwrap()
}

/// The underlay, with our VTEP if `vtep`
fn underlay(vtep: bool) -> Underlay {
    let mut vrf = VrfConfig::new("default", None, true);
    if vtep {
        let vtep = InterfaceType::Vtep(IfVtepConfig {
            mac: Some(Mac(VTEP_MAC)),
            vni: None,
            ttl: None,
            local: Ipv4Addr::new(10, 0, 0, 1),
        });
        vrf.add_interface_config(InterfaceConfig::new(
            "vtep".try_into().unwrap(),
            vtep,
            false,
        ));
    }
    Underlay { vrf, vtep: None }
}

/// The group `name` with `members`, as (name, host) pairs
fn group(name: &str, members: &[(&str, u8)]) -> GwGroup {
    let mut group = GwGroup::new(GroupName::new(name).unwrap());
    for (i, &(member, host)) in members.iter().enumerate() {
        let id = GatewayName::new(member).unwrap();
        let priority = u32::try_from(i).unwrap();
        group
            .add_member(GwGroupMember::new(id, priority, ip(host)))
            .unwrap();
    }
    group
}

/// Groups g1 and g2 have gw1 (us) as a member, g3 doesn't
fn groups() -> GwGroupTable {
    let mut groups = GwGroupTable::new();
    groups
        .add_group(group("g1", &[("gw1", 1), ("gw2", 2)]))
        .unwrap();
    groups
        .add_group(group("g2", &[("gw1", 1), ("gw3", 3)]))
        .unwrap();
    groups
        .add_group(group("g3", &[("gw2", 2), ("gw3", 3)]))
        .unwrap();
    groups
}

/// A community per rank of a member in a group
fn communities() -> PriorityCommunityTable {
    let mut communities = PriorityCommunityTable::new();
    communities.insert(0, "65000:800").unwrap();
    communities.insert(1, "65000:801").unwrap();
    communities
}

/// The name of the VPC with VNI `vni`
fn vpc(vni: u32) -> String {
    format!("VPC-{vni}")
}

/// The side of a peering of the VPC with VNI `vni`, exposing a prefix of its own
fn manifest(vni: u32) -> VpcManifest {
    let mut manifest = VpcManifest::new(&vpc(vni));
    let prefix = format!("10.{}.{}.0/24", vni / 256, vni % 256);
    let prefix = prefix.parse::<Prefix>().unwrap();
    manifest.add_expose(VpcExpose::empty().ip(prefix.into()));
    manifest
}

/// The overlay with `peerings`, as (VNI, VNI, group): a VPC per VNI, peered as given
fn overlay(peerings: &[(u32, u32, &str)]) -> Overlay {
    let vnis: BTreeSet<u32> = peerings.iter().flat_map(|&(a, b, _)| [a, b]).collect();
    let mut vpcs = VpcTable::new();
    for vni in vnis {
        let id = format!("V{vni:04}");
        vpcs.add(Vpc::new(&vpc(vni), &id, vni).unwrap()).unwrap();
    }
    let mut table = VpcPeeringTable::new();
    for &(a, b, group) in peerings {
        let name = format!("{}--{}", vpc(a), vpc(b));
        let group = GroupName::new(group).unwrap();
        let peering = VpcPeering::new(&name, manifest(a), manifest(b), group);
        table.add(peering).unwrap();
    }
    Overlay::new(vpcs, table)
}

/// The validated config of gw1, with our VTEP if `vtep`, and `peerings` as (VNI, VNI, group).
/// A config with peerings needs a VTEP to be valid.
fn gateway_config(vtep: bool, peerings: &[(u32, u32, &str)]) -> ValidatedGwConfig {
    let mut config = ExternalConfig::new("gw1");
    config.genid = 1;
    config.underlay = underlay(vtep);
    config.overlay = overlay(peerings);
    config.gwgroups = groups();
    config.communities = communities();
    config.validate().unwrap()
}

#[test]
fn a_cluster_per_group_we_are_a_member_of() {
    let config = gateway_config(true, &[]);
    let controller = build_config(config.external()).controller.unwrap();

    assert_eq!(controller.local, Node::new(nid("gw1"), ip(1)));
    let rmac = SourceMac::new(Mac(VTEP_MAC)).unwrap();
    assert_eq!(controller.advertised, LeadAdv::new(ip(1), rmac));

    let members = |members: &[(&str, u8)]| ClusterConfig {
        members: members
            .iter()
            .map(|&(m, host)| (nid(m), ip(host)))
            .collect(),
    };
    let expected = BTreeMap::from([
        (cid("g1"), members(&[("gw1", 1), ("gw2", 2)])),
        (cid("g2"), members(&[("gw1", 1), ("gw3", 3)])),
    ]);
    assert_eq!(controller.clusters, expected);
}

#[test]
fn without_a_vtep_there_is_no_election() {
    let config = gateway_config(false, &[]);
    assert_eq!(build_config(config.external()).controller, None);
}

#[test]
fn peerings_map_to_the_group_serving_them() {
    let config = gateway_config(true, &[(100, 200, "g1"), (100, 300, "g3")]);
    let peerings: BTreeSet<_> = build_config(config.external())
        .peerings
        .into_iter()
        .collect();
    // including those of groups we are not a member of, which never have a leader
    let expected = BTreeSet::from([
        (peering(100, 200), cid("g1")),
        (peering(100, 300), cid("g3")),
    ]);
    assert_eq!(peerings, expected);
}
