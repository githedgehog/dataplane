// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Functions to build failover/scale-out configurations from a validated configuration.
//! These functions are used by the management to update the failover config when
//! a new configuration is received. This includes the config for the raft controller
//! (one cluster per gateway group), the addresses and ports used for masquerading, the
//! list of all peerings and their mappings and the set of gateway vtep ips.

use crate::ids::{ClusterId, NodeId};
use crate::overlay::{GwIps, PeeringId};
use crate::raft::{ClusterConfig, ControllerConfig, LeadAdv, Node};

use config::external::ValidatedExternalConfig;
use config::external::gwgroup::GwGroup;
use config::external::names::{GatewayName, GroupName};
use lpm::prefix::PrefixPortsSet;
use net::packet::VpcDiscriminant;

#[cfg(test)]
mod tests;

/// The configuration for the overlay coordination built from the gateway config.
/// This includes the config for the raft controller and the peering map.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FailoverConfig {
    pub controller: Option<ControllerConfig>, // config for the raft controller
    pub peerings: Vec<(PeeringId, ClusterId)>, // peering/overlay mapping to groups (clusters)
    // masquerade endpoints of each group, per source vpc
    pub masq: Vec<(ClusterId, VpcDiscriminant, PrefixPortsSet)>,
    pub gw_ips: GwIps, // set of known ip addresses used by other gateways
}

impl From<&GatewayName> for NodeId {
    fn from(id: &GatewayName) -> Self {
        Self(id.as_str().into())
    }
}

impl From<&GroupName> for ClusterId {
    fn from(id: &GroupName) -> Self {
        Self(id.as_str().into())
    }
}

// build a cluster config from a gateway group
fn build_gw_group_cluster_config(group: &GwGroup) -> (ClusterId, ClusterConfig) {
    let id = ClusterId::from(group.name());
    let members = group
        .iter()
        .map(|member| (NodeId::from(&member.name), member.ipaddress))
        .collect();

    (id, ClusterConfig { members })
}

/// The config of the controller: a cluster per gateway group we are a member of. None without
/// a VTEP, since we can't take part in the election without one.
fn build_raft_controller_config(external: &ValidatedExternalConfig) -> Option<ControllerConfig> {
    let gwname = external.gwname();
    let vtep = external.underlay().vtep.as_ref()?;
    let node = Node::new(NodeId::from(gwname), vtep.address);
    let mut config = ControllerConfig::new(node, LeadAdv::new(vtep.address, vtep.mac));

    // the groups we are a member of
    let groups = external
        .gwgroups()
        .iter()
        .filter(|group| group.get_member_by_name(gwname).is_some());

    for group in groups {
        let (id, cluster) = build_gw_group_cluster_config(group);
        config.add_cluster(id, cluster);
    }
    Some(config)
}

/// Build list of peeringId mappings to the cluster id of the corresponding gateway group.
fn build_peering_config(external: &ValidatedExternalConfig) -> Vec<(PeeringId, ClusterId)> {
    let mut peerings = Vec::new();
    for vpc in external.overlay().vpc_table().values() {
        let local = VpcDiscriminant::from_vni(vpc.vni());
        for peering in vpc.peerings() {
            let remote = VpcDiscriminant::from_vni(peering.remote_vni());
            let group = ClusterId::from(peering.gwgroup());
            peerings.push((PeeringId::from_pair(local, remote), group));
        }
    }
    peerings
}

/// Build collection of addresses/ports used for masquerading in each peering to map them
/// to gateway group. The masquerade endpoints depend on the vpcs that peer with them.
/// Here we iterate over all vpcs using the local side of each peering. In case of masquerade,
/// the remote vni tells us which vpcs will "see" those addresses.
fn build_masq_config(
    external: &ValidatedExternalConfig,
) -> Vec<(ClusterId, VpcDiscriminant, PrefixPortsSet)> {
    // collect all of the nat ranges used by all masqueraded exposes across all peerings
    let mut masq = Vec::new();
    for peering in external.overlay().vpc_table().peerings() {
        let local = peering.local();
        let pfx_set: PrefixPortsSet = local
            .masquerade_exposes_44()
            .chain(local.masquerade_exposes_66())
            .filter_map(|expose| expose.nat())
            .flat_map(|nat| nat.as_range.iter().copied())
            .collect();

        // add entry if the prefix set is not empty
        if !pfx_set.is_empty() {
            let src_vpcd = VpcDiscriminant::from_vni(peering.remote_vni());
            masq.push((ClusterId::from(peering.gwgroup()), src_vpcd, pfx_set));
        }
    }
    masq
}

/// Collect the ip addresses used by the gateways that are members in the groups we participate.
/// These are the (vtep) ip addresses from which we may get tunneled packets. Along with our own
/// (vtep) ip, needed to tunnel packets to other gateways, if we have a VTEP.
fn build_gw_ip_set(external: &ValidatedExternalConfig) -> GwIps {
    let our_ip = external.underlay().vtep.as_ref().map(|vtep| vtep.address);
    let gwname = external.gwname();
    let others = external
        .gwgroups()
        .iter()
        .flat_map(GwGroup::iter)
        .filter(|member| &member.name != gwname)
        .map(|member| (member.ipaddress.inner(), NodeId::from(&member.name)));
    GwIps::new(our_ip, others)
}

/// Build the config of the failover services from a gateway config
#[must_use]
pub fn build_config(external: &ValidatedExternalConfig) -> FailoverConfig {
    FailoverConfig {
        controller: build_raft_controller_config(external),
        peerings: build_peering_config(external),
        masq: build_masq_config(external),
        gw_ips: build_gw_ip_set(external),
    }
}
