// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The overlay map.
//!
//! The overlay map is the data structure used to determine which gateway group a packet belongs
//! to, and the data of the gateway that currently leads the group. It has two indexes:
//!   1) the peering map, which maps a [`PeeringId`] to a group, to be used when the destination
//!      vpc of a packet is known.
//!   2) the masquerade endpoints, which map an ip address and port to a group. This may be used
//!      for the packets whose destination vpc cannot be determined without flow state, as occurs
//!      for masqueraded flows.
//!
//! Both indexes point to (index) a vector of groups that gets updated with the leadership data
//! reported by the raft controller, as sketched below. The overlay map also includes the set of
//! ip addresses of the gateways for the local gateway to know whether a received overlay packet
//! was encapsulated by an edge (switch) or another gateway.
//!
//! ```text
//!                    OVERLAY MAP
//!                                              groups
//!                                             +-------+
//!                                             |     <-+- leader data, updated from the
//!                                             +-------+  reports of the raft controller
//!  packet      +----------------------+ index |       |
//!   ----+----->| peering map          +--+    +-------+
//!       |      +----------------------+  +--->|       |
//!       |                                     +-------+
//!       |      +----------------------+  +--->|       |
//!       +----->| masquerade endpoints +--+    +-------+
//!              +----------------------+ index |       |
//!                                             +-------+
//!              +---------+
//!              | gw ips  |
//!              +---------+
//! ```

use crate::ids::{ClusterId, NodeId};
use crate::overlay::PeeringId;
use crate::overlay::masq::MasqEndpoints;
use crate::overlay::peermap::PeeringIdMap;
use crate::raft::ClusterReport;
use concurrency::sync::Arc;
use lpm::prefix::PrefixPortsSet;
use net::eth::mac::SourceMac;
use net::ip::UnicastIpAddr;
use net::packet::VpcDiscriminant;
use openraft::ServerState;
use std::collections::BTreeMap;
use std::net::IpAddr;

/// An entry in the overlay map indicating properties of the leader in a cluster
/// The vtep ip and rmac of the leader are advertised by the node in the heartbeats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayMapEntry {
    pub group: ClusterId,
    pub we_lead: bool,
    pub leader_vtep_ip: Option<UnicastIpAddr>,
    pub leader_rmac: Option<SourceMac>,
}

impl OverlayMapEntry {
    #[must_use]
    pub(crate) fn new(group: ClusterId) -> Self {
        Self {
            group,
            we_lead: false,
            leader_vtep_ip: None,
            leader_rmac: None,
        }
    }

    /// Update the leader data from a `report`, telling if it changed
    pub(crate) fn update(&mut self, report: &ClusterReport) -> bool {
        let we_lead = report.role == ServerState::Leader;
        if self.we_lead == we_lead
            && self.leader_vtep_ip == report.leader_vtep_ip
            && self.leader_rmac == report.leader_rmac
        {
            false
        } else {
            self.we_lead = we_lead;
            self.leader_vtep_ip = report.leader_vtep_ip;
            self.leader_rmac = report.leader_rmac;
            true
        }
    }

    /// Get current leader ip and rmac
    #[must_use]
    #[allow(dead_code)]
    pub(crate) fn get_leader_data(&self) -> Option<(UnicastIpAddr, SourceMac)> {
        self.leader_vtep_ip.zip(self.leader_rmac)
    }
}

/// Our (vtep) ip address, and those of the other gateways with their names
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GwIps {
    pub(crate) our_ip: Option<UnicastIpAddr>, // None without a vtep
    others: BTreeMap<IpAddr, NodeId>,
}

impl GwIps {
    #[must_use]
    pub fn new(
        our_ip: Option<UnicastIpAddr>,
        others: impl IntoIterator<Item = (IpAddr, NodeId)>,
    ) -> Self {
        Self {
            our_ip,
            others: others.into_iter().collect(),
        }
    }

    /// The gateway that uses `address`, if any
    #[inline]
    #[must_use]
    pub(crate) fn lookup(&self, address: IpAddr) -> Option<&NodeId> {
        self.others.get(&address)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&IpAddr, &NodeId)> {
        self.others.iter()
    }
}

/// The main data structure used to map traffic to groups and their leaders. The indexes (peerings and
/// masquerade endpoints) give the position of the group in `groups`, which gets updated with the
/// gateway currently leading each group. The indexes change only with the config.
/// This layout may later allow implementing the indexes with match action and dpdk acls.
#[derive(Clone, Default)]
pub struct OverlayMap {
    pub(crate) peerings: Arc<PeeringIdMap>,  // lookup by peeringid
    pub(crate) masq: Arc<MasqEndpoints>,     // lookup by (src vpc,addr,port)
    pub(crate) groups: Vec<OverlayMapEntry>, // group entry and leader data
    pub(crate) gw_ips: Arc<GwIps>,           // the ips of other gateways we know about
}

impl OverlayMap {
    /// A map of `peerings` and `masq` endpoints to their groups, none of which has reported yet
    #[must_use]
    pub fn new(
        peerings: impl IntoIterator<Item = (PeeringId, ClusterId)>,
        masq: &[(ClusterId, VpcDiscriminant, PrefixPortsSet)],
        gw_ips: &GwIps,
    ) -> Self {
        let mut groups: Vec<OverlayMapEntry> = Vec::new();
        let mut index = |group: ClusterId| {
            groups
                .iter()
                .position(|g| g.group == group)
                .unwrap_or_else(|| {
                    groups.push(OverlayMapEntry::new(group));
                    groups.len() - 1
                })
        };

        // all peerings
        let peerings = peerings
            .into_iter()
            .map(|(peering, group)| (peering, index(group)))
            .collect();

        // masquerading blocks
        let mut endpoints = MasqEndpoints::default();
        for (group, src_vpcd, e) in masq {
            endpoints.insert(*src_vpcd, e, index(group.clone()));
        }

        Self {
            peerings: Arc::new(peerings),
            masq: Arc::new(endpoints),
            groups,
            gw_ips: Arc::new(gw_ips.clone()),
        }
    }

    /// Lookup a map entry for a group from the given `PeeringId`
    #[inline]
    #[must_use]
    pub fn lookup_peering(&self, peering: PeeringId) -> Option<&OverlayMapEntry> {
        self.groups.get(self.peerings.lookup(peering)?)
    }

    /// Lookup a map entry for a group given a (masquerade) `address` and `port` (or icmp id), for
    /// traffic from `src_vpcd`
    #[inline]
    #[must_use]
    pub fn lookup_masq(
        &self,
        src_vpcd: VpcDiscriminant,
        address: IpAddr,
        port: u16,
    ) -> Option<&OverlayMapEntry> {
        self.groups.get(self.masq.lookup(src_vpcd, address, port)?)
    }

    /// Lookup an address and tell if it belongs to any of the gateways we know about from
    /// the gateway groups that we participate in. This method tells us if an overlay packet
    /// came encapsulated from a gateway or not, by using the src ip of the outer header.
    #[inline]
    #[must_use]
    pub fn lookup_origin(&self, address: IpAddr) -> Option<&NodeId> {
        self.gw_ips.lookup(address)
    }

    /// Our (vtep) ip address, if we have a vtep
    #[inline]
    #[must_use]
    pub fn our_ip(&self) -> Option<UnicastIpAddr> {
        self.gw_ips.our_ip
    }

    /// Update the leader data of a group from a `report`
    pub fn update(&mut self, report: &ClusterReport) -> bool {
        self.groups
            .iter_mut()
            .find(|entry| entry.group == report.clusterid)
            .is_some_and(|e| e.update(report))
    }
}
