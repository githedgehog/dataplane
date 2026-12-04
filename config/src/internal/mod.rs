// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Dataplane internal configuration model and builders.
//! The internal configuration model is the source of truth wrt to the gateway configuration.
//! Any configuration received externally (e.g. via gRPC) causes an internal configuration to be built and applied.
//! This module should contain all the tools to build a configuration in memory.

#![allow(unused)]

pub mod device;
pub mod interfaces;
pub mod routing;
pub mod status;

use derive_builder::Builder;

use super::ConfigResult;
use crate::external::GenId;
use crate::external::communities::PriorityCommunityTable;
use crate::external::gwgroup::GwGroupTable;
use crate::external::names::GatewayName;
use crate::internal::device::DeviceConfig;
use crate::internal::interfaces::interface::{InterfaceConfig, InterfaceConfigTable};
use crate::internal::routing::bfd::BfdPeer;
use crate::internal::routing::evpn::VtepConfig;
use crate::internal::routing::frr::Frr;
use crate::internal::routing::prefixlist::{PrefixList, PrefixListTable};
use crate::internal::routing::routemap::{RouteMap, RouteMapTable};
use crate::internal::routing::vrf::{VrfConfig, VrfConfigTable};

#[derive(Clone, Debug)]
/* Main internal GW configuration */
pub struct InternalConfig {
    gwname: GatewayName,
    dev_cfg: DeviceConfig,
    frr: Frr,
    vtep: Option<VtepConfig>,
    vrfs: VrfConfigTable,
    plist_table: PrefixListTable,
    rmap_table: RouteMapTable,
    bfd_peers: Vec<BfdPeer>,
    commtable: PriorityCommunityTable,
    gwgrouptable: GwGroupTable,
}

impl InternalConfig {
    #[must_use]
    pub fn new(gwname: &GatewayName, dev_cfg: DeviceConfig) -> Self {
        // Frr profile is not configurable for the time being
        let frr = Frr::new(routing::frr::FrrProfile::Datacenter, gwname.as_str());
        Self {
            gwname: gwname.clone(),
            dev_cfg,
            frr,
            vtep: None,
            vrfs: VrfConfigTable::new(),
            plist_table: PrefixListTable::new(),
            rmap_table: RouteMapTable::new(),
            bfd_peers: vec![],
            commtable: PriorityCommunityTable::new(),
            gwgrouptable: GwGroupTable::new(),
        }
    }
    pub fn set_vtep(&mut self, vtep: Option<VtepConfig>) {
        self.vtep = vtep;
    }
    pub fn set_gwgroups(&mut self, gwgroups: GwGroupTable) {
        self.gwgrouptable = gwgroups;
    }
    pub fn set_commtable(&mut self, commtable: PriorityCommunityTable) {
        self.commtable = commtable;
    }
    /// Add a VRF configuration to the internal config.
    ///
    /// # Errors
    ///
    /// Returns an error if the VRF has duplicate fields (name, table ID, or VNI).
    pub fn add_vrf_config(&mut self, vrf_cfg: VrfConfig) -> ConfigResult {
        self.vrfs.add_vrf_config(vrf_cfg)
    }
    pub fn add_prefix_list(&mut self, plist: PrefixList) {
        self.plist_table.add_prefix_list(plist);
    }
    pub fn add_prefix_lists(&mut self, plists: impl IntoIterator<Item = PrefixList>) {
        self.plist_table.add_prefix_lists(plists);
    }
    pub fn add_route_map(&mut self, rmap: RouteMap) {
        self.rmap_table.add_route_map(rmap);
    }
    pub fn add_bfd_peer(&mut self, bfdpeer: BfdPeer) {
        self.bfd_peers.push(bfdpeer);
    }

    #[must_use]
    pub fn gwname(&self) -> &GatewayName {
        &self.gwname
    }
    #[must_use]
    pub fn frr(&self) -> &Frr {
        &self.frr
    }
    #[must_use]
    pub fn vtep(&self) -> Option<&VtepConfig> {
        self.vtep.as_ref()
    }
    #[must_use]
    pub fn vrfs(&self) -> &VrfConfigTable {
        &self.vrfs
    }
    #[must_use]
    pub fn plist_table(&self) -> &PrefixListTable {
        &self.plist_table
    }
    #[must_use]
    pub fn rmap_table(&self) -> &RouteMapTable {
        &self.rmap_table
    }
    #[must_use]
    pub fn bfd_peers(&self) -> &Vec<BfdPeer> {
        &self.bfd_peers
    }
    #[must_use]
    pub fn commtable(&self) -> &PriorityCommunityTable {
        &self.commtable
    }
    #[must_use]
    pub fn gwgroups(&self) -> &GwGroupTable {
        &self.gwgrouptable
    }
}
