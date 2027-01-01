// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Dataplane External/API configuration model. This model is the model assumed by the RPC.

pub mod communities;
pub mod gwgroup;
pub mod names;
pub mod overlay;
pub mod synproxy;
pub mod underlay;

use crate::ValidatedGwConfig;
use crate::external::overlay::vpc::ValidatedPeering;
use crate::internal::device::DeviceConfig;
use crate::internal::routing::evpn::VtepConfig;
use crate::{ConfigError, ConfigResult};
use communities::PriorityCommunityTable;
use derive_builder::Builder;
use gwgroup::GwGroupTable;
use names::GatewayName;
use overlay::{Overlay, ValidatedOverlay};
use std::num::NonZero;
use synproxy::SynProxyConfig;
use tracing::debug;
use underlay::Underlay;

/// Alias for a config generation number
pub type GenId = i64;

/// The configuration object as seen by the gRPC server
#[derive(Builder, Clone, Debug)]
pub struct ExternalConfig {
    pub gwname: String,                      /* name of gateway */
    pub genid: GenId,                        /* configuration generation id (version) */
    pub device: DeviceConfig,                /* goes as-is into the internal config */
    pub underlay: Underlay,                  /* goes as-is into the internal config */
    pub overlay: Overlay, /* VPCs and peerings -- get highly developed in internal config */
    pub gwgroups: GwGroupTable, /* gateway group table */
    pub communities: PriorityCommunityTable, /* priority-to-community table */
    #[builder(default)]
    pub flow_table_capacity: Option<NonZero<usize>>, /* optional hard cap of flow table */
    #[builder(default)]
    pub syn_proxy: SynProxyConfig, /* SYN proxy settings, from the gateway's annotations */
}
impl ExternalConfig {
    pub const BLANK_GENID: GenId = 0;

    #[allow(clippy::new_without_default)]
    #[must_use]
    pub fn new(gwname: &str) -> Self {
        Self {
            gwname: gwname.to_owned(),
            genid: Self::BLANK_GENID,
            device: DeviceConfig::new(),
            underlay: Underlay::default(),
            overlay: Overlay::default(),
            gwgroups: GwGroupTable::new(),
            communities: PriorityCommunityTable::new(),
            flow_table_capacity: None,
            syn_proxy: SynProxyConfig::default(),
        }
    }

    fn validate_gw_groups(&mut self, vtep: Option<&VtepConfig>) -> ConfigResult {
        // sort the groups
        self.gwgroups.sort();

        // check that for each group position, a community exists
        for group in self.gwgroups.iter() {
            for member in group.iter() {
                let rank = group
                    .get_member_pos(&member.name)
                    .unwrap_or_else(|| unreachable!());

                self.communities
                    .get_community(rank)
                    .ok_or(ConfigError::NoCommunityAvailable(rank))?;

                // check that the ip that appears in the gateway group matches our vtep ip
                if member.name.as_str() == self.gwname
                    && let Some(vtep) = vtep
                    && vtep.address != member.ipaddress
                {
                    return Err(ConfigError::InconsistentMemberAddress(
                        member.ipaddress,
                        vtep.address,
                    ));
                }
            }
        }
        Ok(())
    }

    /// Refuse a peering *this* gateway would have to render and cannot.
    ///
    /// The routing configuration built from a peering is IPv4-only: its prefix lists and
    /// route-maps are `IpVer::V4` throughout and nothing in the builder has a v6
    /// counterpart. `build_internal_config` will error out at apply time, after the
    /// config was accepted. Anything accepted here has to apply cleanly, so the refusal
    /// belongs here where the validator can call it and reject early.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Unsupported`] if a peering this gateway renders carries
    /// IPv6 prefixes.
    fn check_rendered_peerings_are_ipv4(
        gwname: &GatewayName,
        overlay: &ValidatedOverlay,
        underlay: &Underlay,
        gwgroups: &GwGroupTable,
        communities: &PriorityCommunityTable,
    ) -> ConfigResult {
        if underlay.vrf.bgp.is_none() {
            // No underlay BGP means no overlay routing configuration is built at all.
            return Ok(());
        }
        let renders = |peering: &ValidatedPeering| {
            gwgroups
                .get_group_member_rank(peering.gwgroup(), gwname)
                .is_some_and(|rank| communities.get_community(rank).is_some())
        };
        if overlay
            .vpc_table()
            .peerings()
            .filter(|peering| renders(peering))
            .all(ValidatedPeering::is_v4)
        {
            return Ok(());
        }
        Err(ConfigError::Unsupported(
            "IPv6 prefixes in a vpc peering: the routing configuration built from a peering is \
             IPv4-only, so such a peering cannot be rendered",
        ))
    }

    /// Validate the external configuration.
    /// This method consumes `ExternalConfig` and outputs a `ValidatedGwConfig` on success.
    ///
    /// # Errors
    ///
    /// Returns a [`ConfigError`] if validation fails.
    pub fn validate(mut self) -> Result<ValidatedGwConfig, ConfigError> {
        debug!("Validating external config with genid {} ..", self.genid);
        let gwname = GatewayName::new(&self.gwname)?;
        self.device.validate()?;
        let underlay = self.underlay.validate()?;
        self.validate_gw_groups(underlay.vtep.as_ref())?;
        let overlay = self.overlay.validate()?;
        Self::check_rendered_peerings_are_ipv4(
            &gwname,
            &overlay,
            &underlay,
            &self.gwgroups,
            &self.communities,
        )?;

        // if there are vpcs configured, there MUST be a vtep configured
        if !overlay.vpc_table().is_empty() && underlay.vtep.is_none() {
            return Err(ConfigError::MissingParameter(
                "Vtep interface configuration",
            ));
        }
        let validated_external = ValidatedExternalConfig {
            gwname,
            genid: self.genid,
            device: self.device,
            underlay,
            overlay,
            gwgroups: self.gwgroups,
            communities: self.communities,
            flow_table_capacity: self.flow_table_capacity,
            syn_proxy: self.syn_proxy,
        };
        debug!("Community table:\n{}", validated_external.communities());
        debug!("Gateway-groups are:\n{}", validated_external.gwgroups);
        Ok(ValidatedGwConfig::new(validated_external))
    }
}

#[derive(Debug)]
pub struct ValidatedExternalConfig {
    gwname: GatewayName,                         /* name of gateway */
    genid: GenId,                                /* configuration generation id (version) */
    device: DeviceConfig,                        /* goes as-is into the internal config */
    underlay: Underlay,                          /* goes as-is into the internal config */
    overlay: ValidatedOverlay, /* VPCs and peerings -- get highly developed in internal config */
    gwgroups: GwGroupTable,    /* gateway group table */
    communities: PriorityCommunityTable, /* priority-to-community table */
    flow_table_capacity: Option<NonZero<usize>>, /* optional hard cap of flow table */
    syn_proxy: SynProxyConfig, /* SYN proxy settings */
}

impl ValidatedExternalConfig {
    #[must_use]
    pub(crate) fn blank(gwname: GatewayName) -> Self {
        Self {
            gwname,
            genid: ExternalConfig::BLANK_GENID,
            device: DeviceConfig::new(),
            underlay: Underlay::default(),
            overlay: ValidatedOverlay::default(),
            gwgroups: GwGroupTable::new(),
            communities: PriorityCommunityTable::new(),
            flow_table_capacity: None,
            syn_proxy: SynProxyConfig::default(),
        }
    }

    #[must_use]
    pub fn gwname(&self) -> &GatewayName {
        &self.gwname
    }

    #[must_use]
    pub fn genid(&self) -> GenId {
        self.genid
    }

    #[must_use]
    pub fn device(&self) -> &DeviceConfig {
        &self.device
    }

    #[must_use]
    pub fn underlay(&self) -> &Underlay {
        &self.underlay
    }

    #[must_use]
    pub fn overlay(&self) -> &ValidatedOverlay {
        &self.overlay
    }

    #[must_use]
    pub fn gwgroups(&self) -> &GwGroupTable {
        &self.gwgroups
    }

    #[must_use]
    pub fn communities(&self) -> &PriorityCommunityTable {
        &self.communities
    }

    #[must_use]
    pub fn flow_table_capacity(&self) -> Option<&NonZero<usize>> {
        self.flow_table_capacity.as_ref()
    }

    #[must_use]
    pub fn syn_proxy(&self) -> &SynProxyConfig {
        &self.syn_proxy
    }
}

#[cfg(test)]
mod tests {
    use super::ExternalConfig;
    use super::gwgroup::{GwGroup, GwGroupMember};
    use super::names::{GatewayName, GroupName};
    use crate::ConfigError;
    use crate::internal::interfaces::interface::{IfVtepConfig, InterfaceConfig, InterfaceType};
    use net::eth::mac::Mac;
    use net::ip::UnicastIpAddr;
    use std::net::Ipv4Addr;
    use std::str::FromStr;

    /// The config of gw1, with VTEP address 10.0.0.1, in a group with gw2, where gw1 has `address`
    fn config(address: &str) -> ExternalConfig {
        let mut config = ExternalConfig::new("gw1");
        let vtep = InterfaceType::Vtep(IfVtepConfig {
            mac: Some(Mac([0x02, 0, 0, 0, 0, 1])),
            vni: None,
            ttl: None,
            local: Ipv4Addr::new(10, 0, 0, 1),
        });
        config
            .underlay
            .vrf
            .add_interface_config(InterfaceConfig::new(
                "vtep".try_into().unwrap(),
                vtep,
                false,
            ));

        let mut group = GwGroup::new(GroupName::new("g1").unwrap());
        for (i, (name, address)) in [("gw1", address), ("gw2", "10.0.0.2")]
            .into_iter()
            .enumerate()
        {
            let member = GatewayName::new(name).unwrap();
            let address = UnicastIpAddr::from_str(address).unwrap();
            let priority = u32::try_from(i).unwrap();
            group
                .add_member(GwGroupMember::new(member, priority, address))
                .unwrap();
        }
        config.gwgroups.add_group(group).unwrap();
        config.communities.insert(0, "65000:800").unwrap();
        config.communities.insert(1, "65000:801").unwrap();
        config
    }

    #[test]
    fn our_group_address_must_be_our_vtep_address() {
        config("10.0.0.1").validate().unwrap();

        let err = config("10.0.0.3").validate().unwrap_err();
        assert!(
            matches!(err, ConfigError::InconsistentMemberAddress(a, v)
                if a.to_string() == "10.0.0.3" && v.to_string() == "10.0.0.1"),
            "{err}"
        );
    }
}
