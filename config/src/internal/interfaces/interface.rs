// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Dataplane configuration model: interfaces

use net::eth::ethtype::EthType;
use net::eth::mac::{Mac, SourceMac};
use net::interface::Mtu;
use net::vlan::Vid;
use net::vxlan::Vni;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use crate::ConfigResult;
use crate::internal::routing::ospf::OspfInterface;
use net::interface::{InterfaceAddress, InterfaceName};

#[derive(Clone, Debug, PartialEq)]
pub struct IfVlanConfig {
    pub vlan_id: Vid,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IfVtepConfig {
    pub mac: Option<Mac>,
    pub vni: Option<Vni>,
    pub ttl: Option<u8>,
    pub local: Ipv4Addr,
}

#[derive(Clone, Debug, PartialEq)]
pub enum InterfaceType {
    Loopback,
    Ethernet,
    Vlan(IfVlanConfig),
    Vtep(IfVtepConfig),
}

#[derive(Clone, Debug, PartialEq)]
/// A network interface configuration. An interface can be user-specified or internal. This config object
/// includes data to create the interface in the kernel and configure it for routing (e.g. FRR)
pub struct InterfaceConfig {
    pub name: InterfaceName, /* key */
    pub iftype: InterfaceType,
    pub description: Option<String>,
    pub vrf: Option<String>,
    pub addresses: Vec<InterfaceAddress>,
    pub mtu: Option<Mtu>,
    pub internal: bool, /* true if automatically created */
    pub ospf: Option<OspfInterface>,
    pub pci: Option<net::pci::PciEbdf>,
}

#[derive(Clone, Debug, Default)]
/// An interface configuration table
pub struct InterfaceConfigTable(BTreeMap<String, InterfaceConfig>);

impl InterfaceConfig {
    #[must_use]
    pub fn new(name: InterfaceName, iftype: InterfaceType, internal: bool) -> Self {
        Self {
            name,
            iftype,
            description: None,
            vrf: None,
            addresses: Vec::new(),
            mtu: None,
            internal,
            ospf: None,
            pci: None,
        }
    }
    #[must_use]
    pub fn set_description(mut self, description: &str) -> Self {
        self.description = Some(description.to_owned());
        self
    }
    #[must_use]
    pub fn set_mtu(mut self, mtu: Mtu) -> Self {
        self.mtu = Some(mtu);
        self
    }
    #[must_use]
    pub fn add_address(mut self, ifaddr: InterfaceAddress) -> Self {
        if !self.addresses.contains(&ifaddr) {
            self.addresses.push(ifaddr);
        }
        self
    }
    #[must_use]
    pub fn set_vrf(mut self, vrfname: &str) -> Self {
        self.vrf = Some(vrfname.to_owned());
        self
    }
    #[must_use]
    pub fn set_ospf(mut self, ospf: OspfInterface) -> Self {
        self.ospf = Some(ospf);
        self
    }
    #[must_use]
    pub fn set_pci(mut self, pci: net::pci::PciEbdf) -> Self {
        self.pci = Some(pci);
        self
    }
    #[must_use]
    pub fn is_vtep(&self) -> bool {
        matches!(self.iftype, InterfaceType::Vtep(_))
    }
    #[must_use]
    pub fn is_eth(&self) -> bool {
        self.iftype == InterfaceType::Ethernet
    }

    /// Validate the interface configuration.
    ///
    /// # Errors
    ///
    /// None at the moment. This is left as a placeholder
    /// for future checks
    pub fn validate(&self) -> ConfigResult {
        Ok(())
    }

    /// Whether any IPv4 address is configured on this interface.
    #[must_use]
    pub fn has_ipv4_address(&self) -> bool {
        self.addresses.iter().any(|a| a.address().is_ipv4())
    }
}

impl InterfaceConfigTable {
    #[must_use]
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }
    pub fn add_interface_config(&mut self, cfg: InterfaceConfig) {
        self.0.insert(cfg.name.as_ref().to_string(), cfg);
    }
    /// Look up an interface by name, or `None` if the table holds no such
    /// interface.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&InterfaceConfig> {
        self.0.get(name)
    }
    pub fn values(&self) -> impl Iterator<Item = &InterfaceConfig> {
        self.0.values()
    }
}
