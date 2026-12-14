// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Network interface model

use crate::rib::vrf::VrfId;
use net::eth::mac::SourceMac;
use net::interface::address::IfAddr;
use net::interface::{InterfaceIndex, InterfaceName, Mtu};
use net::vlan::Vid;

use std::collections::HashSet;

#[cfg(test)]
use net::ip::UnicastIpAddr;

#[allow(unused)]
use tracing::{debug, error, info, warn};

#[derive(Clone, Debug, PartialEq)]
/// Specific data for ethernet interfaces
pub struct IfDataEthernet {
    pub(crate) mac: SourceMac,
}
impl IfDataEthernet {
    #[must_use]
    pub fn new(mac: SourceMac) -> Self {
        Self { mac }
    }
}

#[derive(Clone, Debug, PartialEq)]
/// Specific data for vlan (sub)interfaces
pub struct IfDataDot1q {
    pub(crate) mac: SourceMac,
    pub(crate) vlanid: Vid,
}
impl IfDataDot1q {
    #[must_use]
    pub fn new(mac: SourceMac, vlanid: Vid) -> Self {
        Self { mac, vlanid }
    }
    #[allow(dead_code)]
    pub fn vid(&self) -> Vid {
        self.vlanid
    }
}

/// Trait that interfaces having a mac address should implement.
/// FIXME(fredi): consider removing this trait and letting interface
/// have Option<SourceMac>
trait HasMac {
    fn get_mac(&self) -> &SourceMac;
    fn set_mac(&mut self, mac: SourceMac);
    #[allow(clippy::unused_self)]
    fn has_mac(&self) -> bool {
        true
    }
}

impl HasMac for IfDataEthernet {
    fn get_mac(&self) -> &SourceMac {
        &self.mac
    }
    fn set_mac(&mut self, mac: SourceMac) {
        self.mac = mac;
    }
}
impl HasMac for IfDataDot1q {
    fn get_mac(&self) -> &SourceMac {
        &self.mac
    }
    fn set_mac(&mut self, mac: SourceMac) {
        self.mac = mac;
    }
}

/// Type that contains data specific to the type of interface
#[derive(Clone, Debug, PartialEq)]
pub enum IfType {
    Unknown,
    Ethernet(IfDataEthernet),
    Dot1q(IfDataDot1q),
    Loopback,
}
impl IfType {
    /// Tell if two interface types are the same, regardless of their macs
    #[must_use]
    pub(crate) fn eq_ignoring_mac(&self, other: &IfType) -> bool {
        match (self, other) {
            (IfType::Unknown, IfType::Unknown)
            | (IfType::Ethernet(_), IfType::Ethernet(_))
            | (IfType::Loopback, IfType::Loopback) => true,
            (IfType::Dot1q(a), IfType::Dot1q(b)) => a.vlanid == b.vlanid,
            _ => false,
        }
    }
    #[must_use]
    pub fn get_mac(&self) -> Option<SourceMac> {
        match self {
            IfType::Ethernet(inner) => Some(*inner.get_mac()),
            IfType::Dot1q(inner) => Some(*inner.get_mac()),
            _ => None,
        }
    }
    pub fn set_mac(&mut self, mac: SourceMac) {
        match self {
            IfType::Ethernet(inner) => inner.set_mac(mac),
            IfType::Dot1q(inner) => inner.set_mac(mac),
            _ => {}
        }
    }
    pub fn has_mac(&mut self) -> bool {
        match self {
            IfType::Ethernet(inner) => inner.has_mac(),
            IfType::Dot1q(inner) => inner.has_mac(),
            _ => false,
        }
    }
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum IfState {
    #[default]
    Unknown = 0,
    Down = 1,
    Up = 2,
}
impl From<bool> for IfState {
    fn from(value: bool) -> Self {
        if value { IfState::Up } else { IfState::Down }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Attachment {
    Vrf(VrfId),
    BridgeDomain,
}

#[derive(Clone, Debug, PartialEq)]
pub enum AttachConfig {
    Vrf(VrfId),
    BridgeDomain,
}

/// An object representing the configuration for an interface
///
/// Some of the fields are observed from the kernel: the mac (in the type) and the admin state.
/// The kernel reports changes to them with interface events. A configuration only uses them to
/// seed an interface when it is first added: applying them again would undo the changes reported
/// by any event received after the kernel was read to build the configuration. The mtu is not
/// reported by interface events, so the configuration owns it.
#[derive(Clone, Debug, PartialEq)]
pub struct RouterInterfaceConfig {
    pub ifindex: InterfaceIndex,     /* ifindex of kernel interface (key) */
    pub name: InterfaceName,         /* name of interface */
    pub description: Option<String>, /* description - informational */
    pub iftype: IfType,              /* type of interface, with its mac (observed) */
    pub admin_state: IfState,        /* admin state (observed) */
    pub attach_cfg: Option<AttachConfig>, /* attach config */
    pub mtu: Option<Mtu>,            /* mtu, if known */
}
impl RouterInterfaceConfig {
    /// Tell if two configs agree on the fields that the configuration owns, ignoring the ones
    /// observed from the kernel. See [`RouterInterfaceConfig`].
    #[must_use]
    pub(crate) fn eq_config_owned(&self, other: &Self) -> bool {
        // Destructure exhaustively, so that adding a field requires deciding who owns it.
        let Self {
            ifindex,
            name,
            description,
            iftype,
            attach_cfg,
            mtu,
            admin_state: _,
        } = self;
        *ifindex == other.ifindex
            && *name == other.name
            && *description == other.description
            && iftype.eq_ignoring_mac(&other.iftype)
            && *attach_cfg == other.attach_cfg
            && *mtu == other.mtu
    }

    #[must_use]
    pub fn new(name: InterfaceName, ifindex: InterfaceIndex) -> Self {
        Self {
            ifindex,
            name,
            description: None,
            iftype: IfType::Unknown,
            admin_state: IfState::Up,
            attach_cfg: None,
            mtu: None,
        }
    }
    pub fn set_name(&mut self, name: &InterfaceName) {
        self.name = name.clone();
    }
    pub fn set_description(&mut self, description: &str) {
        self.description = Some(description.to_string());
    }
    pub fn set_iftype(&mut self, iftype: IfType) {
        self.iftype = iftype;
    }
    pub fn set_admin_state(&mut self, state: IfState) {
        self.admin_state = state;
    }
    pub fn set_attach_cfg(&mut self, attach_cfg: Option<AttachConfig>) {
        self.attach_cfg = attach_cfg;
    }
    pub fn set_mtu(&mut self, mtu: Option<Mtu>) {
        self.mtu = mtu;
    }
}

#[derive(Debug, Clone, PartialEq)]
/// An object representing a network interface and its state
pub struct Interface {
    pub name: InterfaceName,
    pub description: Option<String>,
    pub ifindex: InterfaceIndex,
    pub iftype: IfType,
    pub admin_state: IfState,
    pub mtu: Option<Mtu>,
    /* -- state -- */
    pub oper_state: IfState,
    pub addresses: HashSet<IfAddr>,
    pub attachment: Option<Attachment>,
}

impl Interface {
    /// Create an [`Interface`] object from [`RouterInterfaceConfig`]
    #[must_use]
    pub(crate) fn new(config: &RouterInterfaceConfig) -> Self {
        Interface {
            name: config.name.clone(),
            ifindex: config.ifindex,
            description: config.description.clone(),
            iftype: config.iftype.clone(),
            admin_state: config.admin_state,
            mtu: config.mtu,
            oper_state: IfState::Unknown,
            addresses: HashSet::new(),
            attachment: None,
        }
    }

    /// Set the description of an [`Interface`]
    pub fn set_description<T: AsRef<str>>(&mut self, description: T) {
        self.description = Some(description.as_ref().to_string());
    }

    /// Set the operational state of an [`Interface`]
    pub(crate) fn set_oper_state(&mut self, state: IfState) {
        self.oper_state = state;
    }

    /// Set the administrative state of an [`Interface`]
    pub(crate) fn set_admin_state(&mut self, state: IfState) {
        self.admin_state = state;
    }

    /// Detach an [`Interface`], unconditionally
    pub(crate) fn detach(&mut self) {
        if let Some(attachment) = self.attachment.take() {
            debug!("Detached interface {} from {attachment}", self.name);
        }
    }

    /// Attach an [`Interface`] to a Vrf/Fib
    pub(crate) fn attach_vrf(&mut self, vrfid: VrfId) {
        self.attachment = Some(Attachment::Vrf(vrfid));
    }

    /// Tell if an [`Interface`] is attached to a Vrf/Fib with the given vrfid
    #[must_use]
    pub(crate) fn is_attached_to_vrf(&self, vrfid: VrfId) -> bool {
        match &self.attachment {
            Some(Attachment::Vrf(value)) => *value == vrfid,
            _ => false,
        }
    }

    /// Tell if an [`Interface`] is attached to some vrf
    #[allow(dead_code)]
    pub(crate) fn vrf_attachment(&self) -> Option<VrfId> {
        match &self.attachment {
            Some(Attachment::Vrf(vrfid)) => Some(*vrfid),
            _ => None,
        }
    }

    /// Add an [`IfAddr`] (Ip address and mask) to an [`Interface`].
    /// Returns true if the address was not there, false otherwise
    #[must_use]
    pub(crate) fn add_ifaddr(&mut self, ifaddr: IfAddr) -> bool {
        self.addresses.insert(ifaddr)
    }

    /// Del (unassign) an IP address from an [`Interface`].
    /// Returns true if the address was present.
    #[must_use]
    pub(crate) fn del_ifaddr(&mut self, ifaddr: IfAddr) -> bool {
        self.addresses.remove(&ifaddr)
    }

    /// Tell if an [`Interface`] has a certain IP address assigned
    /// (regardless of the mask)
    #[must_use]
    #[cfg(test)]
    pub(crate) fn has_address(&self, address: UnicastIpAddr) -> bool {
        for ifaddr in &self.addresses {
            if ifaddr.address() == address {
                return true;
            }
        }
        false
    }

    /// Get the MAC address of an [`Interface`], if it has one
    #[must_use]
    pub fn get_mac(&self) -> Option<SourceMac> {
        self.iftype.get_mac()
    }

    /// Set the MAC address of an [`Interface`], if it has one
    pub fn set_mac(&mut self, mac: SourceMac) {
        if !self.iftype.has_mac() {
            warn!("Attempted to set mac on interface without mac");
        }
        self.iftype.set_mac(mac);
    }
}
