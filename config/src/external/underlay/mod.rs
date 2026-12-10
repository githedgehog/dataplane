// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Underlay configuration

use crate::internal::routing::bgp::{BgpNeighType, BgpUpdateSource};
use crate::internal::routing::evpn::VtepConfig;
use crate::{ConfigError, ConfigResult};

use ipnet::IpNet;
use net::interface::{InterfaceAddress, InterfaceName, Mtu};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

use tracing::debug;

/// Underlay configuration, as specified by the user
#[derive(Clone, Debug)]
pub struct Underlay {
    pub asn: u32,
    pub router_id: Ipv4Addr,
    pub vtep: Option<VtepConfig>,
    pub bgp_neighbors: Vec<BgpNeighSpec>,
    pub interfaces: Vec<InterfaceSpec>,
    pub fabric_bfd: bool, /* enable BFD on all BGP neighbors */
}

#[derive(Clone, Debug)]
pub struct BgpNeighSpec {
    pub asn: u32,
    pub ntype: BgpNeighType,
    pub update_source: Option<BgpUpdateSource>,
}

#[derive(Clone, Debug)]
pub struct InterfaceSpec {
    pub ifname: InterfaceName,
    pub mtu: Option<Mtu>,
    pub pci: Option<net::pci::PciEbdf>,
    pub addresses: Vec<InterfaceAddress>,
}

impl InterfaceSpec {
    fn has_ipv4_address(&self) -> bool {
        self.addresses.iter().any(|a| a.ip().is_ipv4())
    }
}

impl Underlay {
    /// The loopback interface. It is not user-specified, always exists and
    /// carries the VTEP address if there.
    #[must_use]
    pub fn loopback(&self) -> InterfaceSpec {
        InterfaceSpec {
            ifname: InterfaceName::try_from("lo").unwrap_or_else(|_| unreachable!()),
            mtu: None,
            pci: None,
            addresses: self
                .vtep
                .iter()
                .map(|vtep| InterfaceAddress::host(vtep.address))
                .collect(),
        }
    }

    /// All the interfaces in the underlay: the loopback and the user's interfaces
    fn all_interfaces<'a>(
        &'a self,
        lo: &'a InterfaceSpec,
    ) -> impl Iterator<Item = &'a InterfaceSpec> {
        std::iter::once(lo).chain(&self.interfaces)
    }

    fn interface<'a>(&'a self, lo: &'a InterfaceSpec, name: &str) -> Option<&'a InterfaceSpec> {
        self.all_interfaces(lo).find(|i| i.ifname.as_ref() == name)
    }

    /// Check that the VTEP address, if any, is IPv4: IPv6 VTEPs are not supported yet.
    fn validate_vtep(&self) -> ConfigResult {
        if let Some(vtep) = &self.vtep
            && !vtep.address.is_ipv4()
        {
            return Err(ConfigError::BadVtepLocalAddress(
                vtep.address.inner(),
                "VTEP address must be IPv4",
            ));
        }
        Ok(())
    }

    // Validate interfaces, including the loopback: they must have distinct names,
    // distinct IPs and the addresses + mask (subnets) not overlap
    fn validate_interfaces(&self, lo: &InterfaceSpec) -> ConfigResult {
        let mut names = HashSet::new();
        let mut addresses = HashSet::new();
        let mut subnets: Vec<(InterfaceAddress, IpNet)> = Vec::new();
        for iface in self.all_interfaces(lo) {
            // check that all interface names are distinct
            if !names.insert(&iface.ifname) {
                return Err(ConfigError::DuplicateInterfaceName(
                    iface.ifname.to_string(),
                ));
            }

            // check that addresses are not duplicated
            for addr in &iface.addresses {
                if !addresses.insert(addr.ip()) {
                    return Err(ConfigError::DuplicateInterfaceAddress(addr.ip()));
                }

                // compute the prefix (subnet), removing the host bits
                let subnet = IpNet::new(addr.ip(), addr.mask_len())
                    .unwrap_or_else(|_| unreachable!("InterfaceAddress has a valid mask"))
                    .trunc();

                // check that the subnet of the address does not overlap with any other
                if let Some((other, _)) = subnets
                    .iter()
                    .find(|(_, net)| net.contains(&subnet) || subnet.contains(net))
                {
                    return Err(ConfigError::OverlappingInterfaceAddresses(*other, *addr));
                }
                subnets.push((*addr, subnet));
            }
        }
        Ok(())
    }

    /// Validate a BGP unnumbered peer: the interface must not be `lo`, exist and have no IPv4 address
    fn validate_bgp_neighbor_unnumbered(
        &self,
        lo: &InterfaceSpec,
        ifname: &InterfaceName,
    ) -> ConfigResult {
        if ifname.as_ref() == "lo" {
            return Err(ConfigError::Invalid(
                "BGP unnumbered is not supported over the loopback interface 'lo'".to_string(),
            ));
        }
        let iface = self.interface(lo, ifname.as_ref()).ok_or_else(|| {
            ConfigError::Invalid(format!(
                "BGP neighbor peers over interface '{ifname}', which is not configured"
            ))
        })?;
        if iface.has_ipv4_address() {
            return Err(ConfigError::Invalid(format!(
                "BGP neighbor over interface '{ifname}' has no address, requesting \
                             BGP unnumbered, but '{ifname}' has an IPv4 address: unnumbered \
                             requires an interface with no IPv4 addressing"
            )));
        }
        Ok(())
    }

    /// Validate a BGP numbered peer: its update-source must be an interface with an IPv4
    /// address or an address configured locally
    fn validate_bgp_neighbor_numbered(
        &self,
        lo: &InterfaceSpec,
        peer: &IpAddr,
        update_source: &BgpUpdateSource,
    ) -> ConfigResult {
        match update_source {
            BgpUpdateSource::Interface(ifname) => {
                let iface = self.interface(lo, ifname).ok_or_else(|| {
                    ConfigError::Invalid(format!(
                        "BGP neighbor {peer} is sourced from interface '{ifname}', \
                                 which is not configured"
                    ))
                })?;
                if !iface.has_ipv4_address() {
                    return Err(ConfigError::Invalid(format!(
                        "BGP neighbor {peer} is sourced from interface '{ifname}', \
                            which has no IPv4 address"
                    )));
                }
            }
            BgpUpdateSource::Address(source) => {
                // the address must be present on some interface
                let is_present = self
                    .all_interfaces(lo)
                    .any(|iface| iface.addresses.iter().any(|a| a.ip() == *source));

                if !is_present {
                    return Err(ConfigError::Invalid(format!(
                        "BGP neighbor {peer} is sourced from address {source}, which is \
                                 not configured on any interface"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Check that all BGP neighbors agree with the addressing of the interface they name
    fn validate_bgp_neighbor_addressing(&self, lo: &InterfaceSpec) -> ConfigResult {
        for neigh in &self.bgp_neighbors {
            match &neigh.ntype {
                BgpNeighType::PeerGroup(_) => {}
                BgpNeighType::Interface(ifname) => {
                    self.validate_bgp_neighbor_unnumbered(lo, ifname)?;
                }
                BgpNeighType::Host(addr) => {
                    if let Some(update_source) = &neigh.update_source {
                        self.validate_bgp_neighbor_numbered(lo, addr, update_source)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Validate the underlay configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if the VTEP address is not IPv4, or a BGP neighbor
    /// disagrees with the addressing of the interface it names.
    pub fn validate(&self) -> ConfigResult {
        debug!("Validating underlay configuration...");
        self.validate_vtep()?;
        let lo = self.loopback();
        self.validate_interfaces(&lo)?;
        self.validate_bgp_neighbor_addressing(&lo)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use net::interface::InterfaceName;
    use std::net::IpAddr;
    use std::str::FromStr;

    /// An underlay with the given ethernet interfaces (name, addresses) and BGP
    /// neighbors.
    fn underlay_with(ifaces: &[(&str, &[&str])], neighs: Vec<BgpNeighSpec>) -> Underlay {
        let interfaces = ifaces
            .iter()
            .map(|(name, ips)| InterfaceSpec {
                ifname: ifname(name),
                mtu: None,
                pci: None,
                addresses: ips
                    .iter()
                    .map(|ip| ip.parse().expect("bad test address"))
                    .collect(),
            })
            .collect();
        Underlay {
            asn: 65000,
            router_id: Ipv4Addr::new(7, 0, 0, 1),
            vtep: None,
            bgp_neighbors: neighs,
            interfaces,
            fabric_bfd: false,
        }
    }

    fn ifname(name: &str) -> InterfaceName {
        InterfaceName::try_from(name).expect("bad test interface name")
    }

    /// Parse a neighbor address written as a plain literal in a test.
    fn host(addr: &str) -> IpAddr {
        IpAddr::from_str(addr).expect("bad test address")
    }

    fn unnumbered(name: &str) -> BgpNeighSpec {
        BgpNeighSpec {
            asn: 65100,
            ntype: BgpNeighType::Interface(ifname(name)),
            update_source: None,
        }
    }

    fn numbered_from(addr: &str, source: &str) -> BgpNeighSpec {
        BgpNeighSpec {
            asn: 65100,
            ntype: BgpNeighType::Host(host(addr)),
            update_source: Some(BgpUpdateSource::Interface(source.to_string())),
        }
    }

    /// The valid unnumbered shape: no neighbor address, no IPv4 on the link.
    #[test]
    fn test_unnumbered_over_unaddressed_interface_is_valid() {
        let underlay = underlay_with(&[("enp2s1np0", &[])], vec![unnumbered("enp2s1np0")]);
        assert!(underlay.validate().is_ok());
    }

    /// IPv6 on the link does not interfere: FRR's IPv4 peer derivation only looks
    /// at `AF_INET`, so link-local peering still happens.
    #[test]
    fn test_unnumbered_over_ipv6_only_interface_is_valid() {
        let underlay = underlay_with(
            &[("enp2s1np0", &["2001:db8::1/64"])],
            vec![unnumbered("enp2s1np0")],
        );
        assert!(underlay.validate().is_ok());
    }

    /// A /31 on the link would make FRR derive the far end and peer over IPv4
    /// rather than link-local, so the combination is refused.
    #[test]
    fn test_unnumbered_over_ipv4_interface_is_rejected() {
        let underlay = underlay_with(
            &[("enp2s1np0", &["172.30.128.23/31"])],
            vec![unnumbered("enp2s1np0")],
        );
        let err = underlay
            .validate()
            .expect_err("IPv4 on an unnumbered link must be rejected");
        assert!(
            err.to_string().contains("enp2s1np0"),
            "error should name the interface: {err}"
        );
    }

    /// Any IPv4 prefix length is refused, not just the /30 and /31 FRR would
    /// derive a peer from: the rule is "no IPv4 on an unnumbered link".
    #[test]
    fn test_unnumbered_over_non_p2p_ipv4_interface_is_rejected() {
        let underlay = underlay_with(
            &[("enp2s1np0", &["10.0.0.1/24"])],
            vec![unnumbered("enp2s1np0")],
        );
        assert!(underlay.validate().is_err());
    }

    /// An unnumbered peer must name an interface that exists, since that name is
    /// what gets rendered as `neighbor <ifname> interface`.
    #[test]
    fn test_unnumbered_over_unknown_interface_is_rejected() {
        let underlay = underlay_with(&[("enp2s1np0", &[])], vec![unnumbered("eth0")]);
        assert!(underlay.validate().is_err());
    }

    /// BGP unnumbered over `lo` is refused.
    #[test]
    fn test_unnumbered_over_lo_is_rejected() {
        let mut underlay = underlay_with(&[("enp2s1np0", &[])], vec![unnumbered("lo")]);
        underlay.vtep = Some(vtep("172.30.0.1"));
        let err = underlay
            .validate()
            .expect_err("unnumbered over lo must be rejected");
        assert!(
            err.to_string().contains("loopback"),
            "error should say lo is the loopback: {err}"
        );
    }

    /// `lo` always exists, so a user interface named `lo` is a duplicate.
    #[test]
    fn test_interface_named_lo_is_rejected() {
        let underlay = underlay_with(&[("lo", &["10.0.0.1/32"])], vec![]);
        let err = underlay
            .validate()
            .expect_err("an interface named lo must be rejected");
        assert!(
            err.to_string().contains("lo"),
            "error should name the interface: {err}"
        );
    }

    /// The VTEP address lives on `lo`, so it cannot fall in the subnet of another interface.
    #[test]
    fn test_vtep_address_overlapping_interface_is_rejected() {
        let mut underlay = underlay_with(&[("enp2s1np0", &["172.30.0.2/24"])], vec![]);
        underlay.vtep = Some(vtep("172.30.0.1"));
        assert!(underlay.validate().is_err());
    }

    /// The ordinary fabric case: numbered neighbor, /31 on the link.
    #[test]
    fn test_numbered_over_ipv4_interface_is_valid() {
        let neigh = numbered_from("172.30.128.22", "enp2s1np0");
        let underlay = underlay_with(&[("enp2s1np0", &["172.30.128.23/31"])], vec![neigh]);
        assert!(underlay.validate().is_ok());
    }

    /// The mirror rule: a session to an explicit address cannot be sourced from
    /// an interface with no IPv4 address.
    #[test]
    fn test_numbered_over_unaddressed_interface_is_rejected() {
        let neigh = numbered_from("172.30.128.22", "enp2s1np0");
        let underlay = underlay_with(&[("enp2s1np0", &[])], vec![neigh]);
        let err = underlay
            .validate()
            .expect_err("an unaddressed update-source must be rejected");
        assert!(
            err.to_string().contains("enp2s1np0"),
            "error should name the interface: {err}"
        );
    }

    fn vtep(address: &str) -> VtepConfig {
        VtepConfig::new(
            address.parse().expect("bad test address"),
            "02:00:00:00:00:01".parse().expect("bad test mac"),
        )
    }

    /// `lo` carries the VTEP address, so it is a valid update-source when there is a VTEP.
    #[test]
    fn test_numbered_from_lo_with_vtep_is_valid() {
        let neigh = numbered_from("172.30.128.22", "lo");
        let mut underlay = underlay_with(&[("enp2s1np0", &["172.30.128.23/31"])], vec![neigh]);
        underlay.vtep = Some(vtep("172.30.0.1"));
        assert!(underlay.validate().is_ok());
    }

    /// Without a VTEP, `lo` has no IPv4 address to source the session from.
    #[test]
    fn test_numbered_from_lo_without_vtep_is_rejected() {
        let neigh = numbered_from("172.30.128.22", "lo");
        let underlay = underlay_with(&[("enp2s1np0", &["172.30.128.23/31"])], vec![neigh]);
        assert!(underlay.validate().is_err());
    }

    /// The VTEP is not an interface with an address: `update-source vtep` is refused.
    #[test]
    fn test_numbered_from_vtep_is_rejected() {
        let neigh = numbered_from("172.30.128.22", "vtep");
        let mut underlay = underlay_with(&[("enp2s1np0", &["172.30.128.23/31"])], vec![neigh]);
        underlay.vtep = Some(vtep("172.30.0.1"));
        let err = underlay
            .validate()
            .expect_err("update-source vtep must be rejected");
        assert!(
            err.to_string().contains("vtep"),
            "error should name the interface: {err}"
        );
    }

    fn numbered_from_address(addr: &str, source: &str) -> BgpNeighSpec {
        BgpNeighSpec {
            asn: 65100,
            ntype: BgpNeighType::Host(host(addr)),
            update_source: Some(BgpUpdateSource::Address(host(source))),
        }
    }

    /// An update-source address configured on an interface is valid.
    #[test]
    fn test_numbered_from_interface_address_is_valid() {
        let neigh = numbered_from_address("172.30.128.22", "172.30.128.23");
        let underlay = underlay_with(&[("enp2s1np0", &["172.30.128.23/31"])], vec![neigh]);
        assert!(underlay.validate().is_ok());
    }

    /// The VTEP address is a valid update-source address.
    #[test]
    fn test_numbered_from_vtep_address_is_valid() {
        let neigh = numbered_from_address("172.30.128.22", "172.30.0.1");
        let mut underlay = underlay_with(&[("enp2s1np0", &["172.30.128.23/31"])], vec![neigh]);
        underlay.vtep = Some(vtep("172.30.0.1"));
        assert!(underlay.validate().is_ok());
    }

    /// An update-source address that is not local is refused.
    #[test]
    fn test_numbered_from_foreign_address_is_rejected() {
        let neigh = numbered_from_address("172.30.128.22", "10.0.0.1");
        let mut underlay = underlay_with(&[("enp2s1np0", &["172.30.128.23/31"])], vec![neigh]);
        underlay.vtep = Some(vtep("172.30.0.1"));
        let err = underlay
            .validate()
            .expect_err("a non-local update-source address must be rejected");
        assert!(
            err.to_string().contains("10.0.0.1"),
            "error should name the address: {err}"
        );
    }

    /// An update-source naming an unknown interface is refused.
    #[test]
    fn test_numbered_from_unknown_interface_is_rejected() {
        let neigh = numbered_from("172.30.128.22", "eth0");
        let underlay = underlay_with(&[("enp2s1np0", &["172.30.128.23/31"])], vec![neigh]);
        assert!(underlay.validate().is_err());
    }

    /// An IPv4 VTEP is valid.
    #[test]
    fn test_ipv4_vtep_is_valid() {
        let mut underlay = underlay_with(&[], vec![]);
        underlay.vtep = Some(vtep("172.30.0.1"));
        assert!(underlay.validate().is_ok());
    }

    /// IPv6 VTEPs are not supported yet.
    #[test]
    fn test_ipv6_vtep_is_rejected() {
        let mut underlay = underlay_with(&[], vec![]);
        underlay.vtep = Some(vtep("2001:db8::1"));
        assert!(underlay.validate().is_err());
    }
}
