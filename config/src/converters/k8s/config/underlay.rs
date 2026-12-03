// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

use crate::converters::strings::parse_address_v4;
use net::eth::mac::SourceMac;
use net::interface::InterfaceAddress;
use net::interface::InterfaceName;
use net::interface::Mtu;
use std::net::IpAddr;

use k8s_intf::gateway_agent_crd::{
    GatewayAgentGateway, GatewayAgentGatewayInterfaces, GatewayAgentGatewayNeighbors,
};

use crate::external::underlay::{BgpNeighSpec, InterfaceSpec, Underlay};
use crate::internal::routing::bgp::{BgpNeighType, BgpUpdateSource};
use crate::internal::routing::evpn::VtepConfig;

use crate::converters::k8s::FromK8sConversionError;

fn checked_ifname(name: &str) -> Result<InterfaceName, FromK8sConversionError> {
    InterfaceName::try_from(name).map_err(|e| FromK8sConversionError::InvalidData(e.to_string()))
}

impl TryFrom<&GatewayAgentGateway> for Underlay {
    type Error = FromK8sConversionError;

    fn try_from(gateway: &GatewayAgentGateway) -> Result<Self, Self::Error> {
        let vtep = if let Some(vtep_ip_raw) = gateway.vtep_ip.as_ref() {
            // VTEP ip address
            let vtep_ip = vtep_ip_raw.parse::<InterfaceAddress>().map_err(|e| {
                FromK8sConversionError::InvalidData(format!("VTEP IP {vtep_ip_raw}: {e}"))
            })?;
            // Temporary requirement: only IPv4 for the time being
            if !vtep_ip.ip().is_ipv4() {
                return Err(FromK8sConversionError::InvalidData(format!(
                    "VTEP IP {vtep_ip} is not IPv4"
                )));
            }
            // The VTEP must be a host address, so that each VTEP is reachable on its own
            if vtep_ip.mask_len() != 32 {
                return Err(FromK8sConversionError::InvalidData(format!(
                    "VTEP IP {vtep_ip} is not a host address (/32)"
                )));
            }
            // Vtep mac is mandatory if vtep ip is set. We can't have 2 gateways with the same vtep mac
            // and vtep mac will be ignored if set but no vtep ip is specified
            let vtep_mac_raw =
                gateway
                    .vtep_mac
                    .as_ref()
                    .ok_or(FromK8sConversionError::MissingData(format!(
                        "VTEP MAC not specified for VTEP IP {vtep_ip}"
                    )))?;
            let vtep_mac = vtep_mac_raw.parse::<SourceMac>().map_err(|e| {
                FromK8sConversionError::InvalidData(format!("VTEP MAC {vtep_mac_raw}: {e}"))
            })?;

            Some(VtepConfig::new(vtep_ip.address(), vtep_mac))
        } else {
            None
        };

        let asn = gateway.asn.ok_or(FromK8sConversionError::MissingData(
            "Gateway ASN not specified".to_string(),
        ))?;

        // protocol ip is mandatory: we derive the router id from it
        let protocol_ip =
            gateway
                .protocol_ip
                .as_ref()
                .ok_or(FromK8sConversionError::MissingData(
                    "Gateway protocol IP not specified".to_string(),
                ))?;
        let router_id = parse_address_v4(protocol_ip).map_err(|e| {
            FromK8sConversionError::InvalidData(format!("IPv4 protocol IP {protocol_ip}: {e}"))
        })?;

        // Bgp neighbors
        let bgp_neighbors = gateway
            .neighbors
            .iter()
            .flatten()
            .map(BgpNeighSpec::try_from)
            .collect::<Result<Vec<_>, _>>()?;

        // Interfaces
        let interfaces = gateway
            .interfaces
            .iter()
            .flatten()
            .map(|(name, iface)| InterfaceSpec::try_from((name.as_str(), iface)))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Underlay {
            asn,
            router_id,
            vtep,
            bgp_neighbors,
            interfaces,
            fabric_bfd: false, // fabricBFD is not part of the gateway spec: set by the caller
        })
    }
}

impl TryFrom<&GatewayAgentGatewayNeighbors> for BgpNeighSpec {
    type Error = FromK8sConversionError;

    /// A neighbor with an address is numbered, and `source` is its update source:
    /// an address if it parses as one, an interface name otherwise.
    /// A neighbor without one is unnumbered, and `source` names the interface to peer over.
    fn try_from(neighbor: &GatewayAgentGatewayNeighbors) -> Result<Self, Self::Error> {
        let asn = neighbor
            .asn
            .ok_or(FromK8sConversionError::MissingData(format!(
                "Missing ASN in BGP neighbor {neighbor:?}"
            )))?;

        let Some(ip) = neighbor.ip.as_ref() else {
            let ifname = neighbor.source.as_ref().ok_or_else(|| {
                FromK8sConversionError::MissingData(
                    "BGP neighbor has neither an address nor a source interface".to_string(),
                )
            })?;
            let ifname = InterfaceName::try_from(ifname.as_str()).map_err(|e| {
                FromK8sConversionError::InvalidData(format!("BGP neighbor interface {ifname}: {e}"))
            })?;
            return Ok(BgpNeighSpec {
                asn,
                ntype: BgpNeighType::Interface(ifname),
                update_source: None,
            });
        };

        let address = ip.parse::<IpAddr>().map_err(|e| {
            FromK8sConversionError::InvalidData(format!("BGP neighbor address {ip}: {e}"))
        })?;

        Ok(BgpNeighSpec {
            asn,
            ntype: BgpNeighType::Host(address),
            update_source: neighbor.source.as_ref().map(|source| {
                source.parse::<IpAddr>().map_or_else(
                    |_| BgpUpdateSource::Interface(source.clone()),
                    BgpUpdateSource::Address,
                )
            }),
        })
    }
}

impl TryFrom<(&str, &GatewayAgentGatewayInterfaces)> for InterfaceSpec {
    type Error = FromK8sConversionError;

    fn try_from(
        (name, iface): (&str, &GatewayAgentGatewayInterfaces),
    ) -> Result<Self, Self::Error> {
        let ifname = checked_ifname(name)?;

        let addresses = iface
            .ips
            .iter()
            .flatten()
            .map(|ip| {
                ip.parse::<InterfaceAddress>().map_err(|e| {
                    FromK8sConversionError::InvalidData(format!(
                        "interface {name} address {ip}: {e}"
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let mtu = iface
            .mtu
            .map(|mtu| {
                Mtu::try_from(mtu).map_err(|e| {
                    FromK8sConversionError::InvalidData(format!("interface {name} MTU {mtu}: {e}"))
                })
            })
            .transpose()?;

        let pci = iface
            .pci
            .as_ref()
            .map(|pci| {
                net::pci::PciEbdf::try_new(pci.clone()).map_err(|e| {
                    FromK8sConversionError::InvalidData(format!("interface {name} PCI {pci}: {e}"))
                })
            })
            .transpose()?;

        Ok(InterfaceSpec {
            ifname,
            mtu,
            pci,
            addresses,
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use std::collections::BTreeMap;

    use k8s_intf::bolero::{LegalValue, Normalize};

    use crate::internal::interfaces::interface::{InterfaceConfig, InterfaceType};
    use crate::internal::routing::bgp::BgpNeighbor;

    /// Map a neighbor spec back to the CRD, through the internal neighbor it describes.
    fn crd_neighbor(spec: &BgpNeighSpec) -> GatewayAgentGatewayNeighbors {
        let neighbor = match &spec.ntype {
            BgpNeighType::Host(address) => BgpNeighbor::new_host(*address),
            BgpNeighType::Interface(ifname) => BgpNeighbor::new_interface(ifname.clone()),
            BgpNeighType::PeerGroup(group) => BgpNeighbor::new_peer_group(group),
        }
        .set_remote_as(spec.asn)
        .set_update_source(spec.update_source.clone());
        GatewayAgentGatewayNeighbors::try_from(&neighbor).unwrap()
    }

    /// Map an interface spec back to the CRD, through the internal interface it describes.
    fn crd_interface(spec: &InterfaceSpec) -> GatewayAgentGatewayInterfaces {
        let mut config = InterfaceConfig::new(spec.ifname.clone(), InterfaceType::Ethernet);
        for address in &spec.addresses {
            config = config.add_address(*address);
        }
        if let Some(mtu) = spec.mtu {
            config = config.set_mtu(mtu);
        }
        if let Some(pci) = &spec.pci {
            config = config.set_pci(pci.clone());
        }
        GatewayAgentGatewayInterfaces::try_from(&config).unwrap()
    }

    #[test]
    fn test_underlay_conversion() {
        bolero::check!()
            .with_type::<LegalValue<GatewayAgentGateway>>()
            .for_each(|gateway| {
                let gateway = gateway.as_ref();
                let underlay = Underlay::try_from(gateway).unwrap();

                // BGP instance
                assert_eq!(gateway.asn, Some(underlay.asn));
                assert_eq!(
                    gateway
                        .protocol_ip
                        .as_ref()
                        .map(|v| v.split('/').next().unwrap().to_string()),
                    Some(underlay.router_id.to_string())
                );

                // VTEP
                assert_eq!(
                    gateway.vtep_ip,
                    underlay.vtep.as_ref().map(|v| format!("{}/32", v.address))
                );
                assert_eq!(
                    gateway.vtep_mac,
                    underlay.vtep.as_ref().map(|v| v.mac.inner().to_string())
                );

                // BGP neighbors
                let converted_neighbors = underlay
                    .bgp_neighbors
                    .iter()
                    .map(crd_neighbor)
                    .collect::<Vec<_>>();
                assert_eq!(
                    if let Some(neighbors) = gateway.neighbors.as_ref() {
                        neighbors.normalize()
                    } else {
                        Vec::new()
                    },
                    converted_neighbors.normalize()
                );

                // Interfaces
                let converted_interfaces = underlay
                    .interfaces
                    .iter()
                    .map(|spec| (spec.ifname.as_ref().to_string(), crd_interface(spec)))
                    .collect::<BTreeMap<_, _>>();
                assert_eq!(
                    if let Some(intfs) = gateway.interfaces.as_ref() {
                        intfs.normalize()
                    } else {
                        BTreeMap::new()
                    },
                    converted_interfaces.normalize()
                );
            });
    }

    /// A neighbor with no `ip` is the BGP-unnumbered case: it becomes an
    /// interface peer over `source`, and `source` is *not* reused as an
    /// update-source.
    #[test]
    fn test_unnumbered_neighbor_conversion() {
        let crd = GatewayAgentGatewayNeighbors {
            asn: Some(65100),
            ip: None,
            source: Some("enp2s1np0".to_string()),
        };

        let neigh = BgpNeighSpec::try_from(&crd).expect("unnumbered neighbor should convert");
        assert!(matches!(&neigh.ntype, BgpNeighType::Interface(i) if i.as_ref() == "enp2s1np0"));
        assert_eq!(neigh.asn, 65100);
        assert!(neigh.update_source.is_none());

        // and it round-trips back to the same CRD shape
        assert_eq!(crd_neighbor(&neigh), crd);
    }

    /// A neighbor with an `ip` keeps the numbered behaviour: `source` is the
    /// update-source, not the peering interface.
    #[test]
    fn test_numbered_neighbor_keeps_update_source() {
        let crd = GatewayAgentGatewayNeighbors {
            asn: Some(65100),
            ip: Some("172.30.128.22".to_string()),
            source: Some("enp2s1np0".to_string()),
        };

        let neigh = BgpNeighSpec::try_from(&crd).expect("numbered neighbor should convert");
        assert!(matches!(neigh.ntype, BgpNeighType::Host(_)));
        assert!(matches!(
            &neigh.update_source,
            Some(BgpUpdateSource::Interface(i)) if i == "enp2s1np0"
        ));
    }

    /// A numbered neighbor whose `source` is an address gets an address update-source.
    #[test]
    fn test_numbered_neighbor_address_update_source() {
        let crd = GatewayAgentGatewayNeighbors {
            asn: Some(65100),
            ip: Some("10.0.0.13".to_string()),
            source: Some("10.0.0.14".to_string()),
        };

        let neigh = BgpNeighSpec::try_from(&crd).expect("numbered neighbor should convert");
        assert!(matches!(
            &neigh.update_source,
            Some(BgpUpdateSource::Address(a)) if a.to_string() == "10.0.0.14"
        ));
        assert_eq!(crd_neighbor(&neigh), crd);
    }

    /// Neither an address nor a source interface leaves nothing to peer with.
    #[test]
    fn test_neighbor_without_ip_or_source_is_rejected() {
        let crd = GatewayAgentGatewayNeighbors {
            asn: Some(65100),
            ip: None,
            source: None,
        };
        assert!(BgpNeighSpec::try_from(&crd).is_err());
    }

    /// A gateway with the given VTEP IP and MAC, and nothing else but what the
    /// conversion requires.
    fn gateway_with_vtep(vtep_ip: &str, vtep_mac: Option<&str>) -> GatewayAgentGateway {
        GatewayAgentGateway {
            annotations: None,
            asn: Some(65000),
            driver: None,
            flow_table_capacity: None,
            groups: None,
            interfaces: None,
            logs: None,
            neighbors: None,
            profiling: None,
            protocol_ip: Some("7.0.0.1/32".to_string()),
            topology: None,
            vtep_ip: Some(vtep_ip.to_string()),
            vtep_mac: vtep_mac.map(str::to_string),
            vtep_mtu: None,
            workers: None,
        }
    }

    #[test]
    fn test_host_vtep_is_accepted() {
        let gateway = gateway_with_vtep("172.30.0.1/32", Some("02:00:00:00:00:01"));
        let underlay = Underlay::try_from(&gateway).expect("a /32 VTEP should convert");
        let vtep = underlay.vtep.expect("VTEP should be set");
        assert_eq!(vtep.address.to_string(), "172.30.0.1");
    }

    #[test]
    fn test_non_host_vtep_is_rejected() {
        let gateway = gateway_with_vtep("172.30.0.1/24", Some("02:00:00:00:00:01"));
        assert!(Underlay::try_from(&gateway).is_err());
    }

    #[test]
    fn test_vtep_without_mac_is_rejected() {
        let gateway = gateway_with_vtep("172.30.0.1/32", None);
        assert!(Underlay::try_from(&gateway).is_err());
    }
}
