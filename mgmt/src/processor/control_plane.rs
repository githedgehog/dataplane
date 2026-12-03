// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! What the control-plane traffic classes need to know about an applied config.

use config::ValidatedGwConfig;
use config::external::underlay::Underlay;
use config::internal::routing::bfd::BfdPeer;
use config::internal::routing::bgp::{BgpNeighType, BgpUpdateSource};
use traffic_control::ControlPlane;

/// The addresses and peers of the gateway `config` describes.
pub(crate) fn of_config(config: &ValidatedGwConfig) -> ControlPlane {
    let bfd_peers = config
        .internal()
        .map_or(&[][..], |internal| internal.get_bfd_peers().as_slice());
    of_underlay(config.external().underlay(), bfd_peers)
}

/// The addresses and peers of the gateway with this `underlay` and these `bfd_peers`.
///
/// Local addresses are those of the underlay's interfaces, the BGP update sources and BFD sources
/// given as addresses, and the VTEP's. Neighbours are the BGP neighbours given by address and the
/// BFD peers. Neighbours a listen range admits are not known in advance; their sessions count as
/// other local traffic.
pub(crate) fn of_underlay(underlay: Option<&Underlay>, bfd_peers: &[BfdPeer]) -> ControlPlane {
    let bgp_neighbours = underlay.into_iter().flat_map(|u| &u.bgp_neighbors);
    let interface_addresses = underlay
        .into_iter()
        .flat_map(|u| &u.interfaces)
        .flat_map(|interface| interface.addresses.iter().map(|a| a.ip()));
    let update_sources =
        bgp_neighbours
            .clone()
            .filter_map(|neighbour| match neighbour.update_source {
                Some(BgpUpdateSource::Address(address)) => Some(address),
                Some(BgpUpdateSource::Interface(_)) | None => None,
            });
    let bfd_sources = bfd_peers.iter().filter_map(|peer| peer.source);
    let local = interface_addresses.chain(update_sources).chain(bfd_sources);

    let neighbours = bgp_neighbours
        .filter_map(|neighbour| match &neighbour.ntype {
            BgpNeighType::Host(address) => Some(*address),
            BgpNeighType::PeerGroup(_) | BgpNeighType::Interface(_) => None,
        })
        .chain(bfd_peers.iter().map(|peer| peer.address));

    let vtep = underlay
        .and_then(|u| u.vtep.as_ref())
        .map(|vtep| vtep.address.inner());
    ControlPlane::new(local.chain(vtep), neighbours)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::{IpAddr, Ipv4Addr};

    use config::external::underlay::{BgpNeighSpec, InterfaceSpec, Underlay};
    use config::internal::routing::bfd::BfdPeer;
    use config::internal::routing::bgp::{BgpNeighType, BgpUpdateSource};
    use config::internal::routing::evpn::VtepConfig;
    use net::eth::mac::{Mac, SourceMac};
    use net::interface::InterfaceAddress;
    use net::ip::UnicastIpAddr;

    use super::of_underlay;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn an_underlay_names_its_addresses_and_neighbours() {
        let underlay = Underlay {
            asn: 65000,
            router_id: Ipv4Addr::new(7, 0, 0, 1),
            vtep: Some(VtepConfig::new(
                UnicastIpAddr::try_from(v4(172, 16, 0, 2)).expect("Bad address"),
                SourceMac::new(Mac([0x02, 0, 0, 0, 0, 1])).unwrap(),
            )),
            bgp_neighbors: vec![
                BgpNeighSpec {
                    asn: 65100,
                    ntype: BgpNeighType::Host(v4(10, 0, 0, 0)),
                    update_source: Some(BgpUpdateSource::Address(v4(172, 16, 0, 1))),
                },
                BgpNeighSpec {
                    asn: 65100,
                    ntype: BgpNeighType::PeerGroup("spines".to_string()),
                    update_source: None,
                },
            ],
            interfaces: vec![InterfaceSpec {
                ifname: "eth0".try_into().expect("Bad ifname"),
                mtu: None,
                pci: None,
                addresses: vec![InterfaceAddress::new(v4(10, 0, 0, 1), 31).expect("Bad address")],
            }],
            fabric_bfd: false,
        };
        let bfd = [BfdPeer {
            address: v4(10, 0, 1, 0),
            multihop: true,
            source: Some(v4(10, 0, 1, 1)),
        }];

        let control = of_underlay(Some(&underlay), &bfd);

        let set = |addrs: &[IpAddr]| addrs.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(
            *control.local(),
            set(&[
                v4(10, 0, 0, 1),
                v4(172, 16, 0, 1),
                v4(10, 0, 1, 1),
                v4(172, 16, 0, 2)
            ])
        );
        assert_eq!(
            *control.neighbours(),
            set(&[v4(10, 0, 0, 0), v4(10, 0, 1, 0)])
        );
    }
}
