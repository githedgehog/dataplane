// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::ops::Bound;

use bolero::{Driver, TypeGenerator, ValueGenerator};

use net::eth::mac::SourceMac;
use net::ipv4::UnicastIpv4Addr;

use crate::bolero::LegalValue;
use crate::bolero::Normalize;
use crate::bolero::support::{
    UniqueV4InterfaceAddressGenerator, UniqueV6InterfaceAddressGenerator,
};

use crate::gateway_agent_crd::{
    GatewayAgentGateway, GatewayAgentGatewayGroups, GatewayAgentGatewayInterfaces,
    GatewayAgentGatewayLogs, GatewayAgentGatewayNeighbors,
};

impl TypeGenerator for LegalValue<GatewayAgentGateway> {
    fn generate<D: Driver>(d: &mut D) -> Option<Self> {
        let n_interfaces = d.gen_usize(Bound::Included(&0), Bound::Included(&10))?;
        let mut interfaces = BTreeMap::new();
        for i in 0..n_interfaces {
            interfaces.insert(
                format!("eth{i}"),
                d.produce::<LegalValue<GatewayAgentGatewayInterfaces>>()?.0,
            );
        }
        let vtep_ip = make_addresses_unique(d, &mut interfaces)?;

        // Unnumbered peers need an interface with no IPv4 address, one peer each.
        let mut unaddressed: Vec<String> = interfaces
            .iter()
            .filter(|(_, iface)| !has_ipv4(iface))
            .map(|(name, _)| name.clone())
            .collect();

        // Numbered peers need an update-source with IPv4: an addressed interface, or
        // `lo`, which carries the VTEP address.
        let sources: Vec<String> = interfaces
            .iter()
            .filter(|(_, iface)| has_ipv4(iface))
            .map(|(name, _)| name.clone())
            .chain(std::iter::once("lo".to_string()))
            .collect();

        let n_neighbors = d.gen_usize(Bound::Included(&0), Bound::Included(&10))?;
        let mut neighbors = Vec::new();
        for _ in 0..n_neighbors {
            let mut neighbor = d.produce::<LegalValue<GatewayAgentGatewayNeighbors>>()?.0;
            let source = neighbor.source.clone().unwrap_or_default();
            if let Some(pos) = unaddressed.iter().position(|name| *name == source) {
                // Sourced from an unaddressed interface: only unnumbered is valid.
                unaddressed.swap_remove(pos);
                neighbor.ip = None;
            } else if neighbor.ip.is_none() && !unaddressed.is_empty() {
                let last = unaddressed.len() - 1;
                let pick = d.gen_usize(Bound::Included(&0), Bound::Included(&last))?;
                neighbor.source = Some(unaddressed.swap_remove(pick));
            } else {
                if neighbor.ip.is_none() {
                    neighbor.ip = Some(d.produce::<UnicastIpv4Addr>()?.to_string());
                }
                let last = sources.len() - 1;
                let pick = d.gen_usize(Bound::Included(&0), Bound::Included(&last))?;
                neighbor.source = Some(sources[pick].clone());
            }
            neighbors.push(neighbor);
        }

        let n_groups = d.gen_usize(Bound::Included(&1), Bound::Included(&4))?;
        let mut groups = Vec::new();
        for _ in 0..n_groups {
            groups.push(d.produce::<LegalValue<GatewayAgentGatewayGroups>>()?.0);
        }

        Some(LegalValue(GatewayAgentGateway {
            annotations: None, // Gateway-level switches; none is needed for a legal config
            asn: Some(d.gen_u32(Bound::Included(&1), Bound::Unbounded)?),
            driver: None, // Not used by the dataplane
            flow_table_capacity: None,
            groups: Some(groups),
            logs: Some(d.produce::<LegalValue<GatewayAgentGatewayLogs>>()?.take()),
            interfaces: Some(interfaces).filter(|i| !i.is_empty()),
            neighbors: Some(neighbors).filter(|n| !n.is_empty()),
            profiling: None, // FIXME(mvachhar) Add a proper implementation
            protocol_ip: Some(format!(
                "{}/{}",
                d.produce::<UnicastIpv4Addr>()?,
                d.gen_u8(Bound::Included(&0), Bound::Included(&32))?
            )),
            topology: None, // Not used by the dataplane
            vtep_ip: Some(vtep_ip),
            vtep_mac: Some(d.produce::<SourceMac>()?.to_string()),
            vtep_mtu: None, // We never use this, should we just remove it, it doesn't really make sense
            workers: Some(d.gen_u8(Bound::Included(&1), Bound::Unbounded)?),
        }))
    }
}

fn is_ipv4(ip: &str) -> bool {
    ip.split('/')
        .next()
        .is_some_and(|addr| addr.parse::<Ipv4Addr>().is_ok())
}

fn has_ipv4(iface: &GatewayAgentGatewayInterfaces) -> bool {
    iface.ips.iter().flatten().any(|ip| is_ipv4(ip))
}

/// Addresses are generated per interface, so subnets may overlap across interfaces.
/// Regenerate them all at once, keeping each interface's number of v4 and v6 addresses,
/// so that no two subnets overlap gateway-wide. One more v4 subnet is drawn to host the
/// VTEP address, which lives on `lo`, so that it does not overlap any interface either.
/// Returns the VTEP address, as a /32.
fn make_addresses_unique<D: Driver>(
    d: &mut D,
    interfaces: &mut BTreeMap<String, GatewayAgentGatewayInterfaces>,
) -> Option<String> {
    let ips = || interfaces.values().flat_map(|i| i.ips.iter().flatten());
    let n_v4 = ips().filter(|ip| is_ipv4(ip)).count();
    let n_v6 = ips().count() - n_v4;
    let mut v4 = UniqueV4InterfaceAddressGenerator::new(u16::try_from(n_v4 + 1).ok()?)
        .generate(d)?
        .into_iter();
    let vtep_ip = format!("{}/32", v4.next()?.split('/').next()?);
    let mut v6 = UniqueV6InterfaceAddressGenerator::new(u16::try_from(n_v6).ok()?)
        .generate(d)?
        .into_iter();
    for ip in interfaces
        .values_mut()
        .flat_map(|i| i.ips.iter_mut().flatten())
    {
        *ip = if is_ipv4(ip) { v4.next()? } else { v6.next()? };
    }
    Some(vtep_ip)
}

impl Normalize for GatewayAgentGateway {
    fn normalize(&self) -> Self {
        GatewayAgentGateway {
            annotations: self.annotations.clone(),
            asn: self.asn,
            driver: self.driver.clone(),
            flow_table_capacity: self.flow_table_capacity,
            groups: self.groups.clone(),
            logs: self.logs.clone(),
            interfaces: self
                .interfaces
                .clone()
                .and_then(|item| Some(item.normalize()).filter(|i| !i.is_empty())),
            neighbors: self
                .neighbors
                .clone()
                .and_then(|item| Some(item.normalize()).filter(|i| !i.is_empty())),
            profiling: self.profiling.clone(),
            protocol_ip: self.protocol_ip.clone(),
            topology: self.topology.clone(),
            vtep_ip: self.vtep_ip.clone(),
            vtep_mac: self.vtep_mac.clone(),
            vtep_mtu: self.vtep_mtu,
            workers: self.workers,
        }
    }
}
