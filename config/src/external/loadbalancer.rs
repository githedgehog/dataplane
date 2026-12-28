// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Load balancers: a VIP whose connections are spread over backends in VPCs

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZero;
use std::time::Duration;

use lpm::prefix::Prefix;

use crate::external::names::GroupName;
use crate::external::overlay::acl::Acl;
use crate::external::overlay::vpc::ValidatedVpcTable;
use crate::external::overlay::vpcpeering::{ValidatedExpose, ValidatedManifest, VpcManifest};
use crate::{ConfigError, ConfigResult};

/// What a health probe checks
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LbProbeKind {
    /// A TCP connection opens; to `port`, or to the backend's port
    Tcp { port: Option<NonZero<u16>> },
    /// An ICMP echo is answered
    Icmp,
}

/// The health probing of the backends of a load balancer
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LbProbe {
    pub kind: LbProbeKind,
    pub initial_delay: Duration,
    pub period: Duration,
    pub timeout: Duration,
    pub success_threshold: NonZero<u32>,
    pub failure_threshold: NonZero<u32>,
}

/// Where a backend is probed, when it's not the backend itself
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LbProbeTarget {
    pub ip: Option<Ipv4Addr>,
    pub port: Option<NonZero<u16>>,
}

/// A real server of a listener
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LbBackend {
    pub vpc: String,
    pub ip: Ipv4Addr,
    pub port: NonZero<u16>,
    pub probe: Option<LbProbeTarget>,
}

impl LbBackend {
    /// The key of the backend in the status, the same as fabric's `LoadBalancerBackendKey`
    #[must_use]
    pub fn key(&self) -> String {
        format!("{}/{}:{}", self.vpc, self.ip, self.port)
    }
}

/// A port on the VIP and the backends it balances across
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LbListener {
    pub name: String,
    pub port: NonZero<u16>,
    /// Time without packets after which an established TCP connection is removed
    pub idle_timeout: Duration,
    pub backends: Vec<LbBackend>,
}

/// A load balancer served by this gateway
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadBalancer {
    pub name: String,
    pub gwgroup: GroupName,
    pub vip: Ipv4Addr,
    pub listeners: Vec<LbListener>,
    pub probe: LbProbe,
    /// This gateway's probe source address in each backend VPC
    pub probe_sources: BTreeMap<String, Ipv4Addr>,
}

impl LoadBalancer {
    /// The VPCs of all backends of all listeners
    #[must_use]
    pub fn backend_vpcs(&self) -> BTreeSet<&str> {
        self.listeners
            .iter()
            .flat_map(|listener| &listener.backends)
            .map(|backend| backend.vpc.as_str())
            .collect()
    }

    /// The VPCs of the backends of `listeners`, of all listeners if `listeners` is empty
    fn reachable_backend_vpcs(&self, listeners: &[String]) -> BTreeSet<&str> {
        self.listeners
            .iter()
            .filter(|listener| listeners.is_empty() || listeners.contains(&listener.name))
            .flat_map(|listener| &listener.backends)
            .map(|backend| backend.vpc.as_str())
            .collect()
    }

    fn invalid(&self, what: &str) -> ConfigError {
        ConfigError::InvalidLoadBalancer(format!("{}: {what}", self.name))
    }

    /// Check the load balancer on its own and against the VPCs
    fn validate(&self, vpcs: &ValidatedVpcTable) -> ConfigResult {
        if self.listeners.is_empty() {
            return Err(self.invalid("no listeners"));
        }

        let mut names = BTreeSet::new();
        let mut ports = BTreeSet::new();
        for listener in &self.listeners {
            if !names.insert(listener.name.as_str()) {
                return Err(self.invalid(&format!("duplicate listener {}", listener.name)));
            }
            if !ports.insert(listener.port) {
                return Err(self.invalid(&format!("duplicate listener port {}", listener.port)));
            }
            if listener.backends.is_empty() {
                return Err(self.invalid(&format!("listener {} has no backends", listener.name)));
            }

            let mut backends = BTreeSet::new();
            for backend in &listener.backends {
                if !backends.insert(backend.key()) {
                    return Err(self.invalid(&format!("duplicate backend {}", backend.key())));
                }
                if vpcs.get_vpc(&backend.vpc).is_none() {
                    return Err(
                        self.invalid(&format!("backend VPC {} does not exist", backend.vpc))
                    );
                }
                let probe_port = backend.probe.and_then(|probe| probe.port);
                if probe_port.is_some() && self.probe.kind == LbProbeKind::Icmp {
                    return Err(self.invalid(&format!(
                        "backend {} has a probe port, which icmp doesn't use",
                        backend.key()
                    )));
                }
            }
        }

        let vpcs = self.backend_vpcs();
        for vpc in self.probe_sources.keys() {
            if !vpcs.contains(vpc.as_str()) {
                return Err(self.invalid(&format!("probe source for {vpc}, which has no backends")));
            }
        }

        Ok(())
    }
}

/// The load balancers served by this gateway, by name
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoadBalancerTable(BTreeMap<String, LoadBalancer>);

impl LoadBalancerTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a load balancer
    ///
    /// # Errors
    ///
    /// Fails if a load balancer with the same name exists already.
    pub fn add(&mut self, lb: LoadBalancer) -> ConfigResult {
        if self.0.contains_key(&lb.name) {
            return Err(ConfigError::InvalidLoadBalancer(format!(
                "duplicate load balancer {}",
                lb.name
            )));
        }
        self.0.insert(lb.name.clone(), lb);
        Ok(())
    }

    #[must_use]
    pub fn get(&self, name: &str) -> Option<&LoadBalancer> {
        self.0.get(name)
    }

    pub fn values(&self) -> impl Iterator<Item = &LoadBalancer> {
        self.0.values()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Validate the peerings of clients with the load balancers, and resolve them into what
    /// each VPC involved sees of them, by VPC name
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidLoadBalancer`] naming the peering at fault.
    pub fn validate_peerings(
        &self,
        peerings: &LbPeeringTable,
        vpcs: &ValidatedVpcTable,
    ) -> Result<BTreeMap<String, Vec<ValidatedLbPeering>>, ConfigError> {
        let mut presented = BTreeMap::new();
        let mut resolved: BTreeMap<String, Vec<ValidatedLbPeering>> = BTreeMap::new();
        for peering in peerings.values() {
            let invalid = |what: String| {
                ConfigError::InvalidLoadBalancer(format!("peering {}: {what}", peering.name))
            };

            let lb = self.get(&peering.load_balancer).ok_or_else(|| {
                invalid(format!(
                    "load balancer {} does not exist",
                    peering.load_balancer
                ))
            })?;
            if lb.gwgroup != peering.gwgroup {
                return Err(invalid(format!(
                    "load balancer {} is on gateway group {}",
                    lb.name, lb.gwgroup
                )));
            }
            for listener in &peering.listeners {
                if !lb.listeners.iter().any(|l| &l.name == listener) {
                    return Err(invalid(format!(
                        "load balancer {} has no listener {listener}",
                        lb.name
                    )));
                }
            }

            let client = &peering.client.name;
            if vpcs.get_vpc(client).is_none() {
                return Err(invalid(format!("client {client} does not exist")));
            }
            if lb
                .reachable_backend_vpcs(&peering.listeners)
                .contains(client.as_str())
            {
                return Err(invalid(format!(
                    "client {client} is a backend VPC of load balancer {}",
                    lb.name
                )));
            }
            if peering.acl.is_some() {
                return Err(invalid(
                    "ACLs on load-balancer peerings are not supported yet".into(),
                ));
            }

            // only the load balancer's address can be presented differently, never the client's
            let manifest = peering.client.validate()?;
            if manifest
                .valexp()
                .iter()
                .any(|expose| expose.nat_config().is_some())
            {
                return Err(invalid(format!("client {client} cannot use NAT")));
            }

            let address = peering.presented.unwrap_or(lb.vip);
            if let Some(other) = presented.insert((client.as_str(), address), peering.name.as_str())
            {
                return Err(invalid(format!(
                    "{address} is already presented to {client} by peering {other}"
                )));
            }

            // the client sees the presented address, the backend VPCs see the client
            let side = |adv_prefixes, admission| ValidatedLbPeering {
                name: peering.name.clone(),
                gwgroup: peering.gwgroup.clone(),
                adv_prefixes,
                admission,
            };
            let admission = LbAdmission {
                load_balancer: lb.name.clone(),
                presented: address,
                ports: lb
                    .listeners
                    .iter()
                    .filter(|l| peering.listeners.is_empty() || peering.listeners.contains(&l.name))
                    .map(|l| l.port)
                    .collect(),
                client: manifest.clone(),
            };
            resolved.entry(client.clone()).or_default().push(side(
                vec![Prefix::from(IpAddr::V4(address))],
                Some(admission),
            ));
            let mut client_prefixes: Vec<Prefix> = manifest
                .valexp()
                .iter()
                .flat_map(ValidatedExpose::adv_prefixes)
                .collect();
            client_prefixes.sort_unstable();
            client_prefixes.dedup();
            for backend_vpc in lb.reachable_backend_vpcs(&peering.listeners) {
                resolved
                    .entry(backend_vpc.to_string())
                    .or_default()
                    .push(side(client_prefixes.clone(), None));
            }
        }
        Ok(resolved)
    }

    /// Validate every load balancer against the VPCs, and that no two share a VIP
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidLoadBalancer`] naming the load balancer at fault.
    pub fn validate(&self, vpcs: &ValidatedVpcTable) -> ConfigResult {
        let mut vips = BTreeMap::new();
        for lb in self.values() {
            lb.validate(vpcs)?;
            if let Some(other) = vips.insert(lb.vip, lb.name.as_str()) {
                return Err(ConfigError::InvalidLoadBalancer(format!(
                    "load balancers {other} and {} share vip {}",
                    lb.name, lb.vip
                )));
            }
        }
        Ok(())
    }
}

/// What a VPC sees of a load-balancer peering: the address of the load balancer for the client,
/// the client's prefixes for a backend VPC
#[derive(Clone, Debug, PartialEq)]
pub struct ValidatedLbPeering {
    name: String,
    gwgroup: GroupName,
    adv_prefixes: Vec<Prefix>,
    admission: Option<LbAdmission>,
}

impl ValidatedLbPeering {
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn gwgroup(&self) -> &GroupName {
        &self.gwgroup
    }

    /// The prefixes to advertise to the VPC
    #[must_use]
    pub fn adv_prefixes(&self) -> &[Prefix] {
        &self.adv_prefixes
    }

    /// What the VPC is admitted to, if it is the client of the peering
    #[must_use]
    pub fn admission(&self) -> Option<&LbAdmission> {
        self.admission.as_ref()
    }
}

/// What a client may connect to: the listeners of a load balancer, at the address it sees it at
#[derive(Clone, Debug, PartialEq)]
pub struct LbAdmission {
    load_balancer: String,
    presented: Ipv4Addr,
    ports: Vec<NonZero<u16>>,
    client: ValidatedManifest,
}

impl LbAdmission {
    /// The name of the load balancer
    #[must_use]
    pub fn load_balancer(&self) -> &str {
        &self.load_balancer
    }

    /// The address the client sees the load balancer at
    #[must_use]
    pub fn presented(&self) -> Ipv4Addr {
        self.presented
    }

    /// The ports of the listeners the client may reach
    #[must_use]
    pub fn ports(&self) -> &[NonZero<u16>] {
        &self.ports
    }

    /// The client's exposes: the addresses that may connect
    #[must_use]
    pub fn client(&self) -> &ValidatedManifest {
        &self.client
    }
}

/// A client network peered with a load balancer
#[derive(Clone, Debug, PartialEq)]
pub struct LbPeering {
    pub name: String,
    pub gwgroup: GroupName,
    /// The name of the load balancer, without the "lb." prefix
    pub load_balancer: String,
    /// The client network and its exposes
    pub client: VpcManifest,
    /// The listeners the client may reach, all of them if empty
    pub listeners: Vec<String>,
    /// The address the client sees the load balancer at, the VIP if none
    pub presented: Option<Ipv4Addr>,
    pub acl: Option<Acl>,
}

/// The peerings of clients with load balancers, by name
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LbPeeringTable(BTreeMap<String, LbPeering>);

impl LbPeeringTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a peering
    ///
    /// # Errors
    ///
    /// Fails if a peering with the same name exists already.
    pub fn add(&mut self, peering: LbPeering) -> ConfigResult {
        if self.0.contains_key(&peering.name) {
            return Err(ConfigError::InvalidLoadBalancer(format!(
                "duplicate peering {}",
                peering.name
            )));
        }
        self.0.insert(peering.name.clone(), peering);
        Ok(())
    }

    #[must_use]
    pub fn get(&self, name: &str) -> Option<&LbPeering> {
        self.0.get(name)
    }

    pub fn values(&self) -> impl Iterator<Item = &LbPeering> {
        self.0.values()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::external::overlay::acl::AclAction;
    use crate::external::overlay::vpc::{Vpc, VpcTable};
    use crate::external::overlay::vpcpeering::VpcExpose;
    use lpm::prefix::{Prefix, PrefixWithOptionalPorts};

    fn port(p: u16) -> NonZero<u16> {
        NonZero::new(p).unwrap()
    }

    fn lb(name: &str, vip: &str) -> LoadBalancer {
        LoadBalancer {
            name: name.to_string(),
            gwgroup: GroupName::new("default").unwrap(),
            vip: vip.parse().unwrap(),
            listeners: vec![LbListener {
                name: "http".to_string(),
                port: port(80),
                idle_timeout: Duration::from_secs(120),
                backends: vec![LbBackend {
                    vpc: "vpc-b".to_string(),
                    ip: "10.0.2.5".parse().unwrap(),
                    port: port(8080),
                    probe: None,
                }],
            }],
            probe: LbProbe {
                kind: LbProbeKind::Tcp { port: None },
                initial_delay: Duration::ZERO,
                period: Duration::from_secs(5),
                timeout: Duration::from_secs(2),
                success_threshold: NonZero::new(1).unwrap(),
                failure_threshold: NonZero::new(3).unwrap(),
            },
            probe_sources: BTreeMap::new(),
        }
    }

    fn validate(lbs: Vec<LoadBalancer>) -> ConfigResult {
        let mut table = LoadBalancerTable::new();
        for lb in lbs {
            table.add(lb)?;
        }
        table.validate(&vpcs())
    }

    fn vpcs() -> ValidatedVpcTable {
        let mut vpcs = VpcTable::new();
        vpcs.add(Vpc::new("vpc-a", "CCCCC", 3002).unwrap()).unwrap();
        vpcs.add(Vpc::new("vpc-b", "AAAAA", 3000).unwrap()).unwrap();
        vpcs.add(Vpc::new("vpc-c", "BBBBB", 3001).unwrap()).unwrap();
        vpcs.validate().unwrap()
    }

    fn v4(cidr: &str) -> PrefixWithOptionalPorts {
        PrefixWithOptionalPorts::from(Prefix::from(cidr))
    }

    /// A peering of `client`, exposing 10.0.1.0/24, with the load balancer `lb`
    fn peering(name: &str, client: &str, lb: &str) -> LbPeering {
        let mut manifest = VpcManifest::new(client);
        manifest.add_exposes([VpcExpose::empty().ip(v4("10.0.1.0/24"))]);
        LbPeering {
            name: name.to_string(),
            gwgroup: GroupName::new("default").unwrap(),
            load_balancer: lb.to_string(),
            client: manifest,
            listeners: Vec::new(),
            presented: None,
            acl: None,
        }
    }

    fn validate_peerings(peerings: Vec<LbPeering>) -> ConfigResult {
        let mut lbs = LoadBalancerTable::new();
        lbs.add(lb("web", "144.100.0.5")).unwrap();
        lbs.add(lb("web2", "144.100.0.6")).unwrap();
        let mut table = LbPeeringTable::new();
        for peering in peerings {
            table.add(peering)?;
        }
        lbs.validate_peerings(&table, &vpcs()).map(|_| ())
    }

    #[track_caller]
    fn assert_invalid(result: ConfigResult, what: &str) {
        let err = result.expect_err("should be invalid");
        assert!(
            err.to_string().contains(what),
            "{err} should mention {what}"
        );
    }

    #[test]
    fn a_load_balancer_validates() {
        validate(vec![lb("web", "144.100.0.5"), lb("dns", "144.100.0.6")]).unwrap();
    }

    #[test]
    fn the_backend_key_matches_fabric() {
        let lb = lb("web", "144.100.0.5");
        assert_eq!(lb.listeners[0].backends[0].key(), "vpc-b/10.0.2.5:8080");
    }

    #[test]
    fn a_shared_vip_is_refused() {
        assert_invalid(
            validate(vec![lb("web", "144.100.0.5"), lb("dns", "144.100.0.5")]),
            "share vip",
        );
    }

    #[test]
    fn a_duplicate_name_is_refused() {
        assert_invalid(
            validate(vec![lb("web", "144.100.0.5"), lb("web", "144.100.0.6")]),
            "duplicate load balancer",
        );
    }

    #[test]
    fn listeners_are_checked() {
        let mut none = lb("web", "144.100.0.5");
        none.listeners.clear();
        assert_invalid(validate(vec![none]), "no listeners");

        let mut same_port = lb("web", "144.100.0.5");
        let mut other = same_port.listeners[0].clone();
        other.name = "other".to_string();
        same_port.listeners.push(other);
        assert_invalid(validate(vec![same_port]), "duplicate listener port");

        let mut empty = lb("web", "144.100.0.5");
        empty.listeners[0].backends.clear();
        assert_invalid(validate(vec![empty]), "has no backends");
    }

    #[test]
    fn backends_are_checked() {
        let mut unknown_vpc = lb("web", "144.100.0.5");
        unknown_vpc.listeners[0].backends[0].vpc = "vpc-x".to_string();
        assert_invalid(
            validate(vec![unknown_vpc]),
            "backend VPC vpc-x does not exist",
        );

        let mut duplicate = lb("web", "144.100.0.5");
        let backend = duplicate.listeners[0].backends[0].clone();
        duplicate.listeners[0].backends.push(backend);
        assert_invalid(validate(vec![duplicate]), "duplicate backend");

        let mut icmp_port = lb("web", "144.100.0.5");
        icmp_port.probe.kind = LbProbeKind::Icmp;
        icmp_port.listeners[0].backends[0].probe = Some(LbProbeTarget {
            ip: None,
            port: Some(port(9000)),
        });
        assert_invalid(validate(vec![icmp_port]), "icmp");
    }

    #[test]
    fn probe_sources_are_for_backend_vpcs() {
        let mut stray = lb("web", "144.100.0.5");
        stray
            .probe_sources
            .insert("vpc-c".to_string(), "10.200.1.1".parse().unwrap());
        assert_invalid(validate(vec![stray]), "probe source for vpc-c");
    }

    #[test]
    fn a_client_peering_validates() {
        let mut http = peering("vpc-a--web", "vpc-a", "web");
        http.listeners = vec!["http".to_string()];
        validate_peerings(vec![http, peering("vpc-c--web", "vpc-c", "web")]).unwrap();
    }

    #[test]
    fn a_peering_refers_to_an_existing_load_balancer_and_listener() {
        assert_invalid(
            validate_peerings(vec![peering("p", "vpc-a", "dns")]),
            "load balancer dns does not exist",
        );

        let mut ssh = peering("p", "vpc-a", "web");
        ssh.listeners = vec!["ssh".to_string()];
        assert_invalid(validate_peerings(vec![ssh]), "has no listener ssh");

        let mut other_group = peering("p", "vpc-a", "web");
        other_group.gwgroup = GroupName::new("other").unwrap();
        assert_invalid(
            validate_peerings(vec![other_group]),
            "is on gateway group default",
        );
    }

    #[test]
    fn a_client_is_checked() {
        assert_invalid(
            validate_peerings(vec![peering("p", "vpc-x", "web")]),
            "client vpc-x does not exist",
        );
        assert_invalid(
            validate_peerings(vec![peering("p", "vpc-b", "web")]),
            "is a backend VPC",
        );

        let mut masquerade = peering("p", "vpc-a", "web");
        masquerade.client = VpcManifest::new("vpc-a");
        masquerade.client.add_exposes([VpcExpose::empty()
            .ip(v4("10.0.1.0/24"))
            .make_masquerade(None)
            .unwrap()
            .as_range(v4("192.168.0.1/32"))
            .unwrap()]);
        assert_invalid(validate_peerings(vec![masquerade]), "cannot use NAT");

        let mut static_nat = peering("p", "vpc-a", "web");
        static_nat.client = VpcManifest::new("vpc-a");
        static_nat.client.add_exposes([VpcExpose::empty()
            .make_static_nat()
            .unwrap()
            .ip(v4("10.0.1.0/24"))
            .as_range(v4("192.168.0.0/24"))
            .unwrap()]);
        assert_invalid(validate_peerings(vec![static_nat]), "cannot use NAT");

        let mut acl = peering("p", "vpc-a", "web");
        acl.acl = Some(Acl::new(AclAction::Deny, vec![]));
        assert_invalid(
            validate_peerings(vec![acl]),
            "ACLs on load-balancer peerings",
        );
    }

    #[test]
    fn an_address_is_presented_to_a_client_once() {
        let mut same = peering("vpc-a--web2", "vpc-a", "web2");
        same.presented = Some("144.100.0.5".parse().unwrap());
        assert_invalid(
            validate_peerings(vec![peering("vpc-a--web", "vpc-a", "web"), same.clone()]),
            "144.100.0.5 is already presented to vpc-a",
        );

        // another client may see the same address
        same.client.name = "vpc-c".to_string();
        validate_peerings(vec![peering("vpc-a--web", "vpc-a", "web"), same]).unwrap();
    }

    #[test]
    fn a_peering_is_resolved_for_its_client_and_backend_vpcs() {
        let mut lbs = LoadBalancerTable::new();
        lbs.add(lb("web", "144.100.0.5")).unwrap();
        let mut table = LbPeeringTable::new();
        table.add(peering("vpc-a--web", "vpc-a", "web")).unwrap();

        let resolved = lbs.validate_peerings(&table, &vpcs()).unwrap();
        let prefixes = |vpc: &str| -> Vec<Prefix> {
            resolved[vpc]
                .iter()
                .flat_map(|p| p.adv_prefixes().iter().copied())
                .collect()
        };
        assert_eq!(prefixes("vpc-a"), vec![Prefix::from("144.100.0.5/32")]);
        assert_eq!(prefixes("vpc-b"), vec![Prefix::from("10.0.1.0/24")]);
        assert!(!resolved.contains_key("vpc-c"));

        // only the client is admitted, to the listeners it may reach
        let admission = resolved["vpc-a"][0].admission().unwrap();
        assert_eq!(admission.load_balancer(), "web");
        assert_eq!(admission.presented(), Ipv4Addr::new(144, 100, 0, 5));
        assert_eq!(admission.ports(), &[port(80)]);
        assert!(resolved["vpc-b"][0].admission().is_none());
    }
}
