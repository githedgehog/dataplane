// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Load balancers: a VIP whose connections are spread over backends in VPCs

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::num::NonZero;
use std::time::Duration;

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

    fn invalid(&self, what: &str) -> ConfigError {
        ConfigError::Invalid(format!("load balancer {}: {what}", self.name))
    }

    /// Check the load balancer on its own and against the VPCs, `vpc_exists` tells if a VPC is configured
    fn validate(&self, vpc_exists: &impl Fn(&str) -> bool) -> ConfigResult {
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
                if !vpc_exists(backend.vpc.as_str()) {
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
            return Err(ConfigError::Invalid(format!(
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

    /// Validate every load balancer, and that no two share a VIP; `vpc_exists` tells if a VPC is configured
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Invalid`] naming the load balancer at fault.
    pub fn validate(&self, vpc_exists: impl Fn(&str) -> bool) -> ConfigResult {
        let mut vips = BTreeMap::new();
        for lb in self.values() {
            lb.validate(&vpc_exists)?;
            if let Some(other) = vips.insert(lb.vip, lb.name.as_str()) {
                return Err(ConfigError::Invalid(format!(
                    "load balancers {other} and {} share vip {}",
                    lb.name, lb.vip
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(p: u16) -> NonZero<u16> {
        NonZero::new(p).unwrap()
    }

    fn lb(name: &str, vip: &str) -> LoadBalancer {
        LoadBalancer {
            name: name.to_string(),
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
        table.validate(|vpc| vpc == "vpc-b" || vpc == "vpc-c")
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
}
