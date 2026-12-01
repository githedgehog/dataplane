// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Converter for the load balancers of the gateway agent spec

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::num::NonZero;
use std::time::Duration;

use k8s_intf::gateway_agent_crd::{
    GatewayAgentLoadBalancers, GatewayAgentLoadBalancersListeners,
    GatewayAgentLoadBalancersListenersBackends, GatewayAgentLoadBalancersProbe,
    GatewayAgentPeerings, GatewayAgentPeeringsPeering, GatewayAgentSpec,
};
use lpm::prefix::Prefix;

use crate::converters::k8s::FromK8sConversionError;
use crate::converters::k8s::config::{SubnetMap, VpcSubnetMap};
use crate::converters::strings::parse_address_v4;
use crate::external::loadbalancer::{
    LbBackend, LbListener, LbPeering, LbPeeringTable, LbProbe, LbProbeKind, LbProbeTarget,
    LoadBalancer, LoadBalancerTable,
};
use crate::external::names::GroupName;
use crate::external::overlay::acl::Acl;
use crate::external::overlay::vpcpeering::VpcManifest;

/// The prefix of a load-balancer member of a peering, as "ext." is of an External
pub(crate) const LB_PEER_PREFIX: &str = "lb.";

// The defaults fabric fills in, for an agent written without them
const DEFAULT_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_PROBE_PERIOD_SECONDS: u32 = 5;
const DEFAULT_PROBE_TIMEOUT_SECONDS: u32 = 2;
const DEFAULT_PROBE_SUCCESS_THRESHOLD: u32 = 1;
const DEFAULT_PROBE_FAILURE_THRESHOLD: u32 = 3;

fn ipv4(value: Option<&String>, what: &str) -> Result<Ipv4Addr, FromK8sConversionError> {
    let value = value.ok_or_else(|| FromK8sConversionError::MissingData(what.to_string()))?;
    parse_address_v4(value)
        .map_err(|e| FromK8sConversionError::InvalidData(format!("{what} {value}: {e}")))
}

fn port(value: u64, what: &str) -> Result<NonZero<u16>, FromK8sConversionError> {
    u16::try_from(value)
        .ok()
        .and_then(NonZero::new)
        .ok_or_else(|| FromK8sConversionError::InvalidData(format!("{what} {value}")))
}

fn optional_port(
    value: Option<u64>,
    what: &str,
) -> Result<Option<NonZero<u16>>, FromK8sConversionError> {
    value.map(|value| port(value, what)).transpose()
}

fn not_supported(what: &str) -> FromK8sConversionError {
    FromK8sConversionError::NotAllowed(format!("{what} is not supported yet"))
}

fn seconds(
    value: Option<u32>,
    default: u32,
    what: &str,
) -> Result<Duration, FromK8sConversionError> {
    match value.unwrap_or(default) {
        0 => Err(FromK8sConversionError::InvalidData(format!(
            "{what} must be positive"
        ))),
        secs => Ok(Duration::from_secs(u64::from(secs))),
    }
}

fn threshold(
    value: Option<u32>,
    default: u32,
    what: &str,
) -> Result<NonZero<u32>, FromK8sConversionError> {
    NonZero::new(value.unwrap_or(default))
        .ok_or_else(|| FromK8sConversionError::InvalidData(format!("{what} must be positive")))
}

fn probe(
    probe: Option<&GatewayAgentLoadBalancersProbe>,
) -> Result<LbProbe, FromK8sConversionError> {
    // the generated types have no Default, so read through the option
    let get = |field: fn(&GatewayAgentLoadBalancersProbe) -> Option<u32>| probe.and_then(field);

    if probe.is_some_and(|p| p.http.is_some()) {
        return Err(not_supported("http probe"));
    }
    let kind = match (
        probe.and_then(|p| p.tcp.as_ref()),
        probe.and_then(|p| p.icmp.as_ref()),
    ) {
        (Some(_), Some(_)) => {
            return Err(FromK8sConversionError::InvalidData(
                "probe sets both tcp and icmp".to_string(),
            ));
        }
        (Some(tcp), None) => LbProbeKind::Tcp {
            port: optional_port(tcp.port, "probe port")?,
        },
        (None, Some(_)) => LbProbeKind::Icmp,
        (None, None) => LbProbeKind::Tcp { port: None },
    };

    Ok(LbProbe {
        kind,
        initial_delay: Duration::from_secs(u64::from(
            get(|p| p.initial_delay_seconds).unwrap_or(0),
        )),
        period: seconds(
            get(|p| p.period_seconds),
            DEFAULT_PROBE_PERIOD_SECONDS,
            "probe period",
        )?,
        timeout: seconds(
            get(|p| p.timeout_seconds),
            DEFAULT_PROBE_TIMEOUT_SECONDS,
            "probe timeout",
        )?,
        success_threshold: threshold(
            get(|p| p.success_threshold),
            DEFAULT_PROBE_SUCCESS_THRESHOLD,
            "probe success threshold",
        )?,
        failure_threshold: threshold(
            get(|p| p.failure_threshold),
            DEFAULT_PROBE_FAILURE_THRESHOLD,
            "probe failure threshold",
        )?,
    })
}

fn backend(
    backend: &GatewayAgentLoadBalancersListenersBackends,
) -> Result<LbBackend, FromK8sConversionError> {
    if backend.weight.is_some_and(|weight| weight != 0) {
        return Err(not_supported("backend weight"));
    }
    if backend.params.is_some() {
        return Err(not_supported("backend params"));
    }
    let probe = backend
        .probe
        .as_ref()
        .map(|probe| {
            if probe.http.is_some() {
                return Err(not_supported("backend http probe"));
            }
            Ok(LbProbeTarget {
                ip: probe
                    .ip
                    .as_ref()
                    .map(|ip| ipv4(Some(ip), "backend probe ip"))
                    .transpose()?,
                port: optional_port(probe.port, "backend probe port")?,
            })
        })
        .transpose()?;

    Ok(LbBackend {
        vpc: backend
            .vpc
            .clone()
            .ok_or_else(|| FromK8sConversionError::MissingData("backend vpc".to_string()))?,
        ip: ipv4(backend.ip.as_ref(), "backend ip")?,
        port: port(
            backend
                .port
                .ok_or_else(|| FromK8sConversionError::MissingData("backend port".to_string()))?,
            "backend port",
        )?,
        probe,
    })
}

fn listener(
    listener: &GatewayAgentLoadBalancersListeners,
) -> Result<LbListener, FromK8sConversionError> {
    let name = listener
        .name
        .clone()
        .ok_or_else(|| FromK8sConversionError::MissingData("listener name".to_string()))?;
    let protocol = listener.protocol.as_ref().ok_or_else(|| {
        FromK8sConversionError::MissingData(format!("protocol of listener {name}"))
    })?;
    if protocol.udp.is_some() {
        return Err(not_supported("udp listener"));
    }
    let tcp = protocol.tcp.as_ref().ok_or_else(|| {
        FromK8sConversionError::MissingData(format!("tcp protocol of listener {name}"))
    })?;

    Ok(LbListener {
        port: port(
            listener.port.ok_or_else(|| {
                FromK8sConversionError::MissingData(format!("port of listener {name}"))
            })?,
            "listener port",
        )?,
        idle_timeout: tcp
            .idle_timeout
            .map_or(DEFAULT_TCP_IDLE_TIMEOUT, Duration::from),
        backends: listener
            .backends
            .iter()
            .flatten()
            .map(backend)
            .collect::<Result<_, _>>()?,
        name,
    })
}

fn load_balancer(
    name: &str,
    lb: &GatewayAgentLoadBalancers,
) -> Result<LoadBalancer, FromK8sConversionError> {
    let in_lb = |e: FromK8sConversionError| match e {
        FromK8sConversionError::MissingData(what) => {
            FromK8sConversionError::MissingData(format!("load balancer {name}: {what}"))
        }
        FromK8sConversionError::InvalidData(what) => {
            FromK8sConversionError::InvalidData(format!("load balancer {name}: {what}"))
        }
        FromK8sConversionError::NotAllowed(what) => {
            FromK8sConversionError::NotAllowed(format!("load balancer {name}: {what}"))
        }
        other => other,
    };

    if lb.r#type.as_ref().is_some_and(|t| t.proxy.is_some()) {
        return Err(in_lb(not_supported("proxy type")));
    }
    if lb.method.as_ref().is_some_and(|m| m.weighted.is_some()) {
        return Err(in_lb(not_supported("weighted method")));
    }

    let probe_sources: BTreeMap<String, Ipv4Addr> = lb
        .probe_sources
        .iter()
        .flatten()
        .map(|(vpc, ip)| Ok((vpc.clone(), ipv4(Some(ip), "probe source")?)))
        .collect::<Result<_, FromK8sConversionError>>()
        .map_err(in_lb)?;

    let gwgroup = lb
        .gateway_group
        .as_ref()
        .ok_or_else(|| FromK8sConversionError::MissingData("gateway group".to_string()))
        .map_err(in_lb)?;

    Ok(LoadBalancer {
        name: name.to_string(),
        gwgroup: GroupName::new(gwgroup)?,
        vip: ipv4(lb.vip.as_ref(), "vip").map_err(in_lb)?,
        listeners: lb
            .listeners
            .iter()
            .flatten()
            .map(listener)
            .collect::<Result<_, _>>()
            .map_err(in_lb)?,
        probe: probe(lb.probe.as_ref()).map_err(in_lb)?,
        probe_sources,
    })
}

/// Tell if a peering has a load-balancer member; such peerings aren't VPC peerings
pub(crate) fn is_lb_peering(peering: &GatewayAgentPeerings) -> bool {
    peering
        .peering
        .iter()
        .flatten()
        .any(|(member, _)| member.starts_with(LB_PEER_PREFIX))
}

/// The address the client sees the load balancer at, from the as of the load-balancer member
fn presented(
    name: &str,
    entry: &GatewayAgentPeeringsPeering,
) -> Result<Option<Ipv4Addr>, FromK8sConversionError> {
    let Some(cidr) = entry
        .expose
        .iter()
        .flatten()
        .flat_map(|expose| expose.r#as.iter().flatten())
        .find_map(|r#as| r#as.cidr.as_ref())
    else {
        return Ok(None);
    };
    let prefix = cidr.parse::<Prefix>().map_err(|e| {
        FromK8sConversionError::InvalidData(format!("as {cidr} of peering {name}: {e}"))
    })?;
    match prefix.as_address() {
        std::net::IpAddr::V4(addr) if prefix.length() == 32 => Ok(Some(addr)),
        _ => Err(FromK8sConversionError::InvalidData(format!(
            "as {cidr} of peering {name} has to be an IPv4 /32"
        ))),
    }
}

fn lb_peering(
    vpc_subnets: &VpcSubnetMap,
    name: &str,
    peering: &GatewayAgentPeerings,
) -> Result<LbPeering, FromK8sConversionError> {
    let gwgroup = peering.gateway_group.as_ref().ok_or_else(|| {
        FromK8sConversionError::MissingData(format!("gateway group of peering {name}"))
    })?;
    let members = peering
        .peering
        .as_ref()
        .ok_or_else(|| FromK8sConversionError::MissingData(format!("members of peering {name}")))?;
    if members.len() != 2 {
        return Err(FromK8sConversionError::MissingData(format!(
            "peering {name} must have 2 members, found {}",
            members.len()
        )));
    }
    let (lb_member, lb_entry) = members
        .iter()
        .find(|(member, _)| member.starts_with(LB_PEER_PREFIX))
        .ok_or_else(|| {
            FromK8sConversionError::MissingData(format!("load balancer of peering {name}"))
        })?;
    let (client, client_entry) = members
        .iter()
        .find(|(member, _)| !member.starts_with(LB_PEER_PREFIX))
        .ok_or_else(|| {
            FromK8sConversionError::NotAllowed(format!("peering {name} has two load balancers"))
        })?;

    let empty = SubnetMap::new();
    let subnets = vpc_subnets.get(client).unwrap_or(&empty);
    let acl = peering
        .acl
        .as_ref()
        .map(|acl| Acl::try_from((vpc_subnets, client.as_str(), lb_member.as_str(), acl)))
        .transpose()?;

    Ok(LbPeering {
        name: name.to_string(),
        gwgroup: GroupName::new(gwgroup)?,
        load_balancer: lb_member.trim_start_matches(LB_PEER_PREFIX).to_string(),
        client: VpcManifest::try_from((subnets, client.as_str(), client_entry))?,
        listeners: lb_entry.listeners.clone().unwrap_or_default(),
        presented: presented(name, lb_entry)?,
        acl,
    })
}

impl TryFrom<&GatewayAgentSpec> for LbPeeringTable {
    type Error = FromK8sConversionError;

    fn try_from(spec: &GatewayAgentSpec) -> Result<Self, Self::Error> {
        let mut table = LbPeeringTable::new();
        let Some(peerings) = spec.peerings.as_ref() else {
            return Ok(table);
        };
        let vpc_subnets = match spec.vpcs.as_ref() {
            Some(vpcs) => super::overlay::extract_subnets(vpcs)?,
            None => VpcSubnetMap::new(),
        };
        for (name, peering) in peerings
            .iter()
            .filter(|(_, peering)| is_lb_peering(peering))
        {
            table.add(lb_peering(&vpc_subnets, name, peering)?)?;
        }
        Ok(table)
    }
}

impl TryFrom<&GatewayAgentSpec> for LoadBalancerTable {
    type Error = FromK8sConversionError;

    fn try_from(spec: &GatewayAgentSpec) -> Result<Self, Self::Error> {
        let mut table = LoadBalancerTable::new();
        for (name, lb) in spec.load_balancers.iter().flatten() {
            table.add(load_balancer(name, lb)?)?;
        }
        Ok(table)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::{Value, json};

    use super::*;

    fn table(lb: &Value) -> Result<LoadBalancerTable, FromK8sConversionError> {
        let spec: GatewayAgentSpec =
            serde_json::from_value(json!({ "loadBalancers": { "web": lb } })).unwrap();
        LoadBalancerTable::try_from(&spec)
    }

    fn minimal() -> Value {
        json!({
            "gatewayGroup": "default",
            "vip": "144.100.0.5",
            "listeners": [{
                "name": "http",
                "port": 8080,
                "protocol": { "tcp": {} },
                "backends": [{ "vpc": "vpc-b", "ip": "10.0.2.5", "port": 8080 }],
            }],
        })
    }

    #[track_caller]
    fn assert_refused(lb: &Value, what: &str) {
        let err = table(lb).expect_err("should be refused");
        assert!(
            err.to_string().contains(what),
            "{err} should mention {what}"
        );
    }

    #[test]
    fn no_load_balancers() {
        let spec: GatewayAgentSpec = serde_json::from_value(json!({})).unwrap();
        assert!(LoadBalancerTable::try_from(&spec).unwrap().is_empty());
    }

    #[test]
    fn a_minimal_load_balancer_gets_the_defaults() {
        let table = table(&minimal()).unwrap();
        let lb = table.get("web").unwrap();

        assert_eq!(lb.vip, Ipv4Addr::new(144, 100, 0, 5));
        assert_eq!(lb.listeners.len(), 1);
        let listener = &lb.listeners[0];
        assert_eq!(listener.port.get(), 8080);
        assert_eq!(listener.idle_timeout, DEFAULT_TCP_IDLE_TIMEOUT);
        assert_eq!(listener.backends[0].key(), "vpc-b/10.0.2.5:8080");
        assert_eq!(lb.probe.kind, LbProbeKind::Tcp { port: None });
        assert_eq!(lb.probe.period, Duration::from_secs(5));
        assert_eq!(lb.probe.failure_threshold.get(), 3);
    }

    #[test]
    fn what_fabric_fills_in_is_taken() {
        let mut lb = minimal();
        lb["probe"] = json!({ "icmp": {}, "periodSeconds": 10 });
        lb["probeSources"] = json!({ "vpc-b": "10.200.1.1" });
        lb["listeners"][0]["protocol"]["tcp"] = json!({ "idleTimeout": "5m" });
        lb["listeners"][0]["backends"][0]["probe"] = json!({ "ip": "10.0.2.50", "port": 9000 });

        let table = table(&lb).unwrap();
        let lb = table.get("web").unwrap();
        assert_eq!(lb.probe.kind, LbProbeKind::Icmp);
        assert_eq!(lb.probe.period, Duration::from_secs(10));
        assert_eq!(lb.probe_sources["vpc-b"], Ipv4Addr::new(10, 200, 1, 1));
        assert_eq!(lb.listeners[0].idle_timeout, Duration::from_secs(300));
        assert_eq!(
            lb.listeners[0].backends[0].probe,
            Some(LbProbeTarget {
                ip: Some(Ipv4Addr::new(10, 0, 2, 50)),
                port: NonZero::new(9000),
            })
        );
    }

    #[test]
    fn reserved_members_are_refused() {
        let mut udp = minimal();
        udp["listeners"][0]["protocol"] = json!({ "udp": {} });
        assert_refused(&udp, "udp listener");
        let mut weight = minimal();
        weight["listeners"][0]["backends"][0]["weight"] = json!(2);
        assert_refused(&weight, "backend weight");
        let mut params = minimal();
        params["listeners"][0]["backends"][0]["params"] = json!({});
        assert_refused(&params, "backend params");
        let mut proxy = minimal();
        proxy["type"] = json!({ "proxy": {} });
        assert_refused(&proxy, "proxy type");
        let mut weighted = minimal();
        weighted["method"] = json!({ "weighted": {} });
        assert_refused(&weighted, "weighted method");
        let mut http = minimal();
        http["probe"] = json!({ "http": { "path": "/health" } });
        assert_refused(&http, "http probe");
    }

    #[test]
    fn bad_values_are_refused() {
        let mut v6 = minimal();
        v6["vip"] = json!("2001:db8::1");
        assert_refused(&v6, "vip");
        let mut big_port = minimal();
        big_port["listeners"][0]["port"] = json!(70000);
        assert_refused(&big_port, "listener port 70000");
        let mut zero_port = minimal();
        zero_port["listeners"][0]["backends"][0]["port"] = json!(0);
        assert_refused(&zero_port, "backend port 0");
        let mut both = minimal();
        both["probe"] = json!({ "tcp": {}, "icmp": {} });
        assert_refused(&both, "both tcp and icmp");
        let mut no_vip = minimal();
        no_vip.as_object_mut().unwrap().remove("vip");
        assert_refused(&no_vip, "load balancer web: vip");
    }

    fn lb_peerings(peerings: &Value) -> Result<LbPeeringTable, FromK8sConversionError> {
        let spec: GatewayAgentSpec = serde_json::from_value(json!({
            "vpcs": { "vpc-a": { "subnets": { "frontend": { "cidr": "10.0.1.0/24" } } } },
            "peerings": peerings,
        }))
        .unwrap();
        LbPeeringTable::try_from(&spec)
    }

    fn client_of_web() -> Value {
        json!({
            "gatewayGroup": "default",
            "peering": {
                "vpc-a": { "expose": [{ "ips": [{ "vpcSubnet": "frontend" }] }] },
                "lb.web": { "listeners": ["http"] },
            },
        })
    }

    #[track_caller]
    fn assert_peering_refused(peering: &Value, what: &str) {
        let err = lb_peerings(&json!({ "vpc-a--web": peering })).expect_err("should be refused");
        assert!(
            err.to_string().contains(what),
            "{err} should mention {what}"
        );
    }

    #[test]
    fn a_load_balancer_has_its_group() {
        let table = table(&minimal()).unwrap();
        assert_eq!(table.get("web").unwrap().gwgroup.to_string(), "default");

        let mut no_group = minimal();
        no_group.as_object_mut().unwrap().remove("gatewayGroup");
        assert_refused(&no_group, "gateway group");
    }

    #[test]
    fn only_peerings_with_a_load_balancer_are_taken() {
        let table = lb_peerings(&json!({
            "vpc-a--web": client_of_web(),
            "vpc-a--vpc-b": {
                "gatewayGroup": "default",
                "peering": {
                    "vpc-a": { "expose": [{ "ips": [{ "cidr": "10.0.1.0/24" }] }] },
                    "vpc-b": { "expose": [{ "ips": [{ "cidr": "10.0.2.0/24" }] }] },
                },
            },
        }))
        .unwrap();

        assert_eq!(table.len(), 1);
        let peering = table.get("vpc-a--web").unwrap();
        assert_eq!(peering.load_balancer, "web");
        assert_eq!(peering.client.name, "vpc-a");
        assert_eq!(peering.listeners, vec!["http".to_string()]);
        assert_eq!(peering.presented, None);
    }

    #[test]
    fn a_load_balancer_may_be_presented_as_another_address() {
        let mut peering = client_of_web();
        peering["peering"]["lb.web"]["expose"] =
            json!([{ "as": [{ "cidr": "10.99.0.5/32" }], "nat": { "static": {} } }]);
        let table = lb_peerings(&json!({ "vpc-a--web": peering })).unwrap();
        assert_eq!(
            table.get("vpc-a--web").unwrap().presented,
            Some(Ipv4Addr::new(10, 99, 0, 5))
        );
    }

    #[test]
    fn bad_peerings_are_refused() {
        let mut prefix = client_of_web();
        prefix["peering"]["lb.web"]["expose"] =
            json!([{ "as": [{ "cidr": "10.99.0.0/24" }], "nat": { "static": {} } }]);
        assert_peering_refused(&prefix, "has to be an IPv4 /32");

        let mut two = client_of_web();
        two["peering"] = json!({ "lb.web": {}, "lb.dns": {} });
        assert_peering_refused(&two, "has two load balancers");

        let mut no_group = client_of_web();
        no_group.as_object_mut().unwrap().remove("gatewayGroup");
        assert_peering_refused(&no_group, "gateway group of peering vpc-a--web");
    }
}
