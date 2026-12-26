// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Load balancers: their ids, and the listener table of the load-balancing stage

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use config::external::loadbalancer::LoadBalancerTable;
use config::external::overlay::vpc::ValidatedVpcTable;
use config::{ConfigError, ConfigResult, GenId};
use flow_entry::flow_table::FlowTable;
use lb::{DuplicateListener, LbBackend, LbListener, LbTable, LbTableWriter, ListenerKey};
use net::ip::UnicastIpAddr;
use net::packet::{LbId, VpcDiscriminant};

#[allow(unused)]
use tracing::debug;

/// The ids of the load balancers of a configuration, by name
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct LbIds(BTreeMap<String, LbId>);

impl LbIds {
    /// The id of the load balancer `name`
    pub(crate) fn get(&self, name: &str) -> Option<LbId> {
        self.0.get(name).copied()
    }

    /// The ids, by name
    pub(crate) fn as_map(&self) -> &BTreeMap<String, LbId> {
        &self.0
    }
}

/// No load-balancer id is left
#[derive(Debug, thiserror::Error)]
#[error("no load-balancer id left")]
pub(crate) struct LbIdsExhausted;

/// Gives each load balancer, by name, an id that it keeps while it exists.
///
/// Ids are local to this gateway. They are not reused right away, so that the flows of a removed
/// load balancer cannot be taken for those of a new one.
#[derive(Debug)]
pub(crate) struct LbIdAllocator {
    ids: LbIds,
    next: u32,
}

impl Default for LbIdAllocator {
    fn default() -> Self {
        Self {
            ids: LbIds::default(),
            next: 1,
        }
    }
}

impl LbIdAllocator {
    /// The ids of the load balancers `names`: those they had, new ones for the others. The load
    /// balancers not listed lose their ids.
    pub(crate) fn assign<'a>(
        &mut self,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<LbIds, LbIdsExhausted> {
        let names: BTreeSet<&str> = names.into_iter().collect();
        let mut ids: BTreeMap<String, LbId> = names
            .iter()
            .filter_map(|name| Some((name.to_string(), self.ids.get(name)?)))
            .collect();
        let mut used: BTreeSet<LbId> = ids.values().copied().collect();
        for name in names {
            if !ids.contains_key(name) {
                let id = self.fresh(&used)?;
                used.insert(id);
                ids.insert(name.to_string(), id);
            }
        }
        self.ids = LbIds(ids);
        Ok(self.ids.clone())
    }

    /// The next id not in `used`
    fn fresh(&mut self, used: &BTreeSet<LbId>) -> Result<LbId, LbIdsExhausted> {
        if !u32::try_from(used.len()).is_ok_and(|used| used < LbId::MAX) {
            return Err(LbIdsExhausted);
        }
        loop {
            let candidate = LbId::new_checked(self.next).map_err(|_| LbIdsExhausted)?;
            self.next = if self.next == LbId::MAX {
                1
            } else {
                self.next + 1
            };
            if !used.contains(&candidate) {
                return Ok(candidate);
            }
        }
    }
}

/// Why the listener table could not be built
#[derive(Debug, thiserror::Error)]
pub(crate) enum LbTableError {
    #[error("load balancer {0} has no id")]
    NoId(String),
    #[error("load balancer {lb}: backend VPC {vpc} does not exist")]
    UnknownVpc { lb: String, vpc: String },
    #[error("load balancer {lb}: backend address {ip} is not unicast")]
    NotUnicast { lb: String, ip: IpAddr },
    #[error(transparent)]
    Duplicate(#[from] DuplicateListener),
}

/// The listener table of the load balancers `lbs`, with their `ids`
pub(crate) fn build_lb_table(
    lbs: &LoadBalancerTable,
    vpcs: &ValidatedVpcTable,
    ids: &LbIds,
) -> Result<LbTable, LbTableError> {
    let mut table = LbTable::new();
    for lb in lbs.values() {
        let id = ids
            .get(&lb.name)
            .ok_or_else(|| LbTableError::NoId(lb.name.clone()))?;
        for listener in &lb.listeners {
            let backends = listener
                .backends
                .iter()
                .map(|backend| {
                    let vpc =
                        vpcs.get_vpc(&backend.vpc)
                            .ok_or_else(|| LbTableError::UnknownVpc {
                                lb: lb.name.clone(),
                                vpc: backend.vpc.clone(),
                            })?;
                    let ip = IpAddr::V4(backend.ip);
                    let ip = UnicastIpAddr::try_from(ip).map_err(|_| LbTableError::NotUnicast {
                        lb: lb.name.clone(),
                        ip,
                    })?;
                    Ok(LbBackend {
                        vpcd: VpcDiscriminant::from_vni(vpc.vni()),
                        ip,
                        port: backend.port,
                    })
                })
                .collect::<Result<Vec<_>, LbTableError>>()?;
            let key = ListenerKey {
                lb: id,
                port: listener.port,
            };
            table.add(key, LbListener::new(backends, listener.idle_timeout))?;
        }
    }
    Ok(table)
}

/// Publish the listener table of `lbs`, and migrate the load-balanced flows to `genid`
pub(crate) fn apply_lb_config(
    lbs: &LoadBalancerTable,
    vpcs: &ValidatedVpcTable,
    ids: &LbIds,
    flow_table: &FlowTable,
    lb_w: &LbTableWriter,
    genid: GenId,
) -> ConfigResult {
    let table = build_lb_table(lbs, vpcs, ids)
        .map_err(|e| ConfigError::InvalidLoadBalancer(e.to_string()))?;
    debug!("Load-balancing table built with {} listeners", table.len());
    lb_w.update(table, flow_table, genid);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use config::external::loadbalancer::{
        LbBackend as ConfigBackend, LbListener as ConfigListener, LbProbe, LbProbeKind,
        LoadBalancer,
    };
    use config::external::names::GroupName;
    use config::external::overlay::vpc::{Vpc, VpcTable};
    use std::net::Ipv4Addr;
    use std::num::NonZero;
    use std::time::Duration;

    fn assigned(allocator: &mut LbIdAllocator, names: &[&str]) -> Vec<u32> {
        let ids = allocator.assign(names.iter().copied()).unwrap();
        names
            .iter()
            .map(|name| ids.get(name).unwrap().as_u32())
            .collect()
    }

    #[test]
    fn a_load_balancer_keeps_its_id() {
        let mut allocator = LbIdAllocator::default();
        assert_eq!(assigned(&mut allocator, &["a", "b"]), vec![1, 2]);
        assert_eq!(assigned(&mut allocator, &["b", "c", "a"]), vec![2, 3, 1]);
    }

    #[test]
    fn an_id_is_not_reused_right_away() {
        let mut allocator = LbIdAllocator::default();
        assert_eq!(assigned(&mut allocator, &["a"]), vec![1]);
        assert_eq!(assigned(&mut allocator, &["b"]), vec![2]);
        let ids = allocator.assign(["b"]).unwrap();
        assert_eq!(ids.get("a"), None);
    }

    #[test]
    fn ids_wrap_around_past_those_in_use() {
        let mut allocator = LbIdAllocator::default();
        assert_eq!(assigned(&mut allocator, &["a"]), vec![1]);
        allocator.next = LbId::MAX;
        assert_eq!(
            assigned(&mut allocator, &["a", "b", "c"]),
            vec![1, LbId::MAX, 2]
        );
    }

    fn port(port: u16) -> NonZero<u16> {
        NonZero::new(port).unwrap()
    }

    fn load_balancer(name: &str, backend_vpc: &str, ports: &[u16]) -> LoadBalancer {
        LoadBalancer {
            name: name.to_string(),
            gwgroup: GroupName::new("default").unwrap(),
            vip: Ipv4Addr::new(144, 100, 0, 5),
            listeners: ports
                .iter()
                .map(|listener_port| ConfigListener {
                    name: format!("port-{listener_port}"),
                    port: port(*listener_port),
                    idle_timeout: Duration::from_secs(120),
                    backends: vec![ConfigBackend {
                        vpc: backend_vpc.to_string(),
                        ip: Ipv4Addr::new(10, 0, 2, 5),
                        port: port(8080),
                        probe: None,
                    }],
                })
                .collect(),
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

    fn vpcs() -> ValidatedVpcTable {
        let mut vpcs = VpcTable::new();
        vpcs.add(Vpc::new("vpc-b", "AAAAA", 3000).unwrap()).unwrap();
        vpcs.validate().unwrap()
    }

    #[test]
    fn every_listener_gets_its_backends() {
        let mut lbs = LoadBalancerTable::new();
        lbs.add(load_balancer("web", "vpc-b", &[80, 443])).unwrap();
        let ids = LbIdAllocator::default().assign(["web"]).unwrap();

        let table = build_lb_table(&lbs, &vpcs(), &ids).unwrap();
        assert_eq!(table.len(), 2);
        let listener = table
            .get(&ListenerKey {
                lb: ids.get("web").unwrap(),
                port: port(443),
            })
            .unwrap();
        assert_eq!(
            listener.backends(),
            &[LbBackend {
                vpcd: VpcDiscriminant::from_vni(3000.try_into().unwrap()),
                ip: UnicastIpAddr::try_from(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 5))).unwrap(),
                port: port(8080),
            }]
        );
    }

    #[test]
    fn a_backend_in_an_unknown_vpc_is_refused() {
        let mut lbs = LoadBalancerTable::new();
        lbs.add(load_balancer("web", "vpc-x", &[80])).unwrap();
        let ids = LbIdAllocator::default().assign(["web"]).unwrap();
        assert!(matches!(
            build_lb_table(&lbs, &vpcs(), &ids),
            Err(LbTableError::UnknownVpc { .. })
        ));
    }
}
