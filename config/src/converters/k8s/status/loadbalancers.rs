// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Converter for the status of the load balancers

use std::collections::BTreeMap;

use k8s_intf::gateway_agent_crd::{
    GatewayAgentStatusStateLoadBalancers, GatewayAgentStatusStateLoadBalancersListeners,
    GatewayAgentStatusStateLoadBalancersListenersBackends,
    GatewayAgentStatusStateLoadBalancersListenersBackendsConnections,
    GatewayAgentStatusStateLoadBalancersListenersBackendsHealth,
};

use crate::converters::k8s::status::dataplane_status::to_k8s_time;
use crate::internal::status::{
    LbBackendHealth, LbBackendStatus, LbConnections, LbListenerStatus, LoadBalancerStatus,
};

impl From<LbBackendHealth> for GatewayAgentStatusStateLoadBalancersListenersBackendsHealth {
    fn from(health: LbBackendHealth) -> Self {
        match health {
            LbBackendHealth::Unknown => Self::Unknown,
            LbBackendHealth::Healthy => Self::Healthy,
            LbBackendHealth::Unhealthy => Self::Unhealthy,
        }
    }
}

impl From<&LbConnections> for GatewayAgentStatusStateLoadBalancersListenersBackendsConnections {
    fn from(connections: &LbConnections) -> Self {
        Self {
            closing: Some(connections.closing),
            established: Some(connections.established),
            half_open: Some(connections.half_open),
        }
    }
}

impl From<&LbBackendStatus> for GatewayAgentStatusStateLoadBalancersListenersBackends {
    fn from(backend: &LbBackendStatus) -> Self {
        Self {
            connections: Some((&backend.connections).into()),
            health: Some(backend.health.into()),
            last_transition_time: backend.last_transition.as_ref().map(to_k8s_time),
            reason: backend.reason.clone(),
        }
    }
}

impl From<&LbListenerStatus> for GatewayAgentStatusStateLoadBalancersListeners {
    fn from(listener: &LbListenerStatus) -> Self {
        Self {
            backends: Some(
                listener
                    .backends
                    .iter()
                    .map(|(key, backend)| (key.clone(), backend.into()))
                    .collect(),
            )
            .filter(|backends: &BTreeMap<_, _>| !backends.is_empty()),
        }
    }
}

impl From<&LoadBalancerStatus> for GatewayAgentStatusStateLoadBalancers {
    fn from(lb: &LoadBalancerStatus) -> Self {
        Self {
            listeners: Some(
                lb.listeners
                    .iter()
                    .map(|(name, listener)| (name.clone(), listener.into()))
                    .collect(),
            )
            .filter(|listeners: &BTreeMap<_, _>| !listeners.is_empty()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_configured_backend_is_reported_unknown() {
        let backend = LbBackendStatus::default();
        let lb = LoadBalancerStatus {
            listeners: BTreeMap::from([(
                "http".to_string(),
                LbListenerStatus {
                    backends: BTreeMap::from([("vpc-b/10.0.2.5:8080".to_string(), backend)]),
                },
            )]),
        };

        let k8s = GatewayAgentStatusStateLoadBalancers::from(&lb);
        let backend = &k8s.listeners.as_ref().unwrap()["http"]
            .backends
            .as_ref()
            .unwrap()["vpc-b/10.0.2.5:8080"];
        assert_eq!(
            backend.health,
            Some(GatewayAgentStatusStateLoadBalancersListenersBackendsHealth::Unknown)
        );
        assert_eq!(backend.last_transition_time, None);
        assert_eq!(backend.reason, None);
        assert_eq!(
            backend.connections.as_ref().and_then(|c| c.established),
            Some(0)
        );
    }

    #[test]
    fn a_probed_backend_is_reported_with_its_transition() {
        let backend = LbBackendStatus {
            health: LbBackendHealth::Unhealthy,
            reason: Some("connection refused".to_string()),
            last_transition: Some("2026-11-30T10:00:00Z".parse().unwrap()),
            connections: LbConnections {
                established: 3,
                half_open: 1,
                closing: 2,
            },
        };

        let k8s = GatewayAgentStatusStateLoadBalancersListenersBackends::from(&backend);
        assert_eq!(
            k8s.health,
            Some(GatewayAgentStatusStateLoadBalancersListenersBackendsHealth::Unhealthy)
        );
        assert_eq!(k8s.reason.as_deref(), Some("connection refused"));
        assert_eq!(
            k8s.last_transition_time.as_deref(),
            Some("2026-11-30T10:00:00.000000000Z")
        );
        let connections = k8s.connections.unwrap();
        assert_eq!(
            (
                connections.established,
                connections.half_open,
                connections.closing
            ),
            (Some(3), Some(1), Some(2))
        );
    }
}
