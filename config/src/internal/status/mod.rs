// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Dataplane runtime/status model (internal)

#![allow(clippy::module_name_repetitions)]

use std::collections::{BTreeMap, HashMap};

use jiff::Timestamp;

use crate::external::loadbalancer::{LoadBalancer, LoadBalancerTable};

#[cfg(test)]
use bolero::TypeGenerator;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[cfg_attr(test, derive(TypeGenerator))]
pub enum InterfaceOperStatusType {
    #[default]
    Unknown,
    OperUp,
    OperDown,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[cfg_attr(test, derive(TypeGenerator))]
pub enum InterfaceAdminStatusType {
    #[default]
    Unknown,
    Up,
    Down,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[cfg_attr(test, derive(TypeGenerator))]
pub enum ZebraStatusType {
    #[default]
    NotConnected,
    Connected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[cfg_attr(test, derive(TypeGenerator))]
pub enum FrrAgentStatusType {
    #[default]
    NotConnected,
    Connected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[cfg_attr(test, derive(TypeGenerator))]
pub enum DataplaneStatusType {
    #[default]
    Unknown,
    Healthy,
    Init,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[cfg_attr(test, derive(TypeGenerator))]
pub enum BgpNeighborSessionState {
    #[default]
    Unset,
    Idle,
    Connect,
    Active,
    Open,
    Established,
}

impl std::fmt::Display for BgpNeighborSessionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unset => f.pad("Unset"),
            Self::Idle => f.pad("Idle"),
            Self::Connect => f.pad("Connect"),
            Self::Active => f.pad("Active"),
            Self::Open => f.pad("Open"),
            Self::Established => f.pad("Established"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InterfaceStatus {
    pub ifname: String,
    pub oper_status: InterfaceOperStatusType,
    pub admin_status: InterfaceAdminStatusType,
}

impl InterfaceStatus {
    #[must_use]
    pub fn new(ifname: impl Into<String>) -> Self {
        Self {
            ifname: ifname.into(),
            ..Self::default()
        }
    }
    #[must_use]
    pub fn set_oper_status(mut self, s: InterfaceOperStatusType) -> Self {
        self.oper_status = s;
        self
    }
    #[must_use]
    pub fn set_admin_status(mut self, s: InterfaceAdminStatusType) -> Self {
        self.admin_status = s;
        self
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
#[cfg_attr(test, derive(TypeGenerator))]
pub struct InterfaceCounters {
    pub tx_bits: u64,
    pub tx_bps: f64,
    pub tx_errors: u64,
    pub rx_bits: u64,
    pub rx_bps: f64,
    pub rx_errors: u64,
}

impl InterfaceCounters {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    #[must_use]
    pub fn set_tx_bits(mut self, v: u64) -> Self {
        self.tx_bits = v;
        self
    }
    #[must_use]
    pub fn set_tx_bps(mut self, v: f64) -> Self {
        self.tx_bps = v;
        self
    }
    #[must_use]
    pub fn set_tx_errors(mut self, v: u64) -> Self {
        self.tx_errors = v;
        self
    }
    #[must_use]
    pub fn set_rx_bits(mut self, v: u64) -> Self {
        self.rx_bits = v;
        self
    }
    #[must_use]
    pub fn set_rx_bps(mut self, v: f64) -> Self {
        self.rx_bps = v;
        self
    }
    #[must_use]
    pub fn set_rx_errors(mut self, v: u64) -> Self {
        self.rx_errors = v;
        self
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct InterfaceRuntimeStatus {
    pub admin_status: InterfaceAdminStatusType,
    pub oper_status: InterfaceOperStatusType,
    pub mac: String,
    pub mtu: u32,
    pub counters: Option<InterfaceCounters>,
}

impl InterfaceRuntimeStatus {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    #[must_use]
    pub fn set_admin_status(mut self, s: InterfaceAdminStatusType) -> Self {
        self.admin_status = s;
        self
    }
    #[must_use]
    pub fn set_oper_status(mut self, s: InterfaceOperStatusType) -> Self {
        self.oper_status = s;
        self
    }
    #[must_use]
    pub fn set_mac(mut self, mac: impl Into<String>) -> Self {
        self.mac = mac.into();
        self
    }
    #[must_use]
    pub fn set_mtu(mut self, mtu: u32) -> Self {
        self.mtu = mtu;
        self
    }
    #[must_use]
    pub fn set_counters(mut self, c: InterfaceCounters) -> Self {
        self.counters = Some(c);
        self
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FrrStatus {
    pub zebra_status: ZebraStatusType,
    pub frr_agent_status: FrrAgentStatusType,
    pub applied_config_gen: i64,
    pub restarts: u32,
    pub applied_configs: u32,
    pub failed_configs: u32,
}

impl FrrStatus {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    #[must_use]
    pub fn set_zebra_status(mut self, s: ZebraStatusType) -> Self {
        self.zebra_status = s;
        self
    }
    #[must_use]
    pub fn set_agent_status(mut self, s: FrrAgentStatusType) -> Self {
        self.frr_agent_status = s;
        self
    }
    #[must_use]
    pub fn set_applied_config_gen(mut self, v: i64) -> Self {
        self.applied_config_gen = v;
        self
    }
    #[must_use]
    pub fn set_restarts(mut self, v: u32) -> Self {
        self.restarts = v;
        self
    }
    #[must_use]
    pub fn set_applied_configs(mut self, v: u32) -> Self {
        self.applied_configs = v;
        self
    }
    #[must_use]
    pub fn set_failed_configs(mut self, v: u32) -> Self {
        self.failed_configs = v;
        self
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DataplaneStatusInfo {
    pub status: DataplaneStatusType,
}

impl DataplaneStatusInfo {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    #[must_use]
    pub fn set_status(mut self, s: DataplaneStatusType) -> Self {
        self.status = s;
        self
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BgpMessageCounters {
    pub capability: u64,
    pub keepalive: u64,
    pub notification: u64,
    pub open: u64,
    pub route_refresh: u64,
    pub update: u64,
}
impl BgpMessageCounters {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BgpMessages {
    pub received: BgpMessageCounters,
    pub sent: BgpMessageCounters,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BgpNeighborPrefixes {
    pub received: u32,
    pub received_pre_policy: u32,
    pub sent: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BgpNeighborStatus {
    pub enabled: bool,
    pub local_as: u32,
    pub peer_as: u32,
    pub peer_port: u32,
    pub peer_group: String,
    pub remote_router_id: String,
    pub session_state: BgpNeighborSessionState,
    pub connections_dropped: u64,
    pub established_transitions: u64,
    pub last_reset_reason: Option<String>,
    pub last_reset_time: Option<std::time::Instant>, // not in model
    pub messages: BgpMessages,
    pub ipv4_unicast_prefixes: Option<BgpNeighborPrefixes>,
    pub ipv6_unicast_prefixes: Option<BgpNeighborPrefixes>,
    pub l2vpn_evpn_prefixes: Option<BgpNeighborPrefixes>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BgpVrfStatus {
    pub neighbors: HashMap<String, BgpNeighborStatus>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BgpStatus {
    pub vrfs: HashMap<String, BgpVrfStatus>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VpcInterfaceStatus {
    pub ifname: String,
    pub admin_status: InterfaceAdminStatusType,
    pub oper_status: InterfaceOperStatusType,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VpcStatus {
    pub id: String,
    pub name: String,
    pub vni: u32,
    pub route_count: u32,
    pub interfaces: HashMap<String, VpcInterfaceStatus>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VpcCounters {
    pub name: String,
    pub packets: u64,
    pub drops: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct VpcPeeringCounters {
    pub name: String,
    pub src_vpc: String,
    pub dst_vpc: String,
    pub packets: u64,
    pub bytes: u64,
    pub drops: u64,
    pub pps: f64,
    pub bps: f64,
}

/// The health of a load-balancer backend, as probed by this gateway
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LbBackendHealth {
    /// Not probed yet
    #[default]
    Unknown,
    Healthy,
    Unhealthy,
}

/// The TCP connections to a load-balancer backend through this gateway, by state
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LbConnections {
    pub established: u64,
    pub half_open: u64,
    pub closing: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LbBackendStatus {
    pub health: LbBackendHealth,
    /// Why the last probe failed
    pub reason: Option<String>,
    /// When the health last changed
    pub last_transition: Option<Timestamp>,
    pub connections: LbConnections,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LbListenerStatus {
    /// By backend key, see `LbBackend::key`
    pub backends: BTreeMap<String, LbBackendStatus>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoadBalancerStatus {
    /// By listener name
    pub listeners: BTreeMap<String, LbListenerStatus>,
}

impl LoadBalancerStatus {
    /// The status of a load balancer as configured: every backend of every listener, not probed yet
    #[must_use]
    pub fn configured(lb: &LoadBalancer) -> Self {
        let listeners = lb
            .listeners
            .iter()
            .map(|listener| {
                let backends = listener
                    .backends
                    .iter()
                    .map(|backend| (backend.key(), LbBackendStatus::default()))
                    .collect();
                (listener.name.clone(), LbListenerStatus { backends })
            })
            .collect();
        Self { listeners }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DataplaneStatus {
    pub interface_statuses: Vec<InterfaceStatus>,
    pub frr_status: Option<FrrStatus>,
    pub dataplane_status: Option<DataplaneStatusInfo>,
    pub interface_runtime: HashMap<String, InterfaceRuntimeStatus>,
    pub bgp: Option<BgpStatus>,
    pub vpcs: HashMap<String, VpcStatus>,
    pub vpc_peering_counters: HashMap<String, VpcPeeringCounters>,
    pub vpc_counters: HashMap<String, VpcCounters>,
    /// By load balancer name
    pub load_balancers: BTreeMap<String, LoadBalancerStatus>,
}

impl DataplaneStatus {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    pub fn add_interface_status(&mut self, s: InterfaceStatus) {
        self.interface_statuses.push(s);
    }
    pub fn add_interface_runtime(&mut self, ifname: String, s: InterfaceRuntimeStatus) {
        self.interface_runtime.insert(ifname, s);
    }
    pub fn add_vpc(&mut self, name: String, v: VpcStatus) {
        self.vpcs.insert(name, v);
    }
    pub fn add_peering(&mut self, name: String, c: VpcPeeringCounters) {
        self.vpc_peering_counters.insert(name, c);
    }
    pub fn add_vpc_counters(&mut self, name: String, c: VpcCounters) {
        self.vpc_counters.insert(name, c);
    }
    pub fn set_frr_status(&mut self, s: FrrStatus) {
        self.frr_status = Some(s);
    }
    pub fn set_dataplane_status(&mut self, s: DataplaneStatusInfo) {
        self.dataplane_status = Some(s);
    }
    pub fn set_bgp(&mut self, b: BgpStatus) {
        self.bgp = Some(b);
    }
    /// Report the load balancers of `table`, replacing the ones reported before
    pub fn set_load_balancers(&mut self, table: &LoadBalancerTable) {
        self.load_balancers = table
            .values()
            .map(|lb| (lb.name.clone(), LoadBalancerStatus::configured(lb)))
            .collect();
    }
}

#[cfg(test)]
pub(crate) mod contract {
    use super::*;

    use std::ops::Bound;

    use bolero::{Driver, TypeGenerator};

    #[derive(Debug)]
    pub struct LegalValue<T>(T);

    impl<T> AsRef<T> for LegalValue<T> {
        fn as_ref(&self) -> &T {
            &self.0
        }
    }

    impl<T> LegalValue<T> {
        pub fn new(value: T) -> Self {
            LegalValue(value)
        }

        pub fn take(self) -> T {
            self.0
        }
    }

    impl TypeGenerator for LegalValue<FrrStatus> {
        fn generate<D: Driver>(d: &mut D) -> Option<LegalValue<FrrStatus>> {
            let applied_config_gen = d.gen_u32(Bound::Included(&0), Bound::Unbounded)?;
            let total_configs =
                d.gen_u32(Bound::Included(&applied_config_gen), Bound::Unbounded)?;
            let applied_configs = d.gen_u32(
                Bound::Included(&applied_config_gen),
                Bound::Included(&total_configs),
            )?;
            let failed_configs = total_configs - applied_configs;

            Some(LegalValue(FrrStatus {
                zebra_status: d.produce::<ZebraStatusType>()?,
                frr_agent_status: d.produce::<FrrAgentStatusType>()?,
                applied_config_gen: i64::from(applied_config_gen),
                restarts: d.gen_u32(Bound::Included(&0), Bound::Unbounded)?,
                applied_configs,
                failed_configs,
            }))
        }
    }

    impl TypeGenerator for LegalValue<VpcCounters> {
        fn generate<D: Driver>(d: &mut D) -> Option<LegalValue<VpcCounters>> {
            let bytes = d.gen_u64(Bound::Included(&0), Bound::Unbounded)?;
            let drops = d.gen_u64(Bound::Included(&0), Bound::Unbounded)?;
            let packets = d.gen_u64(Bound::Included(&0), Bound::Unbounded)?;

            Some(LegalValue(VpcCounters {
                name: format!("vpc-{}", d.gen_u32(Bound::Included(&0), Bound::Unbounded)?),
                bytes,
                drops,
                packets,
            }))
        }
    }

    impl TypeGenerator for LegalValue<VpcPeeringCounters> {
        fn generate<D: Driver>(d: &mut D) -> Option<LegalValue<VpcPeeringCounters>> {
            let bytes = d.gen_u64(Bound::Included(&0), Bound::Unbounded)?;
            let drops = d.gen_u64(Bound::Included(&0), Bound::Unbounded)?;
            let packets = d.gen_u64(Bound::Included(&0), Bound::Unbounded)?;
            let pps = d.gen_f64(Bound::Included(&0.0), Bound::Unbounded)?;
            let bps = d.gen_f64(Bound::Included(&0.0), Bound::Unbounded)?;

            let src_vpc = format!("vpc-{}", d.gen_u32(Bound::Included(&0), Bound::Unbounded)?);
            let dst_vpc = format!("vpc-{}", d.gen_u32(Bound::Included(&0), Bound::Unbounded)?);

            Some(LegalValue(VpcPeeringCounters {
                name: format!("{src_vpc}--{dst_vpc}"),
                src_vpc,
                dst_vpc,
                bytes,
                drops,
                packets,
                pps,
                bps,
            }))
        }
    }

    impl TypeGenerator for LegalValue<DataplaneStatus> {
        fn generate<D: Driver>(d: &mut D) -> Option<LegalValue<DataplaneStatus>> {
            let num_vpcs = d.gen_usize(Bound::Included(&0), Bound::Included(&10))?;
            let vpc_names = (0..=num_vpcs)
                .map(|i| format!("vpc-{i}"))
                .collect::<Vec<_>>();

            let mut vpc_counters = HashMap::new();
            for vpc_name in &vpc_names {
                let bytes = d.gen_u64(Bound::Included(&0), Bound::Unbounded)?;
                let drops = d.gen_u64(Bound::Included(&0), Bound::Unbounded)?;
                let packets = d.gen_u64(Bound::Included(&0), Bound::Unbounded)?;

                vpc_counters.insert(
                    vpc_name.clone(),
                    VpcCounters {
                        name: vpc_name.clone(),
                        ..d.produce::<LegalValue<VpcCounters>>()?.take()
                    },
                );
            }

            let num_vpc_peerings = d.gen_usize(
                Bound::Included(&0),
                Bound::Included(&std::cmp::min(num_vpcs * num_vpcs, 10)),
            )?;
            let mut vpc_peering_counters = HashMap::new();

            for i in 0..num_vpc_peerings {
                let src_vpc = &vpc_names
                    [d.gen_usize(Bound::Included(&0), Bound::Excluded(&vpc_names.len()))?];
                let dst_vpc = &vpc_names
                    [d.gen_usize(Bound::Included(&0), Bound::Excluded(&vpc_names.len()))?];
                let name = format!("{src_vpc}--{dst_vpc}");

                vpc_peering_counters.insert(
                    name.clone(),
                    VpcPeeringCounters {
                        name,
                        src_vpc: src_vpc.clone(),
                        dst_vpc: dst_vpc.clone(),
                        ..d.produce::<LegalValue<VpcPeeringCounters>>()?.take()
                    },
                );
            }

            Some(LegalValue(DataplaneStatus {
                bgp: None,              // FIXME implement when tests need this field
                dataplane_status: None, // FIXME implement when tests need this field
                frr_status: Some(d.produce::<LegalValue<FrrStatus>>()?.take()),
                vpc_counters,
                vpc_peering_counters,
                interface_runtime: HashMap::new(), // FIXME implement when tests need this field
                interface_statuses: Vec::new(),    // FIXME implement when tests need this field
                vpcs: HashMap::new(),              // FIXME implement when tests need this field
                load_balancers: BTreeMap::new(),   // FIXME implement when tests need this field
            }))
        }
    }
}
