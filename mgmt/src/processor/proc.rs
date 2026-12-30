// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Configuration processor

use acl_filter::AclFilterContext;
use acl_filter::AclFilterContextWriter;
use concurrency::sync::Arc;
use config::external::names::GatewayName;
use config::external::overlay::ValidatedOverlay;
use config::external::synproxy::SynProxyConfig;
use flow_entry::flow_table::FlowTable;
use flow_export::{FlowExportWriter, Plan};
use rate_limit::{Backend, IngressRules, PeeringRules, RateLimitWriter};
use std::collections::{HashMap, HashSet};
use tokio::sync::RwLock;
use tokio::sync::mpsc;

use config::external::overlay::vpc::{ValidatedVpc, ValidatedVpcTable};
use config::internal::device::tracecfg::TracingConfig;
use config::internal::status::{
    DataplaneStatus, FrrStatus, PortsSnapshot, VpcCounters, VpcPeeringCounters, VpcStatus,
};
use config::{ConfigError, ConfigResult, stringify};
use config::{DeviceConfig, ExternalConfig, GenId, InternalConfig, ValidatedGwConfig};

use crate::processor::confbuild::internal::build_internal_config;
use crate::processor::confbuild::router::generate_router_config;
use flow_filter::{FlowFilterContext, FlowFilterContextWriter};
use nat::masquerade::{MasqueradeConfig, NatAllocatorWriter};
use nat::migrate_tracked_flows;
use nat::portfw::PortFwTableWriter;
use nat::portfw::build_port_forwarding_configuration;
use nat::static_nat::NatTablesWriter;
use nat::static_nat::invalidate_stale_static_nat_flows;
use nat::static_nat::setup::build_nat_configuration;
use pipeline::PipelineData;
use syn_proxy::SynProxyControl;

use crate::processor::gwconfigdb::GwConfigDatabase;
use crate::processor::mgmt_client::{
    ConfigChannelRequest, ConfigClient, ConfigRequest, ConfigResponse,
};
use crate::processor::synproxy::apply_syn_proxy_config;

use crate::vpc_manager::{RequiredInformationBase, VpcManager};
use rekon::{Observe, Reconcile};
use tracectl::{TracingRateLimitConfig, get_trace_ctl};
use tracing::{debug, error, info, warn};
use traffic_control::ControlPlane;

use net::interface::display::MultiIndexInterfaceMapView;
use net::interface::{Interface, InterfaceName};
use routing::{FrrAppliedConfig, RouterCtlSender};

use stats::VpcMapName;
use stats::VpcStatsStore;
use vpcmap::VpcDiscriminant;
use vpcmap::map::{VpcMap, VpcMapWriter};

// bring in BmpOptions to pass through to internal config builder
use config::internal::routing::bmp::BmpOptions;

/// Populate FRR status into the dataplane status structure
pub async fn populate_status_with_frr(status: &mut DataplaneStatus, router_ctl: &RouterCtlSender) {
    let mut frr = FrrStatus::new();

    if let Ok(Some(FrrAppliedConfig { genid, .. })) = router_ctl.get_frr_applied_config().await {
        frr = frr.set_applied_config_gen(genid);
    }
    status.set_frr_status(frr);
}

/// A configuration processor entity. This is the RPC-independent entity responsible for
/// accepting/rejecting configurations, storing them in the configuration database and
/// applying them.
pub(crate) struct ConfigProcessor {
    config_db: GwConfigDatabase,
    rx: mpsc::Receiver<ConfigChannelRequest>,
    vpc_mgr: VpcManager<RequiredInformationBase>,
    proc_params: ConfigProcessorParams,
    applied_syn_proxy: SynProxyConfig,
}

pub struct ConfigProcessorParams {
    // channel to router
    pub router_ctl: RouterCtlSender,

    // access data associated to pipeline
    pub pipeline_data: Arc<PipelineData>,

    // flow table
    pub flow_table: Arc<FlowTable>,

    // the SYN proxy, to set its mode and flow table thresholds
    pub syn_proxy: SynProxyControl,

    // writer for vpc mapping table
    pub vpcmapw: VpcMapWriter<VpcMapName>,

    // writer for static NAT tables
    pub nattablesw: NatTablesWriter,

    // writer for masquerade allocator
    pub natallocatorw: NatAllocatorWriter,

    // writer for flow-filter table
    pub flow_filter_writer: FlowFilterContextWriter,

    // writer for ACL filter tables
    pub aclfilterw: AclFilterContextWriter,

    // writer for rate limits
    pub rate_limits: RateLimitWriter<PeeringRules>,

    // writer for the gateway's ingress policy
    pub ingress: RateLimitWriter<IngressRules>,

    // writer for port forwarding table
    pub portfw_w: PortFwTableWriter,

    /// Writer that publishes the flow export plan to the workers and the exporter
    pub flow_export: FlowExportWriter,

    // store for vpc stats
    pub vpc_stats_store: Arc<VpcStatsStore>,

    // read-handle to shared dataplane status
    pub dp_status_r: Arc<RwLock<DataplaneStatus>>,

    // BMP options to inject into InternalConfig
    pub bmp_options: Option<BmpOptions>,

    /// The name of this gateway, for the blank config
    pub gwname: GatewayName,

    /// The addresses and peers the control-plane traffic classes are built from, as of the last
    /// config applied.
    pub control_plane: tokio::sync::watch::Sender<ControlPlane>,

    /// The state of the ports and their pluggable modules, as the dataplane last gathered it.
    pub ports: tokio::sync::watch::Receiver<PortsSnapshot>,

    /// Whether the taps of the ports have been dressed with their port's MAC and MTU, or failed to
    /// be. The router config is built from the taps as the kernel has them, so configs other than
    /// the blank one are only applied once this is true, and are refused if it closes before.
    pub taps_dressed: tokio::sync::watch::Receiver<bool>,
}

impl ConfigProcessor {
    const CHANNEL_SIZE: usize = 1; // This should not be changed

    /////////////////////////////////////////////////////////////////////////////////
    /// Create a [`ConfigProcessor`] and return a [`ConfigClient`] to interact with it
    /////////////////////////////////////////////////////////////////////////////////
    #[must_use]
    pub(crate) fn new(
        proc_params: ConfigProcessorParams,
        handle: &tokio::runtime::Handle,
    ) -> (Self, ConfigClient) {
        debug!("Creating config processor...");
        let _g = handle.enter();

        // create netlink socket and spawn background task
        let Ok((connection, netlink, _)) = rtnetlink::new_connection() else {
            panic!("failed to create connection");
        };
        handle.spawn(connection);

        // build vpc manager
        let netlink = Arc::new(netlink);
        let vpc_mgr = VpcManager::<RequiredInformationBase>::new(netlink);

        // create processor
        let (tx, rx) = mpsc::channel(Self::CHANNEL_SIZE);
        let processor = ConfigProcessor {
            config_db: GwConfigDatabase::new(proc_params.gwname.clone()),
            rx,
            vpc_mgr,
            proc_params,
            applied_syn_proxy: SynProxyConfig::default(),
        };
        (processor, ConfigClient::new(tx))
    }

    /// Main entry point for new configurations
    pub(crate) async fn process_incoming_config(&mut self, config: ExternalConfig) -> ConfigResult {
        let mut validated_config = config.validate()?;
        let internal =
            build_internal_config(&validated_config, self.proc_params.bmp_options.clone())?;
        validated_config.set_internal_config(internal);
        self.apply(validated_config).await
    }

    async fn update_history(
        &mut self,
        config: &ValidatedGwConfig,
        result: &ConfigResult,
        is_rollback: bool,
    ) {
        let guard = config.meta().load();
        let mut meta = guard.as_ref().clone();
        meta.apply_time();
        meta.error(result);
        meta.is_rollback = is_rollback;
        self.config_db.history_mut().push(meta.clone());
        if !is_rollback {
            config.meta().store(Arc::from(meta));
        }
        let history = Arc::from(self.config_db.history().clone());
        let router_ctl = &self.proc_params.router_ctl;
        let _ = router_ctl.send_config_history(history).await;
        self.config_db.log();
    }

    /// Apply a configuration. On success, store it. On failure, roll-back. Update the history in either case.
    async fn apply(&mut self, config: ValidatedGwConfig) -> ConfigResult {
        let config = Arc::from(config);
        let result = self.apply_gw_config(config.clone()).await;
        self.update_history(&config, &result, false).await;
        if result.is_ok() {
            self.publish_control_plane(&config);
            self.update_syn_proxy(&config);
            self.config_db.store(config);
        } else {
            self.rollback().await;
        }
        result
    }

    /// Apply the SYN proxy settings of an accepted config, if they changed. Applying them only
    /// once the config is accepted keeps a rejected config, and the rollback after it, from
    /// changing a mode set from the CLI.
    fn update_syn_proxy(&mut self, config: &ValidatedGwConfig) {
        let syn_proxy = config.external().syn_proxy();
        apply_syn_proxy_config(
            &self.proc_params.syn_proxy,
            &self.applied_syn_proxy,
            syn_proxy,
        );
        self.applied_syn_proxy = *syn_proxy;
    }

    /// Tell whoever is watching the addresses and peers an applied config gives the gateway, if
    /// they changed.
    fn publish_control_plane(&self, config: &ValidatedGwConfig) {
        let control = super::control_plane::of_config(config);
        self.proc_params.control_plane.send_if_modified(|current| {
            if *current == control {
                return false;
            }
            info!(
                "control plane: local addresses {:?}, neighbours {:?}",
                control.local(),
                control.neighbours()
            );
            *current = control;
            true
        });
    }

    /// Attempt to apply the previously applied config.
    async fn rollback(&mut self) {
        let active = self.config_db.get_current_config();
        let active_genid = active.genid();
        info!("Rolling back to config with genid {}...", active.genid());
        let result = self.apply_gw_config(active.clone()).await.map(drop);
        self.update_history(&active, &result, true).await;
        if result.is_ok() {
            self.publish_control_plane(&active);
        }
        match &result {
            Ok(_) => debug!("Successfully rolled back to config {active_genid}"),
            Err(e) => error!("Rolling back to config {active_genid} failed: {e}"),
        };
    }

    /// RPC handler: store and apply the provided config
    async fn handle_apply_config(&mut self, config: ExternalConfig) -> ConfigResponse {
        let genid = config.genid;
        debug!("━━━━━━ Handling apply configuration request. Genid {genid} ━━━━━━");
        let result = self.process_incoming_config(config).await;
        debug!(
            "━━━━━━ Completed configuration for Genid {genid}: {} ━━━━━━",
            stringify(&result)
        );
        ConfigResponse::ApplyConfig(result)
    }

    /// RPC handler: get current config generation id
    fn handle_get_generation(&self) -> ConfigResponse {
        ConfigResponse::GetGeneration(self.config_db.get_current_gen())
    }

    /// RPC handler: get the currently applied config
    fn handle_get_config(&self) -> ConfigResponse {
        let cfg = self.config_db.get_current_config();
        ConfigResponse::GetCurrentConfig(cfg)
    }

    /// RPC handler: get dataplane status
    async fn handle_get_dataplane_status(&mut self) -> ConfigResponse {
        let mut status: DataplaneStatus = {
            let guard = self.proc_params.dp_status_r.read().await;
            guard.clone()
        };

        //flush old VPC stats
        status.vpcs.clear();
        status.vpc_peering_counters.clear();
        status.vpc_counters.clear();

        let stats_store = &self.proc_params.vpc_stats_store;

        let stats::StatsSnapshot {
            names,
            pairs: pair_snap,
            vpcs: vpc_snap,
        } = stats_store.snapshot().await;

        // Helper to check if a flow stats has any traffic
        #[inline]
        fn has_traffic(fs: &stats::FlowStats) -> bool {
            fs.ctr.packets > 0
                || fs.ctr.bytes > 0
                || fs.rate.pps > 0.0
                || fs.rate.bps > 0.0
                || fs.drops.packets > 0
                || fs.drops.bytes > 0
        }

        // Keep only pairs with traffic
        let pairs_with_traffic: Vec<_> = pair_snap
            .into_iter()
            .filter(|(_, fs)| has_traffic(fs))
            .collect();

        let mut all_vpcs: HashSet<VpcDiscriminant> = names.keys().copied().collect();
        for (disc, _fs) in &vpc_snap {
            all_vpcs.insert(*disc);
        }
        for ((src, dst), _fs) in &pairs_with_traffic {
            all_vpcs.insert(*src);
            all_vpcs.insert(*dst);
        }

        // Build name/id/vni maps, ensuring every VPC in all_vpcs has entries
        let mut name_of: HashMap<VpcDiscriminant, String> = names;
        for disc in &all_vpcs {
            name_of.entry(*disc).or_insert_with(|| format!("{disc:?}"));
        }

        let mut id_of: HashMap<VpcDiscriminant, String> = HashMap::new();
        let mut vni_of: HashMap<VpcDiscriminant, u32> = HashMap::new();
        for disc in &all_vpcs {
            id_of.insert(*disc, format!("{disc:?}"));
            let vni = match disc {
                vpcmap::VpcDiscriminant::VNI(v) => v.as_u32(),
            };
            vni_of.insert(*disc, vni);
        }

        // Emit all VPCs
        for disc in &all_vpcs {
            let name = name_of
                .get(disc)
                .cloned()
                .unwrap_or_else(|| format!("{disc:?}"));
            let id = id_of
                .get(disc)
                .cloned()
                .unwrap_or_else(|| format!("{disc:?}"));
            let vni = *vni_of.get(disc).unwrap_or(&0);

            let v = VpcStatus {
                id,
                name: name.clone(),
                vni,
                route_count: 0,
                interfaces: Default::default(),
            };
            status.add_vpc(name, v);
        }

        // Replace peering counters with the latest snapshot (only pairs with traffic)
        status.vpc_peering_counters.clear();
        for ((src, dst), fs) in pairs_with_traffic {
            let src_name = name_of
                .get(&src)
                .cloned()
                .unwrap_or_else(|| format!("{src:?}"));
            let dst_name = name_of
                .get(&dst)
                .cloned()
                .unwrap_or_else(|| format!("{dst:?}"));
            let key = format!("{src_name}->{dst_name}");

            status.add_peering(
                key.clone(),
                VpcPeeringCounters {
                    name: key,
                    src_vpc: src_name,
                    dst_vpc: dst_name,
                    packets: fs.ctr.packets,
                    bytes: fs.ctr.bytes,
                    drops: fs.drops.packets,
                    pps: fs.rate.pps,
                    bps: fs.rate.bps,
                },
            );
        }

        // Replace per-VPC totals with the latest snapshot
        status.vpc_counters.clear();
        for (disc, fs) in vpc_snap {
            let name = name_of
                .get(&disc)
                .cloned()
                .unwrap_or_else(|| format!("{disc:?}"));
            status.add_vpc_counters(
                name.clone(),
                VpcCounters {
                    name,
                    packets: fs.ctr.packets,
                    bytes: fs.ctr.bytes,
                    drops: fs.drops.packets,
                },
            );
        }

        // The ports, their pluggable modules and their LLDP neighbours
        let PortsSnapshot {
            ports,
            transceivers,
        } = self.proc_params.ports.borrow().clone();
        status.ports = ports;
        status.transceivers = transceivers;

        // FRR minimal info
        populate_status_with_frr(&mut status, &self.proc_params.router_ctl).await;

        ConfigResponse::GetDataplaneStatus(Box::new(status))
    }

    /// Run the configuration processor
    #[allow(unreachable_code)]
    pub async fn run(mut self) {
        info!("Starting config processor...");
        loop {
            // receive config requests over channel from a `ConfigClient`
            match self.rx.recv().await {
                Some(req) => {
                    let response = match req.request {
                        ConfigRequest::ApplyConfig(config) => {
                            self.handle_apply_config(*config).await
                        }
                        ConfigRequest::GetCurrentConfig => self.handle_get_config(),
                        ConfigRequest::GetGeneration => self.handle_get_generation(),
                        ConfigRequest::GetDataplaneStatus => {
                            self.handle_get_dataplane_status().await
                        }
                    };
                    if req.reply_tx.send(response).is_err() {
                        warn!("Failed to send reply from config processor: receiver dropped?");
                    }
                }
                None => {
                    warn!("Channel to config processor was closed!");
                }
            }
        }
    }
}

impl VpcManager<RequiredInformationBase> {
    /// Apply the provided [`InternalConfig`]
    async fn apply_config(&self, internal: &InternalConfig, genid: GenId) -> ConfigResult {
        /* build required information base from internal config */
        let mut rib: RequiredInformationBase = match internal.try_into() {
            Ok(rib) => rib,
            Err(err) => {
                let msg = format!("Couldn't build required information base: {err}");
                error!("{msg}");
                return Err(ConfigError::FailureApply(msg));
            }
        };

        debug!("Required information base for genid {genid} is:\n{rib:?}");

        let mut required_passes = 0;
        while !self
            .reconcile(&mut rib, &self.observe().await.unwrap())
            .await
        {
            required_passes += 1;
            if required_passes >= 300 {
                let msg = "Interface reconciliation not achieved after 300 passes".to_string();
                error!("{msg}");
                return Err(ConfigError::FailureApply(msg));
            }
        }
        debug!("VPC-manager successfully applied config for genid {genid}");

        let obs_rib = self.observe().await.map_err(|_| {
            ConfigError::InternalFailure("Failed to observe interface state".to_string())
        })?;

        debug!(
            "The current kernel interfaces are:\n{}",
            &obs_rib.interfaces
        );

        let vrfs = MultiIndexInterfaceMapView {
            map: &obs_rib.interfaces,
            filter: &|iface: &Interface| iface.is_vrf(),
        };
        debug!("The current VRF interfaces are:\n{vrfs}");

        Ok(())
    }

    /// Get the current set of kernel interfaces of type VRF keyed by name
    async fn get_kernel_vrfs(&self) -> Result<HashMap<InterfaceName, Interface>, ConfigError> {
        let obs_rib = self.observe().await.map_err(|_| {
            ConfigError::InternalFailure("Failed to retrieve kernel interfaces".to_string())
        })?;

        let vrfs: HashMap<InterfaceName, Interface> = obs_rib
            .interfaces
            .iter_by_name()
            .filter(|intf| intf.is_vrf())
            .cloned()
            .map(|intf| (intf.name.clone(), intf))
            .collect();

        Ok(vrfs)
    }
}

/// Build router config and apply it over the router control channel
async fn apply_router_config(
    kernel_vrfs: &HashMap<InterfaceName, Interface>,
    config: Arc<ValidatedGwConfig>,
    router_ctl: &RouterCtlSender,
) -> ConfigResult {
    let genid = config.genid();

    // build the router config
    let router_config = generate_router_config(kernel_vrfs, config)?;

    // request router to apply it
    router_ctl
        .configure(router_config)
        .await
        .map_err(|e| ConfigError::InternalFailure(format!("Router config error: {e}")))?;

    info!("Router config for gen {genid} was successfully applied",);
    Ok(())
}

/// refresh mappings for per vpc statistics
///
/// Returns the list of `(VpcDiscriminant, name)` so the caller can seed the stats store.
fn update_stats_vpc_mappings(
    config: &ValidatedGwConfig,
    vpcmapw: &mut VpcMapWriter<VpcMapName>,
) -> Vec<(VpcDiscriminant, String)> {
    // create a mapping table from the vpc table in the config
    // FIXME(fredi): visibility
    // FIXME(fredi): generalize the vpcmapName table
    let vpc_table = config.external().overlay().vpc_table();
    let mut vpcmap = VpcMap::<VpcMapName>::new();
    let mut pairs: Vec<(VpcDiscriminant, String)> = Vec::with_capacity(vpc_table.len());

    for vpc in vpc_table.values() {
        let disc = VpcDiscriminant::VNI(vpc.vni());
        let name = vpc.name().to_string();
        let map = VpcMapName::new(disc, &name);
        vpcmap.add(disc, map).unwrap_or_else(|_| unreachable!());
        pairs.push((disc, name));
    }

    vpcmapw.set_map(vpcmap);
    pairs
}

fn apply_flow_filter_config(
    overlay: &ValidatedOverlay,
    flow_filter_writer: &FlowFilterContextWriter,
) -> ConfigResult {
    flow_filter_writer.store(FlowFilterContext::try_from(overlay)?);
    debug!("Successfully updated flow-filter table");
    Ok(())
}

fn apply_acl_filter_config(
    overlay: &ValidatedOverlay,
    aclfilterw: &AclFilterContextWriter,
) -> ConfigResult {
    let acl_filter_context = AclFilterContext::try_from(overlay)?;
    aclfilterw.store(acl_filter_context);
    debug!("Successfully updated acl-filter tables");
    Ok(())
}

fn apply_rate_limit_config(
    overlay: &ValidatedOverlay,
    rate_limits: &RateLimitWriter<PeeringRules>,
) -> ConfigResult {
    rate_limits.apply(overlay, Backend::Dpdk)?;
    debug!("Successfully updated the rate limits");
    Ok(())
}

/// Publish the flow export plan for the VPCs in `config`.  The plan says what we sample and where
/// we send the samples.
fn apply_flow_export_config(
    config: &ValidatedGwConfig,
    flow_export: &FlowExportWriter,
) -> ConfigResult {
    let vnis = config
        .external()
        .overlay()
        .vpc_table()
        .values()
        .map(ValidatedVpc::vni);
    let plan = Plan::new(config.external().flow_export(), vnis, Backend::Dpdk)
        .map_err(|e| ConfigError::FailureApply(e.to_string()))?;
    let (inert, samplers, exporters) = (
        plan.is_inert(),
        plan.samplers().len(),
        plan.exporters().len(),
    );
    if !flow_export.store(plan) {
        debug!("Flow export is unchanged");
        return Ok(());
    }
    if inert {
        info!("flow export: sampling nothing");
    } else {
        info!("flow export: sampling for {samplers} samplers, to {exporters} exporters");
    }
    Ok(())
}

fn apply_ingress_config(
    overlay: &ValidatedOverlay,
    ingress: &RateLimitWriter<IngressRules>,
) -> ConfigResult {
    ingress.apply(overlay, Backend::Dpdk)?;
    debug!("Successfully updated the ingress policy");
    Ok(())
}

/// Update the Nat tables for static NAT
fn apply_static_nat_config(
    vpc_table: &ValidatedVpcTable,
    nattablesw: &mut NatTablesWriter,
) -> ConfigResult {
    let nat_table = build_nat_configuration(vpc_table)?;
    nattablesw.update_nat_tables(nat_table);
    debug!("Successfully updated the static NAT configuration");
    Ok(())
}

/// Update the config for masquerade.
/// This is now infallible. Validation should ensure it is.
fn apply_masquerade_config(
    vpc_table: &ValidatedVpcTable,
    flow_table: &FlowTable,
    natallocatorw: &mut NatAllocatorWriter,
    genid: GenId,
) {
    let nat_config = MasqueradeConfig::new(vpc_table).set_randomize(true);
    natallocatorw.update_nat_allocator(nat_config, genid, flow_table);
    debug!("Updated masquerade NAT allocator");
}

fn precheck_port_forwarding_config(vpc_table: &ValidatedVpcTable) -> ConfigResult {
    let ruleset = build_port_forwarding_configuration(vpc_table)?;
    nat::portfw::validate_ruleset(&ruleset).map_err(|e| ConfigError::PortForwarding(e.to_string()))
}

/// Move the flows tracked without NAT to generation `genid`, if the new flow-filter context still
/// accepts them, or invalidate them otherwise. Also invalidate the flows of masquerade or port
/// forwarding whose static NAT end no longer matches the new static NAT tables.
fn apply_forced_flow_tracking_config(
    flow_table: &FlowTable,
    flow_filter_writer: &FlowFilterContextWriter,
    nattablesw: &NatTablesWriter,
    genid: GenId,
) {
    let context = flow_filter_writer.get_reader().load();
    let nat_tables_reader = nattablesw.get_reader();
    let Some(nat_tables) = nat_tables_reader.enter() else {
        error!("Static NAT tables are unreadable; tracked flows keep their old generation");
        return;
    };
    migrate_tracked_flows(flow_table, &nat_tables, genid, |flow| {
        context.keeps_tracked_flow(flow)
    });
    debug!("Successfully migrated tracked flows");
    invalidate_stale_static_nat_flows(flow_table, &nat_tables);
}

fn apply_port_forwarding_config(
    vpc_table: &ValidatedVpcTable,
    flow_table: &FlowTable,
    portfw_w: &mut PortFwTableWriter,
    genid: GenId,
) -> ConfigResult {
    let ruleset = build_port_forwarding_configuration(vpc_table)?;
    debug!("Port-forwarding configuration successfully built. Applying changes ...");
    portfw_w
        .update_table_and_flows(&ruleset, flow_table, genid)
        .map_err(|e| ConfigError::PortForwarding(e.to_string()))?;

    debug!("Successfully updated the port-forwarding table");
    Ok(())
}

fn apply_tracing_config(tracing: &Option<TracingConfig>) -> ConfigResult {
    // Apply tracing config if provided. Otherwise, apply an empty/default config.
    let default = TracingConfig::default();
    let tracing = tracing.as_ref().unwrap_or(&default);
    get_trace_ctl().reconfigure(
        Some(tracing.default),
        tracing
            .tags
            .iter()
            .map(|(tag, level)| (tag.as_str(), *level)),
    )?;
    // `None` (no rateLimit in config) disables throttling; `Some` enables it.
    get_trace_ctl().reload_rate_limit(tracing.rate_limit.map(|rl| TracingRateLimitConfig {
        burst: rl.burst,
        replenish_per_second: rl.replenish_per_second,
    }));
    debug!("Successfully reconfigured tracing");
    Ok(())
}

fn apply_device_config(device: &DeviceConfig) -> ConfigResult {
    apply_tracing_config(&device.tracing)?;
    Ok(())
}

/// Wait until the taps are dressed: see [`ConfigProcessorParams::taps_dressed`].
///
/// # Errors
///
/// Fails if the taps will not be dressed: the datapath stopped before reporting all its ports, or
/// the dataplane is shutting down.
async fn wait_for_taps_dressed(
    taps_dressed: &mut tokio::sync::watch::Receiver<bool>,
    genid: GenId,
) -> ConfigResult {
    /// How often to say that a config is still waiting, so that a datapath that never brings
    /// its ports up is visible.
    const NAG_INTERVAL: clock::Duration = clock::Duration::from_secs(10);

    if *taps_dressed.borrow() {
        return Ok(());
    }
    info!("Waiting for the taps to be dressed before applying config {genid}...");
    let started = clock::now();
    loop {
        match tokio::time::timeout(NAG_INTERVAL, taps_dressed.wait_for(|dressed| *dressed)).await {
            Ok(Ok(_)) => break,
            Ok(Err(_)) => {
                let msg = format!(
                    "the taps will not be dressed, so config {genid} cannot be applied: the \
                         datapath stopped before reporting all its ports, or the dataplane is \
                         shutting down"
                );
                error!("{msg}");
                return Err(ConfigError::InternalFailure(msg));
            }
            Err(_) => warn!(
                "Config {genid} has been waiting for the taps to be dressed for {}s",
                clock::elapsed(started).as_secs()
            ),
        }
    }
    info!("The taps are dressed: applying config {genid}");
    Ok(())
}

impl ConfigProcessor {
    /// Main method to apply a config
    async fn apply_gw_config(&mut self, config: Arc<ValidatedGwConfig>) -> Result<(), ConfigError> {
        let genid = config.genid();
        debug!("Applying config with genid '{genid}'...");

        let vpc_mgr = &self.vpc_mgr;
        let router_ctl = &self.proc_params.router_ctl;
        let vpcmapw = &mut self.proc_params.vpcmapw;
        let nattablesw = &mut self.proc_params.nattablesw;
        let natallocatorw = &mut self.proc_params.natallocatorw;
        let flow_filter_writer = &mut self.proc_params.flow_filter_writer;
        let aclfilterw = &mut self.proc_params.aclfilterw;
        let rate_limits = &self.proc_params.rate_limits;
        let ingress = &self.proc_params.ingress;
        let portfw_w = &mut self.proc_params.portfw_w;
        let flow_table = &self.proc_params.flow_table;

        // internal config should be available
        let internal = config.internal().unwrap_or_else(|| unreachable!());

        /* apply device config */
        apply_device_config(config.external().device())?;

        /* apply flow table capacity (falls back to default when not explicitly configured) */
        self.proc_params.flow_table.set_capacity(
            config
                .external()
                .flow_table_capacity()
                .map_or(FlowTable::DEFAULT_CAPACITY, |gwc| gwc.get()),
        );

        if genid == ExternalConfig::BLANK_GENID {
            /* apply config with VPC manager */
            vpc_mgr.apply_config(internal, genid).await?;
            info!("Successfully applied config for genid {genid}");
            return Ok(());
        }

        /* The router config is built from the taps as the kernel has them. Wait until they are
        dressed with their port's MAC and MTU, so that dressing cannot change them while, or after,
        the config is built from them. */
        wait_for_taps_dressed(&mut self.proc_params.taps_dressed, genid).await?;

        /* lock the CPI to prevent updates on the routing db */
        let _guard = router_ctl
            .lock()
            .await
            .map_err(|_| ConfigError::InternalFailure("Could not lock the CPI".to_string()))?;

        /* apply config with VPC manager */
        vpc_mgr.apply_config(internal, genid).await?;

        /* get vrf interfaces from kernel and build a hashmap keyed by name */
        let kernel_vrfs = vpc_mgr.get_kernel_vrfs().await?;

        let overlay = config.external().overlay();

        precheck_port_forwarding_config(overlay.vpc_table())?;

        /* apply flow-filter config */
        apply_flow_filter_config(config.external().overlay(), flow_filter_writer)?;

        /* apply ACL filter config */
        apply_acl_filter_config(overlay, aclfilterw)?;

        /* apply rate limits */
        apply_rate_limit_config(overlay, rate_limits)?;

        /* apply the ingress policy */
        apply_ingress_config(overlay, ingress)?;

        /* apply flow export */
        apply_flow_export_config(&config, &self.proc_params.flow_export)?;

        /* apply static NAT config */
        apply_static_nat_config(overlay.vpc_table(), nattablesw)?;

        /* open the new generation for stamping before the first walk that migrates flows into
        it. A flow created from here on stamps itself `genid`, so neither the walk missing it
        nor the publish at the end of this function can leave it stale. The flow-filter and
        ACL tables -- the two that enforce the generation -- are already the new ones by this
        point, so a flow stamped in the window really was validated against the configuration
        `genid` names. */
        self.proc_params.pipeline_data.open_generation(genid);

        /* apply masquerade config */
        apply_masquerade_config(
            overlay.vpc_table(),
            flow_table.as_ref(),
            natallocatorw,
            genid,
        );

        /* apply port-forwarding config */
        apply_port_forwarding_config(overlay.vpc_table(), flow_table.as_ref(), portfw_w, genid)?;

        /* migrate flows tracked without stateful NAT */
        apply_forced_flow_tracking_config(
            flow_table.as_ref(),
            flow_filter_writer,
            nattablesw,
            genid,
        );

        /* update stats mappings and seed names to the stats store */
        let _ = update_stats_vpc_mappings(&config, vpcmapw);

        /* apply config in router */
        apply_router_config(&kernel_vrfs, config.clone(), router_ctl).await?;

        /* update the pipeline generation id, iff config was applied */
        self.proc_params.pipeline_data.set_genid(genid);

        info!("Successfully applied config for genid {genid}");
        let _ = router_ctl.send_config(config).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use config::external::flowexport::{
        Attribute, Direction, Exporter, FlowExport, PacketRecord, Sampler, SflowExporter, Strategy,
    };
    use config::external::overlay::ratelimit::RateLimitTables;
    use std::num::NonZeroU32;

    /// Build a flow export that samples one packet in `rate` from VPC-1
    fn sampling_vpc_1(rate: u32) -> FlowExport {
        let sflow = SflowExporter {
            agent: "10.0.0.1".parse().unwrap(),
            sub_agent_id: 0,
            collectors: vec!["192.0.2.1:6343".parse().unwrap()],
        };
        FlowExport {
            exporters: [("noc".to_owned(), Exporter::Sflow(sflow))].into(),
            samplers: vec![Sampler {
                direction: Direction::Ingress,
                from: Some("VPC-1".to_owned()),
                to: None,
                sampling: vec![Strategy::Uniform(NonZeroU32::new(rate).unwrap())],
                record: PacketRecord::default(),
                annotate: [Attribute::DstVpc].into(),
                exporters: ["noc".to_owned()].into(),
            }],
        }
    }

    /// Check that applying a configuration publishes its flow export plan.  Also check that the
    /// plan stays the same, and keeps its generation, when we apply the configuration again or
    /// apply one that only changes something else.
    #[test]
    #[dpdk::with_eal]
    fn applying_a_config_publishes_its_flow_export_plan() {
        let mut config = crate::tests::mgmt::test::sample_external_config();
        config.flow_export = sampling_vpc_1(1000);
        let writer = FlowExportWriter::default();
        let apply = |config: &ExternalConfig| {
            let validated = config.clone().validate().unwrap();
            apply_flow_export_config(&validated, &writer).unwrap();
            let vpcs = validated.external().overlay().vpc_table();
            let vpc_1 = vpcs.values().find(|vpc| vpc.name() == "VPC-1").unwrap();
            (writer.load(), vpc_1.vni())
        };

        let before = writer.load().generation();
        let (plan, vpc_1) = apply(&config);
        assert_eq!(plan.generation(), before + 1);
        assert_eq!(plan.source_count(), 1);
        assert_eq!(plan.source_vni(0), Some(vpc_1));
        let [sampler] = plan.samplers() else {
            panic!("not one sampler: {:?}", plan.samplers());
        };
        assert_eq!((sampler.from, sampler.to), (Some(vpc_1), None));
        assert_eq!(sampler.rate, NonZeroU32::new(1000));
        assert!(sampler.dst_vpc);
        assert_eq!(*sampler.exporters, [0]);
        let expected: Vec<_> = config.flow_export.exporters.clone().into_iter().collect();
        assert_eq!(plan.exporters(), expected);

        let (again, _) = apply(&config);
        assert!(Arc::ptr_eq(&plan, &again));

        config.genid += 1;
        config.overlay.rate_limits = RateLimitTables::default();
        let (unrelated, _) = apply(&config);
        assert!(Arc::ptr_eq(&plan, &unrelated));

        config.flow_export = sampling_vpc_1(500);
        let (changed, _) = apply(&config);
        assert_eq!(changed.generation(), plan.generation() + 1);
        assert_eq!(changed.samplers()[0].rate, NonZeroU32::new(500));

        config.flow_export = FlowExport::default();
        let (off, _) = apply(&config);
        assert!(off.is_inert());
    }
}
