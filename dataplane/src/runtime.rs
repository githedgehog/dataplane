// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

use std::os::fd::AsRawFd;

use crate::packet_processor::start_router;
use crate::statistics::{TelemetrySources, spawn_metrics};
use args::{
    CmdArgs, DriverConfigSection, InterfaceArg, LaunchConfiguration, Parser, PortArg,
    TracingDisplayOption,
};

use crate::drivers::DriverError;
use crate::drivers::dpdk::{CpBridge, DatapathEnds, DriverDpdk, Port, PortIdentity, report_links};
use crate::drivers::kernel::DriverKernel;
use crate::drivers::status::{DriverStatusWriter, driver_status_access};
use crate::packet_processor::PipelineIngredients;
use crate::transceiver_agent::ModuleSnapshot;
use concurrency::thread;
#[allow(unused_imports)] // used under the loom/shuttle backends
use concurrency::thread::BuilderExt;
use hardware::netns::NetworkNamespace;
use lifecycle::{
    CancellationToken, DpSignal, Shutdown, default_deadlines, spawn_shutdown_watchdog,
};
use mgmt::{ConfigProcessorParams, LaunchError, MgmtParams, run_mgmt};

use config::external::names::GatewayName;
use dpdk::dev::DevInfo;
use dpdk::eal::Eal;
use hardware::pci::address::PciAddress;
use nix::unistd::gethostname;
use pyroscope::backend::{BackendConfig, PprofConfig, pprof_backend};
use pyroscope::pyroscope::{PyroscopeAgentBuilder, PyroscopeConfig};
use routing::{BmpServerParams, RouterCtlSender, RouterParamsBuilder, spawn_bmp_server};
use tracectl::{
    TracingControl, TracingRateLimitConfig, custom_target, get_trace_ctl, trace_target,
};

use tracing::{debug, error, info, level_filters::LevelFilter, warn};

use concurrency::sync::Arc;
use config::internal::routing::bmp::BmpOptions;
use config::internal::status::DataplaneStatus;
use net::tcp::TcpPort;
use std::time::Duration;
use tokio::sync::{RwLock, watch};
use traffic_control::ControlPlane;

trace_target!("dataplane", LevelFilter::DEBUG, &[]);
custom_target!("Pyroscope", LevelFilter::WARN, &["third-party"]);
custom_target!("kube", LevelFilter::WARN, &["third-party"]);
custom_target!("hyper", LevelFilter::WARN, &["third-party"]);
custom_target!("tower", LevelFilter::WARN, &["third-party"]);

const PYROSCOPE_APP_NAME: &str = "hedgehog-dataplane";

fn init_name(config: &LaunchConfiguration) -> Result<GatewayName, String> {
    let hostname;
    let name = if let Some(name) = &config.general.name {
        name.as_str()
    } else {
        hostname =
            gethostname().map_err(|errno| format!("Failed to get hostname: {}", errno.desc()))?;
        hostname
            .to_str()
            .ok_or_else(|| format!("Failed to convert hostname {}", hostname.display()))?
    };
    GatewayName::new(name).map_err(|e| format!("Invalid gateway name '{name}': {e}"))
}
fn init_logging(config: &LaunchConfiguration, gwname: &str) {
    // Log throttling is on by default; a missing --tracing-rate-limit uses the
    // default. It can be disabled at runtime via the dataplane CLI.
    let rate_limit = config.tracing.rate_limit.as_ref().map_or_else(
        TracingRateLimitConfig::default,
        |rate_limit| TracingRateLimitConfig {
            burst: rate_limit.burst,
            replenish_per_second: rate_limit.replenish_per_second,
        },
    );
    TracingControl::init_with_rate_limit(Some(rate_limit));

    let tctl = get_trace_ctl();
    info!(
        " ━━━━━━ Starting dataplane for gateway '{gwname}' (Version = {}) ━━━━━━",
        option_env!("VERSION").unwrap_or("dev").to_string()
    );

    if config.tracing.config.is_none() {
        tctl.set_default_level(LevelFilter::DEBUG)
            .expect("Setting default loglevel failed");
    }
}

fn process_tracing_cmds(config: Option<&str>, show_tags: bool, show_targets: bool) {
    if let Some(tracing) = config
        && let Err(e) = get_trace_ctl().setup_from_string(tracing)
    {
        error!("Invalid tracing configuration: {e}");
        panic!("Invalid tracing configuration: {e}");
    }
    if show_tags {
        let out = get_trace_ctl()
            .as_string_by_tag()
            .unwrap_or_else(|e| e.to_string());
        println!("{out}");
        std::process::exit(0);
    }
    if show_targets {
        let out = get_trace_ctl()
            .as_string()
            .unwrap_or_else(|e| e.to_string());
        println!("{out}");
        std::process::exit(0);
    }
}

/// Display tracing information before validating launch configuration or initializing EAL.
fn process_tracing_cmdline_only(args: &CmdArgs) {
    if !args.is_informational() {
        return;
    }
    TracingControl::init_with_rate_limit(None);
    if args.tracing_config_generate() {
        let out = get_trace_ctl()
            .as_config_string()
            .unwrap_or_else(|e| e.to_string());
        println!("{out}");
        std::process::exit(0);
    }
    process_tracing_cmds(
        args.tracing().map(String::as_str),
        args.show_tracing_tags(),
        args.show_tracing_targets(),
    );
}

fn parse_bmp_params(config: &LaunchConfiguration) -> (Option<BmpServerParams>, Option<BmpOptions>) {
    if let Some(bmp) = &config.bmp {
        let bind_addr = bmp.address;
        let interval: Duration = bmp.interval;

        info!("BMP: required. Bind-address: {bind_addr}, interval={interval:?}");

        // BMP server (for routing crate)
        let server = BmpServerParams { bind_addr };

        // BMP options for FRR (for internal config)
        let host = bind_addr.ip().to_string();
        let port = TcpPort::try_from(bind_addr.port()).expect("Invalid BMP port");
        let client = BmpOptions::new("bmp1", host, port)
            .set_retry(interval, interval.saturating_mul(4u32))
            .set_stats_interval(interval)
            .monitor_ipv4(true, true)
            .mirror(true);

        (Some(server), Some(client))
    } else {
        info!("BMP: disabled");
        (None, None)
    }
}

/// Start Pyroscope from a host-namespace thread so its own threads inherit that namespace.
fn start_pyroscope(
    url: &str,
) -> Option<pyroscope::PyroscopeAgent<pyroscope::pyroscope::PyroscopeAgentRunning>> {
    let pyroscope_config = PyroscopeConfig::default();
    let sample_rate = pyroscope_config.sample_rate;

    match PyroscopeAgentBuilder::new(
        url,
        PYROSCOPE_APP_NAME,
        sample_rate,
        pyroscope_config.spy_name,
        pyroscope_config.spy_version,
        pprof_backend(
            PprofConfig { sample_rate },
            BackendConfig {
                report_thread_name: true,
                ..BackendConfig::default()
            },
        ),
    )
    .build()
    {
        Ok(agent) => match agent.start() {
            Ok(running) => Some(running),
            Err(e) => {
                error!("Pyroscope start failed: {e}");
                None
            }
        },
        Err(e) => {
            error!("Pyroscope build failed: {e}");
            None
        }
    }
}

/// Place host-facing async and blocking work in init's original network namespace.
/// Each runtime thread enters that namespace; a spawned task checks placement at startup.
///
/// Tokio starts runtime threads lazily and retires idle blocking-pool threads, so this `setns` can
/// run at any point in the process's life. That needs `CAP_SYS_ADMIN` for as long as the dataplane
/// runs: dropping it would abort the process when the next host-runtime thread starts, possibly
/// hours later. Whoever drops privileges must either keep this capability deliberately or pre-start
/// a fixed set of threads (no blocking pool, or a bounded one that never retires its threads).
fn host_runtime(host_netns: &NetworkNamespace) -> Result<tokio::runtime::Runtime, String> {
    netns_runtime(host_netns, "host-rt", "host", None)
}

/// A runtime whose threads all live in `netns`; a spawned task checks placement at startup.
///
/// Sockets belong to the namespace of the thread that opens them, so work that must reach into
/// another namespace runs here rather than entering and leaving it on a shared thread.
/// `workers` bounds the runtime's size, for work that needs only a thread or two.
///
/// Its threads `setns` as they start, so they need `CAP_SYS_ADMIN` whenever that is: see
/// [`host_runtime`].
fn netns_runtime(
    netns: &NetworkNamespace,
    thread_name: &str,
    what: &str,
    workers: Option<usize>,
) -> Result<tokio::runtime::Runtime, String> {
    let expected = std::fs::read_link(format!("/proc/self/fd/{}", netns.as_raw().as_raw_fd()))
        .map_err(|e| format!("could not identify the {what} network namespace: {e}"))?
        .display()
        .to_string();

    let entering = Arc::new(
        netns
            .as_raw()
            .try_clone_to_owned()
            .map_err(|e| format!("could not duplicate the {what} namespace descriptor: {e}"))?,
    );

    let mut builder = tokio::runtime::Builder::new_multi_thread();
    if let Some(workers) = workers {
        builder.worker_threads(workers);
    }
    let thread_label = thread_name.to_string();
    let namespace_label = what.to_string();
    let runtime = builder
        .enable_all()
        .thread_name(thread_name)
        .on_thread_start(move || {
            if let Err(e) =
                nix::sched::setns(entering.as_ref(), nix::sched::CloneFlags::CLONE_NEWNET)
            {
                // Fatal for the process, not just this thread. Threads start lazily, so this can
                // happen long after the check below, and a thread left in the control namespace
                // would make its work fail only when it happened to land there.
                error!(
                    "a {thread_label} thread could not enter the {namespace_label} network \
                     namespace: {e}"
                );
                std::process::abort();
            }
        })
        .build()
        .map_err(|e| format!("could not build the {thread_name} runtime: {e}"))?;

    // Deliberately `spawn` and then wait, not `block_on`. `block_on` would poll the future on
    // *this* thread -- which is in the control namespace -- and cheerfully report that everything
    // is fine while proving nothing about the runtime's own threads.
    let observed = runtime
        .block_on(runtime.spawn(async { hardware::netns::current() }))
        .map_err(|e| format!("could not ask the {thread_name} runtime where it is: {e}"))?;

    if observed != expected {
        return Err(format!(
            "the {thread_name} runtime's threads are in network namespace {observed}, not the \
             {what} namespace {expected}; setns did not take effect"
        ));
    }

    info!("{thread_name} runs in the {what} network namespace, {observed}");
    Ok(runtime)
}

/// Start the flow exporter thread from the host runtime `host`.
///
/// The collectors are on the host's management network, so the exporter has to open its sockets in
/// the host namespace.  Its thread inherits the namespace of the thread that starts it, which is
/// why we do not start it from the caller's.
///
/// If we cannot start the thread, we log it and the workers count every sample as lost.
fn start_flow_export(
    host: &tokio::runtime::Handle,
    records: concurrency::sync::mpsc::Receiver<flow_export::Record>,
    plans: flow_export::FlowExportReader,
    status: flow_export::FlowExportStatus,
) -> Option<std::thread::JoinHandle<()>> {
    let spawn = move || flow_export::spawn(records, plans, status);
    match host.block_on(host.spawn_blocking(spawn)) {
        Ok(Ok(exporter)) => Some(exporter),
        Ok(Err(e)) => {
            error!("cannot start the flow exporter, flow export will lose every sample: {e}");
            None
        }
        Err(e) => {
            error!("flow exporter startup task failed, flow export will lose every sample: {e}");
            None
        }
    }
}

fn start_bmp(
    mgmt: &lifecycle::Subsystem,
    mgmt_handle: &tokio::runtime::Handle,
    bmp_params: &BmpServerParams,
    dp_status: Arc<RwLock<DataplaneStatus>>,
    rtr_ctl: RouterCtlSender,
) -> tokio::task::JoinHandle<()> {
    spawn_bmp_server(mgmt, mgmt_handle, bmp_params.bind_addr, dp_status, rtr_ctl)
}

// Main signal handling of dataplane occurs here
fn spawn_signal_handler(
    rt_handle: &tokio::runtime::Handle,
    mut sigrx: tokio::sync::mpsc::Receiver<DpSignal>,
    root: CancellationToken,
) {
    rt_handle.spawn(async move {
        loop {
            tokio::select! {
                Some(sig) = sigrx.recv() => {
                    info!("Processing signal {sig:?} from signal catcher");
                    match sig {
                        DpSignal::SIGTERM | DpSignal::SIGINT | DpSignal::SIGQUIT => root.cancel(),
                        DpSignal::SIGUSR1 | DpSignal::SIGUSR2 | DpSignal::SIGHUP | DpSignal::SIGALRM | DpSignal::SIGPIPE => {},
                    }
                }
                () = root.cancelled() => {
                    break;
                }
            }
        }
        info!("Signal handler ended");
    });
}

/// Keep EAL initialization separate from explicit device attachment.
fn eal_arguments(config: &LaunchConfiguration) -> Vec<String> {
    let main_lcore_arg = dpdk::eal::main_lcore_arg();

    let mut eal_args: Vec<String> = vec![
        "--no-auto-probing".to_string(),
        "--in-memory".to_string(),
        "--no-telemetry".to_string(),
        "--no-shconf".to_string(),
        "--iova-mode=va".to_string(),
        "--lcores".to_string(),
        main_lcore_arg,
    ];

    if let DriverConfigSection::Dpdk(dpdk) = &config.driver {
        // Preallocate the per-node memory selected by init.
        if let Some(plan) = &dpdk.hugepages
            && let Some(arg) = plan.numa_mem_arg()
        {
            debug!("EAL will preallocate {plan}");
            eal_args.push(format!("--numa-mem={arg}"));
        }
    } else {
        // Classifier-only: rte_acl needs the memory subsystem and nothing else.
        eal_args.push("--no-huge".to_string());
        eal_args.push("--no-pci".to_string());
    }

    eal_args
}

fn init_eal(config: &LaunchConfiguration) -> dpdk::eal::Eal {
    let eal_args = eal_arguments(config);
    info!("Initializing DPDK EAL with: {}", eal_args.join(" "));
    dpdk::eal::init(eal_args)
}

/// Validate every interface before probing any device.
fn configured_pci_ports(
    config: &LaunchConfiguration,
) -> Result<Vec<(&InterfaceArg, PciAddress)>, DriverError> {
    let mut selected = Vec::new();
    let mut addresses = std::collections::BTreeSet::new();
    for interface in config.driver.interfaces() {
        let name = interface.interface.clone();
        let Some(PortArg::PCI(ebdf)) = &interface.port else {
            return Err(DriverError::PortSetup(format!(
                "interface '{name}' needs a PCI address (--interface {name}=pci@0000:xx:yy.z)"
            )));
        };
        let address = PciAddress::try_from(ebdf.to_string().as_str()).map_err(|e| {
            DriverError::PortSetup(format!(
                "interface '{name}' has an invalid PCI address: {e}"
            ))
        })?;
        if !addresses.insert(address) {
            return Err(DriverError::PortSetup(format!(
                "PCI device {address} is configured more than once"
            )));
        }
        selected.push((interface, address));
    }
    if selected.is_empty() {
        return Err(DriverError::PortSetup(
            "no PCI devices were configured".to_string(),
        ));
    }
    Ok(selected)
}

/// Whether libibverbs can reach `address` from `roots`, if it is an mlx5 function; init made its
/// command channel's node (see `hardware::verbs`). The datapath thread's own sysfs is the one
/// mounted for its namespace.
fn verbs_reachable(
    roots: &hardware::verbs::Roots,
    address: PciAddress,
) -> Result<(), hardware::verbs::Unreachable> {
    let driver = std::fs::read_link(
        roots
            .sys
            .join("bus/pci/devices")
            .join(address.to_string())
            .join("driver"),
    );
    if !driver.is_ok_and(|d| d.file_name() == Some("mlx5_core".as_ref())) {
        return Ok(());
    }
    hardware::verbs::reachable(roots, address).map(|_| ())
}

/// Probe the configured devices
fn probe_ports<'c>(
    eal: &mut Eal,
    config: &'c LaunchConfiguration,
) -> Result<Vec<(&'c InterfaceArg, PciAddress)>, DriverError> {
    let selected = configured_pci_ports(config)?;
    for (interface, address) in &selected {
        let devargs = nic_offload::probe_args(*address);
        let devargs: Vec<&str> = devargs.iter().map(String::as_str).collect();
        let mut probed = eal.probe_pci_with(*address, &devargs);
        // mlx5 fails a probe it cannot reach through verbs with the ENOMEM a memory shortage gives,
        // which is no reason to drop the offload: a probe without it would fail the same way.
        if probed.is_err()
            && let Err(source) = verbs_reachable(&hardware::verbs::Roots::current(), *address)
        {
            return Err(DriverError::Verbs {
                interface: interface.interface.to_string(),
                address: *address,
                source,
            });
        }
        // NIC offload must never cost more than the offload: a port its driver arguments fail to
        // probe (a NIC's hardware steering may need more memory than the gateway reserves) is
        // probed as it would be without offload, and the NIC then enforces nothing.
        if let Err(e) = &probed
            && !devargs.is_empty()
        {
            warn!(
                "interface '{}': probing {address} for NIC offload ({}) failed: {e}; probing it \
                 without, so its NIC offloads nothing",
                interface.interface,
                devargs.join(",")
            );
            metrics::gauge!("nic_offload_probe_fallback", "pci" => address.to_string()).set(1.0);
            probed = eal.probe_pci_with(*address, &[]);
        }
        probed.map_err(|e| {
            DriverError::PortSetup(format!("interface '{}': {e}", interface.interface))
        })?;
    }
    Ok(selected)
}

/// Probe, configure and start the selected devices. Init must prepare their kernel bindings first.
fn bring_up_ports<'eal>(
    eal: &'eal Eal,
    config: &LaunchConfiguration,
    selected: Vec<(&InterfaceArg, PciAddress)>,
) -> Result<Vec<Port<'eal>>, DriverError> {
    let num_workers = config.driver.num_workers().get();
    // Every port's pool backs its packets in every port's transmit rings.
    let num_ports = u32::try_from(selected.len()).unwrap_or(u32::MAX);

    // Index probed ports whose ethdev names parse as PCI addresses.
    let mut probed: Vec<(PciAddress, DevInfo<'eal>)> = Vec::new();
    for info in eal.dev.iter() {
        let index = info.index();
        let name = info.name().map_err(|e| {
            DriverError::PortSetup(format!("could not read the name of DPDK port {index}: {e}"))
        })?;
        match PciAddress::try_from(name.as_str()) {
            Ok(addr) => probed.push((addr, info)),
            // Configuration currently accepts only PCI addresses.
            Err(e) => warn!("DPDK port {index} is named '{name}', which is not a PCI address: {e}"),
        }
    }
    info!(
        "EAL probed {} DPDK port(s): {}",
        probed.len(),
        probed
            .iter()
            .map(|(addr, _)| addr.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );

    let mut ports = Vec::new();
    for (interface, wanted) in selected {
        let name = interface.interface.clone();
        // TODO: Resolve suffixed PMD port names when init supports eswitch configuration.
        let at = probed.iter().position(|(addr, _)| *addr == wanted).ok_or_else(|| {
            DriverError::PortSetup(format!(
                "interface '{name}': probing PCI device {wanted} produced no Ethernet port with that name"
            ))
        })?;
        let (_, info) = probed.remove(at);
        let index = info.index();
        // Claim before any setup, so a port something else owns is refused up front.
        let port = eal
            .claim(index)
            .map_err(|e| DriverError::PortSetup(format!("cannot use port {index}: {e}")))?;

        // Configure, queue and start the device; this is where the port actually comes up.
        let started = Port::bring_up(
            eal,
            port,
            name,
            num_workers,
            num_ports,
            interface.mtu,
            interface.rx_descriptors,
            config.driver.idle().mode == args::IdleMode::Interrupt,
        )?;
        ports.push(started);
    }
    report_links(&ports, num_workers);

    if !probed.is_empty() {
        warn!(
            "{} probed DPDK port(s) were not named by any interface and will carry no traffic: {}",
            probed.len(),
            probed
                .iter()
                .map(|(addr, _)| addr.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    Ok(ports)
}

/// Move the calling thread into the datapath namespace, unless it is already there.
fn enter_datapath_netns(netns: &NetworkNamespace) -> Result<(), String> {
    let current = netns
        .is_current()
        .map_err(|e| format!("failed to identify the datapath network namespace: {e}"))?;
    if current {
        // `main` has already refused this and is shutting down; nothing to enter.
        return Ok(());
    }
    // libibverbs needs sysfs mounted in the destination network namespace.
    netns
        .enter_with_sysfs()
        .map_err(|e| format!("failed to enter the datapath network namespace: {e}"))?;
    info!(
        "Datapath thread is in network namespace {}",
        hardware::netns::current()
    );
    Ok(())
}

/// Channels between management and the datapath thread.
struct DatapathHandoff {
    /// The datapath reports whether it is ready for management to start.
    ready: std::sync::mpsc::Sender<Result<(), String>>,
    /// Management releases the datapath to touch devices; disconnecting stands it down instead.
    go: std::sync::mpsc::Receiver<()>,
    /// Disconnected once management has stopped and no longer uses EAL memory.
    release: std::sync::mpsc::Receiver<()>,
}

/// Run the packet path on a thread in the datapath namespace.
///
/// Report readiness once the namespace is entered (and, for DPDK, the EAL exists, since management
/// builds ACL classifiers in it), then wait for management startup before touching any device.
/// Driver threads inherit this thread's namespaces.
///
/// The EAL must be cleaned up on this thread, and only after management has dropped its ACL
/// classifiers, so this keeps it until `release` disconnects -- whether the driver ran or not.
#[allow(clippy::too_many_arguments)] // what the datapath thread is handed, once
fn run_datapath(
    config: &LaunchConfiguration,
    netns: &NetworkNamespace,
    workers: &lifecycle::Subsystem,
    ingredients: PipelineIngredients,
    status_writer: DriverStatusWriter,
    bridge: Option<DatapathEnds>,
    control_plane: watch::Receiver<ControlPlane>,
    transceivers: watch::Sender<ModuleSnapshot>,
    handoff: &DatapathHandoff,
) {
    if let Err(detail) = enter_datapath_netns(netns) {
        error!("{detail}");
        drop(handoff.ready.send(Err(detail)));
        return;
    }

    let mut eal = match config.driver {
        DriverConfigSection::Dpdk(_) => Some(init_eal(config)),
        DriverConfigSection::Kernel(_) => None,
    };

    if handoff.ready.send(Ok(())).is_err() {
        info!("The datapath is ready but nothing is waiting for it; stopping");
    } else if handoff.go.recv().is_err() {
        // A disconnected channel means management startup failed or was cancelled.
        info!("Datapath was told to stand down before starting");
    } else {
        match &mut eal {
            Some(eal) => run_dpdk_driver(
                eal,
                config,
                workers,
                ingredients,
                status_writer,
                bridge,
                control_plane,
                transceivers,
            ),
            None => run_kernel_driver(config, workers, ingredients, status_writer, bridge),
        }
    }

    if eal.is_some() {
        info!("Waiting for management to stop before cleaning up the EAL");
        // Only disconnection is ever sent.
        let _ = handoff.release.recv();
    }
}

/// Run the kernel driver until its workers stop.
fn run_kernel_driver(
    config: &LaunchConfiguration,
    workers: &lifecycle::Subsystem,
    ingredients: PipelineIngredients,
    status_writer: DriverStatusWriter,
    bridge: Option<DatapathEnds>,
) {
    concurrency::thread::scope(|scope| {
        info!("Using driver kernel...");
        if let Err(e) = DriverKernel::start(
            scope,
            workers,
            config.driver.interfaces().cloned().collect::<Vec<_>>(),
            config.driver.num_workers().get().into(),
            &ingredients.factory(),
            status_writer,
            bridge,
        ) {
            error!("Failed to start driver: {e}");
            workers.report_fatal("the kernel driver could not be started");
        }
    });
}

/// Bring up the DPDK ports and run their workers until they stop.
#[allow(clippy::too_many_arguments)]
fn run_dpdk_driver(
    eal: &mut Eal,
    config: &LaunchConfiguration,
    workers: &lifecycle::Subsystem,
    ingredients: PipelineIngredients,
    status_writer: DriverStatusWriter,
    mut bridge: Option<DatapathEnds>,
    control_plane: watch::Receiver<ControlPlane>,
    transceivers: watch::Sender<ModuleSnapshot>,
) {
    // Probe the ports passed in the config
    let probed = match probe_ports(eal, config) {
        Ok(ports) => ports,
        Err(e) => {
            error!("Failed to probe DPDK ports: {e}");
            workers.report_fatal("DPDK ports could not be probed");
            return;
        }
    };

    // Bring up all the probed ports
    let ports = match bring_up_ports(eal, config, probed) {
        Ok(ports) => ports,
        Err(e) => {
            error!("Failed to bring up DPDK ports: {e}");
            workers.report_fatal("DPDK ports could not be brought up");
            return;
        }
    };

    // Give each TAP its port's MAC and MTU.
    if let Some(bridge) = &mut bridge {
        for port in &ports {
            bridge.report(PortIdentity {
                name: port.name.clone(),
                mac: port.mac,
                mtu: Some(port.mtu),
                hardware: port.hardware.clone(),
                datapath_index: port.if_index,
                pci_address: port
                    .dev
                    .info()
                    .name()
                    .ok()
                    .and_then(|name| PciAddress::try_from(name.as_str()).ok()),
            });
        }
        // Management waits for the taps to be dressed before applying configurations.
        bridge.finish_reporting();
    }

    let offload = ingredients.offload_policy();
    // Queue handles borrow the ports, so workers must join before port shutdown.
    concurrency::thread::scope(|scope| {
        info!("Using driver DPDK...");
        match DriverDpdk::start(
            scope,
            workers,
            &ports,
            config.driver.num_workers(),
            config.driver.idle(),
            &ingredients.factory(),
            eal,
            status_writer,
            bridge.as_mut(),
            control_plane,
            &offload,
            config.metrics.transceiver_interval,
            transceivers,
        ) {
            Ok(()) => {
                // Inside the scope: it waits for every worker, so after it this would only run at
                // shutdown. The ports have claimed their taps once `start` returns.
                if let Some(bridge) = &bridge {
                    bridge.report_unclaimed();
                }
            }
            Err(e) => {
                error!("Failed to start driver: {e}");
                workers.report_fatal("the DPDK driver could not be started");
            }
        }
    });

    // Explicit shutdown reports errors that the Drop backstop would suppress.
    for port in ports {
        port.shutdown();
    }
}

#[allow(clippy::too_many_lines)]
pub fn main() {
    // Consume the handoff before runtimes or other components can acquire these FD numbers.
    let inherited = LaunchConfiguration::was_inherited().unwrap_or_else(|e| {
        eprintln!("Invalid init handoff: {e}");
        std::process::exit(1);
    });
    if !inherited {
        // Init forwards informational commands here, since only this binary knows every
        // tracing target. Anything else must be prepared by init.
        let args = CmdArgs::parse();
        process_tracing_cmdline_only(&args);
        eprintln!("The dataplane must be launched by dataplane-init, with the same arguments");
        std::process::exit(1);
    }
    // SAFETY: this is the only handoff reader, at process startup before other FD owners.
    let config = unsafe { LaunchConfiguration::inherit() };
    // SAFETY: init owns the reserved namespace FD; no other startup component has run yet.
    let datapath_netns = unsafe { LaunchConfiguration::inherit_netns() }
        .map_err(|e| e.to_string())
        .and_then(|fd| NetworkNamespace::from_fd(fd).map_err(|e| e.to_string()))
        .unwrap_or_else(|e| {
            eprintln!("Invalid datapath namespace handoff: {e}");
            std::process::exit(1);
        });
    // SAFETY: init owns the reserved host namespace FD; no other startup component has run yet.
    let host_netns = unsafe { LaunchConfiguration::inherit_host_netns() }
        .map_err(|e| e.to_string())
        .and_then(|fd| NetworkNamespace::from_fd(fd).map_err(|e| e.to_string()))
        .unwrap_or_else(|e| {
            eprintln!("Invalid host namespace handoff: {e}");
            std::process::exit(1);
        });

    let gwname = match init_name(&config) {
        Ok(name) => name,
        Err(e) => {
            eprintln!("Failed to set gateway name: {e}");
            std::process::exit(1);
        }
    };
    init_logging(&config, gwname.as_str());
    process_tracing_cmds(
        config.tracing.config.as_deref(),
        config.tracing.show.tags == TracingDisplayOption::Show,
        config.tracing.show.targets == TracingDisplayOption::Show,
    );

    // The DPDK EAL belongs to the datapath thread, which enters its namespace first.
    // The kernel driver only needs EAL memory for ACL classifiers.
    let _eal = match config.driver {
        DriverConfigSection::Dpdk(_) => None,
        DriverConfigSection::Kernel(_) => Some(init_eal(&config)),
    };

    let (bmp_server_params, bmp_client_opts) = parse_bmp_params(&config);

    let dp_status: Arc<RwLock<DataplaneStatus>> = Arc::new(RwLock::new(DataplaneStatus::new()));

    let (driver_status_writer, driver_status_reader) = driver_status_access();

    let shutdown = Shutdown::new();

    let mgmt_runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("mgmt-rt")
        .build()
        .expect("Failed to build mgmt runtime");
    let mgmt_handle = mgmt_runtime.handle().clone();

    // The way back out, if `dataplane-init` moved the control plane into a namespace of its own.
    // Otherwise this process is already where the outward-facing work belongs, and `host_handle`
    // is simply the mgmt runtime's. Nothing downstream has to know which case it is in.
    let host_runtime_guard = match host_netns.is_current() {
        Ok(true) => None,
        Ok(false) => match host_runtime(&host_netns) {
            Ok(runtime) => Some(runtime),
            Err(e) => {
                // Fatal. The alternative is a dataplane that comes up, never reaches Kubernetes,
                // and reports ten identical retry warnings that say nothing about namespaces.
                error!("{e}");
                shutdown.fail();
                None
            }
        },
        Err(e) => {
            error!("Failed to identify the host network namespace: {e}");
            shutdown.fail();
            None
        }
    };
    let host_handle = host_runtime_guard
        .as_ref()
        .map_or_else(|| mgmt_handle.clone(), |rt| rt.handle().clone());

    // Started here rather than before the runtimes, and on a host-runtime thread rather than this
    // one. The agent pushes to a Pyroscope server outside the fabric, and it spawns its own
    // threads to do it -- threads which inherit the network namespace of whichever thread created
    // them. Building it on the main thread would put the whole agent in the control namespace,
    // where its pushes have nowhere to go.
    let agent_running = match config.profiling.pyroscope_url.clone() {
        Some(url) => host_handle
            .block_on(host_handle.spawn_blocking(move || start_pyroscope(&url)))
            .unwrap_or_else(|e| {
                error!("Pyroscope startup task failed: {e}");
                None
            }),
        None => None,
    };

    let sigrx = lifecycle::spawn_signal_catcher(&mgmt_handle, shutdown.root.clone())
        .expect("failed to install signal handler");

    spawn_signal_handler(&mgmt_handle, sigrx, shutdown.root.clone());

    spawn_shutdown_watchdog(shutdown.root.clone(), default_deadlines::TOTAL, 124)
        .expect("failed to spawn shutdown watchdog");

    // The control-plane taps must live in a separate namespace from the datapath interfaces.
    match datapath_netns.is_current() {
        Ok(false) => {}
        Ok(true) => {
            error!(
                "The datapath network namespace is the control namespace: init must hand off a \
                 separate one holding the datapath's interfaces"
            );
            std::process::exit(1);
        }
        Err(e) => {
            error!("Failed to identify the datapath network namespace: {e}");
            std::process::exit(1);
        }
    }

    // Init starts FRR when the router binds its CPI socket, so create all taps first.
    let (mut cp_bridge, cp_ends) = CpBridge::create(
        &mgmt_handle,
        &shutdown.mgmt,
        config.driver.interfaces().map(|i| i.interface.clone()),
    )
    .unwrap_or_else(|e| {
        error!("Failed to build the control-plane bridge: {e}");
        std::process::exit(1);
    });

    // assemble router parameters
    let mut binding = RouterParamsBuilder::default();
    let rp_builder = binding
        .cli_sock_path(config.cli.cli_sock_path.clone())
        .cpi_sock_path(config.routing.control_plane_socket.clone())
        .frr_agent_path(config.routing.frr_agent_socket.clone());

    let Ok(router_params) = rp_builder.build() else {
        error!("Bad router configuration");
        panic!("Bad router configuration");
    };

    // start router
    let workers = std::num::NonZeroUsize::from(config.driver.num_workers());
    let mut setup = start_router(
        &shutdown.router,
        router_params,
        driver_status_reader.clone(),
        config.cli.capture_dir.clone(),
        workers,
    )
    .expect("failed to start router");

    // start ARP/ND (netlink socks live in control netns)
    setup
        .arp
        .launch(&mgmt_handle, &shutdown.arp)
        .expect("Failed to start ARP/ND");

    // start bmp server if indicated via cmd line. It is fine to start it after the router since no bgp session may be up
    // until a configuration is applied, and the mgmt is not yet up.
    let _bmp_handle = if let Some(bmp_params) = &bmp_server_params {
        Some(start_bmp(
            &shutdown.mgmt,
            &mgmt_handle,
            bmp_params,
            dp_status.clone(),
            setup.router.get_ctl_tx(),
        ))
    } else {
        None
    };

    // On the host runtime: something outside this process scrapes this endpoint, and in a fabric
    // that something is an Alloy pod on the node's own network. A listener bound inside the
    // control namespace is one nothing can reach.
    spawn_metrics(
        &shutdown.metrics,
        &host_handle,
        config.metrics.address,
        setup.stats,
        setup.rate_limits.reader(),
        setup.ingress.reader(),
        TelemetrySources {
            packets: setup.pkt_stats.clone(),
            flows: setup.flow_table.clone(),
            driver: driver_status_reader.clone(),
            masquerade: setup.natallocatorw.get_reader(),
            taps: cp_bridge
                .ports()
                .iter()
                .map(|port| (port.name.to_string(), port.counters.clone()))
                .collect(),
            hugepages: config.driver.hugepages().cloned(),
            flow_export: setup.flow_export_status.clone(),
        },
    );

    // The thread ends when the workers do, so we don't have to join it
    let _exporter = start_flow_export(
        &host_handle,
        setup.flow_export_records,
        setup.flow_export.reader(),
        setup.flow_export_status.clone(),
    );

    let ingredients = setup.pipeline;
    let pipeline_data = ingredients.data();

    // What LLDP needs from outside the datapath: the host's management address, which only the host
    // namespace can see.
    let (management_address, management_addressed) = tokio::sync::watch::channel(None);
    // The addresses and peers that decide which traffic is the control plane's, from the config.
    let (control_plane, control_planes) = watch::channel(ControlPlane::default());
    shutdown.mgmt.spawn_on(
        crate::lldp_agent::management_address(management_address, shutdown.mgmt.cancel_token()),
        &host_handle,
    );

    // Module reads need a netlink socket where the ports' netdevs are, and a thread that may block on
    // the module's bus, so they get a small runtime of their own in the datapath namespace; mstlink
    // runs there too, from the one thread that would keep its privileges. Losing them costs
    // telemetry, not forwarding.
    let wants_module_runtime =
        config.metrics.transceiver_interval.is_some() || config.metrics.mstlink_interval.is_some();
    let transceiver_runtime = wants_module_runtime
        .then(|| {
            netns_runtime(&datapath_netns, "module-rt", "datapath", Some(1))
                .inspect_err(|e| warn!("{e}; no transceiver or physical layer readings"))
                .ok()
        })
        .flatten();

    if let Some(runtime) = &transceiver_runtime {
        if let Some(interval) = config.metrics.transceiver_interval {
            crate::transceiver_agent::start(
                runtime.handle(),
                &shutdown.metrics,
                cp_bridge.ports(),
                interval,
                &setup.transceivers,
            );
        }
        if let Some(interval) = config.metrics.mstlink_interval {
            crate::phy_agent::start(
                runtime.handle(),
                &shutdown.metrics,
                cp_bridge.ports(),
                interval,
                &setup.phy,
            );
        }
    }
    // Stop LLDP before the workers so its shutdown frames can reach the datapath.
    let new_neighbors = crate::lldp_agent::start(
        &mgmt_handle,
        &shutdown.protocols,
        cp_bridge.ports(),
        gwname.as_str(),
        &management_addressed,
    );
    if let Some(heard) = cp_bridge.take_heard() {
        crate::lldp_agent::listen(
            &mgmt_handle,
            &shutdown.protocols,
            heard,
            cp_bridge.ports(),
            new_neighbors,
            setup.lldp_neighbors.clone(),
        );
    }

    // What management publishes about the ports, gathered from the driver and the agents.
    let ports = crate::port_status::start(
        &mgmt_handle,
        &shutdown.mgmt,
        crate::port_status::Sources {
            driver: driver_status_reader,
            modules: setup.transceivers.subscribe(),
            phy: setup.phy.subscribe(),
            neighbors: setup.lldp_neighbors.subscribe(),
        },
    );

    // Management applies configurations other than the blank one only once the datapath's ports
    // are reported and the bridge has tried to dress their taps (a dressing may fail), since it
    // builds the router config from the taps as the kernel has them.
    let taps_dressed = cp_bridge.taps_dressed();

    concurrency::thread::scope(|scope| {
        // Management waits for the datapath to be ready, then releases it after its own startup.
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let handoff = DatapathHandoff {
            ready: ready_tx,
            go: go_rx,
            release: release_rx,
        };

        let transceivers = setup.transceivers.clone();
        let spawned = thread::Builder::new()
            .name("datapath".to_string())
            .spawn_scoped(scope, {
                let config = &config;
                let netns = &datapath_netns;
                let workers = &shutdown.workers;
                move || {
                    run_datapath(
                        config,
                        netns,
                        workers,
                        ingredients,
                        driver_status_writer,
                        Some(cp_ends),
                        control_planes,
                        transceivers,
                        &handoff,
                    );
                }
            });
        // Cancel on failure, then follow the normal shutdown path.
        if let Err(e) = spawned {
            error!("Failed to spawn the datapath thread: {e}");
            shutdown.fail();
        } else {
            // Nothing below may serve a configuration until a DPDK EAL exists.
            match ready_rx.recv() {
                Ok(Ok(())) => info!("The datapath is ready; starting management"),
                Ok(Err(e)) => {
                    error!("The datapath failed to start: {e}");
                    shutdown.fail();
                }
                Err(_) => {
                    error!("The datapath thread stopped without reporting why");
                    shutdown.fail();
                }
            }
        }

        let mgmt_result = run_mgmt(
            &mgmt_handle,
            &host_handle,
            &shutdown.mgmt,
            MgmtParams {
                config_dir: config
                    .config_server
                    .as_ref()
                    .and_then(|c| c.config_dir.clone()),
                hostname: gwname.to_string(),
                interfaces: config
                    .driver
                    .interfaces()
                    .map(|i| i.interface.clone())
                    .collect(),
                processor_params: ConfigProcessorParams {
                    router_ctl: setup.router.get_ctl_tx(),
                    pipeline_data,
                    flow_table: setup.flow_table,
                    syn_proxy: setup.syn_proxy,
                    vpcmapw: setup.vpcmapw,
                    nattablesw: setup.nattablesw,
                    natallocatorw: setup.natallocatorw,
                    flow_filter_writer: setup.flow_filter_writer,
                    aclfilterw: setup.aclfiltertablesw,
                    rate_limits: setup.rate_limits,
                    ingress: setup.ingress,
                    portfw_w: setup.portfw_w,
                    flow_export: setup.flow_export,
                    vpc_stats_store: setup.vpc_stats_store,
                    dp_status_r: dp_status.clone(),
                    bmp_options: bmp_client_opts,
                    gwname: gwname.clone(),
                    control_plane,
                    ports,
                    taps_dressed,
                },
            },
        );

        match mgmt_result {
            Ok(()) => {
                info!("Management is running now");

                // Release the datapath to bring up its devices and start workers.
                if go_tx.send(()).is_err() {
                    error!("The datapath thread is gone; cannot start the packet path");
                    shutdown.fail();
                }
            }
            Err(LaunchError::Cancelled) => {
                // Don't call shutdown.fail() — that flips the fatal flag
                // and turns a graceful SIGINT into a non-zero exit, which
                // systemd would restart-loop.
                info!("Mgmt init cancelled; proceeding to shutdown");
            }
            Err(e) => {
                error!("Failed to start mgmt: {e}. Stopping dataplane...");
                shutdown.fail();
            }
        }

        mgmt_handle.block_on(shutdown.root.cancelled());
        info!("Shutting down dataplane");
        mgmt_handle.block_on(shutdown.drain_in_order());

        setup.router.stop();
        mgmt_runtime.shutdown_timeout(Duration::from_secs(2));

        if let Some(runtime) = transceiver_runtime {
            runtime.shutdown_timeout(Duration::from_secs(2));
        }

        // Shut down alongside mgmt, and after it: the k8s status updater is the last thing that
        // should still be talking, and it reports the state mgmt has just finished arriving at.
        // Present only when the control plane was moved; otherwise `host_handle` was mgmt's all
        // along and this would be shutting the same runtime down twice.
        if let Some(host_runtime) = host_runtime_guard {
            host_runtime.shutdown_timeout(Duration::from_secs(2));
        }

        // Management's ACL classifiers are gone; the datapath may now clean up the EAL.
        drop(release_tx);
    });

    let exit_code = i32::from(shutdown.is_fatal());

    if let Some(running) = agent_running {
        match running.stop() {
            Ok(ready) => ready.shutdown(),
            Err(e) => error!("Pyroscope stop failed: {e}"),
        }
    }
    info!("Dataplane shutdown completed");
    std::process::exit(exit_code);
}

#[cfg(test)]
mod verbs_tests {
    use hardware::verbs::Unreachable;
    use hardware::verbs::fake::Fake;

    use super::verbs_reachable;

    /// A failed probe of a function DPDK drives without verbs has nothing to do with verbs.
    #[test]
    fn a_function_without_mlx5_is_not_checked() {
        for fake in [Fake::new(), Fake::new().driver("vfio-pci")] {
            verbs_reachable(&fake.roots(), Fake::address()).unwrap();
        }
    }

    #[test]
    fn an_mlx5_function_without_its_rdma_device_is_unreachable() {
        let fake = Fake::new().driver("mlx5_core");
        assert!(matches!(
            verbs_reachable(&fake.roots(), Fake::address()),
            Err(Unreachable::NoDevice { .. })
        ));
    }

    /// Init makes the node; one still missing at probe time is reported, not made.
    #[test]
    fn an_mlx5_function_without_its_node_is_unreachable() {
        let fake = Fake::new().driver("mlx5_core").rdma_device().channel("1:3");
        assert!(matches!(
            verbs_reachable(&fake.roots(), Fake::address()),
            Err(Unreachable::NoNode { .. })
        ));
    }

    #[test]
    fn an_mlx5_function_with_its_node_is_reachable() {
        let fake = Fake::new()
            .driver("mlx5_core")
            .rdma_device()
            .channel("1:3")
            .node();
        verbs_reachable(&fake.roots(), Fake::address()).unwrap();
    }
}

#[cfg(test)]
mod probe_tests {
    use super::*;

    // Inherited configurations may contain interface lists rejected by CLI conversion.
    fn launch_config(args: &CmdArgs) -> LaunchConfiguration {
        let driver = args.driver_name().unwrap();
        let interface = if driver == "kernel" {
            "eth0=kernel@eth0"
        } else {
            "eth0=pci@0000:01:00.0"
        };
        let mut config = LaunchConfiguration::try_from(
            CmdArgs::try_parse_from(["dataplane", "--driver", driver, "--interface", interface])
                .unwrap(),
        )
        .unwrap();
        match &mut config.driver {
            DriverConfigSection::Dpdk(driver) => driver.interfaces = args.interfaces().collect(),
            DriverConfigSection::Kernel(driver) => driver.interfaces = args.interfaces().collect(),
        }
        config
    }

    #[test]
    fn eal_never_probes_configured_interfaces_implicitly() {
        for command_line in [
            vec!["dataplane", "--driver", "dpdk"],
            vec![
                "dataplane",
                "--driver",
                "dpdk",
                "--interface",
                "eth0=pci@0000:01:00.0",
            ],
            vec![
                "dataplane",
                "--driver",
                "kernel",
                "--interface",
                "eth0=kernel@eth0",
            ],
        ] {
            let args = CmdArgs::try_parse_from(command_line).unwrap();
            let config = launch_config(&args);
            let flags = eal_arguments(&config);
            assert!(flags.iter().any(|flag| flag == "--no-auto-probing"));
            assert!(!flags.iter().any(|flag| matches!(
                flag.as_str(),
                "-a" | "--allow" | "--auto-probing" | "--vdev"
            )));
            assert!(!flags.iter().any(|flag| flag.contains("0000:01:00.0")));
            assert_eq!(
                flags.iter().any(|flag| flag == "--no-pci"),
                args.driver_name() == Some("kernel")
            );
        }
    }

    #[test]
    fn validate_all_interfaces_before_selecting_devices() {
        for (interfaces, message) in [
            (None, "no PCI devices"),
            (
                Some("eth0=pci@0000:01:00.0,eth1=kernel@eth1"),
                "needs a PCI address",
            ),
            (
                Some("eth0=pci@0000:ab:00.0,eth1=pci@0000:AB:00.0"),
                "configured more than once",
            ),
        ] {
            let mut command_line = vec!["dataplane", "--driver", "dpdk"];
            if let Some(interfaces) = interfaces {
                command_line.extend(["--interface", interfaces]);
            }
            let args = CmdArgs::try_parse_from(command_line).unwrap();
            assert!(
                configured_pci_ports(&launch_config(&args))
                    .unwrap_err()
                    .to_string()
                    .contains(message)
            );
        }
        let args = CmdArgs::try_parse_from([
            "dataplane",
            "--driver",
            "dpdk",
            "--interface",
            "eth1=pci@0000:02:00.0,eth0=pci@0000:01:00.0",
        ])
        .unwrap();
        let config = launch_config(&args);
        assert_eq!(
            configured_pci_ports(&config)
                .unwrap()
                .into_iter()
                .map(|(interface, address)| (interface.interface.clone(), address))
                .collect::<Vec<_>>(),
            vec![
                (
                    net::interface::InterfaceName::try_from("eth1").unwrap(),
                    PciAddress::try_from("0000:02:00.0").unwrap()
                ),
                (
                    net::interface::InterfaceName::try_from("eth0").unwrap(),
                    PciAddress::try_from("0000:01:00.0").unwrap()
                ),
            ]
        );
    }
}

#[cfg(test)]
mod test {
    use super::{host_runtime, start_flow_export};
    use caps::Capability;
    use clock::Duration;
    use fixin::wrap;
    use hardware::netns::NetworkNamespace;
    use test_utils::with_caps;

    /// The namespace the calling thread is in, in the `net:[...]` form `readlink` gives.
    fn here() -> String {
        hardware::netns::current()
    }

    /// The whole point of the split: a task on this runtime must run somewhere other than the
    /// thread that built it.
    ///
    /// Written as an inequality *and* an equality. Asserting only that the runtime is in the
    /// target namespace would also pass if `setns` had silently done nothing and both were the
    /// same namespace to begin with, which is exactly the failure this is guarding.
    #[n_vm::test]
    #[wrap(with_caps([Capability::CAP_SYS_ADMIN]))]
    fn tasks_run_in_the_namespace_the_runtime_was_given() {
        let elsewhere = NetworkNamespace::create().expect("should be able to make a namespace");
        let expected = std::fs::read_link(format!(
            "/proc/self/fd/{}",
            std::os::fd::AsRawFd::as_raw_fd(&elsewhere.as_raw())
        ))
        .expect("the namespace descriptor should be readable")
        .display()
        .to_string();

        let caller = here();
        assert_ne!(
            caller, expected,
            "a freshly created namespace should not be the one this thread is already in; \
             without that the rest of this test proves nothing"
        );

        let runtime = host_runtime(&elsewhere).expect("the host runtime should build and verify");

        let observed = runtime.block_on(runtime.spawn(async { here() })).unwrap();
        assert_eq!(
            observed, expected,
            "a spawned task ran in {observed}, not the namespace the runtime was given"
        );
        assert_ne!(
            observed, caller,
            "the task ran in the caller's namespace, so setns did nothing"
        );
    }

    /// `spawn_blocking` threads come from a different pool than the workers, and the Pyroscope
    /// agent is built on one of them. If `on_thread_start` did not cover that pool the agent would
    /// be created in the wrong namespace while every worker looked correct.
    #[n_vm::test]
    #[wrap(with_caps([Capability::CAP_SYS_ADMIN]))]
    fn blocking_threads_are_in_the_namespace_too() {
        let elsewhere = NetworkNamespace::create().expect("should be able to make a namespace");
        let caller = here();
        let runtime = host_runtime(&elsewhere).expect("the host runtime should build and verify");

        let observed = runtime
            .block_on(runtime.spawn_blocking(here))
            .expect("the blocking task should run");
        assert_ne!(
            observed, caller,
            "a spawn_blocking thread stayed in the caller's namespace, so anything built on one \
             -- the Pyroscope agent above, for instance -- would push from the wrong place"
        );
    }

    /// A dataplane whose namespace work silently failed is worse than one that refuses to start,
    /// because the symptoms are timeouts rather than an error. Handing `host_runtime` the
    /// namespace the caller is *already* in is the closest thing to "setns did nothing" that can
    /// be arranged on purpose, and it must still be reported as agreement rather than as failure.
    #[n_vm::test]
    #[wrap(with_caps([Capability::CAP_SYS_ADMIN]))]
    fn the_current_namespace_is_accepted_rather_than_mistaken_for_a_failure() {
        let ours = NetworkNamespace::open("/proc/thread-self/ns/net")
            .expect("this thread's own namespace should be openable");
        let runtime = host_runtime(&ours).expect("entering the namespace we are in should succeed");
        let observed = runtime.block_on(runtime.spawn(async { here() })).unwrap();
        assert_eq!(observed, here());
    }

    /// Check that the exporter's thread, and so its sockets, are in the host namespace even though
    /// we start it from another one
    #[n_vm::test]
    #[wrap(with_caps([Capability::CAP_SYS_ADMIN]))]
    fn the_flow_exporter_runs_in_the_host_namespace() {
        let host = NetworkNamespace::create().expect("should be able to make a namespace");
        let runtime = host_runtime(&host).expect("the host runtime should build and verify");
        let expected = runtime
            .block_on(runtime.spawn(async { here() }))
            .expect("the task should run");
        assert_ne!(expected, here());

        let (queue, records) = flow_export::queue(1);
        let exporter = start_flow_export(
            runtime.handle(),
            records,
            flow_export::FlowExportWriter::default().reader(),
            flow_export::FlowExportStatus::default(),
        )
        .expect("the exporter should start");

        // A thread sets its own name as it starts, so it may take a moment to show up
        let namespace = || {
            std::fs::read_dir("/proc/self/task")
                .expect("our threads should be listed")
                .filter_map(|task| Some(task.ok()?.path()))
                .find(|task| {
                    std::fs::read_to_string(task.join("comm"))
                        .is_ok_and(|name| name.trim_end() == "flow-export")
                })
                .and_then(|task| std::fs::read_link(task.join("ns/net")).ok())
        };
        let deadline = clock::deadline(Duration::from_secs(5));
        let observed = loop {
            if let Some(observed) = namespace() {
                break observed.display().to_string();
            }
            assert!(clock::now() < deadline, "no flow-export thread");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(observed, expected);

        drop(queue);
        exporter.join().expect("the exporter ends with its queue");
    }
}
