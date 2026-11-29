// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

#![doc = include_str!("../README.md")]
#![deny(clippy::pedantic, missing_docs)]

mod cpus;
mod frr;
mod hugepages;
mod isolate;
mod kernel_interfaces;
mod netns_names;
mod socket;
mod supervisor;
mod verbs;
mod vfio;

use std::collections::BTreeMap;
use std::num::NonZero;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::time::Duration;

use args::{
    AsFinalizedMemFile, CmdArgs, DpdkDriverConfigSection, DriverConfigSection, LaunchConfiguration,
    Parser, PortArg,
};
use command_fds::{CommandFdExt, FdMapping};
use devlink::{DevlinkHandle, Netns, ReloadAction};
use futures::TryStreamExt;
use hardware::NodeAttributes;
use hardware::netns::NetworkNamespace;
use hardware::nic::{BindToVfioPci, PciNic};
use hardware::pci::address::PciAddress;
use hardware::support::{DpdkDriverType, SupportedDevice};
use nix::errno::Errno;
use nix::mount::MsFlags;
use supervisor::{Outcome, Process, Supervisor, SupervisorError};
use tracing::{Level, debug, error, info, span, warn};

/// Where the dataplane is installed.
const DATAPLANE_BINARY: &str = "/bin/dataplane";

/// Where profile counters are written when the launcher does not say.
///
/// This survives the container being restarted and the rest of its filesystem does not, which is
/// the whole point: the restart that ends a run is often the thing you wanted the profile of.
const DEV_PERF_DIR: &str = "/var/run/dataplane";

/// The variable LLVM's profiling runtime reads to decide where counters go.
const PROFILE_FILE_ENV: &str = "LLVM_PROFILE_FILE";

/// Where an instrumented build's counters go when the launcher does not say.
///
/// In [`DEV_PERF_DIR`] for the same reason a perf profile is: everything else a container writes
/// lives on a filesystem that goes away with it, so the restart that ended the run would also
/// destroy the evidence about it.
///
/// A plain name, deliberately not one of LLVM's `%m` merge-pool patterns. Each dump writes the
/// counters accumulated since the process started, so merging a second dump into the first would
/// add two overlapping totals and count everything before the first dump twice. Overwriting is
/// right here: the newest dump already contains the oldest.
const DEV_PROFILE_FILE: &str = "/var/run/dataplane/dataplane.profraw";

/// Where to tell the dataplane to write profile counters, if anywhere.
///
/// `None` leaves the environment alone -- either nobody asked for a dump, or the launcher already
/// chose a destination and gets to keep it.
fn profile_file(dump_enabled: bool, already_set: bool) -> Option<&'static str> {
    if dump_enabled && !already_set {
        Some(DEV_PROFILE_FILE)
    } else {
        None
    }
}

/// Optional hugetlbfs mounts. EAL uses memfd-backed hugepages with `--in-memory`.
/// Omit mount size caps; the hugepage pool limits available memory.
const HUGETLBFS_MOUNTS: &[(&str, &str)] = &[
    ("/dev/hugepages/1G", "pagesize=1G,rw"),
    ("/dev/hugepages/2M", "pagesize=2M,rw"),
];

/// How long to wait for a device's devlink instance to appear in init's network namespace.
///
/// When a dataplane exits, the kernel destroys its namespace and returns each device to the
/// host namespace asynchronously, reinitializing its driver. A quick restart can get here first.
const DEVLINK_RETURN_TIMEOUT: Duration = Duration::from_secs(10);

/// A device named in the configuration, resolved against the hardware actually present.
struct ResolvedDevice {
    address: PciAddress,
    supported: SupportedDevice,
    /// Receive descriptors per queue: the interface's `/rxd`, if it names them.
    rx_descriptors: Option<u16>,
}

fn init_tracing() {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_file(true)
        .with_level(true)
        .with_line_number(true)
        .init();
}

/// Mount hugetlbfs on a best-effort basis.
fn mount_hugepages() {
    for (path, options) in HUGETLBFS_MOUNTS {
        if let Err(e) = std::fs::DirBuilder::new().recursive(true).create(path) {
            warn!("could not create {path}: {e}; skipping this hugetlbfs mount");
            continue;
        }
        match nix::mount::mount(
            Some("hugetlbfs"),
            *path,
            Some("hugetlbfs"),
            MsFlags::empty(),
            Some(*options),
        ) {
            Ok(()) => info!("mounted hugetlbfs at {path} ({options})"),
            Err(nix::errno::Errno::EBUSY) => {
                debug!("hugetlbfs already mounted at {path}");
            }
            Err(e) => warn!(
                "could not mount hugetlbfs at {path}: {e}. The dataplane uses --in-memory and \
                 should still start, but hugepages will not be visible under {path}."
            ),
        }
    }
}

/// Resolve and validate all configured PCI devices before changing any driver bindings.
///
/// `scan` is `None` when hwloc could not describe the machine; each device is then identified from
/// its own sysfs entry instead.
fn resolve_devices(
    dpdk: &DpdkDriverConfigSection,
    scan: Option<&hardware::Node>,
) -> Result<Vec<ResolvedDevice>, String> {
    if dpdk.interfaces.is_empty() {
        return Err("the DPDK driver was selected but no interfaces were configured".into());
    }
    // Every PCI device on the machine, by address.
    let present: Option<BTreeMap<PciAddress, &hardware::pci::PciDeviceAttributes>> =
        scan.map(|scan| {
            scan.iter()
                .filter_map(|node| match node.attributes() {
                    Some(NodeAttributes::Pci(pci)) => Some((pci.address(), pci)),
                    _ => None,
                })
                .collect()
        });
    if let Some(present) = &present {
        debug!("hardware scan found {} PCI device(s)", present.len());
    }

    let mut resolved = Vec::new();
    let mut problems = Vec::new();

    for interface in &dpdk.interfaces {
        let name = &interface.interface;
        let Some(PortArg::PCI(ebdf)) = &interface.port else {
            problems.push(format!(
                "interface '{name}' does not name a PCI device; the DPDK driver requires one"
            ));
            continue;
        };
        let rx_descriptors = interface.rx_descriptors;
        let address = match PciAddress::try_from(ebdf.to_string().as_str()) {
            Ok(address) => address,
            Err(e) => {
                problems.push(format!(
                    "interface '{name}' names an invalid PCI address: {e}"
                ));
                continue;
            }
        };
        let Some(present) = &present else {
            match PciNic::new(address) {
                Ok(nic) => {
                    let supported = nic.device();
                    info!(
                        "interface '{name}' is {address}: {supported} ({driver})",
                        driver = DpdkDriverType::from(supported)
                    );
                    resolved.push(ResolvedDevice {
                        address,
                        supported,
                        rx_descriptors,
                    });
                }
                Err(e) => problems.push(format!("interface '{name}': {e}")),
            }
            continue;
        };
        let Some(attributes) = present.get(&address) else {
            problems.push(format!(
                "interface '{name}' names PCI device {address}, which is not present on this machine"
            ));
            continue;
        };
        match SupportedDevice::try_from((attributes.vendor_id(), attributes.device_id())) {
            Ok(supported) => {
                info!(
                    "interface '{name}' is {address}: {supported} ({driver})",
                    driver = DpdkDriverType::from(supported)
                );
                resolved.push(ResolvedDevice {
                    address,
                    supported,
                    rx_descriptors,
                });
            }
            Err(_) => problems.push(format!(
                "interface '{name}' names PCI device {address}, which is not a supported network \
                 device (vendor {vendor:?}, device {device:?})",
                vendor = attributes.vendor_id(),
                device = attributes.device_id(),
            )),
        }
    }

    if problems.is_empty() {
        Ok(resolved)
    } else {
        Err(problems.join("\n  "))
    }
}

/// Validate IOMMU groups for devices that need vfio-pci.
fn check_vfio(devices: &[ResolvedDevice]) -> Result<(), String> {
    let vfio: Vec<PciAddress> = devices
        .iter()
        .filter(|d| DpdkDriverType::from(d.supported) == DpdkDriverType::VfioPci)
        .map(|d| d.address)
        .collect();
    let problems = vfio::blockers(sysfs::sysfs_root().inner(), &vfio);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n  "))
    }
}

/// Make the VFIO nodes the vfio-pci devices need, where this process's `/dev` lacks them.
/// See [`vfio::missing_nodes`].
fn expose_vfio_nodes(devices: &[ResolvedDevice]) -> Result<(), String> {
    let vfio: Vec<PciAddress> = devices
        .iter()
        .filter(|d| DpdkDriverType::from(d.supported) == DpdkDriverType::VfioPci)
        .map(|d| d.address)
        .collect();
    if vfio.is_empty() {
        return Ok(());
    }
    let missing = vfio::missing_nodes(
        sysfs::sysfs_root().inner(),
        std::path::Path::new("/dev"),
        &vfio,
    )
    .map_err(|e| e.to_string())?;
    for node in &missing {
        info!(
            "creating {} ({}), which vfio-pci made after this container's /dev was filled in",
            node.path.display(),
            node.number
        );
    }
    vfio::create_nodes(&missing).map_err(|e| e.to_string())
}

/// Bind non-bifurcated devices to vfio-pci, removing their kernel netdevs.
/// Leave mlx5 bound to its kernel driver, which DPDK needs for RDMA verbs access.
fn prepare_devices(devices: &[ResolvedDevice]) -> Result<(), String> {
    for device in devices {
        let driver = DpdkDriverType::from(device.supported);
        match driver {
            DpdkDriverType::Bifurcated => {
                info!(
                    "{} ({}) uses a bifurcated driver; leaving it bound to the kernel",
                    device.supported, device.address
                );
            }
            DpdkDriverType::VfioPci => {
                info!(
                    "binding {} ({}) to vfio-pci",
                    device.supported, device.address
                );
                let mut nic = PciNic::new(device.address)
                    .map_err(|e| format!("cannot open PCI device {}: {e}", device.address))?;
                nic.bind_to_vfio_pci()
                    .map_err(|e| format!("failed to bind {} to vfio-pci: {e}", device.address))?;
            }
        }
    }
    Ok(())
}

/// Whether the RDMA subsystem will let a network namespace own a device.
///
/// `ib_core.netns_mode=0` selects exclusive mode at boot. Runtime changes require
/// that no network namespaces other than the initial one exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RdmaNetnsMode {
    /// A device belongs to one namespace.
    Exclusive,
    /// Devices remain in the initial namespace and are visible across namespaces.
    Shared,
    /// `ib_core` is not loaded, or the parameter is not where it is expected.
    Unknown,
}

/// Where the kernel exposes the RDMA namespace mode.
const IB_CORE_NETNS_MODE: &str = "/sys/module/ib_core/parameters/netns_mode";

/// Interpret the contents of [`IB_CORE_NETNS_MODE`].
fn parse_netns_mode(raw: &str) -> RdmaNetnsMode {
    match raw.trim() {
        "N" | "0" => RdmaNetnsMode::Exclusive,
        "Y" | "1" => RdmaNetnsMode::Shared,
        other => {
            warn!("{IB_CORE_NETNS_MODE} contained {other:?}, which is neither Y nor N");
            RdmaNetnsMode::Unknown
        }
    }
}

/// Read the RDMA namespace mode from the `ib_core` module parameter.
fn rdma_netns_mode() -> RdmaNetnsMode {
    match std::fs::read_to_string(IB_CORE_NETNS_MODE) {
        Ok(raw) => parse_netns_mode(&raw),
        Err(e) => {
            debug!("could not read {IB_CORE_NETNS_MODE}: {e}");
            RdmaNetnsMode::Unknown
        }
    }
}

/// Warn if the RDMA namespace mode may leave `bifurcated` devices visible outside the datapath.
///
/// Shared visibility may still let the PMD reach the device, so this is diagnostic only.
fn warn_if_rdma_shared(bifurcated: &[&ResolvedDevice]) {
    match rdma_netns_mode() {
        RdmaNetnsMode::Exclusive => {}
        RdmaNetnsMode::Shared => warn!(
            "RDMA shared mode keeps devices {} in init_net after devlink moves. If the PMD \
             cannot find them, boot with ib_core.netns_mode=0. \
             Switching to exclusive mode at runtime requires no other network namespaces.",
            bifurcated
                .iter()
                .map(|d| d.address.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        RdmaNetnsMode::Unknown => warn!(
            "could not determine the RDMA namespace mode; if the datapath finds no device, \
             check `rdma system show` for `netns exclusive`"
        ),
    }
}

/// Move bifurcated devices with devlink driver reinitialization; vfio-pci devices need no move.
///
/// Unlike moving only the netdev, devlink reload also moves the RDMA device when the host uses
/// exclusive RDMA namespace mode (`ib_core.netns_mode=0`). In the default shared mode the RDMA
/// device stays visible from every namespace. Reload retrains links and changes ifindices.
/// The descriptor names the destination without a `/run/netns` mount.
async fn move_devices_to_netns(
    devices: &[ResolvedDevice],
    netns: &NetworkNamespace,
) -> Result<(), String> {
    let bifurcated: Vec<&ResolvedDevice> = devices
        .iter()
        .filter(|d| {
            matches!(
                DpdkDriverType::from(d.supported),
                DpdkDriverType::Bifurcated
            )
        })
        .collect();

    if !bifurcated.is_empty() {
        warn_if_rdma_shared(&bifurcated);
    }

    for device in devices {
        if matches!(
            DpdkDriverType::from(device.supported),
            DpdkDriverType::VfioPci
        ) {
            debug!(
                "{} is bound to vfio-pci and has no network namespace to move between",
                device.address
            );
        }
    }

    if bifurcated.is_empty() {
        return Ok(());
    }

    let (connection, handle) =
        devlink::new_connection().map_err(|e| format!("could not open a devlink socket: {e}"))?;
    // Poll the connection to service requests made through the handle.
    let connection = tokio::spawn(connection);

    // A previous dataplane's devices return here asynchronously once its namespace is destroyed.
    let deadline = clock::deadline(DEVLINK_RETURN_TIMEOUT);
    let mut problems = Vec::new();
    for device in bifurcated {
        let target = DevlinkHandle::new("pci", device.address.to_string());
        info!(
            "moving {} into the datapath network namespace",
            device.address
        );

        let as_fd = u32::try_from(netns.as_raw().as_raw_fd()).unwrap_or(u32::MAX);
        let mut backoff = Duration::from_millis(50);
        loop {
            match handle
                .reload_into(
                    &target,
                    ReloadAction::DriverReinit,
                    None,
                    Some(Netns::Fd(as_fd)),
                )
                .await
            {
                Ok(_) => info!(
                    "{} is now in the datapath network namespace",
                    device.address
                ),
                Err(devlink::Error::NetlinkError(e))
                    if e.code.map(NonZero::get) == Some(-(Errno::ENODEV as i32)) =>
                {
                    if clock::deadline(backoff) <= deadline {
                        debug!(
                            "devlink instance {target} is not here yet; retrying in {backoff:?}"
                        );
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(Duration::from_secs(1));
                        continue;
                    }
                    problems.push(format!(
                        "devlink instance {target} did not appear in this network namespace \
                         within {DEVLINK_RETURN_TIMEOUT:?}. If a previous dataplane just exited, \
                         the kernel may still be returning the device; otherwise dataplane-init \
                         must run in the host network namespace, which is where the kernel \
                         returns devices from a destroyed namespace"
                    ));
                }
                Err(e) => problems.push(format!(
                    "could not move {} into the datapath network namespace: {e}",
                    device.address
                )),
            }
            break;
        }
    }

    connection.abort();

    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n  "))
    }
}

/// Why the interfaces in the datapath namespace could not all be raised.
#[derive(Debug, thiserror::Error)]
enum BringUpError {
    /// The raising thread could not enter the datapath namespace.
    #[error("could not enter the datapath network namespace: {0}")]
    EnterNetns(#[source] hardware::netns::NetnsError),
    /// A runtime for the netlink conversation could not be built.
    #[error("could not build a runtime for netlink: {0}")]
    Runtime(#[source] std::io::Error),
    /// No netlink socket could be opened in the datapath namespace.
    #[error("could not open a netlink socket: {0}")]
    Netlink(#[source] std::io::Error),
    /// The kernel would not list the namespace's interfaces.
    #[error("could not list interfaces: {0}")]
    List(#[source] rtnetlink::Error),
    /// Some interfaces were listed but refused to come up.
    #[error(
        "could not bring {} interface(s) up: {}",
        .0.len(),
        .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
    )]
    Interfaces(Vec<InterfaceUpError>),
    /// The thread raising the interfaces panicked.
    #[error("the thread bringing datapath interfaces up panicked")]
    Panicked,
}

/// One interface that refused to come up.
#[derive(Debug, thiserror::Error)]
#[error("could not bring '{name}' (index {index}) up: {source}")]
struct InterfaceUpError {
    /// The interface's name, or `index N` if the kernel reported none.
    name: String,
    /// The interface's index in the datapath namespace.
    index: u32,
    /// What netlink said.
    #[source]
    source: rtnetlink::Error,
}

/// Raise every interface in the init-owned datapath namespace, including loopback.
/// Namespace moves clear `IFF_UP`, and bifurcated devices need the kernel netdev up for carrier.
/// Enumerate by ifindex because devlink reload may change interface names.
///
/// Returns how many interfaces other than `lo` were raised. Zero is not an error: a vfio-pci
/// device has no netdev to bring up at all.
async fn bring_up_interfaces_in_netns() -> Result<usize, BringUpError> {
    let (connection, handle, _) = rtnetlink::new_connection().map_err(BringUpError::Netlink)?;
    let connection = tokio::spawn(connection);

    let result = async {
        let mut links = handle.link().get().execute();
        let mut failed = Vec::new();
        let mut brought_up = 0usize;
        while let Some(link) = links.try_next().await.map_err(BringUpError::List)? {
            let index = link.header.index;
            let name = link
                .attributes
                .iter()
                .find_map(|a| match a {
                    rtnetlink::packet_route::link::LinkAttribute::IfName(n) => Some(n.clone()),
                    _ => None,
                })
                .unwrap_or_else(|| format!("index {index}"));
            match handle
                .link()
                .set(rtnetlink::LinkUnspec::new_with_index(index).up().build())
                .execute()
                .await
            {
                Ok(()) => {
                    info!("brought {name} up in the datapath network namespace");
                    if name != "lo" {
                        brought_up += 1;
                    }
                }
                Err(source) => failed.push(InterfaceUpError {
                    name,
                    index,
                    source,
                }),
            }
        }
        if failed.is_empty() {
            Ok(brought_up)
        } else {
            Err(BringUpError::Interfaces(failed))
        }
    }
    .await;

    connection.abort();
    result
}

/// Raise datapath interfaces on a temporary thread, preserving the caller's namespace.
///
/// Returns what [`bring_up_interfaces_in_netns`] does.
fn bring_up_datapath_interfaces(netns: &NetworkNamespace) -> Result<usize, BringUpError> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                netns.enter().map_err(BringUpError::EnterNetns)?;
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(BringUpError::Runtime)?
                    .block_on(bring_up_interfaces_in_netns())
            })
            .join()
            .map_err(|_| BringUpError::Panicked)?
    })
}

/// Create verbs channel nodes after moved devices register in the datapath namespace.
/// A temporary thread uses that namespace's sysfs view for exclusive RDMA mode.
/// The nodes are created in the `/dev` inherited by the dataplane; see [`verbs`].
fn expose_verbs_nodes(netns: &NetworkNamespace, devices: &[ResolvedDevice]) -> Result<(), String> {
    let bifurcated: Vec<PciAddress> = devices
        .iter()
        .filter(|d| DpdkDriverType::from(d.supported) == DpdkDriverType::Bifurcated)
        .map(|d| d.address)
        .collect();
    if bifurcated.is_empty() {
        return Ok(());
    }
    let deadline = clock::deadline(verbs::SETTLE_TIMEOUT);
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                netns.enter_with_sysfs().map_err(|e| {
                    format!("could not look at the datapath network namespace's sysfs: {e}")
                })?;
                verbs::expose(
                    &hardware::verbs::Roots::current(),
                    &bifurcated,
                    deadline,
                    |channel| {
                        hardware::devnode::replace(
                            &channel.node,
                            channel.number,
                            verbs::PERMISSIONS,
                        )
                    },
                )
                .map_err(|errors| {
                    errors
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("\n  ")
                })
            })
            .join()
            .map_err(|_| "the thread making verbs nodes panicked".to_string())?
    })
}

/// Create a descriptor-owned namespace and move the datapath devices into it.
fn isolate_devices(devices: &[ResolvedDevice]) -> Result<NetworkNamespace, String> {
    let netns = NetworkNamespace::create()
        .map_err(|e| format!("could not create a network namespace for the datapath: {e}"))?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("could not build a runtime to talk to devlink: {e}"))?;

    runtime.block_on(move_devices_to_netns(devices, &netns))?;
    // The move left them down; a bifurcated device's port follows its netdev, so without this the
    // datapath starts cleanly and carries nothing.
    let brought_up = bring_up_datapath_interfaces(&netns).map_err(|e| e.to_string())?;
    if brought_up == 0 {
        warn!(
            "the datapath namespace holds no interface but loopback; expected for a vfio-pci \
             device, and a sign the move did not land for a bifurcated one"
        );
    }
    expose_verbs_nodes(&netns, devices)?;
    Ok(netns)
}

/// Move kernel-driver netdevs into the datapath namespace with `IFLA_NET_NS_FD`.
/// Moving clears their addresses/routes and leaves them administratively down.
/// The driver uses `AF_PACKET`; control-plane addresses belong on the matching taps.
async fn move_interfaces_to_netns(
    interfaces: &[String],
    netns: &NetworkNamespace,
) -> Result<(), String> {
    let (connection, handle, _) =
        rtnetlink::new_connection().map_err(|e| format!("could not open a netlink socket: {e}"))?;
    let connection = tokio::spawn(connection);

    let result = async {
        let mut problems = Vec::new();
        for name in interfaces {
            // Looked up by name and moved by index. The name is what the configuration gives, but
            // it is also what a tap is about to take in the control namespace, so resolving to an
            // index first means the move cannot be redirected by a later name collision.
            let link = match handle
                .link()
                .get()
                .match_name(name.clone())
                .execute()
                .try_next()
                .await
            {
                Ok(Some(link)) => link,
                Ok(None) => {
                    problems.push(format!("interface '{name}' does not exist"));
                    continue;
                }
                Err(e) => {
                    problems.push(format!("could not look up interface '{name}': {e}"));
                    continue;
                }
            };

            info!("moving {name} into the datapath network namespace");
            // The descriptor is borrowed for this call only; the kernel resolves it during the
            // request and takes its own reference to the namespace.
            if let Err(e) = handle
                .link()
                .set(
                    rtnetlink::LinkUnspec::new_with_index(link.header.index)
                        .setns_by_fd(netns.as_raw().as_raw_fd())
                        .build(),
                )
                .execute()
                .await
            {
                problems.push(format!("could not move '{name}' into the namespace: {e}"));
                continue;
            }
            info!("{name} is now in the datapath network namespace");
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("\n  "))
        }
    }
    .await;

    connection.abort();
    result
}

/// Create the datapath's network namespace and move the kernel driver's interfaces into it.
///
/// The kernel-driver twin of [`isolate_devices`], with the same ownership rule: the descriptor
/// alone keeps the namespace alive, nothing is registered under `/run/netns`, and when this process
/// exits the kernel returns the interfaces to where they came from.
fn isolate_interfaces(interfaces: &[String]) -> Result<NetworkNamespace, String> {
    let netns = NetworkNamespace::create()
        .map_err(|e| format!("could not create a network namespace for the datapath: {e}"))?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("could not build a runtime to talk to netlink: {e}"))?;

    runtime.block_on(move_interfaces_to_netns(interfaces, &netns))?;
    // Same reason as the DPDK path. This one was covered by an init container running
    // `ip l set dev <iface> up` in shell, which is why only DPDK ever showed the hole.
    let brought_up = bring_up_datapath_interfaces(&netns).map_err(|e| e.to_string())?;
    if brought_up < interfaces.len() {
        warn!(
            "{} interface(s) were moved into the datapath namespace but only {brought_up} \
             besides loopback came up there",
            interfaces.len()
        );
    }
    Ok(netns)
}

/// Choose the control namespace and return a descriptor for the original namespace.
/// Create a private namespace only when init also starts FRR. External FRR must
/// share the caller's namespace unless `--control-netns` explicitly selects another.
/// When the control plane stays put, the original namespace is the current one.
fn place_control_plane(
    path: Option<&String>,
    supervise_frr: bool,
) -> Result<NetworkNamespace, String> {
    if path.is_none() && !supervise_frr {
        info!(
            "the control plane stays in the namespace this process started in: FRR is not ours to \
             start, so it is somewhere we cannot follow, and it has to see the taps"
        );
        return NetworkNamespace::current()
            .map_err(|e| format!("could not open the current network namespace: {e}"));
    }
    enter_control_netns(path)
}

/// Enter the selected control namespace and bring up loopback.
/// Do this after moving the NICs, while their devlink instances are still reachable,
/// and before spawning children so they inherit the control namespace.
///
/// The process holds the control namespace alive. Return a descriptor for the
/// original namespace so the dataplane can create its host-facing runtime there.
fn enter_control_netns(path: Option<&String>) -> Result<NetworkNamespace, String> {
    // Opened *before* the move, because afterwards there is no way to name it. `/proc/self/ns/net`
    // always means "the namespace this thread is in now", so asking after `setns` returns the
    // control namespace and the way back is lost. The dataplane needs it: its Kubernetes client,
    // its metrics endpoint and its Pyroscope pushes all reach outside the fabric, and the control
    // namespace is a place with no route anywhere.
    let host = NetworkNamespace::open("/proc/self/ns/net")
        .map_err(|e| format!("could not open the current network namespace: {e}"))?;

    let netns = if let Some(path) = path {
        info!("entering the control network namespace at {path}");
        NetworkNamespace::open(path)
            .map_err(|e| format!("could not open the control network namespace {path}: {e}"))?
    } else {
        info!("creating a network namespace for the control plane");
        NetworkNamespace::create()
            .map_err(|e| format!("could not create a control network namespace: {e}"))?
    };

    // Mount a fresh sysfs after entering the control namespace. `setns` alone leaves
    // /sys showing the old namespace, so netdev cannot identify the taps correctly.
    // Children inherit this private mount namespace; datapath threads make their own.
    netns
        .enter_with_sysfs()
        .map_err(|e| format!("could not enter the control network namespace: {e}"))?;
    info!(
        "control plane is in network namespace {}",
        hardware::netns::current()
    );

    // A current-thread runtime, so the netlink socket below is opened on *this* thread -- the one
    // that just entered the namespace. A multi-threaded runtime would open it on a worker thread
    // which is still in the namespace this process started in.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| {
            format!("could not build a runtime to configure the control namespace: {e}")
        })?;
    runtime.block_on(bring_up_loopback())?;

    // Dropped rather than kept: this process is in the namespace, which is what holds it open.
    drop(netns);
    Ok(host)
}

/// Bring `lo` up in the calling thread's network namespace.
async fn bring_up_loopback() -> Result<(), String> {
    let (connection, handle, _) = rtnetlink::new_connection()
        .map_err(|e| format!("could not open a netlink socket in the control namespace: {e}"))?;
    let connection = tokio::spawn(connection);

    let result = async {
        let link = handle
            .link()
            .get()
            .match_name("lo".to_string())
            .execute()
            .try_next()
            .await
            .map_err(|e| format!("could not look up lo: {e}"))?
            .ok_or_else(|| "the control namespace has no loopback interface".to_string())?;
        handle
            .link()
            .set(
                rtnetlink::LinkUnspec::new_with_index(link.header.index)
                    .up()
                    .build(),
            )
            .execute()
            .await
            .map_err(|e| format!("could not bring lo up: {e}"))
    }
    .await;

    connection.abort();
    result?;
    debug!("lo is up in the control namespace");
    Ok(())
}

/// Anything that can go wrong between "the hardware is ready" and "the gateway is running".
#[derive(Debug, thiserror::Error)]
enum HandoffError {
    /// The datapath namespace descriptor could not be duplicated for the dataplane.
    #[error("could not duplicate the datapath network namespace descriptor: {0}")]
    DuplicateNetns(#[source] std::io::Error),

    /// The isolated cgroup's threads descriptor could not be duplicated for the dataplane.
    #[error("could not duplicate the isolated cgroup's threads descriptor: {0}")]
    DuplicateThreads(#[source] std::io::Error),

    /// Two descriptors wanted the same number in the child.
    #[error("could not place the dataplane's descriptors: {0}")]
    PlaceDescriptors(#[source] command_fds::FdMappingCollision),

    /// A runtime for the supervisor could not be built.
    #[error("could not build a runtime to supervise the gateway: {0}")]
    Runtime(#[source] std::io::Error),

    /// A gateway socket could not be cleared before startup.
    #[error("could not clear stale socket {path}: {source}")]
    Socket {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// FRR could not be worked out well enough to start it.
    #[error(transparent)]
    Frr(#[from] frr::FrrError),

    /// Supervision itself failed.
    #[error(transparent)]
    Supervisor(#[from] SupervisorError),
}

/// Pass sealed configuration, its integrity hash, and duplicated namespace descriptors.
/// Init retains its namespace descriptors until the gateway shuts down.
fn dataplane_process(
    config: LaunchConfiguration,
    netns: &NetworkNamespace,
    host_netns: &NetworkNamespace,
) -> Result<Process, HandoffError> {
    let mut config_file = config.finalize();
    let integrity_check = config_file.integrity_check().finalize().to_owned_fd();
    let config_fd = config_file.to_owned_fd();

    let mappings = vec![
        FdMapping {
            parent_fd: integrity_check,
            child_fd: LaunchConfiguration::STANDARD_INTEGRITY_CHECK_FD,
        },
        FdMapping {
            parent_fd: config_fd,
            child_fd: LaunchConfiguration::STANDARD_CONFIG_FD,
        },
        FdMapping {
            parent_fd: netns
                .as_raw()
                .try_clone_to_owned()
                .map_err(HandoffError::DuplicateNetns)?,
            child_fd: LaunchConfiguration::STANDARD_NETNS_FD,
        },
        // The namespace this process started in: the dataplane's way out to Kubernetes, its
        // metrics scraper and Pyroscope. Also duplicated rather than handed over: once the control
        // plane has moved, this process's copy is the only thing on our side still referring to
        // it, and a supervisor that outlives one dataplane has to hand the next one the same way
        // back.
        FdMapping {
            parent_fd: host_netns
                .as_raw()
                .try_clone_to_owned()
                .map_err(HandoffError::DuplicateNetns)?,
            child_fd: LaunchConfiguration::STANDARD_HOST_NETNS_FD,
        },
    ];

    let mut mappings = mappings;
    if let Some(isolation) = ISOLATION.get() {
        mappings.push(FdMapping {
            parent_fd: isolation
                .threads
                .try_clone()
                .map_err(HandoffError::DuplicateThreads)?
                .into(),
            child_fd: LaunchConfiguration::STANDARD_ISOLATED_THREADS_FD,
        });
    }

    let mut command = std::process::Command::new(DATAPLANE_BINARY);
    command
        .fd_mappings(mappings)
        .map_err(HandoffError::PlaceDescriptors)?;

    // Preserve the launch environment and any caller-supplied backtrace setting.
    if std::env::var_os("RUST_BACKTRACE").is_none() {
        command.env("RUST_BACKTRACE", "full");
    }

    // Tied to the same switch as the SIGUSR1 forwarding, so asking for profile dumps configures
    // both halves at once: a forward that arrives with nowhere to write is not much use. Inert in
    // an uninstrumented build, which has no profiling runtime to read the variable.
    if let Some(path) = profile_file(
        std::env::var_os(supervisor::DEV_PROFILE_DUMP_ENV).is_some(),
        std::env::var_os(PROFILE_FILE_ENV).is_some(),
    ) {
        if let Err(e) = std::fs::create_dir_all(DEV_PERF_DIR) {
            warn!("could not create {DEV_PERF_DIR} for profile counters: {e}");
        }
        info!("profile counters will be written to {path}");
        command.env(PROFILE_FILE_ENV, path);
    }

    Ok(Process::new("dataplane", command))
}

/// The hugepages `dpdk` needs on the NICs' nodes, or fail.
fn reserve(
    dpdk: &args::DpdkDriverConfigSection,
    devices: &[ResolvedDevice],
    scan: Option<&hardware::Node>,
) -> hugepages::Reservation {
    hugepages::reserve_for(
        &devices
            .iter()
            .map(|d| (d.address, d.rx_descriptors))
            .collect::<Vec<_>>(),
        scan,
        dpdk.num_workers.get(),
        dpdk.hugepages_gib,
    )
    .unwrap_or_else(|e| fail("hugepage configuration is unusable", &e))
}

/// Set to `1` to isolate the busy CPUs from the host (`isolate`).
const ISOLATE_ENV: &str = "DATAPLANE_ISOLATE";

/// The CPU isolation in force, if any: its threads descriptor goes to every dataplane started, and
/// it is undone at exit.
static ISOLATION: std::sync::OnceLock<isolate::Isolation> = std::sync::OnceLock::new();

/// The CPUs this process may use, ascending.
fn allowed_cpus() -> nix::Result<Vec<usize>> {
    use nix::sched::{CpuSet, sched_getaffinity};
    let set = sched_getaffinity(nix::unistd::Pid::from_raw(0))?;
    Ok((0..CpuSet::count())
        .filter(|&cpu| set.is_set(cpu).unwrap_or(false))
        .collect())
}

/// Where the dataplane's roles run (`cpus`), from the scan, this process's CPUs and the NICs, or
/// `None` (placing over the process's CPUs as they are) if those can't be read. Keeps this process
/// to the plan's housekeeping CPUs.
fn place_cpus(
    scan: Option<&hardware::Node>,
    devices: &[ResolvedDevice],
    workers: u16,
) -> Option<args::CpuPlan> {
    let allowed = match allowed_cpus() {
        Ok(allowed) => allowed,
        Err(e) => {
            warn!(
                "cannot read the CPUs this process may use ({e}); not placing the dataplane's threads"
            );
            return None;
        }
    };
    let topology = scan.map_or_else(Default::default, hardware::cpu::CpuTopology::of);
    let mut near: Vec<usize> = devices
        .iter()
        .filter_map(|d| scan.and_then(|s| hardware::cpu::CpuTopology::near(s, d.address)))
        .flatten()
        .collect();
    near.sort_unstable();
    near.dedup();
    let planned = cpus::plan(&cpus::Ask {
        topology: &topology,
        allowed: &allowed,
        near: &near,
        workers: usize::from(workers),
    })?;
    for warning in &planned.warnings {
        warn!("CPU PLACEMENT IS DEGRADED: {warning}");
    }
    info!("CPU placement: {}", planned.plan);
    // Everything init does and starts from here on (FRR, the dataplane and all of its threads but
    // the workers, which move to their own CPUs) runs on the housekeeping CPUs.
    keep_to(&planned.plan.housekeeping);
    if std::env::var_os(ISOLATE_ENV).is_some_and(|v| v == "1") {
        // Only the busy cores (workers', control's and their SMT siblings) are isolated, and the
        // isolated cgroup keeps no pressure-stall accounting: isolated idle spare cores hand their
        // timers to the worker's CPU, and PSI re-arms its averaging work there (measured,
        // RESULTS.md). `DATAPLANE_ISOLATE_SPARES=1` / `DATAPLANE_ISOLATE_PSI=1` turn either back on.
        let off = |name: &str| std::env::var_os(name).is_none_or(|v| v != "1");
        let plan = &planned.plan;
        let mut cores: Vec<u32> = plan.workers.clone();
        cores.push(plan.control);
        let core_of = |cpu: u32| {
            topology
                .pus
                .iter()
                .find(|p| p.os == cpu as usize)
                .map(|p| p.core)
        };
        let busy_cores: Vec<Option<u64>> = cores.iter().map(|&c| core_of(c)).collect();
        let mut busy = cores.clone();
        busy.extend(
            plan.idle
                .iter()
                .copied()
                .filter(|&c| !off("DATAPLANE_ISOLATE_SPARES") || busy_cores.contains(&core_of(c))),
        );
        match isolate::isolate(plan, &busy, !off("DATAPLANE_ISOLATE_PSI")) {
            Ok(isolation) => {
                let _ = ISOLATION.set(isolation);
            }
            Err(e) => warn!("CPU ISOLATION IS OFF: {e}"),
        }
    }
    Some(planned.plan)
}

/// Keep this process (its calling thread, and so everything it starts after) to `cpus`.
fn keep_to(cpus: &[u32]) {
    use nix::sched::{CpuSet, sched_setaffinity};
    let mut set = CpuSet::new();
    for &cpu in cpus {
        if let Err(e) = set.set(cpu as usize) {
            warn!("cannot keep init to CPU {cpu}: {e}");
            return;
        }
    }
    if let Err(e) = sched_setaffinity(nix::unistd::Pid::from_raw(0), &set) {
        warn!("cannot keep init and what it starts to CPUs {cpus:?}: {e}");
    }
}

/// Remove socket filesystem entries
fn clean_up_endpoints(
    config: &LaunchConfiguration,
    supervise_frr: bool,
) -> Result<(), HandoffError> {
    let control_plane_socket = &config.routing.control_plane_socket;
    let agent_socket = &config.routing.frr_agent_socket;

    debug!("Removing {control_plane_socket}");
    socket::remove_stale(std::path::Path::new(control_plane_socket)).map_err(|source| {
        HandoffError::Socket {
            path: control_plane_socket.into(),
            source,
        }
    })?;

    if supervise_frr {
        debug!("Removing {agent_socket}");
        socket::remove_stale(std::path::Path::new(agent_socket)).map_err(|source| {
            HandoffError::Socket {
                path: agent_socket.into(),
                source,
            }
        })?;
    }

    Ok(())
}

/// Prepare and supervise the gateway.
/// When init owns FRR, start dataplane, watchfrr, and agent in that order, waiting
/// for each socket before starting its consumer. Zebra's `hh_dplane` connects to the dataplane's
/// control-plane socket as it loads, so a zebra started first comes up unable to tell the datapath
/// anything.
async fn run_gateway(
    config: LaunchConfiguration,
    netns: NetworkNamespace,
    host_netns: NetworkNamespace,
    supervise_frr: bool,
) -> Result<Outcome, HandoffError> {
    // Taken before the configuration is consumed below.
    let control_plane_socket = config.routing.control_plane_socket.clone();
    let agent_socket = config.routing.frr_agent_socket.clone();

    let supervisor = Supervisor::new()?;

    // Clear owned endpoints before any child starts, including configured paths outside /run/frr.
    clean_up_endpoints(&config, supervise_frr)?;

    let dataplane = dataplane_process(config, &netns, &host_netns)?;
    let mut processes = if supervise_frr {
        vec![dataplane.ready_when_socket_exists(control_plane_socket)]
    } else {
        // Nothing here is waiting on it, so there is nothing to gain by waiting: FRR is in a
        // container of its own and already has to tolerate starting in any order.
        vec![dataplane]
    };

    // Nothing starts until `supervisor.run`, so FRR's state directory is still ready before the
    // dataplane binds its control-plane socket there.
    if supervise_frr {
        frr::prepare_state_dir(std::path::Path::new(frr::STATE_DIR))?;
        let (config_dir, daemon_dir) = frr::install();
        let daemons = frr::enabled_daemons(&config_dir, &daemon_dir)?;
        processes.push(frr::watchfrr(&daemons));
        processes.push(frr::agent(&agent_socket));
    }

    // start the processes
    Ok(supervisor.run(processes).await?)
}

/// Start the gateway and stay as its supervisor, returning the status this process should exit
/// with.
///
/// A **current-thread** runtime, and this matters more than it looks. Children inherit the network
/// and mount namespaces of the thread that forks them, and the namespace work above was done on
/// this thread. A multi-threaded runtime would spawn from a worker that is still where this process
/// started, and the dataplane would come up unable to see its own hardware.
fn supervise_gateway(
    config: LaunchConfiguration,
    netns: NetworkNamespace,
    host_netns: NetworkNamespace,
    supervise_frr: bool,
) -> i32 {
    // Retain the control descriptor alongside the datapath and host descriptors until shutdown.
    let _control_namespace = netns_names::publish(Some(&netns), Some(&host_netns))
        .unwrap_or_else(|e| fail("could not publish network namespace names", &e.to_string()));

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(HandoffError::Runtime)
    {
        Ok(runtime) => runtime,
        Err(e) => fail("could not start the gateway", &e.to_string()),
    };

    let code = match runtime.block_on(run_gateway(config, netns, host_netns, supervise_frr)) {
        Ok(Outcome::Exited { name, report }) => {
            error!("{name} {report}");
            report.as_exit_code()
        }
        // A requested stop is a successful one. The orchestrator asked, and everything came down.
        Ok(Outcome::Signalled { signal }) => {
            info!("stopped on {signal}");
            0
        }
        Err(e) => fail("the gateway failed", &e.to_string()),
    };
    if let Some(isolation) = ISOLATION.get() {
        isolation.undo();
    }
    code
}

/// Report an initialization failure and exit.
fn fail(context: &str, detail: &str) -> ! {
    error!("{context}:\n  {detail}");
    error!("dataplane initialization failed");
    std::process::exit(1);
}

fn main() {
    init_tracing();
    let main = span!(Level::INFO, "init");
    let _main = main.enter();

    let args = CmdArgs::parse();
    if args.is_informational() {
        // Only the dataplane binary contains the complete tracing target registry.
        let error = std::process::Command::new(DATAPLANE_BINARY)
            .args(std::env::args_os().skip(1))
            .exec();
        fail("failed to execute dataplane", &error.to_string());
    }
    let control_netns = args.control_netns().cloned();
    let supervise_frr = args.supervise_frr();

    let mut config = match LaunchConfiguration::try_from(args) {
        Ok(config) => config,
        Err(e) => fail("invalid command line arguments", &e.to_string()),
    };

    // Record the plan after the driver borrow ends and before sealing the configuration.
    let (mut hugepage_plan, mut cpu_plan) = (None, None);
    let mut chosen_rx_descriptors = std::collections::BTreeMap::new();
    let (netns, host_netns) = match &config.driver {
        DriverConfigSection::Dpdk(dpdk) => {
            mount_hugepages();
            info!("scanning hardware");
            let scan = match hardware::Node::scan_all() {
                Ok(scan) => Some(scan),
                Err(e) => {
                    warn!("{e}; carrying on without NUMA placement");
                    None
                }
            };
            let devices = match resolve_devices(dpdk, scan.as_ref()) {
                Ok(devices) => devices,
                Err(problems) => fail("cannot use the requested network devices", &problems),
            };
            // Before anything is bound: a failed bind leaves a device with no driver at all.
            if let Err(problems) = check_vfio(&devices) {
                fail(
                    "vfio-pci cannot hand the network devices to DPDK",
                    &problems,
                );
            }
            // Check hugepage capacity on the NICs' nodes before changing device bindings.
            let reservation = reserve(dpdk, &devices, scan.as_ref());
            hugepage_plan = Some(reservation.plan);
            chosen_rx_descriptors = reservation.rx_descriptors;
            cpu_plan = place_cpus(scan.as_ref(), &devices, dpdk.num_workers.get());
            if let Err(e) = prepare_devices(&devices) {
                fail("failed to prepare a network device for DPDK", &e);
            }
            if let Err(e) = expose_vfio_nodes(&devices) {
                fail("DPDK cannot reach the vfio-pci devices", &e);
            }
            info!("{} network device(s) ready for DPDK", devices.len());

            let netns = match isolate_devices(&devices) {
                Ok(netns) => {
                    info!("datapath network namespace ready");
                    netns
                }
                Err(e) => fail("failed to isolate the network devices", &e),
            };

            // Last, because it is one-way: after this the process is somewhere the devlink
            // instances above are not, and there is no going back. It hands back the namespace
            // we are leaving, which is the dataplane's way out to Kubernetes, its metrics
            // scraper and Pyroscope.
            let host_netns = match place_control_plane(control_netns.as_ref(), supervise_frr) {
                Ok(host_netns) => host_netns,
                Err(e) => fail("failed to enter the control network namespace", &e),
            };

            (netns, host_netns)
        }
        DriverConfigSection::Kernel(kernel) => {
            // Renamed (and, for `pci@`, returned from vfio-pci) first: the move below is by
            // configured name.
            if let Err(problems) = kernel_interfaces::prepare(kernel) {
                fail("cannot use the requested network interfaces", &problems);
            }
            // The namespace work is the same as DPDK's, and for the same reasons: an interface the
            // host stack still owns is one it will route, ARP for and terminate connections on with
            // no dataplane involvement. See `move_interfaces_to_netns` for what moving them costs.
            info!("kernel driver selected; interfaces prepared");
            let names: Vec<String> = kernel
                .interfaces
                .iter()
                .map(|i| i.interface.to_string())
                .collect();
            let netns = match isolate_interfaces(&names) {
                Ok(netns) => {
                    info!("datapath network namespace ready");
                    netns
                }
                Err(e) => fail("failed to isolate the network interfaces", &e),
            };

            let host_netns = match place_control_plane(control_netns.as_ref(), supervise_frr) {
                Ok(host_netns) => host_netns,
                Err(e) => fail("failed to enter the control network namespace", &e),
            };

            (netns, host_netns)
        }
    };

    // Pass the checked per-node requirement to EAL before sealing the configuration.
    if let DriverConfigSection::Dpdk(dpdk) = &mut config.driver {
        dpdk.hugepages = hugepage_plan;
        dpdk.cpus = cpu_plan;
        name_rx_descriptors(&mut dpdk.interfaces, &chosen_rx_descriptors);
    }

    std::process::exit(supervise_gateway(config, netns, host_netns, supervise_frr));
}

/// Give the interfaces that named no receive descriptors the ones init chose, by PCI address.
fn name_rx_descriptors(
    interfaces: &mut [args::InterfaceArg],
    chosen: &std::collections::BTreeMap<PciAddress, u16>,
) {
    for interface in interfaces {
        if interface.rx_descriptors.is_none()
            && let Some(PortArg::PCI(ebdf)) = &interface.port
            && let Ok(address) = PciAddress::try_from(ebdf.to_string().as_str())
            && let Some(&rxd) = chosen.get(&address)
        {
            interface.rx_descriptors = Some(rxd);
        }
    }
}

#[cfg(test)]
mod profile_file_test {
    use super::{DEV_PROFILE_FILE, profile_file};

    /// The destination is configured by the same switch that turns forwarding on, and a
    /// destination the launcher already chose is never overridden.
    #[test]
    fn a_destination_is_chosen_only_when_asked_for_and_never_overridden() {
        assert_eq!(profile_file(true, false), Some(DEV_PROFILE_FILE));
        // Nobody asked: an uninstrumented build must not have its environment decorated.
        assert_eq!(profile_file(false, false), None);
        // Already chosen: an operator who set `LLVM_PROFILE_FILE` keeps it, dump or no dump.
        assert_eq!(profile_file(true, true), None);
        assert_eq!(profile_file(false, true), None);
    }

    /// Not a `%`-pattern.
    ///
    /// `%m` is the obvious-looking choice and is wrong: it opens a merge pool, and because every
    /// dump writes the counters accumulated since process start, merging the second dump into the
    /// first double-counts everything the run did before the first one. This is the cheap guard
    /// against someone "improving" the constant later.
    #[test]
    fn the_destination_does_not_merge() {
        assert!(
            !DEV_PROFILE_FILE.contains('%'),
            "{DEV_PROFILE_FILE} uses an LLVM pattern; `%m` would merge overlapping totals"
        );
        assert!(DEV_PROFILE_FILE.starts_with(super::DEV_PERF_DIR));
    }
}

#[cfg(test)]
mod rdma_netns_mode_test {
    use super::{IB_CORE_NETNS_MODE, RdmaNetnsMode, parse_netns_mode, rdma_netns_mode};

    #[test]
    fn shared_and_exclusive_are_both_recognised() {
        assert_eq!(parse_netns_mode("Y"), RdmaNetnsMode::Shared);
        assert_eq!(parse_netns_mode("1"), RdmaNetnsMode::Shared);
        assert_eq!(parse_netns_mode("Y\n"), RdmaNetnsMode::Shared);
        assert_eq!(parse_netns_mode("N"), RdmaNetnsMode::Exclusive);
        assert_eq!(parse_netns_mode("0"), RdmaNetnsMode::Exclusive);
        assert_eq!(parse_netns_mode("N\n"), RdmaNetnsMode::Exclusive);
        assert_eq!(parse_netns_mode("maybe"), RdmaNetnsMode::Unknown);
        assert_eq!(parse_netns_mode(""), RdmaNetnsMode::Unknown);
    }

    #[test]
    fn a_readable_parameter_is_never_reported_unknown() {
        let Ok(raw) = std::fs::read_to_string(IB_CORE_NETNS_MODE) else {
            assert_eq!(rdma_netns_mode(), RdmaNetnsMode::Unknown);
            return;
        };
        assert_eq!(rdma_netns_mode(), parse_netns_mode(&raw));
        assert_ne!(
            rdma_netns_mode(),
            RdmaNetnsMode::Unknown,
            "read {raw:?} from {IB_CORE_NETNS_MODE} but parsed it as Unknown"
        );
    }
}
