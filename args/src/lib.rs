// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Argument parsing and configuration management for the dataplane.
//!
//! This crate provides the infrastructure for safely passing configuration from the
//! `dataplane-init` process to the `dataplane` worker process using Linux memory file
//! descriptors (memfd). This approach enables zero-copy deserialization while maintaining
//! strong security guarantees through file sealing mechanisms.
//!
//! # Architecture
//!
//! The configuration flow follows this pattern:
//!
//! 1. **Parent Process (dataplane-init)**:
//!    - Parses command-line arguments using [`CmdArgs`]
//!    - Converts arguments into a [`LaunchConfiguration`]
//!    - Serializes the configuration using `rkyv` for zero-copy deserialization
//!    - Writes serialized data to a [`MemFile`] and finalizes it into a [`FinalizedMemFile`]
//!    - Computes an [`IntegrityCheck`] (SHA-384 hash) of the configuration
//!    - Passes both file descriptors, and the datapath network namespace, to the child process
//!      at known FD numbers
//!
//! 2. **Child Process (dataplane)**:
//!    - Inherits the configuration via [`LaunchConfiguration::inherit()`]
//!    - Validates the integrity check matches the configuration
//!    - Memory-maps the sealed memfd for zero-copy access
//!    - Accesses the configuration through the rkyv archive format
//!
//! # Key Types
//!
//! - [`CmdArgs`]: Command-line argument parser using clap
//! - [`LaunchConfiguration`]: Complete dataplane configuration (driver, routing, metrics, etc.)
//! - [`MemFile`]: Mutable memfd wrapper for building configuration
//! - [`FinalizedMemFile`]: Immutable, sealed memfd for safe inter-process sharing
//! - [`IntegrityCheck`]: SHA-384 hash for validating configuration integrity
//!
//! # `FinalizedMemFile` Integrity
//!
//! [`FinalizedMemFile`] provides multiple layers of protection:
//!
//! - **Read-only mode**: File permissions are set to 0o400 (owner read-only)
//! - **Sealed against modification**: `F_SEAL_WRITE`, `F_SEAL_GROW`, `F_SEAL_SHRINK` prevent changes
//! - **Sealed seals**: `F_SEAL_SEAL` prevents removing the seals
//! - **Integrity checking**: SHA-384 hash validates the configuration hasn't been tampered with or corrupted.
//! - (optional) **Close-on-exec**: we have the ability to mark `MemFile` as close-on-exec to prevent accidental leaking
//!   to subprocesses.
//!   This can't be done in the parent process, but should be done by the child process as soon as the file descriptor
//!   is identified.

#![deny(unsafe_code, clippy::pedantic)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub use clap::Parser;
use clap::builder::TypedValueParser;
use miette::{Context, IntoDiagnostic};
use net::interface::IllegalInterfaceName;
use net::interface::InterfaceName;
use sha2::Digest;
use std::borrow::Borrow;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::num::NonZero;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::str::FromStr;

use std::time::Duration;

#[derive(
    Debug, PartialEq, Eq, Clone, serde::Serialize, rkyv::Serialize, rkyv::Deserialize, rkyv::Archive,
)]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
pub enum PortArg {
    PCI(net::pci::PciEbdf),
    KERNEL(InterfaceName), // kernel driver only
}

#[derive(
    Debug, PartialEq, Eq, Clone, serde::Serialize, rkyv::Serialize, rkyv::Deserialize, rkyv::Archive,
)]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
#[allow(unused)]
pub struct InterfaceArg {
    pub interface: InterfaceName,
    pub port: Option<PortArg>,
    /// Requested MTU, specified as `/mtu=N`; commas separate interfaces.
    /// If omitted, DPDK uses its device-clamped default and the kernel driver keeps the current MTU.
    pub mtu: Option<u16>,
    /// DPDK receive descriptors per queue, specified as `/rxd=N` and capped at the device maximum.
    /// Deeper rings absorb longer polling gaps and require larger mbuf pools.
    pub rx_descriptors: Option<u16>,
}

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
pub struct TracingRateLimit {
    pub burst: u32,
    pub replenish_per_second: u32,
}

impl FromStr for PortArg {
    type Err = String;
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let (disc, value) = input
            .split_once('@')
            .ok_or("Bad syntax: missing @".to_string())?;

        match disc {
            "pci" => {
                let pciaddr =
                    net::pci::PciEbdf::try_new(value.to_string()).map_err(|e| e.to_string())?;
                Ok(PortArg::PCI(pciaddr))
            }
            "kernel" => {
                let kernelif = InterfaceName::try_from(value)
                    .map_err(|e| format!("Bad kernel interface name: {e}"))?;
                Ok(PortArg::KERNEL(kernelif))
            }
            _ => Err(format!(
                "Unknown discriminant '{disc}': allowed values are pci|kernel"
            )),
        }
    }
}

impl FromStr for InterfaceArg {
    type Err = String;
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        // Slashes separate options because clap consumes commas between interfaces.
        // Extract /rxd=N first, preserving a following /mtu=N so either order works.
        let (input, rx_descriptors) = match input.split_once("/rxd=") {
            Some((head, value)) => {
                // A trailing `/mtu=...` would otherwise be swallowed into the number.
                let (value, rest) = match value.split_once('/') {
                    Some((value, rest)) => (value, format!("/{rest}")),
                    None => (value, String::new()),
                };
                let count = value
                    .parse::<u16>()
                    .map_err(|e| format!("Bad rxd '{value}': {e}"))?;
                if count < 64 {
                    return Err(format!(
                        "Bad rxd {count}: fewer than 64 is not a useful ring"
                    ));
                }
                (format!("{head}{rest}"), Some(count))
            }
            None => (input.to_string(), None),
        };
        let input = input.as_str();

        let (input, mtu) = match input.split_once("/mtu=") {
            Some((head, value)) => {
                let mtu = value
                    .parse::<u16>()
                    .map_err(|e| format!("Bad mtu '{value}': {e}"))?;
                if mtu < 68 {
                    return Err(format!("Bad mtu {mtu}: below the IPv4 minimum of 68"));
                }
                (head, Some(mtu))
            }
            None => (input, None),
        };

        if let Some((first, second)) = input.split_once('=') {
            let interface =
                InterfaceName::try_from(first).map_err(|e| format!("Bad interface name: {e}"))?;

            let port = PortArg::from_str(second)?;
            Ok(InterfaceArg {
                interface,
                port: Some(port),
                mtu,
                rx_descriptors,
            })
        } else {
            let interface =
                InterfaceName::try_from(input).map_err(|e| format!("Bad interface name: {e}"))?;
            Ok(InterfaceArg {
                interface,
                port: None,
                mtu,
                rx_descriptors,
            })
        }
    }
}

impl FromStr for TracingRateLimit {
    type Err = String;
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let (burst, replenish_per_second) = input
            .split_once(':')
            .ok_or("Bad syntax: missing :".to_string())?;

        let burst = burst
            .parse::<u32>()
            .map_err(|e| format!("Bad burst value: {e}"))?;
        let replenish_per_second = replenish_per_second
            .parse::<u32>()
            .map_err(|e| format!("Bad replenish-per-second value: {e}"))?;

        if burst == 0 {
            return Err("Burst must be greater than 0".to_string());
        }
        if replenish_per_second == 0 {
            return Err("Replenish-per-second must be greater than 0".to_string());
        }

        Ok(Self {
            burst,
            replenish_per_second,
        })
    }
}

use tracing::instrument;

use bytecheck::CheckBytes;
use nix::fcntl::{FcntlArg, FdFlag};
use nix::{fcntl::SealFlag, sys::memfd::MFdFlags};

/// Default path to the dataplane's control plane unix socket.
///
/// This socket is used by FRR to send route update messages to the dataplane process.
pub const DEFAULT_DP_UX_PATH: &str = "/var/run/frr/hh/dataplane.sock";

/// Default path to the dataplane's CLI socket.
///
/// This socket is used to accept connections from the dataplane CLI tool for
/// runtime inspection and control.
pub const DEFAULT_DP_UX_PATH_CLI: &str = "/var/run/dataplane/cli.sock";

/// Default path to the FRR agent socket.
///
/// This socket is used to connect to the FRR agent that controls FRR
/// configuration reloads.
pub const DEFAULT_FRR_AGENT_PATH: &str = "/var/run/frr/frr-agent.sock";

/// A type wrapper around [`std::fs::File`] which is reserved to describe linux [memfd] files.
///
/// Memory file descriptors are anonymous, file-like objects that exist only in memory
/// and are not backed by any filesystem. They are particularly useful for passing
/// ephemeral configuration data between processes.
///
/// # Mutability
///
/// [`MemFile`] is intended for mutation during construction. Once you've written your
/// data, use [`MemFile::finalize`] to create a [`FinalizedMemFile`] which provides
/// strong immutability guarantees suitable for inter-process sharing.
///
/// [memfd]: https://man7.org/linux/man-pages/man2/memfd_create.2.html
#[derive(Debug)]
pub struct MemFile(std::fs::File);

/// An immutable, sealed memory file descriptor that cannot be modified.
///
/// Multiple protections are in place to deny all attempts to mutate the memory contents of these files.
/// These protections make this type of file suitable for as-safe-as-practical zero-copy deserialization of data
/// structure serialized by one process and given to a different process.
///
/// # Integrity Properties
///
/// Multiple protections are enforced to prevent any data mutation:
///
/// If these files contain secrets (or even if they don't), it is usually best to mark the file as close-on-exec to
/// further mitigate opportunities for the data to be corrupted / mutated.
/// This task, by its nature, can not be done by the parent process (or the child would not get the file descriptor).
/// As a consequence, this marking step should be taken as soon as the file is received by the child process.
/// The (unsafe) method [`FinalizedMemFile::from_fd`] takes this action automatically, and is the recommended way to
/// receive and read the file from child processes.
pub struct FinalizedMemFile(MemFile);

impl MemFile {
    /// Create a new, blank [`MemFile`].
    ///
    /// # Panics
    ///
    /// Panics if the operating system is unable to allocate an in-memory file descriptor.
    #[must_use]
    pub fn new() -> MemFile {
        let id: id::Id<MemFile> = id::Id::new();
        let descriptor =
            nix::sys::memfd::memfd_create(id.to_string().as_bytes(), MFdFlags::MFD_ALLOW_SEALING)
                .into_diagnostic()
                .wrap_err("failed to create memfd")
                .unwrap();
        MemFile(std::fs::File::from(descriptor))
    }

    /// Finalize and seal this [`MemFile`]
    ///
    /// # Note
    ///
    /// This method does its very best to protect the memory region against any future mutation.
    /// This sealing operation is not reversible.
    ///
    /// Although this operation consumes `self`, any memory maps to this file will become immutable or be invalidated
    /// immediately after this operation.
    /// You should make sure no memory maps to this file are open when this finalize operation is invoked.
    ///
    /// # Panics
    ///
    /// This method is intended for use only during early process initialization and makes no attempt to recover from
    /// errors.
    ///
    /// This method will panic if
    ///
    /// 1. The file can not be modified to exclude write operations (basically chmod 400)
    /// 2. if the file can not be sealed against extension, truncation, mutation, and any attempt to remove the seals.
    #[must_use]
    pub fn finalize(self) -> FinalizedMemFile {
        let mut this = self;
        // mark the file as read only
        nix::sys::stat::fchmod(&this, nix::sys::stat::Mode::S_IRUSR)
            .into_diagnostic()
            .wrap_err("failed to set dataplane configuration memfd to readonly mode")
            .unwrap();
        this.seal(
            SealFlag::F_SEAL_WRITE
                | SealFlag::F_SEAL_GROW
                | SealFlag::F_SEAL_SHRINK
                | SealFlag::F_SEAL_SEAL,
        );
        this.0
            .seek(SeekFrom::Start(0))
            .into_diagnostic()
            .wrap_err("unable to seek finalized file to start")
            .unwrap();
        FinalizedMemFile(this)
    }

    /// Seal the file with the provided seal flags.
    #[tracing::instrument(level = "info")]
    fn seal(&mut self, seals: SealFlag) {
        nix::fcntl::fcntl(self, FcntlArg::F_ADD_SEALS(seals))
            .into_diagnostic()
            .wrap_err(format!(
                "failed to add seals to mfd; attempted to add seals {seals:?}"
            ))
            .unwrap();
    }
}

impl Default for MemFile {
    fn default() -> Self {
        Self::new()
    }
}

impl AsFd for MemFile {
    fn as_fd(&self) -> std::os::unix::prelude::BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Borrow<std::fs::File> for MemFile {
    fn borrow(&self) -> &std::fs::File {
        &self.0
    }
}

impl AsRef<std::fs::File> for MemFile {
    fn as_ref(&self) -> &std::fs::File {
        &self.0
    }
}

impl AsMut<std::fs::File> for MemFile {
    fn as_mut(&mut self) -> &mut std::fs::File {
        &mut self.0
    }
}

impl From<MemFile> for std::fs::File {
    fn from(value: MemFile) -> Self {
        value.0
    }
}

impl AsRef<std::fs::File> for FinalizedMemFile {
    fn as_ref(&self) -> &std::fs::File {
        &self.0.0
    }
}

impl Read for FinalizedMemFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.0.read(buf)
    }
}

impl From<MemFile> for FinalizedMemFile {
    fn from(value: MemFile) -> Self {
        value.finalize()
    }
}

/// General configuration section for the dataplane.
///
#[derive(
    Debug,
    PartialEq,
    Eq,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(Debug, PartialEq, Eq)))]
pub struct GeneralConfigSection {
    /// Name to give to this dataplane/gateway
    pub name: Option<String>,
}

/// Configuration for the packet processing driver used by the dataplane.
///
/// The dataplane supports two packet processing backends:
///
/// - **DPDK (Data Plane Development Kit)**: High-performance userspace driver for
///   specialized network hardware. Provides kernel-bypass networking with direct access
///   to NIC hardware via PCI.
///
/// - **Kernel**: Standard Linux kernel networking stack. Uses traditional network
///   interfaces and kernel packet processing.
///
/// # Choosing a Driver
///
/// - Use **DPDK** for maximum performance on supported hardware, typically in production
///   environments with dedicated NICs.
/// - Use **Kernel** for development, testing, or environments without DPDK-compatible
///   hardware.
#[derive(
    Debug, PartialEq, Eq, serde::Serialize, rkyv::Serialize, rkyv::Deserialize, rkyv::Archive,
)]
#[serde(tag = "driver")]
#[serde(rename_all = "snake_case")]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
pub enum DriverConfigSection {
    /// DPDK userspace driver configuration
    Dpdk(DpdkDriverConfigSection),
    /// Linux kernel driver configuration
    Kernel(KernelDriverConfigSection),
}

/// How much hugepage memory the DPDK driver needs.
///
/// Shared by init, which reserves the memory, and the dataplane, which allocates it, so that the
/// two cannot drift apart.
pub mod dpdk_memory {
    /// Receive descriptors per queue, unless an interface's `/rxd=N` says otherwise, or init finds
    /// room for a deeper ring (see [`RX_DESCRIPTOR_CHOICES`]).
    pub const RX_DESCRIPTORS: u16 = 1024;

    /// The receive descriptors per queue init picks from for an interface without `/rxd=N`,
    /// deepest first: the deepest whose pools fit the hugepages with [`RESERVE_MIB`] to spare.
    /// Deeper rings absorb longer stalls; past 4096 they only cost memory.
    pub const RX_DESCRIPTOR_CHOICES: [u16; 3] = [4096, 2048, RX_DESCRIPTORS];

    /// Memory reserved beyond pools and [`OVERHEAD_MIB`] before increasing receive ring depth.
    /// Covers ACL rebuilds, hardware steering and other driver allocations.
    ///
    /// On a two-port BF-3 (2026-11-02), the heap beyond pools used about 95 MiB + 3.6 MiB/worker.
    /// Replacing 16,384 ACL denies and 2,048 offloaded rate limits added at most 99 MiB.
    /// The 32-worker peak (~310 MiB) fits within [`OVERHEAD_MIB`] plus this reserve.
    pub const RESERVE_MIB: u64 = 512;

    /// Transmit descriptors per queue.
    pub const TX_DESCRIPTORS: u16 = 1024;

    /// Frames one burst carries: received and through the pipeline, or injected. The dataplane
    /// checks this against `dpdk::mem::MBUF_BURST`.
    pub const MBUF_BURST: u32 = 64;

    /// Each worker's per-core cache in a pool.
    pub const POOL_CACHE: u32 = 256;

    /// Data room of every mbuf, headroom included: one jumbo frame. MTU changes do not resize
    /// existing pools.
    pub const MBUF_DATA_SIZE: u16 = 12_188;

    /// Private area of every mbuf.
    pub const MBUF_PRIVATE_SIZE: u16 = 256;

    /// What one mbuf occupies in its pool: the `rte_mbuf` itself (two cache lines), its private
    /// area and data room, and the mempool's per-object header, rounded up to a cache line.
    pub const MBUF_FOOTPRINT: u64 =
        (128 + MBUF_PRIVATE_SIZE as u64 + MBUF_DATA_SIZE as u64 + 64).next_multiple_of(64);

    /// Hugepage memory needed besides the receive pools: control pools, rings, and the PMD's own
    /// allocations. Measured below 0.25 GiB on a BF-3 gateway with 32 workers and two ports
    /// (2026-10-18).
    pub const OVERHEAD_MIB: u64 = 256;

    /// Mbufs a port's receive pool needs for each worker, with `ports` ports in all.
    ///
    /// Everything that can hold one of the pool's mbufs at once: the worker's receive ring, a burst
    /// in the pipeline and one being injected, the worker's cache, and the transmit ring of every
    /// port the worker sends out of. A packet keeps its mbuf until the NIC that transmits it
    /// completes the descriptor, so a link that stops completing strands up to a whole ring of
    /// another port's mbufs; sized for less, a dead link elsewhere starves this port's receive
    /// ring, and its BGP and BFD go with it.
    #[must_use]
    pub fn pool_mbufs_per_worker(rx_descriptors: u16, ports: u32) -> u64 {
        u64::from(rx_descriptors)
            + 2 * u64::from(MBUF_BURST)
            + u64::from(POOL_CACHE)
            + u64::from(TX_DESCRIPTORS) * u64::from(ports)
    }

    /// Mbufs in a port's receive pool: [`pool_mbufs_per_worker`] for every worker.
    #[must_use]
    pub fn pool_mbufs(rx_descriptors: u16, ports: u32, workers: u16) -> u64 {
        pool_mbufs_per_worker(rx_descriptors, ports) * u64::from(workers)
    }

    /// The hugepage memory one NUMA node needs, in MiB: the receive pools of the ports on it, one
    /// per entry of `rx_descriptors`, with `ports` ports in all and `workers` workers.
    #[must_use]
    pub fn required_mib(
        rx_descriptors: impl IntoIterator<Item = u16>,
        ports: u32,
        workers: u16,
    ) -> u64 {
        let bytes: u64 = rx_descriptors
            .into_iter()
            .map(|rxd| pool_mbufs(rxd, ports, workers) * MBUF_FOOTPRINT)
            .sum();
        bytes.div_ceil(1024 * 1024) + OVERHEAD_MIB
    }
}

/// Hugepage capacity checked by init and requested from EAL through the launch configuration.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(Debug, PartialEq, Eq)))]
pub struct HugepagePlan {
    /// Page size checked by init, in KiB (1048576 or 2048).
    pub page_size_kb: u64,
    /// Memory requested in MiB, sorted by NUMA node OS index.
    pub per_node_mb: Vec<(u32, u64)>,
    /// Memory requested in MiB on no particular node, when the NICs' NUMA placement is unknown.
    /// EAL then places it itself.
    pub unplaced_mb: u64,
}

impl HugepagePlan {
    /// Render EAL's `--numa-mem` value, padding unrequested node indices with zero.
    ///
    /// Returns `None` for an empty or all-zero plan.
    #[must_use]
    pub fn numa_mem_arg(&self) -> Option<String> {
        let highest = self.per_node_mb.iter().map(|(node, _)| *node).max()?;
        if self.per_node_mb.iter().all(|(_, mb)| *mb == 0) {
            return None;
        }
        let mut per_node = vec![0u64; (highest as usize) + 1];
        for (node, mb) in &self.per_node_mb {
            per_node[*node as usize] = *mb;
        }
        Some(
            per_node
                .iter()
                .map(std::string::ToString::to_string)
                .collect::<Vec<_>>()
                .join(","),
        )
    }
}

impl std::fmt::Display for HugepagePlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let size = if self.page_size_kb >= 1024 * 1024 {
            format!("{} GiB", self.page_size_kb / (1024 * 1024))
        } else {
            format!("{} MiB", self.page_size_kb / 1024)
        };
        let total: u64 = self.per_node_mb.iter().map(|(_, mb)| *mb).sum::<u64>() + self.unplaced_mb;
        write!(f, "{total} MiB in {size} pages (")?;
        if self.unplaced_mb > 0 {
            write!(f, "on any node")?;
        }
        for (i, (node, mb)) in self.per_node_mb.iter().enumerate() {
            if i > 0 {
                write!(f, ", ")?;
            }
            write!(f, "node {node}: {mb} MiB")?;
        }
        write!(f, ")")
    }
}

/// Which CPUs init gave each of the dataplane's roles, by OS index.
///
/// The data workers and the control worker each have a CPU; everything else (EAL's main lcore,
/// tokio, the NIC offload and its planner, FRR) runs on `housekeeping`, which init narrows itself
/// to before starting them, so they inherit it. A plan made from too few CPUs shares them, and
/// init says so when it makes it.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(Debug, PartialEq, Eq)))]
pub struct CpuPlan {
    /// Each data worker's CPU, by worker index.
    pub workers: Vec<u32>,
    /// The control worker's CPU.
    pub control: u32,
    /// Where everything else runs; never empty.
    pub housekeeping: Vec<u32>,
    /// CPUs left idle on purpose: SMT siblings of the workers' and control worker's cores, and
    /// cores sharing the workers' last-level cache, kept quiet for them.
    pub idle: Vec<u32>,
}

impl std::fmt::Display for CpuPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "workers on CPUs {:?}, the control worker on {}, everything else on {:?}, idle {:?}",
            self.workers, self.control, self.housekeeping, self.idle
        )
    }
}

/// Configuration for the DPDK (Data Plane Development Kit) driver.
///
/// DPDK provides kernel-bypass networking for high-performance packet processing.
/// This configuration specifies which NICs to use and how to initialize the DPDK
/// Environment Abstraction Layer (EAL).
#[derive(
    Debug,
    PartialEq,
    Eq,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(Debug, PartialEq, Eq)))]
pub struct DpdkDriverConfigSection {
    /// Network devices to use with DPDK (identified by PCI address)
    pub interfaces: Vec<InterfaceArg>,
    /// DPDK EAL (Environment Abstraction Layer) initialization arguments
    pub eal_args: Vec<String>,
    /// Packet-processing worker threads to run, each owning one rx/tx queue pair per port
    pub num_workers: NonZero<u16>,
    /// Hugepage placement selected by init, or `None` for EAL defaults.
    pub hugepages: Option<HugepagePlan>,
    /// CPU placement selected by init, or `None` to place over the process's CPUs as they are.
    pub cpus: Option<CpuPlan>,
    /// Hugepage memory to require on each NIC NUMA node, in GiB, overriding what init computes
    /// from the ports and workers (`--hugepages-gib`).
    pub hugepages_gib: Option<u32>,
    /// What a worker does once it has found nothing to receive for a while.
    pub idle: IdleConfig,
}

/// What a DPDK worker does while it has nothing to receive.
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    clap::ValueEnum,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum IdleMode {
    /// Keep polling at full speed, yielding the CPU now and then.
    Poll,
    /// After [`IdleConfig::polls`] empty polls, use low-power CPU waits with a timeout of
    /// [`IdleConfig::sleep_us`] microseconds, polling again after each wait. Writes to watched
    /// queues can end a wait early; other queues and injected frames are checked on the next poll.
    ///
    /// The thread remains scheduled while the CPU uses less power.
    /// Workers with receive queues fall back to polling if no usable CPU wait is available.
    Monitor,
    /// Use monitor waits or polling until idle for [`IdleConfig::interrupt_after_us`], then
    /// block in the kernel on receive interrupts, injection doorbells, or a periodic timeout.
    /// Requires interrupt support on every receive queue owned by the worker.
    ///
    /// The default: it is the one mode that idles everywhere. A VM has no CPU monitor wait, so
    /// monitor mode would poll there, but its virtual NICs have receive interrupts. A worker whose
    /// queues lack interrupts falls back to monitor waits, or to polling.
    #[default]
    Interrupt,
}

impl std::fmt::Display for IdleMode {
    /// The mode as `--idle` spells it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use clap::ValueEnum;
        match self.to_possible_value() {
            Some(value) => f.write_str(value.get_name()),
            None => write!(f, "{self:?}"),
        }
    }
}

/// How a DPDK worker idles.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
pub struct IdleConfig {
    /// What to do while there is nothing to receive.
    pub mode: IdleMode,
    /// Consecutive polls without a packet on any of the worker's queues before it sleeps.
    pub polls: u32,
    /// Maximum duration of a monitor wait, in microseconds.
    /// Limits polling delay for unwatched receive queues and kernel injection queues.
    pub sleep_us: u32,
    /// In [`IdleMode::Interrupt`], how long a worker has found nothing before it sleeps on
    /// interrupts, in microseconds.
    pub interrupt_after_us: u32,
}

impl Default for IdleConfig {
    fn default() -> Self {
        Self {
            mode: IdleMode::default(),
            polls: DEFAULT_IDLE_POLLS,
            sleep_us: DEFAULT_IDLE_SLEEP_US,
            interrupt_after_us: DEFAULT_IDLE_INTERRUPT_AFTER_US,
        }
    }
}

/// Default consecutive empty polls before a monitor wait.
///
/// Short: a monitor wait ends when the NIC writes the queue being watched, so sleeping early costs
/// little latency, and a worker that waits for hundreds of empty polls spins through most of the
/// gaps of moderate traffic.
pub const DEFAULT_IDLE_POLLS: u32 = 16;

/// The default for `--idle-sleep-us`.
pub const DEFAULT_IDLE_SLEEP_US: u32 = 50;

/// The default for `--idle-interrupt-after-us`: a millisecond without a packet.
pub const DEFAULT_IDLE_INTERRUPT_AFTER_US: u32 = 1000;

/// Configuration for the Linux kernel networking driver.
///
/// Uses the standard Linux kernel network stack for packet processing.
/// This is suitable for development, testing, or environments without
/// DPDK-compatible hardware.
#[derive(
    Debug,
    PartialEq,
    Eq,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
pub struct KernelDriverConfigSection {
    /// Kernel network interfaces to manage
    pub interfaces: Vec<InterfaceArg>,
    /// Packet-processing worker threads to run
    pub num_workers: NonZero<u16>,
}

/// Configuration for the dataplane's command-line interface (CLI).
///
/// Specifies where the CLI server listens for connections from CLI clients
/// that want to inspect or control the running dataplane.
#[derive(
    Debug,
    PartialEq,
    Eq,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
pub struct CliConfigSection {
    /// Unix socket path for CLI connections
    pub cli_sock_path: String,
    /// Where packet captures go when `capture start` names no file or directory, if anywhere.
    pub capture_dir: Option<String>,
}

/// Configuration for metrics collection and export.
///
/// Defines the HTTP endpoint where Prometheus-compatible metrics are exposed.
/// Metrics include packet counters, latency statistics, and other operational
/// telemetry.
#[derive(
    Debug,
    PartialEq,
    Eq,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
pub struct MetricsConfigSection {
    /// Socket address (IP and port) where metrics HTTP endpoint listens
    pub address: SocketAddr,
    /// How often to read the monitors of the ports' pluggable modules, or `None` not to read them.
    pub transceiver_interval: Option<Duration>,
    /// How often to ask `mstlink` about NVIDIA/Mellanox ports' physical layers, or `None` not to.
    pub mstlink_interval: Option<Duration>,
}

/// Configuration for the tracing / logging service used by the dataplane.
#[derive(
    Debug,
    PartialEq,
    Eq,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
pub struct TracingConfigSection {
    /// Display options for trace output
    pub show: TracingShowSection,
    /// Tracing configuration string (e.g., "default=info,nat=debug")
    pub config: Option<String>, // TODO: stronger typing on this config?
    /// Rate limit for lower-severity tracing output; throttling is always on,
    /// so an unset CLI flag falls back to the default (50:5)
    pub rate_limit: Option<TracingRateLimit>,
}

/// Display option for trace metadata elements.
///
/// Controls whether specific metadata is shown in trace output.
#[derive(
    Debug,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum TracingDisplayOption {
    /// Hide this metadata element
    #[default]
    Hide,
    /// Show this metadata element
    Show,
}

/// Display configuration for trace metadata.
///
/// Controls which metadata elements are included in trace output.
#[derive(
    Debug,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
pub struct TracingShowSection {
    /// Whether to display span/event tags
    pub tags: TracingDisplayOption,
    /// Whether to display target module paths
    pub targets: TracingDisplayOption,
}

/// Configuration for routing control plane integration.
///
/// Defines how the dataplane communicates with FRR (Free Range Routing) and
/// related routing components.
#[derive(
    Debug, PartialEq, Eq, serde::Serialize, rkyv::Serialize, rkyv::Deserialize, rkyv::Archive,
)]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
pub struct RoutingConfigSection {
    /// Unix socket path for receiving route updates from FRR
    pub control_plane_socket: String,
    /// Unix socket path for FRR agent communication
    pub frr_agent_socket: String,
}

/// Configuration for the dynamic configuration server.
///
/// The configuration server provides runtime configuration updates to the dataplane
/// via gRPC. This allows modifying dataplane behavior without restarting the process.
#[derive(
    Debug,
    PartialEq,
    Eq,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
pub struct ConfigServerSection {
    pub config_dir: Option<String>,
}

/// BMP server configuration (optional; disabled when absent)
#[derive(
    Debug,
    PartialEq,
    Eq,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
pub struct BmpConfigSection {
    /// Bind address for the BMP server (IP:PORT)
    pub address: SocketAddr,
    /// Periodic housekeeping/flush interval in milliseconds
    pub interval: Duration,
}

/// Complete dataplane launch configuration.
///
/// This structure contains all configuration parameters needed to initialize and run
/// the dataplane process. It is typically constructed from command-line arguments in
/// the `dataplane-init` process, then serialized and passed to the `dataplane` worker
/// process via sealed memory file descriptors.
///
/// # Architecture
///
/// The configuration flow:
///
/// 1. **Init Process**: Parses [`CmdArgs`] and converts to [`LaunchConfiguration`]
/// 2. **Serialization**: Configuration is serialized using `rkyv` for zero-copy access
/// 3. **Transfer**: Passed via sealed memfd to the worker process
/// 4. **Worker Process**: Calls [`LaunchConfiguration::inherit()`] to access the config
///
/// TODO: implement `bytecheck::Validate` in addition to `CheckBytes` on all components of the launch config.
#[derive(
    Debug,
    PartialEq,
    Eq,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
pub struct LaunchConfiguration {
    /// General configuration section
    pub general: GeneralConfigSection,
    /// Dynamic configuration server settings
    pub config_server: Option<ConfigServerSection>,
    /// Packet processing driver configuration
    pub driver: DriverConfigSection,
    /// CLI server configuration
    pub cli: CliConfigSection,
    /// Routing control plane integration
    pub routing: RoutingConfigSection,
    /// Logging and tracing configuration
    pub tracing: TracingConfigSection,
    /// Metrics collection configuration
    pub metrics: MetricsConfigSection,
    /// Optional BMP server configuration (None => BMP disabled)
    pub bmp: Option<BmpConfigSection>,
    /// Profiling configuration
    pub profiling: ProfilingConfigSection,
}

#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    serde::Serialize,
    rkyv::Serialize,
    rkyv::Deserialize,
    rkyv::Archive,
    CheckBytes,
)]
#[rkyv(attr(derive(PartialEq, Eq, Debug)))]
pub struct ProfilingConfigSection {
    /// The Pyroscope server URL
    pub pyroscope_url: Option<String>,
    /// Frequency with which we collect stack traces
    pub frequency: u32,
}

impl ProfilingConfigSection {
    pub const DEFAULT_FREQUENCY: u32 = 100;
}

impl Default for ProfilingConfigSection {
    fn default() -> Self {
        Self {
            pyroscope_url: None,
            frequency: Self::DEFAULT_FREQUENCY,
        }
    }
}

impl DriverConfigSection {
    /// The driver's name, as the `--driver` flag spells it.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            DriverConfigSection::Dpdk(_) => "dpdk",
            DriverConfigSection::Kernel(_) => "kernel",
        }
    }

    /// The interfaces this driver was configured with.
    pub fn interfaces(&self) -> impl Iterator<Item = &InterfaceArg> {
        match self {
            DriverConfigSection::Dpdk(dpdk) => dpdk.interfaces.iter(),
            DriverConfigSection::Kernel(kernel) => kernel.interfaces.iter(),
        }
    }

    /// The hugepages init reserved for EAL; `None` for the kernel driver, or for EAL defaults.
    #[must_use]
    pub fn hugepages(&self) -> Option<&HugepagePlan> {
        match self {
            DriverConfigSection::Dpdk(dpdk) => dpdk.hugepages.as_ref(),
            DriverConfigSection::Kernel(_) => None,
        }
    }

    /// The CPUs init placed the dataplane's roles on; `None` for the kernel driver, or to place
    /// over the process's CPUs as they are.
    #[must_use]
    pub fn cpus(&self) -> Option<&CpuPlan> {
        match self {
            DriverConfigSection::Dpdk(dpdk) => dpdk.cpus.as_ref(),
            DriverConfigSection::Kernel(_) => None,
        }
    }

    /// The number of packet-processing workers to run.
    #[must_use]
    pub fn num_workers(&self) -> NonZero<u16> {
        match self {
            DriverConfigSection::Dpdk(dpdk) => dpdk.num_workers,
            DriverConfigSection::Kernel(kernel) => kernel.num_workers,
        }
    }

    /// How workers idle. The kernel driver's workers block on their sockets, so for them this is
    /// the default and unused.
    #[must_use]
    pub fn idle(&self) -> IdleConfig {
        match self {
            DriverConfigSection::Dpdk(dpdk) => dpdk.idle,
            DriverConfigSection::Kernel(_) => IdleConfig::default(),
        }
    }
}

/// Probe a raw descriptor without constructing a borrow of a possibly closed file.
#[allow(unsafe_code)]
fn descriptor_is_open(fd: RawFd) -> std::io::Result<bool> {
    // SAFETY: F_GETFD takes no pointer argument and reports EBADF for a closed descriptor.
    if unsafe { nix::libc::fcntl(fd, nix::libc::F_GETFD) } != -1 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(nix::libc::EBADF) {
        Ok(false)
    } else {
        Err(error)
    }
}

/// The caller must exclusively own the raw descriptor and prevent concurrent close or replacement.
#[allow(unsafe_code)]
unsafe fn take_inherited_fd(fd: RawFd) -> std::io::Result<OwnedFd> {
    if !descriptor_is_open(fd)? {
        return Err(std::io::Error::from_raw_os_error(nix::libc::EBADF));
    }
    // SAFETY: the descriptor is open, and the caller guarantees exclusive ownership.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    nix::fcntl::fcntl(
        &owned,
        nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
    )?;
    Ok(owned)
}

impl LaunchConfiguration {
    /// Whether init supplied the configuration, its integrity check, and both network namespaces.
    ///
    /// # Errors
    ///
    /// Rejects an incomplete handoff or a failed descriptor lookup.
    pub fn was_inherited() -> std::io::Result<bool> {
        let open = [
            descriptor_is_open(Self::STANDARD_INTEGRITY_CHECK_FD)?,
            descriptor_is_open(Self::STANDARD_CONFIG_FD)?,
            descriptor_is_open(Self::STANDARD_NETNS_FD)?,
            descriptor_is_open(Self::STANDARD_HOST_NETNS_FD)?,
        ];
        match open {
            [true, true, true, true] => Ok(true),
            [false, false, false, false] => Ok(false),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "incomplete launch configuration handoff: expected descriptors 30, 40, 50 and 60",
            )),
        }
    }

    /// Standard file descriptor number for the integrity check memfd.
    ///
    /// The parent process must pass the integrity check (SHA-384 hash) file at this
    /// file descriptor number.
    pub const STANDARD_INTEGRITY_CHECK_FD: RawFd = 30;

    /// Standard file descriptor number for the configuration memfd.
    ///
    /// The parent process must pass the serialized configuration file at this
    /// file descriptor number.
    pub const STANDARD_CONFIG_FD: RawFd = 40;

    /// Standard file descriptor number for the datapath network namespace.
    ///
    /// The parent process must pass the namespace the datapath runs in at this file descriptor
    /// number. The descriptor also keeps that namespace alive across `exec`.
    pub const STANDARD_NETNS_FD: RawFd = 50;

    /// Claim the datapath network namespace descriptor.
    /// The caller must validate its namespace type before using it.
    ///
    /// # Safety
    ///
    /// Call only once for a descriptor supplied by init. FD 50 must belong exclusively to this
    /// handoff, have no other owner, and not be closed or replaced concurrently.
    /// Claim it at startup before other components can reuse that number.
    ///
    /// # Errors
    ///
    /// Returns an error if the descriptor is missing or cannot be marked close-on-exec.
    #[allow(unsafe_code)]
    pub unsafe fn inherit_netns() -> std::io::Result<OwnedFd> {
        // SAFETY: the caller guarantees exclusive ownership of the inherited descriptor.
        unsafe { take_inherited_fd(Self::STANDARD_NETNS_FD) }
    }

    /// Standard file descriptor number for the namespace `dataplane-init` itself started in.
    ///
    /// # Why the dataplane needs a way out
    ///
    /// Not everything the dataplane does is control-plane traffic. It watches a Kubernetes API
    /// server, serves a metrics endpoint something outside scrapes, and pushes profiles to
    /// Pyroscope -- three things that reach past the fabric. When `dataplane-init` moves the
    /// control plane into a namespace of its own, that namespace has no route anywhere. FRR and the
    /// taps, by contrast, must be *in* it. The two sets cannot share a thread, so they do not: this
    /// descriptor is what lets the outward-facing half run on a runtime whose threads `setns` back
    /// here. When the control plane did not move, this is simply the dataplane's own namespace.
    ///
    /// A descriptor rather than `/proc/1/ns/net` for the same reason as the datapath's: it names
    /// one specific namespace, it cannot be raced by a PID changing meaning, and it works whether
    /// or not `/proc` is mounted the way this process expects.
    pub const STANDARD_HOST_NETNS_FD: RawFd = 60;

    /// Standard file descriptor number for the isolated cgroup's `cgroup.threads`, open for
    /// writing, when init isolated the busy CPUs from the host. Optional: absent, nothing is
    /// isolated. The dataplane's workers and control worker write themselves into it (`0`, the
    /// calling thread) before pinning to their CPUs, which only that cgroup may use.
    pub const STANDARD_ISOLATED_THREADS_FD: RawFd = 70;

    /// Claim the isolated cgroup's threads descriptor, if init passed one.
    ///
    /// # Safety
    ///
    /// Call only once, at startup, before other components can reuse FD 70.
    ///
    /// # Errors
    ///
    /// Returns an error if the descriptor cannot be checked or marked close-on-exec.
    #[allow(unsafe_code)]
    pub unsafe fn inherit_isolated_threads() -> std::io::Result<Option<OwnedFd>> {
        if !descriptor_is_open(Self::STANDARD_ISOLATED_THREADS_FD)? {
            return Ok(None);
        }
        // SAFETY: the caller guarantees exclusive ownership of the inherited descriptor.
        unsafe { take_inherited_fd(Self::STANDARD_ISOLATED_THREADS_FD) }.map(Some)
    }

    /// Claim the host network namespace descriptor.
    /// The caller must validate its namespace type before using it.
    ///
    /// # Safety
    ///
    /// Call only once for a descriptor supplied by init. FD 60 must belong exclusively to this
    /// handoff, have no other owner, and not be closed or replaced concurrently.
    /// Claim it at startup before other components can reuse that number.
    ///
    /// # Errors
    ///
    /// Returns an error if the descriptor is missing or cannot be marked close-on-exec.
    #[allow(unsafe_code)]
    pub unsafe fn inherit_host_netns() -> std::io::Result<OwnedFd> {
        // SAFETY: the caller guarantees exclusive ownership of the inherited descriptor.
        unsafe { take_inherited_fd(Self::STANDARD_HOST_NETNS_FD) }
    }

    /// Inherit the launch configuration from the parent process.
    ///
    /// This method is called by the dataplane worker process to receive its configuration
    /// from the init process. It expects two sealed memory file descriptors at the standard
    /// FD numbers ([`STANDARD_INTEGRITY_CHECK_FD`](Self::STANDARD_INTEGRITY_CHECK_FD) and
    /// [`STANDARD_CONFIG_FD`](Self::STANDARD_CONFIG_FD)).
    ///
    /// # Safety
    ///
    /// Call only once for descriptors supplied by init. Both standard descriptors must belong
    /// exclusively to this handoff, have no other owner, and not be closed or replaced concurrently.
    /// The method consumes them; claim them at startup before other components can reuse them.
    ///
    /// # Process
    ///
    /// 1. Receives integrity check and configuration file descriptors
    /// 2. Validates the SHA-384 hash matches the configuration
    /// 3. Memory-maps the configuration for zero-copy access
    /// 4. Validates the archived data structure (alignment, bounds, enum variants)
    /// 5. Deserializes the configuration
    ///
    /// # Panics
    ///
    /// This method is designed for early process initialization and will panic if:
    ///
    /// - File descriptors are missing or invalid
    /// - Integrity check validation fails (hash mismatch)
    /// - Memory mapping fails
    /// - Archived data is misaligned or has invalid size
    /// - Deserialization fails (corrupt or invalid data)
    ///
    /// These panics are intentional as the dataplane cannot start without valid configuration.
    #[must_use]
    #[allow(unsafe_code)] // no-escape from unsafety in this function as it involves constraints the compiler can't see
    pub unsafe fn inherit() -> LaunchConfiguration {
        // SAFETY: the caller guarantees exclusive ownership of both inherited descriptors.
        let integrity_check_fd = unsafe { take_inherited_fd(Self::STANDARD_INTEGRITY_CHECK_FD) }
            .expect("missing integrity check descriptor");
        let launch_configuration_fd = unsafe { take_inherited_fd(Self::STANDARD_CONFIG_FD) }
            .expect("missing launch configuration descriptor");
        let integrity_check_file = unsafe { FinalizedMemFile::from_fd(integrity_check_fd) };
        let mut launch_configuration_file =
            unsafe { FinalizedMemFile::from_fd(launch_configuration_fd) };
        launch_configuration_file
            .validate(integrity_check_file)
            .wrap_err("checksum validation failed for launch configuration")
            .unwrap();

        let mut mmap_options = memmap2::MmapOptions::new();
        let mmap_options = mmap_options.no_reserve_swap();
        // Private and read-only: older kernels refuse any shared mapping of a memfd sealed
        // with `F_SEAL_WRITE`, even a read-only one, and nothing here writes to it.
        let launch_config_memmap =
            unsafe { mmap_options.map_copy_read_only(launch_configuration_file.as_ref()) }
                .into_diagnostic()
                .wrap_err("failed to memory map launch configuration")
                .unwrap();

        // VERY IMPORTANT: we must check for unaligned pointer here or risk undefined behavior.

        // deactivate the lint because checking for alignment is _exactly_ what we are doing here
        #[allow(clippy::cast_ptr_alignment)]
        let is_aligned = launch_config_memmap
            .as_ptr()
            .cast::<ArchivedLaunchConfiguration>()
            .is_aligned();
        assert!(
            is_aligned,
            "invalid alignment for ArchivedLaunchConfiguration found in inherited memfd"
        );

        assert!(
            launch_config_memmap.as_ref().len() >= size_of::<ArchivedLaunchConfiguration>(),
            "invalid size for inherited memfd"
        );

        // we slightly abuse the access method here just to get byte level validation.
        // The actual objective here is to ensure all enums are valid and that all pointers point within the
        // archive.
        rkyv::access::<ArchivedLaunchConfiguration, rkyv::rancor::Failure>(
            launch_config_memmap.as_ref(),
        )
        .into_diagnostic()
        .wrap_err("failed to validate ArchivedLaunchConfiguration")
        .unwrap();

        // here we actually deserialize the data
        rkyv::from_bytes::<LaunchConfiguration, rkyv::rancor::Error>(launch_config_memmap.as_ref())
            .into_diagnostic()
            .wrap_err("failed to deserialize launch configuration")
            .unwrap()
    }
}

impl AsFinalizedMemFile for LaunchConfiguration {
    fn finalize(self) -> FinalizedMemFile {
        let serialized_config = rkyv::to_bytes::<rkyv::rancor::Error>(&self)
            .into_diagnostic()
            .wrap_err("failed to serialize dataplane configuration")
            .unwrap();
        let config_bytes = serialized_config.as_slice();

        let mut memfd = MemFile::new();
        memfd
            .as_mut()
            .write_all(config_bytes)
            .into_diagnostic()
            .wrap_err("failed to write dataplane configuration to memfd")
            .unwrap();
        memfd.finalize()
    }
}

/// Trait for data that can be serialized into a sealed memory file descriptor.
///
/// Types implementing this trait can be converted into a [`FinalizedMemFile`],
/// which provides strong immutability guarantees suitable for inter-process
/// communication.
pub trait AsFinalizedMemFile {
    /// Serialize and seal this data into a [`FinalizedMemFile`].
    ///
    /// The returned file is immutable and suitable for zero-copy deserialization
    /// in other processes.
    fn finalize(self) -> FinalizedMemFile;
}

impl FinalizedMemFile {
    /// Compute an integrity check of the contents of this file.
    ///
    /// # Panics
    ///
    /// Panics if the backing memfd file can not be `seek`ed to the start.
    pub fn integrity_check(&mut self) -> IntegrityCheck {
        self.0
            .0
            .seek(SeekFrom::Start(0))
            .into_diagnostic()
            .wrap_err("failed to seek to start of memfd when computing integrity check")
            .unwrap();
        IntegrityCheck::from_reader(&mut self.as_ref())
    }

    /// Consume the memfd and return an owned file descriptor.
    ///
    /// # Note
    ///
    /// This step is needed in order to hand the file descriptor to the child process.
    ///
    /// That said, it also obscures the fact that this file is a sealed memfd, which is potentially very confusing if
    /// given to any system not expecting those mechanics.
    ///
    /// You should generally only call this method as when you are about to hand the file to a child process which is
    /// expecting such a file descriptor.
    #[must_use]
    pub fn to_owned_fd(self) -> OwnedFd {
        OwnedFd::from(self.0.0)
    }

    /// Construct a [`FinalizedMemFile`] from a file descriptor
    ///
    /// # Safety
    ///
    /// This function _attempts_ to check that it has been given a real [`FinalizedMemFile`] (typically from another
    /// process).
    /// This check is on a best effort basis, and is not infallible.
    /// Additional checks (e.g., checksums or cryptographic signatures) should be used to ensure that this file contains
    /// the expected bits.
    /// That said, these checks are not and can't really be infallible.
    ///
    /// # Panics
    ///
    /// 1. panics if the provided file descriptor does not exist
    /// 2. panics if the name of the detected file is not valid unicode
    /// 3. panics if the provided file descriptor does not refer to a memfd file
    /// 4. panics if the provided file descriptor can not be `stat`ed.
    /// 5. panics if the provided memfd is not strictly read only
    /// 6. panics if the provided memfd is not sealed (against writes, truncation, extension, and seal modifications)
    /// 7. panics if the provided memfd can not be `seek`ed to the start of the file (very unlikely)
    /// 8. panics if the provided memfd can not be marked as close-on-exec (very unlikely)
    #[instrument(level = "debug", skip(fd))]
    #[allow(unsafe_code)] // external contract documented and checked as well as I can for now
    pub unsafe fn from_fd(fd: OwnedFd) -> FinalizedMemFile {
        // TODO: is procfs actually mounted at /proc?  Are we reading the correct file.  Annoying to fix this properly.
        let os_str =
            nix::fcntl::readlink(format!("/proc/self/fd/{fd}", fd = fd.as_raw_fd()).as_str())
                .into_diagnostic()
                .wrap_err("failed to read memfd link in /proc")
                .unwrap();
        let readlink_result = os_str
            .into_string()
            .map_err(|_| std::io::Error::other("file descriptor readlink returned invalid unicode"))
            .into_diagnostic()
            .unwrap();
        assert!(
            readlink_result.starts_with("/memfd:"),
            "supplied file descriptor is not a memfd: {readlink_result}"
        );
        let stat = nix::sys::stat::fstat(fd.as_fd())
            .into_diagnostic()
            .wrap_err("failed to stat memfd")
            .unwrap();
        const EXPECTED_PERMISSIONS: u32 = nix::libc::S_IFREG | nix::libc::S_IRUSR; // regular file | owner read-only
        assert!(
            stat.st_mode == EXPECTED_PERMISSIONS,
            "finalized memfd not in read only mode: given mode is {:o}, expected {EXPECTED_PERMISSIONS:o}",
            stat.st_mode
        );

        let Some(seals) = SealFlag::from_bits(
            nix::fcntl::fcntl(fd.as_fd(), FcntlArg::F_GET_SEALS)
                .into_diagnostic()
                .wrap_err("failed to get seals on file descriptor")
                .unwrap(),
        ) else {
            panic!("seal bits on memfd are set but are unknown to the system");
        };
        let expected_bits: SealFlag = SealFlag::F_SEAL_GROW
            | SealFlag::F_SEAL_SHRINK
            | SealFlag::F_SEAL_WRITE
            | SealFlag::F_SEAL_SEAL;
        assert!(
            seals.contains(expected_bits),
            "missing seal bits on finalized memfd: bits set {seals:?}, bits expected: {expected_bits:?}"
        );
        let mut file = std::fs::File::from(fd);
        file.seek(SeekFrom::Start(0))
            .into_diagnostic()
            .wrap_err("failed to seek to start of memfd")
            .unwrap();
        // mark file close on exec so we are less likely to accidentally leak it
        nix::fcntl::fcntl(file.as_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))
            .into_diagnostic()
            .wrap_err("unable to mark memfd as close-on-exec")
            .unwrap();
        FinalizedMemFile(MemFile(file))
    }

    /// Validate this file using an [`IntegrityCheck`] serialized into the provided `check_file`
    ///
    /// # Errors
    ///
    /// Returns an error if
    ///
    /// 1. unable to read the integrity check file
    /// 2. invalid file (checksum mismatch)
    pub fn validate(&mut self, check_file: FinalizedMemFile) -> Result<(), miette::Report> {
        let mut check_file = check_file;
        check_file
            .0
            .0
            .seek(SeekFrom::Start(0))
            .into_diagnostic()
            .wrap_err("failed to seek to start of check_file")?;
        let mut given_bytes: IntegrityCheckBytes = [0; _];
        check_file
            .as_ref()
            .read_exact(&mut given_bytes)
            .into_diagnostic()
            .wrap_err("unable to read check file")?;
        let given = IntegrityCheck::deserialize(given_bytes);
        let calculated = self.integrity_check();
        if given == calculated {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid checksum",
            ))
            .into_diagnostic()
        }
    }
}

/// Errors that can occur during integrity check validation.
#[derive(Debug, thiserror::Error, miette::Diagnostic)]
pub enum IntegrityCheckError {
    /// The integrity check file has an incorrect size.
    ///
    /// This typically indicates file corruption or an attempt to use an incompatible
    /// hash algorithm. The expected size is [`INTEGRITY_CHECK_BYTE_LEN`].
    #[error(
        "wrong check file length for hash type; received {0} bytes, expected {SHA384_BYTE_LEN} bytes"
    )]
    WrongCheckFileLength(u64),
}

/// Size of SHA-384 hash in bytes (384 bits / 8 = 48 bytes).
const SHA384_BYTE_LEN: usize = 384 / 8;

/// Current size of integrity check in bytes (currently SHA-384).
pub const INTEGRITY_CHECK_BYTE_LEN: usize = SHA384_BYTE_LEN;

/// Internal representation of SHA-384 hash bytes.
#[repr(transparent)]
#[derive(Debug, PartialEq, Eq)]
struct Sha384Bytes([u8; SHA384_BYTE_LEN]);

/// Cryptographic integrity check for validating file contents.
///
/// Currently implemented using SHA-384, providing a cryptographically secure hash
/// that can detect any tampering or corruption of the file contents. The hash
/// implementation may change in future versions without API changes.
///
/// # Use Cases
///
/// - Validating configuration files passed between processes
/// - Detecting corruption in sealed memory file descriptors
/// - Ensuring data integrity during process handoff
///
/// # Security Properties
///
/// SHA-384 is a member of the SHA-2 family and provides:
///
/// - 384-bit (48-byte) hash output
/// - Cryptographic collision resistance
/// - Pre-image resistance (cannot reverse the hash to find the original data)
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct IntegrityCheck {
    sha384: Sha384Bytes,
}

/// Byte array representation of an [`IntegrityCheck`].
///
/// This type can hold the serialized form of an integrity check (currently 48 bytes
/// for SHA-384).
pub type IntegrityCheckBytes = [u8; INTEGRITY_CHECK_BYTE_LEN];

impl IntegrityCheck {
    /// Serialize this integrity check into bytes
    fn serialize(&self) -> IntegrityCheckBytes {
        let mut output: IntegrityCheckBytes = [0; _];
        output.copy_from_slice(&self.sha384.0);
        output
    }

    /// Deserialize this integrity check as bytes
    fn deserialize(input: IntegrityCheckBytes) -> IntegrityCheck {
        IntegrityCheck {
            sha384: Sha384Bytes(input),
        }
    }

    /// Hash a file / reader.
    ///
    /// # Note:
    ///
    /// If providing this method with a file, make sure that the file has been `seek`ed to the start or you will
    /// end up only hashing from the seek position to the end of the file.
    fn from_reader(r: &mut impl Read) -> Self {
        const CHUNK_SIZE: usize = 128;
        let mut hasher = sha2::Sha384::new();
        loop {
            let mut chunk = [0_u8; CHUNK_SIZE];
            let amount = r
                .read(&mut chunk)
                .into_diagnostic()
                .wrap_err("failed to read integrity check")
                .unwrap();
            hasher.update(&chunk[..amount]);
            if amount == 0 {
                break;
            }
        }
        let mut hash = [0; INTEGRITY_CHECK_BYTE_LEN];
        hash.copy_from_slice(&hasher.finalize()[..]);
        let sha384 = Sha384Bytes(hash);
        IntegrityCheck { sha384 }
    }
}

impl AsFinalizedMemFile for IntegrityCheck {
    #[tracing::instrument(level = "info")]
    fn finalize(self) -> FinalizedMemFile {
        let bytes = self.serialize();
        let mut memfd = MemFile::new();
        memfd
            .as_mut()
            .set_len(bytes.len() as u64)
            .into_diagnostic()
            .wrap_err("failed to set length of integrity check memfd")
            .unwrap();
        memfd
            .as_mut()
            .write_all(bytes.as_slice())
            .into_diagnostic()
            .wrap_err("failed to write integrity check to memfd")
            .unwrap();
        memfd.finalize()
    }
}

/// Errors that can occur when parsing or validating command-line arguments.
///
/// These errors occur during the conversion from [`CmdArgs`] to [`LaunchConfiguration`]
/// when argument values are invalid or inconsistent.
#[derive(Debug, thiserror::Error, miette::Diagnostic)]
pub enum InvalidCmdArguments {
    /// Invalid PCI device address format.
    ///
    /// PCI addresses must follow the format: `domain:bus:device.function`
    /// (e.g., `0000:01:00.0`)
    #[error(transparent)]
    InvalidPciAddress(#[from] net::pci::PciEbdfError),

    /// Invalid network interface name.
    ///
    /// Interface names must be valid Linux network interface names
    /// (e.g., `eth0`, `ens3`)
    #[error(transparent)]
    InvalidInterfaceName(#[from] IllegalInterfaceName),
    #[error("\"{0}\" is not a valid driver.  Must be dpdk or kernel")]
    InvalidDriver(String),
    #[error("Must specify driver as dpdk or kernel")]
    NoDriverSpecified,
    #[error("No network interfaces specified")]
    NoInterfacesSpecified,
    #[error("DPDK interface \"{0}\" must specify a PCI address")]
    NoPciAddress(InterfaceName),
    #[error(transparent)]
    UnsupportedByDriver(#[from] UnsupportedByDriver),
}

/// Errors resulting from invalid command lines (driver to interface spec mismatch)
#[derive(Debug, thiserror::Error, miette::Diagnostic)]
pub enum UnsupportedByDriver {
    #[error(
        "DPDK driver does not support interfaces specified by their kernel driver name; {0} given"
    )]
    Dpdk(InterfaceName),
    /// Kernel driver workers block on their sockets; only DPDK workers have an idle mode.
    #[error(
        "--idle {0} applies only to --driver dpdk; the kernel driver's workers block when idle"
    )]
    KernelIdle(IdleMode),
}

impl TryFrom<CmdArgs> for LaunchConfiguration {
    type Error = InvalidCmdArguments;

    fn try_from(value: CmdArgs) -> Result<Self, InvalidCmdArguments> {
        let driver = match value.driver_name() {
            Some("dpdk" | "kernel") if value.interface.is_empty() => {
                return Err(InvalidCmdArguments::NoInterfacesSpecified);
            }
            Some("dpdk") => {
                let eal_args = value
                    .interfaces()
                    .map(|nic| match nic.port {
                        Some(PortArg::PCI(pci_address)) => {
                            Ok(["--allow".to_string(), format!("{pci_address}")])
                        }
                        Some(PortArg::KERNEL(interface_name)) => {
                            Err(InvalidCmdArguments::UnsupportedByDriver(
                                UnsupportedByDriver::Dpdk(interface_name),
                            ))
                        }
                        None => Err(InvalidCmdArguments::NoPciAddress(nic.interface)),
                    })
                    .collect::<Result<Vec<_>, _>>()?
                    .into_iter()
                    .flatten()
                    .collect();
                DriverConfigSection::Dpdk(DpdkDriverConfigSection {
                    interfaces: value.interfaces().collect(),
                    eal_args,
                    hugepages: None,
                    cpus: None,
                    hugepages_gib: value.hugepages_gib,
                    num_workers: value.num_workers,
                    idle: value.idle(),
                })
            }
            Some("kernel") if value.idle.is_some_and(|mode| mode != IdleMode::Poll) => {
                return Err(UnsupportedByDriver::KernelIdle(value.idle.unwrap_or_default()).into());
            }
            Some("kernel") => DriverConfigSection::Kernel(KernelDriverConfigSection {
                interfaces: value.interfaces().collect(),
                num_workers: value.num_workers,
            }),
            Some(other) => return Err(InvalidCmdArguments::InvalidDriver(other.to_string())),
            None => return Err(InvalidCmdArguments::NoDriverSpecified),
        };
        Ok(LaunchConfiguration {
            general: GeneralConfigSection {
                name: value.get_name().cloned(),
            },
            config_server: Some(ConfigServerSection {
                config_dir: value.config_dir().cloned(),
            }),
            driver,
            cli: CliConfigSection {
                cli_sock_path: value.cli_sock_path(),
                capture_dir: value.capture_dir.clone(),
            },
            routing: RoutingConfigSection {
                control_plane_socket: value.cpi_sock_path(),
                frr_agent_socket: value.frr_agent_path(),
            },
            tracing: TracingConfigSection {
                show: TracingShowSection {
                    tags: if value.show_tracing_tags() {
                        TracingDisplayOption::Show
                    } else {
                        TracingDisplayOption::Hide
                    },
                    targets: if value.show_tracing_targets() {
                        TracingDisplayOption::Show
                    } else {
                        TracingDisplayOption::Hide
                    },
                },
                config: value.tracing.clone(),
                rate_limit: value.tracing_rate_limit.clone(),
            },
            metrics: MetricsConfigSection {
                address: value.metrics_address(),
                transceiver_interval: value.transceiver_interval(),
                mstlink_interval: value.mstlink_interval(),
            },
            bmp: if value.bmp_enabled() {
                Some(BmpConfigSection {
                    address: value.bmp_address(),
                    interval: value.bmp_interval(),
                })
            } else {
                None
            },
            profiling: ProfilingConfigSection {
                pyroscope_url: value.pyroscope_url().map(std::string::ToString::to_string),
                frequency: ProfilingConfigSection::DEFAULT_FREQUENCY,
            },
        })
    }
}

#[derive(Parser, serde::Serialize)]
#[command(name = "Hedgehog Gateway dataplane version:")]
#[command(version = option_env!("VERSION").unwrap_or("dev"))]
#[command(about = "A dataplane for hedgehog's fabric gateway", long_about = None)]
#[allow(clippy::struct_excessive_bools)]
pub struct CmdArgs {
    #[arg(
        long,
        value_name = "kernel|dpdk",
        help = "Packet driver (required for startup)"
    )]
    driver: Option<String>,
    #[arg(
        long,
        value_name = "interface name",
        value_parser=InterfaceArg::from_str,
        value_delimiter=',',
        help = "Interface name mapping, with syntax INTERFACE=DISCRIMINANT@{PCI,IFNAME}[/mtu=N][/rxd=N]. Two discriminants are possible: pci and kernel.
Pci should be followed by a PCI address. Kernel should be followed by a valid kernel interface name
and is only valid with the kernel driver. With the kernel driver, the named interface, or the PCI
device's interface, is renamed to INTERFACE; a PCI device left on vfio-pci is first returned to its
kernel driver.
Optional /mtu=N sets the port MTU. If omitted, DPDK uses 1500 clamped to device limits; kernel interfaces keep their current MTU.
Optional /rxd=N sets the DPDK receive descriptors per queue, capped at the device maximum.
Examples:
   --interface eth0=pci@0000:02:01.0
   --interface eth0=pci@0000:02:01.0/mtu=9036
   --interface eth1=kernel@enp2s1
Separate interfaces with commas and options with slashes."
    )]
    interface: Vec<InterfaceArg>,

    /// Number of packet-processing worker threads.
    #[arg(
        long,
        value_name = "N",
        default_value_t = NonZero::<u16>::MIN,
        value_parser = clap::value_parser!(u16).range(1..=64).try_map(NonZero::<u16>::try_from),
        help = "Number of packet-processing worker threads in [1..64]"
    )]
    num_workers: NonZero<u16>,

    /// What a DPDK worker does while it has nothing to receive.
    ///
    /// Unset means `interrupt`, and the kernel driver, which does not idle this way, accepts it
    /// unset; it rejects any mode but `poll` asked for explicitly.
    #[arg(
        long,
        value_enum,
        help = "What a DPDK worker does while it has nothing to receive: `poll` spins; \
                `monitor` sleeps in a low-power state after --idle-polls empty polls, until a \
                packet arrives or --idle-sleep-us passes; `interrupt` (the default) does as \
                monitor, then after --idle-interrupt-after-us without a packet sleeps on the \
                receive queues' interrupts"
    )]
    idle: Option<IdleMode>,

    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_IDLE_POLLS,
        value_parser = clap::value_parser!(u32).range(1..=1_000_000),
        help = "Empty polls in a row before an idle DPDK worker sleeps, in [1..1000000]"
    )]
    idle_polls: u32,

    #[arg(
        long,
        value_name = "MICROSECONDS",
        default_value_t = DEFAULT_IDLE_SLEEP_US,
        value_parser = clap::value_parser!(u32).range(1..=1000),
        help = "The longest one idle sleep of a DPDK worker lasts, in [1..1000] microseconds: \
                how late it can notice a packet on a queue it could not watch"
    )]
    idle_sleep_us: u32,

    #[arg(
        long,
        value_name = "MICROSECONDS",
        default_value_t = DEFAULT_IDLE_INTERRUPT_AFTER_US,
        value_parser = clap::value_parser!(u32).range(1..=1_000_000),
        help = "With --idle interrupt, how long a DPDK worker finds nothing to receive before it \
                sleeps on interrupts, in [1..1000000] microseconds"
    )]
    idle_interrupt_after_us: u32,

    #[arg(
        long,
        value_name = "GIB",
        value_parser = clap::value_parser!(u32).range(1..=256),
        help = "Hugepage memory dataplane-init requires and EAL preallocates on each NIC's NUMA node, \
                in GiB, in [1..256]. Overrides the amount init computes from the ports and workers; \
                it must hold every port's receive pool and the drivers' own allocations"
    )]
    hugepages_gib: Option<u32>,

    #[arg(
        long,
        value_name = "path to a network namespace",
        help = "Run the control plane in this network namespace instead of a fresh one. \
                dataplane-init enters it before starting the dataplane, so FRR started under the \
                same namespace can reach the dataplane's taps."
    )]
    control_netns: Option<String>,

    #[arg(
        long,
        default_value_t = false,
        help = "Run FRR and frr-agent as children of dataplane-init, in the same network \
                namespace as the control plane, instead of expecting them in a container of \
                their own. They share this process's fate: if any of the three stops, all of \
                them do."
    )]
    supervise_frr: bool,

    #[arg(
        long,
        value_name = "CPI Unix socket path",
        help = "Unix socket for FRR to send route update messages to the dataplane",
        default_value = DEFAULT_DP_UX_PATH
    )]
    cpi_sock_path: String,

    #[arg(
        long,
        value_name = "CLI Unix socket path",
        help = "Unix socket to listen for dataplane cli connections",
        default_value = DEFAULT_DP_UX_PATH_CLI
    )]
    cli_sock_path: String,

    #[arg(
        long,
        value_name = "DIR",
        help = "Directory for packet captures that name no file or directory of their own. With \
                none, such a capture is refused: the gateway's runtime directory is tmpfs, so a \
                default there would hold captures in the node's memory"
    )]
    capture_dir: Option<String>,

    #[arg(
        long,
        value_name = "FRR Agent Unix socket path",
        help = "Unix socket to connect to FRR agent that controls FRR configuration reload",
        default_value = DEFAULT_FRR_AGENT_PATH
    )]
    frr_agent_path: String,

    /// Prometheus metrics server bind address
    #[arg(
        long,
        value_name = "Metrics Address and Port",
        default_value_t = SocketAddr::from(([127, 0, 0, 1], 9090)),
        help = "Bind address and port for Prometheus metrics HTTP endpoint"
    )]
    metrics_address: SocketAddr,

    /// How often to read the ports' pluggable modules.
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 15,
        value_parser = clap::value_parser!(u16).range(0..=3600),
        help = "Seconds between reads of each port's transceiver monitors, in [0..3600]; 0 disables \
                them. A read is a firmware transaction on the module's bus, so very short \
                intervals cost the NIC more than they tell you"
    )]
    transceiver_interval: u16,

    /// How often to ask mstlink about NVIDIA/Mellanox ports.
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 15,
        value_parser = clap::value_parser!(u16).range(0..=3600),
        help = "Seconds between mstlink runs for each NVIDIA/Mellanox port (bit error rates, eye, \
                FEC histogram, PCIe link), in [0..3600]; 0 disables them. Each run spends 0.1 \
                to 0.4 s in the NIC's firmware"
    )]
    mstlink_interval: u16,

    /// Pyroscope server address for profiling uploads
    #[arg(
        long,
        value_name = "URL of pyroscope server",
        help = "URL of Pyroscope server (e.g. http://127.0.0.1:4040)"
    )]
    pyroscope_url: Option<url::Url>,

    #[arg(
        long,
        default_value_t = false,
        help = "Show the available tracing tags and exit"
    )]
    show_tracing_tags: bool,

    #[arg(
        long,
        default_value_t = false,
        help = "Show configurable tracing targets and exit"
    )]
    show_tracing_targets: bool,

    #[arg(long, help = "generate tracing configuration as a string and exit")]
    tracing_config_generate: bool,

    #[arg(
        long,
        value_name = "tracing configuration",
        help = "Tracing config string as comma-separated sequence of tag=level, with level one in [off,error,warn,info,debug,trace].
Passing default=level sets the default log-level.
Passing all=level allows setting the log-level of all targets to level.
E.g. default=error,all=info,nat=debug will set the default target to error, and all the registered targets to info, but enable debug for nat"
    )]
    tracing: Option<String>,

    #[arg(
        long,
        value_name = "BURST:REPLENISH_PER_SECOND",
        value_parser=TracingRateLimit::from_str,
        help = "Rate limit for lower-severity tracing output. Syntax: BURST:REPLENISH_PER_SECOND.
Example: --tracing-rate-limit 50:5 allows bursts up to 50 repeated messages and replenishes 5 messages per second.
Throttling is always on: if omitted, the default rate limit of 50:5 is applied. (DEBUG is exempt from throttling.)"
    )]
    tracing_rate_limit: Option<TracingRateLimit>,

    #[arg(long, help = "Set the name of this gateway")]
    name: Option<String>,

    #[arg(
        long,
        help = "Run in k8s-less mode using this directory to watch for configurations.
You can copy json/yaml config files in this directory to reconfigure dataplane. You can modify existing
files or just 'touch' them to trigger a new reconfiguration. Every change will increase the generation id by one.
NOTE: dataplane tracks file 'save' events. If you modify an existing file, depending on the editor used, this will
trigger more than one reconfiguration (e.g. gedit). If this is undesired, use nano or vi(m), or edit your file
elsewhere and copy it in the configuration directory. This mode is meant mostly for debugging or early testing."
    )]
    config_dir: Option<String>,
    /// Enable BMP server
    #[arg(long, default_value_t = false, help = "Enable BMP server")]
    bmp_enable: bool,

    #[arg(
        long,
        value_name = "IP:PORT",
        default_value_t = SocketAddr::from(([0, 0, 0, 0], 5000)),
        help = "Bind address for the BMP server"
    )]
    bmp_address: SocketAddr,

    #[arg(
        long,
        value_name = "MILLISECONDS",
        default_value_t = 10_000,
        help = "BMP periodic interval for housekeeping/flush (ms)"
    )]
    bmp_interval: u64,
}

impl CmdArgs {
    /// The explicitly selected driver, if any.
    #[must_use]
    pub fn driver_name(&self) -> Option<&str> {
        self.driver.as_deref()
    }

    /// Whether the command displays tracing information and exits without starting the dataplane.
    #[must_use]
    pub fn is_informational(&self) -> bool {
        self.tracing_config_generate || self.show_tracing_tags || self.show_tracing_targets
    }

    /// Check if the `--show-tracing-tags` flag was set.
    ///
    /// When true, the application should display available tracing tags and exit.
    ///
    /// # Returns
    ///
    /// `true` if `--show-tracing-tags` was passed, `false` otherwise.
    #[must_use]
    pub fn show_tracing_tags(&self) -> bool {
        self.show_tracing_tags
    }

    /// Check if the `--show-tracing-targets` flag was set.
    ///
    /// When true, the application should display configurable tracing targets and exit.
    ///
    /// # Returns
    ///
    /// `true` if `--show-tracing-targets` was passed, `false` otherwise.
    #[must_use]
    pub fn show_tracing_targets(&self) -> bool {
        self.show_tracing_targets
    }

    /// Check if the `--tracing-config-generate` flag was set.
    ///
    /// When true, the application should generate a tracing configuration string
    /// as output and exit.
    ///
    /// # Returns
    ///
    /// `true` if `--tracing-config-generate` was passed, `false` otherwise.
    #[must_use]
    pub fn tracing_config_generate(&self) -> bool {
        self.tracing_config_generate
    }

    /// Get the tracing configuration string, if provided.
    ///
    /// Returns the value of the `--tracing` argument, which specifies log levels
    /// for different components in the format `target1=level1,target2=level2`.
    ///
    /// # Returns
    ///
    /// `Some(&String)` if a tracing configuration was provided, `None` otherwise.
    #[must_use]
    pub fn tracing(&self) -> Option<&String> {
        self.tracing.as_ref()
    }

    #[must_use]
    pub fn tracing_rate_limit(&self) -> Option<&TracingRateLimit> {
        self.tracing_rate_limit.as_ref()
    }

    /// Get the number of worker threads for the kernel driver.
    ///
    /// This value comes from the `--num-workers` argument (default: 1, range: 1-64).
    ///
    /// # Returns
    ///
    /// The number of worker threads as a `usize`.
    ///
    /// # Note
    ///
    /// Deprecated in favour of [`num_workers`](Self::num_workers): the count is driver-neutral.
    #[must_use]
    pub fn kernel_num_workers(&self) -> usize {
        self.num_workers().get().into()
    }

    /// Get the number of packet-processing workers for either driver.
    #[must_use]
    pub fn num_workers(&self) -> NonZero<u16> {
        self.num_workers
    }

    /// How DPDK workers idle, from `--idle`, `--idle-polls`, `--idle-sleep-us` and
    /// `--idle-interrupt-after-us`.
    #[must_use]
    pub fn idle(&self) -> IdleConfig {
        IdleConfig {
            mode: self.idle.unwrap_or_default(),
            polls: self.idle_polls,
            sleep_us: self.idle_sleep_us,
            interrupt_after_us: self.idle_interrupt_after_us,
        }
    }

    /// Get the list of kernel network interfaces to use.
    ///
    /// Returns the interfaces specified via `--interface` arguments.
    ///
    /// # Returns
    ///
    /// A vector of interface name strings (e.g., `vec!["eth0", "eth1"]`).
    ///
    /// # Note
    ///
    /// This is only used with the kernel driver.
    #[must_use]
    pub fn kernel_interfaces(&self) -> Vec<String> {
        self.interface
            .iter()
            .map(|spec| spec.interface.to_string())
            .collect()
    }

    // interface getter. This should be used by all drivers
    pub fn interfaces(&self) -> impl Iterator<Item = InterfaceArg> {
        self.interface.iter().cloned()
    }

    /// Get the control plane interface socket path.
    ///
    /// Returns the path where FRR (Free Range Routing) sends route updates to the dataplane.
    #[must_use]
    pub fn cpi_sock_path(&self) -> String {
        self.cpi_sock_path.clone()
    }

    /// Get the CLI socket path.
    ///
    /// Returns the path where the dataplane CLI server listens for client connections.
    #[must_use]
    pub fn cli_sock_path(&self) -> String {
        self.cli_sock_path.clone()
    }

    /// Get the FRR agent socket path.
    ///
    /// Returns the path to connect to the FRR agent that controls FRR configuration reloads.
    #[must_use]
    pub fn frr_agent_path(&self) -> String {
        self.frr_agent_path.clone()
    }

    /// Get the Prometheus metrics HTTP endpoint address.
    ///
    /// Returns the socket address (IP and port) where the dataplane exposes
    /// Prometheus-compatible metrics for scraping.
    #[must_use]
    pub fn metrics_address(&self) -> SocketAddr {
        self.metrics_address
    }

    #[must_use]
    pub fn pyroscope_url(&self) -> Option<&url::Url> {
        self.pyroscope_url.as_ref()
    }

    /// Get the name to configure this gateway with.
    #[must_use]
    pub fn get_name(&self) -> Option<&String> {
        self.name.as_ref()
    }
    #[must_use]
    pub fn bmp_enabled(&self) -> bool {
        self.bmp_enable
    }
    #[must_use]
    pub fn bmp_address(&self) -> SocketAddr {
        self.bmp_address
    }
    /// How often to read the ports' pluggable modules, or `None` if that is disabled.
    #[must_use]
    pub fn transceiver_interval(&self) -> Option<Duration> {
        (self.transceiver_interval != 0)
            .then(|| Duration::from_secs(u64::from(self.transceiver_interval)))
    }

    /// How often to ask mstlink about NVIDIA/Mellanox ports, or `None` if that is disabled.
    #[must_use]
    pub fn mstlink_interval(&self) -> Option<Duration> {
        (self.mstlink_interval != 0).then(|| Duration::from_secs(u64::from(self.mstlink_interval)))
    }

    #[must_use]
    pub fn bmp_interval(&self) -> Duration {
        Duration::from_millis(self.bmp_interval)
    }

    /// Get the configuration directory.
    /// Setting the configuration directory enables k8s-less mode, where configurations are retrieved from files
    /// or their changes in the configuration directory.
    #[must_use]
    pub fn config_dir(&self) -> Option<&String> {
        self.config_dir.as_ref()
    }

    /// The network namespace `dataplane-init` should put the control plane into, if one was named.
    ///
    /// Deliberately absent from [`LaunchConfiguration`]: the dataplane never acts on this. By the
    /// time it runs, `dataplane-init` has already entered the namespace and `exec`'d, so the
    /// dataplane's own namespace *is* the answer and there is nothing left for it to decide. Making
    /// it part of the sealed configuration would invite a second, contradictory opinion.
    #[must_use]
    pub fn control_netns(&self) -> Option<&String> {
        self.control_netns.as_ref()
    }

    /// Whether `dataplane-init` should run FRR and `frr-agent` itself.
    ///
    /// Absent from [`LaunchConfiguration`] for the same reason as
    /// [`control_netns`](Self::control_netns): by the time the dataplane runs, the decision has
    /// been acted on, and the dataplane reaches FRR over unix sockets whose paths it already
    /// knows. Whether the process on the other end is a sibling container or a sibling child is
    /// not something it can or should behave differently about.
    #[must_use]
    pub fn supervise_frr(&self) -> bool {
        self.supervise_frr
    }
}

#[cfg(test)]
mod tests {
    use net::interface::InterfaceName;

    use super::TracingRateLimit;
    use crate::{
        CmdArgs, InterfaceArg, InvalidCmdArguments, LaunchConfiguration, Parser, PortArg,
        UnsupportedByDriver,
    };
    use std::str::FromStr;

    #[test]
    fn launch_requires_explicit_driver_and_interfaces() {
        for argv in [
            vec!["dataplane"],
            vec!["dataplane", "--interface", "eth0=pci@0000:01:00.0"],
        ] {
            let args = CmdArgs::try_parse_from(argv).unwrap();
            assert_eq!(args.driver_name(), None);
            assert!(matches!(
                LaunchConfiguration::try_from(args),
                Err(InvalidCmdArguments::NoDriverSpecified)
            ));
        }
        for driver in ["dpdk", "kernel"] {
            let args = CmdArgs::try_parse_from(["dataplane", "--driver", driver]).unwrap();
            assert!(matches!(
                LaunchConfiguration::try_from(args),
                Err(InvalidCmdArguments::NoInterfacesSpecified)
            ));
        }
        let args = CmdArgs::try_parse_from(["dataplane", "--driver", "unknown"]).unwrap();
        assert!(matches!(
            LaunchConfiguration::try_from(args),
            Err(InvalidCmdArguments::InvalidDriver(_))
        ));
    }

    #[test]
    fn launch_rejects_incompatible_interfaces() {
        for (driver, interfaces) in [
            ("dpdk", "eth0=kernel@eth0"),
            ("dpdk", "eth0=pci@0000:01:00.0,eth1=kernel@eth1"),
        ] {
            let args = CmdArgs::try_parse_from([
                "dataplane",
                "--driver",
                driver,
                "--interface",
                interfaces,
            ])
            .unwrap();
            assert!(matches!(
                LaunchConfiguration::try_from(args),
                Err(InvalidCmdArguments::UnsupportedByDriver(
                    UnsupportedByDriver::Dpdk(_)
                ))
            ));
        }
        let args =
            CmdArgs::try_parse_from(["dataplane", "--driver", "dpdk", "--interface", "eth0"])
                .unwrap();
        assert!(matches!(
            LaunchConfiguration::try_from(args),
            Err(InvalidCmdArguments::NoPciAddress(_))
        ));
        for mode in ["monitor", "interrupt"] {
            let args = CmdArgs::try_parse_from([
                "dataplane",
                "--driver",
                "kernel",
                "--interface",
                "eth0",
                "--idle",
                mode,
            ])
            .unwrap();
            assert!(matches!(
                LaunchConfiguration::try_from(args),
                Err(InvalidCmdArguments::UnsupportedByDriver(
                    UnsupportedByDriver::KernelIdle(_)
                ))
            ));
        }
        // Polling is how the kernel driver idles anyway, so asking for it is fine; and unset, the
        // default of interrupt applies to DPDK ports alone.
        for idle in [&["--idle", "poll"][..], &[]] {
            let args = CmdArgs::try_parse_from(
                ["dataplane", "--driver", "kernel", "--interface", "eth0"]
                    .into_iter()
                    .chain(idle.iter().copied()),
            )
            .unwrap();
            assert!(LaunchConfiguration::try_from(args).is_ok(), "{idle:?}");
        }
    }

    #[test]
    fn launch_accepts_explicit_driver_and_compatible_interfaces() {
        for (driver, interfaces) in [
            ("dpdk", "eth1=pci@0000:02:00.0,eth0=pci@0000:01:00.0"),
            ("kernel", "eth1,eth0"),
            ("kernel", "eth1=kernel@eth1,eth0=kernel@eth0"),
            ("kernel", "eth0=pci@0000:01:00.0"),
            ("kernel", "eth0,eth1=pci@0000:01:00.0"),
        ] {
            let args = CmdArgs::try_parse_from([
                "dataplane",
                "--driver",
                driver,
                "--interface",
                interfaces,
            ])
            .unwrap();
            let expected: Vec<_> = args.interfaces().collect();
            let config = LaunchConfiguration::try_from(args).unwrap();
            assert_eq!(config.driver.name(), driver);
            assert_eq!(
                config.driver.interfaces().cloned().collect::<Vec<_>>(),
                expected
            );
        }
    }

    #[test]
    fn test_parse_interface() {
        // interface + port as PCI address
        let spec = InterfaceArg::from_str("GbEth1.9000=pci@0000:02:01.7").unwrap();
        assert_eq!(spec.interface.as_ref(), "GbEth1.9000");
        assert_eq!(
            spec.port,
            Some(PortArg::PCI(
                net::pci::PciEbdf::try_new("0000:02:01.7".into()).unwrap()
            ))
        );

        // interface + port as kernel interface
        let spec = InterfaceArg::from_str("GbEth1.9000=kernel@enp2s1.100").unwrap();
        assert_eq!(spec.interface.as_ref(), "GbEth1.9000");
        assert_eq!(
            spec.port,
            Some(PortArg::KERNEL(
                InterfaceName::try_from("enp2s1.100").unwrap()
            ))
        );

        // interface only (backwards compatibility)
        let spec = InterfaceArg::from_str("GbEth1.9000").unwrap();
        assert_eq!(spec.interface.as_ref(), "GbEth1.9000");
        assert!(spec.port.is_none());

        // bad pci address
        assert!(InterfaceArg::from_str("GbEth1.9000=pci@0000:02:01").is_err());

        // bad kernel interface
        assert!(InterfaceArg::from_str("GbEth1.9000=kernel@0000:02:01").is_err());

        // bad discriminant
        assert!(InterfaceArg::from_str("GbEth1.9000=foo@0000:02:01.7").is_err());
    }
    #[test]
    fn tracing_rate_limit_parses_valid_values() {
        let rate_limit = TracingRateLimit::from_str("10:20").unwrap();
        assert_eq!(rate_limit.burst, 10);
        assert_eq!(rate_limit.replenish_per_second, 20);
    }
    #[test]
    fn tracing_rate_limit_rejects_missing_separator() {
        let err = TracingRateLimit::from_str("10").unwrap_err();
        assert_eq!(err, "Bad syntax: missing :");
    }
    #[test]
    fn tracing_rate_limit_rejects_non_numeric_values() {
        let err = TracingRateLimit::from_str("abc:20").unwrap_err();
        assert!(err.starts_with("Bad burst value:"));
        let err = TracingRateLimit::from_str("10:def").unwrap_err();
        assert!(err.starts_with("Bad replenish-per-second value:"));
    }
    #[test]
    fn tracing_rate_limit_rejects_zero_values() {
        let err = TracingRateLimit::from_str("0:20").unwrap_err();
        assert_eq!(err, "Burst must be greater than 0");
        let err = TracingRateLimit::from_str("10:0").unwrap_err();
        assert_eq!(err, "Replenish-per-second must be greater than 0");
    }

    #[test]
    fn a_worker_count_outside_one_to_sixty_four_is_refused_at_parse_time() {
        use crate::{CmdArgs, Parser};
        let parse = |n: &str| CmdArgs::try_parse_from(["dataplane", "--num-workers", n]);
        assert_eq!(
            CmdArgs::try_parse_from(["dataplane"])
                .unwrap()
                .num_workers()
                .get(),
            1
        );
        assert_eq!(parse("64").unwrap().num_workers().get(), 64);
        assert!(parse("0").is_err());
        assert!(parse("65").is_err());
    }

    #[test]
    fn workers_sleep_on_interrupts_unless_told_otherwise_and_at_most_a_millisecond() {
        use crate::{CmdArgs, DEFAULT_IDLE_INTERRUPT_AFTER_US, IdleConfig, IdleMode, Parser};
        let parse = |args: &[&str]| {
            CmdArgs::try_parse_from(std::iter::once("dataplane").chain(args.iter().copied()))
                .map(|args| args.idle())
        };
        assert_eq!(parse(&[]).unwrap(), IdleConfig::default());
        assert_eq!(IdleConfig::default().mode, IdleMode::Interrupt);
        assert_eq!(
            parse(&[
                "--idle",
                "monitor",
                "--idle-polls",
                "64",
                "--idle-sleep-us",
                "1000"
            ])
            .unwrap(),
            IdleConfig {
                mode: IdleMode::Monitor,
                polls: 64,
                sleep_us: 1000,
                interrupt_after_us: DEFAULT_IDLE_INTERRUPT_AFTER_US,
            }
        );
        assert_eq!(
            parse(&["--idle", "interrupt", "--idle-interrupt-after-us", "250"]).unwrap(),
            IdleConfig {
                mode: IdleMode::Interrupt,
                interrupt_after_us: 250,
                ..IdleConfig::default()
            }
        );
        assert!(parse(&["--idle", "doze"]).is_err());
        assert!(parse(&["--idle-interrupt-after-us", "0"]).is_err());
        assert!(parse(&["--idle-interrupt-after-us", "1000001"]).is_err());
        assert!(parse(&["--idle-polls", "0"]).is_err());
        assert!(parse(&["--idle-sleep-us", "0"]).is_err());
        assert!(parse(&["--idle-sleep-us", "1001"]).is_err());
    }
}

#[cfg(test)]
mod hugepage_plan_test {
    use super::HugepagePlan;

    #[test]
    fn a_single_node_plan_names_that_node_positionally() {
        let plan = HugepagePlan {
            page_size_kb: 1024 * 1024,
            per_node_mb: vec![(0, 4096)],
            unplaced_mb: 0,
        };
        assert_eq!(plan.numa_mem_arg().as_deref(), Some("4096"));
    }

    #[test]
    fn a_plan_on_a_later_node_pads_the_earlier_ones_with_zero() {
        let plan = HugepagePlan {
            page_size_kb: 1024 * 1024,
            per_node_mb: vec![(1, 4096)],
            unplaced_mb: 0,
        };
        assert_eq!(plan.numa_mem_arg().as_deref(), Some("0,4096"));
    }

    #[test]
    fn a_plan_spanning_two_nodes_names_both() {
        let plan = HugepagePlan {
            page_size_kb: 2048,
            per_node_mb: vec![(0, 4096), (2, 2048)],
            unplaced_mb: 0,
        };
        assert_eq!(plan.numa_mem_arg().as_deref(), Some("4096,0,2048"));
    }

    #[test]
    fn a_plan_that_secured_nothing_yields_no_argument() {
        let plan = HugepagePlan {
            page_size_kb: 2048,
            per_node_mb: vec![(0, 0)],
            unplaced_mb: 0,
        };
        assert_eq!(plan.numa_mem_arg(), None);
        assert_eq!(
            HugepagePlan {
                page_size_kb: 2048,
                per_node_mb: vec![],
                unplaced_mb: 0,
            }
            .numa_mem_arg(),
            None
        );
    }

    #[test]
    fn display_shows_page_size_and_per_node_totals() {
        let gib = HugepagePlan {
            page_size_kb: 1024 * 1024,
            per_node_mb: vec![(1, 4096)],
            unplaced_mb: 0,
        };
        assert_eq!(
            gib.to_string(),
            "4096 MiB in 1 GiB pages (node 1: 4096 MiB)"
        );
        let mib = HugepagePlan {
            page_size_kb: 2048,
            per_node_mb: vec![(0, 4096)],
            unplaced_mb: 0,
        };
        assert_eq!(
            mib.to_string(),
            "4096 MiB in 2 MiB pages (node 0: 4096 MiB)"
        );
    }

    #[test]
    fn an_unplaced_plan_leaves_placement_to_eal() {
        let plan = HugepagePlan {
            page_size_kb: 2048,
            per_node_mb: vec![],
            unplaced_mb: 3584,
        };
        assert_eq!(plan.numa_mem_arg(), None);
        assert_eq!(plan.to_string(), "3584 MiB in 2 MiB pages (on any node)");
    }

    /// At the defaults a worker's share of a port's pool covers its receive ring, two bursts, its
    /// cache and a full transmit ring on each port.
    #[test]
    fn a_pool_covers_everything_that_can_hold_its_mbufs() {
        use super::dpdk_memory::{pool_mbufs, pool_mbufs_per_worker};
        assert_eq!(pool_mbufs_per_worker(1024, 2), 1024 + 128 + 256 + 2048);
        // Shrinking the receive ring cannot let a dead link elsewhere take the whole pool.
        assert!(pool_mbufs_per_worker(256, 3) > 3 * 1024);
        assert_eq!(pool_mbufs(1024, 2, 32), 32 * 3456);
    }

    /// The BF-3 gateway measured on 2026-10-18 (two ports, 32 workers, default rings).
    #[test]
    fn the_requirement_scales_with_ports_rings_and_workers() {
        use super::dpdk_memory::required_mib;
        let mib = required_mib([1024, 1024], 2, 32);
        assert!(mib > 2 * 1024 && mib <= 3 * 1024, "{mib} MiB");
        assert!(required_mib([1024], 1, 1) < required_mib([1024], 1, 2));
        assert!(required_mib([1024], 2, 2) < required_mib([1024, 1024], 2, 2));
        assert!(required_mib([256], 1, 2) < required_mib([1024], 1, 2));
    }

    #[test]
    fn hugepages_gib_is_optional_and_bounded() {
        use crate::{CmdArgs, Parser};
        let parse = |n: &str| CmdArgs::try_parse_from(["dataplane", "--hugepages-gib", n]);
        assert_eq!(
            CmdArgs::try_parse_from(["dataplane"])
                .unwrap()
                .hugepages_gib,
            None
        );
        assert_eq!(parse("3").unwrap().hugepages_gib, Some(3));
        assert!(parse("0").is_err());
        assert!(parse("257").is_err());
    }
}

#[cfg(test)]
mod interface_arg_mtu_test {
    use super::{CmdArgs, InterfaceArg, PortArg};
    use std::str::FromStr;

    #[test]
    fn an_interface_without_an_mtu_parses_as_before() {
        let arg = InterfaceArg::from_str("enp2s1np0=pci@0000:02:01.0").expect("should parse");
        assert_eq!(arg.interface.to_string(), "enp2s1np0");
        assert!(matches!(arg.port, Some(PortArg::PCI(_))));
        assert_eq!(arg.mtu, None, "absent means the driver's default, not 0");
    }

    #[test]
    fn an_mtu_suffix_is_parsed_and_the_address_survives() {
        let arg =
            InterfaceArg::from_str("enp2s1np0=pci@0000:02:01.0/mtu=9036").expect("should parse");
        assert_eq!(arg.interface.to_string(), "enp2s1np0");
        assert_eq!(arg.mtu, Some(9036));
        match arg.port {
            Some(PortArg::PCI(addr)) => assert_eq!(addr.to_string(), "0000:02:01.0"),
            other => panic!("the PCI address did not survive the split: {other:?}"),
        }
    }

    #[test]
    fn a_kernel_interface_takes_an_mtu() {
        let arg = InterfaceArg::from_str("eth0=kernel@eth0/mtu=1500").expect("should parse");
        assert_eq!(arg.mtu, Some(1500));
    }

    // Exercise clap too: direct FromStr calls cannot catch value-delimiter splitting.
    #[test]
    fn the_suffix_survives_clap_argument_splitting() {
        use clap::Parser;
        let args = CmdArgs::try_parse_from([
            "dataplane",
            "--driver",
            "dpdk",
            "--interface",
            "enp2s1np0=pci@0000:02:01.0/mtu=9036",
        ])
        .expect("the interface argument should parse through clap");
        let ifaces: Vec<_> = args.interfaces().collect();
        assert_eq!(ifaces.len(), 1, "clap split one interface into {ifaces:?}");
        assert_eq!(ifaces[0].mtu, Some(9036));

        // And the delimiter clap *does* claim still separates interfaces, as it always did.
        let args = CmdArgs::try_parse_from([
            "dataplane",
            "--driver",
            "dpdk",
            "--interface",
            "a=pci@0000:02:01.0/mtu=9036,b=pci@0000:02:02.0",
        ])
        .expect("a comma-separated list should still parse");
        let ifaces: Vec<_> = args.interfaces().collect();
        assert_eq!(ifaces.len(), 2, "the comma still separates interfaces");
        assert_eq!(ifaces[0].mtu, Some(9036));
        assert_eq!(ifaces[1].mtu, None);
    }

    #[test]
    fn a_bad_mtu_is_an_error() {
        assert!(InterfaceArg::from_str("a=pci@0000:02:01.0/mtu=").is_err());
        assert!(InterfaceArg::from_str("a=pci@0000:02:01.0/mtu=nine").is_err());
        assert!(
            InterfaceArg::from_str("a=pci@0000:02:01.0/mtu=67").is_err(),
            "below the IPv4 minimum of 68"
        );
        assert!(InterfaceArg::from_str("a=pci@0000:02:01.0/mtu=68").is_ok());
    }

    #[test]
    fn an_interface_without_rxd_parses_as_before() {
        let arg = InterfaceArg::from_str("enp2s1np0=pci@0000:02:01.0").expect("should parse");
        assert_eq!(arg.rx_descriptors, None);
    }

    #[test]
    fn an_rxd_suffix_is_parsed_and_the_address_survives() {
        let arg =
            InterfaceArg::from_str("enp2s1np0=pci@0000:02:01.0/rxd=8192").expect("should parse");
        assert_eq!(arg.rx_descriptors, Some(8192));
        assert_eq!(arg.interface.to_string(), "enp2s1np0");
        match arg.port {
            Some(PortArg::PCI(ref addr)) => assert_eq!(addr.to_string(), "0000:02:01.0"),
            other => panic!("expected the PCI address to survive the suffix, got {other:?}"),
        }
    }

    #[test]
    fn rxd_and_mtu_compose_in_either_order() {
        for spec in [
            "a=pci@0000:02:01.0/rxd=4096/mtu=9036",
            "a=pci@0000:02:01.0/mtu=9036/rxd=4096",
        ] {
            let arg = InterfaceArg::from_str(spec).unwrap_or_else(|e| panic!("{spec}: {e}"));
            assert_eq!(arg.rx_descriptors, Some(4096), "{spec}");
            assert_eq!(arg.mtu, Some(9036), "{spec}");
            match arg.port {
                Some(PortArg::PCI(ref addr)) => assert_eq!(addr.to_string(), "0000:02:01.0"),
                other => panic!("{spec}: address did not survive, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_bad_rxd_is_an_error() {
        assert!(InterfaceArg::from_str("a=pci@0000:02:01.0/rxd=").is_err());
        assert!(InterfaceArg::from_str("a=pci@0000:02:01.0/rxd=lots").is_err());
        assert!(
            InterfaceArg::from_str("a=pci@0000:02:01.0/rxd=63").is_err(),
            "a ring this shallow is a configuration mistake, not a tuning choice"
        );
        assert!(InterfaceArg::from_str("a=pci@0000:02:01.0/rxd=64").is_ok());
    }
}
