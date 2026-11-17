// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! What the kernel driver reports about its interfaces.
//!
//! The kernel keeps the link state and counters of each interface; this reads them from sysfs,
//! and the speed, duplex and autonegotiation from ethtool netlink, so the driver can report its
//! ports the way the DPDK driver does. Reads go through the calling thread's namespace and sysfs,
//! so they must run on the driver's threads, which live in the datapath namespace.

use std::path::Path;
use std::time::{Duration, SystemTime};

use ethtool2::Duplex;
use lldp::Link;
use tracing::{debug, warn};

use super::kif::Kif;
use crate::drivers::status::{PortReport, RateMeter};

/// How long to wait for the kernel to answer an ethtool query, so that a stuck netlink socket
/// cannot hold the supervisor, which also watches the workers.
const ETHTOOL_TIMEOUT: Duration = Duration::from_millis(250);

/// How long to leave ethtool alone after a query timed out, so that a stuck netlink socket costs
/// the supervisor one timeout now and then, rather than one per port on each of its polls.
const ETHTOOL_BACKOFF: Duration = Duration::from_secs(30);

/// A port's counters, with its transmit drops, which have no field there.
type Counters = (stats::PortCounters, u64);

/// An ethtool netlink connection, on a runtime of its own, since the supervisor is not async.
struct Ethtool {
    runtime: tokio::runtime::Runtime,
    handle: ethtool2::Handle,
    /// Until when to leave ethtool alone, after a query timed out.
    quiet_until: Option<clock::Instant>,
}

impl Ethtool {
    /// Open a connection in the calling thread's namespace.
    fn open() -> Option<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .inspect_err(|e| {
                warn!("no runtime for ethtool netlink ({e}); no autonegotiation or duplex");
            })
            .ok()?;
        let (connection, handle) = runtime
            .block_on(async { ethtool2::new_connection() })
            .inspect_err(|e| warn!("no ethtool netlink socket ({e}); no autonegotiation or duplex"))
            .ok()?;
        // A current-thread runtime drives the connection whenever a query blocks on it.
        runtime.spawn(connection);
        Some(Self {
            runtime,
            handle,
            quiet_until: None,
        })
    }

    /// The link modes of `name`, or `None` if the kernel would not say, or not in time, or if a
    /// recent query timed out.
    fn link_modes(&mut self, name: &str) -> Option<ethtool2::LinkModes> {
        if self.quiet_until.is_some_and(|until| clock::now() < until) {
            return None;
        }
        // The timer must be made inside the runtime, which drives it.
        let query =
            async { tokio::time::timeout(ETHTOOL_TIMEOUT, self.handle.link_modes(name)).await };
        match self.runtime.block_on(query) {
            Ok(Ok(modes)) => Some(modes),
            Ok(Err(e)) => {
                debug!("no link modes for {name}: {e}");
                None
            }
            Err(_) => {
                warn!(
                    "ethtool netlink did not give the link modes of {name} within \
                     {ETHTOOL_TIMEOUT:?}; not asking again for {ETHTOOL_BACKOFF:?}"
                );
                self.quiet_until = Some(clock::saturating_add(clock::now(), ETHTOOL_BACKOFF));
                None
            }
        }
    }
}

/// One interface, and what is kept between readings to report on it.
struct KernelPort {
    kif: Kif,
    /// What does not change while the driver runs, read once.
    hardware: Option<String>,
    mac: String,
    /// The MTU at the driver's start, for when sysfs cannot give the current one.
    mtu: u16,
    /// `carrier_changes` at the first good reading, to count changes from the driver's start.
    baseline_changes: Option<u64>,
    /// `carrier_changes` at the last good reading, to notice a flap between readings.
    last_changes: Option<u64>,
    /// Whether the link was up at the last reading; `None` before the first.
    up: Option<bool>,
    last_change: Option<SystemTime>,
    /// The kernel's counters at the last good reading.
    last_counters: Option<Counters>,
    /// What the counters added up to since the first reading, and when that was: the kernel
    /// counts from the interface's creation, or its last reset, the report from the driver's
    /// start.
    total: Option<(Counters, SystemTime)>,
    rates: RateMeter,
}

/// The kernel driver's interfaces, to report on.
pub(super) struct KernelPorts {
    ports: Vec<KernelPort>,
    ethtool: Option<Ethtool>,
}

impl KernelPorts {
    /// Report on `interfaces`; call from a thread in their namespace.
    pub(super) fn new(interfaces: &[Kif]) -> Self {
        Self {
            ports: interfaces
                .iter()
                .map(|kif| KernelPort {
                    kif: kif.clone(),
                    hardware: kif.hardware(),
                    mac: kif.mac.map_or_default(|mac| mac.to_string()),
                    mtu: kif.mtu.and_then(|mtu| u16::try_from(mtu).ok()).unwrap_or(0),
                    baseline_changes: None,
                    last_changes: None,
                    up: None,
                    last_change: None,
                    last_counters: None,
                    total: None,
                    rates: RateMeter::default(),
                })
                .collect(),
            ethtool: Ethtool::open(),
        }
    }

    /// Read every interface.
    pub(super) fn report(&mut self) -> Vec<PortReport> {
        let mut reports = Vec::with_capacity(self.ports.len());
        for port in &mut self.ports {
            reports.push(port.report(self.ethtool.as_mut()));
        }
        reports
    }
}

impl KernelPort {
    fn report(&mut self, ethtool: Option<&mut Ethtool>) -> PortReport {
        let sysfs = self.kif.sysfs();
        let up = self.kif.link() == Link::Up;
        // A failed read tells nothing: keep the last good one, and the baseline for the first.
        let changes = read_u64(&sysfs.join("carrier_changes"));
        let flapped =
            matches!((changes, self.last_changes), (Some(now), Some(before)) if now != before);
        if self.up != Some(up) || flapped {
            self.last_change = Some(clock::system_now());
        }
        self.up = Some(up);
        if let Some(changes) = changes {
            self.baseline_changes.get_or_insert(changes);
            self.last_changes = Some(changes);
        }

        let counters =
            counters(&sysfs.join("statistics"), self.last_counters).map(|now| self.accumulate(now));
        // Before ethtool, which may take a while to answer.
        let read_at = clock::now();
        let modes = ethtool.and_then(|ethtool| ethtool.link_modes(&self.kif.name));
        PortReport {
            name: self.kif.name.clone(),
            hardware: self.hardware.clone(),
            mac: self.mac.clone(),
            mtu: read_u64(&sysfs.join("mtu"))
                .and_then(|mtu| u16::try_from(mtu).ok())
                .unwrap_or(self.mtu),
            link_up: up,
            speed_mbps: modes
                .as_ref()
                .and_then(|modes| modes.speed)
                .or_else(|| read_u64(&sysfs.join("speed")).and_then(|s| u32::try_from(s).ok())),
            autoneg: modes.as_ref().and_then(|modes| modes.autoneg),
            full_duplex: modes
                .as_ref()
                .and_then(|modes| modes.duplex)
                .and_then(|duplex| match duplex {
                    Duplex::Full => Some(true),
                    Duplex::Half => Some(false),
                    _ => None,
                }),
            link_changes: self
                .last_changes
                .zip(self.baseline_changes)
                .map_or(0, |(changes, baseline)| changes.saturating_sub(baseline)),
            last_change: self.last_change,
            counters: counters.map(|(counters, _)| counters),
            tx_discards: counters.map_or(0, |(_, tx_dropped)| tx_dropped),
            rates: counters.and_then(|(counters, _)| self.rates.update(counters, read_at)),
            counters_since: self.total.map(|(_, since)| since),
            ..PortReport::default()
        }
    }

    /// Add what the kernel counted since the last reading to the total, and return the total.
    fn accumulate(&mut self, now: Counters) -> Counters {
        let (total, _) = self
            .total
            .get_or_insert_with(|| (Counters::default(), clock::system_now()));
        if let Some(before) = self.last_counters.replace(now) {
            let (sum, reset) = advance(*total, before, now);
            if reset {
                debug!(
                    "counters of {} went down: reset by the kernel",
                    self.kif.name
                );
            }
            *total = sum;
        }
        *total
    }
}

/// `total` plus what each counter gained from `before` to `now`, and whether any of them went
/// down. One that went down was reset and counted from zero, so its gain is its value in `now`.
fn advance(total: Counters, before: Counters, now: Counters) -> (Counters, bool) {
    let mut reset = false;
    let mut step = |total: u64, before: u64, now: u64| {
        let gain = now.checked_sub(before).unwrap_or_else(|| {
            reset = true;
            now
        });
        total.saturating_add(gain)
    };
    let ((total, total_drops), (before, before_drops), (now, now_drops)) = (total, before, now);
    let sum = (
        stats::PortCounters {
            rx_packets: step(total.rx_packets, before.rx_packets, now.rx_packets),
            tx_packets: step(total.tx_packets, before.tx_packets, now.tx_packets),
            rx_bytes: step(total.rx_bytes, before.rx_bytes, now.rx_bytes),
            tx_bytes: step(total.tx_bytes, before.tx_bytes, now.tx_bytes),
            rx_missed: step(total.rx_missed, before.rx_missed, now.rx_missed),
            rx_errors: step(total.rx_errors, before.rx_errors, now.rx_errors),
            tx_errors: step(total.tx_errors, before.tx_errors, now.tx_errors),
            rx_no_mbuf: step(total.rx_no_mbuf, before.rx_no_mbuf, now.rx_no_mbuf),
        },
        step(total_drops, before_drops, now_drops),
    );
    (sum, reset)
}

/// An interface's counters from its sysfs `statistics` directory, and its transmit drops.
///
/// The kernel's receive drops (`rx_dropped`, `rx_missed_errors`) count as missed frames, the
/// closest of [`stats::PortCounters`]'s fields.
///
/// The packet and byte counters are required. The others keep their value in `last` if they
/// cannot be read, so that a failed read does not look like a reset, or zero without one; with
/// no `last`, they are required too, or the next good read would count from zero.
fn counters(statistics: &Path, last: Option<Counters>) -> Option<Counters> {
    let read = |name: &str| read_u64(&statistics.join(name));
    let last_counters = last.map(|(counters, _)| counters);
    let optional = |name: &str, last: fn(stats::PortCounters) -> u64| {
        read(name).or_else(|| last_counters.map(last))
    };
    let rx_missed = read("rx_dropped")
        .zip(read("rx_missed_errors"))
        .map(|(dropped, missed)| dropped.saturating_add(missed))
        .or_else(|| last_counters.map(|last| last.rx_missed));
    let counters = stats::PortCounters {
        rx_packets: read("rx_packets")?,
        tx_packets: read("tx_packets")?,
        rx_bytes: read("rx_bytes")?,
        tx_bytes: read("tx_bytes")?,
        rx_missed: rx_missed?,
        rx_errors: optional("rx_errors", |last| last.rx_errors)?,
        tx_errors: optional("tx_errors", |last| last.tx_errors)?,
        rx_no_mbuf: 0,
    };
    let tx_dropped = read("tx_dropped").or_else(|| last.map(|(_, drops)| drops))?;
    Some((counters, tx_dropped))
}

/// A sysfs file holding one unsigned number; `None` if it cannot be read or is negative, as
/// `speed` is while the link is down.
fn read_u64(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::{KernelPorts, Kif, advance, counters, read_u64};
    use net::interface::InterfaceIndex;
    use std::path::PathBuf;

    /// A fresh directory for one test.
    fn scratch(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kernel-report-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn counters_come_from_the_statistics_directory() {
        let dir = scratch("counters");
        for (name, value) in [
            ("rx_packets", "10"),
            ("tx_packets", "20"),
            ("rx_bytes", "1000"),
            ("tx_bytes", "2000"),
            ("rx_dropped", "3"),
            ("rx_missed_errors", "4"),
            ("rx_errors", "5"),
            ("tx_errors", "6"),
            ("tx_dropped", "7"),
        ] {
            std::fs::write(dir.join(name), format!("{value}\n")).unwrap();
        }
        let first = counters(&dir, None).unwrap();
        let (read, tx_dropped) = first;
        assert_eq!(read.rx_packets, 10);
        assert_eq!(read.tx_bytes, 2000);
        assert_eq!(read.rx_missed, 7);
        assert_eq!(read.tx_errors, 6);
        assert_eq!(tx_dropped, 7);
        // The optional counters keep their last value when they cannot be read.
        for name in ["rx_missed_errors", "tx_errors", "tx_dropped"] {
            std::fs::remove_file(dir.join(name)).unwrap();
        }
        assert_eq!(counters(&dir, Some(first)), Some(first));
        // Without them, they have nothing to count from.
        assert_eq!(counters(&dir, None), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The loopback interface exists wherever the tests run, and has counters and a carrier.
    #[test]
    fn the_loopback_is_reported() {
        if !std::path::Path::new("/sys/class/net/lo/statistics").exists() {
            return;
        }
        let lo = Kif {
            ifindex: InterfaceIndex::try_new(1).unwrap(),
            mac: None,
            mtu: Some(65536),
            name: "lo".to_string(),
        };
        let mut ports = KernelPorts::new(&[lo]);
        let first = ports.report();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].name, "lo");
        // The first reading is the baseline: the report counts from the driver's start.
        assert_eq!(first[0].counters, Some(stats::PortCounters::default()));
        assert_eq!(first[0].tx_discards, 0);
        assert!(first[0].counters_since.is_some());
        assert!(first[0].last_change.is_some());
        assert_eq!(first[0].link_changes, 0);
        // The loopback's MTU is usually 65536, too large for the report, so expect the fallback
        let mtu = read_u64(std::path::Path::new("/sys/class/net/lo/mtu"));
        assert_eq!(
            first[0].mtu,
            mtu.and_then(|mtu| u16::try_from(mtu).ok()).unwrap_or(0)
        );
        assert!(first[0].rates.is_none(), "no rates from a single reading");
        let second = ports.report();
        assert!(second[0].rates.is_some());
    }

    #[test]
    fn a_negative_or_missing_number_is_none() {
        let dir = scratch("missing");
        let speed = dir.join("speed");
        std::fs::write(&speed, "-1\n").unwrap();
        assert_eq!(read_u64(&speed), None);
        assert_eq!(read_u64(&dir.join("absent")), None);
        assert!(counters(&dir, None).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn counters_add_up_across_resets() {
        let reading = |rx_bytes, drops| {
            (
                stats::PortCounters {
                    rx_bytes,
                    tx_errors: 1,
                    ..stats::PortCounters::default()
                },
                drops,
            )
        };
        let (total, reset) = advance(reading(50, 1), reading(400, 2), reading(1000, 7));
        assert!(!reset);
        assert_eq!(total.0.rx_bytes, 650);
        assert_eq!(total.0.tx_errors, 1);
        assert_eq!(total.1, 6);
        // A counter below its last value was reset: it counted from zero since.
        let (total, reset) = advance(reading(50, 1), reading(1000, 7), reading(150, 9));
        assert!(reset);
        assert_eq!(total.0.rx_bytes, 200);
        assert_eq!(total.1, 3);
        let (total, reset) = advance(reading(50, 1), reading(1000, 7), reading(1100, 3));
        assert!(reset);
        assert_eq!(total.0.rx_bytes, 150);
        assert_eq!(total.1, 4);
    }
}
