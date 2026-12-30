// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Counters for what flow export did, for metrics and the CLI

use std::collections::BTreeMap;
use std::fmt::{self, Display, Formatter};

use common::cliprovider::CliDataProvider;
use concurrency::sync::atomic::{AtomicU64, Ordering};
use concurrency::sync::{Arc, Mutex};
use config::external::flowexport::Exporter;
use crossbeam_utils::CachePadded;
use net::vxlan::Vni;

use crate::export::ExportCounts;
use crate::plan::{FlowExportReader, Plan};

/// What flow export did with the packets from one source VPC since the process started
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct VpcTotals {
    /// Packets that a sampler with a rate looked at, whether we sampled them or not
    pub packets: u64,
    /// Packets the samplers picked for a sample
    pub samples: u64,
    /// Samples we lost before they reached the exporter's queue.  We lose a sample if there is no
    /// buffer to copy the packet into, no room in the worker or the queue, or no exporter to take
    /// it.
    pub lost: u64,
    /// Packets the NIC dropped, so the workers never saw them.  This only counts packets from VPCs
    /// that the NIC picks samples from.
    pub nic_dropped: u64,
    /// Packets the NIC would have dropped but sent to the workers because it picked them for a
    /// sample.  `packets` counts these too once they arrive.
    pub nic_picked: u64,
}

/// What flow export did since the process started.  The totals never go down, even when the
/// plan changes.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Totals {
    /// The totals for each source VPC, as the workers counted them
    pub vpcs: BTreeMap<Vni, VpcTotals>,
    /// Packets we could not look up in the plan's table, so no sampler counted them.  This is
    /// always 0 unless the gateway has a bug.
    pub failed_lookups: u64,
    /// What the exporter did with the samples
    pub export: ExportCounts,
}

/// One worker's counts for one source VPC.  Only that worker writes them so that workers sampling
/// the same VPC never contend on a counter.  We pad them to a cache line because the counts of
/// different workers would otherwise share lines.
#[derive(Debug, Default)]
pub(crate) struct WorkerCounts {
    packets: AtomicU64,
    samples: AtomicU64,
    lost: AtomicU64,
}

impl WorkerCounts {
    fn add(counter: &AtomicU64) {
        let n = counter.load(Ordering::Relaxed);
        counter.store(n + 1, Ordering::Relaxed);
    }

    /// Count a packet that a sampler with a rate looked at
    pub(crate) fn packet(&self) {
        Self::add(&self.packets);
    }

    /// Count a packet we picked for a sample
    pub(crate) fn sample(&self) {
        Self::add(&self.samples);
    }

    /// Count a sample we lost before it reached the exporter's queue
    pub(crate) fn lose(&self) {
        Self::add(&self.lost);
    }

    fn load(&self) -> VpcTotals {
        VpcTotals {
            packets: self.packets.load(Ordering::Relaxed),
            samples: self.samples.load(Ordering::Relaxed),
            lost: self.lost.load(Ordering::Relaxed),
            ..VpcTotals::default()
        }
    }
}

/// What a NIC did with the packets of one source VPC that it was about to drop
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NicCounts {
    /// Packets it dropped
    pub dropped: u64,
    /// Packets it picked for a sample and sent to the workers instead
    pub picked: u64,
}

#[derive(Debug, Default)]
struct Shared {
    /// Every worker's counts for each source VPC, in the order the workers asked for them
    workers: Mutex<BTreeMap<Vni, Vec<Arc<CachePadded<WorkerCounts>>>>>,
    /// Packets the workers could not look up in the plan's table
    failed_lookups: AtomicU64,
    /// What the NIC did with the packets it was about to drop, by source VPC.  Several ports add to
    /// these.
    nic: Mutex<BTreeMap<Vni, NicCounts>>,
    /// The exporter's counts from the last time it published them
    export: Mutex<ExportCounts>,
    /// Held while publishing so that concurrent scrapes publish one at a time
    publishing: Mutex<()>,
}

/// The counters for what flow export did.  This holds the workers' counts, which we can show
/// without an exporter, and the exporter's counts.
#[derive(Debug, Default, Clone)]
pub struct FlowExportStatus(Arc<Shared>);

impl FlowExportStatus {
    /// Create counts of `vni`'s packets and samples for one worker
    pub(crate) fn counts_for(&self, vni: Vni) -> Arc<CachePadded<WorkerCounts>> {
        let counts = Arc::new(CachePadded::<WorkerCounts>::default());
        self.0
            .workers
            .lock()
            .entry(vni)
            .or_default()
            .push(Arc::clone(&counts));
        counts
    }

    /// Count `packets` packets that a worker could not look up in the plan's table
    pub(crate) fn failed_lookup(&self, packets: usize) {
        self.0
            .failed_lookups
            .fetch_add(packets as u64, Ordering::Relaxed);
    }

    /// Add `new` to what the NIC did with the packets from `vni`
    pub fn add_nic(&self, vni: Vni, new: NicCounts) {
        let mut nic = self.0.nic.lock();
        let counts = nic.entry(vni).or_default();
        counts.dropped += new.dropped;
        counts.picked += new.picked;
    }

    /// Return the packets the NIC dropped from each source VPC since the process started
    pub(crate) fn nic_dropped(&self) -> BTreeMap<Vni, u64> {
        let nic = self.0.nic.lock();
        nic.iter().map(|(&vni, c)| (vni, c.dropped)).collect()
    }

    /// Return the totals the workers counted and the exporter last published
    #[must_use]
    pub fn totals(&self) -> Totals {
        let mut vpcs: BTreeMap<Vni, VpcTotals> = self
            .0
            .workers
            .lock()
            .iter()
            .map(|(vni, workers)| {
                let total =
                    workers
                        .iter()
                        .map(|w| w.load())
                        .fold(VpcTotals::default(), |sum, w| VpcTotals {
                            packets: sum.packets + w.packets,
                            samples: sum.samples + w.samples,
                            lost: sum.lost + w.lost,
                            ..sum
                        });
                (*vni, total)
            })
            .collect();
        for (vni, nic) in &*self.0.nic.lock() {
            let total = vpcs.entry(*vni).or_default();
            total.nic_dropped = nic.dropped;
            total.nic_picked = nic.picked;
        }
        Totals {
            vpcs,
            failed_lookups: self.0.failed_lookups.load(Ordering::Relaxed),
            export: *self.0.export.lock(),
        }
    }

    pub(crate) fn publish(&self, export: &ExportCounts) {
        *self.0.export.lock() = *export;
    }

    /// Publish the totals to the installed metrics recorder as absolute values.  The totals only
    /// grow and each scrape publishes what it read one at a time, so no scrape can set an older
    /// total after a newer one.
    pub fn publish_metrics(&self) {
        let _publishing = self.0.publishing.lock();
        let totals = self.totals();
        if totals.vpcs.is_empty() {
            return;
        }
        let by_vpc = [
            (
                "flow_export_packets_total",
                "Packets flow export's samplers considered, sampled or not, by source VNI",
                (|t: &VpcTotals| t.packets) as fn(&VpcTotals) -> u64,
            ),
            (
                "flow_export_samples_total",
                "Packets flow export selected for a sample, by source VNI",
                |t| t.samples,
            ),
            (
                "flow_export_lost_samples_total",
                "Flow export samples lost before the exporter's queue, by source VNI",
                |t| t.lost,
            ),
            (
                "flow_export_nic_dropped_packets_total",
                "Packets the NIC dropped from VPCs whose drops flow export samples, by source VNI",
                |t| t.nic_dropped,
            ),
            (
                "flow_export_nic_picked_packets_total",
                "Packets the NIC sent to software for a sample instead of dropping, by source VNI",
                |t| t.nic_picked,
            ),
        ];
        for (name, description, total) in by_vpc {
            metrics::describe_counter!(name, metrics::Unit::Count, description);
            for (vni, vpc) in &totals.vpcs {
                metrics::counter!(name, "vni" => vni.as_u32().to_string()).absolute(total(vpc));
            }
        }
        metrics::describe_counter!(
            "flow_export_failed_lookups_total",
            metrics::Unit::Count,
            "Packets flow export could not match against its samplers because of an internal error"
        );
        metrics::counter!("flow_export_failed_lookups_total").absolute(totals.failed_lookups);
        let export = totals.export;
        metrics::describe_counter!(
            "flow_export_datagrams_total",
            metrics::Unit::Count,
            "Flow export datagrams sent, once per collector"
        );
        metrics::counter!("flow_export_datagrams_total").absolute(export.datagrams);
        metrics::describe_counter!(
            "flow_export_send_errors_total",
            metrics::Unit::Count,
            "Flow export datagrams that could not be sent"
        );
        metrics::counter!("flow_export_send_errors_total").absolute(export.send_errors);
        metrics::describe_counter!(
            "flow_export_dropped_samples_total",
            metrics::Unit::Count,
            "Samples the flow exporter dropped: of a VPC or exporter no longer configured, or too large"
        );
        metrics::counter!("flow_export_dropped_samples_total", "reason" => "stale")
            .absolute(export.stale);
        metrics::counter!("flow_export_dropped_samples_total", "reason" => "too_large")
            .absolute(export.too_large);
    }
}

/// The data for `show flow-export`.  It shows what flow export samples, where it sends the
/// samples, and what it did.
#[derive(Debug, Clone)]
pub struct FlowExportCli {
    /// The plan the workers follow
    pub plans: FlowExportReader,
    /// The counters for what flow export did
    pub status: FlowExportStatus,
}

impl CliDataProvider for FlowExportCli {
    fn provide(&self) -> String {
        View {
            plan: &self.plans.load(),
            totals: &self.status.totals(),
        }
        .to_string()
    }
}

/// A plan and the totals, formatted for `show flow-export`
pub(crate) struct View<'a> {
    pub(crate) plan: &'a Plan,
    pub(crate) totals: &'a Totals,
}

impl Display for View<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Self { plan, totals } = self;
        if plan.is_inert() {
            writeln!(f, "flow export samples nothing")?;
        }
        for (name, Exporter::Sflow(sflow)) in plan.exporters() {
            write!(
                f,
                "exporter {name}: sFlow, agent {} sub-agent {}, to",
                sflow.agent, sflow.sub_agent_id
            )?;
            for collector in &sflow.collectors {
                write!(f, " {collector}")?;
            }
            writeln!(f)?;
        }
        let vpc = |vni: Option<Vni>| vni.map_or_else(|| "any VPC".into(), |v| format!("VNI {v}"));
        for (index, sampler) in plan.samplers().iter().enumerate() {
            write!(
                f,
                "sampler {index}: from {} to {}, ",
                vpc(sampler.from),
                vpc(sampler.to)
            )?;
            let Some(rate) = sampler.rate else {
                writeln!(f, "not sampled")?;
                continue;
            };
            write!(f, "1 in {rate}, {} header bytes", sampler.header_bytes)?;
            if sampler.dst_vpc {
                write!(f, ", with the destination VPC")?;
            }
            write!(f, ", to")?;
            for &exporter in &sampler.exporters {
                let name = plan.exporters().get(exporter).map_or("?", |(n, _)| n);
                write!(f, " {name}")?;
            }
            writeln!(f)?;
        }
        if !totals.vpcs.is_empty() {
            writeln!(f)?;
            writeln!(
                f,
                "{:>10} {:>16} {:>12} {:>12} {:>16}",
                "source VNI", "packets", "samples", "lost", "NIC drops"
            )?;
            for (vni, t) in &totals.vpcs {
                writeln!(
                    f,
                    "{:>10} {:>16} {:>12} {:>12} {:>16}",
                    vni.as_u32(),
                    t.packets,
                    t.samples,
                    t.lost,
                    t.nic_dropped
                )?;
            }
        }
        if totals.failed_lookups > 0 {
            writeln!(f)?;
            writeln!(
                f,
                "{} packets not matched against the samplers because of an internal error",
                totals.failed_lookups
            )?;
        }
        let e = totals.export;
        if e != ExportCounts::default() {
            writeln!(f)?;
            writeln!(
                f,
                "exported {} samples in {} datagrams; {} send errors; dropped {} stale and {} too large samples",
                e.samples, e.datagrams, e.send_errors, e.stale, e.too_large
            )?;
        }
        Ok(())
    }
}
