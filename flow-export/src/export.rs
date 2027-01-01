// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The exporter thread that turns the workers' samples into sFlow datagrams and sends them

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::thread::JoinHandle;

use clock::{Duration, Instant};
use concurrency::sync::mpsc::{Receiver, RecvTimeoutError};
use config::external::flowexport::{Exporter as ExporterSettings, SflowExporter};
use net::vxlan::Vni;
use sflow::{
    DataSource, Datagram, DatagramHeader, FlowRecord, FlowSample, Interface, PushError,
    SampledHeader, SourceType,
};
use tracing::{debug, info};

use crate::plan::{FlowExportReader, Plan, if_index};
use crate::report::Record;
use crate::status::FlowExportStatus;

/// Sends datagrams.  The gateway uses UDP sockets and the tests record the datagrams.
pub trait Transport {
    /// Send `datagram` to `to`
    ///
    /// # Errors
    ///
    /// Returns an error if sending the datagram fails.
    fn send(&mut self, to: SocketAddr, datagram: &[u8]) -> io::Result<()>;
}

/// Start the exporter thread.
///
/// The thread sends the samples from `records` over UDP, follows the plans of `plans`, and publishes
/// its counts to `status`.  It runs until all the workers are gone.
///
/// The thread opens its sockets in the network namespace of the thread that calls this, so call it
/// from a namespace that can reach the collectors.
///
/// # Errors
///
/// Returns an error if we cannot start the thread.
pub fn spawn(
    records: Receiver<Record>,
    plans: FlowExportReader,
    status: FlowExportStatus,
) -> io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("flow-export".into())
        .spawn(move || Exporter::new(Udp::default(), clock::now()).run(&records, &plans, &status))
}

/// UDP sockets, one per address family.  We bind each socket to any address and port on first
/// use.  The kernel then routes datagrams to the collectors like any other traffic from the host.
#[derive(Debug, Default)]
pub struct Udp {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
}

impl Transport for Udp {
    fn send(&mut self, to: SocketAddr, datagram: &[u8]) -> io::Result<()> {
        let socket = match to {
            SocketAddr::V4(_) => &mut self.v4,
            SocketAddr::V6(_) => &mut self.v6,
        };
        let socket = match socket {
            Some(socket) => socket,
            None => socket.insert(match to {
                SocketAddr::V4(_) => UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?,
                SocketAddr::V6(_) => UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))?,
            }),
        };
        socket.send_to(datagram, to).map(|_| ())
    }
}

/// Counts of what an exporter did, for metrics
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExportCounts {
    /// Samples we added to datagrams.  We count a sample once for each exporter it goes to.
    pub samples: u64,
    /// Datagrams we sent.  We count a datagram once for each collector.
    pub datagrams: u64,
    /// Datagrams we failed to send
    pub send_errors: u64,
    /// Samples we dropped because their VPC is no longer a data source or their exporter no
    /// longer exists.  We count these once for each exporter.
    pub stale: u64,
    /// Samples we dropped because they do not fit in any datagram
    pub too_large: u64,
}

/// The counts for a data source, kept from one sample to the next.  They wrap the same way the
/// sFlow counters do.
#[derive(Debug, Default, Clone, Copy)]
struct SourceCounts {
    sequence: u32,
    pool: u32,
    drops: u32,
}

/// One exporter in the plan, with its collectors and the datagram we are filling for it
#[derive(Debug)]
struct Output {
    name: String,
    collectors: Box<[SocketAddr]>,
    header: DatagramHeader,
    datagram: Datagram,
    /// When the datagram got its first sample
    opened: Option<Instant>,
}

/// See [`Exporter::DATAGRAM_LIMIT`]
const DATAGRAM_LIMIT: usize = 1400;

impl Output {
    fn new(name: &str, sflow: &SflowExporter, uptime_ms: u32) -> Self {
        let header = DatagramHeader {
            agent: sflow.agent,
            sub_agent_id: sflow.sub_agent_id,
            sequence: 0,
            uptime_ms,
        };
        Output {
            name: name.to_owned(),
            collectors: sflow.collectors.clone().into(),
            datagram: Datagram::new(&header, DATAGRAM_LIMIT),
            header,
            opened: None,
        }
    }

    /// Return true if this is the agent `sflow` describes.  Collectors tell datagram sequences
    /// apart by these two fields.
    fn is_agent(&self, sflow: &SflowExporter) -> bool {
        (self.header.agent, self.header.sub_agent_id) == (sflow.agent, sflow.sub_agent_id)
    }
}

/// Turns samples into sFlow datagrams and sends them
#[derive(Debug)]
pub struct Exporter<T> {
    transport: T,
    started: Instant,
    generation: Option<u64>,
    /// Counts by source VPC since a data source is a source VPC in every plan
    sources: BTreeMap<Vni, SourceCounts>,
    /// The packets the NIC dropped from each VPC that we already added to the sample pools
    nic_dropped: BTreeMap<Vni, u64>,
    outputs: Vec<Output>,
    counts: ExportCounts,
}

impl<T: Transport> Exporter<T> {
    /// The largest datagram we send.  This leaves room for the IP and UDP headers in a 1500-byte
    /// MTU.
    pub const DATAGRAM_LIMIT: usize = DATAGRAM_LIMIT;
    /// The longest a sample may wait in a datagram.  We send the datagram by then even if it is not
    /// full so that collectors see samples promptly.  The sFlow specification sets this limit.
    pub const MAX_DELAY: Duration = Duration::from_secs(1);
    /// How often we check for datagrams that are due
    const CHECK_INTERVAL: Duration = Duration::from_millis(250);
    /// The age of a datagram's first sample when the datagram is due.  A datagram may wait another
    /// check interval until we notice, so this is earlier than [`Self::MAX_DELAY`].
    pub const DUE_AFTER: Duration = Self::MAX_DELAY.saturating_sub(Self::CHECK_INTERVAL);

    /// Create an exporter that sends through `transport` with agents that started at `started`
    #[must_use]
    pub fn new(transport: T, started: Instant) -> Self {
        Exporter {
            transport,
            started,
            generation: None,
            sources: BTreeMap::new(),
            nic_dropped: BTreeMap::new(),
            outputs: Vec::new(),
            counts: ExportCounts::default(),
        }
    }

    /// Return the counts of what the exporter has done so far
    #[must_use]
    pub fn counts(&self) -> ExportCounts {
        self.counts
    }

    /// Return the transport so that tests can inspect it
    #[cfg(test)]
    pub(crate) fn transport(&self) -> &T {
        &self.transport
    }

    /// Return the transport so that tests can change it
    #[cfg(test)]
    pub(crate) fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Switch to `plan` if it is newer than the current plan.
    ///
    /// Data sources are VPCs.  A data source keeps its counts and sequence numbers across plans
    /// as long as the new plan still has it.  We identify exporters by name.  An exporter keeps
    /// its datagram sequence as long as its agent address and sub-agent ID do not change, even if
    /// its collectors do.  If an exporter goes away or changes, we first send whatever is in its
    /// datagram to the collectors it had.
    pub(crate) fn follow(&mut self, plan: &Plan, now: Instant) {
        if self
            .generation
            .is_some_and(|current| current >= plan.generation())
        {
            return;
        }
        info!(
            "flow export: following plan {}, with {} data sources and {} exporters",
            plan.generation(),
            plan.source_count(),
            plan.exporters().len()
        );
        self.generation = Some(plan.generation());
        let uptime_ms = self.uptime_ms(now);
        let mut previous = std::mem::take(&mut self.outputs);
        for (name, ExporterSettings::Sflow(sflow)) in plan.exporters() {
            let kept = previous
                .iter()
                .position(|o| &o.name == name && o.is_agent(sflow));
            let output = match kept {
                Some(index) => {
                    let mut kept = previous.swap_remove(index);
                    if *kept.collectors != *sflow.collectors {
                        Self::send_output(
                            &mut self.transport,
                            &mut self.counts,
                            &mut kept,
                            uptime_ms,
                        );
                        kept.collectors = sflow.collectors.clone().into();
                    }
                    kept
                }
                None => Output::new(name, sflow, uptime_ms),
            };
            self.outputs.push(output);
        }
        for mut gone in previous {
            Self::send_output(&mut self.transport, &mut self.counts, &mut gone, uptime_ms);
        }
        let sources = &mut self.sources;
        sources.retain(|vni, _| plan.source_index(*vni).is_some());
        for index in 0..plan.source_count() {
            if let Some(vni) = plan.source_vni(index) {
                sources.entry(vni).or_default();
            }
        }
    }

    /// Add the packets the NIC dropped since the last call to the sample pools of their source VPCs.
    /// `totals` holds the packets the NIC dropped from each VPC since the process started.
    ///
    /// The NIC could have picked any of these packets for a sample, so they belong in the pool as
    /// much as the packets that reached the workers.
    pub fn add_nic_drops(&mut self, totals: &BTreeMap<Vni, u64>) {
        for (&vni, &total) in totals {
            let added = self.nic_dropped.entry(vni).or_default();
            let new = total.saturating_sub(*added);
            *added = total.max(*added);
            if let Some(counts) = self.sources.get_mut(&vni) {
                // The pool wraps at 32 bits, so only the low bits matter
                #[allow(clippy::cast_possible_truncation)]
                let new = new as u32;
                counts.pool = counts.pool.wrapping_add(new);
            }
        }
    }

    fn uptime_ms(&self, now: Instant) -> u32 {
        // The sFlow uptime wraps every 49 days
        #[allow(clippy::cast_possible_truncation)]
        let wrapped = now.saturating_duration_since(self.started).as_millis() as u32;
        wrapped
    }

    /// Add `record` to the datagrams of its exporters and send any datagrams that fill up.
    ///
    /// The indices in the record refer to the plan in the record.  We still count records from a
    /// plan older than the current one as long as their VPC is still a data source.  We send them
    /// to the exporters with the same names.
    pub fn handle(&mut self, record: &Record, now: Instant) {
        let plan = &*record.plan;
        self.follow(plan, now);
        let sample = &record.sample;
        let (Some(vni), Some(sampler)) = (
            plan.source_vni(sample.source),
            plan.samplers().get(sample.sampler),
        ) else {
            return;
        };
        let Some(counts) = self.sources.get_mut(&vni) else {
            self.counts.stale += sampler.exporters.len() as u64;
            return;
        };
        counts.sequence = counts.sequence.wrapping_add(1);
        counts.pool = counts.pool.wrapping_add(sample.pool);
        counts.drops = counts.drops.wrapping_add(sample.drops);
        let counts = *counts;
        let mut records = [
            FlowRecord::SampledHeader(SampledHeader {
                protocol: sample.protocol,
                frame_length: sample.frame_length,
                stripped: sample.stripped,
                header: sample.buffer.bytes(),
            }),
            FlowRecord::VniIngress(vni.as_u32()),
            FlowRecord::VniEgress(0),
        ];
        let records = match record.dst {
            Some(dst) => {
                records[2] = FlowRecord::VniEgress(dst.as_u32());
                &records[..]
            }
            None => &records[..2],
        };
        let index = if_index(vni);
        let flow_sample = FlowSample {
            sequence: counts.sequence,
            source: DataSource {
                kind: SourceType::IfIndex,
                index,
            },
            sampling_rate: sample.rate.get(),
            sample_pool: counts.pool,
            drops: counts.drops,
            input: Interface::IfIndex(index),
            output: record.output,
            records,
        };
        for &exporter in &sampler.exporters {
            let name = plan.exporters().get(exporter).map(|(name, _)| name);
            match self.outputs.iter().position(|o| Some(&o.name) == name) {
                Some(output) => self.push(output, &flow_sample, now),
                None => self.counts.stale += 1,
            }
        }
    }

    fn push(&mut self, output: usize, sample: &FlowSample<'_>, now: Instant) {
        let Some(out) = self.outputs.get_mut(output) else {
            return;
        };
        match out.datagram.push(sample) {
            Ok(()) => {}
            Err(PushError::Full) => {
                self.send(output, now);
                let out = &mut self.outputs[output];
                if out.datagram.push(sample).is_err() {
                    self.counts.too_large += 1;
                    return;
                }
            }
            Err(PushError::TooLarge | PushError::Overflow) => {
                self.counts.too_large += 1;
                return;
            }
        }
        self.counts.samples += 1;
        self.outputs[output].opened.get_or_insert(now);
    }

    /// Send the datagram for `output` to its collectors and start the next datagram
    fn send(&mut self, output: usize, now: Instant) {
        let uptime_ms = self.uptime_ms(now);
        Self::send_output(
            &mut self.transport,
            &mut self.counts,
            &mut self.outputs[output],
            uptime_ms,
        );
    }

    fn send_output(transport: &mut T, counts: &mut ExportCounts, out: &mut Output, uptime_ms: u32) {
        if out.datagram.is_empty() {
            return;
        }
        out.header.sequence = out.header.sequence.wrapping_add(1);
        out.datagram.set_sequence(out.header.sequence);
        out.datagram.set_uptime(uptime_ms);
        for &collector in &out.collectors {
            match transport.send(collector, out.datagram.bytes()) {
                Ok(()) => counts.datagrams += 1,
                Err(e) => {
                    counts.send_errors += 1;
                    debug!("flow export: cannot send to {collector}: {e}");
                }
            }
        }
        out.datagram.restart(&out.header);
        out.opened = None;
    }

    //= https://sflow.org/sflow_version_5.txt#section-5
    //# the sFlow Agent must not wait for a buffer
    //# to fill with samples before sending the sFlow Datagram.
    //= https://sflow.org/sflow_version_5.txt#section-5
    //# The sFlow Agent
    //# may at most delay a sample by 1 second before it is required to send
    //# the datagram.
    /// Send every datagram whose first sample has waited [`Self::DUE_AFTER`]
    pub fn flush_due(&mut self, now: Instant) {
        for output in 0..self.outputs.len() {
            if self.outputs[output]
                .opened
                .is_some_and(|opened| now.saturating_duration_since(opened) >= Self::DUE_AFTER)
            {
                self.send(output, now);
            }
        }
    }

    /// Send every datagram that holds samples
    pub fn flush(&mut self, now: Instant) {
        for output in 0..self.outputs.len() {
            self.send(output, now);
        }
    }

    /// Do what the exporter does every [`Self::CHECK_INTERVAL`], whether or not samples arrive.
    ///
    /// Records carry their plan, but a plan that samples nothing never has any.  We follow the
    /// current plan here so that we also notice when sampling stops.
    pub(crate) fn check(
        &mut self,
        plans: &FlowExportReader,
        status: &FlowExportStatus,
        now: Instant,
    ) {
        self.follow(&plans.load(), now);
        self.flush_due(now);
        self.add_nic_drops(&status.nic_dropped());
        status.publish(&self.counts);
    }

    /// Export the samples from `records` until all the workers are gone.
    ///
    /// We also follow the plans of `plans` and publish the exporter's counts to `status`.
    pub fn run(
        mut self,
        records: &Receiver<Record>,
        plans: &FlowExportReader,
        status: &FlowExportStatus,
    ) {
        let mut checked = clock::now();
        loop {
            // Only wait until the next check is due.  A record that arrives just before then would
            // otherwise delay the check by another interval.
            let wait = Self::CHECK_INTERVAL.saturating_sub(clock::elapsed(checked));
            match records.recv_timeout(wait) {
                Ok(record) => self.handle(&record, clock::now()),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            let now = clock::now();
            if now.saturating_duration_since(checked) >= Self::CHECK_INTERVAL {
                self.check(plans, status, now);
                checked = now;
            }
        }
        self.flush(clock::now());
        status.publish(&self.counts);
    }
}
