// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Fuzz the exporter.  We generate plans, hand samples to the exporter late and out of order, let
//! time pass, make a collector fail now and then, and add and remove that collector.  We parse every datagram with `sflow-parser`
//! and check it against what went in.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use clock::{Duration, Instant};
use concurrency::sync::Arc;
use config::external::flowexport::{Exporter as Settings, SflowExporter, ValidatedFlowExport};

use super::{Pipeline, Recording, collector, packet, sampler};
use crate::{Backend, Exporter, FlowExportWriter, Plan, Record, if_index};

/// The names of the exporters a plan may have
const NAMES: [&str; 2] = ["noc", "security"];
/// The collector that fails while failures are on.  The first collector of each exporter never
/// fails.
const FAILING: usize = 1;
/// The VPCs in the configurations.  Each plan samples some of them.
const VPCS: [u32; 4] = [3000, 3001, 3002, 3003];

/// Return the indices in [`super::collector`] of exporter `exporter`'s collectors
fn collectors(exporter: usize) -> &'static [usize] {
    [&[0, 1][..], &[2][..]][exporter]
}

fn exporter_of(to: SocketAddr) -> usize {
    (0..NAMES.len())
        .find(|&e| collectors(e).iter().any(|&c| collector(c) == to))
        .unwrap()
}

/// Build the settings of exporter `exporter`, with only its first collector if `only_first`
fn settings(exporter: usize, only_first: bool) -> Settings {
    let collectors = collectors(exporter);
    let count = if only_first { 1 } else { collectors.len() };
    Settings::Sflow(SflowExporter {
        agent: "10.0.0.1".parse().unwrap(),
        sub_agent_id: u32::try_from(exporter).unwrap(),
        collectors: collectors[..count].iter().map(|&c| collector(c)).collect(),
    })
}

/// Build a plan with the VPCs in `vpcs` and the exporters in `exporters`, which are both bit
/// masks.  The third bit of `exporters` leaves out all but the first collector of each exporter.
/// The plan has one sampler that we draw from `drawn`, and we pick its header bytes from
/// `header`.
fn drawn_plan(vpcs: u8, exporters: u8, drawn: u8, header: u8) -> Plan {
    let vpc = |n: u8| VPCS[usize::from(n % 4)];
    let mut s = sampler(
        (drawn & 1 != 0).then(|| vpc(drawn >> 1)),
        (drawn & 8 != 0).then(|| vpc(drawn >> 4)),
        Some(u32::from(drawn >> 6) + 1),
    );
    s.record.header_bytes = 64 + u16::from(header % 193);
    let exporters: Vec<(String, Settings)> = (0..NAMES.len())
        .filter(|e| exporters & (1 << e) != 0)
        .map(|e| (NAMES[e].to_owned(), settings(e, exporters & 4 != 0)))
        .collect();
    s.exporters = (0..exporters.len()).collect();
    let vnis = (0..4)
        .filter(|i| vpcs & (1 << i) != 0)
        .map(|i| super::vni(VPCS[i]));
    Plan::new(
        &ValidatedFlowExport {
            exporters,
            samplers: vec![s],
        },
        vnis,
        Backend::Reference,
    )
    .unwrap()
}

/// A datagram stream or data source that may start over once because its exporter or VPC went
/// away in between.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Restart {
    Exporter(usize),
    Source(u32),
}

/// The exporter under test and what the test expects from it
struct Run {
    exporter: Exporter<Recording>,
    /// The plan the exporter follows
    current: Option<Arc<Plan>>,
    /// The points in the sent datagrams where a datagram stream or a data source may start over
    restarts: Vec<(usize, Restart)>,
    /// The samples we handed over, counted once per exporter of their sampler.  Each one must be in a datagram or counted as dropped.
    expected: u64,
}

impl Run {
    /// Note where numbers may start over if the exporter is about to switch to `plan`
    fn learn(&mut self, plan: &Arc<Plan>) {
        if self
            .current
            .as_ref()
            .is_none_or(|c| c.generation() < plan.generation())
        {
            let at = self.exporter.transport().sent.len();
            if let Some(previous) = self.current.as_ref() {
                for (e, name) in NAMES.iter().enumerate() {
                    let had = |p: &Plan| p.exporters().iter().any(|(n, _)| n == name);
                    if had(previous) && !had(plan) {
                        self.restarts.push((at, Restart::Exporter(e)));
                    }
                }
                for vpc in VPCS {
                    let vni = super::vni(vpc);
                    if previous.source_index(vni).is_some() && plan.source_index(vni).is_none() {
                        self.restarts.push((at, Restart::Source(if_index(vni))));
                    }
                }
            }
            self.current = Some(Arc::clone(plan));
        }
    }

    /// Have the exporter follow `plan` without a sample
    fn follow(&mut self, plan: &Arc<Plan>, now: Instant) {
        self.learn(plan);
        self.exporter.follow(plan, now);
    }

    fn handle(&mut self, record: &Record, now: Instant) {
        let plan = &record.plan;
        self.learn(plan);
        self.expected += plan.samplers()[record.sample.sampler].exporters.len() as u64;
        self.exporter.handle(record, now);
    }

    /// Decode every datagram we sent and check it.  Sequence numbers, pools, and drops must only
    /// grow unless their stream or data source went away in between.  Every sample must be in a
    /// datagram or counted.
    fn check(self) {
        // The restarts left for each collector's datagrams and for each data source in an
        // exporter's samples.
        let mut allowed: BTreeMap<(SocketAddr, Option<u32>), u32> = BTreeMap::new();
        let mut restarts = self.restarts.into_iter().peekable();
        let mut datagrams: BTreeMap<SocketAddr, (u32, u32)> = BTreeMap::new();
        let mut sources: BTreeMap<(usize, u32), (u32, u32, u32)> = BTreeMap::new();
        let mut in_datagrams = 0u64;
        for (i, (to, bytes)) in self.exporter.transport().sent.iter().enumerate() {
            while let Some((_, restart)) = restarts.next_if(|(at, _)| *at <= i) {
                let keys: Vec<(SocketAddr, Option<u32>)> = match restart {
                    Restart::Exporter(e) => collectors(e)
                        .iter()
                        .map(|&c| (collector(c), None))
                        .collect(),
                    Restart::Source(source) => (0..NAMES.len())
                        .map(|e| (collector(collectors(e)[0]), Some(source)))
                        .collect(),
                };
                for key in keys {
                    *allowed.entry(key).or_default() += 1;
                }
            }
            let mut restart = |key: (SocketAddr, Option<u32>)| {
                let left = allowed.entry(key).or_default();
                let can = *left > 0;
                *left = left.saturating_sub(1);
                can
            };
            let e = exporter_of(*to);
            let datagram = sflow_parser::parse_datagram(bytes).unwrap();
            let failing = *to == collector(FAILING);
            match datagrams.get(to) {
                Some(&(sequence, uptime)) => {
                    let next = if failing {
                        datagram.sequence_number > sequence
                    } else {
                        datagram.sequence_number == sequence + 1
                    };
                    assert!(
                        next || restart((*to, None)),
                        "datagram {} after {sequence} to {to}",
                        datagram.sequence_number
                    );
                    assert!(datagram.uptime >= uptime);
                }
                None => assert!(failing || datagram.sequence_number == 1),
            }
            datagrams.insert(*to, (datagram.sequence_number, datagram.uptime));
            if *to != collector(collectors(e)[0]) {
                continue;
            }
            for record in &datagram.samples {
                let sflow_parser::SampleData::FlowSampleExpanded(sample) = &record.sample_data
                else {
                    panic!("not an expanded flow sample: {record:?}");
                };
                in_datagrams += 1;
                let source = sample.source_id.source_id_index;
                assert_eq!((sample.input.format, sample.input.value), (0, source));
                let ingress = sample.flow_records.iter().find_map(|r| match &r.flow_data {
                    sflow_parser::models::FlowData::ExtendedVniIngress(i) => Some(i.vni),
                    _ => None,
                });
                assert_eq!(ingress.map(|v| if_index(super::vni(v))), Some(source));
                let counts = (sample.sequence_number, sample.sample_pool, sample.drops);
                if let Some(&(sequence, pool, drops)) = sources.get(&(e, source)) {
                    let grew = counts.0 > sequence && counts.1 >= pool && counts.2 >= drops;
                    assert!(
                        grew || restart((*to, Some(source))),
                        "data source {source} went from {:?} to {counts:?}",
                        (sequence, pool, drops)
                    );
                }
                sources.insert((e, source), counts);
            }
        }
        let counts = self.exporter.counts();
        assert_eq!(in_datagrams, counts.samples);
        assert_eq!(
            in_datagrams + counts.stale + counts.too_large,
            self.expected
        );
    }
}

#[test]
fn every_sample_is_exported_or_counted_and_numbers_only_grow() {
    bolero::check!()
        .with_type::<Vec<(u8, u8, u8, u8)>>()
        .for_each(|ops| {
            let writer = FlowExportWriter::default();
            writer.store(drawn_plan(0xF, 0x3, 0x40, 64));
            let plans = writer.reader();
            let mut pipeline = Pipeline::with_writer(&writer, 1024);
            let started = clock::now();
            let mut now = started;
            let mut run = Run {
                exporter: Exporter::new(Recording::default(), started),
                current: None,
                restarts: Vec::new(),
                expected: 0,
            };
            let mut pending: Vec<Record> = Vec::new();
            for &(kind, a, b, c) in ops.iter().take(64) {
                match kind % 6 {
                    0 => {
                        writer.store(drawn_plan(a, b, c, a ^ c));
                    }
                    1 => {
                        let from = VPCS[usize::from(a % 4)];
                        let to = (b % 5 < 4).then(|| VPCS[usize::from(b % 5)]);
                        let burst = (0..=c % 4).map(|_| packet(from, to)).collect();
                        pending.extend(pipeline.run(burst, |_| {}));
                    }
                    2 if !pending.is_empty() => {
                        let record = pending.remove(usize::from(a) % pending.len());
                        run.handle(&record, now);
                    }
                    3 => {
                        now += Duration::from_millis(u64::from(a) * 20);
                        run.exporter.flush_due(now);
                    }
                    4 => {
                        let failing = &mut run.exporter.transport_mut().failing;
                        *failing = failing.is_none().then(|| collector(FAILING));
                    }
                    5 => run.follow(&plans.load(), now),
                    _ => {}
                }
            }
            for record in std::mem::take(&mut pending) {
                run.handle(&record, now);
            }
            run.exporter.flush(now);
            run.check();
        });
}
