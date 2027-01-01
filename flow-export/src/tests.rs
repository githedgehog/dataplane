// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

#![allow(clippy::unwrap_used, clippy::panic)]

use std::net::Ipv4Addr;
use std::num::NonZeroU32;

use config::external::flowexport::{
    Exporter, SflowExporter, ValidatedFlowExport, ValidatedSampler,
};
use net::buffer::TestBuffer;
use net::headers::builder::HeaderStack;
use net::ipv4::UnicastIpv4Addr;
use net::packet::{DoneReason, Packet, SampleRatio, SampleTag, VpcDiscriminant};
use net::parse::DeParse;
use net::udp::UdpPort;
use pipeline::NetworkFunction;
use rand::SeedableRng;
use rand::rngs::SmallRng;
use sflow::HeaderProtocol;

use crate::plan::tests::{plan, sampler, vni};
use crate::{Backend, FlowExportWriter, Pending, Plan, SampleStage, WorkerSamples};

mod export_fuzz;

const VPC_1: u32 = 3000;
const VPC_2: u32 = 3001;
const VPC_3: u32 = 3002;

/// Build the bytes of [`packet`].  The frame has Ethernet, IPv4, and UDP headers followed by 200
/// bytes of payload.
fn frame() -> Vec<u8> {
    let headers = HeaderStack::new()
        .eth(|_| {})
        .ipv4(|ip| {
            ip.set_source(UnicastIpv4Addr::new(Ipv4Addr::new(10, 0, 0, 1)).unwrap());
            ip.set_destination(Ipv4Addr::new(10, 1, 0, 1));
        })
        .udp(|udp| {
            udp.set_source(UdpPort::try_from(1234).unwrap());
            udp.set_destination(UdpPort::try_from(53).unwrap());
        })
        .build_headers()
        .unwrap();
    let mut bytes = vec![0; usize::from(headers.size().get())];
    headers.deparse(&mut bytes).unwrap();
    bytes.extend_from_slice(&[0xAB; 200]);
    bytes
}

/// Build a UDP packet from `from` to `to` the way the overlay sees it.  The packet is already
/// decapsulated and we know its source and destination VPCs.
fn packet(from: u32, to: Option<u32>) -> Packet<TestBuffer> {
    let mut p = Packet::new(TestBuffer::from_raw_data(&frame())).unwrap();
    p.meta_mut().set_overlay(true);
    p.meta_mut().src_vpcd = Some(VpcDiscriminant::VNI(vni(from)));
    p.meta_mut().dst_vpcd = to.map(|to| VpcDiscriminant::VNI(vni(to)));
    p
}

/// Build [`packet`] the way the NIC sends it when it picked the packet for a sampler with `rate`
fn picked(from: u32, to: Option<u32>, rate: u32) -> Packet<TestBuffer> {
    let mut p = packet(from, to);
    p.meta_mut().nic_sample = Some(ratio(rate));
    p
}

fn ratio(rate: u32) -> SampleRatio {
    SampleRatio::for_rate(NonZeroU32::new(rate).unwrap())
}

struct Harness {
    stage: SampleStage,
    samples: WorkerSamples,
    status: crate::FlowExportStatus,
}

impl Harness {
    fn new(samplers: Vec<ValidatedSampler>) -> Self {
        let writer = FlowExportWriter::default();
        writer.store(plan(samplers, &[VPC_1, VPC_2, VPC_3]));
        Self::with_reader(writer.reader())
    }

    fn with_reader(reader: crate::FlowExportReader) -> Self {
        let shared = WorkerSamples::default();
        let status = crate::FlowExportStatus::default();
        let stage = SampleStage::with_rng(
            reader,
            shared.clone(),
            status.clone(),
            SmallRng::seed_from_u64(1),
        );
        Harness {
            stage,
            samples: shared,
            status,
        }
    }

    /// Run `burst` through the stage and take the samples of its packets
    fn run(&mut self, burst: &mut Vec<Packet<TestBuffer>>) -> Vec<Option<Pending>> {
        self.stage.process_burst(burst);
        burst
            .iter()
            .map(|p| self.samples.take(p.meta().sample?).map(|(_, s)| s))
            .collect()
    }
}

/// Check that we sample every packet at rate 1.  Each sample has the first bytes of the packet, a
/// length that includes the frame check sequence, and a pool of one packet.
#[test]
fn every_packet_is_sampled_at_rate_one() {
    let mut harness = Harness::new(vec![sampler(Some(VPC_1), None, Some(1))]);
    let mut burst = vec![packet(VPC_1, Some(VPC_2)), packet(VPC_1, Some(VPC_3))];
    let whole = frame();
    let samples = harness.run(&mut burst);
    for sample in samples {
        let sample = sample.unwrap();
        assert_eq!(sample.buffer.bytes(), &whole[..128]);
        assert_eq!(sample.protocol, HeaderProtocol::Ethernet);
        assert_eq!(sample.frame_length as usize, whole.len() + 4);
        assert_eq!(sample.stripped, 4);
        assert_eq!((sample.pool, sample.drops, sample.sampler), (1, 0, 0));
    }
}

/// Check that the first matching sampler decides.  A sampler with no rate keeps the packet from
/// the samplers after it.  A packet without a destination only matches samplers without `to`.
#[test]
fn the_first_match_decides() {
    let mut harness = Harness::new(vec![
        sampler(Some(VPC_1), Some(VPC_2), None),
        sampler(Some(VPC_1), Some(VPC_3), Some(1)),
        sampler(None, None, Some(1)),
    ]);
    let mut burst = vec![
        packet(VPC_1, Some(VPC_2)),
        packet(VPC_1, Some(VPC_3)),
        packet(VPC_1, None),
        packet(VPC_2, Some(VPC_1)),
        packet(4000, Some(VPC_1)),
    ];
    let sampled: Vec<Option<usize>> = harness
        .run(&mut burst)
        .into_iter()
        .map(|s| s.map(|s| s.sampler))
        .collect();
    assert_eq!(sampled, [None, Some(1), Some(2), Some(2), None]);
}

/// Check that we still sample a packet an earlier stage dropped (e.g., the ingress policy)
#[test]
fn dropped_packets_are_sampled() {
    let mut harness = Harness::new(vec![sampler(None, None, Some(1))]);
    let mut dropped = packet(VPC_1, None);
    dropped.done(DoneReason::IngressDropped);
    let mut burst = vec![dropped];
    assert!(harness.run(&mut burst)[0].is_some());
}

/// Check that we sample one packet in `rate` and that the sample pools add up to the packets we
/// counted.
#[test]
fn one_packet_in_the_rate_is_sampled() {
    const RATE: u32 = 10;
    const BURSTS: usize = 3_000;
    let mut harness = Harness::new(vec![sampler(None, None, Some(RATE))]);
    let (mut samples, mut pool) = (0u32, 0u32);
    for _ in 0..BURSTS {
        let mut burst: Vec<_> = (0..32).map(|_| packet(VPC_1, Some(VPC_2))).collect();
        for sample in harness.run(&mut burst).into_iter().flatten() {
            samples += 1;
            pool += sample.pool;
            assert_eq!(sample.drops, 0);
        }
    }
    let packets = u32::try_from(BURSTS * 32).unwrap();
    let expected = packets / RATE;
    assert!(
        samples.abs_diff(expected) < expected / 20,
        "{samples} samples of {packets} packets at rate {RATE}"
    );
    // The packets after the last sample are not in any pool yet
    assert!(pool <= packets && packets - pool < 2 * RATE);
}

/// Check that we sample every packet the NIC picked when it picks no more than the sampler wants.
/// The samples have the NIC's rate, and the packets are in the pool.
#[test]
fn packets_the_nic_picked_are_sampled() {
    for (rate, reported) in [
        (1, 256),
        (100, 256),
        (256, 256),
        (4096, 4096),
        (65536, 65536),
    ] {
        let mut harness = Harness::new(vec![sampler(None, None, Some(rate))]);
        let mut burst: Vec<_> = (0..32).map(|_| picked(VPC_1, None, rate)).collect();
        for sample in harness.run(&mut burst) {
            let sample = sample.unwrap();
            assert_eq!((sample.rate.get(), sample.pool), (reported, 1));
        }
    }
}

/// Check that we discard the packets the NIC picked beyond the sampler's rate.  The samples have
/// the sampler's rate, and the pools add up to all the packets that reached us.
#[test]
fn extra_packets_the_nic_picked_are_not_sampled() {
    // The NIC picks 1 in 512 for the first two and 1 in 65536 for the last
    for (rate, one_in) in [(1000, 512), (513, 512), (200_000, 65536)] {
        const BURSTS: u32 = 1_000;
        let mut harness = Harness::new(vec![sampler(None, None, Some(rate))]);
        let (mut samples, mut pool) = (0u32, 0u32);
        for _ in 0..BURSTS {
            let mut burst: Vec<_> = (0..32).map(|_| picked(VPC_1, None, rate)).collect();
            for sample in harness.run(&mut burst).into_iter().flatten() {
                assert_eq!(sample.rate.get(), rate);
                samples += 1;
                pool += sample.pool;
            }
        }
        let expected = BURSTS * 32 * one_in / rate;
        assert!(
            samples.abs_diff(expected) < expected / 20,
            "{samples} samples instead of {expected} at rate {rate}"
        );
        assert!(pool <= BURSTS * 32 && BURSTS * 32 - pool < 200);
    }
}

/// Check that the packets the NIC picked do not change when we sample the other packets
#[test]
fn picked_packets_do_not_use_up_the_skip_count() {
    let sampled = |with_picked: bool| -> Vec<usize> {
        // The NIC picks fewer packets than this sampler wants, so we draw no random numbers for
        // the packets it picked
        let mut harness = Harness::new(vec![sampler(None, None, Some(100))]);
        (0..2_000)
            .filter(|_| {
                let mut burst = vec![packet(VPC_1, None)];
                if with_picked {
                    burst.insert(0, picked(VPC_1, None, 100));
                }
                harness.run(&mut burst).last().unwrap().is_some()
            })
            .collect()
    };
    let alone = sampled(false);
    assert_ne!(alone, [] as [usize; 0]);
    assert_eq!(alone, sampled(true));
}

/// Check that a sampler with no rate does not sample packets the NIC picked for another sampler
#[test]
fn a_sampler_without_a_rate_ignores_the_nic() {
    let mut harness = Harness::new(vec![
        sampler(Some(VPC_1), Some(VPC_2), None),
        sampler(None, None, Some(1)),
    ]);
    let mut burst = vec![picked(VPC_1, Some(VPC_2), 1), picked(VPC_1, Some(VPC_3), 1)];
    let samples = harness.run(&mut burst);
    assert!(samples[0].is_none() && samples[1].is_some());
}

/// Check that we lose the samples that do not fit in the slots of a burst.  The next sample from
/// the same data source counts them in its drops and its pool.
#[test]
fn samples_without_room_are_lost_and_counted() {
    let mut harness = Harness::new(vec![sampler(None, None, Some(1))]);
    let mut burst: Vec<_> = (0..300).map(|_| packet(VPC_1, None)).collect();
    let samples = harness.run(&mut burst);
    assert_eq!(samples.iter().flatten().count(), 256);
    let mut next = vec![packet(VPC_1, None)];
    let sample = harness.run(&mut next).remove(0).unwrap();
    assert_eq!((sample.pool, sample.drops), (45, 44));
}

/// Check that we lose a sample if no stage finishes it in its burst.  A tag from an earlier burst
/// does not refer to any sample.
#[test]
fn samples_last_one_burst() {
    let mut harness = Harness::new(vec![sampler(None, None, Some(1))]);
    let mut burst = vec![packet(VPC_1, None)];
    harness.stage.process_burst(&mut burst);
    let stale: SampleTag = burst[0].meta().sample.unwrap();
    let mut next = vec![packet(VPC_1, None)];
    let sample = harness.run(&mut next).remove(0).unwrap();
    // The lost sample's packet stays in the pool
    assert_eq!((sample.pool, sample.drops), (2, 1));
    assert!(harness.samples.take(stale).is_none());
}

/// Check that a new plan keeps the packets and lost samples each VPC's data source counted since
/// its last sample, even if the data source has a different index in the new plan.  The VPC's next
/// sample reports these counts.
#[test]
fn a_new_plan_keeps_the_counts_of_its_vpcs() {
    let writer = FlowExportWriter::default();
    // We count VPC 1's packets but do not sample them at this rate.  We lose VPC 2's sample since
    // no stage finishes it.
    writer.store(plan(
        vec![
            sampler(Some(VPC_1), None, Some(1_000_000)),
            sampler(Some(VPC_2), None, Some(1)),
        ],
        &[VPC_1, VPC_2],
    ));
    let mut harness = Harness::with_reader(writer.reader());
    let mut burst: Vec<_> = (0..10).map(|_| packet(VPC_1, None)).collect();
    burst.push(packet(VPC_2, None));
    harness.stage.process_burst(&mut burst);
    assert!(burst[..10].iter().all(|p| p.meta().sample.is_none()));
    assert!(burst[10].meta().sample.is_some());
    // The new VPC sorts first.  This moves the data sources for `VPC_1` and `VPC_2` to new
    // indices, but they keep the same VNIs.
    writer.store(plan(
        vec![sampler(None, None, Some(1))],
        &[100, VPC_1, VPC_2],
    ));
    let mut next = vec![packet(VPC_1, None), packet(VPC_2, None)];
    let counts: Vec<_> = harness
        .run(&mut next)
        .into_iter()
        .map(|s| s.map(|s| (s.pool, s.drops)))
        .collect();
    assert_eq!(counts, [Some((11, 0)), Some((2, 1))]);
}

/// Check that a sample's pool and drops wrap the way sFlow counters do
#[test]
fn pools_and_drops_wrap() {
    let mut harness = Harness::new(vec![sampler(None, None, Some(1))]);
    harness.run(&mut vec![packet(VPC_1, None)]);
    {
        let mut kept = harness.samples.0.borrow_mut();
        kept.counted[0] = u64::from(u32::MAX) + 5;
        kept.lost[0] = u32::MAX;
        kept.lose_one(0);
        kept.lose_one(0);
    }
    let sample = harness
        .run(&mut vec![packet(VPC_1, None)])
        .remove(0)
        .unwrap();
    assert_eq!((sample.pool, sample.drops), (5, 1));
}

/// Runs packets through both stages the way a pipeline does.  Tests can drop packets in between
/// the two stages.
struct Pipeline {
    harness: Harness,
    report: crate::ReportStage,
    records: concurrency::sync::mpsc::Receiver<crate::Record>,
}

impl Pipeline {
    fn new(samplers: Vec<ValidatedSampler>, depth: usize) -> Self {
        Self::of(Harness::new(samplers), depth)
    }

    /// Create a pipeline that follows the plans of `writer`
    fn with_writer(writer: &FlowExportWriter, depth: usize) -> Self {
        Self::of(Harness::with_reader(writer.reader()), depth)
    }

    fn of(harness: Harness, depth: usize) -> Self {
        let (queue, records) = crate::queue(depth);
        let report = crate::ReportStage::new(harness.samples.clone(), queue);
        Pipeline {
            harness,
            report,
            records,
        }
    }

    /// Run `burst` through both stages with `between` in the middle and return the records
    fn run(
        &mut self,
        mut burst: Vec<Packet<TestBuffer>>,
        between: impl FnOnce(&mut Vec<Packet<TestBuffer>>),
    ) -> Vec<crate::Record> {
        self.harness.stage.process_burst(&mut burst);
        between(&mut burst);
        self.report.process_burst(&mut burst);
        assert!(burst.iter().all(|p| p.meta().sample.is_none()));
        self.records.try_iter().collect()
    }
}

/// Check that each sample says what happened to its packet.  We report a forwarded packet with
/// its destination VPC and a dropped packet with a discard reason.  We still report the
/// destination VPC of a dropped packet if we know it.
#[test]
fn samples_carry_their_fate() {
    use sflow::{DiscardReason, Interface};
    let mut pipeline = Pipeline::new(vec![sampler(None, None, Some(1))], 16);
    let burst = vec![
        packet(VPC_1, Some(VPC_2)),
        packet(VPC_1, Some(VPC_3)),
        packet(VPC_1, Some(VPC_2)),
        packet(VPC_1, None),
    ];
    let records = pipeline.run(burst, |burst| {
        burst[1].done(DoneReason::AclDropped);
        burst[2].done(DoneReason::RateLimited);
        burst[3].done(DoneReason::IngressDropped);
    });
    let fates: Vec<(Interface, Option<u32>)> = records
        .iter()
        .map(|r| (r.output, r.dst.map(net::vxlan::Vni::as_u32)))
        .collect();
    assert_eq!(
        fates,
        [
            (Interface::IfIndex(crate::if_index(vni(VPC_2))), Some(VPC_2)),
            (Interface::Discarded(DiscardReason::Acl), Some(VPC_3)),
            (Interface::Discarded(DiscardReason::RateLimit), Some(VPC_2)),
            (Interface::Discarded(DiscardReason::Acl), None),
        ]
    );
}

/// Check that we report a packet the gateway answered itself (e.g., a SYN the SYN proxy answered)
/// as going to the gateway.  Its sample still names the VPC the packet was addressed to.
#[test]
fn answered_packets_went_to_the_gateway() {
    use sflow::Interface;
    let mut pipeline = Pipeline::new(vec![sampler(None, None, Some(1))], 16);
    let records = pipeline.run(vec![packet(VPC_1, Some(VPC_2))], |burst| {
        let meta = burst[0].meta_mut();
        meta.dst_vpcd = meta.src_vpcd;
    });
    assert_eq!(
        (
            records[0].output,
            records[0].dst.map(net::vxlan::Vni::as_u32)
        ),
        (Interface::Internal, Some(VPC_2))
    );
}

/// Check that without `dstVpc` a sample only says whether we dropped its packet.  It does not say
/// where the packet went.
#[test]
fn the_destination_is_only_told_if_asked() {
    use sflow::Interface;
    let mut unannotated = sampler(None, None, Some(1));
    unannotated.annotate.clear();
    let mut pipeline = Pipeline::new(vec![unannotated], 16);
    let records = pipeline.run(vec![packet(VPC_1, Some(VPC_2))], |_| {});
    assert_eq!(
        (records[0].output, records[0].dst),
        (Interface::Unknown, None)
    );
}

/// Check that we lose a sample if the exporter has no room for it.  The next sample from the same
/// data source counts the lost sample's packet in its pool and the lost sample in its drops.
#[test]
fn samples_the_exporter_cannot_take_are_lost_and_counted() {
    let mut pipeline = Pipeline::new(vec![sampler(None, None, Some(1))], 1);
    let records = pipeline.run(vec![packet(VPC_1, None), packet(VPC_1, None)], |_| {});
    assert_eq!(records.len(), 1);
    let records = pipeline.run(vec![packet(VPC_1, None)], |_| {});
    assert_eq!((records[0].sample.pool, records[0].sample.drops), (2, 1));
}

/// A transport that records datagrams instead of sending them.  Sends to `failing` fail.
#[derive(Debug, Default)]
struct Recording {
    sent: Vec<(std::net::SocketAddr, Vec<u8>)>,
    failing: Option<std::net::SocketAddr>,
}

impl crate::Transport for Recording {
    fn send(&mut self, to: std::net::SocketAddr, datagram: &[u8]) -> std::io::Result<()> {
        if self.failing == Some(to) {
            return Err(std::io::Error::other("unreachable"));
        }
        self.sent.push((to, datagram.to_vec()));
        Ok(())
    }
}

fn collector(i: usize) -> std::net::SocketAddr {
    crate::plan::tests::COLLECTORS[i].parse().unwrap()
}

/// Build the datagram we expect the exporter to send for `samples`.  Each sample is of a forwarded
/// 202-byte UDP packet from VPC 1 to VPC 2, and each entry in `samples` gives the sample's sequence
/// number and its pool so far.
fn expected_datagram(sequence: u32, uptime_ms: u32, samples: &[(u32, u32)]) -> Vec<u8> {
    let samples: Vec<_> = samples.iter().map(|&(s, pool)| (s, pool, 1)).collect();
    expected_datagram_at_rates(sequence, uptime_ms, &samples)
}

/// Like [`expected_datagram`], but each entry in `samples` also gives the sample's rate
fn expected_datagram_at_rates(
    sequence: u32,
    uptime_ms: u32,
    samples: &[(u32, u32, u32)],
) -> Vec<u8> {
    use sflow::{
        DataSource, Datagram, DatagramHeader, FlowRecord, FlowSample, Interface, SampledHeader,
        SourceType,
    };
    let header = frame();
    let mut datagram = Datagram::new(
        &DatagramHeader {
            agent: "10.0.0.1".parse().unwrap(),
            sub_agent_id: 0,
            sequence,
            uptime_ms,
        },
        crate::Exporter::<Recording>::DATAGRAM_LIMIT,
    );
    let source = crate::if_index(vni(VPC_1));
    for &(sample_sequence, pool, sampling_rate) in samples {
        let records = [
            FlowRecord::SampledHeader(SampledHeader {
                protocol: HeaderProtocol::Ethernet,
                frame_length: u32::try_from(header.len()).unwrap() + 4,
                stripped: 4,
                header: &header[..128],
            }),
            FlowRecord::VniIngress(VPC_1),
            FlowRecord::VniEgress(VPC_2),
        ];
        datagram
            .push(&FlowSample {
                sequence: sample_sequence,
                source: DataSource {
                    kind: SourceType::IfIndex,
                    index: source,
                },
                sampling_rate,
                sample_pool: pool,
                drops: 0,
                input: Interface::IfIndex(source),
                output: Interface::IfIndex(crate::if_index(vni(VPC_2))),
                records: &records,
            })
            .unwrap();
    }
    datagram.bytes().to_vec()
}

/// Check that we export samples as flow samples from their source VPC's data source.  Each sample
/// has a sequence number and a pool summed across workers.  The exporter puts them in one datagram
/// per exporter and sends it to each of the exporter's collectors.
#[test]
fn samples_are_exported_to_every_collector() {
    use clock::Duration;
    let mut samplers = vec![sampler(Some(VPC_1), None, Some(1))];
    samplers[0].exporters = vec![0, 1];
    let mut pipeline = Pipeline::new(samplers, 16);
    let records = pipeline.run(
        vec![packet(VPC_1, Some(VPC_2)), packet(VPC_1, Some(VPC_2))],
        |_| {},
    );
    let started = clock::now();
    let mut exporter = crate::Exporter::new(Recording::default(), started);
    for record in &records {
        exporter.handle(record, started);
    }
    assert_eq!(exporter.transport().sent.len(), 0);
    exporter.flush(started + Duration::from_millis(1500));
    let expected = expected_datagram(1, 1500, &[(1, 1), (2, 2)]);
    let sent = &exporter.transport().sent;
    let to: Vec<_> = sent.iter().map(|(to, _)| *to).collect();
    assert_eq!(to, [collector(0), collector(1), collector(2)]);
    for (_, datagram) in sent {
        assert_eq!(datagram, &expected);
    }
    let counts = exporter.counts();
    assert_eq!((counts.samples, counts.datagrams), (4, 3));
}

/// Check that the pool holds each packet the NIC dropped once, along with the packets that reached
/// the workers, and that a sample of a packet the NIC picked has the NIC's rate
#[test]
fn packets_the_nic_dropped_are_in_the_pool() {
    let mut pipeline = Pipeline::new(vec![sampler(Some(VPC_1), None, Some(1))], 16);
    let burst = vec![
        packet(VPC_1, Some(VPC_2)),
        picked(VPC_1, Some(VPC_2), 1),
        packet(VPC_1, Some(VPC_2)),
    ];
    let records = pipeline.run(burst, |_| {});
    let status = &pipeline.harness.status;
    let dropped = |vpc, dropped| status.add_nic(vni(vpc), crate::NicCounts { dropped, picked: 1 });
    let now = clock::now();
    let mut exporter = crate::Exporter::new(Recording::default(), now);
    exporter.handle(&records[0], now);
    dropped(VPC_1, 200);
    exporter.add_nic_drops(&status.nic_dropped());
    // Nothing is new here
    exporter.add_nic_drops(&status.nic_dropped());
    // Two ports add to the same VPC, and no sampler samples the other VPC
    dropped(VPC_1, 50);
    dropped(VPC_1, 5);
    dropped(VPC_2, 7);
    exporter.add_nic_drops(&status.nic_dropped());
    exporter.handle(&records[1], now);
    exporter.handle(&records[2], now);
    exporter.flush(now);
    assert_eq!(
        exporter.transport().sent[0].1,
        expected_datagram_at_rates(1, 0, &[(1, 1, 1), (2, 257, 256), (3, 258, 1)])
    );
    let totals = status.totals().vpcs;
    let nic = |vpc| (totals[&vni(vpc)].nic_dropped, totals[&vni(vpc)].nic_picked);
    assert_eq!((nic(VPC_1), nic(VPC_2)), ((255, 3), (7, 1)));
}

/// Check that the pool wraps when the NIC drops more packets than fit in it
#[test]
fn the_pool_wraps_on_nic_drops() {
    let mut pipeline = Pipeline::new(vec![sampler(Some(VPC_1), None, Some(1))], 16);
    let burst = vec![packet(VPC_1, Some(VPC_2)), packet(VPC_1, Some(VPC_2))];
    let records = pipeline.run(burst, |_| {});
    let now = clock::now();
    let mut exporter = crate::Exporter::new(Recording::default(), now);
    exporter.handle(&records[0], now);
    exporter.add_nic_drops(&[(vni(VPC_1), u64::from(u32::MAX) + 10)].into());
    exporter.handle(&records[1], now);
    exporter.flush(now);
    assert_eq!(
        exporter.transport().sent[0].1,
        expected_datagram(1, 0, &[(1, 1), (2, 11)])
    );
}

/// Check that we send a datagram when it is full and start the next one with the next sequence
/// number.  We also send a datagram once its first sample has waited long enough, even if it is
/// not full.
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# the sFlow Agent must not wait for a buffer
//# to fill with samples before sending the sFlow Datagram.
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# The sFlow Agent
//# may at most delay a sample by 1 second before it is required to send
//# the datagram.
#[test]
fn datagrams_are_sent_when_full_or_due() {
    let mut pipeline = Pipeline::new(vec![sampler(Some(VPC_1), None, Some(1))], 64);
    let burst = (0..10).map(|_| packet(VPC_1, Some(VPC_2))).collect();
    let records = pipeline.run(burst, |_| {});
    let started = clock::now();
    let mut exporter = crate::Exporter::new(Recording::default(), started);
    for record in &records {
        exporter.handle(record, started);
    }
    // A sample takes 228 bytes, so six fit in 1400 bytes with the datagram's header.  The seventh
    // fills the first datagram, which we send to both of the exporter's collectors.
    let sent = &exporter.transport().sent;
    assert_eq!(sent.len(), 2);
    let six: Vec<_> = (1..=6).map(|n| (n, n)).collect();
    assert_eq!(sent[0].1, expected_datagram(1, 0, &six));
    exporter.flush_due(started + crate::Exporter::<Recording>::DUE_AFTER / 2);
    assert_eq!(exporter.transport().sent.len(), 2);
    exporter.flush_due(started + crate::Exporter::<Recording>::DUE_AFTER);
    let sent = &exporter.transport().sent;
    assert_eq!(sent.len(), 4);
    let four: Vec<_> = (7..=10).map(|n| (n, n)).collect();
    assert_eq!(sent[2].1, expected_datagram(2, 750, &four));
}

/// Check that storing a plan with the same settings does not create a new plan.  A new plan picks
/// up where the old one left off.  Its VPCs keep their sample sequence numbers and pools, and its
/// exporters keep their datagram sequence numbers.  We still export the samples taken under the
/// plan it replaced.
#[test]
fn a_new_plan_carries_on() {
    let samplers = || vec![sampler(None, None, Some(1))];
    let writer = FlowExportWriter::default();
    assert!(writer.store(plan(samplers(), &[VPC_1, VPC_2, VPC_3])));
    let mut pipeline = Pipeline::with_writer(&writer, 16);
    let burst = |n| (0..n).map(|_| packet(VPC_1, Some(VPC_2))).collect();
    let first = pipeline.run(burst(2), |_| {});
    assert!(!writer.store(plan(samplers(), &[VPC_1, VPC_2, VPC_3])));
    assert!(writer.store(plan(samplers(), &[100, VPC_1, VPC_2, VPC_3])));
    let second = pipeline.run(burst(1), |_| {});
    let started = clock::now();
    let mut exporter = crate::Exporter::new(Recording::default(), started);
    exporter.handle(&first[0], started);
    exporter.flush(started);
    // Send the new plan's sample first, then the late sample from the plan it replaced
    exporter.handle(&second[0], started);
    exporter.handle(&first[1], started);
    exporter.flush(started);
    let sent = &exporter.transport().sent;
    assert_eq!(sent.len(), 4);
    assert_eq!(sent[0].1, expected_datagram(1, 0, &[(1, 1)]));
    assert_eq!(sent[2].1, expected_datagram(2, 0, &[(2, 2), (3, 3)]));
    assert_eq!(exporter.counts().stale, 0);
}

/// Check that a worker only takes a reference to a plan when the plan is new
#[test]
fn workers_load_a_plan_once() {
    let writer = FlowExportWriter::default();
    let reader = writer.reader();
    let first = reader.load_new(None).unwrap();
    assert!(reader.load_new(Some(&first)).is_none());
    writer.store(plan(vec![sampler(None, None, Some(1))], &[VPC_1]));
    let second = reader.load_new(Some(&first)).unwrap();
    assert!(second.generation() > first.generation());
    assert!(reader.load_new(Some(&second)).is_none());
}

/// Check that we drop samples of a VPC the current plan no longer samples.  We count them as stale
/// once for each exporter they were going to.
#[test]
fn samples_of_vpcs_no_longer_sampled_are_stale() {
    let samplers = || {
        let mut both = sampler(None, None, Some(1));
        both.exporters = vec![0, 1];
        vec![both]
    };
    let writer = FlowExportWriter::default();
    writer.store(plan(samplers(), &[VPC_1, VPC_2, VPC_3]));
    let mut pipeline = Pipeline::with_writer(&writer, 16);
    let old = pipeline.run(vec![packet(VPC_1, Some(VPC_2))], |_| {});
    writer.store(plan(samplers(), &[VPC_2, VPC_3]));
    let new = pipeline.run(vec![packet(VPC_2, Some(VPC_3))], |_| {});
    let now = clock::now();
    let mut exporter = crate::Exporter::new(Recording::default(), now);
    exporter.handle(&new[0], now);
    exporter.handle(&old[0], now);
    let counts = exporter.counts();
    assert_eq!((counts.samples, counts.stale), (2, 2));
}

/// Check that changing an exporter's collectors does not start its datagram sequence over.  The
/// samples it already holds go to the collectors they were meant for.
#[test]
fn new_collectors_continue_the_sequence() {
    let to = |collectors: &[usize]| {
        let settings = Exporter::Sflow(SflowExporter {
            agent: "10.0.0.1".parse().unwrap(),
            sub_agent_id: 0,
            collectors: collectors.iter().map(|&c| collector(c)).collect(),
        });
        let export = ValidatedFlowExport {
            exporters: vec![("noc".into(), settings)],
            samplers: vec![sampler(None, None, Some(1))],
        };
        Plan::new(&export, [vni(VPC_1)], Backend::Reference).unwrap()
    };
    let writer = FlowExportWriter::default();
    writer.store(to(&[0]));
    let mut pipeline = Pipeline::with_writer(&writer, 16);
    let now = clock::now();
    let mut exporter = crate::Exporter::new(Recording::default(), now);
    let mut sample = |exporter: &mut crate::Exporter<Recording>| {
        let records = pipeline.run(vec![packet(VPC_1, Some(VPC_2))], |_| {});
        exporter.handle(&records[0], now);
    };
    sample(&mut exporter);
    exporter.flush(now);
    sample(&mut exporter);
    writer.store(to(&[0, 1]));
    sample(&mut exporter);
    exporter.flush(now);
    let expected = [
        (collector(0), expected_datagram(1, 0, &[(1, 1)])),
        (collector(0), expected_datagram(2, 0, &[(2, 2)])),
        (collector(0), expected_datagram(3, 0, &[(3, 3)])),
        (collector(1), expected_datagram(3, 0, &[(3, 3)])),
    ];
    assert_eq!(exporter.transport().sent, expected);
}

/// Check that the exporter follows a new plan even if no sample arrives, as when a new
/// configuration stops sampling.  It sends the samples it holds, and a VPC that is sampled again
/// later starts over.
#[test]
fn a_plan_that_samples_nothing_is_followed() {
    let sampling = || plan(vec![sampler(None, None, Some(1))], &[VPC_1]);
    let writer = FlowExportWriter::default();
    let (reader, status) = (writer.reader(), crate::FlowExportStatus::default());
    writer.store(sampling());
    let mut pipeline = Pipeline::with_writer(&writer, 16);
    let now = clock::now();
    let mut exporter = crate::Exporter::new(Recording::default(), now);
    let mut sample = |exporter: &mut crate::Exporter<Recording>| {
        let records = pipeline.run(vec![packet(VPC_1, Some(VPC_2))], |_| {});
        exporter.handle(&records[0], now);
    };
    sample(&mut exporter);
    writer.store(Plan::default());
    exporter.check(&reader, &status, now);
    // The exporter has two collectors
    let first = expected_datagram(1, 0, &[(1, 1)]);
    assert_eq!(exporter.transport().sent.len(), 2);
    assert_eq!(exporter.transport().sent[1].1, first);
    assert_eq!(status.totals().export.datagrams, 2);
    writer.store(sampling());
    exporter.check(&reader, &status, now);
    sample(&mut exporter);
    exporter.flush(now);
    assert_eq!(exporter.transport().sent.len(), 4);
    assert_eq!(exporter.transport().sent[3].1, first);
}

/// Check that one unreachable collector does not stop us from sending to the others
#[test]
fn send_errors_are_counted() {
    let mut pipeline = Pipeline::new(vec![sampler(None, None, Some(1))], 4);
    let records = pipeline.run(vec![packet(VPC_1, Some(VPC_2))], |_| {});
    let now = clock::now();
    let mut exporter = crate::Exporter::new(
        Recording {
            failing: Some(collector(0)),
            ..Recording::default()
        },
        now,
    );
    exporter.handle(&records[0], now);
    exporter.flush(now);
    let counts = exporter.counts();
    assert_eq!((counts.datagrams, counts.send_errors), (1, 1));
    assert_eq!(exporter.transport().sent[0].0, collector(1));
}

/// Run samples through a pipeline and exporter and return the plan and the counters.  The workers
/// count the packets their samplers looked at, the samples they picked, and the samples we lost
/// before the exporter's queue for each source VPC.  Here we lose a sample because the queue is
/// full.  The exporter counts what it did with the rest.
fn exported_totals() -> (crate::Plan, crate::FlowExportStatus) {
    let samplers = vec![sampler(Some(VPC_1), None, Some(1))];
    let mut pipeline = Pipeline::new(samplers.clone(), 1);
    let now = clock::now();
    let mut exporter = crate::Exporter::new(Recording::default(), now);
    let mut records = pipeline.run(
        vec![packet(VPC_1, Some(VPC_2)), packet(VPC_1, Some(VPC_2))],
        |_| {},
    );
    records.extend(pipeline.run(vec![packet(VPC_1, Some(VPC_2))], |_| {}));
    for record in &records {
        exporter.handle(record, now);
    }
    exporter.flush(now);
    let status = pipeline.harness.status.clone();
    let nic = crate::NicCounts {
        dropped: 700,
        picked: 2,
    };
    status.add_nic(vni(VPC_1), nic);
    status.publish(&exporter.counts());
    (plan(samplers, &[VPC_1, VPC_2, VPC_3]), status)
}

#[test]
fn workers_and_the_exporter_count() {
    let totals = exported_totals().1.totals();
    let vpcs: Vec<_> = totals.vpcs.into_iter().collect();
    assert_eq!(
        vpcs,
        [(
            vni(VPC_1),
            crate::VpcTotals {
                packets: 3,
                samples: 3,
                lost: 1,
                nic_dropped: 700,
                nic_picked: 2
            }
        )]
    );
    assert_eq!((totals.export.samples, totals.export.datagrams), (2, 2));
}

/// Check that we lose every sample when there is no exporter.  We still count the losses in the
/// totals that the metrics read.
#[test]
fn samples_are_counted_lost_without_an_exporter() {
    let mut pipeline = Pipeline::new(vec![sampler(None, None, Some(1))], 4);
    let (_, unread) = crate::queue(1);
    drop(std::mem::replace(&mut pipeline.records, unread));
    let records = pipeline.run(vec![packet(VPC_1, None), packet(VPC_2, None)], |_| {});
    assert!(records.is_empty());
    let lost: Vec<_> = pipeline
        .harness
        .status
        .totals()
        .vpcs
        .into_iter()
        .map(|(vni, t)| (vni.as_u32(), t.samples, t.lost))
        .collect();
    assert_eq!(lost, [(VPC_1, 1, 1), (VPC_2, 1, 1), (VPC_3, 0, 0)]);
}

/// Check that the metrics show the totals from the exporter's last publish
#[test]
fn metrics_show_the_totals() {
    let (_, status) = exported_totals();
    status.failed_lookup(5);
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let scrape = recorder.handle();
    let _recording = metrics::set_default_local_recorder(&recorder);
    // Publish twice to check that a second publish sets the totals instead of adding to them
    status.publish_metrics();
    status.publish_metrics();
    let rendered = scrape.render();
    for line in [
        "flow_export_packets_total{vni=\"3000\"} 3",
        "flow_export_samples_total{vni=\"3000\"} 3",
        "flow_export_lost_samples_total{vni=\"3000\"} 1",
        "flow_export_nic_dropped_packets_total{vni=\"3000\"} 700",
        "flow_export_nic_picked_packets_total{vni=\"3000\"} 2",
        "flow_export_failed_lookups_total 5",
        "flow_export_datagrams_total 2",
        "flow_export_send_errors_total 0",
        "flow_export_dropped_samples_total{reason=\"stale\"} 0",
    ] {
        assert!(
            rendered.lines().any(|l| l == line),
            "no {line} in:\n{rendered}"
        );
    }
}

/// Check that `show flow-export` shows the exporters, the samplers, and the totals
#[test]
fn the_cli_shows_plan_and_totals() {
    let (plan, status) = exported_totals();
    let shown = crate::status::View {
        plan: &plan,
        totals: &status.totals(),
    }
    .to_string();
    let expected = "\
exporter noc: sFlow, agent 10.0.0.1 sub-agent 0, to 192.0.2.1:6343 192.0.2.2:6343
exporter security: sFlow, agent 10.0.0.1 sub-agent 0, to [2001:db8::3]:6343
sampler 0: from VNI 3000 to any VPC, 1 in 1, 128 header bytes, with the destination VPC, to noc

source VNI          packets      samples         lost        NIC drops
      3000                3            3            1              700

exported 2 samples in 2 datagrams; 0 send errors; dropped 0 stale and 0 too large samples
";
    assert_eq!(shown, expected);
    status.failed_lookup(5);
    let shown = crate::status::View {
        plan: &plan,
        totals: &status.totals(),
    }
    .to_string();
    let failed = "5 packets not matched against the samplers because of an internal error";
    assert!(shown.lines().any(|l| l == failed), "{shown}");
    let nothing = crate::status::View {
        plan: &crate::Plan::default(),
        totals: &crate::Totals::default(),
    };
    assert_eq!(nothing.to_string(), "flow export samples nothing\n");
}
