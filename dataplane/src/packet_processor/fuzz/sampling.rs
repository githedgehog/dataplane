// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Tests of flow export in the pipeline.  The real sampling and report stages take and report the
//! samples, with the flow filter and the SYN proxy in the pipeline around them.

use std::collections::BTreeSet;
use std::net::SocketAddr;

use config::external::flowexport::{
    Attribute, Direction, Exporter, PacketRecord, SflowExporter, ValidatedFlowExport,
    ValidatedSampler,
};
use config::external::overlay::acl::{
    Acl, AclAction, AclPattern, AclProtoMatch, AclRule, AclScope,
};
use config::external::synproxy::SynProxyMode;
use flow_export::{Backend, Plan, if_index};
use lpm::prefix::PrefixPortsSet;
use net::packet::test_utils::{build_test_tcp_ipv4_packet, build_test_udp_ipv4_packet};
use sflow::{DiscardReason, Interface};

use super::*;

/// Create a sampler from `from` to `to` that samples one packet in `rate` and reports the
/// destination VPC
pub(super) fn sampler(from: Option<Vni>, to: Option<Vni>, rate: Option<u32>) -> ValidatedSampler {
    ValidatedSampler {
        index: 0,
        direction: Direction::Ingress,
        from,
        to,
        rate: rate.and_then(std::num::NonZeroU32::new),
        record: PacketRecord::default(),
        annotate: BTreeSet::from([Attribute::DstVpc]),
        exporters: vec![0],
    }
}

/// Create a plan with `samplers` for the VPCs in `vnis` that exports to a fixed collector
pub(super) fn plan(samplers: Vec<ValidatedSampler>, vnis: &[Vni]) -> Plan {
    let collector = "192.0.2.1:6343".parse().unwrap_or_else(|_| unreachable!());
    plan_to(samplers, vnis, collector)
}

/// Create a plan with `samplers` for the VPCs in `vnis` that exports to `collector`
fn plan_to(samplers: Vec<ValidatedSampler>, vnis: &[Vni], collector: SocketAddr) -> Plan {
    let exporter = Exporter::Sflow(SflowExporter {
        agent: "10.0.0.1".parse().unwrap_or_else(|_| unreachable!()),
        sub_agent_id: 0,
        collectors: vec![collector],
    });
    Plan::new(
        &ValidatedFlowExport {
            exporters: vec![("noc".into(), exporter)],
            samplers,
        },
        vnis.iter().copied(),
        Backend::Dpdk,
    )
    .unwrap_or_else(|e| unreachable!("{e}"))
}

fn vni_of(vpcd: VpcDiscriminant) -> Vni {
    let VpcDiscriminant::VNI(vni) = vpcd;
    vni
}

/// Sample every packet from the local VPC.  The first sampler takes the packets to the remote VPC
/// and the second sampler takes the rest.
fn sampling_local(fabric: &Fabric) {
    let (local, remote) = (vni_of(local()), vni_of(remote()));
    let stored = fabric.fleet().flow_export().store(plan(
        vec![
            sampler(Some(local), Some(remote), Some(1)),
            sampler(Some(local), None, Some(1)),
        ],
        &[local, remote],
    ));
    assert!(stored);
}

/// Check that only packets a peering admits have a destination VPC
///
/// The sampler for the destination VPC samples an admitted packet, and we report it as going out
/// the destination VPC's interface.  If no peering admits a packet, its source cannot reach the
/// destination and the packet has no destination VPC.  Only a sampler without a destination
/// matches it, and we report it as discarded by policy.
#[tokio::test]
#[dpdk::with_eal]
async fn only_admitted_packets_have_a_destination_vpc() {
    let expose = VpcExpose::empty().ip("1.1.0.0/16".parse::<Prefix>().unwrap().into());
    let mut fabric = Fabric::build(&[expose]).expect("a valid configuration");
    sampling_local(&fabric);
    let mut admitted = build_test_udp_ipv4_packet("1.1.0.1", "3.3.3.1", 1234, 80);
    let mut denied = build_test_udp_ipv4_packet("9.9.9.9", "3.3.3.1", 1234, 80);
    arrive(&mut admitted, local());
    arrive(&mut denied, local());
    let out = fabric.send_batch(vec![admitted, denied]);
    assert!(matches!(verdict(&out[0]), Verdict::Forwarded { .. }));
    assert_eq!(verdict(&out[1]), Verdict::Dropped(DoneReason::Filtered));

    let records = fabric.fleet().flow_records();
    let remote = vni_of(remote());
    let seen: Vec<_> = records
        .iter()
        .map(|r| (r.sample.sampler, r.sample.dst, r.output, r.dst))
        .collect();
    assert_eq!(
        seen,
        [
            (
                0,
                Some(remote),
                Interface::IfIndex(if_index(remote)),
                Some(remote)
            ),
            (1, None, Interface::Discarded(DiscardReason::Acl), None),
        ]
    );
}

/// Check the sample of a SYN the SYN proxy answers
///
/// The gateway sends the answer back to the source, so the sample reports the packet as going to
/// the gateway.  The sample still names the VPC the SYN was addressed to.
#[tokio::test]
#[dpdk::with_eal]
async fn a_syn_the_proxy_answers_went_to_the_gateway() {
    // Masquerade the expose so that its connections get flows.  The proxy needs those flows.
    let expose = VpcExpose::empty()
        .make_masquerade(None)
        .unwrap()
        .ip("1.1.0.0/16".parse::<Prefix>().unwrap().into())
        .as_range("2.2.0.0/16".parse::<Prefix>().unwrap().into())
        .unwrap();
    let mut fabric = Fabric::build(&[expose]).expect("a valid configuration");
    sampling_local(&fabric);
    fabric
        .fleet()
        .blueprint()
        .syn_proxy()
        .set_mode(SynProxyMode::On, "a test");
    let mut syn = build_test_tcp_ipv4_packet("1.1.0.1", "3.3.3.1", 1234, 80);
    arrive(&mut syn, local());
    let out = fabric.send(syn);
    assert_eq!(
        out.meta().dst_vpcd,
        Some(local()),
        "the proxy did not answer the SYN"
    );

    let records = fabric.fleet().flow_records();
    let remote = vni_of(remote());
    let seen: Vec<_> = records
        .iter()
        .map(|r| (r.sample.sampler, r.output, r.dst))
        .collect();
    assert_eq!(seen, [(0, Interface::Internal, Some(remote))]);
}

/// Check that the pipeline the gateway builds samples the packets the plan selects and that the
/// exporter sends those samples to the collector
///
/// We send one packet the gateway delivers, one the ACL drops, and one the flow filter drops.  The
/// NIC picked the one the ACL drops, so its sample has the NIC's rate.  We then check the samples a collector parses and the counts in `show flow-export` and the
/// metrics.
#[tokio::test]
#[dpdk::with_eal]
#[allow(clippy::too_many_lines)] // one walk from configuration to collector
async fn the_gateway_pipeline_exports_what_it_samples() {
    use super::super::WorkerContext;
    use clock::Duration;
    use net::buffer::TestBufferPool;

    // The ACL denies TCP from VPC-1 to VPC-2 and allows UDP
    let acl = Acl::new(
        AclAction::Allow,
        vec![AclRule {
            name: "no-tcp".to_owned(),
            from: "VPC-1".to_owned(),
            to: "VPC-2".to_owned(),
            action: AclAction::Deny,
            pattern: AclPattern {
                src: PrefixPortsSet::new(),
                dst: PrefixPortsSet::new(),
                src_any_ports: Vec::new(),
                dst_any_ports: Vec::new(),
                proto: AclProtoMatch::tcp(),
            },
            scope: AclScope::Packet,
            log: false,
        }],
    );
    let fabric =
        Fabric::routed(&super::routed::exposes(), Some(&acl)).expect("a valid configuration");
    let (local, remote) = (vni_of(local()), vni_of(remote()));

    let collector = std::net::UdpSocket::bind("127.0.0.1:0").expect("a collector socket");
    collector
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let to = collector.local_addr().expect("the collector's address");
    let stored = fabric.fleet().flow_export().store(plan_to(
        vec![sampler(Some(local), None, Some(1))],
        &[local, remote],
        to,
    ));
    assert!(stored);

    let blueprint = fabric.fleet().blueprint();
    let production = blueprint.production();
    let status = blueprint.flow_export_status().clone();
    let factory = production
        .ingredients
        .factory::<TestBuffer, TestBufferPool>();
    let mut worker = factory(WorkerContext::new(TestBufferPool));

    let tunnelled = super::routed::tunnelled;
    let mut picked = tunnelled(&build_test_tcp_ipv4_packet("1.1.0.1", "3.3.3.1", 1234, 80));
    picked.meta_mut().nic_sample = plan(vec![sampler(Some(local), None, Some(1))], &[local])
        .nic_ratios()
        .get(&local)
        .copied();
    let burst = vec![
        tunnelled(&build_test_udp_ipv4_packet("1.1.0.1", "3.3.3.1", 1234, 80)),
        picked,
        tunnelled(&build_test_udp_ipv4_packet("9.9.9.9", "3.3.3.1", 1234, 80)),
    ];
    let out: Vec<_> = worker.pipeline.process(burst.into_iter()).collect();
    let fates: Vec<_> = out.iter().map(Packet::get_done).collect();
    assert_eq!(
        fates,
        [
            Some(DoneReason::Delivered),
            Some(DoneReason::AclDropped),
            Some(DoneReason::Filtered)
        ]
    );

    // Start the exporter thread the same way the gateway does and feed it the worker's samples
    let (queue, records) = flow_export::queue(16);
    let plans = fabric.fleet().flow_export().reader();
    let exporter = flow_export::spawn(records, plans, status.clone()).expect("an exporter thread");
    for record in fabric.fleet().flow_records() {
        queue.send(record).expect("the exporter is running");
    }
    let mut datagram = [0u8; 2048];
    let len = collector.recv(&mut datagram).expect("a datagram in time");
    let parsed = sflow_parser::parse_datagram(&datagram[..len]).expect("a datagram that parses");
    drop(queue);
    exporter.join().expect("the exporter ends with its queue");
    let samples: Vec<_> = parsed
        .samples
        .iter()
        .map(|record| match &record.sample_data {
            sflow_parser::SampleData::FlowSampleExpanded(sample) => sample,
            other => panic!("not an expanded flow sample: {other:?}"),
        })
        .collect();

    let (ifindex, acl) = (0, 1);
    let seen: Vec<_> = samples
        .iter()
        .map(|s| {
            (
                s.sequence_number,
                (s.source_id.source_id_type, s.source_id.source_id_index),
                (s.sampling_rate, s.sample_pool),
                (s.input.format, s.input.value),
                (s.output.format, s.output.value),
            )
        })
        .collect();
    let at = |vni| (0, if_index(vni));
    assert_eq!(
        seen,
        [
            (1, at(local), (1, 1), at(local), (ifindex, if_index(remote))),
            (
                2,
                at(local),
                (256, 2),
                at(local),
                (acl, DiscardReason::Acl.code())
            ),
            (
                3,
                at(local),
                (1, 3),
                at(local),
                (acl, DiscardReason::Acl.code())
            ),
        ]
    );

    // Each sample holds the frame as it arrived from its VPC.  That is after decapsulation and
    // before NAT.
    for (sample, source) in samples.iter().zip(["1.1.0.1", "1.1.0.1", "9.9.9.9"]) {
        let sflow_parser::models::FlowData::SampledHeader(header) =
            &sample.flow_records[0].flow_data
        else {
            panic!("the first record is not the sampled header: {sample:?}");
        };
        let source: std::net::Ipv4Addr = source.parse().unwrap();
        assert_eq!(&header.header[14 + 12..14 + 16], &source.octets());
    }
    // Every packet reports its source VPC
    for sample in &samples {
        let ingress = sample.flow_records.iter().find_map(|r| match &r.flow_data {
            sflow_parser::models::FlowData::ExtendedVniIngress(i) => Some(i.vni),
            _ => None,
        });
        assert_eq!(ingress, Some(local.as_u32()));
    }
    // Only the packets a peering admitted report a destination VPC
    let egress: Vec<_> = samples
        .iter()
        .map(|s| {
            s.flow_records.iter().find_map(|r| match &r.flow_data {
                sflow_parser::models::FlowData::ExtendedVniEgress(e) => Some(e.vni),
                _ => None,
            })
        })
        .collect();
    let remote_vni = Some(remote.as_u32());
    assert_eq!(egress, [remote_vni, remote_vni, None]);

    status.add_nic(
        local,
        flow_export::NicCounts {
            dropped: 500,
            picked: 1,
        },
    );
    let cli = flow_export::FlowExportCli {
        plans: fabric.fleet().flow_export().reader(),
        status: status.clone(),
    };
    let shown = cli.provide();
    for line in [
        format!(
            "{:>10} {:>16} {:>12} {:>12} {:>16}",
            local.as_u32(),
            3,
            3,
            0,
            500
        ),
        "exported 3 samples in 1 datagrams; 0 send errors; dropped 0 stale and 0 too large \
         samples"
            .to_owned(),
    ] {
        assert!(shown.lines().any(|l| l == line), "no {line:?} in:\n{shown}");
    }

    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let scrape = recorder.handle();
    let _recording = metrics::set_default_local_recorder(&recorder);
    status.publish_metrics();
    let rendered = scrape.render();
    let vni = local.as_u32();
    for line in [
        format!("flow_export_packets_total{{vni=\"{vni}\"}} 3"),
        format!("flow_export_samples_total{{vni=\"{vni}\"}} 3"),
        format!("flow_export_lost_samples_total{{vni=\"{vni}\"}} 0"),
        format!("flow_export_nic_dropped_packets_total{{vni=\"{vni}\"}} 500"),
        format!("flow_export_nic_picked_packets_total{{vni=\"{vni}\"}} 1"),
        "flow_export_datagrams_total 1".to_owned(),
    ] {
        assert!(
            rendered.lines().any(|l| l == line),
            "no {line} in:\n{rendered}"
        );
    }
}

mod generated {
    use super::super::derive::{Probe, Vary, loads_for, probes_for, syns_for};
    use super::super::generated::Generated;
    use super::*;
    use bolero::ValueGenerator;
    use concurrency::process_global::atomic::{AtomicU64, Ordering};
    use config::external::overlay::ValidatedOverlay;
    use config::external::overlay::algebra::Draft;
    use config::external::overlay::algebra::{Op, Sequence};
    use net::headers::TryHeaders;
    use std::ops::Bound::Included;

    static SAMPLED: AtomicU64 = AtomicU64::new(0);
    static DISCARDED: AtomicU64 = AtomicU64::new(0);
    static FILTERED: AtomicU64 = AtomicU64::new(0);
    static ANSWERED: AtomicU64 = AtomicU64::new(0);
    static PAIRED: AtomicU64 = AtomicU64::new(0);

    /// A generated sampler.  The fields are the source VPC, the destination VPC, the rate, and
    /// whether it reports the destination VPC.  A VPC index one past the last VPC means any VPC,
    /// and a rate of 0 means no sampling.
    type DrawnSampler = (u8, u8, u8, bool);

    struct Planned;

    impl ValueGenerator for Planned {
        type Output = ((Vec<Op>, Vec<Vary>, Vec<Poll>), Vec<DrawnSampler>, u8, u8);

        fn generate<D: bolero::Driver>(&self, driver: &mut D) -> Option<Self::Output> {
            let generated = Generated.generate(driver)?;
            let samplers = (0..driver.gen_u8(Included(&1), Included(&4))?)
                .map(|_| {
                    Some((
                        driver.produce::<u8>()?,
                        driver.produce::<u8>()?,
                        driver.produce::<u8>()?,
                        driver.produce::<bool>()?,
                    ))
                })
                .collect::<Option<Vec<_>>>()?;
            Some((
                generated,
                samplers,
                driver.produce::<u8>()?,
                driver.produce::<u8>()?,
            ))
        }
    }

    #[test]
    fn the_generator_fits_the_input_budget() {
        super::super::assert_within_budget("sampling::Planned", &Planned);
    }

    fn samplers(drawn: &[DrawnSampler], vnis: &[Vni]) -> Vec<ValidatedSampler> {
        let vpc = |n: u8| vnis.get(usize::from(n) % (vnis.len() + 1)).copied();
        drawn
            .iter()
            .map(|&(from, to, rate, dst)| {
                let mut s = sampler(vpc(from), vpc(to), Some(u32::from(rate % 4)));
                if !dst {
                    s.annotate.clear();
                }
                s
            })
            .collect()
    }

    fn describe(packet: &Packet<TestBuffer>) -> String {
        format!("{:?} {:?}", verdict(packet), packet.headers())
    }

    /// Build packets the generated loads never send
    ///
    /// These are packets to addresses no peering exposes, which the flow filter denies, and TCP
    /// SYNs, which the SYN proxy answers when it is on.
    fn strays(
        validated: &ValidatedOverlay,
        draft: &Draft,
        vary: &[Vary],
    ) -> Vec<Packet<TestBuffer>> {
        let probes = probes_for(validated, vary, draft);
        let mut strays: Vec<_> = probes.iter().filter_map(Probe::packet).collect();
        strays.extend(syns_for(validated, vary));
        strays
    }

    /// Run `schedule` the same way `run_schedule` does, then send `strays`
    ///
    /// We call `replan` before poll `at`, or after the last poll if `at` is past the end.  Returns
    /// a description of every packet that came out of the pipeline.
    fn run(
        fabric: &mut Fabric,
        loads: &mut [Box<dyn Load>],
        schedule: &[Poll],
        at: usize,
        replan: impl FnOnce(&Fabric),
        strays: Vec<Packet<TestBuffer>>,
    ) -> Vec<String> {
        let mut replan = Some(replan);
        let mut transcript = Vec::new();
        for (nth, poll) in schedule.iter().enumerate() {
            if nth == at
                && let Some(replan) = replan.take()
            {
                replan(fabric);
            }
            let mut burst = Vec::new();
            let mut origin = Vec::new();
            for pick in poll {
                if loads.is_empty() {
                    break;
                }
                let which = usize::from(pick.load) % loads.len();
                for _ in 0..pick.take {
                    let Some(packet) = loads[which].next() else {
                        break;
                    };
                    burst.push(packet);
                    origin.push(which);
                }
            }
            if burst.is_empty() {
                continue;
            }
            for (answer, which) in fabric.worker().send_batch(burst).iter().zip(&origin) {
                transcript.push(describe(answer));
                loads[*which].observe(answer);
            }
        }
        if let Some(replan) = replan {
            replan(fabric);
        }
        if !strays.is_empty() {
            let answers = fabric.worker().send_batch(strays);
            transcript.extend(answers.iter().map(describe));
        }
        transcript
    }

    /// Return the output the report stage should have reported for packet `seen` with sample
    /// `record`
    fn expected_output(seen: &Sampled, record: &Record) -> Interface {
        let answered = seen.dst_vpcd.map(vni_of) != record.sample.dst;
        match seen.done {
            None | Some(DoneReason::Delivered) if answered => Interface::Internal,
            None | Some(DoneReason::Delivered) => record
                .dst
                .map_or(Interface::Unknown, |vni| Interface::IfIndex(if_index(vni))),
            Some(DoneReason::Local) => Interface::Internal,
            Some(DoneReason::AclDropped | DoneReason::Filtered | DoneReason::IngressDropped) => {
                Interface::Discarded(DiscardReason::Acl)
            }
            Some(DoneReason::RateLimited) => Interface::Discarded(DiscardReason::RateLimit),
            Some(DoneReason::RouteFailure | DoneReason::RouteDrop | DoneReason::Unroutable) => {
                Interface::Discarded(DiscardReason::Unreachable(0))
            }
            // We don't check the reason for the other drops, only that the sample says the packet
            // was dropped
            Some(_) => match record.output {
                discarded @ Interface::Discarded(_) => discarded,
                _ => Interface::Discarded(DiscardReason::Unknown),
            },
        }
    }

    /// Check the samples the fabric reported against what its pipeline did to the packets
    fn check_samples(fabric: &mut Fabric) {
        let records = fabric.fleet().flow_records();
        let seen = fabric.worker().sampled();
        let totals = fabric.fleet().blueprint().flow_export_status().totals();
        let samples: u64 = totals.vpcs.values().map(|t| t.samples).sum();
        let lost: u64 = totals.vpcs.values().map(|t| t.lost).sum();
        if !records.is_empty() {
            SAMPLED.fetch_add(1, Ordering::Relaxed);
        }

        // The workers must report every sample they take or count it as lost
        assert_eq!(samples, records.len() as u64 + lost, "samples went missing");

        // Every packet a sampler counted is in the pool of a reported sample or still waits for the
        // worker's next sample.  Every sample the worker lost is in the drops the same way.  The
        // plans in a run never stop sampling a VPC, which would drop its counts.
        let carried = fabric.worker().carried();
        for (vni, total) in &totals.vpcs {
            let of = || {
                records
                    .iter()
                    .filter(|r| r.plan.source_vni(r.sample.source) == Some(*vni))
            };
            let pools: u64 = of().map(|r| u64::from(r.sample.pool)).sum();
            let drops: u64 = of().map(|r| u64::from(r.sample.drops)).sum();
            let (counted, lost) = carried.get(vni).copied().unwrap_or_default();
            assert_eq!(
                (pools + counted, drops + u64::from(lost)),
                (total.packets, total.lost),
                "{vni}: the samples report {pools} packets and {drops} drops"
            );
        }

        for record in &records {
            let annotated = record.plan.samplers()[record.sample.sampler].dst_vpc;
            assert_eq!(record.dst, record.sample.dst.filter(|_| annotated));
            if matches!(record.output, Interface::Discarded(_)) {
                DISCARDED.fetch_add(1, Ordering::Relaxed);
            }
            if record.output == Interface::Internal {
                ANSWERED.fetch_add(1, Ordering::Relaxed);
            }
        }

        // If we lost no samples, the n-th reported sample belongs to the n-th packet that reached
        // the report stage with a sample.
        if lost > 0 {
            return;
        }
        assert_eq!(seen.len(), records.len());
        PAIRED.fetch_add(1, Ordering::Relaxed);
        for (seen, record) in seen.iter().zip(&records) {
            // A packet the flow filter denied belongs only to its source VPC
            if seen.done == Some(DoneReason::Filtered) {
                FILTERED.fetch_add(1, Ordering::Relaxed);
                assert_eq!(record.sample.dst, None, "a denied packet has a destination");
            }
            assert_eq!(
                record.output,
                expected_output(seen, record),
                "packet {} {seen:?}",
                seen.id
            );
        }
    }

    /// Check that flow export does not change what the pipeline does and accounts for every
    /// sample
    ///
    /// We either report each sample with what happened to its packet or count it as lost.  A
    /// sample has a destination VPC only if a peering admitted its packet.  Storing a new plan
    /// partway through, or the same plan again, must not change any of this.
    #[test]
    fn sampling_changes_nothing_and_accounts_for_every_sample() {
        static SAMPLE: super::super::Sample = super::super::Sample::new(128);
        let _eal = dpdk::test_support::start_eal();
        bolero::check!()
            .with_max_len(MAX_INPUT_LEN)
            .with_generator(Planned)
            .with_iterations(SAMPLE.cases())
            .for_each(|((ops, vary, schedule), drawn, proxy, replan)| {
                SAMPLE.draw();
                settled(|| {
                    let draft = Sequence::fold(ops);
                    let Ok(validated) = draft.overlay().and_then(|o| o.validate()) else {
                        return;
                    };
                    let vnis: Vec<Vni> = validated
                        .vpc_table()
                        .values()
                        .map(config::external::overlay::vpc::ValidatedVpc::vni)
                        .collect();
                    if vnis.is_empty() {
                        return;
                    }
                    let samplers = samplers(drawn, &vnis);
                    let mut plain = Fabric::routed_over_validated(&validated, topology(&vnis));
                    let mut sampling = Fabric::routed_over_validated(&validated, topology(&vnis));
                    // Turn the SYN proxy on most of the time since it is the only stage that
                    // answers packets addressed to another VPC.
                    if proxy % 4 != 0 {
                        for fabric in [&plain, &sampling] {
                            let control = fabric.fleet().blueprint().syn_proxy();
                            control.set_mode(SynProxyMode::On, "a test");
                        }
                    }
                    sampling
                        .fleet()
                        .flow_export()
                        .store(plan(samplers.clone(), &vnis));
                    let at = usize::from(*replan) % (schedule.len() + 1);
                    let quiet = run(
                        &mut plain,
                        &mut loads_for(&validated, vary),
                        schedule,
                        at,
                        |_| {},
                        strays(&validated, &draft, vary),
                    );
                    let watched = run(
                        &mut sampling,
                        &mut loads_for(&validated, vary),
                        schedule,
                        at,
                        |fabric| {
                            let writer = fabric.fleet().flow_export();
                            assert!(
                                !writer.store(plan(samplers.clone(), &vnis)),
                                "the same plan again is a new plan"
                            );
                            let mut more = samplers.clone();
                            more.push(sampler(None, None, Some(2)));
                            assert!(writer.store(plan(more, &vnis)));
                        },
                        strays(&validated, &draft, vary),
                    );
                    assert_eq!(quiet, watched, "flow export changed what the pipeline did");
                    check_samples(&mut sampling);
                });
            });
        eprintln!(
            "sampled={} discarded={} filtered={} answered={} paired={}",
            SAMPLED.load(Ordering::Relaxed),
            DISCARDED.load(Ordering::Relaxed),
            FILTERED.load(Ordering::Relaxed),
            ANSWERED.load(Ordering::Relaxed),
            PAIRED.load(Ordering::Relaxed),
        );
        SAMPLE.assert_covered(
            SAMPLED.load(Ordering::Relaxed) > 0,
            "no generated configuration's traffic was ever sampled",
        );
        SAMPLE.assert_covered(
            DISCARDED.load(Ordering::Relaxed) > 0,
            "no sampled packet was ever dropped, so no discard reason was ever reported",
        );
        SAMPLE.assert_covered(
            FILTERED.load(Ordering::Relaxed) > 0,
            "no sampled packet was ever denied by the flow filter",
        );
        // We do not assert coverage of ANSWERED.  The proxy only answers SYNs of connections that
        // get flows, and few generated configurations have those.
        // a_syn_the_proxy_answers_went_to_the_gateway covers this case instead.
        SAMPLE.assert_covered(
            PAIRED.load(Ordering::Relaxed) > 0,
            "samples were always lost, so no output was checked against its packet",
        );
    }
}
