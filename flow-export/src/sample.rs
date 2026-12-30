// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The pipeline stage that samples packets as they arrive from their VPC

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use capture::BufferPool;
use concurrency::sync::Arc;
use config::external::flowexport::PacketRecord;
use crossbeam_utils::CachePadded;
use net::buffer::PacketBufferMut;
use net::headers::{Net, TryEth, TryIp};
use net::packet::{Packet, SampleRatio, VpcDiscriminant};
use net::vxlan::Vni;
use pipeline::NetworkFunction;
use rand::rngs::SmallRng;
use rand::{RngExt, SeedableRng};
use sflow::HeaderProtocol;
use tracing::error;

use crate::plan::{FlowExportReader, Match, Plan, SampleKey};
use crate::samples::{Pending, Samples, WorkerSamples};
use crate::status::{FlowExportStatus, WorkerCounts};

/// The length in bytes of an Ethernet frame check sequence.  sFlow counts it in a frame's length.
const FCS: u32 = 4;

/// Samples packets as they arrive from their VPC.  This stage runs after decapsulation and before
/// NAT, once we know the destination VPC.
///
/// Every packet goes through this stage, including packets an earlier stage already dropped.  We
/// count a packet the ingress policy dropped since its source VPC still sent it.  We match each
/// packet against the samplers in order, and the first match sets its sampling rate.  Each sampler
/// skips a random number of packets between samples, picked uniformly from 1 to twice its rate
/// minus one.  This way we sample one packet in `rate` on average, and no traffic pattern can stay
/// in step with the sampler.
///
/// When the NIC drops packets for us, it picks a random few of them and sends them here instead
/// (see [`SampleRatio`]).  Those packets already had their one chance to be sampled, so they do not
/// use up the skip count.  We only discard the ones the NIC picked beyond the sampler's rate.
///
/// A sample keeps the first bytes of the packet and waits in [`WorkerSamples`] until the end of the
/// pipeline, where we know what happened to the packet.
pub struct SampleStage {
    reader: FlowExportReader,
    samples: WorkerSamples,
    current: Option<Arc<Plan>>,
    /// Packets left to skip for each rule of the plan's table
    skips: Vec<u64>,
    buffers: BufferPool,
    rng: SmallRng,
    status: FlowExportStatus,
    /// This worker's counts for each source VPC it has sampled under any plan
    vpc_counts: BTreeMap<Vni, Arc<CachePadded<WorkerCounts>>>,
    /// Whether a lookup failed under the current plan.  We only log the first failure since every
    /// burst after it probably fails too.
    lookup_failed: bool,
    /// The keys of the packets in the current burst that we look up, and their positions in the
    /// burst.  We keep these between bursts so that we don't allocate them for each burst.
    keys: Vec<SampleKey>,
    positions: Vec<usize>,
}

impl SampleStage {
    /// Buffers per worker.  These hold the samples of the current burst and the samples on their
    /// way to the collectors.
    pub const BUFFERS: usize = 4096;

    /// Create a stage that follows the plans of `reader`.  It keeps its samples in `samples` and
    /// counts what it samples in `status`.
    #[must_use]
    pub fn new(reader: FlowExportReader, samples: WorkerSamples, status: FlowExportStatus) -> Self {
        Self::with_rng(
            reader,
            samples,
            status,
            SmallRng::from_rng(&mut rand::rng()),
        )
    }

    pub(crate) fn with_rng(
        reader: FlowExportReader,
        samples: WorkerSamples,
        status: FlowExportStatus,
        rng: SmallRng,
    ) -> Self {
        let snaplen = NonZeroU32::new(u32::from(*PacketRecord::HEADER_BYTES.end()));
        SampleStage {
            reader,
            samples,
            current: None,
            skips: Vec::new(),
            buffers: BufferPool::new(Self::BUFFERS, snaplen),
            rng,
            status,
            vpc_counts: BTreeMap::new(),
            lookup_failed: false,
            keys: Vec::new(),
            positions: Vec::new(),
        }
    }

    /// Pick the number of packets to skip before the next sample.  We pick uniformly from 1 to
    /// `2 * rate - 1` so that we skip `rate` packets on average.
    fn skip(rng: &mut SmallRng, rate: NonZeroU32) -> u64 {
        rng.random_range(1..=2 * u64::from(rate.get()) - 1)
    }

    /// Decide whether to sample a packet that the NIC picked with `ratio` for a sampler that wants
    /// one packet in `rate`.  Returns the rate of the sample, or `None` to not sample the packet.
    ///
    /// The NIC usually picks more packets than the sampler wants.  We then keep `ratio` out of
    /// `rate` of them, which leaves one packet in `rate`.  If the NIC picks fewer, we keep them all
    /// and the sample has the NIC's rate.
    fn keep(rng: &mut SmallRng, ratio: SampleRatio, rate: NonZeroU32) -> Option<NonZeroU32> {
        let one_in = ratio.one_in();
        if one_in >= rate {
            return Some(one_in);
        }
        (rng.random_range(0..rate.get()) < one_in.get()).then_some(rate)
    }

    /// Switch to `plan`.  We start the skip counts over since the samplers may have changed.
    fn follow(&mut self, plan: Arc<Plan>, kept: &mut Samples) {
        self.skips = plan
            .rule_samplers()
            .map(|sampler| {
                sampler
                    .rate
                    .map_or(0, |rate| Self::skip(&mut self.rng, rate))
            })
            .collect();
        let (status, vpc_counts) = (&self.status, &mut self.vpc_counts);
        let counts = plan
            .sources()
            .iter()
            .map(|&vni| {
                Arc::clone(
                    vpc_counts
                        .entry(vni)
                        .or_insert_with(|| status.counts_for(vni)),
                )
            })
            .collect();
        kept.follow(&plan, counts);
        self.lookup_failed = false;
        self.current = Some(plan);
    }

    /// Count `packet` for the sampler `found` says it belongs to, and sample it if it is that
    /// sampler's turn or if the NIC picked it
    fn sample<Buf: PacketBufferMut>(
        &mut self,
        plan: &Plan,
        kept: &mut Samples,
        packet: &mut Packet<Buf>,
        found: Match,
    ) {
        let to = packet.meta().dst_vpcd.map(|VpcDiscriminant::VNI(vni)| vni);
        let sampler = &plan.samplers()[found.sampler];
        let Some(rate) = sampler.rate else {
            return;
        };
        kept.counted[found.source] += 1;
        let counts = &kept.counts[found.source];
        counts.packet();
        let rate = if let Some(ratio) = packet.meta().nic_sample {
            let Some(rate) = Self::keep(&mut self.rng, ratio, rate) else {
                return;
            };
            rate
        } else {
            let skip = &mut self.skips[found.rule];
            *skip -= 1;
            if *skip > 0 {
                return;
            }
            *skip = Self::skip(&mut self.rng, rate);
            rate
        };
        counts.sample();
        let Some((buffer, protocol, frame_length, stripped)) =
            self.copy(packet, sampler.header_bytes)
        else {
            kept.lose_one(found.source);
            return;
        };
        // sFlow's pool counter wraps, so the low 32 bits are all it needs
        #[allow(clippy::cast_possible_truncation)]
        let pool = kept.counted[found.source] as u32;
        let pending = Pending {
            buffer,
            protocol,
            frame_length,
            stripped,
            source: found.source,
            sampler: found.sampler,
            dst: to,
            rate,
            pool,
            drops: kept.lost[found.source],
        };
        if let Some(tag) = kept.keep(pending) {
            kept.counted[found.source] = 0;
            kept.lost[found.source] = 0;
            packet.meta_mut().sample = Some(tag);
        } else {
            kept.lose_one(found.source);
        }
    }

    /// Copy `packet` into a sample.  Returns `None` if no buffer is free or we cannot write out
    /// the packet's headers.
    fn copy<Buf: PacketBufferMut>(
        &mut self,
        packet: &Packet<Buf>,
        header_bytes: u16,
    ) -> Option<(capture::CaptureBuffer, HeaderProtocol, u32, u32)> {
        let mut buffer = self.buffers.take()?;
        let length = buffer.copy_packet(packet, Some(usize::from(header_bytes)));
        let length = u32::try_from(length).ok()?;
        if buffer.bytes().is_empty() {
            return None;
        }
        if packet.try_eth().is_some() {
            Some((buffer, HeaderProtocol::Ethernet, length + FCS, FCS))
        } else {
            let protocol = match packet.try_ip()? {
                Net::Ipv4(_) => HeaderProtocol::Ipv4,
                Net::Ipv6(_) => HeaderProtocol::Ipv6,
            };
            Some((buffer, protocol, length, 0))
        }
    }

    /// Find the sampler for each packet in `burst` and sample the packets whose turn it is
    fn sample_burst<Buf: PacketBufferMut>(
        &mut self,
        plan: &Plan,
        kept: &mut Samples,
        burst: &mut [Packet<Buf>],
    ) {
        // We look up all the packets with one call so that the table can classify many packets at
        // once
        self.keys.clear();
        self.positions.clear();
        for (position, packet) in burst.iter().enumerate() {
            let Some(VpcDiscriminant::VNI(from)) = packet.meta().src_vpcd else {
                continue;
            };
            // Most VPCs may have no sampler, and this is much cheaper than a lookup in the table
            if plan.source_index(from).is_none() {
                continue;
            }
            // sFlow only samples frames or IP packets, so we skip anything else
            if packet.try_eth().is_none() && packet.try_ip().is_none() {
                continue;
            }
            let to = packet.meta().dst_vpcd.map(|VpcDiscriminant::VNI(vni)| vni);
            self.keys.push(SampleKey::new(from, to));
            self.positions.push(position);
        }
        if self.keys.is_empty() {
            return;
        }
        let mut found = vec![None; self.keys.len()];
        if let Err(e) = plan.lookup_batch(&self.keys, &mut found) {
            // This is a bug in the gateway.  We still forward the packets, but no sampler counts
            // them.
            self.status.failed_lookup(self.keys.len());
            if !std::mem::replace(&mut self.lookup_failed, true) {
                error!("flow export: cannot match packets against the samplers: {e}");
            }
            return;
        }
        let positions = std::mem::take(&mut self.positions);
        for (&position, found) in positions.iter().zip(found) {
            if let Some(&found) = found {
                self.sample(plan, kept, &mut burst[position], found);
            }
        }
        self.positions = positions;
    }
}

impl<Buf: PacketBufferMut> NetworkFunction<Buf> for SampleStage {
    fn process_burst(&mut self, burst: &mut Vec<Packet<Buf>>) {
        let shared = self.samples.clone();
        let mut kept = shared.0.borrow_mut();
        kept.begin_burst();
        if let Some(plan) = self.reader.load_new(self.current.as_ref()) {
            self.follow(plan, &mut kept);
        }
        let Some(plan) = self.current.take() else {
            return;
        };
        if !plan.is_inert() {
            self.sample_burst(&plan, &mut kept, burst);
        }
        self.current = Some(plan);
    }
}
