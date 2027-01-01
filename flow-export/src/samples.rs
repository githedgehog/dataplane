// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The samples a worker took in its current burst, held until the end of the pipeline

use std::cell::RefCell;
use std::num::NonZeroU32;
use std::rc::Rc;

use capture::CaptureBuffer;
use concurrency::sync::Arc;
use crossbeam_utils::CachePadded;
use net::packet::SampleTag;
use net::vxlan::Vni;
use sflow::HeaderProtocol;

use crate::plan::Plan;
use crate::status::WorkerCounts;

/// A sample of a packet as it was when we sampled it.  The sample waits here until we know what
/// happened to the packet.
#[derive(Debug)]
pub struct Pending {
    /// The first bytes of the packet.  The buffer goes back to its worker's pool once we write it
    /// out.
    pub buffer: CaptureBuffer,
    /// The protocol of the packet's first header
    pub protocol: HeaderProtocol,
    /// The length of the whole packet, including the frame check sequence of an Ethernet frame
    pub frame_length: u32,
    /// The number of bytes missing from the sampled packet.  These are the frame check sequence
    /// of an Ethernet frame.
    pub stripped: u32,
    /// The index of the data source in the plan for the burst where we took the sample
    pub source: usize,
    /// The index of the sampler in the same plan
    pub sampler: usize,
    /// The packet's destination VPC when we sampled it.  We only know it once a peering admitted
    /// the packet.
    pub dst: Option<Vni>,
    /// We took this sample from one packet in `rate`.  This is the sampler's rate, unless the NIC
    /// picked the packet and cannot pick as many as the sampler wants.
    pub rate: NonZeroU32,
    /// The packets the worker counted on this data source since its previous sample there,
    /// including this one.  This wraps like the sFlow counter.
    pub pool: u32,
    /// The samples the worker lost on this data source since its previous sample there.  This
    /// wraps like the sFlow counter.
    pub drops: u32,
}

/// The samples of one burst, shared by the stage that takes them and the stage that finishes
/// them.  Both stages run on the same worker in the same burst since a pipeline runs a burst
/// through all its stages before it starts the next one.
#[derive(Debug, Default)]
pub(crate) struct Samples {
    epoch: u16,
    plan: Option<Arc<Plan>>,
    slots: Vec<Option<Pending>>,
    /// Packets we counted for each data source in `plan` since its previous sample
    pub(crate) counted: Vec<u64>,
    /// Samples we lost for each data source in `plan` since its previous sample
    pub(crate) lost: Vec<u32>,
    /// The worker's counts for each data source in `plan`
    pub(crate) counts: Vec<Arc<CachePadded<WorkerCounts>>>,
}

impl Samples {
    /// The most samples a worker takes in one burst.  We lose any samples beyond that.
    pub(crate) const SLOTS: usize = 256;

    /// Start a burst.  We count any samples from the previous burst that nothing finished as lost.
    pub(crate) fn begin_burst(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        let mut slots = std::mem::take(&mut self.slots);
        for pending in slots.drain(..).flatten() {
            self.lose(&pending);
        }
        self.slots = slots;
    }

    /// Switch to `plan` between bursts.
    ///
    /// Each data source keeps the packets it counted and the samples it lost since its last sample
    /// because the data source for a source VPC does not change with the plan.  We drop the counts
    /// of VPCs that are not data sources in the new plan.  `counts` holds the worker's counts for
    /// each data source in `plan`.
    pub(crate) fn follow(&mut self, plan: &Arc<Plan>, counts: Vec<Arc<CachePadded<WorkerCounts>>>) {
        let previous = self.plan.replace(Arc::clone(plan));
        let carried = plan
            .sources()
            .iter()
            .map(|&vni| {
                let old = previous.as_ref()?.source_index(vni)?;
                Some((self.counted[old], self.lost[old]))
            })
            .map(Option::unwrap_or_default);
        (self.counted, self.lost) = carried.unzip();
        self.counts = counts;
    }

    /// Keep `pending` and return its tag, if there is room
    pub(crate) fn keep(&mut self, pending: Pending) -> Option<SampleTag> {
        if self.slots.len() >= Self::SLOTS {
            return None;
        }
        let slot = u16::try_from(self.slots.len()).ok()?;
        let tag = SampleTag::new(self.epoch, slot)?;
        self.slots.push(Some(pending));
        Some(tag)
    }

    /// Remove and return the sample for `tag` and its plan, if the tag is from this burst
    pub(crate) fn take(&mut self, tag: SampleTag) -> Option<(Arc<Plan>, Pending)> {
        if tag.epoch() != self.epoch {
            return None;
        }
        let pending = self.slots.get_mut(usize::from(tag.slot()))?.take()?;
        Some((Arc::clone(self.plan.as_ref()?), pending))
    }

    /// Count `pending` as lost.  The next sample from its data source reports the packets in its
    /// pool, its drops, and the lost sample.
    pub(crate) fn lose(&mut self, pending: &Pending) {
        self.counted[pending.source] += u64::from(pending.pool);
        self.lost[pending.source] = self.lost[pending.source].wrapping_add(pending.drops);
        self.lose_one(pending.source);
    }

    /// Count a lost sample of data source `source`, whose packet is still in `counted`
    pub(crate) fn lose_one(&mut self, source: usize) {
        self.counts[source].lose();
        self.lost[source] = self.lost[source].wrapping_add(1);
    }
}

/// A worker's samples, shared by its sampling and report stages
#[derive(Debug, Clone, Default)]
pub struct WorkerSamples(pub(crate) Rc<RefCell<Samples>>);

impl WorkerSamples {
    /// Remove and return the sample for a packet tagged `tag` along with the plan we took it
    /// under.  Returns `None` if the tag is not from the current burst or something already took
    /// the sample.
    #[must_use]
    pub fn take(&self, tag: SampleTag) -> Option<(Arc<Plan>, Pending)> {
        self.0.borrow_mut().take(tag)
    }

    /// Count `pending` as lost.  The next sample from its data source reports its counts.
    pub fn lose(&self, pending: &Pending) {
        self.0.borrow_mut().lose(pending);
    }

    /// Return the packets counted and the samples lost since the last sample from each source VPC
    /// in the worker's plan.  Tests use this to account for what no sample has reported yet.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn carried(&self) -> std::collections::BTreeMap<Vni, (u64, u32)> {
        let samples = self.0.borrow();
        let carried = samples
            .counted
            .iter()
            .copied()
            .zip(samples.lost.iter().copied());
        let sources = samples.plan.iter().flat_map(|plan| plan.sources());
        sources.copied().zip(carried).collect()
    }
}
