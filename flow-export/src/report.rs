// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The pipeline stage that fills in what happened to each sampled packet and sends the sample
//! to the exporter.

use concurrency::sync::Arc;
use concurrency::sync::mpsc::{self, Receiver, SyncSender};
use net::buffer::PacketBufferMut;
use net::packet::{DoneReason, Packet, VpcDiscriminant};
use net::vxlan::Vni;
use pipeline::NetworkFunction;
use sflow::{DiscardReason, Interface};

use crate::plan::{Plan, if_index};
use crate::samples::{Pending, WorkerSamples};

/// A finished sample, ready for the exporter
#[derive(Debug)]
pub struct Record {
    /// The plan in effect when we took the sample.  The sampler and source indices in `sample`
    /// index into this plan.
    pub plan: Arc<Plan>,
    /// The sample from the sampling stage
    pub sample: Pending,
    /// The interface the packet went out, or the reason we dropped it
    pub output: Interface,
    /// The destination VPC.  This is `None` if we don't know it or the sampler didn't ask for it.
    pub dst: Option<Vni>,
}

/// Create the queue that carries samples from the workers to the exporter
#[must_use]
pub fn queue(depth: usize) -> (SyncSender<Record>, Receiver<Record>) {
    mpsc::sync_channel(depth)
}

/// Records what happened to the packets [`crate::SampleStage`] sampled and sends the samples to
/// the exporter.
///
/// This stage must come after every stage that can drop or redirect a packet so that it sees what
/// finally happened to each packet.  It must also run on the same worker as the sampling stage
/// since the two share the worker's pending samples.  If the exporter's queue is full we drop the
/// sample and count it in the drops of the next sample from the same data source.
pub struct ReportStage {
    samples: WorkerSamples,
    queue: SyncSender<Record>,
}

impl ReportStage {
    /// Create a stage that finishes the samples in `samples` and sends them to `queue`
    #[must_use]
    pub fn new(samples: WorkerSamples, queue: SyncSender<Record>) -> Self {
        ReportStage { samples, queue }
    }
}

impl<Buf: PacketBufferMut> NetworkFunction<Buf> for ReportStage {
    fn process_burst(&mut self, burst: &mut Vec<Packet<Buf>>) {
        for packet in burst.iter_mut() {
            let Some(tag) = packet.meta_mut().sample.take() else {
                continue;
            };
            let Some((plan, sample)) = self.samples.take(tag) else {
                continue;
            };
            let annotated = plan.samplers()[sample.sampler].dst_vpc;
            // Report the destination the samplers matched on.  If a later stage changed the
            // destination, the gateway answered the packet itself (e.g., the SYN proxy).
            let dst = sample.dst.filter(|_| annotated);
            let answered =
                packet.meta().dst_vpcd.map(|VpcDiscriminant::VNI(vni)| vni) != sample.dst;
            let output = output(packet.meta().done, dst, answered);
            let record = Record {
                plan,
                sample,
                output,
                dst,
            };
            if let Err(e) = self.queue.try_send(record) {
                let record = match e {
                    mpsc::TrySendError::Full(record) | mpsc::TrySendError::Disconnected(record) => {
                        record
                    }
                };
                self.samples.lose(&record.sample);
            }
        }
    }
}

/// Convert what happened to a packet to an sFlow output interface.
///
/// `dst` is the destination VPC, if we know it and the sampler asked for it.  `answered` is true
/// when the gateway answered the packet itself.  We report those packets as going to the
/// gateway.
fn output(done: Option<DoneReason>, dst: Option<Vni>, answered: bool) -> Interface {
    let forwarded = || {
        if answered {
            Interface::Internal
        } else {
            dst.map_or(Interface::Unknown, |vni| Interface::IfIndex(if_index(vni)))
        }
    };
    let Some(reason) = done else {
        return forwarded();
    };
    let discarded = match reason {
        DoneReason::Delivered => return forwarded(),
        DoneReason::Local => return Interface::Internal,
        DoneReason::AclDropped
        | DoneReason::Filtered
        | DoneReason::IngressDropped
        | DoneReason::LocalFiltered
        | DoneReason::NatNotPortForwarded => DiscardReason::Acl,
        DoneReason::RateLimited => DiscardReason::RateLimit,
        DoneReason::HopLimitExceeded => DiscardReason::TtlExceeded,
        // ICMP destination unreachable codes 0 (net unreachable) and 1 (host unreachable)
        DoneReason::RouteFailure
        | DoneReason::RouteDrop
        | DoneReason::Unroutable
        | DoneReason::VxlanNotForUs => DiscardReason::Unreachable(0),
        DoneReason::MissL2resolution | DoneReason::ArpDaemonDrop => DiscardReason::Unreachable(1),
        DoneReason::ArpOutOfResources
        | DoneReason::NatOutOfResources
        | DoneReason::FlowCapacityExceeded
        | DoneReason::InternalDrop
        | DoneReason::NoBuffRoom
        | DoneReason::NoBuffRoomXmit => DiscardReason::NoBufferSpace,
        DoneReason::InternalFailure
        | DoneReason::InterfaceUnknown
        | DoneReason::InterfaceDetached
        | DoneReason::InterfaceAdmDown
        | DoneReason::InterfaceOperDown
        | DoneReason::InterfaceUnsupported
        | DoneReason::NotEthernet
        | DoneReason::Unhandled
        | DoneReason::MacNotForUs
        | DoneReason::InvalidDstMac
        | DoneReason::MissingEtherType
        | DoneReason::NotIp
        | DoneReason::VxlanDecapFailure
        | DoneReason::VxlanEncapFailure
        | DoneReason::NatUnsupportedProto
        | DoneReason::NatFailure
        | DoneReason::Malformed
        | DoneReason::InvalidChecksum
        | DoneReason::IcmpErrorIncomplete
        | DoneReason::DeparseError => DiscardReason::Unknown,
    };
    Interface::Discarded(discarded)
}
