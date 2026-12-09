// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The control worker: the control plane's own queues, off the data path.
//!
//! One thread serves every port's control queues. It receives what the control-plane classes'
//! flow rules steer to the control receive queue and hands it to the kernel without running the
//! pipeline, and it transmits what the kernel sends on the control transmit queue, from the control
//! pool. Neither depends on how busy the data workers are or on the data pool having buffers.
//!
//! It also keeps every port's classes current, including those of a port without control queues,
//! whose control traffic the data workers take off the data path in software and whose kernel
//! frames data worker 0 transmits.

use args::IdleConfig;
use concurrency::sync::Arc;
use dpdk::lcore::LCore;
use dpdk::mem::MbufArray;
use dpdk::queue::rx::RxQueueIndex;
use lifecycle::Subsystem;
use net::eth::mac::Mac;
use net::headers::Headers;
use net::parse::Parse;
use tokio::sync::watch;
use tracing::{debug, error, info, trace};
use traffic_control::{Class, ClassTable, ControlPlane};

use crate::drivers::load::{Load, LoadMeter, Spent};
use crate::drivers::status::WorkerId;
use crate::drivers::watchdog::{RxCounters, Watchdog};

use super::classes::{Installed, fall_back};
use super::idle::Idle;
use super::port::{ControlPair, ControlQueues};

/// Polls between cancellation checks and watchdog updates.
const CANCEL_CHECK_INTERVAL: u32 = 1024;

/// One port's control queues as seen by the control worker, and the watchdog its traffic is
/// reported on.
pub(crate) struct ControlPort<'p, 'eal> {
    pub(crate) queues: ControlQueues<'p, 'eal>,
    pub(crate) watchdog: Watchdog,
}

/// The control worker and its exclusively owned queue handles.
pub(crate) struct ControlWorker<'p, 'eal> {
    id: WorkerId,
    ports: Vec<ControlPort<'p, 'eal>>,
    /// The addresses and peers the classes are built from.
    control_plane: watch::Receiver<ControlPlane>,
    /// What to do while there is nothing to receive or inject.
    idle: IdleConfig,
    /// Where the worker reports what it spends its time on.
    load: Load,
}

impl<'p, 'eal> ControlWorker<'p, 'eal> {
    pub(crate) fn new(
        id: WorkerId,
        ports: Vec<ControlPort<'p, 'eal>>,
        control_plane: watch::Receiver<ControlPlane>,
        idle: IdleConfig,
        load: Load,
    ) -> Self {
        Self {
            id,
            ports,
            control_plane,
            idle,
            load,
        }
    }

    /// Steer each port's control traffic to its control queue, by the classes of the current
    /// control plane, if it has changed since they were last installed.
    fn steer(&mut self, installed: &mut [Installed<'p>]) {
        if !self.control_plane.has_changed().unwrap_or(false) && !installed.is_empty() {
            return;
        }
        let table = Arc::new(ClassTable::new(
            self.control_plane.borrow_and_update().clone(),
        ));
        info!(
            worker = self.id,
            "steering {} control-plane rule(s) per port",
            table.rules().len()
        );
        for (port, installed) in self.ports.iter().zip(installed.iter_mut()) {
            let queues = &port.queues;
            // Without a control queue, every class is taken in software.
            let Some(pair) = queues.pair.as_ref() else {
                fall_back(&queues.fallback, &table, Class::ALL.into_iter().collect());
                continue;
            };
            *installed = std::mem::replace(installed, Installed::none()).update(
                queues.dev,
                &queues.name,
                &table,
                RxQueueIndex(pair.queue),
            );
            fall_back(&queues.fallback, &table, installed.refused().clone());
        }
    }

    /// Run until cancelled.
    pub(crate) fn run(mut self, subsystem: &Subsystem) {
        // Registration enables the per-lcore mempool cache and releases the id on return or unwind.
        let lcore = match LCore::register() {
            Ok(lcore) => Some(lcore),
            Err(e) => {
                error!(
                    worker = self.id,
                    "the control worker could not register with the EAL ({e:?}); it will run \
                     without a per-core mempool cache"
                );
                None
            }
        };
        debug!(
            worker = self.id,
            "control worker started on {} port(s): {}",
            self.ports.len(),
            self.ports
                .iter()
                .map(|p| p.queues.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );

        // Injection doorbells wake interrupt waits; monitor waits rely on their timeout.
        let mut idle = Idle::new(self.id, self.idle, lcore.as_ref());
        idle.sleep_on_interrupts(
            self.ports
                .iter()
                .filter_map(|p| p.queues.pair.as_ref())
                .map(|pair| (&pair.rx, pair.rx_interrupts)),
            self.ports
                .iter()
                .filter_map(|p| p.queues.pair.as_ref())
                .filter_map(|pair| pair.injector.as_ref())
                .map(|injector| injector.frames.doorbell()),
        );
        let mut polls: u32 = 0;
        let mut counters = vec![RxCounters::default(); self.ports.len()];
        let mut rx_mbufs = MbufArray::new_empty();
        // The rules go before the queues they steer to are dropped, which is when this returns.
        let mut installed: Vec<Installed<'p>> =
            self.ports.iter().map(|_| Installed::none()).collect();
        self.control_plane.mark_changed();
        self.steer(&mut installed);
        // Started last, so that setting up does not count as time spent.
        let mut meter = LoadMeter::start();

        loop {
            polls = polls.wrapping_add(1);
            if polls.is_multiple_of(CANCEL_CHECK_INTERVAL) || idle.checks_due() {
                idle.checked();
                if subsystem.is_cancelled() {
                    break;
                }
                self.report(&mut counters);
                meter.flush(&self.load, idle.mode());
                self.steer(&mut installed);
            }

            let mut busy = None;
            // Counted over the ports with control queues only, as the queues `idle` watches are.
            let mut slot = 0;
            for (port, counters) in self.ports.iter_mut().zip(counters.iter_mut()) {
                let queues = &mut port.queues;
                let Some(pair) = queues.pair.as_mut() else {
                    continue;
                };
                let injected = pair
                    .injector
                    .as_mut()
                    .is_some_and(|injector| injector.inject(self.id, &mut pair.tx, counters));
                if receive(self.id, &queues.name, pair, &mut rx_mbufs, counters) || injected {
                    busy = Some(slot);
                }
                slot += 1;
            }

            let spent = match busy {
                Some(slot) => {
                    idle.busy(slot);
                    Spent::Busy
                }
                None => idle.empty(
                    lcore.as_ref(),
                    self.ports
                        .iter()
                        .filter_map(|p| p.queues.pair.as_ref().map(|pair| &pair.rx)),
                ),
            };
            meter.lap(spent);
        }

        self.report(&mut counters);
        meter.flush(&self.load, idle.mode());
        let (sleeps, interrupt_sleeps) = idle.sleeps();
        info!(
            worker = self.id,
            sleeps, interrupt_sleeps, "control worker stopping"
        );
    }

    /// Pat every port's watchdog and flush its counters to it.
    fn report(&self, counters: &mut [RxCounters]) {
        for (port, counters) in self.ports.iter().zip(counters) {
            port.watchdog.pat();
            port.watchdog.record(counters);
            *counters = RxCounters::default();
        }
    }
}

/// Hand the kernel a burst from the port's control queue. Returns whether there was one.
///
/// Only frames addressed to the port go: the flow rules match protocols, not destination MACs, and
/// a NIC in promiscuous mode also receives frames for others.
fn receive<'p>(
    id: WorkerId,
    name: &str,
    queues: &mut ControlPair<'p>,
    rx_mbufs: &mut MbufArray<'p>,
    counters: &mut RxCounters,
) -> bool {
    queues.rx.receive_into(rx_mbufs);
    if rx_mbufs.is_empty() {
        return false;
    }
    counters.burst(rx_mbufs.len(), dpdk::mem::MBUF_BURST);
    for mbuf in rx_mbufs.drain_all() {
        counters.rx += 1;
        let frame = mbuf.raw_data();
        if !destination(frame).is_some_and(|dst| addressed_to(dst, queues.mac.inner())) {
            counters.ppline_drops += 1;
            continue;
        }
        match admitted(frame) {
            Some(true) => {}
            // Counted as a pipeline drop, not as LocalFiltered: these counters have no drop
            // reasons.
            Some(false) => {
                trace!(
                    worker = id,
                    "not handing a control frame from {name} to the kernel"
                );
                counters.ppline_drops += 1;
                continue;
            }
            None => {
                counters.parse_errors += 1;
                continue;
            }
        }
        // No bridge means no tap to punt to.
        let Some(punt) = queues.punt.as_ref() else {
            continue;
        };
        // Copied, as every punt is: the far end is a task on the management runtime, which an
        // mbuf cannot reach. The mbuf goes back to the control pool when this iteration drops it.
        if punt.try_send(frame.to_vec()).is_err() {
            counters.punt_drops += 1;
            trace!(
                worker = id,
                "punt queue for {name} is full; dropping a control frame for the kernel"
            );
        }
    }
    true
}

/// Whether the kernel admits a frame from a control queue (see [`routing::kernel_admits`]), or
/// `None` if the frame does not parse.
///
/// The flow rules match BGP on either port, whatever the other one and the TCP flags, so they steer
/// here some packets that the kernel must not see. Control traffic is light enough to parse.
fn admitted(frame: &[u8]) -> Option<bool> {
    Headers::parse(frame)
        .ok()
        .map(|(headers, _)| routing::kernel_admits(&headers))
}

/// The destination MAC of an Ethernet frame, if it is long enough to have one.
fn destination(frame: &[u8]) -> Option<Mac> {
    frame.first_chunk::<6>().map(|bytes| Mac(*bytes))
}

/// True if a frame with this destination MAC was addressed to a port with this one.
///
/// Broadcast and multicast count: the peer's ARP request, the fabric's LLDP, and IPv6 neighbour
/// discovery all arrive that way. Only what flow rules steered to the control queue gets here.
pub(super) fn addressed_to(destination: Mac, port: Mac) -> bool {
    destination == port || destination.is_broadcast() || destination.is_multicast()
}

#[cfg(test)]
mod tests {
    use super::{admitted, destination};
    use net::eth::mac::Mac;

    const PORT: Mac = Mac([0x02, 0, 0, 0, 0, 1]);
    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;

    /// A TCP frame to `PORT`, from port `src` to port `dst`, with the TCP `flags` byte.
    fn tcp(src: u16, dst: u16, flags: u8) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend(PORT.0);
        frame.extend([0x02, 0, 0, 0, 0, 2, 0x08, 0x00]);
        frame.extend([
            0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1,
        ]);
        frame.extend(src.to_be_bytes());
        frame.extend(dst.to_be_bytes());
        frame.extend([0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        frame
    }

    /// The flow rules steer TCP with source port 179 from a neighbour whatever its destination
    /// port: a connection request to another port must not reach the kernel that way.
    #[test]
    fn a_control_queue_does_not_open_other_ports() {
        assert_eq!(admitted(&tcp(40000, 179, SYN)), Some(true));
        assert_eq!(admitted(&tcp(179, 40000, SYN | ACK)), Some(true));
        assert_eq!(admitted(&tcp(179, 40000, ACK)), Some(true));
        assert_eq!(admitted(&tcp(179, 22, SYN)), Some(false));
    }

    #[test]
    fn a_frame_too_short_for_a_destination_has_none() {
        assert_eq!(destination(&[1, 2, 3]), None);
        assert_eq!(
            destination(&[1, 2, 3, 4, 5, 6, 7]),
            Some(Mac([1, 2, 3, 4, 5, 6]))
        );
    }
}
