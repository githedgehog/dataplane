// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Connects isolated datapath ports to the kernel through per-interface taps.
//!
//! Both drivers use taps named after the configured interfaces so FRR, routing, and
//! ACLs resolve the same names. Interface indices above the driver are tap indices
//! in the control namespace, not physical-port indices in the datapath namespace.
//!
//! Bounded channels carry owned frames in each direction: workers punt selected
//! pipeline verdicts to the kernel and inject kernel frames directly onto the wire.
//! What a control queue receives is punted on a channel of its own, which the tap's pump
//! drains first, so whatever else is punted cannot crowd out BFD or BGP.
//! Frames are copied because DPDK mbufs cannot cross threads. This currently allocates
//! per frame; reusable buffers are a possible later optimization.
//!
//! Create taps on a thread in the control namespace. A tap stays in the namespace
//! where it was created, even if the thread later calls `setns`.

use hardware::pci::address::PciAddress;
use std::collections::HashMap;
use std::os::fd::{AsFd, BorrowedFd};
use std::time::Duration;

use nix::sys::eventfd::{EfdFlags, EventFd};

use concurrency::sync::Arc;
use concurrency::sync::atomic::{AtomicU64, Ordering};
use interface_manager::interface::{TapDevice, TapRegistry};
use lifecycle::{CancellationToken, Subsystem};
use lldp::Link;
use net::eth::mac::SourceMac;
use net::interface::{InterfaceIndex, InterfaceName};
use tokio::sync::{mpsc, watch};
use tracing::{debug, error, info, warn};

mod wakeup;
use wakeup::Wakeup;

/// One control-plane frame, copied out of (or destined for) a driver's own buffer.
pub(crate) type Frame = Vec<u8>;

/// The sending end of a port's injection queue: frames the kernel (or the LLDP agent) wants
/// transmitted.
///
/// Enqueuing a frame rings the worker's [`Doorbell`] only while it is armed for interrupt sleep,
/// avoiding eventfd writes during normal polling.
#[derive(Clone)]
pub(crate) struct InjectSender {
    frames: mpsc::Sender<Frame>,
    bell: Doorbell,
}

/// The receiving end of a port's injection queue, with the doorbell its frames ring.
pub(crate) struct InjectReceiver {
    frames: mpsc::Receiver<Frame>,
    bell: Doorbell,
}

/// An eventfd that wakes an [armed](Self::arm) worker for injected frames.
///
/// The worker sets the armed flag, fences, then checks the queue.
/// The sender enqueues, fences, then reads the flag.
/// The full fences ensure the worker sees the frame or the sender rings the bell.
#[derive(Clone)]
pub(crate) struct Doorbell {
    bell: Arc<EventFd>,
    wakeup: Arc<Wakeup>,
}

impl Doorbell {
    /// The eventfd, for a worker's epoll set. Readable once rung, until [cleared](Self::clear).
    pub(crate) fn fd(&self) -> BorrowedFd<'_> {
        self.bell.as_fd()
    }

    /// Enable wakeups, then check the queue again before sleeping to catch pre-arm frames.
    pub(crate) fn arm(&self) {
        self.wakeup.arm();
    }

    /// The worker is awake: stop ringing. It drains the queue next.
    pub(crate) fn disarm(&self) {
        self.wakeup.disarm();
    }

    /// Drain the eventfd after a wait reports a doorbell notification.
    /// Edge-triggered registration avoids repeated reports without another write, so timeout
    /// and queue-interrupt wakes do not need to drain the doorbells.
    pub(crate) fn clear(&self) {
        // Nonblocking: a bell that did not ring reads as an error, which is fine.
        let _ = self.bell.read();
    }

    fn ring(&self) {
        if self.wakeup.should_notify() {
            // Nonblocking: it fails only if the counter is about to overflow, and then the worker
            // has been woken already.
            let _ = self.bell.write(1);
        }
    }
}

/// A port's injection queue, holding up to `depth` frames.
///
/// # Errors
///
/// The kernel's error if it will not create the doorbell.
pub(crate) fn inject_channel(depth: usize) -> nix::Result<(InjectSender, InjectReceiver)> {
    let bell = Doorbell {
        bell: Arc::new(EventFd::from_flags(
            EfdFlags::EFD_CLOEXEC | EfdFlags::EFD_NONBLOCK,
        )?),
        wakeup: Arc::new(Wakeup::default()),
    };
    let (tx, rx) = mpsc::channel(depth);
    Ok((
        InjectSender {
            frames: tx,
            bell: bell.clone(),
        },
        InjectReceiver { frames: rx, bell },
    ))
}

impl InjectSender {
    /// Queue `frame` without waiting and ring the doorbell if the worker is armed.
    ///
    /// # Errors
    ///
    /// Gives the frame back if the queue is full or its receiver is gone.
    pub(crate) fn try_send(&self, frame: Frame) -> Result<(), mpsc::error::TrySendError<Frame>> {
        self.frames.try_send(frame)?;
        self.bell.ring();
        Ok(())
    }
}

/// The channel's own sink, plus the doorbell.
impl lldp::FrameSink for InjectSender {
    fn send(&mut self, frame: Vec<u8>) -> Result<(), lldp::Refused> {
        lldp::FrameSink::send(&mut self.frames, frame)?;
        self.bell.ring();
        Ok(())
    }

    fn is_drained(&self) -> bool {
        lldp::FrameSink::is_drained(&self.frames)
    }
}

impl InjectReceiver {
    /// The next frame, if one is queued.
    ///
    /// # Errors
    ///
    /// If the queue is empty, or every sender is gone.
    pub(crate) fn try_recv(&mut self) -> Result<Frame, mpsc::error::TryRecvError> {
        self.frames.try_recv()
    }

    /// Wait for the next frame; `None` once every sender is gone.
    pub(crate) async fn recv(&mut self) -> Option<Frame> {
        self.frames.recv().await
    }

    /// The doorbell its frames ring, for the worker that transmits them.
    pub(crate) fn doorbell(&self) -> Doorbell {
        self.bell.clone()
    }
}

/// How many frames one direction of one port's bridge will hold before it starts dropping.
///
/// Deep enough to absorb a burst of ARP or a BGP update while a worker is busy elsewhere, and
/// shallow enough that a wedged datapath is bounded memory rather than unbounded. Overflow is
/// counted and logged rather than blocking: a control plane that stalls the packet path waiting for
/// a queue would be a far worse failure than a dropped frame that BGP will retransmit.
const QUEUE_DEPTH: usize = 1024;

/// How many tap reads in a row may fail before the port's control plane is declared lost.
///
/// Spaced [`READ_RETRY`] apart, so about a second of nothing but errors. A read error on a tap is
/// not expected at all; one that persists means the port can no longer reach the control plane,
/// and a gateway that cannot peer on a port must not keep reporting itself healthy.
const READ_ERRORS_BEFORE_FATAL: u32 = 100;

/// How long to wait before retrying a failed tap read.
const READ_RETRY: Duration = Duration::from_millis(10);

/// How many received LLDP frames may wait for the LLDP agent, across all ports.
///
/// A neighbour sends one every thirty seconds or so, so this is generous; past it frames are dropped
/// and counted, and the neighbour's next frame makes up for them.
const HEARD_QUEUE_DEPTH: usize = 64;

/// An LLDP frame received on a port, on its way to the LLDP agent.
pub(crate) struct HeardFrame {
    /// The port it arrived on.
    pub(crate) port: InterfaceName,
    /// The whole frame, Ethernet header included.
    pub(crate) frame: Frame,
}

/// What a port turns out to be once it is up.
///
/// The datapath learns this and the control plane needs it: a tap whose MAC does not match its
/// port's answers ARP with the wrong address, and the peer then sends frames the port drops as
/// `MacNotForUs`. Nothing about that failure points at the MAC.
#[derive(Debug, Clone)]
pub(crate) struct PortIdentity {
    /// The configured interface name, which is also the tap's name.
    pub(crate) name: InterfaceName,
    /// The MAC the PMD reports for the port.
    pub(crate) mac: SourceMac,
    /// The MTU the port settled on, which may not be the one that was asked for. `None` if the
    /// driver could not learn it, in which case the tap keeps its own.
    pub(crate) mtu: Option<u16>,
    /// The device behind the port, for people reading what neighbours hear about it: its bus address
    /// and driver, as far as the driver can tell.
    pub(crate) hardware: Option<String>,
    /// The index of the port's own kernel netdev in the datapath namespace, where ethtool can read
    /// its pluggable module. Not the tap's index, which belongs to the control namespace.
    pub(crate) datapath_index: Option<InterfaceIndex>,
    /// The PCI function behind the port, if it is a PCI device.
    pub(crate) pci_address: Option<PciAddress>,
}

/// The datapath's end of one port's bridge.
pub(crate) struct PortCpQueues {
    /// The tap's index in the control namespace.
    /// Configuration, ingress lookup, and routing use this index. The physical port's
    /// index belongs to a different namespace and may only match by coincidence.
    pub(crate) index: InterfaceIndex,
    /// Frames the datapath is handing to the kernel.
    pub(crate) punt: mpsc::Sender<Frame>,
    /// Control-plane frames for the kernel, from a control queue: delivered before `punt`'s.
    pub(crate) control: mpsc::Sender<Frame>,
    /// Frames the kernel wants transmitted, present on exactly one worker.
    ///
    /// Only one worker may drain a given queue, and that is not merely an ownership convenience:
    /// draining from two workers would interleave a peering session's frames across two transmit
    /// queues and reorder them. `None` on every worker but the drainer.
    pub(crate) inject: Option<InjectReceiver>,
}

/// What the datapath tells the control plane about its ports.
#[derive(Debug)]
enum Report {
    /// A port came up as this.
    Port(PortIdentity),
    /// Every port has been reported.
    Finished,
}

/// Everything the datapath thread needs from the bridge.
///
/// Deliberately a separate value from [`CpBridge`]: this half is `Send` and crosses to the datapath
/// thread, while the half that owns the tap descriptors and their tasks stays on the management
/// runtime.
pub(crate) struct DatapathEnds {
    ports: HashMap<InterfaceName, PortCpQueues>,
    /// Where ports are reported, until [`DatapathEnds::finish_reporting`].
    reporting: Option<Reporting>,
    links: HashMap<InterfaceName, watch::Sender<Link>>,
}

/// Where the datapath reports its ports, and says it is done.
struct Reporting {
    ports: mpsc::Sender<Report>,
    /// Room kept for [`Report::Finished`], so that however many ports were reported, or failed to
    /// be, saying that reporting finished cannot fail for want of room: management refuses every
    /// configuration but the blank one until it hears it.
    finished: mpsc::OwnedPermit<Report>,
}

impl DatapathEnds {
    /// Take the bridge ends for the port named `name`, if the bridge made any.
    ///
    /// Taken rather than borrowed, so a port claimed twice gets `None` the second time instead of
    /// two workers quietly sharing one injection queue.
    pub(crate) fn take(&mut self, name: &InterfaceName) -> Option<PortCpQueues> {
        self.ports.remove(name)
    }

    /// Take where the driver reports the link state of the port named `name`.
    ///
    /// Taken for the same reason as [`DatapathEnds::take`]: one reporter per port.
    pub(crate) fn take_link(&mut self, name: &InterfaceName) -> Option<watch::Sender<Link>> {
        self.links.remove(name)
    }

    /// Tell the control plane what a port turned out to be.
    ///
    /// Best effort by construction: if the bridge is gone there is nobody to tell, and the packet
    /// path is not the thing that should stop because of it.
    pub(crate) fn report(&self, identity: PortIdentity) {
        let name = identity.name.clone();
        let Some(reporting) = &self.reporting else {
            error!(
                "BUG: port {name} was reported after reporting finished; its tap will keep the MAC \
                 the kernel gave it, and ARP for this port will not resolve"
            );
            return;
        };
        if reporting.ports.try_send(Report::Port(identity)).is_err() {
            warn!(
                "could not report the identity of port {name} to the control plane; its tap will \
                 keep the MAC the kernel gave it, and ARP for this port will not resolve"
            );
        }
    }

    /// Tell the control plane that every port has been reported.
    ///
    /// Once the taps of the ports reported so far are dressed, [`CpBridge::taps_dressed`] turns
    /// true, and management applies configurations, which it builds from the taps as the kernel
    /// has them. Dropping these ends without finishing, as a driver that fails does, closes
    /// [`CpBridge::taps_dressed`] instead, and management applies no configuration but the blank
    /// one.
    pub(crate) fn finish_reporting(&mut self) {
        if let Some(reporting) = self.reporting.take() {
            // Queued after every port reported before; dropped only if the bridge is gone.
            reporting.finished.send(Report::Finished);
        }
    }

    /// Warn about any port the bridge prepared for which no DPDK port appeared.
    pub(crate) fn report_unclaimed(&self) {
        for name in self.ports.keys() {
            warn!(
                "the control-plane bridge holds a tap named {name} but no DPDK port claimed it; \
                 traffic will not flow between them"
            );
        }
    }
}

/// Anything that can go wrong building the bridge.
#[derive(Debug, thiserror::Error)]
pub(crate) enum BridgeError {
    /// A netlink socket could not be opened in the control namespace.
    #[error("could not open a netlink socket for the control-plane bridge: {0}")]
    Netlink(#[source] std::io::Error),
    /// A tap device could not be created, or the kernel would not say what index it got.
    ///
    /// Fatal rather than skipped: without the index the datapath has no name for this interface
    /// that the rest of the dataplane would recognise.
    #[error("could not create the tap device for interface {name}: {source}")]
    Tap {
        /// The interface whose tap could not be made.
        name: InterfaceName,
        /// The underlying failure.
        #[source]
        source: std::io::Error,
    },
    /// The kernel would not create the eventfd that wakes a sleeping worker for the kernel's
    /// frames.
    #[error("could not create an injection doorbell: {0}")]
    Doorbell(#[source] nix::Error),
}

/// The control plane's end of the bridge: the taps, and the tasks which pump them.
pub(crate) struct CpBridge {
    /// The descriptors that keep the taps alive. Dropping this removes every one of them.
    taps: Arc<TapRegistry>,
    /// Stops the pump tasks so that they let go of their share of the descriptors.
    cancel: CancellationToken,
    /// What the control plane, other than the taps, may know and do about each port.
    ports: Vec<BridgePort>,
    /// LLDP frames received on any port, until the LLDP agent takes them.
    heard: Option<mpsc::Receiver<HeardFrame>>,
    /// Whether every reported port's tap has been dressed. See [`CpBridge::taps_dressed`].
    dressed: watch::Receiver<bool>,
}

/// The control plane's view of one port, for things other than the tap that want to use it.
#[derive(Clone)]
pub(crate) struct BridgePort {
    /// The configured interface name.
    pub(crate) name: InterfaceName,
    /// Frames to transmit out of the port, sharing the tap's injection queue.
    pub(crate) inject: InjectSender,
    /// The port's link state, as the driver last saw it.
    pub(crate) link: watch::Receiver<Link>,
    /// What the port turned out to be, once the driver has reported it.
    pub(crate) identity: watch::Receiver<Option<PortIdentity>>,
    /// What the port's tap carried, and failed to.
    pub(crate) counters: TapCounters,
}

impl CpBridge {
    /// Create a tap for every configured interface and start pumping frames across.
    ///
    /// Must be called from the control namespace, before the datapath thread jumps into the
    /// datapath namespace: see the module documentation for why the calling thread matters.
    ///
    /// The taps are created **down** and without a MAC. Both are set later, from
    /// [`DatapathEnds::report`], because both come from the port and the ports are not up yet.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if netlink is unreachable or a tap cannot be created. Neither is
    /// recoverable: without the taps there is no control plane.
    pub(crate) fn create(
        handle: &tokio::runtime::Handle,
        mgmt: &Subsystem,
        interfaces: impl IntoIterator<Item = InterfaceName>,
    ) -> Result<(Self, DatapathEnds), BridgeError> {
        let names: Vec<InterfaceName> = interfaces.into_iter().collect();
        // A child, so that dropping the bridge stops its own tasks and nothing else on mgmt.
        let cancel = mgmt.cancel_token().child_token();
        let taps = Arc::new(TapRegistry::default());

        let _guard = handle.enter();

        // The bridge's own netlink socket, opened here so that it belongs to the control namespace
        // like everything else on this runtime. It is only ever used to dress the taps.
        let (connection, netlink, _) = rtnetlink::new_connection().map_err(BridgeError::Netlink)?;
        handle.spawn(connection);
        let netlink = Arc::new(netlink);

        let mut ports = HashMap::with_capacity(names.len());
        let mut links = HashMap::with_capacity(names.len());
        let mut identities = HashMap::with_capacity(names.len());
        let mut bridge_ports = Vec::with_capacity(names.len());
        let (heard_tx, heard_rx) = mpsc::channel(HEARD_QUEUE_DEPTH);
        for name in &names {
            // Created here, on this runtime, in this namespace. Everything downstream is just
            // descriptors, which travel anywhere.
            let tap = taps.open(name).map_err(|source| BridgeError::Tap {
                name: name.clone(),
                source,
            })?;

            // Learned when the tap was created, in the namespace it lives in. This index is what
            // the whole dataplane above the driver will call this interface -- see
            // `PortCpQueues::index`.
            let index = tap.index();

            let (punt_tx, punt_rx) = mpsc::channel(QUEUE_DEPTH);
            let (control_tx, control_rx) = mpsc::channel(QUEUE_DEPTH);
            let (inject_tx, inject_rx) =
                inject_channel(QUEUE_DEPTH).map_err(BridgeError::Doorbell)?;
            // Down until the driver says otherwise: nothing should be sent on a port nobody has
            // seen come up.
            let (link_tx, link_rx) = watch::channel(Link::Down);
            let (identity_tx, identity_rx) = watch::channel(None);
            links.insert(name.clone(), link_tx);
            identities.insert(name.clone(), identity_tx);
            let counters = TapCounters::default();
            bridge_ports.push(BridgePort {
                name: name.clone(),
                inject: inject_tx.clone(),
                link: link_rx.clone(),
                identity: identity_rx,
                counters: counters.clone(),
            });

            // start task to sync tap carrier to the port's link state
            handle.spawn(sync_tap(tap.clone(), link_rx, cancel.clone()));

            handle.spawn(pump(
                tap,
                Punted {
                    control: Some(control_rx),
                    data: Some(punt_rx),
                },
                inject_tx,
                heard_tx.clone(),
                counters.clone(),
                cancel.clone(),
                mgmt.clone(),
            ));

            debug!("tap {name} is interface index {index}");
            ports.insert(
                name.clone(),
                PortCpQueues {
                    index,
                    punt: punt_tx,
                    control: control_tx,
                    inject: Some(inject_rx),
                },
            );
        }

        // Room for a report of every port, and for saying they are all reported.
        let (identity_tx, identity_rx) = mpsc::channel(names.len() + 1);
        let finished = identity_tx
            .clone()
            .try_reserve_owned()
            .unwrap_or_else(|_| unreachable!("a new channel has room"));
        let (dressed_tx, dressed_rx) = watch::channel(false);
        handle.spawn(dress_taps(
            netlink,
            identity_rx,
            identities,
            dressed_tx,
            mgmt.root_token(),
            cancel.clone(),
        ));

        info!(
            "control-plane bridge holding {} tap(s): {}",
            names.len(),
            names
                .iter()
                .map(InterfaceName::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        );

        Ok((
            CpBridge {
                taps,
                cancel,
                ports: bridge_ports,
                heard: Some(heard_rx),
                dressed: dressed_rx,
            },
            DatapathEnds {
                ports,
                reporting: Some(Reporting {
                    ports: identity_tx,
                    finished,
                }),
                links,
            },
        ))
    }

    /// Whether the tap of every port the datapath reported has been dressed with the port's
    /// identity, or failed to be.
    ///
    /// Turns true once the datapath has finished reporting ports (see
    /// [`DatapathEnds::finish_reporting`]) and the bridge has tried to give each of their taps its
    /// port's MAC and MTU, and stays true. Dressing a tap can fail in part: a tap may take its
    /// port's MAC but not its MTU, or neither. The bridge says so in its logs, and configurations
    /// are built from whatever MAC and MTU the kernel ends up with. Dressing is the only change the
    /// bridge makes to the identity of a tap, so the MACs and MTUs of the taps as the kernel has
    /// them are final from then on: a configuration built from them cannot be outdated by a
    /// dressing still in flight. Their carrier keeps following their port's link.
    ///
    /// Closes while false if the datapath stops without finishing reporting, or once shutdown has
    /// begun: the taps will not be dressed then.
    pub(crate) fn taps_dressed(&self) -> watch::Receiver<bool> {
        self.dressed.clone()
    }

    /// Every port the bridge holds, for control-plane services that transmit on them.
    pub(crate) fn ports(&self) -> &[BridgePort] {
        &self.ports
    }

    /// Take the LLDP frames received on the bridge's ports. There is one taker.
    pub(crate) fn take_heard(&mut self) -> Option<mpsc::Receiver<HeardFrame>> {
        self.heard.take()
    }

    /// The taps this bridge is holding open.
    #[cfg(test)]
    pub(crate) fn taps(&self) -> &TapRegistry {
        &self.taps
    }
}

impl Drop for CpBridge {
    fn drop(&mut self) {
        // Stop the pump tasks first: each holds a share of a tap's descriptor, and the device only
        // goes when the last share does. This does not wait for them, so a task that is mid-write
        // may outlive this by a poll; the descriptors it holds are closed by the kernel at exit
        // regardless, which is the guarantee that actually matters.
        self.cancel.cancel();
        for name in self.taps.names() {
            if !self.taps.close(&name) {
                warn!("the control-plane bridge did not hold tap {name} it thought it held");
            }
        }
        debug!("control-plane bridge shut down");
    }
}

/// The two channels a tap's frames are punted on. A channel is `None` once every sender is gone.
struct Punted {
    /// From the control queue: drained first.
    control: Option<mpsc::Receiver<Frame>>,
    /// From the data workers.
    data: Option<mpsc::Receiver<Frame>>,
}

/// The next frame on `channel`, or `None` once it has closed. A channel already known closed never
/// yields.
async fn next(channel: &mut Option<mpsc::Receiver<Frame>>) -> Option<Frame> {
    match channel {
        Some(channel) => channel.recv().await,
        None => std::future::pending().await,
    }
}

/// What one tap's pump carried and failed to carry, since it started.
#[derive(Debug, Default)]
struct TapCountersInner {
    punted: AtomicU64,
    injected: AtomicU64,
    punt_write_errors: AtomicU64,
    inject_drops: AtomicU64,
    heard_drops: AtomicU64,
    read_errors: AtomicU64,
}

/// A tap's counters, shared by its pump, which counts, and whoever reads them.
///
/// The pump runs on the management runtime, a frame at a time, so a shared atomic per event costs
/// nothing that matters; the failures are also logged, at powers of two.
#[derive(Clone, Debug, Default)]
pub(crate) struct TapCounters(Arc<TapCountersInner>);

impl TapCounters {
    /// Count one more on `counter`, returning the new total.
    fn bump(counter: &AtomicU64) -> u64 {
        counter.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// The totals as they stand.
    pub(crate) fn load(&self) -> stats::TapCounters {
        let c = &self.0;
        stats::TapCounters {
            punted: c.punted.load(Ordering::Relaxed),
            injected: c.injected.load(Ordering::Relaxed),
            punt_write_errors: c.punt_write_errors.load(Ordering::Relaxed),
            inject_drops: c.inject_drops.load(Ordering::Relaxed),
            lldp_drops: c.heard_drops.load(Ordering::Relaxed),
            read_errors: c.read_errors.load(Ordering::Relaxed),
        }
    }
}

/// Set the carrier of a tap equal to the port.
/// Otherwise a tap has always carrier since the bridge keeps its fd open.
async fn sync_tap(tap: Arc<TapDevice>, mut link: watch::Receiver<Link>, cancel: CancellationToken) {
    loop {
        let up = *link.borrow_and_update() == Link::Up;
        let carrier = if up { "on" } else { "off" };

        // set the carrier of the tap
        match tap.set_carrier(up) {
            Ok(()) => debug!("tap {} carrier is {carrier}", tap.name()),
            Err(e) => warn!(
                "could not update the carrier of tap {} {carrier}: {e}",
                tap.name()
            ),
        }
        tokio::select! {
            changed = link.changed() => if changed.is_err() {
                return;
            },
            () = cancel.cancelled() => return,
        }
    }
}

/// Carry frames between one tap and its port, in both directions, until cancelled.
///
/// One task rather than two because [`TapDevice`] reads and writes through `&self`: the descriptor
/// is registered with the reactor, so both directions can be awaited from the same place without
/// splitting it. The kernel's frames come first: they are its keepalives and replies, and it sends
/// only as many as the control plane needs. Then frames from the control queue, then the rest of
/// what the datapath punts, so a busy data path cannot delay BFD.
///
/// Read errors are retried. If they persist, `mgmt` is told the gateway is broken.
async fn pump(
    tap: Arc<TapDevice>,
    mut punted: Punted,
    inject: InjectSender,
    heard: mpsc::Sender<HeardFrame>,
    counters: TapCounters,
    cancel: CancellationToken,
    mgmt: Subsystem,
) {
    let name = tap.name().clone();
    let mut buf = TapDevice::frame_buffer();
    let mut read_errors: u32 = 0;

    loop {
        // Both closed means every worker holding a punt sender is gone, so nothing will ever punt
        // to this tap again.
        if punted.control.is_none() && punted.data.is_none() {
            debug!("nothing is punting to {name} any more; stopping its pump");
            break;
        }
        tokio::select! {
            biased;

            () = cancel.cancelled() => break,

            // The kernel has a frame for the wire.
            read = tap.read(&mut buf) => match read {
                Ok(len) => {
                    read_errors = 0;
                    // `try_send` rather than `send`: a full injection queue means the datapath is
                    // not draining, and blocking here would stop the punt direction as well --
                    // turning a slow datapath into a dead control plane.
                    if inject.try_send(buf[..len.get()].to_vec()).is_ok() {
                        TapCounters::bump(&counters.0.injected);
                    } else {
                        let dropped = TapCounters::bump(&counters.0.inject_drops);
                        if dropped.is_power_of_two() {
                            warn!(
                                "dropped {dropped} frame(s) the kernel sent on {name}: the datapath \
                                 is not draining its injection queue"
                            );
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    TapCounters::bump(&counters.0.read_errors);
                    read_errors += 1;
                    if read_errors >= READ_ERRORS_BEFORE_FATAL {
                        mgmt.report_fatal(&format!(
                            "tap {name} failed {read_errors} reads in a row, the last with {e}; \
                             the control plane on this port is deaf"
                        ));
                        break;
                    }
                    if read_errors.is_power_of_two() {
                        warn!("tap {name} could not be read ({read_errors} in a row): {e}");
                    }
                    tokio::time::sleep(READ_RETRY).await;
                }
            },

            // The control queue has a frame for the kernel.
            frame = next(&mut punted.control) => match frame {
                Some(frame) => deliver(&name, &tap, &heard, frame, &counters).await,
                None => punted.control = None,
            },

            // The data path has a frame for the kernel.
            frame = next(&mut punted.data) => match frame {
                Some(frame) => deliver(&name, &tap, &heard, frame, &counters).await,
                None => punted.data = None,
            },
        }
    }

    debug!("control-plane pump for {name} stopped");
}

/// Hand a punted frame to the kernel through its tap, and LLDP to the LLDP agent as well.
async fn deliver(
    name: &InterfaceName,
    tap: &TapDevice,
    heard: &mpsc::Sender<HeardFrame>,
    frame: Frame,
    counters: &TapCounters,
) {
    // LLDP is the dataplane's own business; the kernel gets a copy as well, which costs nothing and
    // keeps a capture on the tap honest.
    if is_lldp(&frame) {
        let copy = HeardFrame {
            port: name.clone(),
            frame: frame.clone(),
        };
        if heard.try_send(copy).is_err() {
            let dropped = TapCounters::bump(&counters.0.heard_drops);
            if dropped.is_power_of_two() {
                warn!(
                    "dropped {dropped} LLDP frame(s) received on {name}: the LLDP agent is not \
                     keeping up"
                );
            }
        }
    }
    match tap.write(&frame).await {
        Ok(()) => {
            TapCounters::bump(&counters.0.punted);
        }
        Err(e) => {
            let failed = TapCounters::bump(&counters.0.punt_write_errors);
            if failed.is_power_of_two() {
                warn!("could not hand a frame to the kernel on {name} ({failed} so far): {e}");
            }
        }
    }
}

/// Whether `frame` is an untagged LLDP frame.
fn is_lldp(frame: &[u8]) -> bool {
    frame.get(12..14) == Some(&net::lldp::ETHTYPE.as_u16().to_be_bytes()[..])
}

/// What gives a tap the identity of its port.
///
/// The kernel, through netlink, but for tests of what [`dress_taps`] promises around it, which need
/// dressings that are slow, or fail, on demand.
trait Dresser {
    /// Give the tap of `identity`'s port the port's MAC and MTU, and bring it up. Returns whether it
    /// took them, as [`dress_one`] does.
    fn dress(&self, identity: &PortIdentity) -> impl Future<Output = bool> + Send;
}

impl Dresser for Arc<rtnetlink::Handle> {
    fn dress(&self, identity: &PortIdentity) -> impl Future<Output = bool> + Send {
        dress_one(self, identity)
    }
}

/// Give each tap the MAC and MTU of the port it stands for, and bring it up.
///
/// This cannot happen when the tap is created: the ports are not up then, and a port's MAC and MTU
/// are things the PMD reports rather than things the configuration states. So the datapath reports
/// each port as it comes up and this applies it.
async fn dress_taps(
    taps: impl Dresser,
    mut reports: mpsc::Receiver<Report>,
    published: HashMap<InterfaceName, watch::Sender<Option<PortIdentity>>>,
    dressed: watch::Sender<bool>,
    // Cancelled when shutdown begins, long before management is drained.
    shutdown: CancellationToken,
    // Cancelled when the bridge goes, with management or before.
    cancel: CancellationToken,
) {
    let shutting_down = || shutdown.is_cancelled() || cancel.is_cancelled();
    let (mut reported, mut undressed) = (0usize, 0usize);
    let finished = loop {
        // Shutting down wins over a report: the taps of a dataplane that is going away are not said
        // to be dressed, which would let management apply a config as it goes.
        let next = tokio::select! {
            biased;
            () = shutdown.cancelled() => None,
            () = cancel.cancelled() => None,
            report = reports.recv() => report,
        };
        let identity = match next {
            Some(Report::Port(identity)) => identity,
            Some(Report::Finished) => break true,
            None => break false,
        };
        if let Some(port) = published.get(&identity.name) {
            port.send_replace(Some(identity.clone()));
        } else {
            warn!(
                "the datapath reported an identity for {}, a port the bridge does not hold",
                identity.name
            );
        }

        reported += 1;
        // Shutting down wins over a dressing too, which may never end: management hears that the
        // taps will not be dressed without waiting for it. What the dressing already did to the
        // tap stays done.
        let dressing = taps.dress(&identity);
        let tap_dressed = tokio::select! {
            biased;
            () = shutdown.cancelled() => break false,
            () = cancel.cancelled() => break false,
            tap_dressed = dressing => tap_dressed,
        };
        if !tap_dressed {
            undressed += 1;
        }
    };
    // The reports come in order, so every port reported before the datapath said it was done has
    // been dressed, or failed to be. Shutdown may have come as the last one was dressed.
    if finished && !shutting_down() {
        if undressed == 0 {
            info!("the taps of all {reported} reported port(s) are dressed");
        } else {
            error!(
                "{undressed} of the taps of the {reported} reported port(s) could not be dressed; \
                 configurations will be applied with them as they are"
            );
        }
        dressed.send_replace(true);
    } else if !finished && !shutting_down() {
        error!(
            "the datapath stopped before reporting all its ports; no configuration but the blank \
             one will be applied"
        );
    }
    // Closed while false unless every port was reported, so management does not wait forever.
    drop(dressed);
    // The datapath reports each port once, but what it reported stays true. LLDP watches these
    // identities and stops advertising when one closes, so they are held until management is
    // drained, after the protocols, rather than until the datapath stops talking or shutdown begins.
    cancel.cancelled().await;
    drop(published);
    debug!("tap identity applier stopped");
}

/// Apply one port's identity to its tap, logging what could not be applied.
///
/// The MAC and the MTU are separate requests. A tap that would not take the MTU still needs the MAC
/// and to be up: without those, ARP for the port fails, and a mismatched MTU only limits frame size.
///
/// Returns whether the tap took its port's MAC, and its MTU if the port's is known.
async fn dress_one(netlink: &rtnetlink::Handle, identity: &PortIdentity) -> bool {
    use futures::TryStreamExt;
    use rtnetlink::LinkUnspec;

    let name = &identity.name;

    // Resolved to an index rather than addressed by name, so that a tap which vanished is a clear
    // error here rather than a `RTM_SETLINK` the kernel quietly applies to nothing.
    let index = match netlink
        .link()
        .get()
        .match_name(name.to_string())
        .execute()
        .try_next()
        .await
    {
        Ok(Some(link)) => link.header.index,
        Ok(None) => {
            error!("tap {name} is gone, so it cannot take its port's identity");
            return false;
        }
        Err(e) => {
            error!("could not look up tap {name} to give it its port's identity: {e}");
            return false;
        }
    };

    if let Err(e) = netlink
        .link()
        .set(
            LinkUnspec::new_with_index(index)
                .address(identity.mac.inner().0.to_vec())
                .up()
                .build(),
        )
        .execute()
        .await
    {
        error!(
            "could not give tap {name} its port's MAC {} and bring it up: {e}. ARP for this port \
             will not resolve and no adjacency will form.",
            identity.mac
        );
        return false;
    }
    info!("tap {name} is up with its port's MAC {}", identity.mac);

    let Some(mtu) = identity.mtu else {
        warn!("the MTU of the port behind tap {name} is unknown; the tap keeps its own");
        return true;
    };
    match netlink
        .link()
        .set(
            LinkUnspec::new_with_index(index)
                .mtu(u32::from(mtu))
                .build(),
        )
        .execute()
        .await
    {
        Ok(()) => {
            info!("tap {name} has its port's MTU {mtu}");
            true
        }
        Err(e) => {
            error!(
                "could not give tap {name} its port's MTU {mtu}: {e}. Frames the kernel sends \
                 larger than the port allows will be dropped."
            );
            false
        }
    }
}

/// What [`dress_taps`] promises management, whatever the datapath reports, however long dressing
/// takes, and whenever the dataplane shuts down: the taps are said to be dressed only once the
/// datapath has finished reporting and every tap it reported has been dressed or failed to be, never
/// once shutdown has begun, and the question is always settled one way or the other: by shutdown, if
/// a dressing never ends.
#[cfg(test)]
mod dress_taps_properties {
    use super::{DatapathEnds, Dresser, PortIdentity, Report, Reporting, dress_taps};
    use bolero::{Driver, ValueGenerator};
    use concurrency::sync::{Arc, Mutex};
    use lifecycle::CancellationToken;
    use net::eth::mac::{Mac, SourceMac};
    use net::interface::InterfaceName;
    use std::collections::HashMap;
    use std::ops::Bound::Included;
    use std::time::Duration;
    use tokio::sync::{mpsc, watch};

    const NUM_PORTS: u8 = 3;
    const MAX_STEPS: u8 = 16;
    /// The longest a dressing or a pause of the datapath takes, in milliseconds of paused time.
    const MAX_DELAY_MS: u8 = 20;

    fn name(port: usize) -> InterfaceName {
        InterfaceName::try_from(format!("dp{port}")).unwrap()
    }

    fn port_of(name: &InterfaceName) -> usize {
        name.as_ref()
            .strip_prefix("dp")
            .and_then(|n| n.parse().ok())
            .unwrap()
    }

    fn identity(port: usize) -> PortIdentity {
        PortIdentity {
            name: name(port),
            mac: SourceMac::new(Mac([0x02, 0, 0, 0, 0, u8::try_from(port).unwrap() + 1])).unwrap(),
            mtu: Some(1500),
            hardware: None,
            datapath_index: None,
            pci_address: None,
        }
    }

    /// How the dressing of a port goes.
    #[derive(Debug, Clone, Copy)]
    struct Dressing {
        delay_ms: u8,
        succeeds: bool,
        /// The dressing never ends, as a netlink request with no answer would not.
        hangs: bool,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Logged {
        Started(usize),
        Ended(usize),
    }

    /// Taps that take their time, and may fail, as the schedule says. They check, as they are
    /// dressed, that nobody has been told they already are.
    struct FakeTaps {
        dressings: [Dressing; NUM_PORTS as usize],
        dressed: watch::Receiver<bool>,
        log: Arc<Mutex<Vec<Logged>>>,
    }

    impl Dresser for FakeTaps {
        fn dress(&self, identity: &PortIdentity) -> impl Future<Output = bool> + Send {
            let port = port_of(&identity.name);
            let Dressing {
                delay_ms,
                succeeds,
                hangs,
            } = self.dressings[port];
            let dressed = self.dressed.clone();
            let log = self.log.clone();
            async move {
                assert!(
                    !*dressed.borrow(),
                    "the taps were said to be dressed before dp{port} was"
                );
                log.lock().push(Logged::Started(port));
                tokio::time::sleep(Duration::from_millis(u64::from(delay_ms))).await;
                if hangs {
                    std::future::pending::<()>().await;
                }
                assert!(
                    !*dressed.borrow(),
                    "the taps were said to be dressed while dp{port} was being dressed"
                );
                log.lock().push(Logged::Ended(port));
                succeeds
            }
        }
    }

    /// What the datapath, and the dataplane around it, do.
    #[derive(Debug, Clone, Copy)]
    enum Step {
        Report(usize),
        Pause {
            ms: u8,
        },
        FinishReporting,
        /// The driver fails, and its ends go.
        DropEnds,
        /// Shutdown begins: at the root, as a signal or a fatal error starts it, or with the
        /// bridge's own token, as when management is drained or the bridge dropped.
        Shutdown {
            through_root: bool,
        },
    }

    #[derive(Debug, Clone)]
    struct Schedule {
        dressings: [Dressing; NUM_PORTS as usize],
        steps: Vec<Step>,
    }

    #[derive(Debug, Clone, Copy, Default)]
    struct Schedules;

    impl ValueGenerator for Schedules {
        type Output = Schedule;

        fn generate<D: Driver>(&self, driver: &mut D) -> Option<Schedule> {
            let mut dressings = [Dressing {
                delay_ms: 0,
                succeeds: true,
                hangs: false,
            }; NUM_PORTS as usize];
            for dressing in &mut dressings {
                *dressing = Dressing {
                    delay_ms: driver.gen_u8(Included(&0), Included(&MAX_DELAY_MS))?,
                    succeeds: driver.produce::<bool>()?,
                    // rarely, so most schedules still see the taps dressed
                    hangs: driver.gen_u8(Included(&0), Included(&7))? == 0,
                };
            }
            let len = driver.gen_u8(Included(&0), Included(&MAX_STEPS))?;
            let steps = (0..len)
                .map(|_| {
                    Some(match driver.gen_u8(Included(&0), Included(&5))? {
                        // reports come most often, as they do
                        0 | 1 => Step::Report(usize::from(
                            driver.gen_u8(Included(&0), Included(&(NUM_PORTS - 1)))?,
                        )),
                        2 => Step::Pause {
                            ms: driver.gen_u8(Included(&0), Included(&MAX_DELAY_MS))?,
                        },
                        3 => Step::FinishReporting,
                        4 => Step::DropEnds,
                        _ => Step::Shutdown {
                            through_root: driver.produce::<bool>()?,
                        },
                    })
                })
                .collect::<Option<_>>()?;
            Some(Schedule { dressings, steps })
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Ending {
        /// The datapath said it had finished, after shutdown began or not.
        Finished { after_shutdown: bool },
        /// The driver's ends went without saying so.
        Dropped,
    }

    /// What happened, as the datapath and management saw it.
    #[derive(Debug, Default)]
    struct Outcome {
        /// The ports reported, in order, each once, before reporting finished or the ends went.
        reported: Vec<usize>,
        /// How reporting ended, if it did before the driver returned.
        ending: Option<Ending>,
        shut_down: bool,
        /// Whether management was told, before shutdown, that the taps were dressed (`Some(true)`)
        /// or that they will not be (`Some(false)`).
        settled: Option<bool>,
        /// Whether management heard how it ended once shutdown had begun, if it had, however long
        /// the dressings take.
        settled_on_shutdown: Option<bool>,
        /// Whether the taps were ever said to be dressed.
        said_dressed: bool,
        /// Whether the identities reported were still published until the bridge's own token
        /// was cancelled.
        identities_held: bool,
        log: Vec<Logged>,
        published: Vec<bool>,
    }

    /// The datapath's ends, as the bridge makes them, with only what reporting needs.
    fn datapath_ends() -> (DatapathEnds, mpsc::Receiver<Report>) {
        let (ports, reports) = mpsc::channel(usize::from(NUM_PORTS) + 1);
        let finished = ports.clone().try_reserve_owned().unwrap();
        let ends = DatapathEnds {
            ports: HashMap::new(),
            reporting: Some(Reporting { ports, finished }),
            links: HashMap::new(),
        };
        (ends, reports)
    }

    /// Whether a dressing that never ends was reached, or may yet be.
    fn hangs(schedule: &Schedule, reported: &[usize]) -> bool {
        reported.iter().any(|port| schedule.dressings[*port].hangs)
    }

    /// Wait, as management does, to hear how dressing the taps went.
    async fn hear(dressed: &mut watch::Receiver<bool>, hung: bool, outcome: &mut Outcome) {
        if outcome.shut_down {
            // the watch closes, whether or not it turned true first
            outcome.settled_on_shutdown = Some(
                tokio::time::timeout(Duration::from_secs(3600), dressed.wait_for(|_| false))
                    .await
                    .is_ok(),
            );
        } else if !hung {
            // however long the dressings take, management hears how it ended
            let settled = tokio::time::timeout(
                Duration::from_secs(3600),
                dressed.wait_for(|dressed| *dressed),
            )
            .await
            .unwrap_or_else(|_| panic!("management never heard whether the taps are dressed"))
            .map(|dressed| *dressed);
            outcome.settled = Some(settled.is_ok());
        }
    }

    fn run(schedule: &Schedule) -> Outcome {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let (ends, reports) = datapath_ends();
            let mut ends = Some(ends);
            let (published_tx, published_rx): (HashMap<_, _>, Vec<_>) = (0..usize::from(NUM_PORTS))
                .map(|port| {
                    let (tx, rx) = watch::channel(None);
                    ((name(port), tx), rx)
                })
                .unzip();
            let (dressed_tx, mut dressed) = watch::channel(false);
            let log = Arc::new(Mutex::new(Vec::new()));
            let taps = FakeTaps {
                dressings: schedule.dressings,
                dressed: dressed.clone(),
                log: log.clone(),
            };
            let root = CancellationToken::new();
            let cancel = CancellationToken::new();
            let bridge = tokio::spawn(dress_taps(
                taps,
                reports,
                published_tx,
                dressed_tx,
                root.clone(),
                cancel.clone(),
            ));

            let mut outcome = Outcome::default();
            for step in &schedule.steps {
                match *step {
                    Step::Report(port) => {
                        // each port is reported once, and only while the ends are there to say so
                        if let Some(ends) = &ends
                            && ends.reporting.is_some()
                            && !outcome.reported.contains(&port)
                        {
                            ends.report(identity(port));
                            outcome.reported.push(port);
                        }
                    }
                    Step::Pause { ms } => {
                        tokio::time::sleep(Duration::from_millis(u64::from(ms))).await;
                    }
                    Step::FinishReporting => {
                        if let Some(ends) = &mut ends
                            && ends.reporting.is_some()
                        {
                            ends.finish_reporting();
                            outcome.ending = Some(Ending::Finished {
                                after_shutdown: outcome.shut_down,
                            });
                        }
                    }
                    Step::DropEnds => {
                        if ends.take().is_some() && outcome.ending.is_none() {
                            outcome.ending = Some(Ending::Dropped);
                        }
                    }
                    Step::Shutdown { through_root } => {
                        if through_root {
                            root.cancel();
                        } else {
                            cancel.cancel();
                        }
                        outcome.shut_down = true;
                    }
                }
            }
            // the driver returns
            if ends.take().is_some() && outcome.ending.is_none() {
                outcome.ending = Some(Ending::Dropped);
            }
            hear(
                &mut dressed,
                hangs(schedule, &outcome.reported),
                &mut outcome,
            )
            .await;
            // Whatever happened, what was reported stays published until the bridge goes: LLDP
            // keeps advertising through the drain.
            tokio::time::sleep(Duration::from_secs(3600)).await;
            outcome.identities_held =
                cancel.is_cancelled() || published_rx.iter().all(|rx| rx.has_changed().is_ok());
            cancel.cancel();
            tokio::time::timeout(Duration::from_secs(3600), bridge)
                .await
                .unwrap_or_else(|_| panic!("the bridge did not stop once its token was cancelled"))
                .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()));
            outcome.said_dressed = *dressed.borrow();
            outcome.log = log.lock().clone();
            outcome.published = published_rx
                .iter()
                .map(|rx| rx.borrow().is_some())
                .collect();
            outcome
        })
    }

    #[test]
    fn the_taps_are_said_to_be_dressed_only_when_they_are() {
        bolero::check!()
            .with_generator(Schedules)
            .cloned()
            .for_each(|schedule: Schedule| {
                let outcome = run(&schedule);
                let context = || format!("{schedule:#?}\n{outcome:#?}");

                // one tap at a time, in the order their ports were reported, each to the end
                let mut expected = Vec::new();
                for port in &outcome.reported {
                    expected.extend([Logged::Started(*port), Logged::Ended(*port)]);
                }
                assert!(
                    expected.starts_with(&outcome.log),
                    "the taps were not dressed one at a time in report order\n{}",
                    context()
                );
                for (port, published) in outcome.published.iter().enumerate() {
                    if outcome.log.contains(&Logged::Started(port)) {
                        assert!(
                            *published,
                            "dp{port} was dressed but not published\n{}",
                            context()
                        );
                    }
                }
                assert!(
                    outcome.identities_held,
                    "the reported identities were withdrawn before the bridge went\n{}",
                    context()
                );

                let finished = outcome.ending
                    == Some(Ending::Finished {
                        after_shutdown: false,
                    });
                if !finished {
                    assert!(
                        !outcome.said_dressed,
                        "the taps were said to be dressed although {}\n{}",
                        if outcome.ending == Some(Ending::Dropped) {
                            "reporting never finished"
                        } else {
                            "the dataplane was shutting down"
                        },
                        context()
                    );
                }
                if outcome.shut_down {
                    assert_eq!(
                        outcome.settled_on_shutdown,
                        Some(true),
                        "management was left waiting after shutdown began\n{}",
                        context()
                    );
                    return;
                }
                if hangs(&schedule, &outcome.reported) {
                    // a dressing that never ends holds the answer back until shutdown, as it must
                    return;
                }
                // with no shutdown, every reported tap is dressed, and management hears the end
                assert_eq!(
                    outcome.settled,
                    Some(finished),
                    "management heard the wrong thing\n{}",
                    context()
                );
                if finished {
                    assert_eq!(
                        outcome.log,
                        expected,
                        "the taps were said to be dressed before all of them were\n{}",
                        context()
                    );
                }
            });
    }
}

#[cfg(test)]
mod test {
    // The bridge itself, against a real kernel.

    use super::{CpBridge, PortIdentity};
    use caps::Capability;
    use fixin::wrap;
    use futures::TryStreamExt;
    use lifecycle::Shutdown;
    use net::eth::mac::{Mac, SourceMac};
    use net::interface::InterfaceName;
    use net::ipv4::UnicastIpv4Addr;
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;
    use test_utils::with_caps;

    /// Run `exec` on a thread of its own, in a network namespace of its own.
    ///
    /// The bridge creates tap devices named after configured interfaces, so it has no business
    /// doing that in a namespace shared with anything real. A private one also means the addresses
    /// and the ARP below cannot reach or be answered by anything outside the test.
    fn in_private_netns<Exec, Fut, Out>(exec: Exec) -> Out
    where
        Exec: (FnOnce() -> Fut) + Send + 'static,
        Fut: Future<Output = Out>,
        Out: Send + 'static,
    {
        std::thread::Builder::new()
            .name("private-netns".to_string())
            .spawn(move || {
                nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).unwrap_or_else(|err| {
                    panic!("failed to create a private network namespace: {err}")
                });
                tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                    .unwrap_or_else(|err| panic!("failed to build tokio runtime: {err}"))
                    .block_on(exec())
            })
            .unwrap_or_else(|err| panic!("failed to spawn netns thread: {err}"))
            .join()
            .unwrap_or_else(|err| std::panic::resume_unwind(err))
    }

    /// An ARP request asking who has `target`, from `sender` at `sender_mac`.
    ///
    /// Hand-built rather than produced by the packet builders, because the point of the test is
    /// what a foreign station puts on the wire: nothing in this crate should get a say in it.
    fn arp_request(sender_mac: SourceMac, sender: UnicastIpv4Addr, target: Ipv4Addr) -> Vec<u8> {
        let (sender_mac, sender) = (sender_mac.inner(), sender.inner());
        let mut frame = Vec::with_capacity(42);
        frame.extend_from_slice(&[0xff; 6]); // destination: broadcast
        frame.extend_from_slice(&sender_mac.0);
        frame.extend_from_slice(&0x0806u16.to_be_bytes()); // ethertype: ARP
        frame.extend_from_slice(&1u16.to_be_bytes()); // hardware type: ethernet
        frame.extend_from_slice(&0x0800u16.to_be_bytes()); // protocol type: IPv4
        frame.push(6); // hardware address length
        frame.push(4); // protocol address length
        frame.extend_from_slice(&1u16.to_be_bytes()); // operation: request
        frame.extend_from_slice(&sender_mac.0);
        frame.extend_from_slice(&sender.octets());
        frame.extend_from_slice(&[0u8; 6]); // target hardware address: unknown
        frame.extend_from_slice(&target.octets());
        frame
    }

    /// The ARP reply this test is waiting for, if `frame` is one.
    ///
    /// Filtered rather than asserted on the first frame that arrives, because bringing a link up
    /// makes the kernel emit IPv6 multicast listener reports and router solicitations of its own,
    /// and which of those land first is not something a test may depend on.
    fn arp_reply_from(frame: &[u8], sender: Ipv4Addr) -> Option<Mac> {
        if frame.len() < 42 {
            return None;
        }
        if u16::from_be_bytes([frame[12], frame[13]]) != 0x0806 {
            return None;
        }
        if u16::from_be_bytes([frame[20], frame[21]]) != 2 {
            return None; // not a reply
        }
        if Ipv4Addr::new(frame[28], frame[29], frame[30], frame[31]) != sender {
            return None;
        }
        Some(Mac([
            frame[22], frame[23], frame[24], frame[25], frame[26], frame[27],
        ]))
    }

    /// Verify both bridge directions using the kernel's ARP responder.
    /// Create a tap in a private namespace, report its MAC/MTU, assign an address,
    /// and punt an ARP request. Its reply must arrive on the injection queue.
    #[n_vm::test]
    #[wrap(with_caps([Capability::CAP_NET_ADMIN, Capability::CAP_SYS_ADMIN]))]
    fn a_punted_frame_reaches_the_kernel_and_its_answer_comes_back() {
        const PORT_NAME: &str = "dp0";
        /// The MAC the datapath will report for the port. Locally administered, so it cannot
        /// collide with a real device.
        const PORT_MAC: Mac = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        const PEER_MAC: Mac = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        const OURS: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 1);
        const PEER: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);
        const MTU: u16 = 1500;

        in_private_netns(|| async {
            let handle = tokio::runtime::Handle::current();
            let shutdown = Shutdown::new();
            let name = InterfaceName::try_from(PORT_NAME).unwrap();

            let (bridge, mut ends) =
                CpBridge::create(&handle, &shutdown.mgmt, std::iter::once(name.clone()))
                    .unwrap_or_else(|e| panic!("could not build the control-plane bridge: {e}"));

            assert_eq!(
                bridge.taps().len(),
                1,
                "the bridge should be holding exactly the one tap it was asked for"
            );

            let mut queues = ends
                .take(&name)
                .unwrap_or_else(|| panic!("the bridge made no queues for {PORT_NAME}"));
            let mut inject = queues
                .inject
                .take()
                .unwrap_or_else(|| panic!("the bridge made no injection queue for {PORT_NAME}"));

            // What the datapath reports once its ports are up. Applying it is asynchronous, so the
            // address below is what waits for it: `addr add` needs the link to exist, and the ARP
            // needs it to be up with the right MAC.
            ends.report(PortIdentity {
                name: name.clone(),
                mac: SourceMac::new(PORT_MAC).unwrap(),
                mtu: Some(MTU),
                hardware: None,
                datapath_index: None,
                pci_address: None,
            });

            // report link as up
            let link = ends
                .take_link(&name)
                .expect("the bridge did not create link state for PORT_NAME");
            link.send_replace(lldp::Link::Up);

            let (connection, netlink, _) = rtnetlink::new_connection().unwrap();
            tokio::spawn(connection);

            // Retried, because dressing the tap runs on a task of its own and the address cannot be
            // added until it has finished bringing the link up.
            let mut added = None;
            for _ in 0..50 {
                let index = netlink
                    .link()
                    .get()
                    .match_name(PORT_NAME.to_string())
                    .execute()
                    .try_next()
                    .await
                    .ok()
                    .flatten()
                    .map(|link| link.header.index);
                if let Some(index) = index
                    && netlink
                        .address()
                        .add(index, IpAddr::V4(OURS), 24)
                        .execute()
                        .await
                        .is_ok()
                {
                    added = Some(index);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(
                added.is_some(),
                "could not give {PORT_NAME} an address; the bridge never brought its tap up"
            );

            // The control worker punting a frame its control queue received on this port. (The
            // LLDP test below punts the way a data worker does.)
            queues
                .control
                .send(arp_request(
                    SourceMac::new(PEER_MAC).unwrap(),
                    UnicastIpv4Addr::new(PEER).unwrap(),
                    OURS,
                ))
                .await
                .unwrap_or_else(|e| panic!("nothing is reading the punt queue: {e}"));

            // The kernel's answer, on its way to the wire.
            let reply_mac = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let frame = inject
                        .recv()
                        .await
                        .unwrap_or_else(|| panic!("the injection queue closed"));
                    if let Some(mac) = arp_reply_from(&frame, OURS) {
                        return mac;
                    }
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "no ARP reply for {OURS} arrived on the injection queue. Either the punted \
                     request never reached the kernel or its answer never came back, and either \
                     way no peer would ever resolve this port."
                )
            });

            assert_eq!(
                reply_mac, PORT_MAC,
                "the kernel answered ARP with the tap's own MAC rather than the port's, so the \
                 peer would send to an address this port does not answer to"
            );

            // The taps go with the bridge, which is what keeps a dead dataplane from stranding a
            // device on a name the real interface will want back.
            drop(bridge);
        });
    }

    /// A tap that gets its port's identity neither loses any of its addresses nor changes its
    /// admin or operational state, even when it is already up and addressed, as zebra leaves it
    /// when FRR is configured before the port is reported.
    #[n_vm::test]
    #[wrap(with_caps([Capability::CAP_NET_ADMIN, Capability::CAP_SYS_ADMIN]))]
    fn taking_a_port_identity_keeps_the_tap_addresses_and_state() {
        use rtnetlink::LinkUnspec;
        use rtnetlink::packet_route::link::{LinkAttribute, LinkFlags, LinkMessage, State};
        use std::net::Ipv6Addr;

        const PORT_NAME: &str = "dp0";
        const PORT_MAC: Mac = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        const MTU: u16 = 1400;
        const OURS_V4: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 1);
        const OURS_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

        in_private_netns(|| async {
            let handle = tokio::runtime::Handle::current();
            let shutdown = Shutdown::new();
            let name = InterfaceName::try_from(PORT_NAME).unwrap();
            let (bridge, ends) =
                CpBridge::create(&handle, &shutdown.mgmt, std::iter::once(name.clone()))
                    .unwrap_or_else(|e| panic!("could not build the control-plane bridge: {e}"));
            let index = bridge
                .taps()
                .get(&name)
                .unwrap_or_else(|| panic!("the bridge holds no tap named {PORT_NAME}"))
                .index()
                .to_u32();

            let (connection, netlink, _) = rtnetlink::new_connection().unwrap();
            tokio::spawn(connection);

            let get_link = async || -> LinkMessage {
                netlink
                    .link()
                    .get()
                    .match_index(index)
                    .execute()
                    .try_next()
                    .await
                    .unwrap_or_else(|e| panic!("could not look {PORT_NAME} up: {e}"))
                    .unwrap_or_else(|| panic!("{PORT_NAME} is gone"))
            };
            // Admin state, and the operational state the kernel reports.
            let states = |link: &LinkMessage| -> (bool, Option<State>) {
                let admin_up = link.header.flags.contains(LinkFlags::Up);
                let oper = link.attributes.iter().find_map(|attr| match attr {
                    LinkAttribute::OperState(state) => Some(*state),
                    _ => None,
                });
                (admin_up, oper)
            };

            // What zebra does before the port is reported: bring the tap up and address it.
            netlink
                .link()
                .set(LinkUnspec::new_with_index(index).up().build())
                .execute()
                .await
                .unwrap_or_else(|e| panic!("could not bring {PORT_NAME} up: {e}"));
            for (address, len) in [(IpAddr::V4(OURS_V4), 24), (IpAddr::V6(OURS_V6), 64)] {
                netlink
                    .address()
                    .add(index, address, len)
                    .execute()
                    .await
                    .unwrap_or_else(|e| panic!("could not give {PORT_NAME} {address}: {e}"));
            }

            let before = states(&get_link().await);
            assert!(
                before.0,
                "{PORT_NAME} should be administratively up before it is dressed"
            );

            ends.report(PortIdentity {
                name: name.clone(),
                mac: SourceMac::new(PORT_MAC).unwrap(),
                mtu: Some(MTU),
                hardware: None,
                datapath_index: None,
                pci_address: None,
            });

            // Applying the identity is asynchronous: wait for the MAC to change.
            let mut dressed = None;
            for _ in 0..50 {
                let link = get_link().await;
                if link.attributes.iter().any(
                    |attr| matches!(attr, LinkAttribute::Address(mac) if mac[..] == PORT_MAC.0),
                ) {
                    dressed = Some(link);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let dressed =
                dressed.unwrap_or_else(|| panic!("{PORT_NAME} never took its port's MAC"));

            assert_eq!(
                states(&dressed),
                before,
                "taking its port's identity changed the (admin, oper) state of {PORT_NAME}"
            );

            for address in [IpAddr::V4(OURS_V4), IpAddr::V6(OURS_V6)] {
                let kept = netlink
                    .address()
                    .get()
                    .set_link_index_filter(index)
                    .set_address_filter(address)
                    .execute()
                    .try_next()
                    .await
                    .unwrap_or_else(|e| panic!("could not list the addresses of {PORT_NAME}: {e}"));
                assert!(
                    kept.is_some(),
                    "{PORT_NAME} lost {address} when it took its port's identity; nothing would \
                     put it back, and the control plane would not be reachable on it"
                );
            }

            drop(bridge);
        });
    }

    /// Management waits for the taps to be dressed before building configs from them, so the
    /// bridge must not say they are until the datapath has reported every port and each reported
    /// tap wears its port's MAC and MTU, and is up.
    #[n_vm::test]
    #[wrap(with_caps([Capability::CAP_NET_ADMIN, Capability::CAP_SYS_ADMIN]))]
    fn the_taps_are_dressed_once_every_port_is_reported_and_applied() {
        use rtnetlink::packet_route::link::{LinkAttribute, LinkFlags, LinkMessage};

        const PORTS: [(&str, Mac); 2] = [
            ("dp0", Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x07])),
            ("dp1", Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x08])),
        ];
        // Not what the kernel gives a tap, so that the MTU is seen to be applied too.
        const MTU: u16 = 1400;

        /// Whether `link` wears the identity of its port, and is up.
        fn is_dressed(link: &LinkMessage, mac: Mac) -> bool {
            let has = |wanted: &dyn Fn(&LinkAttribute) -> bool| link.attributes.iter().any(wanted);
            link.header.flags.contains(LinkFlags::Up)
                && has(&|attr| matches!(attr, LinkAttribute::Address(m) if m[..] == mac.0))
                && has(&|attr| matches!(attr, LinkAttribute::Mtu(m) if *m == u32::from(MTU)))
        }

        in_private_netns(|| async {
            let handle = tokio::runtime::Handle::current();
            let shutdown = Shutdown::new();
            let names = PORTS.map(|(name, _)| InterfaceName::try_from(name).unwrap());
            let (bridge, mut ends) = CpBridge::create(&handle, &shutdown.mgmt, names.clone())
                .unwrap_or_else(|e| panic!("could not build the control-plane bridge: {e}"));
            let mut dressed = bridge.taps_dressed();

            let (connection, netlink, _) = rtnetlink::new_connection().unwrap();
            tokio::spawn(connection);
            let get_link = async |name: &InterfaceName| -> LinkMessage {
                let index = bridge
                    .taps()
                    .get(name)
                    .unwrap_or_else(|| panic!("the bridge holds no tap named {name}"))
                    .index()
                    .to_u32();
                netlink
                    .link()
                    .get()
                    .match_index(index)
                    .execute()
                    .try_next()
                    .await
                    .unwrap_or_else(|e| panic!("could not look {name} up: {e}"))
                    .unwrap_or_else(|| panic!("{name} is gone"))
            };
            let report = |name: &InterfaceName, mac: Mac| {
                ends.report(PortIdentity {
                    name: name.clone(),
                    mac: SourceMac::new(mac).unwrap(),
                    mtu: Some(MTU),
                    hardware: None,
                    datapath_index: None,
                    pci_address: None,
                });
            };

            // A dressed tap does not make the taps dressed: more ports may still be reported.
            let (first, first_mac) = (&names[0], PORTS[0].1);
            report(first, first_mac);
            tokio::time::timeout(Duration::from_secs(5), async {
                while !is_dressed(&get_link(first).await, first_mac) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{first} was not dressed in 5 seconds"));
            assert!(
                !*dressed.borrow(),
                "the taps were said to be dressed before reporting finished"
            );

            // The last port is still being dressed when reporting finishes.
            let (last, last_mac) = (&names[1], PORTS[1].1);
            report(last, last_mac);
            ends.finish_reporting();
            tokio::time::timeout(Duration::from_secs(5), dressed.wait_for(|dressed| *dressed))
                .await
                .unwrap_or_else(|_| panic!("the taps were not said to be dressed in 5 seconds"))
                .unwrap_or_else(|e| {
                    panic!("the bridge stopped saying if the taps are dressed: {e}")
                });
            for (name, (_, mac)) in names.iter().zip(PORTS) {
                assert!(
                    is_dressed(&get_link(name).await, mac),
                    "the taps were said to be dressed before {name} was"
                );
            }

            drop(bridge);
        });
    }

    /// A tap that cannot be dressed is logged, and keeps what the kernel gave it: it does not keep
    /// management from applying configurations.
    #[n_vm::test]
    #[wrap(with_caps([Capability::CAP_NET_ADMIN, Capability::CAP_SYS_ADMIN]))]
    fn a_tap_that_cannot_be_dressed_does_not_hold_management_back() {
        in_private_netns(|| async {
            let handle = tokio::runtime::Handle::current();
            let shutdown = Shutdown::new();
            let name = InterfaceName::try_from("dp0").unwrap();
            let (bridge, mut ends) =
                CpBridge::create(&handle, &shutdown.mgmt, std::iter::once(name))
                    .unwrap_or_else(|e| panic!("could not build the control-plane bridge: {e}"));
            let mut dressed = bridge.taps_dressed();
            // No tap has this name, so there is no tap to dress.
            ends.report(PortIdentity {
                name: InterfaceName::try_from("dp9").unwrap(),
                mac: SourceMac::new(Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x09])).unwrap(),
                mtu: None,
                hardware: None,
                datapath_index: None,
                pci_address: None,
            });
            ends.finish_reporting();
            tokio::time::timeout(Duration::from_secs(5), dressed.wait_for(|dressed| *dressed))
                .await
                .unwrap_or_else(|_| panic!("the taps were not said to be dressed in 5 seconds"))
                .unwrap_or_else(|e| {
                    panic!("the bridge stopped saying if the taps are dressed: {e}")
                });
            drop(bridge);
        });
    }

    /// A dataplane that shuts down as the datapath finishes reporting is going away: its taps are
    /// not said to be dressed, which would let management apply a config as it goes. Shutdown
    /// begins at the root, as a signal or a fatal error starts it, and reaches management last.
    #[n_vm::test]
    #[wrap(with_caps([Capability::CAP_NET_ADMIN, Capability::CAP_SYS_ADMIN]))]
    fn shutting_down_as_reporting_finishes_says_the_taps_will_not_be_dressed() {
        in_private_netns(|| async {
            let handle = tokio::runtime::Handle::current();
            let shutdown = Shutdown::new();
            let name = InterfaceName::try_from("dp0").unwrap();
            let (bridge, mut ends) =
                CpBridge::create(&handle, &shutdown.mgmt, std::iter::once(name))
                    .unwrap_or_else(|e| panic!("could not build the control-plane bridge: {e}"));
            let mut dressed = bridge.taps_dressed();
            // Both are ready by the time the bridge looks.
            shutdown.root.cancel();
            ends.finish_reporting();
            let outcome =
                tokio::time::timeout(Duration::from_secs(5), dressed.wait_for(|dressed| *dressed))
                    .await
                    .unwrap_or_else(|_| panic!("the bridge said nothing in 5 seconds"))
                    .map(|dressed| *dressed);
            assert!(
                outcome.is_err(),
                "the taps were said to be dressed as the dataplane shut down"
            );
            drop(bridge);
        });
    }

    /// A driver that fails before reporting all its ports drops its ends without finishing: the
    /// taps will not be dressed, and management must hear so rather than wait forever, or apply a
    /// configuration to undressed taps.
    #[n_vm::test]
    #[wrap(with_caps([Capability::CAP_NET_ADMIN, Capability::CAP_SYS_ADMIN]))]
    fn dropping_the_datapath_ends_says_the_taps_will_not_be_dressed() {
        in_private_netns(|| async {
            let handle = tokio::runtime::Handle::current();
            let shutdown = Shutdown::new();
            let name = InterfaceName::try_from("dp0").unwrap();
            let (bridge, ends) = CpBridge::create(&handle, &shutdown.mgmt, std::iter::once(name))
                .unwrap_or_else(|e| panic!("could not build the control-plane bridge: {e}"));
            let mut dressed = bridge.taps_dressed();
            drop(ends);
            let outcome =
                tokio::time::timeout(Duration::from_secs(5), dressed.wait_for(|dressed| *dressed))
                    .await
                    .unwrap_or_else(|_| panic!("the bridge said nothing in 5 seconds"))
                    .map(|dressed| *dressed);
            assert!(
                outcome.is_err(),
                "the taps were said to be dressed when no port was reported"
            );
            assert!(!*dressed.borrow());
            drop(bridge);
        });
    }

    /// The whole LLDP path short of a NIC: once the datapath reports a port up, LLDP frames naming it
    /// arrive on the port's injection queue, under the dataplane's own name until a config names the
    /// gateway, and stopping retracts them.
    #[n_vm::test]
    #[wrap(with_caps([Capability::CAP_NET_ADMIN, Capability::CAP_SYS_ADMIN]))]
    fn a_gateway_advertises_on_a_port_that_is_up() {
        use lldp::Link;
        use net::headers::Headers;
        use net::lldp::{ChassisId, IdOctets, Lldpdu, OptionalTlv, PortId, Text};
        use net::parse::Parse;
        use tokio::sync::watch;

        const PORT_NAME: &str = "dp0";

        /// The next LLDP frame on `inject`, skipping whatever the kernel sends through the tap.
        async fn next_lldpdu(inject: &mut crate::drivers::cpbridge::InjectReceiver) -> Lldpdu {
            let next = async {
                loop {
                    let frame = inject.recv().await.expect("the injection queue closed");
                    if frame.get(12..14) != Some(&[0x88, 0xcc][..]) {
                        continue;
                    }
                    let (mut headers, _) = Headers::parse(&frame).expect("an LLDP frame parses");
                    return *headers
                        .take_lldp()
                        .expect("an LLDP frame carries an LLDPDU");
                }
            };
            tokio::time::timeout(Duration::from_secs(10), next)
                .await
                .expect("no LLDP frame arrived")
        }

        in_private_netns(|| async {
            let handle = tokio::runtime::Handle::current();
            let shutdown = Shutdown::new();
            let name = InterfaceName::try_from(PORT_NAME).unwrap();
            let (bridge, mut ends) =
                CpBridge::create(&handle, &shutdown.mgmt, std::iter::once(name.clone()))
                    .unwrap_or_else(|e| panic!("could not build the control-plane bridge: {e}"));
            let mut inject = ends.take(&name).unwrap().inject.take().unwrap();
            let link = ends.take_link(&name).unwrap();

            let (_management, management) = watch::channel(None);
            let _new_neighbors = crate::lldp_agent::start(
                &handle,
                &shutdown.mgmt,
                bridge.ports(),
                "dp-test",
                &management,
            );

            ends.report(PortIdentity {
                name: name.clone(),
                mac: SourceMac::new(Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x01])).unwrap(),
                mtu: Some(1500),
                hardware: Some("0000:00:00.0 (test)".to_string()),
                datapath_index: None,
                pci_address: None,
            });
            link.send_replace(Link::Up);

            // Advertised under the dataplane's own name.
            let pdu = next_lldpdu(&mut inject).await;
            assert!(
                pdu.optional()
                    .contains(&OptionalTlv::SystemName(Text::new(b"dp-test").unwrap()))
            );
            assert_eq!(
                *pdu.chassis_id(),
                ChassisId::LocallyAssigned(IdOctets::new(b"dp-test").unwrap())
            );
            assert_eq!(
                *pdu.port_id(),
                PortId::InterfaceName(IdOctets::new(PORT_NAME.as_bytes()).unwrap())
            );
            assert_eq!(pdu.ttl().as_secs(), 121);
            assert!(pdu.optional().contains(&OptionalTlv::PortDescription(
                Text::new(b"0000:00:00.0 (test)").unwrap()
            )));

            shutdown.mgmt.cancel_token().cancel();
            loop {
                if next_lldpdu(&mut inject).await.ttl().is_shutdown() {
                    break;
                }
            }
            drop(bridge);
        });
    }

    /// The kernel driver reports each port once and drops its end when it has finished starting.
    /// What it reported has to stay published: LLDP stops advertising on a port whose identity
    /// closes, which is how a gateway in vlab came to send nothing at all.
    #[n_vm::test]
    #[wrap(with_caps([Capability::CAP_NET_ADMIN, Capability::CAP_SYS_ADMIN]))]
    fn a_reported_identity_outlives_the_datapath_end() {
        const PORT_NAME: &str = "dp0";

        in_private_netns(|| async {
            let handle = tokio::runtime::Handle::current();
            let shutdown = Shutdown::new();
            let name = InterfaceName::try_from(PORT_NAME).unwrap();
            let (bridge, ends) =
                CpBridge::create(&handle, &shutdown.mgmt, std::iter::once(name.clone()))
                    .unwrap_or_else(|e| panic!("could not build the control-plane bridge: {e}"));
            let mut identity = bridge.ports()[0].identity.clone();

            ends.report(PortIdentity {
                name: name.clone(),
                mac: SourceMac::new(Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x01])).unwrap(),
                mtu: Some(1500),
                hardware: None,
                datapath_index: None,
                pci_address: None,
            });
            drop(ends);

            tokio::time::timeout(Duration::from_secs(10), identity.wait_for(Option::is_some))
                .await
                .expect("the reported identity was never published")
                .expect("the identity closed before it was published");
            // Long enough for the applier to notice that the datapath's end is gone.
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(
                identity.has_changed().is_ok(),
                "the identity closed when the datapath dropped its end"
            );

            shutdown.mgmt.cancel_token().cancel();
            drop(bridge);
        });
    }

    /// The receive half of LLDP against real taps: a neighbour's frame that the datapath punts reaches
    /// the neighbour table, and the port going down forgets it.
    #[n_vm::test]
    #[wrap(with_caps([Capability::CAP_NET_ADMIN, Capability::CAP_SYS_ADMIN]))]
    fn a_punted_lldp_frame_teaches_the_neighbour_table() {
        use lldp::{Advertisement, Link};
        use net::eth::mac::SourceMac;
        use net::lldp::{ChassisId, IdOctets, PortId, TimeToLive};
        use tokio::sync::watch;

        const PORT_NAME: &str = "dp0";

        in_private_netns(|| async {
            let handle = tokio::runtime::Handle::current();
            let shutdown = Shutdown::new();
            let name = InterfaceName::try_from(PORT_NAME).unwrap();
            let (mut bridge, mut ends) =
                CpBridge::create(&handle, &shutdown.mgmt, std::iter::once(name.clone()))
                    .unwrap_or_else(|e| panic!("could not build the control-plane bridge: {e}"));
            let queues = ends.take(&name).unwrap();
            let link = ends.take_link(&name).unwrap();
            link.send_replace(Link::Up);

            let (publish, mut snapshot) =
                watch::channel(crate::lldp_agent::NeighborSnapshot::default());
            let heard = bridge.take_heard().expect("the bridge hears LLDP once");
            crate::lldp_agent::listen(
                &handle,
                &shutdown.mgmt,
                heard,
                bridge.ports(),
                std::collections::HashMap::new(),
                publish,
            );

            let leaf = Advertisement::new(
                SourceMac::new(Mac([0x02, 0, 0, 0, 0, 0x10])).unwrap(),
                ChassisId::LocallyAssigned(IdOctets::new(b"leaf-1").unwrap()),
                PortId::InterfaceName(IdOctets::new(b"Ethernet8").unwrap()),
                [],
            )
            .unwrap();
            queues
                .punt
                .send(leaf.frame(TimeToLive::new(120)))
                .await
                .unwrap();

            let within = Duration::from_secs(10);
            tokio::time::timeout(within, snapshot.wait_for(|s| s.len() == 1))
                .await
                .expect("the neighbour was never learned")
                .unwrap();

            link.send_replace(Link::Down);
            tokio::time::timeout(within, snapshot.wait_for(|s| s.len() == 0))
                .await
                .expect("a downed port kept its neighbour")
                .unwrap();
            drop(bridge);
        });
    }
}

#[cfg(test)]
mod inject_test {
    // The injection queue as LLDP's sink, without a kernel.

    use super::inject_channel;
    use lldp::{FrameSink, Refused};

    #[test]
    fn an_lldp_frame_is_queued_and_rings_an_armed_doorbell() {
        let (mut sender, mut receiver) = inject_channel(1).unwrap();
        let bell = receiver.doorbell();
        assert!(sender.is_drained());
        bell.arm();
        FrameSink::send(&mut sender, vec![1]).unwrap();
        assert!(!sender.is_drained());
        assert!(
            nix::unistd::read(bell.fd(), &mut [0; 8]).is_ok(),
            "an armed doorbell did not ring"
        );
        assert_eq!(FrameSink::send(&mut sender, vec![2]), Err(Refused::Full));
        assert!(
            nix::unistd::read(bell.fd(), &mut [0; 8]).is_err(),
            "a refused frame rang the doorbell"
        );
        assert_eq!(receiver.try_recv().unwrap(), vec![1]);
        assert!(sender.is_drained());
        drop(receiver);
        assert_eq!(FrameSink::send(&mut sender, vec![3]), Err(Refused::Closed));
    }
}
