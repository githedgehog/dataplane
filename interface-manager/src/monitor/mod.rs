// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Broadcasts kernel interface events from the calling thread's network namespace.
//!
//! With an isolated datapath, configured names identify control-plane taps. This
//! monitor sees tap state, not physical link state. Propagating DPDK port state to
//! the taps remains a driver task.

use concurrency::sync::Arc;
use futures::TryStreamExt;
use net::eth::mac::SourceMac;
use net::interface::{InterfaceIndex, InterfaceName, Mtu};

use nix::sys::socket::{setsockopt, sockopt};
use rtnetlink::MulticastGroup;
use rtnetlink::packet_core::{NetlinkMessage, NetlinkPayload};
use rtnetlink::packet_route::RouteNetlinkMessage;
use rtnetlink::packet_route::link::{
    InfoKind, LinkAttribute, LinkFlags, LinkInfo, LinkLayerType, State,
};
use rtnetlink::sys::{AsyncSocket, Socket};

use std::collections::HashMap;
use std::fmt::Display;
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;

#[allow(unused)]
use tracing::{debug, error, info, warn};

/// Whether an [`EthEvent`] reports a link that was added (or changed) or deleted
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EthEventOp {
    Add,
    Del,
}

/// A type representing an event on an Ethernet interface.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct EthEvent {
    op: EthEventOp,
    ifindex: InterfaceIndex,
    ifup: bool,
    iflowerup: bool,
    ifrunning: bool,
    loopback: bool,
    name: InterfaceName,
    oper_state: Option<State>,
    carrier: Option<bool>,
    carrierup: Option<u32>,   // stats
    carrierdown: Option<u32>, // stats
    mac: Option<SourceMac>,
    mtu: Option<Mtu>,
}
impl EthEvent {
    /// Create an event object. Operation defaults to [`EthEventOp::Add`],
    /// but it can be changed calling [`Self::set_op()`] on the returned object.
    #[must_use]
    pub fn new(
        ifindex: InterfaceIndex,
        name: InterfaceName,
        ifup: bool,
        iflowerup: bool,
        ifrunning: bool,
    ) -> Self {
        Self {
            ifindex,
            name,
            ifup,
            iflowerup,
            ifrunning,
            loopback: false,
            oper_state: None,
            carrier: None,
            carrierup: None,
            carrierdown: None,
            mac: None,
            mtu: None,
            op: EthEventOp::Add,
        }
    }

    /// Create an event that reports the deletion of a link
    #[must_use]
    pub fn del(ifindex: InterfaceIndex, name: InterfaceName) -> Self {
        EthEvent::new(ifindex, name, false, false, false).set_op(EthEventOp::Del)
    }

    #[must_use]
    pub fn set_carrier(mut self, carrier: Option<bool>) -> Self {
        self.carrier = carrier;
        self
    }
    #[must_use]
    pub fn set_carrierup(mut self, carrierup: Option<u32>) -> Self {
        self.carrierup = carrierup;
        self
    }
    #[must_use]
    pub fn set_carrierdown(mut self, carrierdown: Option<u32>) -> Self {
        self.carrierdown = carrierdown;
        self
    }
    #[must_use]
    pub fn set_oper_state(mut self, oper_state: Option<State>) -> Self {
        self.oper_state = oper_state;
        self
    }
    #[must_use]
    pub fn set_mac(mut self, mac: Option<SourceMac>) -> Self {
        self.mac = mac;
        self
    }
    #[must_use]
    pub fn set_loopback(mut self, loopback: bool) -> Self {
        self.loopback = loopback;
        self
    }
    #[must_use]
    pub fn set_op(mut self, op: EthEventOp) -> Self {
        self.op = op;
        self
    }
    #[must_use]
    pub fn set_mtu(mut self, mtu: Option<Mtu>) -> Self {
        self.mtu = mtu;
        self
    }

    // ==  Getters == //
    #[must_use]
    pub fn ifindex(&self) -> InterfaceIndex {
        self.ifindex
    }
    #[must_use]
    pub fn name(&self) -> &InterfaceName {
        &self.name
    }
    #[must_use]
    pub fn ifup(&self) -> bool {
        self.ifup
    }
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        self.loopback
    }
    #[must_use]
    pub fn op(&self) -> EthEventOp {
        self.op
    }
    #[must_use]
    pub fn iflowerup(&self) -> bool {
        self.iflowerup
    }
    #[must_use]
    pub fn ifrunning(&self) -> bool {
        self.ifrunning
    }
    #[must_use]
    pub fn oper_state(&self) -> Option<State> {
        self.oper_state
    }
    #[must_use]
    pub fn carrier(&self) -> Option<bool> {
        self.carrier
    }
    #[must_use]
    pub fn carrierup(&self) -> Option<u32> {
        self.carrierup
    }
    #[must_use]
    pub fn carrierdown(&self) -> Option<u32> {
        self.carrierdown
    }
    #[must_use]
    pub fn mac(&self) -> Option<SourceMac> {
        self.mac
    }
    #[must_use]
    pub fn mtu(&self) -> Option<Mtu> {
        self.mtu
    }
}
impl Display for EthEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ifup = if self.ifup { "yes" } else { "no" };
        let ifloup = if self.iflowerup { "yes" } else { "no" };
        let ifrun = if self.ifrunning { "yes" } else { "no" };
        let carrier = self.carrier.map_or("--", |v| if v { "yes" } else { "no" });

        write!(f, "ifindex: {} ifname:{}", self.ifindex, self.name)?;
        if self.op == EthEventOp::Del {
            write!(f, " deleted")?;
        }
        write!(
            f,
            " ifup:{ifup} iflowerup:{ifloup} ifrun:{ifrun} carrier:{carrier}",
        )?;
        if let Some(value) = self.carrierup {
            write!(f, " carrierup:{value}")?;
        }
        if let Some(value) = self.carrierdown {
            write!(f, " carrierdown:{value}")?;
        }
        if let Some(opstate) = self.oper_state {
            write!(f, " opstate:{opstate:?}")?;
        }
        if let Some(mac) = self.mac {
            write!(f, " mac:{mac}")?;
        }
        if let Some(mtu) = self.mtu {
            write!(f, " mtu:{mtu}")?;
        }
        Ok(())
    }
}

/// The size of the netlink socket used by the interface monitor to listen for events
const NL_SOCKET_RCVBUF: usize = 4 * 1024 * 1024; // 4 MB

/// Size the receive buffer of the netlink `socket` to `NL_SOCKET_RCVBUF`.
/// "Forcing" it (`SO_RCVBUFFORCE`) requires `CAP_NET_ADMIN`. Without it, the size requested
/// with `SO_RCVBUF` is capped by `rmem_max`.
fn set_socket_rcvbuf(socket: &Socket) {
    if let Err(e) = setsockopt(socket, sockopt::RcvBufForce, &NL_SOCKET_RCVBUF) {
        debug!("Could not force netlink socket receive buffer size: {e}");
        if let Err(e) = setsockopt(socket, sockopt::RcvBuf, &NL_SOCKET_RCVBUF) {
            warn!("Could not set netlink socket receive buffer size: {e}");
        }
    }
    match socket.get_rx_buf_sz() {
        Ok(size) => info!("Netlink socket receive buffer is {size} bytes"),
        Err(e) => warn!("Could not get netlink socket receive buffer size: {e}"),
    }
}

/// The links known by the monitor indexed by ifindex. This is needed to be able to
/// remove interfaces in case their corresponding netlink messages were lost.
type KnownLinks = HashMap<InterfaceIndex, InterfaceName>;

/// Interface monitor
pub struct InterfaceMonitor {
    tx: broadcast::Sender<EthEvent>,
    ct: CancellationToken,
    /// Whether the monitor has reported the existing links and is subscribed to link events: the
    /// kernel reports every change made after to it.
    ready: watch::Sender<bool>,
}
impl InterfaceMonitor {
    #[must_use]
    pub fn new(ct: CancellationToken) -> Self {
        let (tx, _) = broadcast::channel::<EthEvent>(100);
        let (ready, _) = watch::channel(false);
        Self { tx, ct, ready }
    }
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<EthEvent> {
        self.tx.subscribe()
    }

    /// Whether the monitor is subscribed to link events yet. Before turning true, the monitor
    /// reports the links that exist as if they had just been added. The kernel reports every link
    /// change made after it turns true to the monitor, which forwards it to its subscribers; a subscriber
    /// that falls too far behind still loses the oldest events (see [`broadcast`]).
    ///
    /// Closes without turning true once the monitor is dropped before subscribing. [`Self::run`]
    /// holds the monitor until it returns, so it closes then if `run` was given the only
    /// reference.
    #[must_use]
    pub fn readiness(&self) -> watch::Receiver<bool> {
        self.ready.subscribe()
    }

    /// Wait until the monitor is subscribed to link events.
    #[cfg(test)]
    pub async fn wait_ready(&self) {
        let _ = self.readiness().wait_for(|is_ready| *is_ready).await;
    }

    /// Convert a netlink message to an `EthEvent` if it is a `NewLink` or `DelLink` message
    /// This is the main function used by the `InterfaceMonitor` to process netlink
    pub fn netlink_to_event(msg: NetlinkMessage<RouteNetlinkMessage>) -> Option<EthEvent> {
        let (_hdr, payload) = msg.into_parts();

        // get message and type of event
        let (link_msg, op) = match payload {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link_msg)) => {
                (link_msg, EthEventOp::Add)
            }
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(link_msg)) => {
                (link_msg, EthEventOp::Del)
            }
            _ => return None,
        };

        // parse header and attributes
        let ifindex = link_msg.header.index;
        let Ok(ifindex) = InterfaceIndex::try_from(ifindex) else {
            error!("Received kernel event with invalid interface index: {ifindex}");
            return None;
        };
        let ifup = link_msg.header.flags.contains(LinkFlags::Up);
        let iflowerup = link_msg.header.flags.contains(LinkFlags::LowerUp);
        let ifrunning = link_msg.header.flags.contains(LinkFlags::Running);

        // the kernel always reports the name of the interface
        let Some(name) = link_msg.attributes.iter().find_map(|a| match a {
            LinkAttribute::IfName(name) => Some(name),
            _ => None,
        }) else {
            error!("Received kernel event without name for ifindex {ifindex}");
            return None;
        };
        let ifname = match InterfaceName::try_from(name.as_str()) {
            Ok(ifname) => ifname,
            Err(e) => {
                error!("Received kernel event for ifindex {ifindex} with invalid name {name}: {e}");
                return None;
            }
        };

        let carrier = link_msg.attributes.iter().find_map(|a| match a {
            LinkAttribute::Carrier(value) => Some(*value != 0),
            _ => None,
        });
        let carrierup = link_msg.attributes.iter().find_map(|a| match a {
            LinkAttribute::CarrierUpCount(value) => Some(*value),
            _ => None,
        });
        let carrierdown = link_msg.attributes.iter().find_map(|a| match a {
            LinkAttribute::CarrierDownCount(value) => Some(*value),
            _ => None,
        });
        let oper_state = link_msg.attributes.iter().find_map(|a| match a {
            LinkAttribute::OperState(value) => Some(*value),
            _ => None,
        });
        let loopback = link_msg.header.flags.contains(LinkFlags::Loopback);
        let mac = if loopback {
            // We ignore the MAC of loopbacks: it is not needed and it is zero, an invalid source MAC
            None
        } else {
            link_msg.attributes.iter().find_map(|a| match a {
                LinkAttribute::Address(value) => match SourceMac::try_from(value) {
                    Ok(mac) => Some(mac),
                    Err(e) => {
                        warn!("Got invalid mac {value:?}: {e}");
                        None
                    }
                },
                _ => None,
            })
        };
        let mtu = if loopback {
            // We ignore the MTU of loopbacks: it is not needed and it could exceed Mtu::MAX
            None
        } else {
            link_msg.attributes.iter().find_map(|a| match a {
                LinkAttribute::Mtu(value) => match Mtu::try_from(*value) {
                    Ok(mtu) => Some(mtu),
                    Err(e) => {
                        debug!("Got invalid mtu {value} for {ifname:?}: {e}");
                        None
                    }
                },
                _ => None,
            })
        };

        // build `EthEvent` object
        let event = EthEvent::new(ifindex, ifname, ifup, iflowerup, ifrunning)
            .set_oper_state(oper_state)
            .set_carrier(carrier)
            .set_carrierdown(carrierdown)
            .set_carrierup(carrierup)
            .set_mac(mac)
            .set_mtu(mtu)
            .set_loopback(loopback)
            .set_op(op);

        Some(event)
    }

    /// Tell if a netlink message corresponds to a tap or loopback device
    fn is_tap_or_loopback(msg: &NetlinkMessage<RouteNetlinkMessage>) -> bool {
        let NetlinkPayload::InnerMessage(
            RouteNetlinkMessage::NewLink(link_msg) | RouteNetlinkMessage::DelLink(link_msg),
        ) = &msg.payload
        else {
            return false;
        };
        if link_msg.header.flags.contains(LinkFlags::Loopback) {
            // is loopback
            return true;
        }
        // tun devices are taps (ethernet) or L3 tuns; we only want the former
        if link_msg.header.link_layer_type != LinkLayerType::Ether {
            return false;
        }
        link_msg.attributes.iter().any(|attr| match attr {
            LinkAttribute::LinkInfo(infos) => infos
                .iter()
                .any(|info| matches!(info, LinkInfo::Kind(InfoKind::Tun))),
            _ => false,
        })
    }

    /// Generate an `EthEvent` from the netlink message if it reports a tap or loopback
    fn tap_or_loopback_event(msg: NetlinkMessage<RouteNetlinkMessage>) -> Option<EthEvent> {
        if !Self::is_tap_or_loopback(&msg) {
            return None;
        }
        Self::netlink_to_event(msg)
    }

    /// Generate an `EthEvent` from the netlink message if it reports a tap or loopback, record
    /// the link in `known` and send it.
    fn send_event(
        msg: NetlinkMessage<RouteNetlinkMessage>,
        tx: &broadcast::Sender<EthEvent>,
        known: &mut KnownLinks,
    ) {
        if let Some(event) = Self::tap_or_loopback_event(msg) {
            Self::report_event(event, tx, known);
        }
    }

    /// Record the link of an event in `known` and send the event.
    fn report_event(event: EthEvent, tx: &broadcast::Sender<EthEvent>, known: &mut KnownLinks) {
        // update the local set of known links. Deletions of links that were not reported are not
        // reported either: e.g. a link deleted before the dump or a deletion already synthesized.
        match event.op() {
            EthEventOp::Add => {
                known.insert(event.ifindex(), event.name().clone());
            }
            EthEventOp::Del => {
                if known.remove(&event.ifindex()).is_none() {
                    debug!("Ignoring deletion of unknown link {event}");
                    return;
                }
            }
        }
        if tx.send(event).is_err() {
            warn!("Warning, there are no link event readers!");
        }
    }

    /// Report the links that exist, as if they had just been added, and the links in `known`
    /// that no longer exist, as deleted. This is done when the monitor starts and whenever
    /// events were lost because the netlink socket overflowed.
    async fn report_current_links(
        pull_handle: &rtnetlink::Handle,
        tx: &broadcast::Sender<EthEvent>,
        known: &mut KnownLinks,
    ) -> Result<(), rtnetlink::Error> {
        debug!("Taking kernel interface snapshot");
        let previous = std::mem::take(known);

        // pull all of the links
        let mut current = Vec::new();
        let mut links = pull_handle.link().get().execute();
        while let Some(link) = links.try_next().await? {
            // wrap the link in a new_link message so that we use exactly the same logic as if it came as an event
            let msg = NetlinkMessage::from(RouteNetlinkMessage::NewLink(link));

            // store the event if it would be sent (is for tap or loopback)
            if let Some(event) = Self::tap_or_loopback_event(msg) {
                current.push(event);
            }
        }

        // Report first the links that we knew prior to the snapshot and that are no longer there
        // These are links that got removed.
        for (ifindex, name) in previous {
            if !current.iter().any(|event| event.ifindex() == ifindex) {
                let event = EthEvent::del(ifindex, name);
                if tx.send(event).is_err() {
                    warn!("Warning, there are no link event readers!");
                }
            }
        }

        // then report the links from the current snapshot and store them in the snapshot (known)
        for event in current {
            Self::report_event(event, tx, known);
        }
        Ok(())
    }

    /// Start an interface monitor to track the tap and loopback devices.
    /// Events about other links are ignored.
    ///
    /// # Errors
    ///
    /// This method fails if a netlink connection cannot be created.
    pub async fn run(monitor: Arc<Self>) -> std::io::Result<()> {
        info!("Starting interface monitor");
        // connection to receive events from the groups subscribed
        let (mut conn, _, mut messages) =
            rtnetlink::new_multicast_connection(&[MulticastGroup::Link])
                .inspect_err(|e| error!("Failed to open netlink connection: {e}"))?;

        set_socket_rcvbuf(conn.socket_mut().socket_mut());

        // connection to pull links: the kernel refuses to start a dump on a socket whose rx buffer
        // is full (as could happen with the one with the events when it overflows). So we use a
        // separate connection to pull link data
        let (pull_conn, pull_handle, _) = rtnetlink::new_connection()
            .inspect_err(|e| error!("Failed to open netlink connection for dumps: {e}"))?;

        tokio::spawn(conn);
        tokio::spawn(pull_conn);

        // the set of links known by this interface manager. Initially empty.
        // These are kept in case an event was lost
        let mut known = KnownLinks::new();

        // sender of events
        let tx = &monitor.tx;

        // Check what interfaces are in the kernel. This is needed because links that exist and never
        // change (like the loopback) won't be reported otherwise. We've subscribed to changes, so any
        // change made after the dump is also reported as an event. Those are queued until the dump is
        // over, so the last report of every link is always the most recent. Any event queued before
        // the dump may report an older state than the dump, but the event of the change the dump saw
        // comes after it and restores the latest state.
        Self::report_current_links(&pull_handle, tx, &mut known)
            .await
            .inspect_err(|e| error!("Failed to dump the existing links: {e}"))
            .map_err(std::io::Error::other)?;

        monitor.ready.send_replace(true);

        let ct = monitor.ct.clone();
        loop {
            tokio::select! {
                nlmsg = messages.recv() => {
                    match nlmsg {
                        Ok((msg, _)) => {
                            if matches!(msg.payload, NetlinkPayload::Overrun(_)) {
                                // the socket overflowed and events were lost: report the links again
                                warn!("Netlink socket overflowed: reporting the existing links again");
                                Self::report_current_links(&pull_handle, tx, &mut known)
                                    .await
                                    .inspect_err(|e| error!("Failed to dump the existing links: {e}"))
                                    .map_err(std::io::Error::other)?;
                            } else {
                                Self::send_event(msg, tx, &mut known);
                            }
                        }
                        Err(e) => {
                            error!("Recv error in netlink socket: {e}");
                            break;
                        }
                    }
                }
                () = ct.cancelled() => {
                    info!("Interface monitor got cancelled");
                    break;
                }
            }
        }
        info!("Interface monitor is shutting down now");
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::{EthEventOp, InterfaceMonitor, KnownLinks};
    use crate::interface::TapDevice;
    use concurrency::sync::Arc;
    use net::interface::{InterfaceIndex, InterfaceName};
    use rtnetlink::Handle;
    use rtnetlink::{LinkUnspec, new_connection};
    use tokio::sync::broadcast;
    use tokio::time::{Duration, timeout};
    use tokio_util::sync::CancellationToken;
    use tracing_test::traced_test;

    async fn bring_up_tap(nl_handle: &Handle, tap: &TapDevice) {
        println!("Bringing tap {}, index {} UP...", tap.name(), tap.index());
        nl_handle
            .link()
            .set(
                LinkUnspec::new_with_index(tap.index().to_u32())
                    .up()
                    .build(),
            )
            .execute()
            .await
            .expect("Failed to send netlink request");
    }

    async fn bring_down_tap(nl_handle: &Handle, tap: &TapDevice) {
        println!("Bringing tap {}, index {} DOWN...", tap.name(), tap.index());
        nl_handle
            .link()
            .set(
                LinkUnspec::new_with_index(tap.index().to_u32())
                    .down()
                    .build(),
            )
            .execute()
            .await
            .expect("Failed to send netlink request");
    }

    /// Test that a subscriber hears the events about an interface and that the monitor shutdowns on cancel
    #[n_vm::test]
    #[traced_test]
    async fn test_interface_monitor() {
        let name = InterfaceName::try_from("test-tap-1").unwrap();
        let ct = CancellationToken::new();
        let ifmonitor = Arc::new(InterfaceMonitor::new(ct.clone()));
        let mut events = ifmonitor.subscribe();
        let monitor = tokio::spawn(InterfaceMonitor::run(ifmonitor.clone()));
        timeout(Duration::from_secs(5), ifmonitor.wait_ready())
            .await
            .expect("monitor not ready in 5 secs");

        let (connection, handle, _) = new_connection().unwrap();
        tokio::spawn(connection);

        // create tap (generates event)
        let mut tap = Some(TapDevice::open(&name).unwrap());
        let ifindex = tap.as_ref().unwrap().index();

        // listen for events
        timeout(Duration::from_secs(5), async {
            let mut events_seen = 0;
            loop {
                let event = events.recv().await.unwrap();
                if *event.name() == name {
                    assert_eq!(event.ifindex(), ifindex);
                    match events_seen {
                        0 => {
                            assert!(!event.ifup());
                            assert_eq!(event.op(), EthEventOp::Add);
                            bring_up_tap(&handle, tap.as_ref().unwrap()).await;
                        }
                        1 => {
                            assert!(event.ifup());
                            bring_down_tap(&handle, tap.as_ref().unwrap()).await;
                        }
                        2 => {
                            assert!(!event.ifup());
                            assert_eq!(event.op(), EthEventOp::Add);
                            // the tap is not persistent: dropping it deletes it
                            tap = None;
                        }
                        3 => {
                            assert_eq!(event.op(), EthEventOp::Del);
                            return;
                        }
                        _ => {}
                    }
                    events_seen += 1;
                }
            }
        })
        .await
        .expect("no event foir the tap was heard in 5 secs");

        ct.cancel();

        // check that the monitor task ended successfully after cancellation
        timeout(Duration::from_secs(5), monitor)
            .await
            .expect("monitor did not stop after cancellation")
            .expect("monitor task failed")
            .expect("monitor returned an error");
    }

    /// Test that the monitor reports the taps and loopback that exist when it starts
    #[n_vm::test]
    async fn test_existing_links_are_reported() {
        let name = InterfaceName::try_from("test-tap-3").unwrap();
        let tap = TapDevice::open(&name).unwrap();

        let ct = CancellationToken::new();
        let ifmonitor = Arc::new(InterfaceMonitor::new(ct.clone()));
        let mut events = ifmonitor.subscribe();
        let _monitor = tokio::spawn(InterfaceMonitor::run(ifmonitor.clone()));
        timeout(Duration::from_secs(5), ifmonitor.wait_ready())
            .await
            .expect("monitor not ready in 5 secs");

        // the existing links are reported before the monitor is ready
        let mut tap_seen = false;
        let mut lo_seen = false;
        while let Ok(event) = events.try_recv() {
            assert_eq!(event.op(), EthEventOp::Add);
            if *event.name() == name {
                assert_eq!(event.ifindex(), tap.index());
                tap_seen = true;
            }
            lo_seen |= event.is_loopback();
        }
        assert!(tap_seen, "the existing tap was not reported");
        assert!(lo_seen, "the loopback was not reported");

        ct.cancel();
    }

    /// Test that reporting the existing links again reports the known links that are gone as
    /// deleted, before the existing ones
    #[n_vm::test]
    async fn test_report_links_again_reports_deleted() {
        let name = InterfaceName::try_from("test-tap-4").unwrap();
        let tap = TapDevice::open(&name).unwrap();
        let gone_name = InterfaceName::try_from("test-gone").unwrap();
        let gone = InterfaceIndex::try_new(9999).unwrap();

        let (connection, handle, _) = new_connection().unwrap();
        tokio::spawn(connection);
        let (tx, mut events) = broadcast::channel(100);

        // the monitor knew of a link that is gone (its deletion was lost) and of the tap
        let mut known = KnownLinks::from([(gone, gone_name.clone()), (tap.index(), name.clone())]);
        InterfaceMonitor::report_current_links(&handle, &tx, &mut known)
            .await
            .unwrap();

        let mut tap_added = false;
        let mut gone_deleted = false;
        while let Ok(event) = events.try_recv() {
            if event.ifindex() == gone {
                assert_eq!(event.op(), EthEventOp::Del);
                assert_eq!(*event.name(), gone_name);
                gone_deleted = true;
            } else if event.ifindex() == tap.index() {
                assert_eq!(event.op(), EthEventOp::Add);
                assert!(
                    gone_deleted,
                    "an existing link was reported before a deleted one"
                );
                tap_added = true;
            }
        }
        assert!(tap_added, "the existing tap was not reported");
        assert!(
            gone_deleted,
            "the link that is gone was not reported as deleted"
        );
        assert!(!known.contains_key(&gone));
        assert!(known.contains_key(&tap.index()));
    }

    /// Test that changing the carrier in a tap produces netlink events that are propagated
    #[n_vm::test]
    async fn test_tap_carrier_is_seen_in_events() {
        let name = InterfaceName::try_from("test-tap-2").unwrap();
        let ct = CancellationToken::new();
        let ifmonitor = Arc::new(InterfaceMonitor::new(ct.clone()));
        let mut events = ifmonitor.subscribe();
        let _monitor = tokio::spawn(InterfaceMonitor::run(ifmonitor.clone()));
        timeout(Duration::from_secs(5), ifmonitor.wait_ready())
            .await
            .expect("monitor not ready in 5 secs");

        let (connection, handle, _) = new_connection().unwrap();
        tokio::spawn(connection);

        // create tap (generates event), bring it up and then down
        let tap = TapDevice::open(&name).unwrap();

        // listen for events
        timeout(Duration::from_secs(5), async {
            let mut events_seen = 0;
            loop {
                let event = events.recv().await.unwrap();
                if *event.name() == name {
                    assert_eq!(event.ifindex(), tap.index());
                    match events_seen {
                        0 => {
                            assert!(!event.ifup());
                            bring_up_tap(&handle, &tap).await;
                        }
                        1 => {
                            assert!(event.ifup());
                            assert!(event.iflowerup());
                            assert_eq!(event.carrier(), Some(true));
                            tap.set_carrier(false).expect("Failed to set carrier");
                        }
                        2 => {
                            assert!(event.ifup());
                            assert!(!event.iflowerup());
                            assert_eq!(event.carrier(), Some(false));
                            tap.set_carrier(true).expect("Failed to set carrier");
                        }
                        3 => {
                            // all is up as the result of set carrier in event 2
                            assert!(event.ifup());
                            assert!(event.iflowerup());
                            assert_eq!(event.carrier(), Some(true));
                            return;
                        }
                        _ => {}
                    }
                    events_seen += 1;
                }
            }
        })
        .await
        .expect("no event foir the tap was heard in 5 secs");

        ct.cancel();
    }
}
