// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Reports the events of the taps and loopback in the calling thread's network namespace.
//!
//! This monitor sees the state of the taps, not that of the ports: the control-plane bridge
//! makes the carrier of each tap follow the link of its port.

use crate::netlink;
use concurrency::sync::Arc;
use net::eth::mac::SourceMac;
use net::interface::{InterfaceIndex, InterfaceName, Mtu};

use nix::sys::socket::{setsockopt, sockopt};
use rtnetlink::MulticastGroup;
use rtnetlink::packet_core::{NetlinkMessage, NetlinkPayload};
use rtnetlink::packet_route::RouteNetlinkMessage;
use rtnetlink::packet_route::link::{
    InfoKind, LinkAttribute, LinkFlags, LinkInfo, LinkLayerType, LinkMessage, State,
};
use rtnetlink::sys::{AsyncSocket, Socket, SocketAddr};

use std::collections::HashMap;
use std::fmt::Display;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use tracing::{debug, error, info, warn};

/// The netlink connection to receive events
type EventsConnection = rtnetlink::proto::Connection<RouteNetlinkMessage>;

/// The link events received from a netlink connection
type LinkEvents =
    futures::channel::mpsc::UnboundedReceiver<(NetlinkMessage<RouteNetlinkMessage>, SocketAddr)>;

/// Whether an [`EthEvent`] reports a link that was added (or changed) or deleted
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EthEventOp {
    Add,
    Del,
}

/// An event on a tap or loopback interface.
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

/// Size the receive buffer of the netlink `socket` to `size` bytes.
/// "Forcing" it (`SO_RCVBUFFORCE`) requires `CAP_NET_ADMIN`. Without it, the size requested
/// with `SO_RCVBUF` is capped by `rmem_max`.
fn set_socket_rcvbuf(socket: &Socket, size: usize) {
    if let Err(e) = setsockopt(socket, sockopt::RcvBufForce, &size) {
        debug!("Could not force netlink socket receive buffer size: {e}");
        if let Err(e) = setsockopt(socket, sockopt::RcvBuf, &size) {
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

/// Error when sending events to an `EthEventSink`
#[derive(Debug, thiserror::Error)]
#[error("the receiver of interface events is gone")]
pub struct SinkClosed;

/// The recipient of the [`EthEvent`]s sent by a [`InterfaceMonitor`]
pub trait EthEventSink: Send + Sync + 'static {
    /// Send an event, waiting while the receiver is busy.
    ///
    /// # Errors
    ///
    /// Fails with `SinkClosed` if the receiver is gone.
    fn send(&self, event: EthEvent) -> impl Future<Output = Result<(), SinkClosed>> + Send;
}

/// Interface monitor
pub struct InterfaceMonitor {
    ct: CancellationToken,
    /// Whether the monitor has reported the existing links. It subscribes to link events before,
    /// so every later change is reported as an event.
    ready: watch::Sender<bool>,
    /// The size of the receive buffer of the netlink socket
    rcvbuf: usize,
}
impl InterfaceMonitor {
    #[must_use]
    pub fn new(ct: CancellationToken) -> Self {
        let (ready, _) = watch::channel(false);
        Self {
            ct,
            ready,
            rcvbuf: NL_SOCKET_RCVBUF,
        }
    }

    /// Set the size of the receive buffer of the netlink socket. Tests use it to make it overflow.
    #[cfg(test)]
    #[must_use]
    pub fn with_rcvbuf(mut self, rcvbuf: usize) -> Self {
        self.rcvbuf = rcvbuf;
        self
    }

    /// Wait until the monitor has reported the existing links and is subscribed to link events.
    /// Tests use it to tell which links will be reported by events rather than by the dump.
    #[cfg(test)]
    pub async fn wait_ready(&self) {
        let _ = self.ready.subscribe().wait_for(|is_ready| *is_ready).await;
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
    async fn send_event<S: EthEventSink>(
        msg: NetlinkMessage<RouteNetlinkMessage>,
        sink: &S,
        known: &mut KnownLinks,
    ) -> Result<(), SinkClosed> {
        match Self::tap_or_loopback_event(msg) {
            Some(event) => Self::report_event(event, sink, known).await,
            None => Ok(()),
        }
    }

    /// Record the link of an event in `known` and send the event.
    async fn report_event<S: EthEventSink>(
        event: EthEvent,
        sink: &S,
        known: &mut KnownLinks,
    ) -> Result<(), SinkClosed> {
        // update the local set of known links. Deletions of links that were not reported are not
        // reported either: e.g. a link deleted before the dump or a deletion already synthesized.
        match event.op() {
            EthEventOp::Add => {
                known.insert(event.ifindex(), event.name().clone());
            }
            EthEventOp::Del => {
                if known.remove(&event.ifindex()).is_none() {
                    debug!("Ignoring deletion of unknown link {event}");
                    return Ok(());
                }
            }
        }
        // send the event
        sink.send(event).await
    }

    /// Dump the links in the kernel and return them as events for taps and loopback
    async fn dump_links(pull_handle: &rtnetlink::Handle) -> std::io::Result<Vec<EthEvent>> {
        let request = RouteNetlinkMessage::GetLink(LinkMessage::default());
        let messages = netlink::snapshot(pull_handle, request, "links").await?;
        Ok(messages
            .into_iter()
            .filter_map(Self::tap_or_loopback_event)
            .collect())
    }

    /// Report the links that exist, as if they had just been added, and the links in `known`
    /// that no longer exist, as deleted. This is done when the monitor starts and whenever
    /// events were lost because the netlink socket overflowed.
    async fn report_current_links<S: EthEventSink>(
        pull_handle: &rtnetlink::Handle,
        sink: &S,
        known: &mut KnownLinks,
    ) -> std::io::Result<()> {
        debug!("Taking kernel interface snapshot");
        let current = Self::dump_links(pull_handle).await?;
        let previous = std::mem::take(known);

        // Report first the links that we knew prior to the snapshot and that are no longer there
        // These are links that got removed.
        for (ifindex, name) in previous {
            if !current.iter().any(|event| event.ifindex() == ifindex) {
                debug!("Interface {name} ({ifindex}) is no longer in the kernel");
                sink.send(EthEvent::del(ifindex, name))
                    .await
                    .map_err(std::io::Error::other)?;
            }
        }

        // then report the links from the current snapshot and store them in the snapshot (known)
        for event in current {
            Self::report_event(event, sink, known)
                .await
                .map_err(std::io::Error::other)?;
        }
        Ok(())
    }

    /// Subscribe to the link events, with a socket receive buffer of `rcvbuf` bytes. Returns the
    /// connection and the channel the events are received from. The connection is not spawned:
    /// it must be polled to receive events.
    fn subscribe(rcvbuf: usize) -> std::io::Result<(EventsConnection, LinkEvents)> {
        let (mut conn, _, messages) = rtnetlink::new_multicast_connection(&[MulticastGroup::Link])
            .inspect_err(|e| error!("Failed to open netlink connection: {e}"))?;

        // size the recv buffer of the socket
        set_socket_rcvbuf(conn.socket_mut().socket_mut(), rcvbuf);
        Ok((conn, messages))
    }

    /// Start an interface monitor to track the tap and loopback devices and send their events to
    /// `sink`. Events about other links are ignored.
    /// This task opens two connections: one for events (multicast group subscription); and
    /// another one to pull links, which is used initially once to learn about the links that may
    /// be there before the monitor starts and whenever the event connection overruns. The socket
    /// for events gets its receive buffer resized so that pulling on overruns happens very rarely.
    ///
    /// The second connection is needed because the kernel refuses to start a dump on a socket
    /// whose rx buffer is full, as would happen in an overrun.
    ///
    /// On an overrun, the connection for events is replaced by a new one before pulling: the
    /// events left in the old socket may be older than the dump, and replaying them after it would
    /// override the state the dump reported, with no later event to correct it.
    ///
    /// # Errors
    ///
    /// This method fails if a netlink connection cannot be created or fails, if the initial set of
    /// links cannot be pulled, or if the event sink is gone.
    pub async fn run<S: EthEventSink>(monitor: Arc<Self>, sink: S) -> std::io::Result<()> {
        info!("Starting interface monitor");
        // all of the work is raced against cancellation, as reporting may block on a full sink
        let work = Self::report_links(&monitor, &sink);

        let result = monitor
            .ct
            .run_until_cancelled(work)
            .await
            .unwrap_or_else(|| {
                info!("Interface monitor got cancelled");
                Ok(())
            });

        info!("Interface monitor is shutting down now");
        result
    }

    /// Report the links that exist and their changes to `sink`, until an error occurs
    async fn report_links<S: EthEventSink>(monitor: &Self, sink: &S) -> std::io::Result<()> {
        // connection to receive events from the groups subscribed
        let (mut events_conn, mut messages) = Self::subscribe(monitor.rcvbuf)?;

        // connection to pull links
        let (mut pull_conn, pull_handle, _) = rtnetlink::new_connection()
            .inspect_err(|e| error!("Failed to open netlink connection for dumps: {e}"))?;

        // forward the end of the dumps (Done), so that we know if a dump was interrupted or completed
        pull_conn.set_forward_done(true);
        tokio::spawn(pull_conn);

        // the set of links known by this interface manager. Initially empty.
        // These are kept in case an event was lost
        let mut known = KnownLinks::new();

        // Check what interfaces are in the kernel. This is needed because links that exist and never
        // change (like the loopback) won't be reported otherwise. We've subscribed to changes, so any
        // change made after the dump is also reported as an event. Those are queued until the dump is
        // over, so the last report of every link is always the most recent. Any event queued before
        // the dump may report an older state than the dump, but the event of the change the dump saw
        // comes after it and restores the latest state.
        Self::report_current_links(&pull_handle, sink, &mut known).await?;

        monitor.ready.send_replace(true);

        loop {
            // The connection is polled only here, while waiting for events, so that the socket is
            // not read while reporting blocks on a full sink. Events then pile up in the socket
            // buffer, which is bounded, instead of in the unbounded channel of the connection,
            // and an overrun makes us report the links again.
            // The channel cannot close while we own the connection, which holds its sender
            // Messages already received are handled before polling the connection again. Each poll
            // drains the socket, so what is buffered is about what the socket buffer holds.
            let msg = tokio::select! {
                biased;
                Ok((msg, _)) = messages.recv() => msg,
                () = &mut events_conn => {
                    error!("Lost the netlink connection for events");
                    return Err(std::io::Error::other("netlink connection for events closed"));
                }
            };
            if matches!(msg.payload, NetlinkPayload::Overrun(_)) {
                // the socket overflowed and events were lost: subscribe again, dropping the
                // events left in the socket, and report the links again. As at start, the
                // events after subscribing come after the dump.
                warn!("Netlink socket overflowed: reporting the existing links again");
                (events_conn, messages) = Self::subscribe(monitor.rcvbuf)?;
                Self::report_current_links(&pull_handle, sink, &mut known).await?;
            } else {
                Self::send_event(msg, sink, &mut known)
                    .await
                    .map_err(std::io::Error::other)?;
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::{EthEvent, EthEventOp, EthEventSink, InterfaceMonitor, KnownLinks, SinkClosed};
    use crate::interface::TapDevice;
    use concurrency::sync::Arc;
    use net::eth::mac::SourceMac;
    use net::interface::{InterfaceIndex, InterfaceName};
    use rtnetlink::Handle;
    use rtnetlink::packet_core::{NLM_F_ACK, NLM_F_REQUEST, NetlinkMessage};
    use rtnetlink::packet_route::RouteNetlinkMessage;
    use rtnetlink::sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
    use rtnetlink::{LinkUnspec, new_connection};
    use std::collections::HashSet;
    use tokio::sync::mpsc;
    use tokio::time::{Duration, timeout};
    use tokio_util::sync::CancellationToken;
    use tracing_test::traced_test;

    /// The tests receive the events of the monitor from a channel
    impl EthEventSink for mpsc::Sender<EthEvent> {
        async fn send(&self, event: EthEvent) -> Result<(), SinkClosed> {
            mpsc::Sender::send(self, event)
                .await
                .map_err(|_| SinkClosed)
        }
    }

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

    /// Test that the sink receives the events about an interface and that the monitor shutdowns on cancel
    #[n_vm::test]
    #[traced_test]
    async fn test_interface_monitor() {
        let name = InterfaceName::try_from("test-tap-1").unwrap();
        let ct = CancellationToken::new();
        let ifmonitor = Arc::new(InterfaceMonitor::new(ct.clone()));
        let (sink, mut events) = mpsc::channel(100);
        let monitor = tokio::spawn(InterfaceMonitor::run(ifmonitor.clone(), sink));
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
                            // the tap is created and then given its initial mac
                            if event.mac() != Some(SourceMac::TAP_UNDRESSED) {
                                continue;
                            }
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
        .expect("no event for the tap was heard in 5 secs");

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
        let (sink, mut events) = mpsc::channel(100);
        let _monitor = tokio::spawn(InterfaceMonitor::run(ifmonitor.clone(), sink));

        // the existing links are reported, although they don't change
        let mut tap_seen = false;
        let mut lo_seen = false;
        timeout(Duration::from_secs(5), async {
            while !(tap_seen && lo_seen) {
                let event = events.recv().await.unwrap();
                assert_eq!(event.op(), EthEventOp::Add);
                if *event.name() == name {
                    assert_eq!(event.ifindex(), tap.index());
                    tap_seen = true;
                }
                lo_seen |= event.is_loopback();
            }
        })
        .await
        .unwrap_or_else(|_| panic!("tap reported: {tap_seen}, loopback reported: {lo_seen}"));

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

        let (mut connection, handle, _) = new_connection().unwrap();
        // as in the monitor, the end of the dumps (Done) tells if they completed
        connection.set_forward_done(true);
        tokio::spawn(connection);
        let (tx, mut events) = mpsc::channel(100);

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
        let (sink, mut events) = mpsc::channel(100);
        let _monitor = tokio::spawn(InterfaceMonitor::run(ifmonitor.clone(), sink));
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
                            // the tap is created and then given its initial mac
                            if event.mac() != Some(SourceMac::TAP_UNDRESSED) {
                                continue;
                            }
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
        .expect("no event for the tap was heard in 5 secs");

        ct.cancel();
    }

    /// Test that when the netlink socket overflows and events are lost, the monitor still reports
    /// every link. To force this test, the receive buffer is set to a tiny value.
    #[n_vm::test]
    #[traced_test]
    async fn test_links_are_reported_despite_overrun() {
        const NUM_TAPS: usize = 64;
        const TINY_BUF: usize = 1;
        let ct = CancellationToken::new();

        let ifmonitor = Arc::new(InterfaceMonitor::new(ct.clone()).with_rcvbuf(TINY_BUF));
        let (sink, mut events) = mpsc::channel(8);

        // create monitor and tell it to send to the given sink
        let _monitor = tokio::spawn(InterfaceMonitor::run(ifmonitor.clone(), sink));
        timeout(Duration::from_secs(5), ifmonitor.wait_ready())
            .await
            .expect("monitor not ready in 5 secs");

        // Create NUM_TAPS taps without reading the events: the monitor blocks on the full sink and
        // stops reading the socket, which overflows.
        let taps: Vec<_> = (0..NUM_TAPS)
            .map(|n| {
                let name = InterfaceName::try_from(format!("otap-{n}")).unwrap();
                TapDevice::open(&name).unwrap()
            })
            .collect();

        // make a list of all of the ifindices of the taps that were created to
        let mut missing: HashSet<_> = taps.iter().map(TapDevice::index).collect();
        timeout(Duration::from_secs(10), async {
            while !missing.is_empty() {
                let event = events.recv().await.unwrap();
                if event.op() == EthEventOp::Add {
                    missing.remove(&event.ifindex());
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{} taps were not reported", missing.len()));
        assert!(logs_contain("Netlink socket overflowed"));

        ct.cancel();
    }

    /// Set the mac of a link with a synchronous netlink request, so that nothing reads the events
    /// of the monitor in between
    fn set_mac_sync(socket: &Socket, index: InterfaceIndex, mac: SourceMac) {
        let link = LinkUnspec::new_with_index(index.to_u32())
            .address(mac.inner().0.to_vec())
            .build();
        let mut msg = NetlinkMessage::from(RouteNetlinkMessage::SetLink(link));
        msg.header.flags = NLM_F_REQUEST | NLM_F_ACK;
        msg.finalize();
        let mut buf = vec![0; msg.buffer_len()];
        msg.serialize(&mut buf);
        socket.send(&buf, 0).unwrap();
        let mut ack = Vec::with_capacity(4096);
        socket.recv(&mut ack, 0).unwrap();
    }

    /// Test that the last report of each link is its current state even if the socket overflows:
    /// the events left in the socket must not override what the monitor learns after the overflow
    #[n_vm::test]
    #[traced_test]
    async fn test_last_reports_are_current_despite_overrun() {
        // small, but large enough for the first events of both taps to remain queued
        const SMALL_BUF: usize = 8192;
        const NUM_MACS: u8 = 32;
        let ct = CancellationToken::new();

        let ifmonitor = Arc::new(InterfaceMonitor::new(ct.clone()).with_rcvbuf(SMALL_BUF));
        let (sink, mut events) = mpsc::channel(100);
        let _monitor = tokio::spawn(InterfaceMonitor::run(ifmonitor.clone(), sink));
        timeout(Duration::from_secs(5), ifmonitor.wait_ready())
            .await
            .expect("monitor not ready in 5 secs");

        let mut socket = Socket::new(NETLINK_ROUTE).unwrap();
        socket.bind_auto().unwrap();
        socket.connect(&SocketAddr::new(0, 0)).unwrap();

        // Without awaiting, so that the socket of the monitor overflows: create a tap to delete
        // it later and a tap whose mac changes many times
        let gone = TapDevice::open(&InterfaceName::try_from("gtap-0").unwrap()).unwrap();
        let tap = TapDevice::open(&InterfaceName::try_from("mtap-0").unwrap()).unwrap();
        let gone_index = gone.index();
        let mut last_mac = SourceMac::TAP_UNDRESSED;
        for n in 1..=NUM_MACS {
            last_mac = SourceMac::try_from(format!("02:00:00:00:00:{n:02x}").as_str()).unwrap();
            set_mac_sync(&socket, tap.index(), last_mac);
        }
        drop(gone);

        // the last report of each link must be its current state
        let mut tap_mac = None;
        let mut gone_op = None;
        while let Ok(Some(event)) = timeout(Duration::from_secs(2), events.recv()).await {
            if event.ifindex() == tap.index() {
                tap_mac = event.mac();
            } else if event.ifindex() == gone_index {
                gone_op = Some(event.op());
            }
        }
        assert!(logs_contain("Netlink socket overflowed"));
        assert_eq!(tap_mac, Some(last_mac));
        // the deleted tap is either never reported or reported as deleted last
        assert_ne!(gone_op, Some(EthEventOp::Add));

        ct.cancel();
    }

    /// Test that, while the sink is full, events are left in the socket and not buffered without
    /// bound: the socket overflows and the monitor reports the current links once drained
    #[n_vm::test]
    #[traced_test]
    async fn test_stalled_sink_makes_socket_overflow() {
        const SMALL_BUF: usize = 8192;
        const NUM_MACS: u8 = 64;
        let ct = CancellationToken::new();

        let ifmonitor = Arc::new(InterfaceMonitor::new(ct.clone()).with_rcvbuf(SMALL_BUF));
        let (sink, mut events) = mpsc::channel(100);
        let filler = sink.clone();
        let _monitor = tokio::spawn(InterfaceMonitor::run(ifmonitor.clone(), sink));
        timeout(Duration::from_secs(5), ifmonitor.wait_ready())
            .await
            .expect("monitor not ready in 5 secs");

        // fill the sink so that the monitor blocks on the next event
        let filler_name = InterfaceName::try_from("filler").unwrap();
        let filler_index = InterfaceIndex::try_new(9999).unwrap();
        while filler.capacity() > 0 {
            filler
                .send(EthEvent::del(filler_index, filler_name.clone()))
                .await
                .unwrap();
        }

        let mut socket = Socket::new(NETLINK_ROUTE).unwrap();
        socket.bind_auto().unwrap();
        socket.connect(&SocketAddr::new(0, 0)).unwrap();

        // change the mac of a tap many times, yielding so that the monitor could read its socket
        let tap = TapDevice::open(&InterfaceName::try_from("stap-0").unwrap()).unwrap();
        let mut last_mac = SourceMac::TAP_UNDRESSED;
        for n in 1..=NUM_MACS {
            last_mac = SourceMac::try_from(format!("02:00:00:00:00:{n:02x}").as_str()).unwrap();
            set_mac_sync(&socket, tap.index(), last_mac);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        // drain the sink: the last report of the tap must be its current state
        let mut tap_mac = None;
        while let Ok(Some(event)) = timeout(Duration::from_secs(2), events.recv()).await {
            if event.ifindex() == tap.index() {
                tap_mac = event.mac();
            }
        }
        assert!(logs_contain("Netlink socket overflowed"));
        assert_eq!(tap_mac, Some(last_mac));

        ct.cancel();
    }

    /// Test that the monitor stops when cancelled, even if it is blocked on a sink that is not
    /// drained
    #[n_vm::test]
    #[traced_test]
    async fn test_monitor_stops_with_full_sink() {
        let ct = CancellationToken::new();
        let ifmonitor = Arc::new(InterfaceMonitor::new(ct.clone()));

        // the links in the initial snapshot (loopback and two taps) overflow a sink of one event
        let _tap0 = TapDevice::open(&InterfaceName::try_from("ftap-0").unwrap()).unwrap();
        let _tap1 = TapDevice::open(&InterfaceName::try_from("ftap-1").unwrap()).unwrap();
        let (sink, _events) = mpsc::channel(1);
        let probe = sink.clone();
        let monitor = tokio::spawn(InterfaceMonitor::run(ifmonitor, sink));

        // wait for the sink to be full and for the monitor to block on it
        timeout(Duration::from_secs(5), async {
            while probe.capacity() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the sink did not get full");
        tokio::time::sleep(Duration::from_millis(100)).await;

        ct.cancel();
        timeout(Duration::from_secs(5), monitor)
            .await
            .expect("the monitor did not stop when cancelled")
            .unwrap()
            .unwrap();
    }
}
