// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Control channel for the router

use concurrency::sync::Arc;
use config::{GwConfigMeta, ValidatedGwConfig};
use interface_manager::monitor::EthEvent;
use mio::{Interest, Waker};
use rtnetlink::packet_route::link::State;
use tokio::sync::mpsc::Sender;
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::oneshot;
use tokio::sync::oneshot::Sender as AsyncSender;
use tokio::task;
#[allow(unused)]
use tracing::{debug, error, info, warn};

use crate::RouterError;
use crate::bmp::bmp_render::BgpNeighEvent;
use crate::config::RouterConfig;
use crate::frr::frrmi::FrrAppliedConfig;
use crate::interfaces::iftablerw::IfTableWriter;
use crate::interfaces::interface::IfState;
use crate::router::revent::{ROUTER_EVENTS, RouterEvent, revent};
use crate::router::rio::{CPSOCK, Rio};
use crate::routingdb::RoutingDb;

type RouterCtlReplyTx = AsyncSender<RouterCtlReply>;

#[derive(Debug)]
pub(crate) enum RouterCtlReply {
    Result(Result<(), RouterError>),
    FrrConfig(Option<FrrAppliedConfig>),
}

pub struct LockGuard {
    tx: Option<Sender<RouterCtlMsg>>,
    waker: Arc<Waker>,
}
impl Drop for LockGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let waker = Arc::clone(&self.waker);
            task::spawn(async move {
                if let Err(e) = tx.send(RouterCtlMsg::GuardedUnlock).await {
                    error!("Fatal: could not send unlock request!!: {e}");
                } else {
                    let _ = waker.wake();
                }
            });
        }
    }
}

pub(crate) enum RouterCtlMsg {
    Lock(RouterCtlReplyTx),
    Unlock(RouterCtlReplyTx),
    GuardedUnlock,
    Configure(RouterConfig, RouterCtlReplyTx),
    GetFrrAppliedConfig(RouterCtlReplyTx),
    Config(Arc<ValidatedGwConfig>),
    ConfigHistory(Arc<Vec<GwConfigMeta>>),
    IfEvent(EthEvent),
    BgpNeighStatus(BgpNeighEvent),
}

/// Object to send control messages to the router
#[derive(Clone)]
pub struct RouterCtlSender {
    tx: tokio::sync::mpsc::Sender<RouterCtlMsg>,
    waker: Arc<Waker>,
}
impl RouterCtlSender {
    #[must_use]
    pub(crate) fn new(tx: Sender<RouterCtlMsg>, waker: Arc<Waker>) -> Self {
        Self { tx, waker }
    }

    #[must_use]
    pub(crate) fn as_lock_guard(&self) -> LockGuard {
        LockGuard {
            tx: Some(self.tx.clone()),
            waker: Arc::clone(&self.waker),
        }
    }
    async fn send_and_wake(&self, msg: RouterCtlMsg) -> Result<(), RouterError> {
        self.tx
            .send(msg)
            .await
            .map_err(|_| RouterError::Internal("Failed to send router ctl request"))?;

        // wake up poller
        self.waker
            .wake()
            .map_err(|_| RouterError::Internal("Failed to wake RIO"))?;
        Ok(())
    }

    pub async fn lock(&self) -> Result<LockGuard, RouterError> {
        debug!("Requesting CPI lock...");
        let (reply_tx, reply_rx) = oneshot::channel();
        let msg = RouterCtlMsg::Lock(reply_tx);
        self.send_and_wake(msg).await?;
        let reply = reply_rx
            .await
            .map_err(|_| RouterError::Internal("Failed to receive lock reply"))?;

        let RouterCtlReply::Result(result) = reply else {
            unreachable!()
        };
        result?;
        Ok(self.as_lock_guard())
    }
    #[allow(unused)]
    pub async fn unlock(&self) -> Result<(), RouterError> {
        debug!("Requesting CPI unlock...");
        let (reply_tx, reply_rx) = oneshot::channel();
        let msg = RouterCtlMsg::Unlock(reply_tx);
        self.send_and_wake(msg).await?;

        let reply = reply_rx
            .await
            .map_err(|_| RouterError::Internal("Failed to receive unlock reply"))?;
        let RouterCtlReply::Result(result) = reply else {
            unreachable!()
        };
        result
    }
    pub async fn configure(&self, config: RouterConfig) -> Result<(), RouterError> {
        let genid = config.genid();
        debug!("Requesting router to apply config for gen {genid}...");
        let (reply_tx, reply_rx) = oneshot::channel();
        let msg = RouterCtlMsg::Configure(config, reply_tx);
        self.send_and_wake(msg).await?;

        let reply = reply_rx
            .await
            .map_err(|_| RouterError::Internal("Failed to receive configure reply"))?;

        let RouterCtlReply::Result(result) = reply else {
            unreachable!()
        };
        result
    }
    pub async fn get_frr_applied_config(&self) -> Result<Option<FrrAppliedConfig>, RouterError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let msg = RouterCtlMsg::GetFrrAppliedConfig(reply_tx);
        self.send_and_wake(msg).await?;

        let reply = reply_rx
            .await
            .map_err(|_| RouterError::Internal("Failed to receive reply for get FRR config"))?;
        let RouterCtlReply::FrrConfig(frr_cfg) = reply else {
            unreachable!()
        };
        Ok(frr_cfg)
    }
    pub async fn send_config(&self, config: Arc<ValidatedGwConfig>) -> Result<(), RouterError> {
        let msg = RouterCtlMsg::Config(config);
        self.send_and_wake(msg).await
    }
    pub async fn send_config_history(
        &self,
        history: Arc<Vec<GwConfigMeta>>,
    ) -> Result<(), RouterError> {
        let msg = RouterCtlMsg::ConfigHistory(history);
        self.send_and_wake(msg).await
    }
    pub async fn send_ifevent(&self, ev: EthEvent) -> Result<(), RouterError> {
        let msg = RouterCtlMsg::IfEvent(ev);
        self.send_and_wake(msg).await
    }
    pub async fn send_bgp_neigh_change(&self, ev: BgpNeighEvent) -> Result<(), RouterError> {
        let msg = RouterCtlMsg::BgpNeighStatus(ev);
        self.send_and_wake(msg).await
    }
}

/// Handle a lock request for the indicated CPI
fn handle_lock(rio: &mut Rio, lock: bool, reply_to: Option<RouterCtlReplyTx>) {
    let action = if lock { "lock" } else { "unlock" };
    let interests = if lock {
        rio.frozen = true;
        Interest::WRITABLE
    } else {
        rio.frozen = false;
        Interest::WRITABLE | Interest::READABLE
    };
    let result = rio.reregister(CPSOCK, rio.cpi_sock.get_raw_fd(), interests);
    if result.is_ok() {
        debug!("The CPI is now {action}ed");
    } else {
        error!("Failed to {action} CPI");
    }

    if let Some(reply_to) = reply_to {
        if let Err(e) = reply_to.send(RouterCtlReply::Result(result)) {
            error!("Fatal: could not reply to lock/unlock request: {e:?}");
        }
    }
}

/// Handle a configure request. This function applies the configuration that
/// pertains to the router and that of FRR if provided.
fn handle_configure(
    rio: &mut Rio,
    config: RouterConfig,
    db: &mut RoutingDb,
    reply_to: RouterCtlReplyTx,
) {
    revent!(RouterEvent::GotConfigRequest(config.genid()));

    /* apply router config */
    let result = config.apply(db);
    if result.is_err() {
        revent!(RouterEvent::ConfigFailed(config.genid()));
        let _ = reply_to.send(RouterCtlReply::Result(result)).map_err(|e| {
            error!("Fatal: could not reply to configure request: {e:?}");
        });
        return;
    }

    /* request application of frr config. This is infallible */
    if let Some(frr_config) = config.get_frr_config() {
        rio.request_frr_config(config.genid(), frr_config.clone());
    }

    /* generate event: we successfully applied the router config and FRR's is on its way  */
    revent!(RouterEvent::ConfigSuceeded(config.genid()));

    /* reply */
    let _ = reply_to.send(RouterCtlReply::Result(result)).map_err(|e| {
        error!("Fatal: could not reply to configure request: {e:?}");
    });

    /* store the config */
    db.set_config(config);
}

/// Handle get applied FRR config
fn handle_get_frr_applied_config(rio: &Rio, reply_to: RouterCtlReplyTx) {
    let frr_cfg = rio.frrmi.get_applied_cfg();
    let _ = reply_to
        .send(RouterCtlReply::FrrConfig(frr_cfg.cloned()))
        .map_err(|e| {
            error!("Fatal: could not reply to get applied FRR config request: {e:?}");
        });
}

fn handle_config(rio: &mut Rio, config: Arc<ValidatedGwConfig>) {
    rio.gwconfig = Some(config);
}
fn handle_config_history(rio: &mut Rio, history: Arc<Vec<GwConfigMeta>>) {
    rio.cfg_history = history;
}

fn determine_oper_state(ev: &EthEvent) -> IfState {
    match ev.oper_state() {
        Some(State::Up) => IfState::Up,
        Some(State::Down | State::LowerLayerDown | State::Dormant | State::NotPresent) => {
            IfState::Down
        }
        Some(_) | None => {
            // kernel oper state may not always be reported (None case)
            // and the other states don't actually tell us. So, fallback
            // to the ifrunning flag. We don't consider iflowerup flag nor carrier here.
            IfState::from(ev.ifrunning())
        }
    }
}
pub(crate) fn handle_ifevent(ev: &EthEvent, iftw: &mut IfTableWriter) -> Result<(), RouterError> {
    let ifindex = ev.ifindex();

    // register event
    revent!(RouterEvent::IfEvent(ev.clone()));

    // determine reported oper and admin state
    let adm_state = IfState::from(ev.ifup());
    let oper_state = determine_oper_state(ev);

    // did admin state change ?
    let update = iftw.set_iface_admin_state(ifindex, adm_state)?;
    if let Some(state) = update.adm_state {
        revent!(RouterEvent::IfAdmChange(update.ifname, state));
    }

    // did oper state change ?
    let update = iftw.set_iface_oper_state(ifindex, oper_state)?;
    if let Some(state) = update.oper_state {
        revent!(RouterEvent::IfOperChange(update.ifname, state));
    }

    // did interface name change?
    if let Some(ifname) = ev.name() {
        let update = iftw.update_name(ifindex, ifname)?;
        if let Some(name) = update.name_change {
            revent!(RouterEvent::IfNameChange(update.ifname, name));
        }
    }

    // did mtu change?
    if let Some(mtu) = ev.mtu() {
        let update = iftw.set_mtu(ifindex, mtu)?;
        if let Some(mtu) = update.mtu {
            revent!(RouterEvent::IfMtuChange(update.ifname, mtu));
        }
    }

    // did mac change ?
    if let Some(mac) = ev.mac() {
        let update = iftw.update_mac(ifindex, mac)?;
        if let Some(mac) = update.mac {
            revent!(RouterEvent::IfMacChange(update.ifname, mac));
        }
    }

    Ok(())
}

/// Handle an interface event relayed from the interface monitor. Events of interfaces that no
/// applied config names are dropped: the operational state of those is read from the kernel when a
/// config adds them.
fn handle_relayed_ifevent(ev: &EthEvent, db: &mut RoutingDb) {
    debug!("Got interface event: {ev}");
    let ifconfig = db
        .config
        .as_ref()
        .and_then(|c| c.get_interface(ev.ifindex()));

    if let Some(config) = &ifconfig {
        debug!("Ifindex matches configured interface {}", config.name);
        if let Err(e) = handle_ifevent(ev, &mut db.iftw) {
            warn!("Failed to process event {ev}: {e}");
        }
    } else {
        debug!("No interface is configured with ifindex {}", ev.ifindex());
    }
}

fn handle_bgp_peer_status_change(bgp_ev: BgpNeighEvent) {
    info!(
        "BGP session with {} (id:{} ASN:{}) changed {} -> {}",
        bgp_ev.peer_key, bgp_ev.peer_router_id, bgp_ev.peer_asn, bgp_ev.prev, bgp_ev.new
    );
    revent!(RouterEvent::BgpNeighStateChange(bgp_ev));
}

/// Handle requests from the control channel. Since the channel is integrated with the poll loop via a `Waker`
/// and the `Waker` coalesce multiple readiness events, we drain completely on each call with a loop.
pub(crate) fn handle_ctl_msg(rio: &mut Rio, db: &mut RoutingDb) {
    loop {
        match rio.ctl_rx.try_recv() {
            Ok(RouterCtlMsg::Lock(reply_to)) => handle_lock(rio, true, Some(reply_to)),
            Ok(RouterCtlMsg::Unlock(reply_to)) => handle_lock(rio, false, Some(reply_to)),
            Ok(RouterCtlMsg::GuardedUnlock) => handle_lock(rio, false, None),
            Ok(RouterCtlMsg::Configure(config, reply_to)) => {
                handle_configure(rio, config, db, reply_to);
            }
            Ok(RouterCtlMsg::GetFrrAppliedConfig(reply_to)) => {
                handle_get_frr_applied_config(rio, reply_to);
            }
            Ok(RouterCtlMsg::Config(config)) => handle_config(rio, config),
            Ok(RouterCtlMsg::ConfigHistory(history)) => handle_config_history(rio, history),
            Ok(RouterCtlMsg::IfEvent(ev)) => handle_relayed_ifevent(&ev, db),
            Ok(RouterCtlMsg::BgpNeighStatus(bgp_ev)) => handle_bgp_peer_status_change(bgp_ev),
            Err(TryRecvError::Empty) => break,
            Err(e) => {
                error!("Error receiving from ctl channel {e:?}");
                break;
            }
        }
    }
}

/// The operational state the router has for an interface converges on the one the kernel has,
/// however carrier changes, the delivery of their events, and configs interleave.
///
/// The kernel stands in as the carrier of each interface, and the relay as a queue of the events
/// the kernel sent and the router has not handled yet. Events are delivered in order and none is
/// lost: a relay that lags loses events, and the router is not expected to recover from that until
/// the next carrier change.
#[cfg(test)]
mod oper_state_properties {
    use super::handle_relayed_ifevent;
    use crate::config::RouterConfig;
    use crate::fib::fibtable::FibTableWriter;
    use crate::interfaces::iftablerw::IfTableWriter;
    use crate::interfaces::interface::{IfDataEthernet, IfState, IfType, RouterInterfaceConfig};
    use crate::routingdb::RoutingDb;
    use bolero::{Driver, ValueGenerator};
    use interface_manager::monitor::EthEvent;
    use net::eth::mac::{Mac, SourceMac};
    use net::interface::{InterfaceIndex, InterfaceName};
    use rtnetlink::packet_route::link::State;
    use std::cell::RefCell;
    use std::collections::{HashMap, VecDeque};
    use std::ops::Bound::Included;

    const NUM_IFACES: u8 = 3;
    const MAX_STEPS: u8 = 24;

    thread_local! {
        /// The carrier of each interface, as the kernel has it.
        static KERNEL: RefCell<[bool; NUM_IFACES as usize]> =
            const { RefCell::new([false; NUM_IFACES as usize]) };
    }

    fn name(iface: usize) -> InterfaceName {
        InterfaceName::try_from(format!("dp{iface}")).unwrap()
    }

    fn ifindex(iface: usize) -> InterfaceIndex {
        InterfaceIndex::try_new(u32::try_from(iface).unwrap() + 1).unwrap()
    }

    /// What the router reads from the kernel when it applies a config.
    fn kernel_oper_states() -> HashMap<InterfaceName, IfState> {
        KERNEL.with_borrow(|carriers| {
            carriers
                .iter()
                .enumerate()
                .map(|(iface, carrier)| (name(iface), IfState::from(*carrier)))
                .collect()
        })
    }

    /// The event the kernel sends when the carrier of `iface` becomes `carrier`. Some events report
    /// no operational state, and the router falls back to `IFF_RUNNING` for them.
    fn event(iface: usize, carrier: bool, reports_state: bool) -> EthEvent {
        let state = if carrier {
            State::Up
        } else {
            State::LowerLayerDown
        };
        EthEvent::new(ifindex(iface), true, carrier, carrier)
            .set_carrier(Some(carrier))
            .set_oper_state(reports_state.then_some(state))
    }

    /// A config naming the interfaces in `ifaces`, a bit each.
    fn config(genid: i64, ifaces: u8) -> RouterConfig {
        let mut config = RouterConfig::new(genid);
        for iface in (0..usize::from(NUM_IFACES)).filter(|i| ifaces & (1 << i) != 0) {
            let mut ifconfig = RouterInterfaceConfig::new(name(iface), ifindex(iface));
            let mac = Mac([0x02, 0, 0, 0, 0, u8::try_from(iface).unwrap() + 1]);
            ifconfig.set_iftype(IfType::Ethernet(IfDataEthernet::new(
                SourceMac::new(mac).unwrap(),
            )));
            config.add_interface(ifconfig);
        }
        config
    }

    #[derive(Debug, Clone)]
    enum Step {
        /// The carrier of an interface changes, and the kernel sends an event saying so.
        FlipCarrier { iface: usize, reports_state: bool },
        /// The relay hands the router the oldest event it holds.
        Deliver,
        /// The router applies a config naming some of the interfaces.
        Configure { ifaces: u8 },
    }

    #[derive(Debug, Clone, Copy, Default)]
    struct Steps;

    impl ValueGenerator for Steps {
        type Output = Vec<Step>;

        fn generate<D: Driver>(&self, driver: &mut D) -> Option<Vec<Step>> {
            let len = driver.gen_u8(Included(&0), Included(&MAX_STEPS))?;
            let all = (1u8 << NUM_IFACES) - 1;
            (0..len)
                .map(|_| {
                    Some(match driver.gen_u8(Included(&0), Included(&2))? {
                        0 => Step::FlipCarrier {
                            iface: usize::from(
                                driver.gen_u8(Included(&0), Included(&(NUM_IFACES - 1)))?,
                            ),
                            reports_state: driver.produce::<bool>()?,
                        },
                        1 => Step::Deliver,
                        _ => Step::Configure {
                            ifaces: driver.gen_u8(Included(&0), Included(&all))?,
                        },
                    })
                })
                .collect()
        }
    }

    #[test]
    fn the_router_oper_state_converges_on_the_kernel_one() {
        bolero::check!()
            .with_generator(Steps)
            .cloned()
            .for_each(|steps: Vec<Step>| {
                KERNEL.set([false; NUM_IFACES as usize]);
                let (iftw, _iftr) = IfTableWriter::new();
                let (fibtw, _fibtr) = FibTableWriter::new();
                let mut db = RoutingDb::new(fibtw, iftw);
                db.oper_states = kernel_oper_states;
                let mut relay: VecDeque<EthEvent> = VecDeque::new();
                let mut genid = 0;

                let mut step = |step: &Step, db: &mut RoutingDb, relay: &mut VecDeque<EthEvent>| {
                    match *step {
                        Step::FlipCarrier {
                            iface,
                            reports_state,
                        } => {
                            let carrier = KERNEL.with_borrow_mut(|carriers| {
                                carriers[iface] = !carriers[iface];
                                carriers[iface]
                            });
                            relay.push_back(event(iface, carrier, reports_state));
                        }
                        Step::Deliver => {
                            if let Some(ev) = relay.pop_front() {
                                handle_relayed_ifevent(&ev, db);
                            }
                        }
                        Step::Configure { ifaces } => {
                            genid += 1;
                            // as `handle_configure` does
                            let config = config(genid, ifaces);
                            config.apply(db).unwrap_or_else(|e| {
                                panic!("config {genid} did not apply: {e}");
                            });
                            db.set_config(config);
                        }
                    }
                };
                for s in &steps {
                    step(s, &mut db, &mut relay);
                }
                // the relay catches up
                while !relay.is_empty() {
                    step(&Step::Deliver, &mut db, &mut relay);
                }

                let kernel = kernel_oper_states();
                let iftable = db.iftw.enter().unwrap();
                for iface in iftable.values() {
                    assert_eq!(
                        iface.oper_state, kernel[&iface.name],
                        "the router and the kernel disagree on {} after {steps:#?}",
                        iface.name
                    );
                }
            });
    }
}
