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
        rio.deferred_ifevents = Some(Vec::new());
        Interest::WRITABLE
    } else {
        rio.frozen = false;
        rio.deferred_ifevents = None;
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

    /* apply the interface events that the config may have superseded */
    replay_deferred_ifevents(rio, &config, &mut db.iftw);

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

    // did mac change ?
    if let Some(mac) = ev.mac() {
        let update = iftw.update_mac(ifindex, mac)?;
        if let Some(mac) = update.mac {
            revent!(RouterEvent::IfMacChange(update.ifname, mac));
        }
    }
    Ok(())
}

fn handle_bgp_peer_status_change(bgp_ev: BgpNeighEvent) {
    info!(
        "BGP session with {} (id:{} ASN:{}) changed {} -> {}",
        bgp_ev.peer_key, bgp_ev.peer_router_id, bgp_ev.peer_asn, bgp_ev.prev, bgp_ev.new
    );
    revent!(RouterEvent::BgpNeighStateChange(bgp_ev));
}

/// Handle an interface event relayed from the interface monitor.
///
/// Events are applied to the interfaces in the current router config. Events for other
/// interfaces are dropped, except while the CPI is locked: the config being built then is based
/// on a snapshot of the kernel interfaces taken after the lock, and events received since the
/// lock may report changes that the snapshot missed. Those events are kept so that
/// [`replay_deferred_ifevents`] can apply them if the new config adds their interface.
fn handle_ifevent_msg(rio: &mut Rio, db: &mut RoutingDb, ev: EthEvent) {
    debug!("Got interface event: {ev}");
    let ifconfig = db
        .config
        .as_ref()
        .and_then(|c| c.get_interface(ev.ifindex()));

    if let Some(config) = &ifconfig {
        debug!("Ifindex matches configured interface {}", config.name);
        if let Err(e) = handle_ifevent(&ev, &mut db.iftw) {
            warn!("Failed to process event {ev}: {e}");
        }
    } else if let Some(deferred) = &mut rio.deferred_ifevents {
        debug!(
            "No interface is configured with ifindex {} yet: deferring event",
            ev.ifindex()
        );
        deferred.push(ev);
    } else {
        debug!("No interface is configured with ifindex {}", ev.ifindex());
    }
}

/// Apply, in the order they were received, the deferred interface events for the interfaces
/// in a config that was just applied. The config seeded those interfaces from a kernel snapshot
/// that may predate the events. Replaying events that predate the snapshot is harmless: they are
/// followed by the events for any later change, so the last one applied is the latest.
fn replay_deferred_ifevents(rio: &mut Rio, config: &RouterConfig, iftw: &mut IfTableWriter) {
    let Some(deferred) = &mut rio.deferred_ifevents else {
        return;
    };
    for ev in std::mem::take(deferred) {
        if config.get_interface(ev.ifindex()).is_some() {
            debug!("Replaying deferred interface event: {ev}");
            if let Err(e) = handle_ifevent(&ev, iftw) {
                warn!("Failed to process deferred event {ev}: {e}");
            }
        }
    }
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
            Ok(RouterCtlMsg::IfEvent(ev)) => handle_ifevent_msg(rio, db, ev),
            Ok(RouterCtlMsg::BgpNeighStatus(bgp_ev)) => handle_bgp_peer_status_change(bgp_ev),
            Err(TryRecvError::Empty) => break,
            Err(e) => {
                error!("Error receiving from ctl channel {e:?}");
                break;
            }
        }
    }
}
