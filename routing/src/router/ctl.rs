// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Control channel for the router

use concurrency::sync::Arc;
use config::{GwConfigMeta, ValidatedGwConfig};
use interface_manager::monitor::{EthEvent, EthEventOp, EthEventSink, SinkClosed};
use mio::{Interest, Waker};
use net::interface::{InterfaceIndex, InterfaceName};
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
use crate::interfaces::interface::{IfState, IfType, RouterInterfaceSpec};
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

/// The router receives the events of the interface monitor
impl EthEventSink for RouterCtlSender {
    async fn send(&self, event: EthEvent) -> Result<(), SinkClosed> {
        self.send_ifevent(event).await.map_err(|_| SinkClosed)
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

/// Handle the release of a [`LockGuard`]. The CPI remains locked until a config has been
/// successfully applied: FRR could otherwise refer to interfaces the router does not know yet.
fn handle_guarded_unlock(rio: &mut Rio, db: &RoutingDb) {
    if db.config.is_none() {
        debug!("The CPI remains locked until a config is applied");
        return;
    }
    handle_lock(rio, false, None);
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

// Tell why an interface is operationally down, from the event that reported it
fn oper_down_reason(ev: &EthEvent) -> &'static str {
    if !ev.ifup() {
        return "admin down";
    }
    if ev.carrier() == Some(false) || !ev.iflowerup() {
        return "no carrier";
    }
    match ev.oper_state() {
        Some(State::Dormant) => "dormant",
        Some(State::NotPresent) => "not present",
        Some(State::LowerLayerDown) => "lower layer down",
        _ => "not running",
    }
}

fn ethevent_to_spec(ev: &EthEvent) -> RouterInterfaceSpec {
    let iftype = if ev.is_loopback() {
        IfType::Loopback
    } else {
        IfType::Ethernet
    };
    RouterInterfaceSpec {
        ifindex: ev.ifindex(),
        name: ev.name().clone(),
        iftype,
        mac: ev.mac(),
        admin_state: IfState::from(ev.ifup()),
        oper_state: determine_oper_state(ev),
        mtu: ev.mtu(),
    }
}

/// Configure a newly learnt interface if the current config has a config for it
fn activate_interface_config(ifindex: InterfaceIndex, ifname: &InterfaceName, db: &mut RoutingDb) {
    let Some(ifconfig) = db.config.as_ref().and_then(|c| c.get_interface(ifname)) else {
        return;
    };
    if let Err(e) = db.iftw.configure_interface(ifindex, ifconfig, &db.vrftable) {
        error!("Failed to configure interface {ifname}: {e}");
    }
}

fn handle_ifevent_add(ev: &EthEvent, db: &mut RoutingDb) {
    // build spec from the event
    let spec = ethevent_to_spec(ev);

    // update the interface with the given spec. The iftable will report what changed
    let update = db.iftw.add_interface(spec.clone());

    // generate events depending on the changes that the event produced
    if update.created {
        debug!("Interface {} was discovered", ev.name());
        // the interface was not present in the interface table, but it may be present
        // in the configuration. Check that and apply the config in that case.
        activate_interface_config(ev.ifindex(), &update.ifname, db);
        revent!(RouterEvent::IfCreated(
            spec,
            ev.carrierup(),
            ev.carrierdown()
        ));
        return;
    }
    if let Some(state) = update.adm_state {
        revent!(RouterEvent::IfAdmChange(update.ifname.clone(), state));
    }
    if let Some(state) = update.oper_state {
        let reason = (state.new == IfState::Down).then(|| oper_down_reason(ev));
        revent!(RouterEvent::IfOperChange(
            update.ifname.clone(),
            state,
            reason,
            ev.carrierup(),
            ev.carrierdown()
        ));
    }
    if let Some(name) = update.name_change {
        warn!(
            "Interface {} was renamed to {}. Renaming interfaces is not supported: it keeps its \
             config until a new config is applied",
            name.old, name.new
        );
        revent!(RouterEvent::IfNameChange(update.ifname.clone(), name));
    }
    if let Some(mac) = update.mac {
        revent!(RouterEvent::IfMacChange(update.ifname.clone(), mac));
    }
    if let Some(mtu) = update.mtu {
        revent!(RouterEvent::IfMtuChange(update.ifname, mtu));
    }
}
fn handle_ifevent_del(ev: &EthEvent, iftw: &mut IfTableWriter) {
    if iftw.del_interface(ev.ifindex()).is_ok() {
        revent!(RouterEvent::IfRemoved(ev.name().clone()));
    }
}
pub(crate) fn handle_ifevent(ev: &EthEvent, db: &mut RoutingDb) {
    debug!("Got interface event: {ev}");
    match ev.op() {
        EthEventOp::Add => handle_ifevent_add(ev, db),
        EthEventOp::Del => handle_ifevent_del(ev, &mut db.iftw),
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
            Ok(RouterCtlMsg::GuardedUnlock) => handle_guarded_unlock(rio, db),
            Ok(RouterCtlMsg::Configure(config, reply_to)) => {
                handle_configure(rio, config, db, reply_to);
            }
            Ok(RouterCtlMsg::GetFrrAppliedConfig(reply_to)) => {
                handle_get_frr_applied_config(rio, reply_to);
            }
            Ok(RouterCtlMsg::Config(config)) => handle_config(rio, config),
            Ok(RouterCtlMsg::ConfigHistory(history)) => handle_config_history(rio, history),
            Ok(RouterCtlMsg::IfEvent(ev)) => handle_ifevent(&ev, db),
            Ok(RouterCtlMsg::BgpNeighStatus(bgp_ev)) => handle_bgp_peer_status_change(bgp_ev),
            Err(TryRecvError::Empty) => break,
            Err(e) => {
                error!("Error receiving from ctl channel {e:?}");
                break;
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::oper_down_reason;
    use interface_manager::monitor::EthEvent;
    use net::interface::{InterfaceIndex, InterfaceName};
    use rtnetlink::packet_route::link::State;

    /// An event for an interface with the given admin state and lower-layer state
    fn event(ifup: bool, iflowerup: bool) -> EthEvent {
        let ifindex = InterfaceIndex::try_new(10).unwrap();
        let name = InterfaceName::try_from("eth0").unwrap();
        EthEvent::new(ifindex, name, ifup, iflowerup, false)
    }

    #[test]
    fn test_oper_down_reason() {
        // admin down prevails over anything else
        let ev = event(false, false).set_carrier(Some(false));
        assert_eq!(oper_down_reason(&ev), "admin down");

        // no carrier, whether reported explicitly or by the lower layer being down
        let ev = event(true, true).set_carrier(Some(false));
        assert_eq!(oper_down_reason(&ev), "no carrier");
        let ev = event(true, false);
        assert_eq!(oper_down_reason(&ev), "no carrier");

        // the operational state tells the rest
        let reasons = [
            (State::Dormant, "dormant"),
            (State::NotPresent, "not present"),
            (State::LowerLayerDown, "lower layer down"),
            (State::Down, "not running"),
        ];
        for (state, reason) in reasons {
            let ev = event(true, true)
                .set_carrier(Some(true))
                .set_oper_state(Some(state));
            assert_eq!(oper_down_reason(&ev), reason);
        }
        assert_eq!(oper_down_reason(&event(true, true)), "not running");
    }
}
