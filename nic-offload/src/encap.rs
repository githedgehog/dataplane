// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Bench proof of concept: VXLAN encapsulation in the NIC (`DP_BENCH_NIC_ENCAP=1`), through the
//! template API (a port of 9c854540a1, `wip/daniel-noland/bench/decap-combo`).
//!
//! Encap contexts are learned from software: a packet software encapsulated reports its outer
//! headers at transmit ([`learn`]). The port's offload thread, which holds the port's template
//! context, installs an egress rule for each new (VNI, remote VTEP) ([`Egress::serve`]): it matches
//! the transmit metadata `FLAG | id` and prepends those headers (UDP source port 0: the NIC hashes
//! the inner flow into it), behind a root rule taking flagged packets and a catch-all dropping
//! flagged packets without a context. Later packets for it skip building outer headers
//! ([`lookup`]). Not handled: underlay MAC changes, outer DSCP/ECN, an IPv6 underlay, banks (the
//! contexts are the same in both), removal.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use concurrency::sync::{Mutex, RwLock};
use dpdk::flow::template::{
    Pattern, SharedArg, SharedRule, SharedTable, TableConfig, TemplateAction, TemplateFlows,
};
use dpdk::flow::{Egress as Tx, FlowGroup, Priority};
use tracing::{info, warn};

/// The transmit metadata bit that sends a packet to the encap group; the context id is below it.
pub const FLAG: u32 = 1 << 31;
const ENCAP_GROUP: FlowGroup = FlowGroup(1);
/// Outer Ethernet, IPv4 without options, UDP and VXLAN.
const OUTER: usize = 14 + 20 + 8 + 8;
const CONTEXTS: u32 = 4096;

/// An encap context: what the outer headers depend on that varies.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    /// The VNI.
    pub vni: u32,
    /// The remote VTEP.
    pub remote: Ipv4Addr,
}

/// The outer headers software built for a context.
#[derive(Debug, Copy, Clone)]
pub struct Outer {
    /// The context.
    pub key: Key,
    /// Underlay source MAC.
    pub eth_src: [u8; 6],
    /// Underlay destination MAC.
    pub eth_dst: [u8; 6],
    /// The local VTEP.
    pub ip_src: Ipv4Addr,
}

impl Outer {
    /// The headers to prepend: the NIC fills the IPv4 total length and checksum and the UDP
    /// length, and hashes the inner flow into a UDP source port of 0.
    fn headers(&self) -> Vec<u8> {
        let mut h = Vec::with_capacity(OUTER);
        h.extend_from_slice(&self.eth_dst);
        h.extend_from_slice(&self.eth_src);
        h.extend_from_slice(&0x0800u16.to_be_bytes());
        // Version 4, IHL 5; length 0, id 0; DF; TTL 64, UDP; checksum 0.
        h.extend_from_slice(&[0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0]);
        h.extend_from_slice(&self.ip_src.octets());
        h.extend_from_slice(&self.key.remote.octets());
        h.extend_from_slice(&[0, 0]);
        h.extend_from_slice(&4789u16.to_be_bytes());
        h.extend_from_slice(&[0, 0, 0, 0]);
        h.extend_from_slice(&[0x08, 0, 0, 0]);
        h.extend_from_slice(&(self.key.vni << 8).to_be_bytes());
        h
    }
}

struct Shared {
    version: AtomicU64,
    contexts: RwLock<Arc<HashMap<Key, u32>>>,
    requests: Mutex<Vec<Outer>>,
}

static SHARED: OnceLock<Shared> = OnceLock::new();

fn shared() -> &'static Shared {
    SHARED.get_or_init(|| Shared {
        version: AtomicU64::new(0),
        contexts: RwLock::new(Arc::default()),
        requests: Mutex::new(Vec::new()),
    })
}

/// Whether the proof of concept is on.
#[must_use]
pub fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("DP_BENCH_NIC_ENCAP").is_ok_and(|v| v == "1"))
}

type Snapshot = (u64, Arc<HashMap<Key, u32>>);

thread_local! {
    static SNAPSHOT: RefCell<Snapshot> = RefCell::new((0, Arc::default()));
    static ASKED: RefCell<HashSet<Key>> = RefCell::new(HashSet::new());
}

/// Bring this thread's view of the installed contexts up to date: once a burst.
pub fn refresh() {
    let shared = shared();
    let version = shared.version.load(Ordering::Acquire);
    SNAPSHOT.with_borrow_mut(|(seen, contexts)| {
        if *seen != version {
            *contexts = Arc::clone(&shared.contexts.read());
            *seen = version;
        }
    });
}

/// The id of `key`'s installed context, as of the last [`refresh`]; packets for it go with the
/// transmit metadata `FLAG | id`.
#[must_use]
pub fn lookup(key: Key) -> Option<std::num::NonZero<u16>> {
    SNAPSHOT.with_borrow(|(_, contexts)| {
        contexts
            .get(&key)
            .and_then(|&id| u16::try_from(id).ok())
            .and_then(std::num::NonZero::new)
    })
}

/// Report the outer headers software built, once per context and thread.
pub fn learn(outer: Outer) {
    if ASKED.with_borrow_mut(|asked| asked.insert(outer.key)) {
        shared().requests.lock().push(outer);
    }
}

/// A port's egress encap rules, installed through its offload thread's template context.
pub(crate) struct Egress<'t> {
    table: SharedTable<'t, Tx>,
    contexts: HashMap<Key, u32>,
    // Fields drop in order: contexts, then the catch-all, then the root.
    rules: Vec<SharedRule<'t, Tx>>,
    _catch_all: SharedRule<'t, Tx>,
    _root: SharedRule<'t, Tx>,
}

impl<'t> Egress<'t> {
    /// The root, the context table and the catch-all on `flows`' port; `None` (said) if the NIC
    /// refuses them.
    pub(crate) fn new(flows: &'t TemplateFlows<'t>, port: &str) -> Option<Egress<'t>> {
        let made = (|| {
            let root_pattern = Pattern::new().meta(FLAG, FLAG);
            let root_table = SharedTable::new(
                flows,
                TableConfig {
                    group: FlowGroup(0),
                    priority: Priority(0),
                    capacity: 1,
                },
                &[Rc::new(flows.pattern_template::<Tx, _>(&root_pattern)?)],
                &[Rc::new(flows.actions_template::<Tx>(&[
                    TemplateAction::Jump(ENCAP_GROUP),
                ])?)],
            )?;
            let root = root_table.insert(0, &root_pattern, 0, &[])?;
            let table = SharedTable::new(
                flows,
                TableConfig {
                    group: ENCAP_GROUP,
                    priority: Priority(0),
                    capacity: CONTEXTS,
                },
                &[Rc::new(flows.pattern_template::<Tx, _>(
                    &Pattern::new().meta(0, u32::MAX),
                )?)],
                &[Rc::new(flows.actions_template::<Tx>(&[
                    TemplateAction::Count,
                    TemplateAction::EncapPerRule { size: OUTER },
                ])?)],
            )?;
            // A flagged packet without a context must not leave unencapsulated onto the underlay.
            let any = Pattern::new().meta(0, 0);
            let catch_all_table = SharedTable::new(
                flows,
                TableConfig {
                    group: ENCAP_GROUP,
                    priority: Priority(1),
                    capacity: 1,
                },
                &[Rc::new(flows.pattern_template::<Tx, _>(&any)?)],
                &[Rc::new(flows.actions_template::<Tx>(&[
                    TemplateAction::Count,
                    TemplateAction::Drop,
                ])?)],
            )?;
            let catch_all = catch_all_table.insert(0, &any, 0, &[])?;
            Ok::<_, dpdk::flow::template::TemplateError>(Egress {
                table,
                contexts: HashMap::new(),
                rules: Vec::new(),
                _catch_all: catch_all,
                _root: root,
            })
        })();
        match made {
            Ok(egress) => {
                info!("port {port}: NIC encap ready (bench proof of concept)");
                Some(egress)
            }
            Err(e) => {
                warn!("port {port}: no NIC encap: {e}");
                None
            }
        }
    }

    /// Install a context for each new one workers learned, and publish them.
    pub(crate) fn serve(&mut self, port: &str) {
        let requests = std::mem::take(&mut *shared().requests.lock());
        let mut changed = false;
        for outer in requests {
            if self.contexts.contains_key(&outer.key) {
                continue;
            }
            let Some(id) = u32::try_from(self.contexts.len() + 1)
                .ok()
                .filter(|id| *id < CONTEXTS)
            else {
                warn!("port {port}: NIC encap contexts exhausted");
                continue;
            };
            let pattern = Pattern::new().meta(FLAG | id, u32::MAX);
            let headers: Rc<[u8]> = outer.headers().into();
            match self
                .table
                .insert(0, &pattern, 0, &[SharedArg::Encap(headers)])
            {
                Ok(rule) => {
                    info!("port {port}: NIC encap context {id}: {outer:?}");
                    self.rules.push(rule);
                    self.contexts.insert(outer.key, id);
                    changed = true;
                }
                Err(e) => warn!("port {port}: NIC encap context for {outer:?} refused: {e}"),
            }
        }
        if changed {
            let shared = shared();
            *shared.contexts.write() = Arc::new(self.contexts.clone());
            shared.version.fetch_add(1, Ordering::Release);
        }
    }
}

/// A port's NIC encap, as the offload thread knows it.
#[derive(Default)]
pub(crate) enum EgressState<'t> {
    /// Not set up yet.
    #[default]
    Unset,
    /// The NIC refused it.
    Off,
    /// Installed.
    On(Box<Egress<'t>>),
}

/// Serve `egress` on `flows`' port, setting it up the first time: what the offload thread calls
/// while idle.
pub(crate) fn serve<'t>(flows: &'t TemplateFlows<'t>, port: &str, egress: &mut EgressState<'t>) {
    if !enabled() {
        return;
    }
    if matches!(egress, EgressState::Unset) {
        *egress = Egress::new(flows, port)
            .map_or(EgressState::Off, |egress| EgressState::On(Box::new(egress)));
    }
    if let EgressState::On(egress) = egress {
        egress.serve(port);
    }
}
