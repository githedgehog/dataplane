// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Concurrent fuzz tests for [`FlowTable`].
//!
//! A single test, [`stress_test_concurrency_model`], drives one
//! bolero-generated [`Scenario`] through [`concurrency::stress`] on every
//! backend — the same dispatch `#[concurrency::test]` uses. This mirrors
//! the bolero x model-checker layout of the other concurrency primitives
//! (see `concurrency/tests/quiescent_shuttle.rs`). bolero is the *outer*
//! loop (it picks the shape: a key seed plus one op stream per worker
//! thread); the backend is the *inner* loop (it explores interleavings of
//! that fixed shape):
//!
//! * **default (std) backend** — `concurrency::stress` runs the body once
//!   on real OS threads. Build with `just test sanitize=thread` to surface
//!   data races inside the table.
//! * **`--features shuttle`** — the body runs under the full portfolio
//!   (Random + PCT [+ DFS]) on the workspace-standard config.
//!
//! Every generated [`Scenario`] is normalized at generation time (see the
//! [`bolero::TypeGenerator`] impl) to keep at least two worker threads
//! inserting, so the portfolio's PCT scheduler — which panics on a body
//! that never has two threads simultaneously runnable — always sees real
//! concurrency, without skipping any shape.
//!
//! The per-scenario stub status doubles as a model of the connection status
//! shared by a pair of flows (`AtomicConnState`, shared between a forward/reverse
//! flow pair by `FlowInfo::related_pair`): `Op::AdvanceStatus` advances a
//! bounded `0..STATE_COUNT` state machine that multiple workers race on, and
//! every read asserts the byte never escapes that range.
//!
//! # No loom
//!
//! The whole module is `#[cfg(not(feature = "loom"))]`. [`FlowTable`] is
//! `DashMap`-backed, and `DashMap` synchronizes through its own `std`
//! atomics/locks that loom cannot instrument (see `table.rs`'s
//! shuttle-only `concurrency_tests` and the shim-limitation notes in the
//! `concurrency` crate root). Compiling this against loom would
//! type-check but not meaningfully model-check, so we exclude it. Loom
//! coverage, if wanted, belongs on an isolated primitive
//! (`AtomicFlowStatus`, `FlowInfoLocked`) with no `DashMap` in the picture.

#![cfg(test)]
#![cfg(not(feature = "loom"))]

use crate::flow_table::{FlowTable, WorkerFlowTable};
use concurrency::sync::atomic::{AtomicU8, Ordering};
use concurrency::sync::{Arc, Weak};
use concurrency::thread;
// `spawn_scoped` is inherent on std's `Builder`, but supplied by `BuilderExt` under shuttle
use clock::Duration;
#[cfg_attr(not(feature = "shuttle"), allow(unused_imports))]
use concurrency::thread::BuilderExt;
use net::FlowKey;
use net::flows::nat_state::{
    MappingDeadline, MappingHold, MasqueradeState, Nat, NatAction, NatFlowState, NatPort, Owned,
};
use net::flows::{FlowInfo, FlowInfoFlags};
use net::ip::UnicastIpAddr;
use std::net::Ipv4Addr;

/// Stub payload: a single `Arc<AtomicU8>` that all flows share within one
/// scenario, kept as the opaque owner of a masquerade mapping hold.
///
/// Purpose: exercise the `RwLock`-guarded `FlowInfoLocked` plus the
/// type-erased `Owned` downcast path. The shared inner atomic is a
/// `concurrency::sync` atomic, so it is the one piece of state a model
/// checker definitely sees regardless of which flow a worker hits — it
/// concentrates the race signal.
///
/// It also models [`net::flows::AtomicConnState`]: one status byte shared
/// between a forward/reverse flow pair (`FlowInfo::related_pair`),
/// advanced as a bounded `0..STATE_COUNT` state machine by `Op::AdvanceStatus`.
/// Concurrent advances race exactly as the two directions of a NAT pair do.
#[derive(Debug)]
struct StubItem {
    status: Arc<AtomicU8>,
}

const STATE_COUNT: u8 = 10;

/// A single table operation. bolero generates op *streams*, so the
/// interleaving of ops across worker threads is the source of
/// nondeterminism the backends explore.
#[derive(Clone, Copy, Debug, bolero::TypeGenerator)]
enum Op {
    Insert,
    Lookup,
    Invalidate,
    ExtendExpiry,
    ReadStubStatus,
    AdvanceStatus,
    /// The worker sweeps its own timer wheel, removing what other workers invalidated.
    Expire,
}

/// One bolero-generated test shape: a key seed plus an op stream for
/// each of the three worker threads. Three workers is enough to expose
/// inserter/mutator/reader contention without blowing up the
/// interleaving space under the model checker.
#[derive(Clone, Debug)]
struct Scenario {
    seed_key: FlowKey,
    ops: [Vec<Op>; 3],
}

impl bolero::TypeGenerator for Scenario {
    /// Generate a scenario, then normalize it so the run always exercises
    /// real concurrency.
    ///
    /// shuttle's PCT scheduler panics ("test closure did not exercise any
    /// concurrency") unless at least two threads are simultaneously
    /// runnable at some scheduling point. Rather than skip degenerate
    /// shapes, we guarantee at least two of the three op streams contain
    /// an `Insert` — an `Insert` does model-visible work (writes
    /// `FlowInfoLocked` + the atomic status) *and* creates flows for any
    /// `Read`/`Flip` ops to land on. Missing inserts are spliced in at a
    /// driver-chosen offset, so the normalization stays a deterministic
    /// function of the input and a failure still reproduces from its seed.
    fn generate<D: bolero::Driver>(driver: &mut D) -> Option<Self> {
        let mut this = Self {
            seed_key: driver.produce()?,
            ops: driver.produce()?,
        };
        let has_insert = |s: &[Op]| s.iter().any(|op| matches!(op, Op::Insert));
        let mut need = 2usize.saturating_sub(this.ops.iter().filter(|s| has_insert(s)).count());
        for i in 0..this.ops.len() {
            if need == 0 {
                break;
            }
            if has_insert(&this.ops[i]) {
                continue;
            }
            let pos = driver.produce::<usize>()? % (this.ops[i].len() + 1);
            this.ops[i].insert(pos, Op::Insert);
            need -= 1;
        }
        Some(this)
    }
}

/// Build a small key set out of the seed [`FlowKey`]: the base key and
/// its reverse. Two distinct keys is enough to expose both same-key
/// contention (workers racing on one `DashMap` shard) and cross-key
/// races (different shards).
fn key_set(base: FlowKey) -> Vec<FlowKey> {
    let rev = base.reverse(None);
    if rev == base {
        vec![base]
    } else {
        vec![base, rev]
    }
}

/// Insert one flow per key. Insert two flows as a pair if possible, with only the "base" key marked
/// as the initiator. Insert the single key otherwise.
fn insert_flows(table: &WorkerFlowTable, keys: &[FlowKey], stub_status: &Arc<AtomicU8>) {
    // Far-future expiry so no timer comes due inside the test window: what
    // `Op::Expire` races is the removal of flows other workers invalidated.
    let expires_at = clock::now() + Duration::from_hours(1);
    let flows: Vec<Arc<FlowInfo>> = match keys {
        [fwd_key, rev_key] => {
            let (fwd, rev) = FlowInfo::related_pair(
                expires_at,
                *fwd_key,
                FlowInfoFlags::INITIATOR,
                *rev_key,
                FlowInfoFlags::default(),
            )
            .expect("related_pair should succeed for distinct keys");
            vec![fwd, rev]
        }
        [key] => vec![Arc::new(FlowInfo::new(*key, expires_at))],
        _ => panic!("key set should be 1 or 2 keys"),
    };
    for fi in flows {
        // Stuff a stub item into the locked state so readers and
        // flippers have something to race on.
        {
            let mut guard = fi.locked.write();
            // The stub only stands in for NAT state behind the lock.
            let owner = Owned::new(StubItem {
                status: stub_status.clone(),
            });
            guard.nat = NatFlowState::Masquerade(MasqueradeState {
                nat: Nat {
                    action: NatAction::SrcNat,
                    use_ip: UnicastIpAddr::try_from(Ipv4Addr::new(192, 0, 2, 1)).expect("unicast"),
                    use_port: NatPort::Identifier(1),
                    init_timeout: Duration::from_secs(60),
                    estab_timeout: Duration::from_secs(60),
                },
                mapping: Some(MappingHold::new(
                    MappingDeadline::new(Duration::from_secs(60)),
                    owner,
                )),
            });
        }
        let _ = table.insert_from_arc(&fi);
    }
}

/// Apply one [`Op`] across the whole key set.
/// The stub a flow's NAT state stands in for, if any.
trait Stubbed {
    fn stub(&self) -> Option<&StubItem>;
}

impl Stubbed for NatFlowState {
    fn stub(&self) -> Option<&StubItem> {
        match self {
            NatFlowState::Masquerade(state) => state.mapping.as_ref()?.owner::<StubItem>(),
            _ => None,
        }
    }
}

fn apply_op(table: &WorkerFlowTable, keys: &[FlowKey], stub_status: &Arc<AtomicU8>, op: Op) {
    match op {
        Op::Insert => {
            insert_flows(table, keys, stub_status);
        }
        Op::Lookup => {
            for k in keys {
                // A returned entry must always carry a legal status;
                // AtomicFlowStatus::load panics on a corrupt u8, so the
                // load itself is the assertion against torn writes /
                // use-after-free.
                if let Some(fi) = table.lookup(k) {
                    let _ = fi.status();
                }
            }
        }
        Op::Invalidate => {
            for k in keys {
                if let Some(fi) = table.lookup(k) {
                    fi.invalidate();
                }
            }
        }
        Op::ExtendExpiry => {
            for k in keys {
                if let Some(fi) = table.lookup(k) {
                    let _ = fi.extend_expiry(Duration::from_mins(1));
                }
            }
        }
        Op::ReadStubStatus => {
            for k in keys {
                if let Some(fi) = table.lookup(k)
                    && let Some(stub) = fi.locked.read().nat.stub()
                {
                    // The shared status is only ever advanced within
                    // 0..STATE_COUNT; an out-of-range byte means a torn write
                    // or corrupted nat_state.
                    let v = stub.status.load(Ordering::Relaxed);
                    assert!(v < STATE_COUNT, "stub status out of range: {v}");
                }
            }
        }
        Op::AdvanceStatus => {
            for k in keys {
                if let Some(fi) = table.lookup(k)
                    && let Some(stub) = fi.locked.read().nat.stub()
                {
                    // Advance the shared status one step, modelling a packet
                    // driving the NAT state machine via this flow.
                    let cur = stub.status.load(Ordering::Relaxed);
                    stub.status
                        .store((cur + 1) % STATE_COUNT, Ordering::Relaxed);
                }
            }
        }
        Op::Expire => {
            // Only flows this worker inserted are on its wheel, and the far-future deadlines mean
            // nothing is due: what it removes, another worker invalidated or displaced. The sweep
            // races those workers' lookups, invalidations and insertions on the same keys.
            table.expire(clock::now(), 4);
        }
    }
}

impl Scenario {
    /// Run the scenario to completion: spawn a worker per op stream, run the
    /// streams concurrently, then sweep every surviving entry for a legal
    /// status.
    ///
    /// Each worker inserts through its own [`WorkerFlowTable`], whose timer
    /// wheel stays on that worker's thread, as on a gateway.
    fn run(&self) {
        let keys: Arc<Vec<FlowKey>> = Arc::new(key_set(self.seed_key));
        let table = Arc::new(FlowTable::default());
        // One atomic per scenario, cloned into every inserted stub. Every
        // read/flip across all flows hits this same atomic, so a racing
        // load/store is visible regardless of which flow a worker looks up.
        let stub_status = Arc::new(AtomicU8::new(0));

        concurrency::thread::scope(|scope| {
            let handles: Vec<_> = self
                .ops
                .iter()
                .enumerate()
                .map(|(i, ops)| {
                    let keys = keys.clone();
                    let table = table.clone();
                    let stub_status = stub_status.clone();
                    let ops = ops.clone();
                    thread::Builder::new()
                        .name(format!("worker-{i}"))
                        .spawn_scoped(scope, move || {
                            let flows = WorkerFlowTable::new(table);
                            for op in ops {
                                apply_op(&flows, &keys, &stub_status, op);
                                // Give the model checker a preemption point
                                // between ops; a cheap hint under std.
                                thread::yield_now();
                            }
                        })
                        .expect("spawn worker")
                })
                .collect();
            for h in handles {
                h.join().expect("worker panicked");
            }
        });

        // Whatever survives must still be a valid FlowStatus value;
        // AtomicFlowStatus::load panics on a corrupt u8, so touching
        // .status() here catches use-after-free / torn writes the sanitizer
        // itself might not flag. Also touch the stub atomic via extract_ref
        // to make sure the locked state isn't corrupted.
        table.for_each_flow(|_k, v| {
            let _ = v.status();
            // We don't always have a related flow, it may have been dropped already, or we might
            // have a key that is identical in both directions.
            if let Some(related_flow) = v.related.as_ref().and_then(Weak::upgrade) {
                assert_ne!(
                    v.get_flags().is_initiator(),
                    related_flow.get_flags().is_initiator(),
                    "exactly one flow of a pair must be the initiator"
                );
            }
            let guard = v.locked.read();
            if let Some(stub) = guard.nat.stub() {
                let s = stub.status.load(Ordering::Relaxed);
                assert!(s < STATE_COUNT, "stub status out of range: {s}");
            }
        });
    }
}

/// Drive one bolero shape per iteration through [`concurrency::stress`]:
/// a single direct run on the std backend (real OS threads — build with
/// `just test sanitize=thread`), or the full portfolio under shuttle.
#[concurrency::model_test]
fn stress_test_concurrency_model() {
    bolero::check!()
        .with_type()
        .cloned()
        .for_each(|scenario: Scenario| {
            concurrency::stress(move || {
                scenario.run();
            });
        });
}
