// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Concurrent property tests for masquerade allocator replacement.
//!
//! Bolero generates ranges and per-thread operations; `concurrency::stress` explores each fixed
//! scenario. Packet threads allocate from the published generation while a writer re-reserves
//! surviving tuples in a replacement and publishes it.
//!
//! The suite checks that live and carried tuples remain unique and that contention never produces
//! [`AllocatorError::InternalIssue`]. Some scenarios retain every allocation for an exact
//! uniqueness oracle; others exercise release paths.
//!
//! Loom is excluded because its `Weak` shim keeps liveness entries alive. The suite uses
//! `model_test` because it invokes `stress` inside Bolero's outer loop.

#![cfg(test)]
#![cfg(not(feature = "loom"))]
use crate::masquerade::apalloc::tests::alloc::context::TestTimers;

use super::alloc::context::port;
use crate::NatPort;
use crate::masquerade::allocation::AllocatorError;
use crate::masquerade::apalloc::alloc::PoolSet;
use crate::masquerade::apalloc::mapping::{MappingKey, MappingScope, reap_expired_mapping};
use crate::masquerade::apalloc::port_alloc::AllocatedPort;
use crate::masquerade::apalloc::region::AddrInterval;
use crate::masquerade::apalloc::setup::{PoolSpec, pool_sets_for_specs};
use concurrency::slot::SlotOption;
use concurrency::sync::{Arc, Mutex};
use concurrency::thread;
// `spawn_scoped` is inherent on std's `Builder`, but supplied by `BuilderExt` under shuttle
#[cfg_attr(not(feature = "shuttle"), allow(unused_imports))]
use concurrency::thread::BuilderExt;
use net::flows::nat_state::FlowTimeout;
use net::ip::NextHeader;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

// 10.1.0.0, over a window narrow enough that generated ranges overlap most of the time and the
// pools stay cheap to build once per published generation.
const BASE: u128 = 0x0A01_0000;
const WINDOW: u128 = 8;
const MAX_EXPOSES: u8 = 3;
const MAX_RANGE_LEN: u8 = 4;

// Op streams are kept short: the backend explores interleavings of a fixed shape, so length costs
// schedule space without buying coverage.
const MAX_PACKET_OPS: usize = 6;
const MAX_CONFIG_OPS: usize = 3;
const PACKET_WORKERS: usize = 2;

const IDLE_TIMEOUT: FlowTimeout = FlowTimeout::from_secs(2 * 60);

/// What a packet thread does. Allocating and freeing model flows starting and ending; reserving
/// models a flow being carried over, and is the op that races reservation against allocation on
/// pools that are already published and in use.
#[derive(Clone, Copy, Debug, bolero::TypeGenerator)]
enum PacketOp {
    Allocate,
    FreeOldest,
    ReserveExisting,
}

/// What the config thread does. Production has a single writer, so only this thread republishes.
#[derive(Clone, Copy, Debug, bolero::TypeGenerator)]
enum ConfigOp {
    Republish,
    Idle,
}

/// One generated shape: the public ranges each expose claims, and an op stream per thread.
#[derive(Clone, Debug)]
struct Scenario {
    ranges: Vec<Vec<(u8, u8)>>,
    packet_ops: [Vec<PacketOp>; PACKET_WORKERS],
    config_ops: Vec<ConfigOp>,
    /// Whether this scenario exercises release paths instead of an exact monotone oracle.
    frees_allowed: bool,
}

impl bolero::TypeGenerator for Scenario {
    /// Ensure every generated shape has concurrent packet and configuration work.
    fn generate<D: bolero::Driver>(driver: &mut D) -> Option<Self> {
        let expose_count = usize::from(driver.produce::<u8>()? % MAX_EXPOSES + 1);
        let mut ranges = Vec::with_capacity(expose_count);
        for _ in 0..expose_count {
            let offset = driver.produce::<u8>()? % u8::try_from(WINDOW).ok()?;
            let length = driver.produce::<u8>()? % MAX_RANGE_LEN + 1;
            ranges.push(vec![(offset, length)]);
        }

        let mut packet_ops: [Vec<PacketOp>; PACKET_WORKERS] = driver.produce()?;
        for ops in &mut packet_ops {
            ops.truncate(MAX_PACKET_OPS);
            if !ops.iter().any(|op| matches!(op, PacketOp::Allocate)) {
                let at = driver.produce::<usize>()? % (ops.len() + 1);
                ops.insert(at, PacketOp::Allocate);
            }
        }

        let mut config_ops: Vec<ConfigOp> = driver.produce()?;
        config_ops.truncate(MAX_CONFIG_OPS);
        if !config_ops
            .iter()
            .any(|op| matches!(op, ConfigOp::Republish))
        {
            let at = driver.produce::<usize>()? % (config_ops.len() + 1);
            config_ops.insert(at, ConfigOp::Republish);
        }

        Some(Self {
            ranges,
            packet_ops,
            config_ops,
            frees_allowed: driver.produce()?,
        })
    }
}

/// A published generation and the reservations carried into it.
struct Published {
    generation: u64,
    pools: Vec<PoolSet<Ipv4Addr>>,
    carried: BTreeSet<(Ipv4Addr, u16)>,
    _reservations: Vec<AllocatedPort<Ipv4Addr>>,
}

impl Published {
    /// Build a generation and reserve its surviving tuples before publication.
    fn build(
        specs: &[PoolSpec],
        generation: u64,
        survivors: &[(usize, Ipv4Addr, NatPort)],
    ) -> Self {
        let pools = pool_sets_for_specs::<Ipv4Addr>(specs, NextHeader::TCP, false);
        let mut carried = BTreeSet::new();
        let mut reservations = Vec::new();

        for &(owner, ip, port) in survivors {
            let Some(pool) = pools.get(owner) else {
                continue;
            };
            match pool.reserve(ip, port) {
                Ok(reservation) => {
                    carried.insert((ip, port.as_u16()));
                    reservations.push(reservation);
                }
                // Same-spec replacement allocators must accept every survivor.
                Err(e) => {
                    panic!("re-reserving {ip}:{port} for generation {generation} failed: {e}")
                }
            }
        }

        Self {
            generation,
            pools,
            carried,
            _reservations: reservations,
        }
    }
}

/// Live tuples, keyed by generation.
///
/// Recording happens after allocation, so release scenarios cannot distinguish a hidden duplicate
/// from legitimate reuse. Scenarios that disable releases provide the exact oracle.
struct Live(Mutex<BTreeSet<(u64, Ipv4Addr, u16)>>);

impl Live {
    fn new() -> Self {
        Self(Mutex::new(BTreeSet::new()))
    }

    /// Record a freshly allocated pair, failing if it is already held.
    fn claim(&self, generation: u64, ip: Ipv4Addr, port: u16) {
        let mut live = self.0.lock();
        assert!(
            live.insert((generation, ip, port)),
            "generation {generation} handed out {ip}:{port} to two flows at once"
        );
    }

    /// Give a pair back, freeing it while the record is still locked so that no other thread can
    /// claim it before the allocator has actually released it.
    fn release(&self, generation: u64, allocation: AllocatedPort<Ipv4Addr>) {
        let mut live = self.0.lock();
        live.remove(&(generation, allocation.ip(), allocation.port().as_u16()));
        drop(allocation);
    }
}

impl Scenario {
    fn specs(&self) -> Vec<PoolSpec> {
        self.ranges
            .iter()
            .map(|ranges| {
                PoolSpec::new(
                    ranges
                        .iter()
                        .map(|&(offset, length)| {
                            let start = u128::from(offset);
                            let end = (start + u128::from(length) - 1).min(WINDOW - 1);
                            AddrInterval::new(BASE + start, BASE + end)
                        })
                        .collect(),
                    IDLE_TIMEOUT,
                )
            })
            .collect()
    }

    /// Race packet workers against allocator publication.
    fn run(&self) {
        let specs = self.specs();

        // The flows that already exist when the config change arrives.
        let initial = pool_sets_for_specs::<Ipv4Addr>(&specs, NextHeader::TCP, false);
        let mut existing = Vec::new();
        let mut survivors = Vec::new();
        for (owner, pool) in initial.iter().enumerate() {
            if let Ok(allocation) = pool.allocate(false) {
                survivors.push((owner, allocation.ip(), allocation.port()));
                existing.push(allocation);
            }
        }

        let slot = Arc::new(SlotOption::new(Some(Arc::new(Published::build(
            &specs, 0, &survivors,
        )))));
        let live = Arc::new(Live::new());

        thread::scope(|scope| {
            let mut packet_handles = Vec::new();

            for (index, ops) in self.packet_ops.iter().enumerate() {
                let slot = slot.clone();
                let live = live.clone();
                let ops = ops.clone();
                let survivors = survivors.clone();
                let frees_allowed = self.frees_allowed;
                packet_handles.push(
                    thread::Builder::new()
                        .name(format!("packet-{index}"))
                        .spawn_scoped(scope, move || {
                            packet_worker(&slot, &live, &ops, &survivors, frees_allowed)
                        })
                        .expect("spawn packet worker"),
                );
            }

            let config_handle = {
                let slot = slot.clone();
                let ops = self.config_ops.clone();
                let specs = specs.clone();
                let survivors = survivors.clone();
                thread::Builder::new()
                    .name("config".to_string())
                    .spawn_scoped(scope, move || {
                        let mut generation = 0u64;
                        for op in ops {
                            match op {
                                ConfigOp::Republish => {
                                    generation += 1;
                                    let next = Published::build(&specs, generation, &survivors);
                                    slot.store(Some(Arc::new(next)));
                                }
                                ConfigOp::Idle => {}
                            }
                            thread::yield_now();
                        }
                    })
                    .expect("spawn config worker")
            };

            // Collect rather than drop: an allocation released while another thread is still
            // allocating is one the record cannot reason about, so everything stays held until
            // every thread has finished.
            let leftovers: Vec<_> = packet_handles
                .into_iter()
                .map(|handle| handle.join().expect("packet worker panicked"))
                .collect();
            config_handle.join().expect("config worker panicked");
            drop(leftovers);
        });

        drop(existing);
    }
}

/// Return remaining allocations so they stay live until all workers finish.
fn packet_worker(
    slot: &SlotOption<Published>,
    live: &Live,
    ops: &[PacketOp],
    survivors: &[(usize, Ipv4Addr, NatPort)],
    frees_allowed: bool,
) -> Vec<(u64, AllocatedPort<Ipv4Addr>)> {
    // What this thread is holding, tagged with the generation it was drawn from.
    let mut held: Vec<(u64, AllocatedPort<Ipv4Addr>)> = Vec::new();

    for (step, op) in ops.iter().enumerate() {
        let published = slot.load_full().expect("pools are always published");

        match op {
            PacketOp::Allocate => {
                if published.pools.is_empty() {
                    continue;
                }
                let owner = step % published.pools.len();
                match published.pools[owner].allocate(false) {
                    Ok(allocation) => {
                        let pair = (allocation.ip(), allocation.port().as_u16());

                        // The writer re-reserved every survivor before publishing, so a new flow
                        // must never be handed what a carried-over flow still holds.
                        assert!(
                            !published.carried.contains(&pair),
                            "generation {} handed out {}:{}, which a carried-over flow holds",
                            published.generation,
                            pair.0,
                            pair.1
                        );

                        live.claim(published.generation, pair.0, pair.1);
                        held.push((published.generation, allocation));
                    }
                    Err(AllocatorError::InternalIssue(message)) => {
                        panic!(
                            "allocating from generation {}: {message}",
                            published.generation
                        )
                    }
                    // Running out of addresses or ports is a legitimate outcome.
                    Err(_) => {}
                }
            }
            PacketOp::FreeOldest => {
                if frees_allowed && !held.is_empty() {
                    let (generation, allocation) = held.remove(0);
                    live.release(generation, allocation);
                }
            }
            PacketOp::ReserveExisting => {
                // A carried tuple must stay unavailable. Hold unexpected successes so the model's
                // live set remains accurate.
                if let Some(&(owner, ip, port)) = survivors.get(step % survivors.len().max(1))
                    && let Some(pool) = published.pools.get(owner)
                {
                    let carried = published.carried.contains(&(ip, port.as_u16()));
                    match pool.reserve(ip, port) {
                        Ok(reservation) => {
                            assert!(
                                !carried,
                                "generation {} reserved {ip}:{port} a second time, although a \
                                 carried-over flow already holds it",
                                published.generation
                            );
                            live.claim(published.generation, ip, port.as_u16());
                            held.push((published.generation, reservation));
                        }
                        Err(AllocatorError::InternalIssue(message)) => panic!(
                            "reserving {ip}:{port} in generation {}: {message}",
                            published.generation
                        ),
                        // Refused because it is held, which is the ordinary outcome here.
                        Err(_) => {}
                    }
                }
            }
        }

        // Give the model checker a preemption point between ops; a cheap hint under std.
        thread::yield_now();
    }

    held
}

#[concurrency::model_test]
fn stress_test_config_change() {
    bolero::check!()
        .with_type()
        .cloned()
        .for_each(|scenario: Scenario| {
            concurrency::stress(move || {
                scenario.run();
            });
        });
}

/// Formatting must not drop the last address reference while holding the pool's read lock.
#[concurrency::model_test]
fn printing_the_pool_does_not_wedge_it_against_a_flow_ending() {
    concurrency::stress(|| {
        // One address, so the flow that ends is the last holder of the one being printed.
        let specs = vec![PoolSpec::new(
            vec![AddrInterval::new(BASE, BASE)],
            IDLE_TIMEOUT,
        )];
        let pools = Arc::new(pool_sets_for_specs::<Ipv4Addr>(
            &specs,
            NextHeader::TCP,
            false,
        ));

        let allocation = pools[0].allocate(false).expect("the pool can serve");

        let releaser = thread::spawn(move || drop(allocation));
        let printer = {
            let pools = pools.clone();
            thread::spawn(move || {
                let _ = format!("{}", pools[0]);
            })
        };

        printer.join().expect("the printing thread panicked");
        releaser.join().expect("the releasing thread panicked");
    });
}

/// A reservation racing a block release is contention, not corrupt state.
#[concurrency::model_test]
fn reservation_racing_block_release_is_not_an_internal_error() {
    concurrency::stress(|| {
        let specs = vec![PoolSpec::new(
            vec![AddrInterval::new(BASE, BASE)],
            IDLE_TIMEOUT,
        )];
        let pools = Arc::new(pool_sets_for_specs::<Ipv4Addr>(
            &specs,
            NextHeader::TCP,
            false,
        ));

        let allocation = pools[0].allocate(false).expect("the pool can serve");
        let (ip, port) = (allocation.ip(), allocation.port());

        let releaser = thread::spawn(move || drop(allocation));
        let reserver = {
            let pools = pools.clone();
            thread::spawn(move || pools[0].reserve(ip, port))
        };

        let outcome = reserver.join().expect("the reserving thread panicked");
        releaser.join().expect("the releasing thread panicked");

        if let Err(AllocatorError::InternalIssue(message)) = &outcome {
            panic!("a reservation racing the release of its block was called a bug: {message}");
        }
    });
}

/// An expired weak entry must not erase a block inserted at the same index.
#[concurrency::model_test]
fn tidying_a_dead_block_entry_does_not_drop_a_live_one() {
    concurrency::stress(|| {
        let address = Ipv4Addr::from(u32::try_from(BASE).unwrap_or_else(|_| unreachable!()));
        let specs = vec![PoolSpec::new(
            vec![AddrInterval::new(BASE, BASE)],
            IDLE_TIMEOUT,
        )];
        let pools = Arc::new(pool_sets_for_specs::<Ipv4Addr>(
            &specs,
            NextHeader::TCP,
            false,
        ));

        let keeper_port = NatPort::new_port_checked(1024).unwrap_or_else(|_| unreachable!());
        let _keeper = pools[0]
            .reserve(address, keeper_port)
            .expect("the keeper reservation");
        // This opens the next block and leaves a stale per-thread hint when dropped.
        drop(pools[0].allocate(false).expect("the second block"));

        let holder = {
            let pools = pools.clone();
            thread::spawn(move || pools[0].allocate(false).ok())
        };
        let mine = pools[0].allocate(false).ok();
        let theirs = holder.join().expect("the other task panicked");

        if mine.is_some() || theirs.is_some() {
            let port = NatPort::new_port_checked(1400).unwrap_or_else(|_| unreachable!());
            let outcome = pools[0].reserve(address, port);
            assert!(
                outcome.is_ok(),
                "a block in use was dropped from the list: reserving into it gave {outcome:?}"
            );
        }
    });
}

/// Test the race `reap_expired_mapping`'s own docs accept: a mapping's reaper racing a fresh
/// `get_or_create_mapping` call that lands on the very subscriber the reaper is emptying. The
/// accepted outcome is self-healing degradation (the new mapping may end up on an orphaned
/// `Subscriber` row, transiently losing Paired pinning until it too expires), not corruption. The
/// fresh mapping must always succeed with a port distinct from the one being reaped.
//
// This test also demonstrates why SubscribersTable cannot simply be a DashMap under the model
// backends: remove_if runs its closure while holding a shard lock that shuttle cannot see, and the
// closure touches a façade lock, which is a scheduling point. Shuttle would the task there with the
// real lock held and the executor would get stuck in a futex it could never wake.
#[concurrency::model_test]
fn reaping_a_subscriber_races_a_fresh_mapping_on_it_without_corruption() {
    concurrency::stress(|| {
        let timers = TestTimers::default();
        let specs = vec![PoolSpec::new(
            vec![AddrInterval::new(BASE, BASE)],
            // Set a zero idle timeout, so every mapping this pool hands out is already expired by
            // the time the reaper looks at it. Otherwise, reap_expired_mapping() refuses to reap a
            // mapping that is still live and the race would never occur.
            FlowTimeout::ZERO,
        )];
        let pool = Arc::new(
            pool_sets_for_specs::<Ipv4Addr>(&specs, NextHeader::TCP, false)
                .into_iter()
                .next()
                .unwrap_or_else(|| unreachable!()),
        );

        let subscriber_ip = Ipv4Addr::from(u32::try_from(BASE).unwrap_or_else(|_| unreachable!()));
        let key1 = MappingKey::new(port(1), MappingScope::Independent);
        let key2 = MappingKey::new(port(2), MappingScope::Independent);

        // Keep the mapping, but not as a flow: a flow on it would keep it from expiring.
        let mapping1 = pool
            .get_or_create_mapping(subscriber_ip, key1, false, &timers)
            .expect("room for the first mapping")
            .shared();
        let subscriber = pool
            .subscribers()
            .get(subscriber_ip)
            .expect("a subscriber row exists after the first mapping");

        let reaper = {
            let subscriber = subscriber.clone();
            let subscribers = pool.subscribers().clone();
            let mapping1 = mapping1.clone();
            thread::spawn(move || {
                reap_expired_mapping(&subscriber, subscriber_ip, key1, &mapping1, &subscribers)
            })
        };
        let fresh = {
            let pool = pool.clone();
            thread::spawn(move || {
                let timers = TestTimers::default();
                pool.get_or_create_mapping(subscriber_ip, key2, false, &timers)
            })
        };

        let reaped = reaper.join().expect("the reaper thread panicked");
        assert!(reaped, "the mapping was not reaped, so there was no race");
        let outcome = fresh.join().expect("the fresh-mapping thread panicked");

        let mapping2 = outcome.expect("a fresh mapping must always succeed, even mid-race");
        assert_ne!(
            (mapping1.ip(), mapping1.port()),
            (mapping2.ip(), mapping2.port()),
            "the racing reap and fresh-mapping calls handed out the same tuple twice"
        );
    });
}

/// Two workers new to an address whose every block is handed out, with one port free in each, both
/// get a port, and not the same one.
#[concurrency::model_test]
fn workers_share_the_free_ports_of_handed_out_blocks() {
    use crate::masquerade::apalloc::alloc::{IpAllocator, NatPool};
    use crate::masquerade::apalloc::reserved::ReservedPorts;
    use lpm::prefix::{PortRange, PrefixPortsSet, PrefixWithOptionalPorts};

    concurrency::stress(|| {
        // Port forwarding claims all but the top two blocks, keeping the model small.
        let claims = PrefixPortsSet::from([PrefixWithOptionalPorts::new(
            "10.1.0.0/32".into(),
            Some(PortRange::new(1024, 65023).unwrap_or_else(|_| unreachable!())),
        )]);
        let start = u128::from(u32::from(Ipv4Addr::new(10, 1, 0, 0)));
        let allocator = IpAllocator::<Ipv4Addr>::new(
            NatPool::for_range(
                AddrInterval::new(start, start),
                ReservedPorts::from_set(&claims),
                true,
            ),
            false,
        );
        let mut held: Vec<_> = (0..512)
            .map(|_| allocator.allocate(false).expect("two blocks have room"))
            .collect();
        assert!(allocator.allocate(false).is_err(), "both blocks are full");
        // Free one port in each block; both blocks stay handed out.
        drop(held.swap_remove(0));
        drop(held.pop());

        let workers: Vec<_> = (0..2)
            .map(|_| {
                let allocator = allocator.clone();
                thread::spawn(move || allocator.allocate(false))
            })
            .collect();
        let drawn: Vec<_> = workers
            .into_iter()
            .map(|worker| {
                worker
                    .join()
                    .expect("the worker panicked")
                    .expect("a port was free for each worker")
            })
            .collect();
        let ports: BTreeSet<u16> = drawn.iter().map(|port| port.port().as_u16()).collect();
        assert_eq!(ports.len(), 2, "two workers were handed the same port");
        assert!(
            allocator.allocate(false).is_err(),
            "the address is full again"
        );
        drop((drawn, held));
    });
}

/// Two workers whose current block is the same handed-out block, with one port left in it, both
/// ask for another port. Whichever loses the race for that port must find one in the other block,
/// not give up on the address.
///
/// Each address in the pool is in use, so giving up on it fails the allocation outright.
#[concurrency::model_test]
fn the_worker_that_loses_a_shared_block_finds_another() {
    use crate::masquerade::apalloc::alloc::{IpAllocator, NatPool};
    use crate::masquerade::apalloc::reserved::ReservedPorts;
    use lpm::prefix::{PortRange, PrefixPortsSet, PrefixWithOptionalPorts};

    concurrency::stress(|| {
        // Port forwarding claims all but the top two blocks, keeping the model small.
        let claims = PrefixPortsSet::from([PrefixWithOptionalPorts::new(
            "10.1.0.0/32".into(),
            Some(PortRange::new(1024, 65023).unwrap_or_else(|_| unreachable!())),
        )]);
        let start = u128::from(u32::from(Ipv4Addr::new(10, 1, 0, 0)));
        let allocator = IpAllocator::<Ipv4Addr>::new(
            NatPool::for_range(
                AddrInterval::new(start, start),
                ReservedPorts::from_set(&claims),
                true,
            ),
            false,
        );
        let held: Vec<_> = (0..512)
            .map(|_| allocator.allocate(false).expect("two blocks have room"))
            .collect();
        // Free three ports in each block. Both blocks stay handed out, so the workers below both
        // take whichever comes first in the block map, and it has room for three: one port each,
        // then one for whichever worker is quicker.
        let (mut low, mut high): (Vec<_>, Vec<_>) = held
            .into_iter()
            .partition(|port| port.port().as_u16() < 65280);
        low.truncate(low.len() - 3);
        high.truncate(high.len() - 3);

        // Both workers draw their first port before either draws its second.
        let first_drawn = Arc::new(concurrency::sync::Barrier::new(2));
        let workers: Vec<_> = (0..2)
            .map(|_| {
                let allocator = allocator.clone();
                let first_drawn = first_drawn.clone();
                thread::spawn(move || {
                    let first = allocator.allocate(false);
                    first_drawn.wait();
                    let second = allocator.allocate(false);
                    (first, second)
                })
            })
            .collect();
        let drawn: Vec<_> = workers
            .into_iter()
            .flat_map(|worker| {
                let (first, second) = worker.join().expect("the worker panicked");
                [first, second]
            })
            .map(|port| port.expect("the address had six free ports for four requests"))
            .collect();
        let ports: BTreeSet<u16> = drawn.iter().map(|port| port.port().as_u16()).collect();
        assert_eq!(ports.len(), 4, "two requests were handed the same port");
        drop((drawn, low, high));
    });
}

/// Eight workers new to an address whose every block is handed out, with one port free in each,
/// all ask at once. They all try the same block first, and each one that loses it must try the
/// next, until every one has a port: none may give up on the address while a port is free.
///
/// Under shuttle this also runs round-robin, which keeps the workers in lockstep: the random and
/// PCT schedules rarely make more than one or two of them lose.
#[concurrency::model_test]
fn workers_racing_for_the_last_ports_all_get_one() {
    concurrency::stress(workers_race_for_the_last_ports);
    #[cfg(feature = "shuttle")]
    shuttle::Runner::new(
        shuttle::scheduler::RoundRobinScheduler::new(1),
        concurrency::shuttle_config(),
    )
    .run(workers_race_for_the_last_ports);
}

fn workers_race_for_the_last_ports() {
    use crate::masquerade::apalloc::alloc::{IpAllocator, NatPool};
    use crate::masquerade::apalloc::reserved::ReservedPorts;
    use lpm::prefix::{PortRange, PrefixPortsSet, PrefixWithOptionalPorts};

    const WORKERS: u16 = 8;

    {
        // Port forwarding claims every block below the top WORKERS, and all but the first two
        // ports of each of those.
        let first = 256 - WORKERS;
        let address = Ipv4Addr::new(10, 1, 0, 0);
        let claim = |start, end| {
            PrefixWithOptionalPorts::new(
                "10.1.0.0/32".into(),
                Some(PortRange::new(start, end).unwrap_or_else(|_| unreachable!())),
            )
        };
        let claims: PrefixPortsSet = std::iter::once(claim(1024, first * 256 - 1))
            .chain((first..256).map(|block| claim(block * 256 + 2, block * 256 + 255)))
            .collect();
        let start = u128::from(u32::from(address));
        let allocator = IpAllocator::<Ipv4Addr>::new(
            NatPool::for_range(
                AddrInterval::new(start, start),
                ReservedPorts::from_set(&claims),
                true,
            ),
            false,
        );
        // Holding the first port of each block hands it out and leaves it one port free.
        let held: Vec<_> = (first..256)
            .map(|block| {
                allocator
                    .reserve(address, port(block * 256))
                    .expect("the port is not claimed")
            })
            .collect();

        let ready = Arc::new(concurrency::sync::Barrier::new(usize::from(WORKERS)));
        let workers: Vec<_> = (0..WORKERS)
            .map(|_| {
                let allocator = allocator.clone();
                let ready = ready.clone();
                thread::spawn(move || {
                    ready.wait();
                    allocator.allocate(false)
                })
            })
            .collect();
        let drawn: Vec<_> = workers
            .into_iter()
            .map(|worker| {
                worker
                    .join()
                    .expect("the worker panicked")
                    .expect("a port was free for each worker")
            })
            .collect();
        let ports: BTreeSet<u16> = drawn.iter().map(|port| port.port().as_u16()).collect();
        assert_eq!(
            ports.len(),
            usize::from(WORKERS),
            "two workers were handed the same port"
        );
        assert!(
            allocator.allocate(false).is_err(),
            "the address is full again"
        );
        drop((drawn, held));
    }
}
