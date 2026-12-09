// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Property tests for pools built over overlapping public ranges.
//!
//! Generated ranges come from a narrow window so overlap is common. The properties require unique
//! live tuples, allocations within each expose's ranges, and safe carry-over between generations.

#![cfg(test)]
use crate::masquerade::apalloc::tests::alloc::context::TestTimers;

use crate::NatPort;
use crate::masquerade::allocation::AllocatorError;
use crate::masquerade::apalloc::alloc::{PoolSet, map_address};
use crate::masquerade::apalloc::mapping::{MappingKey, MappingScope};
use crate::masquerade::apalloc::port_alloc::AllocatedPort;
use crate::masquerade::apalloc::region::AddrInterval;
use crate::masquerade::apalloc::setup::{PoolSpec, narrow_budget_specs, pool_sets_for_specs};
use bolero::{Driver, TypeGenerator};
use lpm::prefix::{PortRange, PrefixPortsSet, PrefixWithOptionalPorts};
use net::flows::nat_state::FlowTimeout;
use net::ip::NextHeader;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::num::NonZero;

// 10.1.0.0, with a window small enough that regions stay cheap to build.
const BASE: u128 = 0x0A01_0000;
const WINDOW: u128 = 16;
const MAX_OWNERS: u8 = 4;
const MAX_RANGES_PER_OWNER: u8 = 2;
const MAX_RANGE_LEN: u8 = 8;
// Enough allocations for several exposes to be served repeatedly out of any shared region.
const ALLOCATIONS: usize = 24;

const IDLE_TIMEOUT: FlowTimeout = FlowTimeout::from_secs(2 * 60);

/// One generated configuration: for each expose, the public ranges it masquerades onto.
#[derive(Debug, Clone)]
struct Config {
    owners: Vec<Vec<(u8, u8)>>,
}

impl TypeGenerator for Config {
    fn generate<D: Driver>(driver: &mut D) -> Option<Self> {
        let owner_count = usize::from(driver.produce::<u8>()? % MAX_OWNERS + 1);
        let mut owners = Vec::with_capacity(owner_count);
        for _ in 0..owner_count {
            let range_count = usize::from(driver.produce::<u8>()? % MAX_RANGES_PER_OWNER + 1);
            let mut ranges = Vec::with_capacity(range_count);
            for _ in 0..range_count {
                let offset = driver.produce::<u8>()? % u8::try_from(WINDOW).ok()?;
                let length = driver.produce::<u8>()? % MAX_RANGE_LEN + 1;
                ranges.push((offset, length));
            }
            owners.push(ranges);
        }
        Some(Self { owners })
    }
}

impl Config {
    fn owner_ranges(&self) -> Vec<Vec<AddrInterval>> {
        self.owners
            .iter()
            .map(|ranges| {
                ranges
                    .iter()
                    .map(|&(offset, length)| {
                        let start = u128::from(offset);
                        let end = (start + u128::from(length) - 1).min(WINDOW - 1);
                        AddrInterval::new(BASE + start, BASE + end)
                    })
                    .collect()
            })
            .collect()
    }

    fn specs(&self) -> Vec<PoolSpec> {
        self.owner_ranges()
            .into_iter()
            .map(|public_ranges| PoolSpec::new(public_ranges, IDLE_TIMEOUT))
            .collect()
    }

    fn pool_sets(&self) -> Vec<PoolSet<Ipv4Addr>> {
        // No randomization: a failure has to reproduce from its seed alone.
        pool_sets_for_specs::<Ipv4Addr>(&self.specs(), NextHeader::TCP, false)
    }

    fn owner_count(&self) -> usize {
        self.owners.len()
    }
}

fn bits(ip: Ipv4Addr) -> u128 {
    u128::from(ip.to_bits())
}

fn declares(ranges: &[AddrInterval], ip: Ipv4Addr) -> bool {
    ranges.iter().any(|range| range.contains(bits(ip)))
}

/// Allocate round-robin across the exposes, holding every allocation so nothing is freed and
/// reused mid-run. Returns which expose got what.
fn allocate_round_robin(
    pool_sets: &[PoolSet<Ipv4Addr>],
    count: usize,
) -> Vec<(usize, AllocatedPort<Ipv4Addr>)> {
    let mut held = Vec::new();
    for step in 0..count {
        let owner = step % pool_sets.len();
        if let Ok(allocation) = pool_sets[owner].allocate(false) {
            held.push((owner, allocation));
        }
    }
    held
}

#[test]
fn allocations_are_unique_and_within_the_declared_ranges() {
    bolero::check!()
        .with_type()
        .cloned()
        .for_each(|config: Config| {
            let ranges = config.owner_ranges();
            let pool_sets = config.pool_sets();
            assert_eq!(pool_sets.len(), config.owner_count());

            let mut seen = BTreeSet::new();
            for (owner, allocation) in allocate_round_robin(&pool_sets, ALLOCATIONS) {
                let ip = allocation.ip();
                let port = allocation.port().as_u16();

                // Two live flows may not share a public address and port, whichever exposes they
                // belong to: their reverse flow keys would be identical and return traffic for one
                // would be delivered to the other.
                assert!(
                    seen.insert((ip, port)),
                    "{ip}:{port} was handed out twice, the second time to expose {owner}"
                );

                // An expose may only be given an address it declares, however the space was cut.
                assert!(
                    declares(&ranges[owner], ip),
                    "expose {owner} was given {ip}, which is outside the ranges it declares"
                );

                // TCP pools keep off the IANA system range.
                assert!(port >= 1024, "{ip}:{port} is in the well-known port range");
            }
        });
}

#[test]
fn freed_allocations_become_available_again() {
    bolero::check!()
        .with_type()
        .cloned()
        .for_each(|config: Config| {
            let pool_sets = config.pool_sets();

            let first = allocate_round_robin(&pool_sets, ALLOCATIONS);
            let taken: BTreeSet<_> = first
                .iter()
                .map(|(_, allocation)| (allocation.ip(), allocation.port().as_u16()))
                .collect();
            assert!(!taken.is_empty(), "a config with ranges allocated nothing");
            drop(first);

            // Everything was released, so the same space must be servable again. Values need not
            // repeat, but the pools must not have leaked capacity.
            let second = allocate_round_robin(&pool_sets, ALLOCATIONS);
            assert_eq!(
                second.len(),
                taken.len(),
                "the pools served fewer allocations after everything was freed"
            );
        });
}

#[test]
fn a_port_freed_while_neighbours_are_held_is_reused() {
    let specs = vec![PoolSpec::new(
        vec![AddrInterval::new(BASE, BASE)],
        IDLE_TIMEOUT,
    )];
    let pool_sets = pool_sets_for_specs::<Ipv4Addr>(&specs, NextHeader::TCP, false);

    let mut held: Vec<_> = (0..5)
        .map(|_| pool_sets[0].allocate(false).expect("pool has room"))
        .collect();

    let returned = held.remove(2);
    let tuple = (returned.ip(), returned.port().as_u16());
    drop(returned);

    let next = pool_sets[0].allocate(false).expect("pool has room");
    assert_eq!((next.ip(), next.port().as_u16()), tuple);
}

/// A tuple accepted during carry-over must not be allocated to a new flow.
#[test]
fn re_reservation_after_a_config_change_is_honoured() {
    bolero::check!()
        .with_type()
        .cloned()
        .for_each(|(before, after): (Config, Config)| {
            let before_pools = before.pool_sets();
            let held = allocate_round_robin(&before_pools, ALLOCATIONS);

            let after_ranges = after.owner_ranges();
            let after_pools = after.pool_sets();

            // Carry each flow over to the new pools, where the new config still has an expose for
            // it. Flows whose expose is gone would be invalidated instead.
            let mut carried = Vec::new();
            let mut reserved = BTreeSet::new();
            for (owner, allocation) in &held {
                let Some(pool_set) = after_pools.get(*owner) else {
                    continue;
                };
                let ip = allocation.ip();
                let port = allocation.port();
                match pool_set.reserve(ip, port) {
                    Ok(reservation) => {
                        // Accepting an address means the expose really does declare it under the
                        // new config; nothing may be carried over into space it no longer holds.
                        assert!(
                            declares(&after_ranges[*owner], ip),
                            "expose {owner} kept {ip}, which its new config does not declare"
                        );
                        assert!(
                            reserved.insert((ip, port.as_u16())),
                            "{ip}:{port} was reserved twice across exposes"
                        );
                        carried.push(reservation);
                    }
                    Err(AllocatorError::NoPoolFound) => {
                        // The new config dropped that address, so the flow cannot be carried over.
                        assert!(
                            !declares(&after_ranges[*owner], ip),
                            "expose {owner} was refused {ip}, which its new config declares"
                        );
                    }
                    Err(_) => {}
                }
            }

            // New flows arriving under the new config must not be given anything a carried-over
            // flow is still using.
            for (_, allocation) in allocate_round_robin(&after_pools, ALLOCATIONS) {
                let pair = (allocation.ip(), allocation.port().as_u16());
                assert!(
                    !reserved.contains(&pair),
                    "{}:{} was allocated although a carried-over flow holds it",
                    pair.0,
                    pair.1
                );
            }

            drop(carried);
        });
}

//= https://www.rfc-editor.org/rfc/rfc5382#section-7.1
//= type=test
//# REQ-7:  A NAT MUST NOT have a "Port assignment" behavior of "Port
//# overloading" for TCP.
//= https://www.rfc-editor.org/rfc/rfc4787#section-4.2.1
//= type=test
//# REQ-3:  A NAT MUST NOT have a "Port assignment" behavior of "Port
//# overloading".
#[test]
#[cfg_attr(emulated, ignore = "exhaustive allocator walk is too slow to emulate")]
fn a_region_can_be_allocated_dry() {
    const PORTS_PER_ADDRESS: usize = 65536 - 1024;
    const ADDRESSES: usize = 2;

    let specs = vec![PoolSpec::new(
        vec![AddrInterval::new(BASE, BASE + ADDRESSES as u128 - 1)],
        IDLE_TIMEOUT,
    )];
    let pool_sets = pool_sets_for_specs::<Ipv4Addr>(&specs, NextHeader::TCP, false);

    let first = Ipv4Addr::from(u32::try_from(BASE).unwrap_or_else(|_| unreachable!()));
    let mut held = Vec::new();
    let mut seen = BTreeSet::new();
    let mut moved_at = None;

    while let Ok(allocation) = pool_sets[0].allocate(false) {
        let tuple = (allocation.ip(), allocation.port().as_u16());
        assert!(tuple.1 >= 1024);
        assert!(
            seen.insert(tuple),
            "{}:{} was handed out twice",
            tuple.0,
            tuple.1
        );
        if tuple.0 != first && moved_at.is_none() {
            moved_at = Some(held.len());
        }
        held.push(allocation);
        assert!(held.len() <= ADDRESSES * PORTS_PER_ADDRESS);
    }

    assert_eq!(moved_at, Some(PORTS_PER_ADDRESS));
    assert_eq!(held.len(), ADDRESSES * PORTS_PER_ADDRESS);

    drop(held);
    assert!(pool_sets[0].allocate(false).is_ok());
}

///////////////////////////////////////////////////////////////////////////////
// Address pinning under exhaustion
///////////////////////////////////////////////////////////////////////////////

//= https://www.rfc-editor.org/rfc/rfc4787#section-4.1
//= type=test
//# REQ-2:  It is RECOMMENDED that a NAT have an "IP address pooling"
//# behavior of "Paired".
//
// A subscriber forced to spill by port exhaustion must pin exactly as many addresses as exhaustion
// actually forced: one per address boundary crossed, never one per flow.
#[test]
#[cfg_attr(emulated, ignore = "exhaustive allocator walk is too slow to emulate")]
fn a_subscriber_pins_only_as_many_addresses_as_exhaustion_forces() {
    const PORTS_PER_ADDRESS: usize = 65536 - 1024;
    const ADDRESSES: usize = 2;

    let timers = TestTimers::default();
    let specs = vec![PoolSpec::new(
        vec![AddrInterval::new(BASE, BASE + ADDRESSES as u128 - 1)],
        IDLE_TIMEOUT,
    )];
    let pool_sets = pool_sets_for_specs::<Ipv4Addr>(&specs, NextHeader::TCP, false);
    let pool = &pool_sets[0];

    let subscriber_ip =
        Ipv4Addr::from(u32::try_from(BASE + 1000).unwrap_or_else(|_| unreachable!()));

    let mut seen_ips: Vec<Ipv4Addr> = Vec::new();
    let mut moved_at = None;
    let mut held = Vec::new();

    // The private port space is 16 bits, so one subscriber cannot generate more than 65k distinct
    // mappings. As a consequence, it cannot drain two full addresses' worth of public ports (2 *
    // 64512). So this can only ever force a single spill: the second address never comes close to
    // exhaustion from one subscriber alone.
    for draw in 1..=u16::MAX {
        let key = MappingKey::new(
            NatPort::new_port(NonZero::new(draw).unwrap_or_else(|| unreachable!())),
            MappingScope::Independent,
        );
        let Ok(mapping) = pool.get_or_create_mapping(subscriber_ip, key, false, &timers) else {
            break;
        };
        if !seen_ips.contains(&mapping.ip()) {
            seen_ips.push(mapping.ip());
            if seen_ips.len() == 2 && moved_at.is_none() {
                moved_at = Some(held.len());
            }
        }
        held.push(mapping);
    }

    assert_eq!(
        seen_ips.len(),
        2,
        "{} draws pinned {} address(es) for one subscriber, not exactly the 2 that exhaustion forces; \
         either it spilled too early (Paired pooling regressed) or kept spilling instead of stabilizing on its second address",
        held.len(),
        seen_ips.len()
    );
    assert_eq!(
        moved_at,
        Some(PORTS_PER_ADDRESS),
        "the spill to a second address did not happen exactly at the first address's capacity"
    );
}

const MIN_BUDGET: u16 = 4;
const MAX_BUDGET: u16 = 32;

// An interleaved sequence of draws between two subscribers sharing one narrow-budget pool.
#[derive(Debug, Clone)]
struct IsolationScenario {
    budget: u16,
    // "true" draws for subscriber A next, "false" for subscriber B.
    plan: Vec<bool>,
}

impl TypeGenerator for IsolationScenario {
    fn generate<D: Driver>(driver: &mut D) -> Option<Self> {
        let budget =
            MIN_BUDGET + u16::from(driver.produce::<u8>()?) % (MAX_BUDGET - MIN_BUDGET + 1);
        let mut plan: Vec<bool> = driver.produce()?;
        // Long enough to force each subscriber to spill a few times over, short enough to stay
        // cheap regardless of how small `budget` came out.
        plan.truncate(6 * usize::from(MAX_BUDGET));
        Some(Self { budget, plan })
    }
}

//= https://www.rfc-editor.org/rfc/rfc4787#section-4.1
//= type=test
//# REQ-2:  It is RECOMMENDED that a NAT have an "IP address pooling"
//# behavior of "Paired".
//
// One subscriber being forced to spill under exhaustion must never pin an extra address for a
// different subscriber sharing the same pool
#[test]
fn one_subscriber_s_exhaustion_never_pins_an_extra_address_for_another() {
    bolero::check!()
        .with_type()
        .cloned()
        .for_each(|scenario: IsolationScenario| {
            let timers = TestTimers::default();
            let specs = narrow_budget_specs(BASE, scenario.budget);
            let pool_sets = pool_sets_for_specs::<Ipv4Addr>(&specs, NextHeader::TCP, false);
            let pool = &pool_sets[0];

            let subscriber_a =
                Ipv4Addr::from(u32::try_from(BASE + 1000).unwrap_or_else(|_| unreachable!()));
            let subscriber_b =
                Ipv4Addr::from(u32::try_from(BASE + 1001).unwrap_or_else(|_| unreachable!()));

            let mut seen: BTreeMap<Ipv4Addr, BTreeSet<Ipv4Addr>> = BTreeMap::new();
            let mut held = Vec::new();

            for (step, draws_a) in scenario.plan.iter().enumerate() {
                let Ok(private_port) = u16::try_from(step + 1) else {
                    break;
                };
                let (subscriber, other) = if *draws_a {
                    (subscriber_a, subscriber_b)
                } else {
                    (subscriber_b, subscriber_a)
                };
                let before_other = seen.get(&other).cloned().unwrap_or_default();
                let before_len = seen.get(&subscriber).map_or(0, BTreeSet::len);

                let key = MappingKey::new(
                    NatPort::new_port(NonZero::new(private_port).unwrap_or_else(|| unreachable!())),
                    MappingScope::Independent,
                );
                if let Ok(mapping) = pool.get_or_create_mapping(subscriber, key, false, &timers) {
                    seen.entry(subscriber).or_default().insert(mapping.ip());
                    held.push(mapping);
                }

                assert_eq!(
                    seen.get(&other).cloned().unwrap_or_default(),
                    before_other,
                    "subscriber {other}'s pinned addresses changed as a side effect of a draw for subscriber {subscriber}"
                );
                let after_len = seen.get(&subscriber).map_or(0, BTreeSet::len);
                assert!(
                    after_len <= before_len + 1,
                    "subscriber {subscriber} pinned more than one new address from a single draw"
                );
            }
        });
}

#[test]
#[cfg_attr(miri, ignore = "exhaustive allocator walk is too slow under miri")]
fn a_freed_port_block_is_reused_while_its_address_is_held() {
    const PORTS_PER_BLOCK: usize = 256;
    const PORTS_PER_ADDRESS: usize = 65536 - 1024;

    let specs = vec![PoolSpec::new(
        vec![AddrInterval::new(BASE, BASE)],
        IDLE_TIMEOUT,
    )];
    let pool_sets = pool_sets_for_specs::<Ipv4Addr>(&specs, NextHeader::TCP, false);

    let mut held = Vec::with_capacity(PORTS_PER_ADDRESS);
    while let Ok(allocation) = pool_sets[0].allocate(false) {
        held.push(allocation);
        assert!(held.len() <= PORTS_PER_ADDRESS);
    }
    assert_eq!(held.len(), PORTS_PER_ADDRESS);

    let freed_block = 1024..=1279u16;
    held.retain(|allocation| !freed_block.contains(&allocation.port().as_u16()));
    assert_eq!(held.len(), PORTS_PER_ADDRESS - PORTS_PER_BLOCK);

    for _ in 0..PORTS_PER_BLOCK {
        let allocation = pool_sets[0]
            .allocate(false)
            .expect("the freed block has room");
        assert!(freed_block.contains(&allocation.port().as_u16()));
        held.push(allocation);
    }
    assert!(pool_sets[0].allocate(false).is_err());
}

///////////////////////////////////////////////////////////////////////////////
// IPv6
///////////////////////////////////////////////////////////////////////////////

#[test]
fn the_offset_mapping_refuses_an_address_it_cannot_index() {
    let start = net::ipv6::DOC_PREFIX_BITS;
    let mapping = BTreeMap::from([(start, 0u32)]);

    assert_eq!(map_address(Ipv6Addr::from(start + 1), &mapping), Ok(1));
    assert_eq!(
        map_address(Ipv6Addr::from(start + u128::from(u32::MAX)), &mapping),
        Ok(u32::MAX)
    );
    for beyond in [u128::from(u32::MAX) + 1, 1u128 << 33] {
        assert_eq!(
            map_address(Ipv6Addr::from(start + beyond), &mapping),
            Err(AllocatorError::NoPoolFound)
        );
    }
}

/// A region may hold more addresses than a `u32` can index, in which case the bitmap covers only
/// the first 2^32 of them. An address past that is inside the region but not servable, which a
/// flow carried across a config change can present, and which must be an error rather than a panic
/// part way through applying a config.
#[test]
#[cfg_attr(miri, ignore = "the 2^32-entry bitmap is too slow under miri")]
fn an_address_past_the_indexable_span_is_refused_rather_than_panicking() {
    let start = net::ipv6::DOC_PREFIX_BITS;
    // Far wider than the bitmap can index.
    let specs = vec![PoolSpec::new(
        vec![AddrInterval::new(start, start + (1u128 << 40))],
        IDLE_TIMEOUT,
    )];
    let pool_sets = pool_sets_for_specs::<Ipv6Addr>(&specs, NextHeader::TCP, false);
    let port = NatPort::new_port_checked(4096).unwrap_or_else(|_| unreachable!());

    // Just inside the indexable span: an ordinary carry-over, which must still work.
    let near = Ipv6Addr::from(start + 1);
    assert!(
        pool_sets[0].reserve(near, port).is_ok(),
        "an address the pool can index was refused"
    );

    // Past it: refused, and specifically not a panic.
    let far = Ipv6Addr::from(start + (1u128 << 33));
    assert_eq!(
        pool_sets[0].reserve(far, port).unwrap_err(),
        AllocatorError::NoPoolFound,
        "an address the pool cannot index should be refused as unserved"
    );
}

/// The pools are generic over the address family but every other test here is IPv4. Allocating
/// from an IPv6 pool goes through the offset mapping that IPv4 skips entirely, so cover it.
#[test]
fn ipv6_pools_allocate_within_their_range() {
    let start = net::ipv6::DOC_PREFIX_BITS;
    let end = start + 3;
    let specs = vec![PoolSpec::new(
        vec![AddrInterval::new(start, end)],
        IDLE_TIMEOUT,
    )];
    let pool_sets = pool_sets_for_specs::<Ipv6Addr>(&specs, NextHeader::TCP, false);

    let mut held = Vec::new();
    let mut seen = BTreeSet::new();
    for step in 0..8 {
        let allocation = pool_sets[0].allocate(false).expect("pool has room");
        let bits = u128::from(allocation.ip());
        if step == 0 {
            assert_eq!(bits, start, "the offset mapping skipped the range start");
        }
        assert!(
            (start..=end).contains(&bits),
            "{} is outside the range the pool was built for",
            allocation.ip()
        );
        assert!(
            seen.insert((allocation.ip(), allocation.port().as_u16())),
            "{}:{} was handed out twice",
            allocation.ip(),
            allocation.port()
        );
        held.push(allocation);
    }
}

#[test]
fn a_live_tuple_cannot_be_reserved_again() {
    let specs = vec![PoolSpec::new(
        vec![AddrInterval::new(BASE, BASE)],
        IDLE_TIMEOUT,
    )];
    let pool_sets = pool_sets_for_specs::<Ipv4Addr>(&specs, NextHeader::TCP, false);

    let held = pool_sets[0].allocate(false).expect("pool has room");
    let tuple = (held.ip(), held.port());
    assert!(pool_sets[0].reserve(tuple.0, tuple.1).is_err());

    drop(held);
    assert!(pool_sets[0].reserve(tuple.0, tuple.1).is_ok());
}

/// What port forwarding may serve over a shared region is off limits to every owner of it, not only
/// to the expose the rule was written on: they allocate from one allocator, so a tuple one of them
/// hands out is a tuple the other cannot serve either.
#[test]
fn a_shared_region_honours_the_claims_of_every_owner() {
    let address = Ipv4Addr::from(u32::try_from(BASE).unwrap_or_else(|_| unreachable!()));
    let claimed = PrefixPortsSet::from([PrefixWithOptionalPorts::new(
        format!("{address}/32").as_str().into(),
        Some(PortRange::new(8080, 8080).unwrap_or_else(|_| unreachable!())),
    )]);
    // Both exposes masquerade onto the one address, so they share its region; only the first carries
    // the forwarding rule.
    let specs = vec![
        PoolSpec::new(vec![AddrInterval::new(BASE, BASE)], IDLE_TIMEOUT).claiming(claimed),
        PoolSpec::new(vec![AddrInterval::new(BASE, BASE)], IDLE_TIMEOUT),
    ];
    let pool_sets = pool_sets_for_specs::<Ipv4Addr>(&specs, NextHeader::TCP, false);

    let claimed_port = NatPort::new_port_checked(8080).unwrap_or_else(|_| unreachable!());
    for (owner, pool_set) in pool_sets.iter().enumerate() {
        assert!(
            matches!(
                pool_set.reserve(address, claimed_port),
                Err(AllocatorError::Denied)
            ),
            "owner {owner} was offered a claimed tuple"
        );
    }

    // Every other port of the shared address is still theirs to hand out.
    let free_port = NatPort::new_port_checked(8081).unwrap_or_else(|_| unreachable!());
    pool_sets[1]
        .reserve(address, free_port)
        .expect("an unclaimed port of a shared region is still available");
}

///////////////////////////////////////////////////////////////////////////////
// Churn across workers
///////////////////////////////////////////////////////////////////////////////

/// Worker threads drawing from one pool.
const WORKERS: usize = 3;

/// One step of a churn scenario.
#[derive(Debug, Clone)]
enum Step {
    /// A worker draws up to `count` ports, stopping at the first refusal.
    Allocate { worker: usize, count: usize },
    /// Every held port is freed but one in `keep_every`, leaving stragglers across the blocks they
    /// came from.
    Free { keep_every: usize, offset: usize },
}

/// A pool of a few addresses, each kept to a few blocks by claiming the rest for port forwarding,
/// and the steps run against it.
#[derive(Debug, Clone)]
struct Churn {
    addresses: u8,
    blocks: u8,
    steps: Vec<Step>,
}

impl TypeGenerator for Churn {
    fn generate<D: Driver>(driver: &mut D) -> Option<Self> {
        let addresses = driver.produce::<u8>()? % 2 + 1;
        let blocks = driver.produce::<u8>()? % 3 + 1;
        let capacity = usize::from(addresses) * usize::from(blocks) * 256;
        let step_count = usize::from(driver.produce::<u8>()? % 8 + 1);
        let mut steps = Vec::with_capacity(step_count);
        for _ in 0..step_count {
            steps.push(if driver.produce::<bool>()? {
                Step::Allocate {
                    worker: usize::from(driver.produce::<u8>()?) % WORKERS,
                    count: usize::from(driver.produce::<u16>()?) % (capacity + 64) + 1,
                }
            } else {
                Step::Free {
                    keep_every: usize::from(driver.produce::<u8>()? % 15 + 2),
                    offset: usize::from(driver.produce::<u8>()?),
                }
            });
        }
        Some(Self {
            addresses,
            blocks,
            steps,
        })
    }
}

impl Churn {
    fn capacity(&self) -> usize {
        usize::from(self.addresses) * usize::from(self.blocks) * 256
    }

    fn pool_set(&self) -> PoolSet<Ipv4Addr> {
        let last = BASE + u128::from(self.addresses) - 1;
        // Claim everything below the top `blocks` blocks, on every address of the pool.
        let claimed_up_to = 65535 - u16::from(self.blocks) * 256;
        let claims = PrefixPortsSet::from([PrefixWithOptionalPorts::new(
            "10.1.0.0/31".into(),
            Some(PortRange::new(1024, claimed_up_to).unwrap_or_else(|_| unreachable!())),
        )]);
        let specs =
            vec![PoolSpec::new(vec![AddrInterval::new(BASE, last)], IDLE_TIMEOUT).claiming(claims)];
        pool_sets_for_specs::<Ipv4Addr>(&specs, NextHeader::TCP, false)
            .pop()
            .unwrap_or_else(|| unreachable!())
    }
}

/// However ports are taken and freed, and by whichever worker, a pool refuses a port only when it
/// has none left. Ports freed inside a block that is still handed out are ports the pool has.
///
/// The workers are threads so that each has its own current block, but they take turns: a step
/// runs on one worker and ends before the next one starts. What this covers is the state churn
/// leaves behind, not workers racing for the same ports; for those, see the shuttle models in
/// `concurrent_fuzz`.
#[test]
#[cfg_attr(miri, ignore = "hundreds of allocations per case, across threads")]
#[cfg_attr(emulated, ignore = "too slow to emulate")]
fn a_pool_refuses_a_port_only_when_it_has_none_left() {
    bolero::check!()
        .with_type()
        .cloned()
        .for_each(|churn: Churn| {
            let pool_set = churn.pool_set();
            let capacity = churn.capacity();
            std::thread::scope(|scope| {
                // Each worker is one thread for the whole case, as a gateway's workers are.
                let workers: Vec<_> = (0..WORKERS)
                    .map(|_| {
                        let (requests, received) = std::sync::mpsc::channel::<usize>();
                        let (answer, answers) = std::sync::mpsc::channel();
                        let pool_set = &pool_set;
                        scope.spawn(move || {
                            for count in received {
                                let mut drawn = Vec::with_capacity(count);
                                let mut refused = None;
                                for _ in 0..count {
                                    match pool_set.allocate(false) {
                                        Ok(port) => drawn.push(port),
                                        Err(e) => {
                                            refused = Some(e);
                                            break;
                                        }
                                    }
                                }
                                if answer.send((drawn, refused)).is_err() {
                                    return;
                                }
                            }
                        });
                        (requests, answers)
                    })
                    .collect();

                let mut held: Vec<AllocatedPort<Ipv4Addr>> = Vec::new();
                for step in &churn.steps {
                    match *step {
                        Step::Allocate { worker, count } => {
                            let (requests, answers) = &workers[worker];
                            requests.send(count).unwrap_or_else(|_| unreachable!());
                            let (drawn, refused) =
                                answers.recv().unwrap_or_else(|_| unreachable!());
                            held.extend(drawn);
                            if let Some(error) = refused {
                                assert_eq!(
                                    held.len(),
                                    capacity,
                                    "worker {worker} was refused ({error}) with {} of {capacity} \
                                     ports free",
                                    capacity - held.len()
                                );
                            }
                        }
                        Step::Free { keep_every, offset } => {
                            let mut index = offset;
                            held.retain(|_| {
                                index += 1;
                                index % keep_every == 0
                            });
                        }
                    }
                    let tuples: BTreeSet<_> = held
                        .iter()
                        .map(|port| (port.ip(), port.port().as_u16()))
                        .collect();
                    assert_eq!(tuples.len(), held.len(), "a tuple was handed out twice");
                }
                // Hang up, so the workers end and the scope can join them.
                drop(workers);
            });
        });
}
