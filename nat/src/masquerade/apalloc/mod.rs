// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Apalloc: Address and port allocator for masquerade.
//!
//! The allocator is safe to access concurrently between threads.
//!
//! Here is an attempt to visualize the allocator structure:
//!
//! ```text
//!                        ┌────────────┐
//!                        │NatAllocator│
//!                        └──────┬─────┘
//!                 ┌─────────────┴─────────────┐
//!       ┌─────────▼───────┐         ┌─────────▼───────┐
//!       │PoolTable (src44)│         │PoolTable (src66)│   one per address family
//!       └─────────┬───────┘         └─────────────────┘
//!                 │  keyed by
//!       ┌─────────▼──┐
//!       │PoolTableKey│  protocol, source VPC, dest VPC, public range
//!       └─────────┬──┘
//!                 │  which an expose may draw from
//!         ┌───────▼─┐
//!         │PoolSet│ │    PoolSet: the regions this expose's ranges cover,
//!         └───────┼─┘    exclusive ones first;
//!                 ├─────────────────────────────────────┐
//!        ┌────────▼──┐  ┌────────────┐                ┌─▼───────────────┐
//!        │PoolRegion ├──►AddrInterval│                │SubscribersTable │
//!        └────────┬──┘  └────────────┘                └─┬───────────────┘
//!                 │                                     │  keyed by private address
//!                 │  one allocator per region,        ┌─▼─────────┐
//!                 │  shared by every expose over it   │Subscriber │  one per private address
//!       ┌─────────▼─┐                                 └─┬───────┬─┘
//!       │IpAllocator│◄──────────────────────────┐       │       │
//!       └─────────┬─┘                           │       │       │
//!            ┌────▼──┐                          │       │       │
//!    ┌───────┤NatPool├──────────┐               │       │       │
//!    │       └───────┘          │               │       │       │
//! ┌──▼──────────────┐  ┌────────▼───────────┐   │       │       │
//! │<collection>     │  │PoolBitmap          │   │       │       │
//! │(weak references)│  │(map free addresses)│   │       │       │
//! └──┬──────────────┘  └────────────────────┘   │       │       │
//!    │                                          │       │       │
//! ┌──▼────────┐ back-reference, for deallocation│       │       │
//! │           ├─────────────────────────────────┘  ┌────▼──────┐│
//! │AllocatedIp│                                    │addresses  ││
//! │           │◄───────────────────────────────────┤(SmallVec) ││
//! └─▲───────┬─┘        holds Arc<> references      └───────────┘│
//!   │ ┌─────▼───────┐                              pinned public│
//!   │ │PortAllocator│                              IPs, ordered │
//!   │ └─────┬───────┘                                           │
//!  *│       │                                                   │
//!   │ ┌─────▼───────────────┐ ┌─────────────────────┐           │
//!   │ │AllocatedPortBlockMap├─►AllocatorPortBlock   │           │
//!   │ │(weak references)    │ │(metadata for blocks)│           │
//!   │ └─────┬───────────────┘ └─────────────────────┘           │
//!   │       │                                                   │
//! ┌─┴───────▼────────┐   ┌──────────────────────────┐  ┌────────▼─┐
//! │AllocatedPortBlock├───►Bitmap256                 │  │mappings  │  keyed by private port
//! └─▲───────┬────────┘   │(map ports within a block)│  │(HashMap) │  + destination scope
//!  *│       │            └──────────────────────────┘  └─┬────────┘
//! ┌─┴───────▼─────┐                                      │
//! │┌─────────────┐│                                    ┌─▼──────┐
//! ││AllocatedPort││◄───────────────────────────────────┤Mapping │  owns one AllocatedPort plus
//! │└─────────────┘│                                    └────────┘  its own expiry timer
//! └───────────────┘
//! Returned object (as `Allocation`)                 *: back references
//! ```
//!
//! Overlapping public ranges are divided into disjoint [`PoolRegion`](alloc::PoolRegion)s. Exposes
//! share the allocator for each common region, ensuring a public tuple is leased only once.
//!
//! A [`Mapping`](mapping::Mapping) owns an `AllocatedPort`: several flows may share one
//! `Arc<Mapping>`, so dropping a single flow's handle to a mapping does not necessarily release the
//! tuple. It is released once the mapping has been reaped and every flow still holding a reference
//! has dropped its own.

#![allow(rustdoc::private_intra_doc_links)]

use super::allocation::{AllocationResult, AllocatorError};
use crate::NatPort;
use crate::masquerade::MasqueradeConfig;
pub use crate::masquerade::apalloc::natip_with_bitmap::NatIpWithBitmap;
use concurrency::sync::atomic::{AtomicI64, Ordering};
use config::GenId;
use flow_entry::flow_table::Schedule;
use mapping::{MappingKey, MappingScope, PrivateTuple};
use net::ip::{IpAddress, NextHeader, Unicast};
use net::packet::VpcDiscriminant;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tracing::{debug, error, warn};

use tracectl::trace_target;
trace_target!("nat-allocation", LevelFilter::ERROR, &["masquerade"]);

mod alloc;
mod display;
mod mapping;
mod natip_with_bitmap;
mod port_alloc;
mod region;
mod reserved;
mod setup;
#[cfg(test)]
pub(super) mod tests;

pub use mapping::FlowMapping;
#[cfg(test)]
pub(crate) use setup::DEFAULT_MASQUERADE_IDLE_TIMEOUT;

///////////////////////////////////////////////////////////////////////////////
// PoolTableKey
///////////////////////////////////////////////////////////////////////////////

/// Identifies the pool serving a private source address.
///
/// Both VPC discriminants precede the address so range lookup stays within one VPC pair.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct PoolTableKey<I: IpAddress> {
    protocol: NextHeader,
    src_vpcd: VpcDiscriminant,
    dst_vpcd: VpcDiscriminant,
    addr: I,
    addr_range_end: I,
}

impl<I: IpAddress> PoolTableKey<I> {
    fn new(
        protocol: NextHeader,
        src_vpcd: VpcDiscriminant,
        dst_vpcd: VpcDiscriminant,
        addr: I,
        addr_range_end: I,
    ) -> Self {
        Self {
            protocol,
            src_vpcd,
            dst_vpcd,
            addr,
            addr_range_end,
        }
    }
}

///////////////////////////////////////////////////////////////////////////////
// PoolTable
///////////////////////////////////////////////////////////////////////////////

#[derive(Debug)]
pub(crate) struct PoolTable<I: NatIpWithBitmap, J: NatIpWithBitmap>(
    BTreeMap<PoolTableKey<I>, alloc::PoolSet<J>>,
);

impl<I: NatIpWithBitmap, J: NatIpWithBitmap> PoolTable<I, J> {
    fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// Add the usage of each region's allocator to `usage`, once per allocator: pool sets that
    /// share a region share its allocator.
    fn usage(&self, seen: &mut BTreeSet<*const ()>, usage: &mut Vec<MasqueradeUsage>) {
        for (key, pool_set) in &self.0 {
            for region in pool_set.regions() {
                let allocator = region.allocator();
                if !seen.insert(allocator.id()) {
                    continue;
                }
                let range = region.range();
                let bound = |bits| {
                    J::try_from_bits(bits).map_or_else(|_| bits.to_string(), |ip| ip.to_string())
                };
                let (addresses_in_use, port_blocks_in_use, port_blocks_free) = allocator.usage();
                usage.push(MasqueradeUsage {
                    protocol: key.protocol,
                    dst_vpcd: key.dst_vpcd,
                    region: format!("{}-{}", bound(range.start), bound(range.end)),
                    addresses: u64::try_from(range.len()).unwrap_or(u64::MAX),
                    addresses_in_use,
                    port_blocks_in_use,
                    port_blocks_free,
                });
            }
        }
    }

    /// Find the longest matching private prefix within one protocol and VPC pair.
    ///
    /// Walking backwards must skip nested prefixes that start later but end before the queried
    /// address. Once a match is found, only entries with the same start can be narrower.
    fn get(&self, key: &PoolTableKey<I>) -> Option<&alloc::PoolSet<J>> {
        let mut best: Option<(&PoolTableKey<I>, &alloc::PoolSet<J>)> = None;
        for (candidate, pool_set) in self.0.range(..=key).rev() {
            // The keys of one protocol and pair of VPCs are contiguous, so leaving that run means
            // there is nothing further back to find.
            if candidate.protocol != key.protocol
                || candidate.src_vpcd != key.src_vpcd
                || candidate.dst_vpcd != key.dst_vpcd
            {
                break;
            }
            // Walking back, prefixes start further from the address as we go. Once one covering it
            // has been found, only another starting at the same address can be narrower.
            if let Some((found, _)) = best
                && candidate.addr < found.addr
            {
                break;
            }
            if candidate.addr_range_end >= key.addr {
                // Entries sharing a start address are visited widest first, so a later one is
                // always the narrower match.
                best = Some((candidate, pool_set));
            }
        }
        best.map(|(_, pool_set)| pool_set)
    }

    fn get_entry(
        &self,
        protocol: NextHeader,
        src_vpcd: VpcDiscriminant,
        dst_vpcd: VpcDiscriminant,
        addr: I,
    ) -> Option<&alloc::PoolSet<J>> {
        let key = PoolTableKey::new(protocol, src_vpcd, dst_vpcd, addr, max_range::<I>());
        self.get(&key)
    }

    fn add_entry(&mut self, key: PoolTableKey<I>, pool_set: alloc::PoolSet<J>) {
        if self.0.contains_key(&key) {
            warn!(
                "Overwriting NAT pool entry {key:?}: within one VPC, the same private prefix is \
                 masqueraded by more than one expose towards the same peer VPC"
            );
        }
        self.0.insert(key, pool_set);
    }
}

///////////////////////////////////////////////////////////////////////////////
// NatAllocator
///////////////////////////////////////////////////////////////////////////////

/// [`Allocation`] is the non-generic object representing an allocation, be it IPv4 or IPv6: one
/// flow's hold on its mapping.
#[derive(Debug)]
pub enum Allocation {
    V4(FlowMapping<Ipv4Addr>),
    V6(FlowMapping<Ipv6Addr>),
}

impl Allocation {
    /// The mapping's deadline, shared with it.
    #[must_use]
    pub(crate) fn deadline(&self) -> net::flows::nat_state::MappingDeadline {
        match self {
            Self::V4(a) => a.deadline(),
            Self::V6(a) => a.deadline(),
        }
    }

    #[must_use]
    pub fn ip(&self) -> IpAddr {
        match self {
            Self::V4(a) => IpAddr::V4(a.ip()),
            Self::V6(a) => IpAddr::V6(a.ip()),
        }
    }

    #[must_use]
    pub fn port(&self) -> NatPort {
        match self {
            Self::V4(a) => a.port(),
            Self::V6(a) => a.port(),
        }
    }
}

// How long a mapping is kept once the last flow on it is gone, if not for the rest of its idle
// timeout. TCP only: a TCP flow goes when its connection closes, so the mapping outliving it by a
// whole idle timeout holds a public port per closed connection, and churn exhausts the pool. A UDP
// flow has no close to go by, and keeps the idle timeout it was configured with.
pub(crate) fn closed_hold(protocol: NextHeader) -> Option<std::time::Duration> {
    (protocol == NextHeader::TCP).then_some(crate::Masquerade::MASQUERADE_CLOSED_HOLD)
}

trait MasqueradePools: NatIpWithBitmap {
    fn pools(allocator: &NatAllocator) -> &PoolTable<Self, Self>;
    fn into_allocation(port: FlowMapping<Self>) -> Allocation;
}

impl MasqueradePools for Ipv4Addr {
    fn pools(allocator: &NatAllocator) -> &PoolTable<Self, Self> {
        &allocator.pools_src44
    }
    fn into_allocation(port: FlowMapping<Self>) -> Allocation {
        Allocation::V4(port)
    }
}

impl MasqueradePools for Ipv6Addr {
    fn pools(allocator: &NatAllocator) -> &PoolTable<Self, Self> {
        &allocator.pools_src66
    }
    fn into_allocation(port: FlowMapping<Self>) -> Allocation {
        Allocation::V6(port)
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Reservation<Ip: IpAddress> {
    private_src_ip: Unicast<Ip>,
    private_src_port: NatPort,
    private_dst_ip: Ip,
    private_dst_port: Option<NatPort>,
    public_ip: Ip,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum AnyReservation {
    V4(Reservation<Ipv4Addr>),
    V6(Reservation<Ipv6Addr>),
}

impl AnyReservation {
    pub(crate) fn new(
        private_src_ip: IpAddr,
        private_src_port: NatPort,
        private_dst_ip: IpAddr,
        private_dst_port: Option<NatPort>,
        public_ip: IpAddr,
    ) -> Result<Self, AllocatorError> {
        let unicast = |private_src: IpAddr| {
            AllocatorError::InternalIssue(format!("private source {private_src} is not unicast"))
        };
        match (private_src_ip, private_dst_ip, public_ip) {
            (IpAddr::V4(private_src), IpAddr::V4(private_dst_ip), IpAddr::V4(public_ip)) => {
                Ok(Self::V4(Reservation {
                    private_src_ip: Unicast::<Ipv4Addr>::new(private_src)
                        .map_err(|_| unicast(private_src_ip))?,
                    private_src_port,
                    private_dst_ip,
                    private_dst_port,
                    public_ip,
                }))
            }
            (IpAddr::V6(v6_private), IpAddr::V6(private_dst_ip), IpAddr::V6(public_ip)) => {
                Ok(Self::V6(Reservation {
                    private_src_ip: Unicast::<Ipv6Addr>::new(v6_private)
                        .map_err(|_| unicast(private_src_ip))?,
                    private_src_port,
                    private_dst_ip,
                    private_dst_port,
                    public_ip,
                }))
            }
            _ => Err(AllocatorError::InternalIssue(format!(
                "IP version mismatch: src={private_src_ip}, dst={private_dst_ip}, allocated={public_ip}"
            ))),
        }
    }
}

/// How much of one region of masquerade's public space is in use, for one protocol and destination.
///
/// Ports are handed out in blocks of 256 from each address, a block to a worker at a time, so
/// usage is counted in blocks: a block handed out counts whole however few of its ports are taken.
/// An address not yet in use has every block free, which is the headroom beyond `port_blocks_free`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasqueradeUsage {
    /// The protocol whose ports these are; each has an allocator of its own.
    pub protocol: NextHeader,
    /// The VPC the region's traffic goes to. Pools toward different VPCs may use the same public
    /// addresses, each with an allocator of its own, so the region alone does not tell them apart.
    pub dst_vpcd: VpcDiscriminant,
    /// The region's addresses, first to last.
    pub region: String,
    /// Addresses in the region.
    pub addresses: u64,
    /// Addresses ports are allocated from.
    pub addresses_in_use: u64,
    /// Port blocks handed out from the addresses in use.
    pub port_blocks_in_use: u64,
    /// Port blocks the addresses in use have left.
    pub port_blocks_free: u64,
}

/// [`NatAllocator`] is the IP addresses and ports allocator for masquerade.
///
/// Internally, it contains various bitmap-based IP pools, and each IP address allocated from these
/// pools contains a port allocator.
#[allow(clippy::struct_field_names)]
#[derive(Debug)]
pub struct NatAllocator {
    config: MasqueradeConfig,
    genid: AtomicI64,
    pools_src44: PoolTable<Ipv4Addr, Ipv4Addr>,
    pools_src66: PoolTable<Ipv6Addr, Ipv6Addr>,
}

impl NatAllocator {
    #[must_use]
    pub(crate) fn new(config: MasqueradeConfig, genid: GenId) -> Self {
        debug!("Building NAT allocator for genid {genid}");
        let pools_src44 = NatAllocator::build_pool44(&config);
        let pools_src66 = NatAllocator::build_pool66(&config);
        Self {
            config,
            genid: AtomicI64::new(genid),
            pools_src44,
            pools_src66,
        }
    }

    pub(crate) fn config(&self) -> &MasqueradeConfig {
        &self.config
    }

    /// How much of each region of public space is in use, per protocol, as of now.
    ///
    /// Takes each region's read lock in turn, briefly; for telemetry, not the packet path.
    #[must_use]
    pub fn usage(&self) -> Vec<MasqueradeUsage> {
        let mut seen = BTreeSet::new();
        let mut usage = Vec::new();
        self.pools_src44.usage(&mut seen, &mut usage);
        self.pools_src66.usage(&mut seen, &mut usage);
        usage
    }

    /// The configuration generation this allocator currently serves.
    pub(crate) fn genid(&self) -> GenId {
        self.genid.load(Ordering::Relaxed)
    }

    /// Advance the genid served, for a config update that left the NAT peerings untouched and
    /// therefore kept this allocator
    pub(crate) fn set_genid(&self, genid: GenId) {
        self.genid.store(genid, Ordering::Relaxed);
    }

    fn allocate_typed<I: MasqueradePools>(
        &self,
        src_vpcd: VpcDiscriminant,
        dst_vpcd: VpcDiscriminant,
        tuple: PrivateTuple<I>,
        next_header: NextHeader,
        timers: &dyn Schedule,
    ) -> Result<AllocationResult<FlowMapping<I>>, AllocatorError> {
        Self::allocate_from_tables(
            src_vpcd,
            dst_vpcd,
            tuple,
            next_header,
            I::pools(self),
            timers,
        )
    }

    // Calls allocate_typed(), with the result erased back to the non-generic Allocation
    fn allocate_any<I: MasqueradePools>(
        &self,
        src_vpcd: VpcDiscriminant,
        dst_vpcd: VpcDiscriminant,
        tuple: PrivateTuple<I>,
        next_header: NextHeader,
        timers: &dyn Schedule,
    ) -> Result<AllocationResult<Allocation>, AllocatorError> {
        self.allocate_typed(src_vpcd, dst_vpcd, tuple, next_header, timers)
            .map(|r| AllocationResult {
                allocation: I::into_allocation(r.allocation),
                idle_timeout: r.idle_timeout,
            })
    }

    /// Get or create the mapping for the given private tuple, dispatching on IP version.
    /// The destination IP and port may participate in the mapping key, depending on the
    /// [`MappingPolicy`] in use.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn allocate(
        &self,
        src_vpcd: VpcDiscriminant,
        dst_vpcd: VpcDiscriminant,
        src_ip: IpAddr,
        src_port: NatPort,
        dst_ip: IpAddr,
        dst_port: Option<NatPort>,
        next_header: NextHeader,
        timers: &dyn Schedule,
    ) -> Result<AllocationResult<Allocation>, AllocatorError> {
        match (src_ip, dst_ip) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => self.allocate_any(
                src_vpcd,
                dst_vpcd,
                PrivateTuple::new(src, src_port, dst, dst_port),
                next_header,
                timers,
            ),
            (IpAddr::V6(src), IpAddr::V6(dst)) => self.allocate_any(
                src_vpcd,
                dst_vpcd,
                PrivateTuple::new(src, src_port, dst, dst_port),
                next_header,
                timers,
            ),
            _ => Err(AllocatorError::InternalIssue(format!(
                "IP version mismatch between src={src_ip} and dst={dst_ip}"
            ))),
        }
    }

    fn allocate_from_tables<I: NatIpWithBitmap>(
        src_vpcd: VpcDiscriminant,
        dst_vpcd: VpcDiscriminant,
        tuple: PrivateTuple<I>,
        next_header: NextHeader,
        pools_src: &PoolTable<I, I>,
        timers: &dyn Schedule,
    ) -> Result<AllocationResult<FlowMapping<I>>, AllocatorError> {
        let PrivateTuple {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        } = tuple;
        // TODO: here we should only allow next-header to be TCP/UDP/ICMP/ICMP6 as a SANITY.
        // This can be done by a transparent wrapper of NextHeader that can only exist for that set

        // If we could not find an address pool for the source address, the user has not exposed
        // and configured NAT for that source address. Drop the packet instead of creating a session.
        let pool = pools_src
            .get_entry(next_header, src_vpcd, dst_vpcd, src_ip)
            .ok_or_else(|| {
                // Given that we mark packets that require NAT, this case should never happen.
                error!("No address pool found for src ip {src_ip}. This is a bug");
                AllocatorError::Denied
            })?;

        let allow_null = next_header == NextHeader::ICMP || next_header == NextHeader::ICMP6;
        //= https://www.rfc-editor.org/rfc/rfc5382#section-4.1
        //= type=implementation
        //# REQ-1:  A NAT MUST have an "Endpoint-Independent Mapping" behavior
        //# for TCP.
        //= https://www.rfc-editor.org/rfc/rfc4787#section-4.1
        //= type=implementation
        //# REQ-1:  A NAT MUST have an "Endpoint-Independent Mapping" behavior.
        //
        // The default MappingPolicy is EndpointIndependent, which is what REQ-1 requires. We may
        // choose to pick a different variant, which would be a deliberate departure from REQ-1.
        let scope = MappingScope::new(pool.mapping_policy(), dst_ip, dst_port);
        let allocation = pool.get_or_create_mapping(
            src_ip,
            MappingKey::new(src_port, scope),
            allow_null,
            timers,
        )?;
        let idle_timeout = pool.idle_timeout();

        Ok(AllocationResult {
            allocation,
            idle_timeout,
        })
    }

    pub(crate) fn reserve_mapping(
        &self,
        src_vpcd: VpcDiscriminant,
        dst_vpcd: VpcDiscriminant,
        reservation: AnyReservation,
        protocol: NextHeader,
        port: NatPort,
        timers: &dyn Schedule,
    ) -> Result<AllocationResult<Allocation>, AllocatorError> {
        match reservation {
            AnyReservation::V4(reservation) => {
                self.reserve(src_vpcd, dst_vpcd, reservation, protocol, port, timers)
            }
            AnyReservation::V6(reservation) => {
                self.reserve(src_vpcd, dst_vpcd, reservation, protocol, port, timers)
            }
        }
    }

    fn reserve<I: MasqueradePools>(
        &self,
        src_vpcd: VpcDiscriminant,
        dst_vpcd: VpcDiscriminant,
        reservation: Reservation<I>,
        protocol: NextHeader,
        port: NatPort,
        timers: &dyn Schedule,
    ) -> Result<AllocationResult<Allocation>, AllocatorError> {
        let Reservation {
            private_src_ip,
            private_src_port,
            private_dst_ip,
            private_dst_port,
            public_ip,
        } = reservation;
        let private_src_ip = private_src_ip.into();
        debug!(
            "Re-reserving {public_ip} {protocol}:{port}, src_vpcd:{src_vpcd} dst_vpcd:{dst_vpcd} (src: {private_src_ip}:{private_src_port}, dst: {private_dst_ip}:{private_dst_port:?})"
        );

        let Some(pool) = I::pools(self).get_entry(protocol, src_vpcd, dst_vpcd, private_src_ip)
        else {
            warn!(
                "No pool found for proto:{protocol} src-vpcd:{src_vpcd} dst-vpcd:{dst_vpcd} and src:{private_src_ip}"
            );
            return Err(AllocatorError::NoPoolFound);
        };
        debug!("Pool found for {protocol} {src_vpcd} {dst_vpcd} {private_src_ip}");

        let scope = MappingScope::new(pool.mapping_policy(), private_dst_ip, private_dst_port);
        let allocation = pool
            .reserve_mapping(
                private_src_ip,
                MappingKey::new(private_src_port, scope),
                public_ip,
                port,
                timers,
            )
            .inspect_err(|e| error!("Failed to reserve ip {public_ip} port {port}: {e}"))
            .map(I::into_allocation)?;
        Ok(AllocationResult {
            allocation,
            idle_timeout: pool.idle_timeout(),
        })
    }
}

// This method is for setting a range end field that is not usually relevant for table lookups, for
// example for PoolTable lookups. The only case the resulting field is considered is when all other
// fields from the lookup key match exactly with the fields from a key in a table. To make sure we
// pick the entry in this case, we need to ensure the value is always greater or equal to the one of
// the key from the PoolTable. So we set it to the largest possible value.
fn max_range<I: NatIpWithBitmap>() -> I {
    I::try_from_bits(u128::MAX)
        .or(I::try_from_bits(u32::MAX.into()))
        .unwrap_or_else(|_| unreachable!())
}

///////////////////////////////////////////////////////////////////////////////
// Tests
///////////////////////////////////////////////////////////////////////////////

#[cfg(test)]
mod bolero_tests {
    use super::*;
    use bolero::{Driver, TypeGenerator};
    use config::external::overlay::vpcpeering::MappingPolicy;
    use net::flows::nat_state::FlowTimeout;
    use net::vxlan::Vni;

    // Prefixes are drawn from a narrow window so that nesting and overlap are the common case
    // rather than astronomically unlikely, and so that every address in the window can be checked
    // rather than a sampled few.
    const BASE: u32 = 0x0A00_0000; // 10.0.0.0
    const WINDOW: u32 = 24;
    const MAX_ENTRIES: u8 = 6;
    const MAX_LEN: u8 = 12;

    // Which entry a lookup landed on, as a value a `PoolSet` can carry.
    //
    // Both bounds, because either alone loses entries. Marking by end made two entries ending
    // together indistinguishable however far apart they start -- and "nearest start" is half of
    // the rule under test, so a walk preferring the farther of the two passed.
    const SPAN: u32 = WINDOW + MAX_LEN as u32 + 1;
    fn marker(start: u32, end: u32) -> u32 {
        // never zero, which is not a valid timeout
        (start - BASE) * SPAN + (end - start) + 1
    }

    fn vpcd(id: u32) -> VpcDiscriminant {
        VpcDiscriminant::VNI(Vni::new_checked(id).unwrap())
    }

    /// A set of entries, each an offset into the window and a length, and each in one of two
    /// groups so that the walk's refusal to cross between groups is exercised too.
    ///
    /// The foreign group sorts *before* the queried one, which is what makes that last part true:
    /// keys order by destination VPC before address, so a group sorting after is cut off by
    /// `range(..=key)` and never reaches the guard at all.
    #[derive(Debug, Clone)]
    struct Scenario {
        entries: Vec<(u8, u8, bool)>,
    }

    impl TypeGenerator for Scenario {
        fn generate<D: Driver>(driver: &mut D) -> Option<Self> {
            let count = usize::from(driver.produce::<u8>()? % MAX_ENTRIES + 1);
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                entries.push((
                    driver.produce::<u8>()? % u8::try_from(WINDOW).ok()?,
                    driver.produce::<u8>()? % MAX_LEN + 1,
                    driver.produce::<bool>()?,
                ));
            }
            Some(Self { entries })
        }
    }

    impl Scenario {
        // The entries of the group under test, as inclusive address bounds.
        fn ranges(&self) -> Vec<(u32, u32)> {
            self.entries
                .iter()
                .filter(|(_, _, other_group)| !other_group)
                .map(|&(offset, length, _)| {
                    let start = BASE + u32::from(offset);
                    (start, start + u32::from(length) - 1)
                })
                .collect()
        }

        fn table(&self) -> PoolTable<Ipv4Addr, Ipv4Addr> {
            let mut table = PoolTable::new();
            for &(offset, length, other_group) in &self.entries {
                let start = BASE + u32::from(offset);
                let end = start + u32::from(length) - 1;
                table.add_entry(
                    PoolTableKey::new(
                        NextHeader::TCP,
                        vpcd(1),
                        // Below the queried group, so the walk has to refuse to enter it.
                        if other_group { vpcd(2) } else { vpcd(3) },
                        Ipv4Addr::from(start),
                        Ipv4Addr::from(end),
                    ),
                    alloc::PoolSet::new(
                        FlowTimeout::from_secs(u16::try_from(marker(start, end)).unwrap()),
                        None,
                        MappingPolicy::default(),
                    ),
                );
            }
            table
        }

        // The oracle: among the entries covering the address, the one starting nearest to it, and
        // of those the narrowest. Straight from the inputs, with no walking.
        fn expected(&self, address: u32) -> Option<u32> {
            self.ranges()
                .into_iter()
                .filter(|&(start, end)| start <= address && address <= end)
                .min_by_key(|&(start, end)| (std::cmp::Reverse(start), end))
                .map(|(start, end)| marker(start, end))
        }
    }

    /// Compare lookup with a nearest-start, then narrowest-range oracle.
    #[test]
    fn pool_table_lookup_matches_an_interval_oracle() {
        bolero::check!()
            .with_type()
            .cloned()
            .for_each(|scenario: Scenario| {
                let table = scenario.table();
                // A margin either side, so addresses below and above every entry are covered.
                for offset in 0..WINDOW + u32::from(MAX_LEN) + 2 {
                    let address = BASE + offset;
                    let found = table
                        .get_entry(NextHeader::TCP, vpcd(1), vpcd(3), Ipv4Addr::from(address))
                        .map(|pool_set| u32::from(pool_set.idle_timeout().as_secs()));
                    assert_eq!(
                        found,
                        scenario.expected(address),
                        "lookup for {} disagreed with the oracle, entries {:?}",
                        Ipv4Addr::from(address),
                        scenario.ranges()
                    );
                }
            });
    }
}

#[cfg(test)]
mod unit_tests {
    #![allow(clippy::ip_constant)]

    use super::*;
    use config::external::overlay::vpcpeering::MappingPolicy;
    use net::flows::nat_state::FlowTimeout;
    use net::vxlan::Vni;

    fn vpcd(vpc_id: u32) -> VpcDiscriminant {
        VpcDiscriminant::VNI(Vni::new_checked(vpc_id).unwrap())
    }
    fn vpcd1() -> VpcDiscriminant {
        vpcd(1)
    }
    fn vpcd2() -> VpcDiscriminant {
        vpcd(2)
    }
    fn vpcd3() -> VpcDiscriminant {
        vpcd(3)
    }

    // A pool set carrying nothing but a distinguishable idle timeout, so a lookup can be told
    // which entry it landed on.
    fn marked_pool_set(marker: u16) -> alloc::PoolSet<Ipv4Addr> {
        alloc::PoolSet::new(
            FlowTimeout::from_secs(marker),
            None,
            MappingPolicy::default(),
        )
    }

    // Not the lowest group, so boundary tests can place foreign entries before it.
    fn queried_group() -> (NextHeader, VpcDiscriminant, VpcDiscriminant) {
        (NextHeader::TCP, vpcd2(), vpcd3())
    }

    fn table_with(entries: &[(&str, &str, u16)]) -> PoolTable<Ipv4Addr, Ipv4Addr> {
        let (protocol, src, dst) = queried_group();
        let mut table = PoolTable::new();
        for &(start, end, marker) in entries {
            table.add_entry(
                PoolTableKey::new(
                    protocol,
                    src,
                    dst,
                    start.parse().unwrap(),
                    end.parse().unwrap(),
                ),
                marked_pool_set(marker),
            );
        }
        table
    }

    fn lookup(table: &PoolTable<Ipv4Addr, Ipv4Addr>, addr: &str) -> Option<u16> {
        let (protocol, src, dst) = queried_group();
        table
            .get_entry(protocol, src, dst, addr.parse().unwrap())
            .map(|pool_set| pool_set.idle_timeout().as_secs())
    }

    // A nested prefix must not hide later addresses covered by its parent.
    #[test]
    fn test_a_nested_prefix_does_not_hide_the_one_containing_it() {
        let table = table_with(&[
            ("10.0.0.0", "10.0.255.255", 16), // 10.0.0.0/16
            ("10.0.1.0", "10.0.1.255", 24),   // 10.0.1.0/24, nested inside it
        ]);

        // Below the nested prefix, and inside it: unambiguous either way.
        assert_eq!(lookup(&table, "10.0.0.5"), Some(16));
        // Past the nested prefix, but still inside the wider one. This is the case that failed.
        assert_eq!(
            lookup(&table, "10.0.2.5"),
            Some(16),
            "an address covered by the wider prefix was not served"
        );
        // Well past both.
        assert_eq!(lookup(&table, "10.1.0.1"), None);
    }

    // Where both cover an address, the more specific prefix serves it, as it does everywhere else
    // in routing.
    #[test]
    fn test_the_most_specific_prefix_wins() {
        let table = table_with(&[
            ("10.0.0.0", "10.0.255.255", 16),
            ("10.0.1.0", "10.0.1.255", 24),
        ]);
        assert_eq!(lookup(&table, "10.0.1.5"), Some(24));
    }

    // Several prefixes nested one inside the next, to check the walk does not stop early.
    #[test]
    fn test_deeply_nested_prefixes() {
        let table = table_with(&[
            ("10.0.0.0", "10.255.255.255", 8),
            ("10.0.0.0", "10.0.255.255", 16),
            ("10.0.0.0", "10.0.0.255", 24),
        ]);
        assert_eq!(lookup(&table, "10.0.0.1"), Some(24));
        assert_eq!(lookup(&table, "10.0.1.1"), Some(16));
        assert_eq!(lookup(&table, "10.1.0.1"), Some(8));
        assert_eq!(lookup(&table, "11.0.0.1"), None);
    }

    // Foreign groups sort before the queried group, forcing lookup to reach and reject them.
    #[test]
    fn test_the_walk_does_not_cross_into_another_group() {
        let (protocol, src, dst) = queried_group();
        // One boundary at a time, each a group immediately below the queried one.
        let foreign = [
            (NextHeader::ICMP, src, dst),
            (protocol, vpcd1(), dst),
            (protocol, src, vpcd2()),
        ];

        for (index, &(f_protocol, f_src, f_dst)) in foreign.iter().enumerate() {
            let mut table = table_with(&[("10.0.1.0", "10.0.1.255", 24)]);
            // A wider prefix, covering everything the queried group's entry does and more, but
            // reached only by walking out of the queried group.
            table.add_entry(
                PoolTableKey::new(
                    f_protocol,
                    f_src,
                    f_dst,
                    "10.0.0.0".parse().unwrap(),
                    "10.0.255.255".parse().unwrap(),
                ),
                marked_pool_set(99),
            );
            // An address only the foreign entry covers is not served at all...
            assert_eq!(
                lookup(&table, "10.0.2.5"),
                None,
                "foreign group {index} served an address of its own"
            );
            // ...and one both cover is served by the queried group's entry.
            assert_eq!(
                lookup(&table, "10.0.1.5"),
                Some(24),
                "foreign group {index} displaced the entry that should serve"
            );
        }
    }

    // PoolTable lookup relies on protocol/VPC groups being contiguous before address ordering.
    #[allow(clippy::too_many_lines)]
    #[test]
    fn test_key_order() {
        let key1 = PoolTableKey::new(
            NextHeader::TCP,
            vpcd1(),
            vpcd2(),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(1, 1, 1, 1),
        );
        let key2 = PoolTableKey::new(
            NextHeader::TCP,
            vpcd1(),
            vpcd2(),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(1, 1, 1, 1),
        );
        assert_eq!(key1, key2);

        let key1 = PoolTableKey::new(
            NextHeader::TCP,
            vpcd1(),
            vpcd2(),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(1, 1, 1, 1),
        );
        let key2 = PoolTableKey::new(
            NextHeader::TCP,
            vpcd1(),
            vpcd2(),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(255, 255, 255, 255),
        );
        assert!(key1 < key2);

        let key1 = PoolTableKey::new(
            NextHeader::TCP,
            vpcd1(),
            vpcd2(),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(1, 1, 1, 1),
        );
        let key2 = PoolTableKey::new(
            NextHeader::TCP,
            vpcd1(),
            vpcd2(),
            Ipv4Addr::new(1, 1, 1, 2),
            Ipv4Addr::new(255, 255, 255, 255),
        );
        assert!(key1 < key2);

        let key1 = PoolTableKey::new(
            NextHeader::TCP,
            vpcd1(),
            vpcd2(),
            Ipv4Addr::new(2, 1, 1, 1),
            Ipv4Addr::new(1, 1, 1, 1),
        );
        let key2 = PoolTableKey::new(
            NextHeader::TCP,
            vpcd1(),
            vpcd2(),
            Ipv4Addr::new(1, 255, 255, 255),
            Ipv4Addr::new(255, 255, 255, 255),
        );
        assert!(key1 > key2);

        // Mixing protocols

        let key1 = PoolTableKey::new(
            NextHeader::TCP,
            vpcd1(),
            vpcd2(),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(255, 255, 255, 255),
        );
        let key2 = PoolTableKey::new(
            NextHeader::UDP,
            vpcd1(),
            vpcd2(),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(255, 255, 255, 255),
        );
        assert!(key1 < key2);

        let key1 = PoolTableKey::new(
            NextHeader::TCP,
            vpcd1(),
            vpcd3(),
            Ipv4Addr::new(2, 2, 2, 2),
            Ipv4Addr::new(255, 255, 255, 255),
        );
        let key2 = PoolTableKey::new(
            NextHeader::UDP,
            vpcd1(),
            vpcd2(),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(1, 1, 1, 1),
        );
        assert!(key1 < key2);

        // Mixing source VPCs. The source discriminant outranks both the destination and the
        // address, so the entries of one source VPC never interleave with those of another.

        let key1 = PoolTableKey::new(
            NextHeader::TCP,
            vpcd1(),
            vpcd3(),
            Ipv4Addr::new(2, 2, 2, 2),
            Ipv4Addr::new(255, 255, 255, 255),
        );
        let key2 = PoolTableKey::new(
            NextHeader::TCP,
            vpcd2(),
            vpcd2(),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(1, 1, 1, 1),
        );
        assert!(key1 < key2);

        // ... but it does not outrank the protocol.

        let key1 = PoolTableKey::new(
            NextHeader::TCP,
            vpcd3(),
            vpcd2(),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(255, 255, 255, 255),
        );
        let key2 = PoolTableKey::new(
            NextHeader::UDP,
            vpcd1(),
            vpcd2(),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(255, 255, 255, 255),
        );
        assert!(key1 < key2);

        // Two source VPCs using the same private address are distinct keys, which is the whole
        // point of carrying the source discriminant: a private address only means something
        // within the VPC it belongs to.

        let key1 = PoolTableKey::new(
            NextHeader::TCP,
            vpcd1(),
            vpcd3(),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(1, 1, 255, 255),
        );
        let key2 = PoolTableKey::new(
            NextHeader::TCP,
            vpcd2(),
            vpcd3(),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(1, 1, 255, 255),
        );
        assert_ne!(key1, key2);
    }
}
