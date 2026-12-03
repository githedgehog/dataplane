// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

#![allow(clippy::expect_used)]

use crate::packet::VpcDiscriminant;
use bitflags::bitflags;
use concurrency::sync::Arc;
use concurrency::sync::Mutex;
use concurrency::sync::OnceLock;
use concurrency::sync::RwLock;
use concurrency::sync::Weak;
use concurrency::sync::atomic::{AtomicI64, AtomicU8, Ordering};
use std::fmt::{Debug, Display};
use std::mem::MaybeUninit;
use std::time::{Duration, Instant};
use timer_wheel::TimerRef;
use tracing::debug;

use super::conn_tracking::SynProxyState;
use super::{AtomicConnState, AtomicInstant, FlowInfoItem};
use crate::FlowKey;
use crate::tcp::TcpFlags;

#[derive(Debug, thiserror::Error)]
pub enum FlowInfoError {
    #[error("flow expired")]
    FlowExpired(Instant),
    #[error("flow was cancelled")]
    FlowCancelled,
    #[error("flow was removed from table")]
    FlowDetached,
    #[error("no such status")]
    NoSuchStatus(u8),
    #[error("Timeout unchanged: would go backwards")]
    TimeoutUnchanged,
    #[error("Invalid flow pair: {0}")]
    InvalidPair(String),
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum FlowStatus {
    // the flow is valid for packet processing
    Active = 0,
    // the flow is invalid and should not be used for packet processing even if present
    Cancelled = 1,
    // the flow is invalid because it timed out and will be removed from the flow table
    Expired = 2,
    // the flow is not in the flow table. It may have not been yet inserted or have been
    // expelled from the flow table. It may still exist and be referenced, though
    Detached = 3,
}

impl Display for FlowStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Active => write!(f, "active"),
            Self::Cancelled => write!(f, "cancelled"),
            Self::Expired => write!(f, "expired"),
            Self::Detached => write!(f, "detached"),
        }
    }
}

impl TryFrom<u8> for FlowStatus {
    type Error = FlowInfoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(FlowStatus::Active),
            1 => Ok(FlowStatus::Cancelled),
            2 => Ok(FlowStatus::Expired),
            3 => Ok(FlowStatus::Detached),
            v => Err(FlowInfoError::NoSuchStatus(v)),
        }
    }
}

impl From<FlowStatus> for u8 {
    fn from(status: FlowStatus) -> Self {
        status as u8
    }
}

pub struct AtomicFlowStatus(AtomicU8);

impl Debug for AtomicFlowStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.load(Ordering::Relaxed))
    }
}

impl AtomicFlowStatus {
    /// Load the flow status.
    ///
    /// # Panics
    ///
    /// Panics if the the stored flow status is invalid, which should never happen.
    ///
    #[must_use]
    pub fn load(&self, ordering: Ordering) -> FlowStatus {
        let value = self.0.load(ordering);
        FlowStatus::try_from(value).expect("Invalid enum state")
    }

    /// Replace the status with a new `state`, returning the previous value.
    pub fn store(&self, state: FlowStatus, ordering: Ordering) -> FlowStatus {
        let old = self.0.swap(u8::from(state), ordering);
        FlowStatus::try_from(old).unwrap_or_else(|_| unreachable!()) // would only fail on mem corruption ?
    }

    /// Atomic compare and exchange of the flow status.
    ///
    /// # Errors
    ///
    /// Returns previous `FlowStatus` if the compare and exchange fails.
    ///
    /// # Panics
    ///
    /// Panics if the the stored flow status is invalid, which should never happen.
    ///
    pub fn compare_exchange(
        &self,
        current: FlowStatus,
        new: FlowStatus,
        success: Ordering,
        failure: Ordering,
    ) -> Result<FlowStatus, FlowStatus> {
        match self
            .0
            .compare_exchange(current as u8, new as u8, success, failure)
        {
            Ok(prev) => Ok(FlowStatus::try_from(prev).expect("Invalid enum state")),
            Err(prev) => Err(FlowStatus::try_from(prev).expect("Invalid enum state")),
        }
    }
}

impl From<FlowStatus> for AtomicFlowStatus {
    fn from(status: FlowStatus) -> Self {
        Self(AtomicU8::new(status as u8))
    }
}

bitflags! {
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct FlowInfoFlags: u8 {
        const INITIATOR          = 1 << 0; /* the flow is the initiator within a pair */
        const REQ_STATIC_NAT_SRC = 1 << 1; /* Packet requires static NAT (source) */
        const REQ_STATIC_NAT_DST = 1 << 2; /* Packet requires static NAT (destination) */
    }
}

// No two flags of [`FlowInfoFlags`] share a bit: their union has a bit per flag
const _: () = assert!(
    FlowInfoFlags::all().bits().count_ones() as usize
        == <FlowInfoFlags as bitflags::Flags>::FLAGS.len(),
    "two FlowInfoFlags flags share a bit"
);

impl FlowInfoFlags {
    #[must_use]
    pub const fn is_initiator(&self) -> bool {
        self.contains(FlowInfoFlags::INITIATOR)
    }

    #[must_use]
    pub const fn requires_static_nat_src(self) -> bool {
        self.contains(FlowInfoFlags::REQ_STATIC_NAT_SRC)
    }

    #[must_use]
    pub const fn requires_static_nat_dst(self) -> bool {
        self.contains(FlowInfoFlags::REQ_STATIC_NAT_DST)
    }
}

// We need NAT information to use downcast to avoid circular dependencies between crates.
#[derive(Debug, Default)]
pub struct FlowInfoLocked {
    pub dst_vpcd: Option<VpcDiscriminant>,
    pub masquerade_data: Option<Box<dyn FlowInfoItem>>,
    pub port_fw_data: Option<Box<dyn FlowInfoItem>>,
    pub static_nat_data: Option<Box<dyn FlowInfoItem>>,
    // Data for flows tracked without NAT, required for flow-scoped user ACL rules
    pub tracked_data: Option<Box<dyn FlowInfoItem>>,
}

/// Object that represents a flow of packets.
/// `related` is a `Weak` reference to another flow that is related to this one (e.g.
/// a flow in the reverse direction). `FlowKey` is optional, but any flow we store in
/// the flow table gets a key automatically. `genid` is the last generation id where
/// this flow is valid (accepted by the flow-filter). As such, it increases on config
/// changes (if the flow is acceptable under a new configuration), or the flow should
/// no longer have status `Active`. The two flows of a related pair share a [`PairState`]: the
/// status of the connection they track, their expiry, and the SYN proxy's state if it set the
/// connection up; flows outside a pair have none of these.
///
/// # Layout
///
/// The pipeline runs each stage over a whole burst before the next, so every stage that reads a
/// field on a cold line of its own waits for DRAM again. The fields every packet reads therefore
/// come first, in the [`HOT_BYTES`](Self::HOT_BYTES) that share a cache line with the `Arc` counts
/// the flow lookup has just touched; the state read by some stages follows, and what only the
/// control plane and expiry read comes last. (The allocator only promises 16-byte alignment, so
/// those 64 bytes may straddle two adjacent lines.)
#[derive(Debug)]
#[repr(C)]
pub struct FlowInfo {
    // Hot: read by the stages on every packet.
    status: AtomicFlowStatus,
    flags: FlowInfoFlags,
    genid: AtomicI64,
    pair: Option<Arc<PairState>>,
    /// The expiry of a flow outside a pair. A flow in a pair expires with its pair.
    expires_at: AtomicInstant,
    // Warm: read by the stages that use it.
    pub locked: RwLock<FlowInfoLocked>,
    // Cold.
    // TCP flags of the segment that created the flow, see [`FlowInfo::opening_tcp_flags`]
    opening_tcp_flags: OnceLock<TcpFlags>,
    pub related: Option<Weak<FlowInfo>>,
    /// The expiry timer of this flow, once the flow is in a table.
    timer: Mutex<Option<TimerRef>>,
    flowkey: FlowKey,
}

/// What the two flows of a related pair share: one line, for the packet path to read and write,
/// whichever half a packet hits.
#[derive(Debug)]
pub struct PairState {
    conn_state: AtomicConnState,
    /// When both halves expire. A packet on either half keeps the pair alive.
    expires_at: AtomicInstant,
    /// State of a connection set up through the SYN proxy, see [`FlowInfo::syn_proxy`]
    syn_proxy: OnceLock<Arc<SynProxyState>>,
}

impl FlowInfo {
    /// The bytes after an `Arc`'s two counts that are still in its first cache line: where the
    /// fields every packet reads have to be.
    pub const HOT_BYTES: usize = 64 - 2 * size_of::<usize>();
}

// TODO: We need a way to stuff an Arc<FlowInfo> into the packet
// meta data.  That means this has to move to net or we need a generic
// meta data extension method.
impl FlowInfo {
    #[must_use]
    pub fn new(flowkey: FlowKey, expires_at: Instant) -> Self {
        Self {
            expires_at: AtomicInstant::new(expires_at),
            flowkey,
            genid: AtomicI64::new(0),
            status: AtomicFlowStatus::from(FlowStatus::Detached),
            flags: FlowInfoFlags::default(),
            pair: None,
            opening_tcp_flags: OnceLock::new(),
            locked: RwLock::new(FlowInfoLocked::default()),
            related: None,
            timer: Mutex::new(None),
        }
    }

    /// Set a related flow
    fn set_related(mut self, related: Weak<FlowInfo>) -> Self {
        self.related = Some(related);
        self
    }

    /// Set the flags of a flow
    fn set_flags(mut self, flags: FlowInfoFlags) -> Self {
        self.flags = flags;
        self
    }

    #[must_use]
    pub fn get_flags(&self) -> FlowInfoFlags {
        self.flags
    }

    /// Make a flow one half of a pair
    fn set_pair(mut self, pair: Arc<PairState>) -> Self {
        self.pair = Some(pair);
        self
    }

    /// The status of the connection tracked by the pair this flow belongs to, if any. Both flows
    /// of a pair built with [`FlowInfo::related_pair`] share it.
    #[must_use]
    pub fn conn_state(&self) -> Option<&AtomicConnState> {
        self.pair.as_deref().map(|pair| &pair.conn_state)
    }

    /// Where the state shared with the other half of the pair lives, if the flow is in a pair: for
    /// a caller that prefetches it. Reading through it is not supported.
    #[must_use]
    pub fn pair_ptr(&self) -> Option<*const u8> {
        self.pair.as_ref().map(|pair| Arc::as_ptr(pair).cast())
    }

    /// The deadline this flow expires at: its pair's, or its own.
    fn deadline(&self) -> &AtomicInstant {
        self.pair
            .as_deref()
            .map_or(&self.expires_at, |pair| &pair.expires_at)
    }

    #[must_use]
    pub fn flowkey(&self) -> &FlowKey {
        &self.flowkey
    }

    /// The TCP flags of the segment that created the flow, if it is a TCP flow and they were
    /// recorded.
    ///
    /// The flow key holds no TCP flags, but some consumers need them to look at the packet that
    /// opened the flow again. In particular, the ACL stage classifies again the packet that opened
    /// a flow, rebuilt from the flow key, to tell whether a flow-scoped rule allows replies on this
    /// flow. ACL rules can match on TCP flags, so classifying the opening packet with other flags
    /// than its own could select another rule.
    #[must_use]
    pub fn opening_tcp_flags(&self) -> Option<TcpFlags> {
        self.opening_tcp_flags.get().copied()
    }

    /// Record the TCP flags of the segment that created the flow, see
    /// [`FlowInfo::opening_tcp_flags`].
    ///
    /// Call this at most once per flow, before inserting the flow into a flow table, so that all
    /// lookups see the flags.
    pub fn set_opening_tcp_flags(&self, flags: TcpFlags) {
        let result = self.opening_tcp_flags.set(flags);
        debug_assert!(result.is_ok(), "opening TCP flags set twice for a flow");
    }

    /// The state of the connection, if the SYN proxy set it up. Both flows of the pair share it.
    #[must_use]
    pub fn syn_proxy(&self) -> Option<&Arc<SynProxyState>> {
        self.pair.as_deref().and_then(|pair| pair.syn_proxy.get())
    }

    /// Record that the SYN proxy set up the connection of the pair this flow belongs to, for both
    /// halves, see [`FlowInfo::syn_proxy`].
    ///
    /// Call this at most once per pair, on either half, before inserting the pair into a flow
    /// table, so that all lookups see the state. A flow outside a pair cannot hold the state.
    pub fn set_syn_proxy(&self, state: Arc<SynProxyState>) {
        let result = self.pair.as_deref().map(|pair| pair.syn_proxy.set(state));
        debug_assert!(
            matches!(result, Some(Ok(()))),
            "SYN proxy state set twice for a pair, or for a flow outside a pair"
        );
    }

    #[must_use]
    /// Retrieve the dst `VpcDiscriminant` from a flow info
    /// # Panics
    ///
    /// This method panics if the inner lock is poisoned
    pub fn get_dst_vpcd(&self) -> Option<VpcDiscriminant> {
        self.locked.read().dst_vpcd
    }

    /// Set the generation Id of a flow
    pub fn set_genid(&self, genid: i64) {
        self.genid.store(genid, Ordering::Relaxed);
    }

    /// Set the generation Id of a flow and that of its related flow if any
    pub fn set_genid_pair(&self, genid: i64) {
        self.genid.store(genid, Ordering::Relaxed);
        self.related
            .as_ref()
            .and_then(Weak::upgrade)
            .inspect(|r| r.set_genid(genid));
    }

    /// Read the generation Id of a flow.
    pub fn genid(&self) -> i64 {
        self.genid.load(Ordering::Relaxed)
    }

    /// We want to create a pair of `FlowInfo`s that are mutually related via a `Weak` references so that no lookup
    /// is needed to find one from the other. This is tricky because the `FlowInfo`s are shared and we
    /// need concurrent access to them. One option to build such relationships is to let those `Weak`
    /// references live inside the `FlowInfoLocked`, which provides interior mutability. That approach is doable
    /// but requires locking the objects to access the data, which we'd like to avoid.
    ///
    /// If such `Weak` references are to live outside the `FlowInfoLocked`, without using any `Mutex` or `RwLock`,
    /// we need to relate the two objects when constructed, before they are inserted in the flow table. But, even
    /// in that case, creating both is tricky because, to get a `Weak` reference to any of them them, we need to
    /// `Arc` them and if we do that, we can't mutate them (unless we use a `Mutex` or the like).
    /// So, there is a chicken-and-egg problem which cannot be solved with safe code.
    ///
    /// This associated function creates a pair of related `FlowInfo`s by construction. Both share
    /// the same connection status, starting as one-way, and the same expiry: a packet on either
    /// half extends both, and they expire together. The intended usage is
    /// to call this function when a couple of related flow entries are needed and later insert them in the
    /// flow-table.
    ///
    /// # Errors
    ///   This function fails if two identical keys are provided or if one (and only one) of the flows
    ///   is not flagged as initiator
    #[allow(clippy::missing_panics_doc)]
    #[allow(clippy::unwrap_used)]
    pub fn related_pair(
        expires_at: Instant,
        key1: FlowKey,
        flags1: FlowInfoFlags,
        key2: FlowKey,
        flags2: FlowInfoFlags,
    ) -> Result<(Arc<FlowInfo>, Arc<FlowInfo>), FlowInfoError> {
        if key1 == key2 {
            return Err(FlowInfoError::InvalidPair(format!(
                "Attempted to build a flow pair with identical keys {key1}"
            )));
        }
        if flags1.is_initiator() == flags2.is_initiator() {
            return Err(FlowInfoError::InvalidPair(
                "One of the flows must be the initiator".to_string(),
            ));
        }

        let pair = Arc::new(PairState {
            conn_state: AtomicConnState::new(),
            expires_at: AtomicInstant::new(expires_at),
            syn_proxy: OnceLock::new(),
        });
        let mut one: Arc<MaybeUninit<Self>> = Arc::new_uninit();
        let mut two: Arc<MaybeUninit<Self>> = Arc::new_uninit();

        // get mut pointers. Arc::get_mut() will always return Some() since the
        // uninited Arcs have no strong or weak references here.
        let one_p = Arc::get_mut(&mut one).unwrap().as_mut_ptr();
        let two_p = Arc::get_mut(&mut two).unwrap().as_mut_ptr();

        // create the weak refs for the still uninited containers
        let one_weak = Arc::downgrade(&one);
        let two_weak = Arc::downgrade(&two);

        #[allow(unsafe_code)]
        #[allow(clippy::ptr_as_ptr)]
        unsafe {
            let one_weak = Weak::from_raw(Weak::into_raw(one_weak) as *const Self);
            let two_weak = Weak::from_raw(Weak::into_raw(two_weak) as *const Self);
            // overwrite the memory locations with the FlowInfo's
            one_p.write(
                FlowInfo::new(key1, expires_at)
                    .set_flags(flags1)
                    .set_pair(pair.clone())
                    .set_related(two_weak),
            );
            two_p.write(
                FlowInfo::new(key2, expires_at)
                    .set_flags(flags2)
                    .set_pair(pair)
                    .set_related(one_weak),
            );
            // turn back into Arc's
            Ok((one.assume_init(), two.assume_init()))
        }
    }

    /// When the flow expires; for a flow in a pair, when the pair does.
    pub fn expires_at(&self) -> Instant {
        self.deadline().load(Ordering::Relaxed)
    }

    /// Extend the expiry of the flow if it is not expired.
    ///
    /// # Errors
    ///
    /// Returns `FlowInfoError::FlowExpired` if the flow is expired with the expiry `Instant`
    ///
    pub fn extend_expiry(&self, duration: Duration) -> Result<(), FlowInfoError> {
        if self.status.load(Ordering::Relaxed) == FlowStatus::Expired {
            return Err(FlowInfoError::FlowExpired(self.expires_at()));
        }
        self.extend_expiry_unchecked(duration);
        Ok(())
    }

    /// Extend the expiry of the flow without checking if it is already expired.
    ///
    /// # Thread Safety
    ///
    /// This method is thread-safe.
    ///
    pub fn extend_expiry_unchecked(&self, duration: Duration) {
        self.deadline().fetch_add(duration, Ordering::Relaxed);
    }

    /// Reset the expiry of the flow if it is not expired.
    ///
    /// # Thread Safety
    ///
    /// This method is thread-safe.
    ///
    /// # Errors
    ///
    /// Returns `FlowInfoError::FlowExpired` if the flow is expired with the expiry `Instant`.
    /// Returns `FlowInfoError::TimeoutUnchanged` if the new timeout is smaller than the current.
    /// Returns `FlowInfoError::FlowCancelled` if the flow had been cancelled
    pub fn reset_expiry(&self, duration: Duration) -> Result<(), FlowInfoError> {
        match self.status.load(Ordering::Relaxed) {
            FlowStatus::Active => self.reset_expiry_unchecked(duration),
            FlowStatus::Cancelled => Err(FlowInfoError::FlowCancelled),
            FlowStatus::Detached => Err(FlowInfoError::FlowDetached),
            FlowStatus::Expired => Err(FlowInfoError::FlowExpired(self.expires_at())),
        }
    }

    /// Reset the expiry of the flow without checking if it is already expired.
    ///
    /// # Thread Safety
    ///
    /// This method is thread-safe.
    ///
    /// # Errors
    ///
    /// Returns `FlowInfoError::TimeoutUnchanged` if the new timeout is smaller than the current.
    ///
    pub fn reset_expiry_unchecked(&self, duration: Duration) -> Result<(), FlowInfoError> {
        let new = clock::deadline(duration);
        // Acquire: see cap_expiry().
        let previous = self.deadline().fetch_max(new, Ordering::Acquire);
        if previous > new {
            return Err(FlowInfoError::TimeoutUnchanged);
        }
        Ok(())
    }

    /// Bring the expiry of the flow in to at most `duration` from now. Never moves it later.
    ///
    /// The flow's timer reads the deadline when its bucket comes due on the wheel, so an earlier
    /// deadline is noticed within one revolution of the wheel at the latest. A deadline cannot be
    /// brought in to before the first one the flow was given.
    ///
    /// # Thread Safety
    ///
    /// This method is thread-safe. A caller that brings the expiry in because of something it
    /// stored first (a closing connection status, say) can rely on this: a later
    /// [`FlowInfo::reset_expiry_unchecked`] that extends the expiry past this cap sees that store,
    /// so it can tell it has to bring the expiry in again.
    pub fn cap_expiry(&self, duration: Duration) {
        // Release, paired with the Acquire in reset_expiry_unchecked(): the extension and the cap
        // are read-modify-writes of the one deadline, so whichever lands second sees the first,
        // and the extender sees what the capper stored before capping.
        self.deadline()
            .fetch_min(clock::deadline(duration), Ordering::Release);
    }

    /// Get the `FlowStatus` of a `FlowInfo` object
    ///
    /// # Thread Safety
    ///
    /// This method is thread-safe.
    pub fn status(&self) -> FlowStatus {
        self.status.load(Ordering::Relaxed)
    }

    /// Tell if a `FlowInfo` is active, i.e. eligible for processing packets that match it.
    /// Only `FlowInfo`s with status `FlowStatus::Active` are. This method is mostly useful for NFs
    /// which don't care about the actual states that a flow may have.
    ///
    /// # Thread Safety
    ///
    /// This method is thread-safe.
    pub fn is_active(&self) -> bool {
        self.status() == FlowStatus::Active
    }

    /// Cancel a flow. In other words, invalidate it so that it is not used to process packets.
    /// The flow's expiry timer is cancelled, and the worker that owns the timer removes the flow from
    /// the flow table on its next sweep.
    ///
    /// # Thread Safety
    ///
    /// This method is thread-safe.
    pub fn invalidate(&self) {
        let status = self.update_status(FlowStatus::Cancelled);
        if status == FlowStatus::Active {
            debug!("Invalidating flow {}...", self.logfmt());
            self.cancel_timer();
        }
    }

    /// Mark a flow as no longer in the flow table (it was displaced or removed) and cancel its
    /// expiry timer, which has nothing left to remove.
    ///
    /// # Thread Safety
    ///
    /// This method is thread-safe.
    pub fn detach(&self) {
        self.update_status(FlowStatus::Detached);
        self.cancel_timer();
    }

    /// Give the flow the timer that expires it, when the flow is inserted in a flow table. A flow
    /// inserted again gets a new timer; the previous one is cancelled. If the flow was invalidated
    /// or detached after publication but before binding, cancel the new timer too.
    pub fn bind_timer(&self, timer: TimerRef) {
        // Invalidation changes the status before taking this lock. Either it finds the timer we
        // publish here, or we see its changed status while holding the same lock.
        let mut held = self.timer.lock();
        if self.status() != FlowStatus::Active {
            timer.cancel();
        }
        if let Some(previous) = held.replace(timer) {
            previous.cancel();
        }
    }

    /// Whether the flow has been put on an expiry timer.
    #[must_use]
    pub fn has_timer(&self) -> bool {
        self.timer.lock().is_some()
    }

    fn cancel_timer(&self) {
        if let Some(timer) = self.timer.lock().as_ref() {
            timer.cancel();
        }
    }

    /// Invalidate a flow and also its related flow if any.
    ///
    /// # Thread Safety
    ///
    /// This method is thread-safe.
    pub fn invalidate_pair(&self) {
        self.invalidate();
        self.related
            .as_ref()
            .and_then(Weak::upgrade)
            .inspect(|related| related.invalidate());
    }

    /// Update the flow status. Returns the previous `FlowStatus`
    ///
    /// # Thread Safety
    ///
    /// This method is thread-safe.
    pub fn update_status(&self, status: FlowStatus) -> FlowStatus {
        self.status.store(status, Ordering::Relaxed)
    }
}

#[cfg(any(test, feature = "bolero"))]
impl FlowInfo {
    /// Construct a [`FlowInfo`] with an explicit initial [`FlowStatus`].
    ///
    /// Test/fuzz-only convenience: production code goes through [`FlowInfo::new`]
    /// (which seeds `Detached`) and lets the flow table promote to `Active` on
    /// insert. Used by the bolero-driven concurrent-fuzz tests to seed flows in
    /// any of the four legal states.
    #[must_use]
    pub fn new_with_status(flowkey: FlowKey, expires_at: Instant, status: FlowStatus) -> Self {
        Self {
            status: AtomicFlowStatus::from(status),
            ..Self::new(flowkey, expires_at)
        }
    }
}

#[cfg(any(test, feature = "bolero"))]
mod contract {
    use super::FlowStatus;
    use bolero::{Driver, TypeGenerator};

    impl TypeGenerator for FlowStatus {
        fn generate<D: Driver>(driver: &mut D) -> Option<Self> {
            // Weight Active higher so generated workloads mostly look like real
            // in-table flows, while still exercising the terminal states.
            match driver.produce::<u8>()? % 8 {
                0..=4 => Some(FlowStatus::Active),
                5 => Some(FlowStatus::Cancelled),
                6 => Some(FlowStatus::Expired),
                7 => Some(FlowStatus::Detached),
                _ => unreachable!(),
            }
        }
    }
}

#[cfg(test)]
mod layout {
    use super::*;
    use core::mem::offset_of;

    /// Every field every packet reads fits after the `Arc` counts in their cache line.
    #[test]
    fn the_hot_fields_share_the_first_cache_line() {
        let hot_end = [
            offset_of!(FlowInfo, status) + size_of::<AtomicFlowStatus>(),
            offset_of!(FlowInfo, flags) + size_of::<FlowInfoFlags>(),
            offset_of!(FlowInfo, genid) + size_of::<AtomicI64>(),
            offset_of!(FlowInfo, pair) + size_of::<Option<Arc<PairState>>>(),
            offset_of!(FlowInfo, expires_at) + size_of::<AtomicInstant>(),
        ]
        .into_iter()
        .max()
        .unwrap_or_default();
        assert!(
            hot_end <= FlowInfo::HOT_BYTES,
            "the hot fields end at byte {hot_end}, past the {} that share the Arc counts' line",
            FlowInfo::HOT_BYTES
        );
    }
}
