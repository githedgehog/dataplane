// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The switch to turn the SYN proxy on and off at runtime, shared by all workers, and its
//! counters.
//!
//! In auto mode, the proxy turns on by itself under pressure:
//!
//! - For all connections that get flows, while the flow table is nearly full. See
//!   [`FlowTableThresholds`] for when it turns on and off.
//! - For a SYN that a rate limiter rule on SYNs let through in excess of a committed rate. Such a
//!   meter then sets how many unverified SYNs per second may create flows. Meters on all traffic
//!   do not count: their excess says nothing about new connections.

use crate::cookie::{CookieKey, SLOT};
use clock::Instant;
use concurrency::sync::Arc;
use concurrency::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use config::external::synproxy::FlowTableThresholds;
use flow_entry::flow_table::FlowTable;
use net::buffer::PacketBufferMut;
use net::flows::AtomicInstant;
use net::headers::TryHeaders;
use net::packet::Packet;
use std::fmt::Display;
use std::time::Duration;

/// How long the proxy keeps accepting cookies after it sends one: the longest lifetime of a
/// cookie.
pub const GRACE_PERIOD: Duration = SLOT.saturating_mul(2);

// The thresholds are packed in one word, so that workers read them all at once: the "on" percentage
// in bits 56 to 63, the "off" percentage in bits 48 to 55, and the minimum time on, in
// milliseconds, in bits 0 to 47.
const MILLIS_BITS: u32 = 48;
const MILLIS_MASK: u64 = (1 << MILLIS_BITS) - 1;
const _: () = assert!(FlowTableThresholds::MAX_MIN_ACTIVE.as_millis() <= MILLIS_MASK as u128);

fn pack(thresholds: FlowTableThresholds) -> u64 {
    // The assertion above keeps min_active within MILLIS_MASK
    let millis = u64::try_from(thresholds.min_active().as_millis())
        .map_or(MILLIS_MASK, |ms| ms.min(MILLIS_MASK));
    (u64::from(thresholds.on_percent()) << 56)
        | (u64::from(thresholds.off_percent()) << MILLIS_BITS)
        | millis
}

#[allow(clippy::cast_possible_truncation)] // Shifted or masked to 8 bits
fn unpack(word: u64) -> FlowTableThresholds {
    let on_percent = (word >> 56) as u8;
    let off_percent = ((word >> MILLIS_BITS) & 0xff) as u8;
    let min_active = Duration::from_millis(word & MILLIS_MASK);
    // Packed from valid thresholds: the default never shows
    FlowTableThresholds::new(on_percent, off_percent, min_active).unwrap_or_default()
}

/// Whether the proxy answers SYNs.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SynProxyMode {
    /// The proxy lets SYNs through. It keeps handling the connections it set up. The default.
    #[default]
    Off = 0,
    /// The proxy answers SYNs with cookies.
    On = 1,
    /// The proxy answers SYNs with cookies under pressure: while the flow table is nearly full,
    /// or for SYNs over a committed rate.
    Auto = 2,
}

impl Display for SynProxyMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SynProxyMode::Off => write!(f, "off"),
            SynProxyMode::On => write!(f, "on"),
            SynProxyMode::Auto => write!(f, "auto"),
        }
    }
}

/// What the proxy did, since the dataplane started.
#[derive(Debug, Default)]
pub struct Counters {
    /// SYNs answered with a cookie.
    pub cookies_sent: AtomicU64,
    /// SYNs answered with a cookie in auto mode because a rate limiter rule on SYNs let them
    /// through in excess of a committed rate, while the flow table was not under pressure.
    /// Included in [`Counters::cookies_sent`].
    pub cookies_over_rate: AtomicU64,
    /// ACKs with a valid cookie that the ACL and rate-limit stages let through, and for which the
    /// proxy sent a SYN towards the server. The connection may still fail to open, for example if
    /// the flow table is full: see [`Counters::connections`] for those that did.
    pub cookies_accepted: AtomicU64,
    /// Connections that the server accepted, and that the proxy now translates.
    pub connections: AtomicU64,
    /// Connections that the server refused.
    pub connections_refused: AtomicU64,
    /// Times the flow table turned the proxy on, in auto mode.
    pub activations: AtomicU64,
}

/// Why the proxy answers a SYN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Trigger {
    /// The proxy is on, or the flow table is under pressure in auto mode.
    Always,
    /// In auto mode, a rate limiter rule on SYNs let the SYN through in excess of a committed
    /// rate.
    OverRate,
}

// How full a table holding `live` entries is, in percent of its `capacity`. A table of no capacity
// is full.
fn percent(live: usize, capacity: usize) -> usize {
    if capacity == 0 {
        return 100;
    }
    live.saturating_mul(100) / capacity
}

/// Tell if the flow table is under pressure, in auto mode, given whether it was and since when,
/// and how many entries it holds. Return `None` if nothing changes.
fn next_active(
    thresholds: FlowTableThresholds,
    active: bool,
    since: Instant,
    live: usize,
    capacity: usize,
    now: Instant,
) -> Option<bool> {
    let used = live.saturating_mul(100);
    let on = capacity.saturating_mul(usize::from(thresholds.on_percent()));
    let off = capacity.saturating_mul(usize::from(thresholds.off_percent()));
    if !active && used >= on {
        Some(true)
    } else if active
        && used < off
        && now.saturating_duration_since(since) >= thresholds.min_active()
    {
        Some(false)
    } else {
        None
    }
}

#[derive(Debug)]
struct Shared {
    mode: AtomicU8,
    // The packed FlowTableThresholds
    thresholds: AtomicU64,
    // When the proxy is not on, it accepts cookies until then
    accept_cookies_until: AtomicInstant,
    // In auto mode, whether the flow table is under pressure, and since when
    active: AtomicBool,
    active_since: AtomicInstant,
    // The table whose occupancy turns the proxy on in auto mode
    flow_table: Option<Arc<FlowTable>>,
    key: CookieKey,
    counters: Counters,
}

/// The switch of the SYN proxy, its cookie key and its counters. Clones share them.
#[derive(Debug, Clone)]
pub struct SynProxyControl(Arc<Shared>);

impl SynProxyControl {
    /// A new proxy, starting off, with a new cookie key and no flow table (if switched to auto
    /// mode, only SYNs over a committed rate turn it on).
    #[must_use]
    pub fn new() -> Self {
        Self::build(None)
    }

    /// A new proxy, starting off, with a new cookie key. If switched to auto mode, the proxy turns
    /// on when `flow_table` reaches a given percentage of its capacity.
    #[must_use]
    pub fn with_flow_table(flow_table: Arc<FlowTable>) -> Self {
        Self::build(Some(flow_table))
    }

    fn build(flow_table: Option<Arc<FlowTable>>) -> Self {
        let now = clock::now();
        Self(Arc::new(Shared {
            mode: AtomicU8::new(SynProxyMode::default() as u8),
            thresholds: AtomicU64::new(pack(FlowTableThresholds::DEFAULT)),
            accept_cookies_until: AtomicInstant::new(now),
            active: AtomicBool::new(false),
            active_since: AtomicInstant::new(now),
            flow_table,
            key: CookieKey::new(),
            counters: Counters::default(),
        }))
    }

    /// The current mode.
    #[must_use]
    pub fn mode(&self) -> SynProxyMode {
        // Pairs with the store in set_mode: see the reset of the pressure state before it
        match self.0.mode.load(Ordering::Acquire) {
            0 => SynProxyMode::Off,
            1 => SynProxyMode::On,
            _ => SynProxyMode::Auto,
        }
    }

    /// Change the mode. The proxy keeps accepting the cookies it sent before, whatever the mode.
    ///
    /// Only one thread, the one of the CLI, changes the mode. In auto mode, the workers change
    /// whether the flow table is under pressure, not the mode.
    pub fn set_mode(&self, mode: SynProxyMode) {
        // Start auto mode afresh: the workers check the flow table at their next burst
        if mode == SynProxyMode::Auto && self.mode() != SynProxyMode::Auto {
            self.0.active.store(false, Ordering::Relaxed);
        }
        self.0.mode.store(mode as u8, Ordering::Release);
    }

    /// When the flow table turns the proxy on and off, in auto mode.
    #[must_use]
    pub fn flow_table_thresholds(&self) -> FlowTableThresholds {
        unpack(self.0.thresholds.load(Ordering::Relaxed))
    }

    /// Change when the flow table turns the proxy on and off, in auto mode. The workers use the
    /// new thresholds from their next burst.
    pub fn set_flow_table_thresholds(&self, thresholds: FlowTableThresholds) {
        self.0.thresholds.store(pack(thresholds), Ordering::Relaxed);
    }

    /// Tell if the flow table is under pressure, in auto mode.
    #[must_use]
    pub(crate) fn is_active(&self) -> bool {
        // Pairs with the switch in update_pressure: see when the pressure started
        self.0.active.load(Ordering::Acquire)
    }

    /// In auto mode, follow the occupancy of the flow table, and turn the proxy on or off for all
    /// connections. Return the new state if this call changed it, and how full the table is, in
    /// percent of its capacity.
    ///
    /// Workers call this once per burst: a SYN flood can fill the table within a second.
    pub(crate) fn update_pressure(&self, now: Instant) -> Option<(bool, usize)> {
        if self.mode() != SynProxyMode::Auto {
            return None;
        }
        let table = self.0.flow_table.as_ref()?;
        let (live, capacity) = (table.live_len(), table.capacity());
        let active = self.is_active();
        let since = if active {
            self.0.active_since.load(Ordering::Relaxed)
        } else {
            now
        };
        let thresholds = self.flow_table_thresholds();
        let next = next_active(thresholds, active, since, live, capacity, now)?;
        // Record when the pressure started before the workers can see it. A worker that loses
        // the race below writes about the same instant.
        if next {
            self.0.active_since.store(now, Ordering::Relaxed);
        }
        // Several workers may see the change: only one makes it
        self.0
            .active
            .compare_exchange(active, next, Ordering::Release, Ordering::Relaxed)
            .ok()?;
        if next {
            self.0.counters.activations.fetch_add(1, Ordering::Relaxed);
        }
        Some((next, percent(live, capacity)))
    }

    /// How full the flow table is, in percent of its capacity, if the proxy follows one.
    fn flow_table_percent(&self) -> Option<usize> {
        let table = self.0.flow_table.as_ref()?;
        Some(percent(table.live_len(), table.capacity()))
    }

    /// Tell why the proxy answers the SYN of a new connection, if it does: when it is on, or in
    /// auto mode while the flow table is under pressure or if a rate limiter rule on SYNs flagged
    /// the SYN as over a committed rate; and in all cases, if the connection gets flows, and if the
    /// SYN is not a fragment.
    ///
    /// The proxy protects the flow table, by creating flows only for clients that complete the
    /// handshake. Connections that get no flows put no pressure on the table: proxying them would
    /// only create flows for them, and lose the TCP options that the proxy does not negotiate.
    ///
    /// The proxy cannot answer a fragment: it would answer with the fragmentation fields of the
    /// SYN. Such SYNs carry data, and are rare enough to let through.
    pub(crate) fn syn_trigger<Buf: PacketBufferMut>(
        &self,
        packet: &Packet<Buf>,
    ) -> Option<Trigger> {
        if !packet.meta().gets_flows() || packet.headers().is_fragment() {
            return None;
        }
        match self.mode() {
            SynProxyMode::On => Some(Trigger::Always),
            SynProxyMode::Auto if self.is_active() => Some(Trigger::Always),
            SynProxyMode::Auto if packet.meta().is_syn_over_rate() => Some(Trigger::OverRate),
            SynProxyMode::Off | SynProxyMode::Auto => None,
        }
    }

    /// Record that the proxy sent a cookie: keep accepting cookies for as long as it may be valid,
    /// whatever the mode becomes.
    ///
    /// Write the deadline at most once per cookie slot, rather than for every cookie. Workers
    /// race to move it: never move it back.
    pub(crate) fn cookie_sent(&self, now: Instant) {
        let until = self.0.accept_cookies_until.load(Ordering::Relaxed);
        if until < clock::saturating_add(now, GRACE_PERIOD) {
            let until = clock::saturating_add(now, GRACE_PERIOD.saturating_add(SLOT));
            self.0
                .accept_cookies_until
                .fetch_max(until, Ordering::Relaxed);
        }
    }

    /// Tell if the proxy validates the cookie of an ACK without a flow: if the connection gets
    /// flows, for the lifetime of the last cookie the proxy sent.
    ///
    /// The cookie stage runs before the ACL stage, which may still clear the request for flow
    /// tracking. So the ACKs it checks are a superset of the connections whose SYNs the proxy
    /// answered, as long as the configuration does not change in between.
    #[must_use]
    pub fn accepts_cookies<Buf: PacketBufferMut>(
        &self,
        packet: &Packet<Buf>,
        now: Instant,
    ) -> bool {
        packet.meta().gets_flows() && self.may_accept_cookies(now)
    }

    /// Tell if the proxy may accept any cookie: for the lifetime of the last cookie it sent. Stages
    /// can skip whole bursts otherwise.
    #[must_use]
    pub(crate) fn may_accept_cookies(&self, now: Instant) -> bool {
        now < self.0.accept_cookies_until.load(Ordering::Relaxed)
    }

    /// The key for the cookies.
    #[must_use]
    pub(crate) fn key(&self) -> &CookieKey {
        &self.0.key
    }

    /// The counters of the proxy.
    #[must_use]
    pub fn counters(&self) -> &Counters {
        &self.0.counters
    }
}

impl Default for SynProxyControl {
    fn default() -> Self {
        Self::new()
    }
}

impl Display for SynProxyControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let counters = self.counters();
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let grace = self
            .0
            .accept_cookies_until
            .load(Ordering::Relaxed)
            .saturating_duration_since(clock::now());
        let mode = self.mode();
        writeln!(f, "SYN proxy: {mode}")?;
        if mode == SynProxyMode::Auto {
            if self.is_active() {
                let since = self.0.active_since.load(Ordering::Relaxed);
                let secs = clock::elapsed(since).as_secs();
                writeln!(
                    f,
                    "  flow table under pressure for {secs}s, answering all SYNs"
                )?;
            } else {
                writeln!(f, "  answering SYNs over a committed rate only")?;
            }
            if let Some(percent) = self.flow_table_percent() {
                let thresholds = self.flow_table_thresholds();
                writeln!(f, "  flow table:          {percent}% full ({thresholds})")?;
            }
        }
        let answers_all =
            mode == SynProxyMode::On || (mode == SynProxyMode::Auto && self.is_active());
        if !answers_all && !grace.is_zero() {
            writeln!(f, "  accepting cookies for {}s more", grace.as_secs())?;
        }
        writeln!(f, "  cookies sent:        {}", get(&counters.cookies_sent))?;
        writeln!(
            f,
            "  cookies over rate:   {}",
            get(&counters.cookies_over_rate)
        )?;
        writeln!(
            f,
            "  cookies accepted:    {}",
            get(&counters.cookies_accepted)
        )?;
        writeln!(f, "  connections:         {}", get(&counters.connections))?;
        writeln!(
            f,
            "  connections refused: {}",
            get(&counters.connections_refused)
        )?;
        writeln!(f, "  activations:         {}", get(&counters.activations))
    }
}

#[cfg(test)]
mod test {
    use super::{
        FlowTableThresholds, GRACE_PERIOD, SLOT, SynProxyControl, SynProxyMode, Trigger,
        next_active,
    };
    use concurrency::sync::Arc;
    use flow_entry::flow_table::FlowTable;
    use net::buffer::TestBuffer;
    use net::packet::Packet;
    use net::packet::test_utils::build_test_tcp_ipv4_packet;
    use std::time::Duration;

    const DEFAULT: FlowTableThresholds = FlowTableThresholds::DEFAULT;
    const MIN_ACTIVE: Duration = DEFAULT.min_active();

    // A packet of a connection that gets flows
    fn packet() -> Packet<TestBuffer> {
        let mut packet = build_test_tcp_ipv4_packet("10.0.0.1", "10.0.0.2", 1234, 80);
        packet.meta_mut().set_forced_flow_tracking(true);
        packet
    }

    fn answers(proxy: &SynProxyControl, packet: &Packet<TestBuffer>) -> bool {
        proxy.syn_trigger(packet).is_some()
    }

    // The proxy answers SYNs when on, and accepts cookies only after sending one, until the end of
    // their lifetime, even if turned off in between
    #[test]
    fn cookies_after_turning_off() {
        let proxy = SynProxyControl::new();
        proxy.set_mode(SynProxyMode::On);
        let packet = packet();
        let now = clock::now();
        assert!(answers(&proxy, &packet));
        assert!(!proxy.accepts_cookies(&packet, now));

        proxy.cookie_sent(now);
        proxy.set_mode(SynProxyMode::Off);
        assert!(!answers(&proxy, &packet));
        assert!(proxy.accepts_cookies(&packet, now + GRACE_PERIOD));
        assert!(!proxy.accepts_cookies(&packet, now + GRACE_PERIOD + SLOT));
    }

    // Connections that get no flows put no pressure on the flow table: leave them alone
    #[test]
    fn only_connections_with_flows() {
        let proxy = SynProxyControl::new();
        proxy.set_mode(SynProxyMode::On);
        let now = clock::now();
        proxy.cookie_sent(now);
        let mut packet = build_test_tcp_ipv4_packet("10.0.0.1", "10.0.0.2", 1234, 80);
        assert!(!answers(&proxy, &packet));
        assert!(!proxy.accepts_cookies(&packet, now));

        packet.meta_mut().set_masquerade(true);
        assert!(answers(&proxy, &packet));
        assert!(proxy.accepts_cookies(&packet, now));

        packet.meta_mut().set_masquerade(false);
        packet.meta_mut().set_port_forwarding(true);
        assert!(answers(&proxy, &packet));
        assert!(proxy.accepts_cookies(&packet, now));
    }

    // The proxy turns on at 80%, off below 70% after a minute
    #[test]
    fn flow_table_thresholds() {
        let start = clock::now();
        let sec = Duration::from_secs(1);
        let after = |d: Duration| next_active(DEFAULT, true, start, 69, 100, start + d);
        assert_eq!(next_active(DEFAULT, false, start, 79, 100, start), None);
        assert_eq!(
            next_active(DEFAULT, false, start, 80, 100, start),
            Some(true)
        );
        assert_eq!(after(MIN_ACTIVE), Some(false));
        assert_eq!(after(MIN_ACTIVE.saturating_sub(sec)), None);
        let at_70 = next_active(DEFAULT, true, start, 70, 100, start + MIN_ACTIVE);
        assert_eq!(at_70, None);
        // No overflow with a huge table
        assert_eq!(
            next_active(DEFAULT, false, start, usize::MAX, usize::MAX, start),
            Some(true)
        );
    }

    // Other thresholds move the levels and the delay
    #[test]
    fn custom_flow_table_thresholds() {
        let start = clock::now();
        let sec = Duration::from_secs(1);
        let thresholds = FlowTableThresholds::new(10, 5, sec).unwrap();
        assert_eq!(next_active(thresholds, false, start, 9, 100, start), None);
        assert_eq!(
            next_active(thresholds, false, start, 10, 100, start),
            Some(true)
        );
        assert_eq!(
            next_active(thresholds, true, start, 5, 100, start + sec),
            None
        );
        assert_eq!(next_active(thresholds, true, start, 4, 100, start), None);
        assert_eq!(
            next_active(thresholds, true, start, 4, 100, start + sec),
            Some(false)
        );
        // At 100%, only a full table turns the proxy on
        let full = FlowTableThresholds::new(100, 99, sec).unwrap();
        assert_eq!(next_active(full, false, start, 99, 100, start), None);
        assert_eq!(next_active(full, false, start, 100, 100, start), Some(true));
    }

    // The workers read back the thresholds that the configuration sets, to the millisecond
    #[test]
    fn thresholds_round_trip() {
        bolero::check!()
            .with_type()
            .for_each(|(on, off, millis): &(u8, u8, u64)| {
                let min_active = Duration::from_millis(*millis);
                if let Ok(thresholds) = FlowTableThresholds::new(*on, *off, min_active) {
                    let proxy = SynProxyControl::new();
                    proxy.set_flow_table_thresholds(thresholds);
                    assert_eq!(proxy.flow_table_thresholds(), thresholds);
                }
            });
        let proxy = SynProxyControl::new();
        assert_eq!(proxy.flow_table_thresholds(), DEFAULT);
        let longest =
            FlowTableThresholds::new(100, 99, FlowTableThresholds::MAX_MIN_ACTIVE).unwrap();
        proxy.set_flow_table_thresholds(longest);
        assert_eq!(proxy.flow_table_thresholds(), longest);
    }

    // Between the two thresholds, the proxy stays as it is
    #[test]
    fn flow_table_hysteresis() {
        let start = clock::now();
        bolero::check!().with_type().for_each(
            |(active, secs, live, capacity): &(bool, u16, u16, u16)| {
                let (live, capacity) = (usize::from(*live), usize::from(*capacity));
                let now = start + Duration::from_secs(u64::from(*secs));
                if (70..80).contains(&super::percent(live, capacity)) {
                    let next = next_active(DEFAULT, *active, start, live, capacity, now);
                    assert_eq!(next, None);
                }
            },
        );
    }

    // In auto mode, the flow table turns the proxy on for all connections that get flows
    #[test]
    fn auto_mode_follows_the_flow_table() {
        let table = Arc::new(FlowTable::default());
        let proxy = SynProxyControl::with_flow_table(table.clone());
        let packet = packet();
        let now = clock::now();
        assert_eq!(proxy.mode(), SynProxyMode::Off);
        proxy.set_mode(SynProxyMode::Auto);
        assert_eq!(proxy.mode(), SynProxyMode::Auto);
        assert_eq!(proxy.update_pressure(now), None);
        assert!(!answers(&proxy, &packet));
        assert!(!proxy.accepts_cookies(&packet, now));

        // An empty table of no capacity is full
        table.set_capacity(0);
        assert_eq!(proxy.update_pressure(now), Some((true, 100)));
        assert_eq!(proxy.update_pressure(now), None);
        assert_eq!(proxy.syn_trigger(&packet), Some(Trigger::Always));
        assert_eq!(
            proxy.counters().activations.load(super::Ordering::Relaxed),
            1
        );

        // While it answers all SYNs, the proxy does not report how long it accepts cookies
        proxy.cookie_sent(now);
        assert!(!proxy.to_string().contains("accepting cookies"));

        // The table empties, but the proxy stays on for a while
        table.set_capacity(10);
        assert_eq!(proxy.update_pressure(now), None);
        assert!(answers(&proxy, &packet));
        assert_eq!(proxy.update_pressure(now + MIN_ACTIVE), Some((false, 0)));
        assert!(!answers(&proxy, &packet));
        assert!(proxy.to_string().contains("accepting cookies"));

        // The table does not turn the proxy on in the other modes
        table.set_capacity(0);
        for mode in [SynProxyMode::Off, SynProxyMode::On] {
            proxy.set_mode(mode);
            assert_eq!(proxy.update_pressure(now), None);
            assert!(!proxy.is_active());
        }
    }

    // In auto mode, the proxy answers SYNs that a rate limiter rule on SYNs let through over a
    // committed rate
    #[test]
    fn auto_mode_answers_syns_over_rate() {
        let proxy = SynProxyControl::new();
        proxy.set_mode(SynProxyMode::Auto);
        let mut packet = packet();
        assert!(!answers(&proxy, &packet));
        packet.meta_mut().set_syn_over_rate(true);
        assert_eq!(proxy.syn_trigger(&packet), Some(Trigger::OverRate));

        // Not for connections that get no flows
        packet.meta_mut().set_forced_flow_tracking(false);
        assert!(!answers(&proxy, &packet));
        packet.meta_mut().set_forced_flow_tracking(true);

        // Not when the proxy is off; and on, it answers all SYNs anyway
        proxy.set_mode(SynProxyMode::Off);
        assert!(!answers(&proxy, &packet));
        proxy.set_mode(SynProxyMode::On);
        assert_eq!(proxy.syn_trigger(&packet), Some(Trigger::Always));
    }

    // Once the proxy sent a cookie, it accepts cookies for their whole lifetime, whatever the mode
    #[test]
    fn cookies_accepted_after_sending_one() {
        let proxy = SynProxyControl::new();
        let packet = packet();
        let now = clock::now();
        assert!(!proxy.accepts_cookies(&packet, now));
        proxy.cookie_sent(now);
        let before_expiry = now + GRACE_PERIOD.saturating_sub(Duration::from_secs(1));
        for mode in [SynProxyMode::Off, SynProxyMode::On, SynProxyMode::Auto] {
            proxy.set_mode(mode);
            assert!(proxy.accepts_cookies(&packet, before_expiry));
        }

        // A cookie sent later moves the deadline
        proxy.cookie_sent(before_expiry);
        assert!(proxy.accepts_cookies(
            &packet,
            before_expiry + GRACE_PERIOD.saturating_sub(Duration::from_secs(1))
        ));
    }
}
