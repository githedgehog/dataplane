// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The NAT state carried by a flow.
//!
//! A flow is created by one NAT stage (masquerade, port forwarding, static NAT, or plain tracking)
//! and carries that stage's state inline, in [`NatFlowState`]: no separate allocation for the
//! packet path to chase. A masquerade mapping, which belongs to the NAT crate, is kept here only as
//! an opaque owner the packet path does not follow.

use crate::flows::atomic_instant::AtomicInstant;
use crate::ip::UnicastIpAddr;
use crate::tcp::port::TcpPort;
use crate::udp::port::UdpPort;
use concurrency::sync::Arc;
use concurrency::sync::atomic::Ordering;
use std::any::Any;
use std::fmt::{self, Debug};
use std::num::NonZero;
use std::time::Duration;

/// A type to represent a NAT action
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum NatAction {
    DstNat,
    SrcNat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum NatPortError {
    #[error("invalid port ({0})")]
    InvalidPort(u16),
    #[error("wrong type (port/identfier {0})")]
    WrongType(u16),
}

/// A type to represent L4 ports (TCP/UDP) or identifier (ICMP v4, v6) usable in NAT.
#[cfg_attr(any(test, feature = "bolero"), derive(bolero::TypeGenerator))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NatPort {
    Port(NonZero<u16>),
    Identifier(u16),
}

impl NatPort {
    #[must_use]
    pub fn new_port(port: NonZero<u16>) -> NatPort {
        NatPort::Port(port)
    }

    /// A port from a raw value.
    ///
    /// # Errors
    ///
    /// Returns [`NatPortError::InvalidPort`] for port 0.
    pub fn new_port_checked(port: u16) -> Result<NatPort, NatPortError> {
        NonZero::new(port).map_or(Err(NatPortError::InvalidPort(port)), |port| {
            Ok(NatPort::Port(port))
        })
    }

    #[must_use]
    pub fn new_identifier(port: u16) -> NatPort {
        NatPort::Identifier(port)
    }

    #[must_use]
    pub fn as_u16(self) -> u16 {
        match self {
            NatPort::Port(port) => port.into(),
            NatPort::Identifier(port) => port,
        }
    }
}

impl From<TcpPort> for NatPort {
    fn from(port: TcpPort) -> Self {
        Self::new_port(port.into())
    }
}

impl TryFrom<NatPort> for TcpPort {
    type Error = NatPortError;

    fn try_from(port: NatPort) -> Result<Self, Self::Error> {
        match port {
            NatPort::Port(port) => Ok(TcpPort::new(port)),
            NatPort::Identifier(id) => Err(NatPortError::WrongType(id)),
        }
    }
}

impl From<UdpPort> for NatPort {
    fn from(port: UdpPort) -> Self {
        Self::new_port(port.into())
    }
}

impl TryFrom<NatPort> for UdpPort {
    type Error = NatPortError;

    fn try_from(port: NatPort) -> Result<Self, Self::Error> {
        match port {
            NatPort::Port(port) => Ok(UdpPort::new(port)),
            NatPort::Identifier(id) => Err(NatPortError::WrongType(id)),
        }
    }
}

impl TryFrom<NatPort> for NonZero<u16> {
    type Error = NatPortError;

    fn try_from(port: NatPort) -> Result<Self, Self::Error> {
        port.as_u16()
            .try_into()
            .map_err(|_| NatPortError::InvalidPort(port.as_u16()))
    }
}

impl From<NatPort> for u16 {
    fn from(port: NatPort) -> Self {
        port.as_u16()
    }
}

/// Something a flow keeps alive for the NAT crate, without knowing or touching it.
pub struct Owned(Box<dyn Any + Send + Sync>);

impl Owned {
    /// Keep `value` alive for as long as the flow lives.
    pub fn new<T: Any + Send + Sync>(value: T) -> Self {
        Self(Box::new(value))
    }

    /// The value, if it is a `T`.
    #[must_use]
    pub fn get<T: Any>(&self) -> Option<&T> {
        self.0.downcast_ref()
    }
}

impl Debug for Owned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Owned(..)")
    }
}

/// The deadline of a masquerade mapping, shared between the mapping and the flows holding it.
///
/// The packet path does not touch it. Each flow keeps its own outbound deadline (see
/// [`MappingHold`]) and publishes it here when it lets go of the mapping, and the mapping does not
/// expire while any flow holds it (the NAT crate counts them). So outbound traffic still keeps the
/// mapping alive (RFC 4787 REQ-6), without every packet writing a line of its own, shared with
/// every flow on the mapping.
#[derive(Debug, Clone)]
pub struct MappingDeadline {
    expires_at: Arc<AtomicInstant>,
    idle_timeout: Duration,
}

impl MappingDeadline {
    /// A mapping deadline `idle_timeout` from now.
    #[must_use]
    pub fn new(idle_timeout: Duration) -> Self {
        // An AtomicInstant cannot go below the instant it starts from: an earlier one is stored as
        // that instant. A deadline can be brought in (see `cap`), so start from now.
        let expires_at = AtomicInstant::new(clock::now());
        expires_at.store(clock::deadline(idle_timeout), Ordering::Relaxed);
        Self {
            expires_at: Arc::new(expires_at),
            idle_timeout,
        }
    }

    /// When the mapping expires, if no flow holds it by then.
    #[must_use]
    pub fn expires_at(&self) -> std::time::Instant {
        self.expires_at.load(Ordering::Relaxed)
    }

    /// How long the mapping lives once idle.
    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// Push the deadline to `idle_timeout` from now (a new flow joining the mapping). Several
    /// threads may do so at once, and the deadline must never go backwards.
    pub fn refresh(&self) {
        self.expires_at
            .fetch_max(clock::deadline(self.idle_timeout), Ordering::Relaxed);
    }

    /// Bring the deadline in to at most `duration` from now. Never moves it later.
    pub fn cap(&self, duration: Duration) {
        self.expires_at
            .fetch_min(clock::deadline(duration), Ordering::Relaxed);
    }
}

/// A flow's hold on its masquerade mapping: the mapping itself (owned by the NAT crate, opaque
/// here), and the flow's own outbound deadline.
///
/// Outbound packets push only the flow's deadline, which lives inline in the flow. Letting go of
/// the hold publishes it to the mapping, before the owner is dropped and the mapping learns that
/// the flow is gone.
pub struct MappingHold {
    deadline: MappingDeadline,
    outbound: AtomicInstant,
    owner: Owned,
}

impl MappingHold {
    /// Hold the mapping that `deadline` belongs to, kept alive by `owner`, from now.
    #[must_use]
    pub fn new(deadline: MappingDeadline, owner: Owned) -> Self {
        Self {
            outbound: AtomicInstant::new(clock::deadline(deadline.idle_timeout)),
            deadline,
            owner,
        }
    }

    /// An outbound packet: the mapping is to live `idle_timeout` from now at least.
    pub fn refresh(&self) {
        let new = clock::deadline(self.deadline.idle_timeout);
        self.outbound.fetch_max(new, Ordering::Relaxed);
    }

    /// The deadline this flow's outbound traffic gives the mapping.
    #[must_use]
    pub fn expires_at(&self) -> std::time::Instant {
        self.outbound.load(Ordering::Relaxed)
    }

    /// The mapping, if it is a `T`.
    #[must_use]
    pub fn owner<T: Any>(&self) -> Option<&T> {
        self.owner.get()
    }

    /// The mapping's deadline.
    #[must_use]
    pub fn deadline(&self) -> &MappingDeadline {
        &self.deadline
    }
}

impl Drop for MappingHold {
    fn drop(&mut self) {
        // The owner is dropped after this, and with it the flow's count on the mapping: whoever
        // sees that count drop sees this flow's deadline too.
        let outbound = self.outbound.load(Ordering::Relaxed);
        self.deadline
            .expires_at
            .fetch_max(outbound, Ordering::Relaxed);
    }
}

impl Debug for MappingHold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MappingHold")
            .field("deadline", &self.deadline)
            .field("outbound", &self.outbound)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum FlowTimeoutError {
    #[error("Timeout of {0:?} exceeds the maximum allowed (18 hour, 12 minutes and 15 seconds)")]
    TooBig(Duration),
    #[error("Timeout of {0:?} is below the minimum allowed of 1 second")]
    TooSmall(Duration),
    #[error("Timeout of {0:?} contains subsecond components, which are not allowed")]
    SubsecondNotAllowed(Duration),
}

/// A timeout for a flow encoded in 16 bits, in seconds.
/// This type allows encoding a time using just 16 bits with a second resolution, which
/// is probably sufficient for flow idle times. Note:
///   * Since only 16 bits are used, the maximum time that can be represented is
///     `u16::MAX=65535` or 18 hours, 12 minutes, and 15 seconds.
///   * Fractions of a second cannot be represented and are forbidden by construction.
///   * A zero timeout has little use, except for testing corner cases. However, instead of
///     relying on a `NonZero` type:
///      * `FlowTimeout::from_secs()` will panic as requesting a zero timeout is a bug.
///      * `FlowTimeout::try_from()` will reject it.
///      * Tests that require such a value should use `FlowTimeout::ZERO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlowTimeout(u16);
impl FlowTimeout {
    /// Expires immediately: for tests that need a mapping or a flow expired on creation
    pub const ZERO: FlowTimeout = FlowTimeout(0);

    /// # Panics
    ///
    /// Panics if `seconds` is zero: at compile time, in a constant.
    #[must_use]
    pub const fn from_secs(seconds: u16) -> Self {
        assert!(seconds != 0, "a flow timeout cannot be zero");
        Self(seconds)
    }
    #[must_use]
    pub const fn as_secs(&self) -> u16 {
        self.0
    }
}
impl TryFrom<Duration> for FlowTimeout {
    type Error = FlowTimeoutError;
    fn try_from(d: Duration) -> Result<Self, Self::Error> {
        // seconds must be represented by 16 bits: deny larger values
        let seconds_u16 = u16::try_from(d.as_secs()).map_err(|_| FlowTimeoutError::TooBig(d))?;

        // the smallest value allowed is one second
        if seconds_u16 == 0 {
            return Err(FlowTimeoutError::TooSmall(d));
        }

        // sub-second components are forbidden since these would not be represented
        if d.subsec_nanos() != 0 {
            return Err(FlowTimeoutError::SubsecondNotAllowed(d));
        }
        Ok(FlowTimeout(seconds_u16))
    }
}
impl From<FlowTimeout> for Duration {
    fn from(timeout: FlowTimeout) -> Self {
        Duration::from_secs(u64::from(timeout.0))
    }
}

/// The main piece of state for stateful NAT that describes how packets are Natted
/// and how long should the corresponding flows be kept alive (timeouts).
/// This type is COMMON to Masquerading and Port-forwarding.
#[derive(Debug, Clone, Copy)]
pub struct Nat {
    pub action: NatAction,
    pub use_ip: UnicastIpAddr,
    pub use_port: NatPort,
    pub idle_timeout: FlowTimeout,
}
impl Nat {
    #[must_use]
    pub fn new(
        action: NatAction,
        use_ip: UnicastIpAddr,
        use_port: NatPort,
        idle_timeout: FlowTimeout,
    ) -> Self {
        Self {
            action,
            use_ip,
            use_port,
            idle_timeout,
        }
    }
}

/// The state kept in a flow for a masqueraded flow
#[derive(Debug)]
pub struct MasqueradeState {
    pub nat: Nat,
    pub mapping: Option<MappingHold>,
}
impl MasqueradeState {
    #[must_use]
    pub fn new(nat: Nat, mapping: Option<MappingHold>) -> Self {
        Self { nat, mapping }
    }
}

/// The state in a flow for a port-forwarded flow.
#[derive(Debug, Clone, Copy)]
pub struct PortFwState {
    pub nat: Nat,
    pub version: u64,
}
impl PortFwState {
    #[must_use]
    pub fn new(nat: Nat, version: u64) -> Self {
        Self { nat, version }
    }
}

/// The NAT state of a flow: which stage created it, and that stage's state.
#[derive(Debug, Default)]
pub enum NatFlowState {
    #[default]
    None,
    Masquerade(MasqueradeState),
    PortForward(PortFwState),
    StaticNat,
    Tracked,
}

impl NatFlowState {
    #[must_use]
    pub fn is_masquerade(&self) -> bool {
        matches!(self, Self::Masquerade(_))
    }

    #[must_use]
    pub fn is_port_forward(&self) -> bool {
        matches!(self, Self::PortForward(_))
    }

    #[must_use]
    pub fn masquerade(&self) -> Option<&MasqueradeState> {
        match self {
            Self::Masquerade(state) => Some(state),
            _ => None,
        }
    }

    #[must_use]
    pub fn masquerade_mut(&mut self) -> Option<&mut MasqueradeState> {
        match self {
            Self::Masquerade(state) => Some(state),
            _ => None,
        }
    }

    #[must_use]
    pub fn port_forward(&self) -> Option<&PortFwState> {
        match self {
            Self::PortForward(state) => Some(state),
            _ => None,
        }
    }

    /// Tracked, by static NAT or without NAT.
    #[must_use]
    pub fn is_tracked(&self) -> bool {
        matches!(self, Self::StaticNat | Self::Tracked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Outbound packets write only the flow's own deadline, and the mapping learns it when the flow
    // lets go.
    #[test]
    fn a_hold_publishes_its_deadline_when_dropped() {
        let deadline = MappingDeadline::new(Duration::from_secs(60));
        let initial = deadline.expires_at();
        let hold = MappingHold::new(deadline.clone(), Owned::new(()));

        std::thread::sleep(Duration::from_millis(2));
        hold.refresh();
        let outbound = hold.expires_at();
        assert!(
            outbound > initial,
            "an outbound packet did not push the flow's deadline"
        );
        assert_eq!(
            deadline.expires_at(),
            initial,
            "an outbound packet wrote the mapping's shared deadline"
        );

        drop(hold);
        assert_eq!(
            deadline.expires_at(),
            outbound,
            "the flow's deadline was not published"
        );
    }
}

#[cfg(test)]
mod flow_timeout_tests {
    use crate::flows::nat_state::FlowTimeoutError;

    use super::FlowTimeout;
    use std::time::Duration;

    #[test]
    fn test_conversions_valid_timeouts() {
        let t = FlowTimeout::from_secs(10);
        assert_eq!(t.as_secs(), 10);

        let d = Duration::from_secs(10);
        let t = FlowTimeout::try_from(d).expect("Should succeed");
        assert_eq!(t.as_secs(), 10);
        assert_eq!(Duration::from(t), d);
    }

    #[test]
    fn test_invalid_timeout_rejection() {
        // zero is forbidden
        let too_small = Duration::from_secs(0);
        let r = FlowTimeout::try_from(too_small);
        assert_eq!(r, Err(FlowTimeoutError::TooSmall(too_small)));

        // smallest (1 second) is allowed
        let min = Duration::from_secs(1);
        let _t = FlowTimeout::try_from(min).expect("Should succeed");

        // smallest with fractional part is rejected
        let min_fract = min + Duration::from_millis(100);
        let r = FlowTimeout::try_from(min_fract);
        assert_eq!(r, Err(FlowTimeoutError::SubsecondNotAllowed(min_fract)));

        // maximum value allowed
        let max = Duration::from_secs(u64::from(u16::MAX));
        let _t = FlowTimeout::try_from(max).expect("Should succeed");

        // maximum value allowed, broken down as 18h,12min and 15 sec
        let max = Duration::from_hours(18) + Duration::from_mins(12) + Duration::from_secs(15);
        let _t = FlowTimeout::try_from(max).expect("Should succeed");

        // maximum exceeded by 1 second fails
        let max_exceeded = max + Duration::from_secs(1);
        let r = FlowTimeout::try_from(max_exceeded);
        assert_eq!(r, Err(FlowTimeoutError::TooBig(max_exceeded)));

        // maximum exceeded by 1 second fails
        let too_big = Duration::from_secs(u64::from(u16::MAX) + 1);
        let r = FlowTimeout::try_from(too_big);
        assert_eq!(r, Err(FlowTimeoutError::TooBig(too_big)));
    }
}
