// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Flow idle timeouts. Kept outside of `flows` so that non-unix (wasm) builds can use it.

use std::time::Duration;

/// Errors when building a [`FlowTimeout`] from a [`Duration`]
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum FlowTimeoutError {
    /// Too large to fit in 16 bits of seconds
    #[error("Timeout of {0:?} exceeds the maximum allowed (18 hour, 12 minutes and 15 seconds)")]
    TooBig(Duration),
    /// Shorter than one second
    #[error("Timeout of {0:?} is below the minimum allowed of 1 second")]
    TooSmall(Duration),
    /// Has a sub-second component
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
    /// The timeout, in seconds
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
