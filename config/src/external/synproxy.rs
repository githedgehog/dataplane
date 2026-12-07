// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The settings of the SYN proxy.
//!
//! They live here rather than in the SYN proxy crate, so that the configuration validates them
//! with the same rules as the proxy: the validator builds this crate for WASM, without the proxy
//! and its flow table.

use std::fmt::Display;
use std::time::Duration;

/// When the flow table turns the proxy on and off, in auto mode.
///
/// The proxy turns on for all connections when the flow table reaches `on_percent` of its
/// capacity. It turns off again when the table is below `off_percent` of its capacity, and the
/// proxy has been on for at least `min_active`.
///
/// The half-open flows of a SYN flood expire within seconds once the proxy is on. Without
/// `min_active`, the proxy would turn off and on again every few seconds during a long flood.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowTableThresholds {
    on_percent: u8,
    off_percent: u8,
    min_active: Duration,
}

/// Why [`FlowTableThresholds::new`] refused its parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ThresholdsError {
    /// The proxy must turn on at 1 to 100% of the capacity of the flow table.
    #[error("the proxy must turn on at 1 to 100% of the capacity of the flow table, not {0}%")]
    OnPercent(u8),
    /// The proxy must turn off at 1% or more, and below the occupancy that turns it on.
    #[error("the proxy must turn off at 1% or more, and below {on}%, not {off}%")]
    OffPercent {
        /// The occupancy that turns the proxy on
        on: u8,
        /// The occupancy below which the proxy turns off
        off: u8,
    },
    /// The minimum time on is longer than [`FlowTableThresholds::MAX_MIN_ACTIVE`].
    #[error("the proxy cannot stay on for at least {0:?}, the longest is a year")]
    MinActive(Duration),
}

impl FlowTableThresholds {
    /// The proxy turns on at 80% of the capacity of the flow table, and off below 70%, after a
    /// minute at least.
    pub const DEFAULT: Self = Self {
        on_percent: 80,
        off_percent: 70,
        min_active: Duration::from_secs(60),
    };

    /// The longest `min_active`, a year: longer has no use.
    pub const MAX_MIN_ACTIVE: Duration = Duration::from_hours(365 * 24);

    /// Thresholds turning the proxy on at `on_percent` of the capacity of the flow table, and off
    /// below `off_percent`, after `min_active` at least. The proxy counts `min_active` in
    /// milliseconds.
    ///
    /// # Errors
    ///
    /// Refuses `on_percent` outside of 1 to 100, `off_percent` outside of 1 to `on_percent - 1`,
    /// and `min_active` over [`Self::MAX_MIN_ACTIVE`].
    pub fn new(
        on_percent: u8,
        off_percent: u8,
        min_active: Duration,
    ) -> Result<Self, ThresholdsError> {
        if !(1..=100).contains(&on_percent) {
            return Err(ThresholdsError::OnPercent(on_percent));
        }
        if off_percent == 0 || off_percent >= on_percent {
            return Err(ThresholdsError::OffPercent {
                on: on_percent,
                off: off_percent,
            });
        }
        if min_active > Self::MAX_MIN_ACTIVE {
            return Err(ThresholdsError::MinActive(min_active));
        }
        Ok(Self {
            on_percent,
            off_percent,
            min_active,
        })
    }

    /// The occupancy of the flow table that turns the proxy on, in percent of its capacity.
    #[must_use]
    pub const fn on_percent(&self) -> u8 {
        self.on_percent
    }

    /// The occupancy of the flow table below which the proxy turns off, in percent of its
    /// capacity.
    #[must_use]
    pub const fn off_percent(&self) -> u8 {
        self.off_percent
    }

    /// How long the proxy stays on at least, once the flow table turned it on.
    #[must_use]
    pub const fn min_active(&self) -> Duration {
        self.min_active
    }
}

impl Default for FlowTableThresholds {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl Display for FlowTableThresholds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "on at {}%, off below {}% after {:?}",
            self.on_percent, self.off_percent, self.min_active
        )
    }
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

/// The SYN proxy settings of the gateway. Settings the configuration leaves out take their
/// defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SynProxyConfig {
    /// The mode of the proxy when the dataplane starts, or when this setting changes
    pub mode: SynProxyMode,
    /// When the flow table turns the proxy on and off, in auto mode
    pub flow_table: FlowTableThresholds,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{FlowTableThresholds, ThresholdsError};

    // The proxy turns on at 1 to 100%, and off below that, at 1% or more
    #[test]
    fn invalid_flow_table_thresholds() {
        let min = Duration::from_secs(60);
        let new = |on, off| FlowTableThresholds::new(on, off, min);
        assert_eq!(new(0, 0), Err(ThresholdsError::OnPercent(0)));
        assert_eq!(new(101, 70), Err(ThresholdsError::OnPercent(101)));
        assert_eq!(
            new(80, 80),
            Err(ThresholdsError::OffPercent { on: 80, off: 80 })
        );
        assert_eq!(
            new(80, 90),
            Err(ThresholdsError::OffPercent { on: 80, off: 90 })
        );
        assert_eq!(
            new(80, 0),
            Err(ThresholdsError::OffPercent { on: 80, off: 0 })
        );
        assert!(new(100, 99).is_ok());
        assert!(new(2, 1).is_ok());
        let longest = FlowTableThresholds::MAX_MIN_ACTIVE;
        assert!(FlowTableThresholds::new(80, 70, longest).is_ok());
        let too_long = longest + Duration::from_nanos(1);
        assert_eq!(
            FlowTableThresholds::new(80, 70, too_long),
            Err(ThresholdsError::MinActive(too_long))
        );
    }
}
