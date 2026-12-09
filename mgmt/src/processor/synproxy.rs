// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Apply the SYN proxy settings of the gateway's configuration.
//!
//! The CLI changes the mode of the proxy too. The configuration only changes the mode when the
//! mode it asks for changes, including on the first configuration: a new generation of the
//! configuration for something else leaves a mode set from the CLI alone. The same goes for the
//! flow table thresholds. A setting that the configuration leaves out is the same as its default.

use config::external::synproxy::{FlowTableThresholds, SynProxyConfig, SynProxyMode};
use syn_proxy::SynProxyControl;
use tracing::{debug, info};

/// Apply the SYN proxy settings in `config` to `proxy`, where they differ from `applied`, the
/// last ones applied.
pub(crate) fn apply_syn_proxy_config(
    proxy: &SynProxyControl,
    applied: &SynProxyConfig,
    config: &SynProxyConfig,
) {
    // Thresholds first, so that a switch to auto mode uses the new ones
    let thresholds = config.flow_table;
    if thresholds != applied.flow_table {
        proxy.set_flow_table_thresholds(thresholds);
        let default = if thresholds == FlowTableThresholds::DEFAULT {
            " (default)"
        } else {
            ""
        };
        info!("SYN proxy: flow table thresholds set to {thresholds}{default} by the configuration");
    }

    let configured = config.mode;
    if configured != applied.mode {
        let origin = if configured == SynProxyMode::default() {
            "by the configuration (default)"
        } else {
            "by the configuration"
        };
        proxy.set_mode(configured, origin);
    } else if proxy.mode() != configured {
        debug!(
            "SYN proxy: keeping mode {}, set from the CLI, the configuration still asks for {configured}",
            proxy.mode()
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::Duration;

    use config::external::synproxy::{FlowTableThresholds, SynProxyConfig, SynProxyMode};
    use syn_proxy::SynProxyControl;

    use super::apply_syn_proxy_config;

    fn config(mode: SynProxyMode) -> SynProxyConfig {
        SynProxyConfig {
            mode,
            flow_table: FlowTableThresholds::DEFAULT,
        }
    }

    fn with_thresholds(mut config: SynProxyConfig) -> SynProxyConfig {
        config.flow_table = FlowTableThresholds::new(10, 5, Duration::from_secs(1)).unwrap();
        config
    }

    // Applies each configuration in turn, as the processor does
    struct Processor {
        proxy: SynProxyControl,
        applied: SynProxyConfig,
    }

    impl Processor {
        fn new() -> Self {
            Self {
                proxy: SynProxyControl::new(),
                applied: SynProxyConfig::default(),
            }
        }

        fn apply(&mut self, config: SynProxyConfig) {
            apply_syn_proxy_config(&self.proxy, &self.applied, &config);
            self.applied = config;
        }
    }

    /// The first configuration sets the mode; without the annotation, the proxy stays off.
    #[test]
    fn first_configuration_sets_the_mode() {
        let mut processor = Processor::new();
        processor.apply(SynProxyConfig::default());
        assert_eq!(processor.proxy.mode(), SynProxyMode::Off);
        processor.apply(config(SynProxyMode::Auto));
        assert_eq!(processor.proxy.mode(), SynProxyMode::Auto);
    }

    /// A mode set from the CLI stays until the configured mode changes.
    #[test]
    fn the_cli_wins_until_the_configured_mode_changes() {
        let mut processor = Processor::new();
        let auto = config(SynProxyMode::Auto);
        processor.apply(auto);
        processor.proxy.set_mode(SynProxyMode::Off, "from the CLI");
        processor.apply(auto);
        assert_eq!(processor.proxy.mode(), SynProxyMode::Off);

        // New thresholds leave the mode alone
        processor.apply(with_thresholds(auto));
        assert_eq!(processor.proxy.mode(), SynProxyMode::Off);
        assert_eq!(processor.proxy.flow_table_thresholds().on_percent(), 10);

        // A new mode applies
        processor.apply(with_thresholds(config(SynProxyMode::On)));
        assert_eq!(processor.proxy.mode(), SynProxyMode::On);
    }

    /// The configuration can go back to the defaults.
    #[test]
    fn back_to_the_defaults() {
        let mut processor = Processor::new();
        processor.apply(with_thresholds(config(SynProxyMode::Auto)));
        assert_eq!(processor.proxy.mode(), SynProxyMode::Auto);
        assert_eq!(processor.proxy.flow_table_thresholds().on_percent(), 10);

        processor.apply(SynProxyConfig::default());
        assert_eq!(processor.proxy.mode(), SynProxyMode::Off);
        assert_eq!(
            processor.proxy.flow_table_thresholds(),
            FlowTableThresholds::DEFAULT
        );
    }
}
