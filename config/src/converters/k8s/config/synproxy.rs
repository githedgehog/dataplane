// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The SYN proxy settings, from `gateway.alpha.githedgehog.com/syn-proxy`.
//!
//! Versioned JSON on the gateway. All fields but `version` are optional; a missing one asks for
//! the default. `mode` is `"off"`, `"on"` or `"auto"`. In `flowTable`, `onPercent` and
//! `offPercent` go together, and `minActive` is a duration.
//!
//! ```json
//! {
//!   "version": 0,
//!   "mode": "auto",
//!   "flowTable": { "onPercent": 10, "offPercent": 5, "minActive": "10s" }
//! }
//! ```

use k8s_intf::gateway_agent_crd::GatewayAgentSpec;
use serde::Deserialize;

use super::units;
use crate::converters::k8s::FromK8sConversionError;
use crate::external::synproxy::{FlowTableThresholds, SynProxyConfig, SynProxyMode};

/// The gateway annotation carrying its SYN proxy settings.
pub const SYN_PROXY: &str = "gateway.alpha.githedgehog.com/syn-proxy";

/// The gateway's SYN proxy settings: all defaults without the annotation.
///
/// # Errors
///
/// Rejects unknown versions and fields, and invalid settings.
pub fn syn_proxy(spec: &GatewayAgentSpec) -> Result<SynProxyConfig, FromK8sConversionError> {
    let annotations = spec.gateway.as_ref().and_then(|g| g.annotations.as_ref());
    let Some(value) = annotations.and_then(|a| a.get(SYN_PROXY)) else {
        return Ok(SynProxyConfig::default());
    };
    parse(value)
        .and_then(|settings| settings.convert())
        .map_err(|detail| FromK8sConversionError::InvalidData(format!("{SYN_PROXY}: {detail}")))
}

fn parse(value: &str) -> Result<Settings, String> {
    #[derive(Deserialize)]
    struct Versioned {
        version: u32,
    }
    let Versioned { version } =
        serde_json::from_str(value).map_err(|e| format!("not versioned JSON: {e}"))?;
    if version != 0 {
        return Err(format!("unknown version {version}"));
    }
    serde_json::from_str(value).map_err(|e| format!("version 0: {e}"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Settings {
    #[serde(rename = "version")]
    _version: u32,
    mode: Option<ModeSpec>,
    flow_table: Option<FlowTableSpec>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum ModeSpec {
    Off,
    On,
    Auto,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct FlowTableSpec {
    on_percent: u8,
    off_percent: u8,
    min_active: Option<String>,
}

impl Settings {
    fn convert(&self) -> Result<SynProxyConfig, String> {
        let mode = match self.mode {
            None => SynProxyMode::default(),
            Some(ModeSpec::Off) => SynProxyMode::Off,
            Some(ModeSpec::On) => SynProxyMode::On,
            Some(ModeSpec::Auto) => SynProxyMode::Auto,
        };
        let flow_table = self
            .flow_table
            .as_ref()
            .map(FlowTableSpec::convert)
            .transpose()?
            .unwrap_or_default();
        Ok(SynProxyConfig { mode, flow_table })
    }
}

impl FlowTableSpec {
    fn convert(&self) -> Result<FlowTableThresholds, String> {
        let min_active = self
            .min_active
            .as_deref()
            .map(|min| units::duration(min).map_err(|e| format!("minActive: {e}")))
            .transpose()?
            .unwrap_or(FlowTableThresholds::DEFAULT.min_active());
        FlowTableThresholds::new(self.on_percent, self.off_percent, min_active)
            .map_err(|e| format!("flowTable: {e}"))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::Duration;

    use serde_json::{Value, json};

    use super::*;

    fn spec(annotations: &Value) -> GatewayAgentSpec {
        serde_json::from_value(json!({ "gateway": { "annotations": annotations } })).unwrap()
    }

    fn settings(value: &Value) -> Result<SynProxyConfig, FromK8sConversionError> {
        syn_proxy(&spec(&json!({ SYN_PROXY: value.to_string() })))
    }

    /// Without the annotation, or with no field set, everything is left to the defaults.
    #[test]
    fn defaults() {
        let bare: GatewayAgentSpec = serde_json::from_value(json!({})).unwrap();
        assert_eq!(syn_proxy(&bare).unwrap(), SynProxyConfig::default());
        assert_eq!(
            syn_proxy(&spec(&json!({}))).unwrap(),
            SynProxyConfig::default()
        );
        assert_eq!(
            settings(&json!({ "version": 0 })).unwrap(),
            SynProxyConfig::default()
        );
        // Spelling the defaults out is the same as leaving them out
        assert_eq!(
            settings(&json!({
                "version": 0,
                "mode": "off",
                "flowTable": { "onPercent": 80, "offPercent": 70, "minActive": "1m" }
            }))
            .unwrap(),
            SynProxyConfig::default()
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "serde_json locates parse errors with memchr, whose aligned word reads miri's symbolic alignment check refuses"
    )]
    fn modes() {
        for (text, mode) in [
            ("off", SynProxyMode::Off),
            ("on", SynProxyMode::On),
            ("auto", SynProxyMode::Auto),
        ] {
            let config = settings(&json!({ "version": 0, "mode": text })).unwrap();
            assert_eq!(config.mode, mode);
            assert_eq!(config.flow_table, FlowTableThresholds::DEFAULT);
        }
        assert!(settings(&json!({ "version": 0, "mode": "Auto" })).is_err());
        assert!(settings(&json!({ "version": 0, "mode": "always" })).is_err());
    }

    #[test]
    fn flow_table_thresholds() {
        let config = settings(&json!({
            "version": 0,
            "flowTable": { "onPercent": 10, "offPercent": 5, "minActive": "1m30s" }
        }))
        .unwrap();
        assert_eq!(config.mode, SynProxyMode::Off);
        assert_eq!(
            config.flow_table,
            FlowTableThresholds::new(10, 5, Duration::from_secs(90)).unwrap()
        );
        // The default minimum time on
        let config = settings(&json!({
            "version": 0,
            "flowTable": { "onPercent": 100, "offPercent": 99 }
        }))
        .unwrap();
        assert_eq!(
            config.flow_table,
            FlowTableThresholds::new(100, 99, FlowTableThresholds::DEFAULT.min_active()).unwrap()
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "serde_json locates parse errors with memchr, whose aligned word reads miri's symbolic alignment check refuses"
    )]
    fn invalid_flow_table_thresholds() {
        let thresholds = |flow_table: Value| {
            settings(&json!({ "version": 0, "flowTable": flow_table })).is_err()
        };
        // The two percentages go together
        assert!(thresholds(json!({ "onPercent": 10 })));
        assert!(thresholds(json!({ "offPercent": 5 })));
        // Out of range, or the wrong way round
        assert!(thresholds(json!({ "onPercent": 0, "offPercent": 0 })));
        assert!(thresholds(json!({ "onPercent": 101, "offPercent": 70 })));
        assert!(thresholds(json!({ "onPercent": 300, "offPercent": 70 })));
        assert!(thresholds(json!({ "onPercent": 80, "offPercent": 80 })));
        assert!(thresholds(json!({ "onPercent": 70, "offPercent": 80 })));
        assert!(thresholds(json!({ "onPercent": 80, "offPercent": 0 })));
        assert!(thresholds(json!({ "onPercent": -1, "offPercent": 0 })));
        // Durations
        let min_active =
            |min: &str| thresholds(json!({ "onPercent": 80, "offPercent": 70, "minActive": min }));
        assert!(min_active(""));
        assert!(min_active("0s"));
        assert!(min_active("60"));
        assert!(min_active("2y"));
        assert!(min_active("9000h"));
        assert!(!min_active("8760h"));
        assert!(!min_active("500ms"));
        // Unknown fields
        assert!(thresholds(
            json!({ "onPercent": 80, "offPercent": 70, "other": 1 })
        ));
    }

    #[test]
    fn invalid_annotations() {
        assert!(settings(&json!({ "mode": "auto" })).is_err());
        assert!(settings(&json!({ "version": 1, "mode": "auto" })).is_err());
        assert!(settings(&json!({ "version": 0, "modes": "auto" })).is_err());
        assert!(syn_proxy(&spec(&json!({ SYN_PROXY: "auto" }))).is_err());
    }
}
