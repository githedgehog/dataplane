// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Where each alpha gateway annotation goes and how we parse its value
//!
//! Annotations in the [`ALPHA_PREFIX`] namespace configure experimental features. Each one goes
//! either on the gateway or on peerings; a misplaced or unknown one is a mistake, refused here
//! rather than ignored.  Each feature module reads only its own annotations.  They all use
//! `parse_versioned` so that they accept the same formats.

use k8s_intf::gateway_agent_crd::GatewayAgentSpec;
use serde::Deserialize;
use serde::de::{DeserializeOwned, IgnoredAny};

use super::flowexport::FLOW_EXPORT;
use super::ingress::INGRESS_POLICY;
use super::offload::ATTEMPT_OFFLOADS;
use super::ratelimit::RATE_LIMITS;
use super::synproxy::SYN_PROXY;
use crate::converters::k8s::FromK8sConversionError;

/// The namespace reserved for alpha gateway annotations.
pub const ALPHA_PREFIX: &str = "gateway.alpha.githedgehog.com/";

/// The alpha annotations that go on the gateway.
const ON_THE_GATEWAY: &[&str] = &[ATTEMPT_OFFLOADS, FLOW_EXPORT, INGRESS_POLICY, SYN_PROXY];
/// The alpha annotations that go on peerings.
const ON_PEERINGS: &[&str] = &[RATE_LIMITS];

/// Check that each alpha annotation is known and in its place.
///
/// # Errors
///
/// Rejects unknown alpha annotations, and known ones in the wrong place.
pub fn check_alpha_annotations(spec: &GatewayAgentSpec) -> Result<(), FromK8sConversionError> {
    let gateway = spec.gateway.as_ref().and_then(|g| g.annotations.as_ref());
    for key in gateway.into_iter().flatten().map(|(key, _)| key) {
        check(key, "the gateway", ON_THE_GATEWAY, ON_PEERINGS, "a peering")?;
    }
    for (peering, config) in spec.peerings.iter().flatten() {
        let place = format!("peering {peering}");
        for key in config.annotations.iter().flatten().map(|(key, _)| key) {
            check(key, &place, ON_PEERINGS, ON_THE_GATEWAY, "the gateway")?;
        }
    }
    Ok(())
}

// Accepts the keys outside the alpha namespace and the ones that go here. A key that goes in
// the other place gets a message saying where it belongs.
fn check(
    key: &str,
    here: &str,
    keys_here: &[&str],
    keys_elsewhere: &[&str],
    elsewhere: &str,
) -> Result<(), FromK8sConversionError> {
    if !key.starts_with(ALPHA_PREFIX) || keys_here.contains(&key) {
        return Ok(());
    }
    let message = if keys_elsewhere.contains(&key) {
        format!("{key} goes on {elsewhere}, not on {here}")
    } else {
        format!("unknown alpha gateway annotation {key} on {here}")
    };
    Err(FromK8sConversionError::NotAllowed(message))
}

/// Parse the value of an alpha annotation.  The value is a JSON or YAML document with a
/// `version` of `0`.
///
/// We accept YAML so that users can put comments in their policies.  JSON is a subset of YAML
/// except for a few corner cases.  We try JSON first so that any value that is valid JSON reads
/// exactly as it did before we added YAML.  For example, YAML would read the number `8e6` as the
/// float `8000000.0`.
///
/// # Errors
///
/// Returns an error with the details of what is wrong.  The caller adds the annotation's name.
pub(super) fn parse_versioned<T: DeserializeOwned>(value: &str) -> Result<T, String> {
    #[derive(Deserialize)]
    struct Versioned {
        version: u32,
    }
    let Versioned { version } =
        document(value).map_err(|e| format!("not a versioned document: {e}"))?;
    if version != 0 {
        return Err(format!("unknown version {version}"));
    }
    document(value).map_err(|e| format!("version 0: {e}"))
}

// Parse `value` as JSON if it is valid JSON, even if it does not fit `T`.  Otherwise parse it as
// YAML.
fn document<T: DeserializeOwned>(value: &str) -> Result<T, String> {
    let mismatch = match serde_json::from_str(value) {
        Ok(document) => return Ok(document),
        Err(e) => e,
    };
    // The parser stops at the first value that does not fit `T`, so it may not have seen all of
    // `value`.  Check the syntax of the whole value on its own.
    let Err(json) = serde_json::from_str::<IgnoredAny>(value) else {
        return Err(mismatch.to_string());
    };
    serde_yaml_ng::from_str(value).map_err(|yaml| {
        // Only report the JSON error if the user looks like they were writing JSON
        if value.trim_start().starts_with(['{', '[']) {
            format!("invalid JSON ({json}), or invalid YAML ({yaml})")
        } else {
            format!("invalid YAML: {yaml}")
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::{Value, json};

    use super::*;

    fn on_the_gateway(annotations: &Value) -> GatewayAgentSpec {
        serde_json::from_value(json!({ "gateway": { "annotations": annotations } })).unwrap()
    }

    fn on_a_peering(annotations: &Value) -> GatewayAgentSpec {
        serde_json::from_value(json!({ "peerings": { "p": { "annotations": annotations } } }))
            .unwrap()
    }

    fn refused(spec: &GatewayAgentSpec, message: &str) -> bool {
        matches!(
            check_alpha_annotations(spec),
            Err(FromK8sConversionError::NotAllowed(msg)) if msg.contains(message)
        )
    }

    /// Each known annotation is accepted in its place, and refused in the other one.
    #[test]
    fn known_annotations_go_in_their_place() {
        for key in ON_THE_GATEWAY {
            assert!(check_alpha_annotations(&on_the_gateway(&json!({ *key: "x" }))).is_ok());
            assert!(refused(
                &on_a_peering(&json!({ *key: "x" })),
                "goes on the gateway"
            ));
        }
        for key in ON_PEERINGS {
            assert!(check_alpha_annotations(&on_a_peering(&json!({ *key: "x" }))).is_ok());
            assert!(refused(
                &on_the_gateway(&json!({ *key: "x" })),
                "goes on a peering"
            ));
        }
    }

    /// Unknown alpha annotations are refused anywhere; other annotations are left alone.
    #[test]
    fn unknown_alpha_annotations_are_refused() {
        let bare: GatewayAgentSpec = serde_json::from_value(json!({})).unwrap();
        assert!(check_alpha_annotations(&bare).is_ok());
        for spec in [on_the_gateway, on_a_peering] {
            let typo = json!({ "gateway.alpha.githedgehog.com/rate-limit": "{}" });
            assert!(refused(&spec(&typo), "unknown alpha gateway annotation"));
            let other = json!({ "gateway.githedgehog.com/other": "not json" });
            assert!(check_alpha_annotations(&spec(&other)).is_ok());
        }
    }

    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Doc {
        version: u32,
        mode: Option<String>,
        rate: Option<serde_json::Number>,
    }

    fn parsed(value: &str) -> Result<Doc, String> {
        parse_versioned(value)
    }

    /// Check that the same document reads the same in JSON and in YAML with comments
    #[test]
    fn json_and_yaml_are_both_accepted() {
        let expected = Doc {
            version: 0,
            mode: Some("on".into()),
            rate: Some(1000.into()),
        };
        assert_eq!(
            parsed(r#"{ "version": 0, "mode": "on", "rate": 1000 }"#).unwrap(),
            expected
        );
        assert_eq!(
            parsed("{\n\t\"version\": 0,\n\t\"mode\": \"on\",\n\t\"rate\": 1000\n}").unwrap(),
            expected
        );
        // YAML 1.2 reads `on` as a string and not as a boolean
        assert_eq!(
            parsed("# The usual settings.\nversion: 0\nmode: on # quoted or not\nrate: 1000\n")
                .unwrap(),
            expected
        );
    }

    /// Check that we read a JSON value as JSON.  YAML would read `8e6` as a float.
    #[test]
    fn json_is_read_as_json() {
        let value = r#"{ "version": 0, "rate": 8e6 }"#;
        let json: Doc = serde_json::from_str(value).unwrap();
        let yaml: Doc = serde_yaml_ng::from_str(value).unwrap();
        assert_ne!(json, yaml);
        assert_eq!(parsed(value).unwrap(), json);
    }

    /// Check that we read a value as YAML if it only starts out like JSON.  Here JSON would stop at a
    /// value of the wrong type before it reaches the syntax error.
    #[test]
    fn yaml_that_starts_like_json_is_read_as_yaml() {
        let quoted = parsed("\"version\": 0\n\"mode\": \"on\"\n").unwrap();
        assert_eq!(quoted.mode.as_deref(), Some("on"));
        let flow = parsed("{\"version\": 0, \"mode\": 123abc}").unwrap();
        assert_eq!(flow.mode.as_deref(), Some("123abc"));
        // This one is valid JSON, so we report what JSON says about it
        let error = parsed(r#"{ "version": 0, "mode": 123 }"#).unwrap_err();
        assert!(error.contains("invalid type"), "{error}");
        assert!(!error.contains("YAML"), "{error}");
    }

    /// Check that we reject bad versions, unknown fields, duplicate fields, and syntax errors in
    /// both formats.  The error should come from the format the user wrote in.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "serde_json locates parse errors with memchr, whose aligned word reads miri's symbolic alignment check refuses"
    )]
    fn invalid_documents_are_refused() {
        let refused = |value: &str, message: &str| {
            let error = parsed(value).unwrap_err();
            assert!(error.contains(message), "{value:?}: {error}");
        };
        refused(r#"{ "version": 1 }"#, "unknown version 1");
        refused("version: 1", "unknown version 1");
        refused(r#"{ "mode": "on" }"#, "not a versioned document");
        refused("mode: on", "not a versioned document");
        refused(r#"{ "version": 0, "typo": 1 }"#, "unknown field `typo`");
        refused("version: 0\ntypo: 1", "unknown field `typo`");
        refused("version: 0\nmode: on\nmode: off", "duplicate");
        refused(r#"{ "version": 0, "#, "invalid JSON");
        refused("version: 0\nmode: [", "invalid YAML");
    }
}
