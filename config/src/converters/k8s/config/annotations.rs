// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Where each alpha gateway annotation goes.
//!
//! Annotations in the [`ALPHA_PREFIX`] namespace configure experimental features. Each one goes
//! either on the gateway or on peerings; a misplaced or unknown one is a mistake, refused here
//! rather than ignored. The modules of the features only read their own annotations.

use k8s_intf::gateway_agent_crd::GatewayAgentSpec;

use super::ingress::INGRESS_POLICY;
use super::offload::ATTEMPT_OFFLOADS;
use super::ratelimit::RATE_LIMITS;
use super::synproxy::SYN_PROXY;
use crate::converters::k8s::FromK8sConversionError;

/// The namespace reserved for alpha gateway annotations.
pub const ALPHA_PREFIX: &str = "gateway.alpha.githedgehog.com/";

/// The alpha annotations that go on the gateway.
const ON_THE_GATEWAY: &[&str] = &[ATTEMPT_OFFLOADS, INGRESS_POLICY, SYN_PROXY];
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
}
