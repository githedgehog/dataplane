// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Flow export settings from `gateway.alpha.githedgehog.com/flow-export`
//!
//! The annotation is versioned JSON or YAML on the gateway.  It has a map of named `exporters`
//! and an ordered list of `samplers`.  Each exporter has one key that names its protocol.  See
//! `docs/flow-export.md` for the schema.  Some parts of the schema are not implemented yet
//! (egress samplers, `srcVpc` and `nat`, and outer headers).  We reject these with an error
//! that says they are unsupported.  We do not silently ignore them because then implementing
//! them later would change what an annotation we already accepted does.
//!
//! ```yaml
//! version: 0
//! exporters:
//!   noc:
//!     sflow: { collectors: [{ address: 172.30.1.10 }] }
//! samplers:
//!   - direction: ingress
//!     from: internet
//!     sampling: [{ uniform: { rate: 1000 } }]
//!     annotate: [dstVpc]
//!     exporters: [noc]
//! ```

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;

use k8s_intf::gateway_agent_crd::GatewayAgentSpec;
use serde::Deserialize;

use super::annotations::parse_versioned;
use crate::converters::k8s::FromK8sConversionError;
use crate::converters::strings::parse_address_v4;
use crate::external::flowexport::{
    Attribute, Direction, Exporter, FlowExport, PacketRecord, Sampler, SflowExporter, Strategy,
};

/// The gateway annotation that holds the flow export settings
pub const FLOW_EXPORT: &str = "gateway.alpha.githedgehog.com/flow-export";

/// Convert the gateway's flow export annotation to [`FlowExport`].  We return empty settings if
/// the annotation is missing.
///
/// # Errors
///
/// Returns an error if the annotation has an unknown version or field, has an invalid value, or
/// uses a feature we have not implemented yet.
pub fn flow_export(spec: &GatewayAgentSpec) -> Result<FlowExport, FromK8sConversionError> {
    let annotations = spec.gateway.as_ref().and_then(|g| g.annotations.as_ref());
    let Some(value) = annotations.and_then(|a| a.get(FLOW_EXPORT)) else {
        return Ok(FlowExport::default());
    };
    let protocol_ip = spec.gateway.as_ref().and_then(|g| g.protocol_ip.as_deref());
    parse_versioned::<Settings>(value)
        .map_err(|detail| FromK8sConversionError::InvalidData(format!("{FLOW_EXPORT}: {detail}")))?
        .convert(protocol_ip)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    #[serde(rename = "version")]
    _version: u32,
    exporters: BTreeMap<String, ExporterSpec>,
    samplers: Vec<SamplerSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExporterSpec {
    sflow: SflowSpec,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SflowSpec {
    agent: Option<AgentSpec>,
    collectors: Vec<CollectorSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AgentSpec {
    address: Option<String>,
    sub_agent_id: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectorSpec {
    address: String,
    port: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SamplerSpec {
    direction: DirectionSpec,
    from: Option<String>,
    to: Option<String>,
    sampling: Vec<StrategySpec>,
    record: Option<RecordSpec>,
    #[serde(default)]
    annotate: Vec<AttributeSpec>,
    #[serde(default)]
    exporters: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum DirectionSpec {
    Ingress,
    Egress,
}

// We write the one-key unions (`{ uniform: ... }`, `{ packet: ... }`) as structs of optional
// fields instead of enums.  YAML deserializers read enum variants from tags (`!uniform`) and not
// from one-key maps.  We want JSON and YAML to read the same way.

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrategySpec {
    uniform: Option<UniformSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UniformSpec {
    rate: NonZeroU32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordSpec {
    packet: Option<PacketSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PacketSpec {
    header_bytes: Option<u16>,
    header: Option<HeaderSpec>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum HeaderSpec {
    Inner,
    Outer,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum AttributeSpec {
    DstVpc,
    SrcVpc,
    Nat,
}

fn not_yet(what: &str) -> FromK8sConversionError {
    FromK8sConversionError::NotAllowed(format!("{FLOW_EXPORT}: {what} is not implemented yet"))
}

impl Settings {
    fn convert(self, protocol_ip: Option<&str>) -> Result<FlowExport, FromK8sConversionError> {
        let invalid = |detail: String| {
            FromK8sConversionError::InvalidData(format!("{FLOW_EXPORT}: {detail}"))
        };
        let mut exporters = BTreeMap::new();
        for (name, ExporterSpec { sflow }) in self.exporters {
            let invalid = |detail: String| invalid(format!("exporter {name:?}: {detail}"));
            let agent = sflow.agent.unwrap_or(AgentSpec {
                address: None,
                sub_agent_id: None,
            });
            let address = match agent.address {
                Some(address) => address
                    .parse::<IpAddr>()
                    .map_err(|e| invalid(format!("agent address {address:?}: {e}")))?,
                // Default to the protocol IP since that also identifies the gateway in BGP
                None => protocol_ip
                    .ok_or_else(|| invalid("no agent address, and no protocol IP".into()))
                    .and_then(|ip| {
                        parse_address_v4(ip)
                            .map(IpAddr::V4)
                            .map_err(|e| invalid(format!("protocol IP {ip:?}: {e}")))
                    })?,
            };
            let collectors = sflow
                .collectors
                .into_iter()
                .map(|c| {
                    let ip = c
                        .address
                        .parse::<IpAddr>()
                        .map_err(|e| invalid(format!("collector address {:?}: {e}", c.address)))?;
                    Ok(SocketAddr::new(
                        ip,
                        c.port.unwrap_or(SflowExporter::DEFAULT_PORT),
                    ))
                })
                .collect::<Result<_, FromK8sConversionError>>()?;
            let exporter = Exporter::Sflow(SflowExporter {
                agent: address,
                sub_agent_id: agent.sub_agent_id.unwrap_or(0),
                collectors,
            });
            exporters.insert(name, exporter);
        }
        let samplers = self
            .samplers
            .into_iter()
            .map(SamplerSpec::convert)
            .collect::<Result<_, _>>()?;
        Ok(FlowExport {
            exporters,
            samplers,
        })
    }
}

fn needs_one(what: &str) -> FromK8sConversionError {
    FromK8sConversionError::InvalidData(format!("{FLOW_EXPORT}: {what}"))
}

impl SamplerSpec {
    fn convert(self) -> Result<Sampler, FromK8sConversionError> {
        let direction = match self.direction {
            DirectionSpec::Ingress => Direction::Ingress,
            DirectionSpec::Egress => return Err(not_yet("an egress sampler")),
        };
        let record = match self.record {
            None => PacketRecord::default(),
            Some(RecordSpec { packet: None }) => {
                return Err(needs_one("a record needs a kind: packet"));
            }
            Some(RecordSpec {
                packet: Some(packet),
            }) => {
                if matches!(packet.header, Some(HeaderSpec::Outer)) {
                    return Err(not_yet("the outer header"));
                }
                PacketRecord {
                    header_bytes: packet
                        .header_bytes
                        .unwrap_or(PacketRecord::DEFAULT_HEADER_BYTES),
                }
            }
        };
        let annotate = self
            .annotate
            .into_iter()
            .map(|attribute| match attribute {
                AttributeSpec::DstVpc => Ok(Attribute::DstVpc),
                AttributeSpec::SrcVpc => Err(not_yet("the srcVpc attribute")),
                AttributeSpec::Nat => Err(not_yet("the nat attribute")),
            })
            .collect::<Result<_, _>>()?;
        Ok(Sampler {
            direction,
            from: self.from,
            to: self.to,
            sampling: self
                .sampling
                .into_iter()
                .map(|strategy| match strategy.uniform {
                    Some(uniform) => Ok(Strategy::Uniform(uniform.rate)),
                    None => Err(needs_one("a sampling strategy needs a kind: uniform")),
                })
                .collect::<Result<_, _>>()?,
            record,
            annotate,
            exporters: self.exporters,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;
    use crate::ConfigError;
    use crate::external::overlay::vpc::{Vpc, VpcTable};

    fn spec(value: &str) -> GatewayAgentSpec {
        serde_json::from_value(json!({
            "gateway": { "protocolIP": "10.0.0.1/32", "annotations": { FLOW_EXPORT: value } }
        }))
        .unwrap()
    }

    fn converted(value: &str) -> Result<FlowExport, FromK8sConversionError> {
        flow_export(&spec(value))
    }

    fn vpcs() -> crate::external::overlay::vpc::ValidatedVpcTable {
        let mut vpcs = VpcTable::new();
        for (name, id, vni) in [
            ("internet", "AAAAA", 3000),
            ("prod", "BBBBB", 3001),
            ("backup", "CCCCC", 3002),
            ("storage", "DDDDD", 3003),
        ] {
            vpcs.add(Vpc::new(name, id, vni).unwrap()).unwrap();
        }
        vpcs.validate().unwrap()
    }

    /// The examples in `docs/flow-export.md` that v0 accepts.  These must stay valid.
    const DOC_EXAMPLES: [&str; 3] = [
        r#"{
          "version": 0,
          "exporters": {
            "noc": { "sflow": { "collectors": [{ "address": "172.30.1.10" }] } }
          },
          "samplers": [
            {
              "direction": "ingress",
              "from": "internet",
              "sampling": [{ "uniform": { "rate": 1000 } }],
              "annotate": ["dstVpc"],
              "exporters": ["noc"]
            }
          ]
        }"#,
        r#"{
          "version": 0,
          "exporters": {
            "noc": { "sflow": { "collectors": [{ "address": "172.30.1.10" }] } }
          },
          "samplers": [
            {
              "direction": "ingress", "from": "internet", "to": "prod",
              "sampling": [{ "uniform": { "rate": 100 } }],
              "annotate": ["dstVpc"], "exporters": ["noc"]
            },
            {
              "direction": "ingress", "from": "internet",
              "sampling": [{ "uniform": { "rate": 2000 } }],
              "annotate": ["dstVpc"], "exporters": ["noc"]
            }
          ]
        }"#,
        r#"{
          "version": 0,
          "exporters": {
            "noc":      { "sflow": { "collectors": [{ "address": "172.30.1.10" }] } },
            "security": { "sflow": { "collectors": [{ "address": "172.30.2.20", "port": 6344 }] } }
          },
          "samplers": [
            { "direction": "ingress", "from": "backup", "to": "storage", "sampling": [] },
            {
              "direction": "ingress",
              "sampling": [{ "uniform": { "rate": 1000 } }],
              "annotate": ["dstVpc"], "exporters": ["noc", "security"]
            }
          ]
        }"#,
    ];

    #[test]
    fn the_doc_examples_convert_and_validate() {
        for example in DOC_EXAMPLES {
            let export = converted(example).unwrap();
            export.validate(&vpcs()).unwrap();
        }
    }

    /// Check the defaults.  The agent address is the protocol IP, the collector port is 6343, and
    /// the header is 128 bytes.
    #[test]
    fn defaults_are_filled_in() {
        let export = converted(DOC_EXAMPLES[0]).unwrap();
        let Exporter::Sflow(sflow) = &export.exporters["noc"];
        assert_eq!(sflow.agent, "10.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(sflow.sub_agent_id, 0);
        assert_eq!(
            sflow.collectors,
            vec!["172.30.1.10:6343".parse::<SocketAddr>().unwrap()]
        );
        let sampler = &export.samplers[0];
        assert_eq!(sampler.record.header_bytes, 128);
        assert_eq!(
            sampler.sampling,
            vec![Strategy::Uniform(NonZeroU32::new(1000).unwrap())]
        );
        assert_eq!(sampler.from.as_deref(), Some("internet"));
        assert_eq!(sampler.to, None);
    }

    /// Check that we accept the same settings in YAML with comments
    #[test]
    fn yaml_is_accepted() {
        let yaml = "\
version: 0
exporters:
  noc:
    sflow:
      agent: { address: 192.168.0.1, subAgentId: 7 }
      collectors: [{ address: 172.30.1.10 }]
samplers:
  # Arriving from the internet: label with where it goes.
  - direction: ingress
    from: internet
    sampling: [{ uniform: { rate: 1000 } }]
    record: { packet: { headerBytes: 96, header: inner } }
    annotate: [dstVpc]
    exporters: [noc]
";
        let export = converted(yaml).unwrap();
        let Exporter::Sflow(sflow) = &export.exporters["noc"];
        assert_eq!(sflow.agent, "192.168.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(sflow.sub_agent_id, 7);
        assert_eq!(export.samplers[0].record.header_bytes, 96);
        let reference = converted(DOC_EXAMPLES[0]).unwrap();
        assert_eq!(export.samplers[0].sampling, reference.samplers[0].sampling);
        assert_eq!(export.samplers[0].annotate, reference.samplers[0].annotate);
    }

    /// Check that the YAML quick start in `docs/flow-export.md` matches its first JSON example
    #[test]
    fn the_quick_start_is_the_first_example() {
        let quick_start = "\
version: 0
exporters:
  noc:
    sflow:
      # The agent address defaults to the gateway's protocolIP, the port to 6343.
      collectors:
        - address: 172.30.1.10
samplers:
  # First match wins: put specific samplers before general ones.
  - direction: ingress     # as received, before NAT
    from: internet
    sampling:
      - uniform: { rate: 1000 }
    annotate: [dstVpc]
    exporters: [noc]
";
        assert_eq!(
            converted(quick_start).unwrap(),
            converted(DOC_EXAMPLES[0]).unwrap()
        );
    }

    /// Check that we return empty settings if there is no annotation
    #[test]
    fn absent_is_empty() {
        let bare: GatewayAgentSpec = serde_json::from_value(json!({})).unwrap();
        assert!(flow_export(&bare).unwrap().is_empty());
    }

    /// Check that we reject parts of the design we have not built yet.  Also check that we reject
    /// anything else the schema does not allow.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "serde_json locates parse errors with memchr, whose aligned word reads miri's symbolic alignment check refuses"
    )]
    fn unsupported_and_invalid_settings_are_refused() {
        let with_sampler = |sampler: &str| {
            format!(
                r#"{{ "version": 0,
                     "exporters": {{ "noc": {{ "sflow": {{ "collectors": [{{ "address": "1.1.1.1" }}] }} }} }},
                     "samplers": [{sampler}] }}"#
            )
        };
        let not_yet = |sampler: &str| {
            matches!(
                converted(&with_sampler(sampler)),
                Err(FromK8sConversionError::NotAllowed(m)) if m.contains("not implemented yet")
            )
        };
        assert!(not_yet(r#"{ "direction": "egress", "sampling": [] }"#));
        assert!(not_yet(
            r#"{ "direction": "ingress", "sampling": [], "annotate": ["srcVpc"] }"#
        ));
        assert!(not_yet(
            r#"{ "direction": "ingress", "sampling": [], "annotate": ["nat"] }"#
        ));
        assert!(not_yet(
            r#"{ "direction": "ingress", "sampling": [], "record": { "packet": { "header": "outer" } } }"#
        ));
        let invalid = |value: &str| {
            matches!(
                converted(value),
                Err(FromK8sConversionError::InvalidData(_))
            )
        };
        for sampler in [
            r#"{ "direction": "sideways", "sampling": [] }"#,
            r#"{ "direction": "ingress", "sampling": [{ "uniform": { "rate": 0 } }] }"#,
            r#"{ "direction": "ingress", "sampling": [{ "newFlow": {} }] }"#,
            r#"{ "direction": "ingress", "sampling": [], "record": { "flow": {} } }"#,
            r#"{ "direction": "ingress", "sampling": [], "record": {} }"#,
            r#"{ "direction": "ingress", "sampling": [{}] }"#,
            r#"{ "direction": "ingress", "sampling": [], "annotate": ["peering"] }"#,
            r#"{ "direction": "ingress", "sampling": [], "typo": 1 }"#,
            r#"{ "direction": "ingress" }"#,
        ] {
            assert!(invalid(&with_sampler(sampler)), "{sampler}");
        }
        for exporters in [
            r#"{ "noc": { "ipfix": {} } }"#,
            r#"{ "noc": { "sflow": { "collectors": [{ "address": "not an address" }] } } }"#,
            r#"{ "noc": { "sflow": { "collectors": [], "agent": { "address": "nope" } } } }"#,
            r#"{ "noc": { "sflow": { "collectors": [{ "address": "1.1.1.1", "port": 70000 }] } } }"#,
        ] {
            let value = format!(r#"{{ "version": 0, "exporters": {exporters}, "samplers": [] }}"#);
            assert!(invalid(&value), "{exporters}");
        }
        assert!(invalid(
            r#"{ "version": 1, "exporters": {}, "samplers": [] }"#
        ));
    }

    /// Check that an exporter needs an explicit agent address if the gateway has no protocol IP
    #[test]
    fn the_agent_needs_an_address() {
        let value = r#"{ "version": 0,
            "exporters": { "noc": { "sflow": { "collectors": [{ "address": "1.1.1.1" }] } } },
            "samplers": [] }"#;
        let bare: GatewayAgentSpec = serde_json::from_value(json!({
            "gateway": { "annotations": { FLOW_EXPORT: value } }
        }))
        .unwrap();
        assert!(flow_export(&bare).is_err());
    }

    /// Check that validation of the converted settings uses the VPCs in the gateway's config
    #[test]
    fn validation_rejects_unknown_vpcs() {
        let export = converted(&DOC_EXAMPLES[0].replace("internet", "staging")).unwrap();
        assert!(matches!(
            export.validate(&vpcs()),
            Err(ConfigError::InvalidFlowExport(_))
        ));
    }
}
