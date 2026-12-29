// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Flow export settings.  These say which packets the gateway samples, what we report about
//! each sample, and where we send the samples.
//!
//! The samplers are an ordered list and the first match wins.  Each packet therefore gets at
//! most one sampler and so at most one sampling rate.  Collectors need that rate to scale the
//! samples back up into traffic volumes.  The settings name VPCs and [`FlowExport::validate`]
//! resolves the names to VNIs.  See `docs/flow-export.md` for the full design.  This model only
//! holds the parts we have implemented.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::ops::RangeInclusive;

use net::vxlan::Vni;

use super::overlay::vpc::{ValidatedVpc, ValidatedVpcTable};
use crate::ConfigError;

/// The point in the pipeline where a sampler captures packets
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Packets as we receive them from the source VPC, after decapsulation and before NAT
    Ingress,
}

/// How a sampler picks packets
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    /// Pick one packet in `rate` at random
    Uniform(NonZeroU32),
}

/// Extra information we add to each sample besides the packet header
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Attribute {
    /// The VPC the packet goes to when it leaves the gateway
    DstVpc,
}

/// The packet record in a sample.  This is the first bytes of the decapsulated packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketRecord {
    /// The number of bytes of the packet we copy into the sample
    pub header_bytes: u16,
}

impl PacketRecord {
    /// The usual sFlow header size
    pub const DEFAULT_HEADER_BYTES: u16 = 128;
    /// The allowed header sizes.  The minimum leaves room for the Ethernet, IP, and transport
    /// headers.  The maximum is the most that collectors expect.
    pub const HEADER_BYTES: RangeInclusive<u16> = 64..=256;
}

impl Default for PacketRecord {
    fn default() -> Self {
        Self {
            header_bytes: Self::DEFAULT_HEADER_BYTES,
        }
    }
}

/// One entry in the ordered list of samplers
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sampler {
    pub direction: Direction,
    /// The name of the source VPC.  `None` matches every VPC.
    pub from: Option<String>,
    /// The name of the destination VPC.  `None` matches every VPC.
    pub to: Option<String>,
    /// At most one strategy.  With no strategy the sampler samples nothing.  Since the first
    /// match wins, this keeps the matching traffic away from later samplers.
    pub sampling: Vec<Strategy>,
    pub record: PacketRecord,
    pub annotate: BTreeSet<Attribute>,
    /// The names of the exporters we send the samples to
    pub exporters: Vec<String>,
}

/// An sFlow version 5 agent that sends samples to collectors
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SflowExporter {
    /// The agent address we put in each datagram
    pub agent: IpAddr,
    pub sub_agent_id: u32,
    pub collectors: Vec<SocketAddr>,
}

impl SflowExporter {
    /// The registered sFlow collector port
    pub const DEFAULT_PORT: u16 = 6343;
}

/// Where we send samples and the protocol we use
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exporter {
    Sflow(SflowExporter),
}

/// The gateway's flow export settings.  These are empty if the gateway has no annotation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowExport {
    pub exporters: BTreeMap<String, Exporter>,
    pub samplers: Vec<Sampler>,
}

impl FlowExport {
    /// Check the exporters and resolve the VPC and exporter names in the samplers
    ///
    /// # Errors
    ///
    /// Returns an error if an exporter has no collectors, if two exporters look like the same agent
    /// to a collector, or if a sampler names an unknown VPC or exporter.  Also returns an error if a sampler has more than one strategy, has a header
    /// size out of range, or samples packets without an exporter to send them to.
    pub fn validate(&self, vpcs: &ValidatedVpcTable) -> Result<ValidatedFlowExport, ConfigError> {
        let invalid = ConfigError::InvalidFlowExport;
        for (name, exporter) in &self.exporters {
            let Exporter::Sflow(sflow) = exporter;
            if name.is_empty() {
                return Err(invalid("an exporter needs a name".into()));
            }
            if sflow.collectors.is_empty() {
                return Err(invalid(format!("exporter {name:?} has no collectors")));
            }
            if let Some(c) = sflow.collectors.iter().find(|c| c.port() == 0) {
                return Err(invalid(format!(
                    "exporter {name:?}: collector {c} has no port"
                )));
            }
            let unique: BTreeSet<_> = sflow.collectors.iter().collect();
            if unique.len() != sflow.collectors.len() {
                return Err(invalid(format!("exporter {name:?} repeats a collector")));
            }
        }
        self.check_agents()?;
        let names: Vec<&String> = self.exporters.keys().collect();
        let mut samplers = Vec::with_capacity(self.samplers.len());
        for (index, sampler) in self.samplers.iter().enumerate() {
            let invalid = |detail: String| invalid(format!("sampler {index}: {detail}"));
            let vni = |name: &Option<String>| {
                name.as_ref()
                    .map(|name| {
                        vpcs.get_vpc(name)
                            .map(ValidatedVpc::vni)
                            .ok_or_else(|| invalid(format!("unknown VPC {name:?}")))
                    })
                    .transpose()
            };
            let rate = match sampler.sampling.as_slice() {
                [] => None,
                [Strategy::Uniform(rate)] => Some(*rate),
                _ => return Err(invalid("at most one sampling strategy".into())),
            };
            if !PacketRecord::HEADER_BYTES.contains(&sampler.record.header_bytes) {
                return Err(invalid(format!(
                    "headerBytes must be from {} to {}, not {}",
                    PacketRecord::HEADER_BYTES.start(),
                    PacketRecord::HEADER_BYTES.end(),
                    sampler.record.header_bytes
                )));
            }
            let mut exporters = Vec::with_capacity(sampler.exporters.len());
            for name in &sampler.exporters {
                let i = names
                    .binary_search(&name)
                    .map_err(|_| invalid(format!("unknown exporter {name:?}")))?;
                if exporters.contains(&i) {
                    return Err(invalid(format!("exporter {name:?} is listed twice")));
                }
                exporters.push(i);
            }
            if rate.is_some() && exporters.is_empty() {
                return Err(invalid("samples need an exporter".into()));
            }
            samplers.push(ValidatedSampler {
                index,
                direction: sampler.direction,
                from: vni(&sampler.from)?,
                to: vni(&sampler.to)?,
                rate,
                record: sampler.record,
                annotate: sampler.annotate.clone(),
                exporters,
            });
        }
        Ok(ValidatedFlowExport {
            exporters: self
                .exporters
                .iter()
                .map(|(name, exporter)| (name.clone(), exporter.clone()))
                .collect(),
            samplers,
        })
    }

    /// Check that no collector gets datagrams from two exporters with the same agent address and
    /// sub-agent ID.  Each exporter numbers its own datagrams, and the collector could not tell the
    /// two sequences apart.
    fn check_agents(&self) -> Result<(), ConfigError> {
        let mut seen = BTreeMap::new();
        for (name, Exporter::Sflow(sflow)) in &self.exporters {
            for collector in &sflow.collectors {
                let agent = (sflow.agent, sflow.sub_agent_id, collector);
                if let Some(other) = seen.insert(agent, name) {
                    return Err(ConfigError::InvalidFlowExport(format!(
                        "exporters {other:?} and {name:?} both send to {collector} as agent {} \
                         sub-agent {}, so give them different sub-agent IDs",
                        sflow.agent, sflow.sub_agent_id
                    )));
                }
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.exporters.is_empty() && self.samplers.is_empty()
    }
}

/// A sampler with resolved VPCs and exporters
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSampler {
    /// The sampler's position in the configured list
    pub index: usize,
    pub direction: Direction,
    pub from: Option<Vni>,
    pub to: Option<Vni>,
    /// We sample one packet in `rate`.  `None` means we sample nothing.
    pub rate: Option<NonZeroU32>,
    pub record: PacketRecord,
    pub annotate: BTreeSet<Attribute>,
    /// Indices into [`ValidatedFlowExport::exporters`].
    pub exporters: Vec<usize>,
}

/// Validated flow export settings.  This holds the named exporters and the samplers in
/// first-match order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidatedFlowExport {
    pub exporters: Vec<(String, Exporter)>,
    pub samplers: Vec<ValidatedSampler>,
}

impl ValidatedFlowExport {
    /// Return true if no sampler ever samples a packet
    #[must_use]
    pub fn is_inert(&self) -> bool {
        self.samplers.iter().all(|s| s.rate.is_none())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::external::overlay::vpc::{Vpc, VpcTable};

    fn vpcs() -> ValidatedVpcTable {
        let mut vpcs = VpcTable::new();
        vpcs.add(Vpc::new("internet", "AAAAA", 3000).unwrap())
            .unwrap();
        vpcs.add(Vpc::new("prod", "BBBBB", 3001).unwrap()).unwrap();
        vpcs.validate().unwrap()
    }

    fn sflow(collectors: &[&str]) -> Exporter {
        Exporter::Sflow(SflowExporter {
            agent: "10.0.0.1".parse().unwrap(),
            sub_agent_id: 0,
            collectors: collectors.iter().map(|c| c.parse().unwrap()).collect(),
        })
    }

    fn sampler(from: Option<&str>, to: Option<&str>, rate: Option<u32>) -> Sampler {
        Sampler {
            direction: Direction::Ingress,
            from: from.map(Into::into),
            to: to.map(Into::into),
            sampling: rate
                .map(|r| Strategy::Uniform(NonZeroU32::new(r).unwrap()))
                .into_iter()
                .collect(),
            record: PacketRecord::default(),
            annotate: [Attribute::DstVpc].into(),
            exporters: vec!["noc".into()],
        }
    }

    fn export(samplers: Vec<Sampler>) -> FlowExport {
        FlowExport {
            exporters: [("noc".to_string(), sflow(&["172.30.1.10:6343"]))].into(),
            samplers,
        }
    }

    /// Check that names resolve to VNIs and exporter indices and that samplers keep their order
    #[test]
    fn names_are_resolved() {
        let validated = export(vec![
            sampler(Some("internet"), Some("prod"), Some(100)),
            sampler(Some("internet"), None, Some(2000)),
            sampler(None, None, None),
        ])
        .validate(&vpcs())
        .unwrap();
        let [first, second, third] = validated.samplers.as_slice() else {
            panic!("three samplers");
        };
        assert_eq!(first.from, Some(Vni::new_checked(3000).unwrap()));
        assert_eq!(first.to, Some(Vni::new_checked(3001).unwrap()));
        assert_eq!(first.rate, NonZeroU32::new(100));
        assert_eq!(first.exporters, vec![0]);
        assert_eq!((second.index, second.to), (1, None));
        assert_eq!((third.from, third.rate), (None, None));
        assert!(!validated.is_inert());
        assert!(FlowExport::default().validate(&vpcs()).unwrap().is_inert());
    }

    /// Check that two exporters can share a collector only if their agent addresses or sub-agent
    /// IDs differ, since the collector tells their datagram sequences apart by those
    #[test]
    fn exporters_that_share_a_collector_are_different_agents() {
        let with = |other: Exporter| {
            let mut export = export(vec![]);
            export.exporters.insert("security".into(), other);
            export.validate(&vpcs())
        };
        let same = with(sflow(&["1.1.1.1:1", "172.30.1.10:6343"]));
        assert!(matches!(same, Err(ConfigError::InvalidFlowExport(_))));
        assert!(with(sflow(&["172.30.1.10:6344"])).is_ok());
        let Exporter::Sflow(mut other_id) = sflow(&["172.30.1.10:6343"]);
        let mut other_address = other_id.clone();
        other_id.sub_agent_id = 1;
        assert!(with(Exporter::Sflow(other_id)).is_ok());
        other_address.agent = "10.0.0.2".parse().unwrap();
        assert!(with(Exporter::Sflow(other_address)).is_ok());
    }

    /// Check that validation catches every bad reference and limit.  We check these here so that
    /// it does not matter who built the settings.
    #[test]
    fn invalid_settings_are_rejected() {
        let mut two_strategies = sampler(None, None, Some(10));
        two_strategies
            .sampling
            .push(Strategy::Uniform(NonZeroU32::MIN));
        let mut small_header = sampler(None, None, Some(10));
        small_header.record.header_bytes = 63;
        let mut large_header = sampler(None, None, Some(10));
        large_header.record.header_bytes = 257;
        let mut nowhere = sampler(None, None, Some(10));
        nowhere.exporters.clear();
        let mut unknown_exporter = sampler(None, None, Some(10));
        unknown_exporter.exporters = vec!["other".into()];
        let mut twice = sampler(None, None, Some(10));
        twice.exporters.push("noc".into());
        let mut no_collectors = export(vec![]);
        no_collectors.exporters = [("noc".into(), sflow(&[]))].into();
        let mut repeated = export(vec![]);
        repeated.exporters = [("noc".into(), sflow(&["1.1.1.1:1", "1.1.1.1:1"]))].into();
        let mut port_zero = export(vec![]);
        port_zero.exporters = [("noc".into(), sflow(&["1.1.1.1:0"]))].into();
        for invalid in [
            export(vec![sampler(Some("staging"), None, Some(10))]),
            export(vec![sampler(None, Some("staging"), Some(10))]),
            export(vec![two_strategies]),
            export(vec![small_header]),
            export(vec![large_header]),
            export(vec![nowhere]),
            export(vec![unknown_exporter]),
            export(vec![twice]),
            no_collectors,
            repeated,
            port_zero,
        ] {
            assert!(
                matches!(
                    invalid.validate(&vpcs()),
                    Err(ConfigError::InvalidFlowExport(_))
                ),
                "{invalid:?}"
            );
        }
        // A sampler that samples nothing does not need an exporter
        let mut exclusion = sampler(Some("internet"), Some("prod"), None);
        exclusion.exporters.clear();
        assert!(export(vec![exclusion]).validate(&vpcs()).is_ok());
    }
}
