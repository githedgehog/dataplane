// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The flow export settings in a form the workers can use.  [`FlowExportWriter`] publishes them
//! to the workers.

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use acl::dpdk::lookup::BatchError;
use acl::table::{Backend, Table, build_table};
use concurrency::slot::Slot;
use concurrency::sync::Arc;
use config::external::flowexport::{Attribute, Exporter, ValidatedFlowExport};
use lookup::Lookup;
use match_action::{Erased, ExactSpec, MaskSpec, MatchKey};
use net::packet::SampleRatio;
use net::vxlan::Vni;

/// Return the `ifIndex` of the gateway's logical interface for the VPC with `vni`.
///
/// VNIs fit in 24 bits.  We add 2^24 so that VPC indices never collide with the indices of
/// physical interfaces.  This also means sFlow must use the expanded encoding for these indices
/// (see the `sflow` crate).
#[must_use]
pub fn if_index(vni: Vni) -> u32 {
    (1 << 24) + vni.as_u32()
}

/// A sampler in the form the workers and the exporter use
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanSampler {
    /// The source VPC this sampler matches, or `None` for any VPC
    pub from: Option<Vni>,
    /// The destination VPC this sampler matches, or `None` for any VPC
    pub to: Option<Vni>,
    /// We sample one packet in `rate`.  If `rate` is `None` we sample nothing.
    pub rate: Option<NonZeroU32>,
    /// The number of bytes of the packet a sample keeps
    pub header_bytes: u16,
    /// Whether samples include the destination VPC
    pub dst_vpc: bool,
    /// Indices into [`Plan::exporters`]
    pub exporters: Box<[usize]>,
}

/// What we match a packet against to find its sampler: the VPC it came from and the VPC it is
/// going to.
#[derive(Debug, MatchKey, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SampleKey {
    #[exact]
    src_vni: Vni,
    /// The VNI of the destination VPC, or 0 if the packet has none.  VNI 0 is not a valid VNI, so
    /// only rules that take any destination match it.
    #[mask]
    dst_vni: u32,
}

impl SampleKey {
    pub(crate) fn new(from: Vni, to: Option<Vni>) -> Self {
        SampleKey {
            src_vni: from,
            dst_vni: to.map_or(0, Vni::as_u32),
        }
    }
}

/// The flow export settings in the form the workers use
#[derive(Debug)]
pub struct Plan {
    /// The number of plans the writer has published.  The exporter uses this to tell the newest
    /// plan apart from older plans whose samples are still in flight.
    generation: u64,
    /// The VNI of each data source, sorted.  Each data source is a source VPC that some sampler
    /// samples.
    sources: Box<[Vni]>,
    /// Finds the sampler for a packet.  It has a rule for each sampler that may match the packets
    /// of a data source, in configured order, and the first rule that matches wins.
    table: Table<SampleKey, Match>,
    samplers: Box<[PlanSampler]>,
    exporters: Box<[(String, Exporter)]>,
}

impl Default for Plan {
    fn default() -> Self {
        Plan {
            generation: 0,
            sources: Box::default(),
            table: Table::empty(),
            samplers: Box::default(),
            exporters: Box::default(),
        }
    }
}

/// We could not build the table that finds the sampler for a packet
#[derive(Debug, thiserror::Error)]
#[error("failed to build the flow export table: {0}")]
// acl's build_table reports its errors as strings, so that's all we have to keep
pub struct PlanError(String);

impl Plan {
    /// Create a plan from `export` for the VPCs in `vnis`, with its table built by `backend`.
    ///
    /// Each VPC gets a rule for each sampler that may match its packets, in order.  We stop at the
    /// first sampler that matches any destination since no later sampler can match those packets.
    /// A VPC is a data source only if one of its rules has a rate.
    ///
    /// # Errors
    ///
    /// Returns an error if `backend` fails to build the table.
    pub fn new(
        export: &ValidatedFlowExport,
        vnis: impl IntoIterator<Item = Vni>,
        backend: Backend,
    ) -> Result<Self, PlanError> {
        let mut vnis: Vec<Vni> = vnis.into_iter().collect();
        vnis.sort_unstable();
        vnis.dedup();
        let mut sources = Vec::new();
        let mut rows = Vec::new();
        for vni in vnis {
            let mut candidates = Vec::new();
            for (sampler, s) in export.samplers.iter().enumerate() {
                if s.from.is_some_and(|from| from != vni) {
                    continue;
                }
                candidates.push((sampler, s.to));
                if s.to.is_none() {
                    break;
                }
            }
            if candidates
                .iter()
                .all(|&(sampler, _)| export.samplers[sampler].rate.is_none())
            {
                continue;
            }
            for (sampler, to) in candidates {
                let rule = SampleKeyRule {
                    src_vni: ExactSpec::new(vni),
                    dst_vni: to.map_or(MaskSpec::wildcard(), |to| MaskSpec::exact(to.as_u32())),
                };
                let found = Match {
                    source: sources.len(),
                    rule: rows.len(),
                    sampler,
                };
                rows.push((rule, rule.into_backend_fields::<Erased>(), found));
            }
            sources.push(vni);
        }
        Ok(Plan {
            generation: 0,
            sources: sources.into(),
            table: build_table(backend, "flow_export", rows).map_err(PlanError)?,
            samplers: export
                .samplers
                .iter()
                .map(|s| PlanSampler {
                    from: s.from,
                    to: s.to,
                    rate: s.rate,
                    header_bytes: s.record.header_bytes,
                    dst_vpc: s.annotate.contains(&Attribute::DstVpc),
                    exporters: s.exporters.clone().into(),
                })
                .collect(),
            exporters: export.exporters.clone().into(),
        })
    }

    /// Check whether `self` and `other` sample and export the same way, ignoring generations.  The
    /// table's rules come from the samplers and the data sources, so we don't compare them.
    fn same_settings(&self, other: &Plan) -> bool {
        self.sources == other.sources
            && self.samplers == other.samplers
            && self.exporters == other.exporters
    }

    /// Return the position of this plan in the order the writer published its plans
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Return the samplers in their configured order
    #[must_use]
    pub fn samplers(&self) -> &[PlanSampler] {
        &self.samplers
    }

    /// Return the exporters with their names
    #[must_use]
    pub fn exporters(&self) -> &[(String, Exporter)] {
        &self.exporters
    }

    /// Return the source VPC of data source `index`
    #[must_use]
    pub fn source_vni(&self, index: usize) -> Option<Vni> {
        self.sources.get(index).copied()
    }

    /// Return the data source for packets from `vni`, if there is one
    pub(crate) fn source_index(&self, vni: Vni) -> Option<usize> {
        self.sources.binary_search(&vni).ok()
    }

    /// Return the VNI of each data source, in data source order
    pub(crate) fn sources(&self) -> &[Vni] {
        &self.sources
    }

    /// Return the sampler of each rule in the table, in rule order.  [`Match::rule`] is an index
    /// into this.
    pub(crate) fn rule_samplers(&self) -> impl Iterator<Item = &PlanSampler> {
        self.table
            .rules()
            .iter()
            .map(|row| &self.samplers[row.action.sampler])
    }

    /// Return the number of data sources
    #[must_use]
    pub fn source_count(&self) -> usize {
        self.sources.len()
    }

    /// Return how often the NIC should pick a packet it drops from each data source.
    ///
    /// The NIC does not know which sampler a packet belongs to, so it picks enough packets for the
    /// VPC's sampler with the lowest rate.  The sampling stage then applies the rate of the sampler
    /// that matches.
    #[must_use]
    pub fn nic_ratios(&self) -> BTreeMap<Vni, SampleRatio> {
        let mut ratios = BTreeMap::new();
        for row in self.table.rules() {
            let Some(rate) = self.samplers[row.action.sampler].rate else {
                continue;
            };
            let ratio = SampleRatio::for_rate(rate);
            ratios
                .entry(self.sources[row.action.source])
                .and_modify(|r: &mut SampleRatio| *r = ratio.min(*r))
                .or_insert(ratio);
        }
        ratios
    }

    /// Return true if this plan never samples anything
    #[must_use]
    pub fn is_inert(&self) -> bool {
        self.sources.is_empty()
    }

    /// Find where each packet in `keys` belongs and write it to the same position in `out`.  A
    /// packet belongs nowhere if its source VPC is not a data source.
    ///
    /// # Errors
    ///
    /// Returns an error if `keys` and `out` have different lengths, or if `rte_acl` fails.
    pub(crate) fn lookup_batch<'a>(
        &'a self,
        keys: &[SampleKey],
        out: &mut [Option<&'a Match>],
    ) -> Result<(), BatchError> {
        self.table.lookup_batch(keys, out)
    }

    /// Find where a packet from `vni` to `to` belongs
    #[cfg(test)]
    pub(crate) fn lookup(&self, vni: Vni, to: Option<Vni>) -> Option<Match> {
        self.table.lookup(&SampleKey::new(vni, to)).copied()
    }
}

/// Where a packet belongs in a [`Plan`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Match {
    /// The packet's data source
    pub(crate) source: usize,
    /// The table rule that matched the packet.  Each worker keeps its skip count for each rule.
    pub(crate) rule: usize,
    /// Index into [`Plan::samplers`]
    pub(crate) sampler: usize,
}

/// Publishes plans to the workers
// Each sample updates the plan's reference count, which probably shares a cache line with fields the
// workers read for every packet.  If this causes performance issues, we can hold the plan as
// `Arc<CachePadded<Plan>>`.
#[derive(Debug, Clone)]
pub struct FlowExportWriter(Arc<Slot<Plan>>);

impl Default for FlowExportWriter {
    fn default() -> Self {
        Self(Arc::new(Slot::from_pointee(Plan::default())))
    }
}

impl FlowExportWriter {
    /// Make `plan` the current plan with the next generation number and return true.
    ///
    /// If the current plan has the same settings, we keep it and return false.  This way the
    /// workers and the exporter do not have to change anything.
    #[allow(clippy::must_use_candidate)] // most callers ignore the result
    pub fn store(&self, mut plan: Plan) -> bool {
        let current = self.load();
        if plan.same_settings(&current) {
            return false;
        }
        plan.generation = current.generation + 1;
        self.0.store(Arc::new(plan));
        true
    }

    /// Return the current plan
    #[must_use]
    pub fn load(&self) -> Arc<Plan> {
        self.0.load_full()
    }

    /// Create a reader for the workers and the exporter
    #[must_use]
    pub fn reader(&self) -> FlowExportReader {
        FlowExportReader(Arc::clone(&self.0))
    }
}

/// Reads the plan shared with the workers
#[derive(Debug, Clone)]
pub struct FlowExportReader(Arc<Slot<Plan>>);

impl FlowExportReader {
    /// Return the current plan
    #[must_use]
    pub fn load(&self) -> Arc<Plan> {
        self.0.load_full()
    }

    /// Return the current plan unless it is `known`.
    ///
    /// Workers call this for every burst.  We only clone the plan's `Arc` when the plan is new
    /// because all the workers would otherwise write to the same reference count for every burst.
    pub(crate) fn load_new(&self, known: Option<&Arc<Plan>>) -> Option<Arc<Plan>> {
        let current = self.0.load();
        let is_known = known.is_some_and(|known| Arc::ptr_eq(known, &current));
        (!is_known).then(|| Arc::clone(&current))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use config::external::flowexport::{Direction, PacketRecord, ValidatedSampler};

    pub(crate) fn vni(n: u32) -> Vni {
        Vni::new_checked(n).unwrap()
    }

    pub(crate) fn sampler(
        from: Option<u32>,
        to: Option<u32>,
        rate: Option<u32>,
    ) -> ValidatedSampler {
        ValidatedSampler {
            index: 0,
            direction: Direction::Ingress,
            from: from.map(vni),
            to: to.map(vni),
            rate: rate.and_then(NonZeroU32::new),
            record: PacketRecord::default(),
            annotate: [Attribute::DstVpc].into(),
            exporters: vec![0],
        }
    }

    /// The collectors for the exporters in [`plan`].  The first exporter has two and the second
    /// has one.
    pub(crate) const COLLECTORS: [&str; 3] =
        ["192.0.2.1:6343", "192.0.2.2:6343", "[2001:db8::3]:6343"];

    pub(crate) fn plan(samplers: Vec<ValidatedSampler>, vnis: &[u32]) -> Plan {
        let sflow = |collectors: &[&str]| {
            Exporter::Sflow(config::external::flowexport::SflowExporter {
                agent: "10.0.0.1".parse().unwrap(),
                sub_agent_id: 0,
                collectors: collectors.iter().map(|c| c.parse().unwrap()).collect(),
            })
        };
        let export = ValidatedFlowExport {
            exporters: vec![
                ("noc".into(), sflow(&COLLECTORS[..2])),
                ("security".into(), sflow(&COLLECTORS[2..])),
            ],
            samplers,
        };
        Plan::new(&export, vnis.iter().copied().map(vni), Backend::Reference).unwrap()
    }

    /// Check that the rules follow the configured order and stop at a sampler that matches any
    /// destination.  Also check that a VPC no sampler can sample is not a data source.
    #[test]
    fn rules_are_in_first_match_order() {
        let plan = plan(
            vec![
                sampler(Some(1), Some(2), Some(100)),
                sampler(Some(1), None, Some(2000)),
                sampler(None, Some(1), None),
                sampler(None, None, Some(10)),
                sampler(Some(3), None, Some(5)),
            ],
            &[3, 1, 2, 4],
        );
        let at =
            |from: u32, to: Option<u32>| plan.lookup(vni(from), to.map(vni)).map(|m| m.sampler);
        assert_eq!(at(1, Some(2)), Some(0));
        assert_eq!(at(1, Some(3)), Some(1));
        assert_eq!(at(1, None), Some(1));
        assert_eq!(at(2, Some(1)), Some(2));
        assert_eq!(at(2, None), Some(3));
        assert_eq!(at(3, Some(9)), Some(3));
        assert_eq!(at(5, None), None);
        // VPC 1 stops at sampler 1.  The other VPCs stop at sampler 3.
        let rules: Vec<(usize, usize)> = plan
            .table
            .rules()
            .iter()
            .map(|row| (row.action.source, row.action.sampler))
            .collect();
        assert_eq!(
            rules,
            [
                (0, 0),
                (0, 1),
                (1, 2),
                (1, 3),
                (2, 2),
                (2, 3),
                (3, 2),
                (3, 3)
            ]
        );
        assert!(
            plan.table
                .rules()
                .iter()
                .enumerate()
                .all(|(i, row)| row.action.rule == i)
        );
        let nothing = super::tests::plan(vec![sampler(None, None, None)], &[1, 2]);
        assert!(nothing.is_inert());
    }

    /// Check that the NIC picks packets for the sampler with the lowest rate of each source VPC.  It
    /// picks nothing from a VPC that no sampler samples, and ignores samplers the VPC never
    /// reaches.
    #[test]
    fn the_nic_picks_for_the_lowest_rate() {
        let plan = plan(
            vec![
                sampler(Some(1), Some(2), Some(5000)),
                sampler(Some(1), None, Some(1000)),
                sampler(Some(2), Some(1), None),
                sampler(Some(2), None, Some(100_000)),
                sampler(Some(3), None, None),
                sampler(None, None, Some(10)),
            ],
            &[1, 2, 3, 4],
        );
        let ratios: Vec<_> = plan
            .nic_ratios()
            .into_iter()
            .map(|(vni, ratio)| (vni.as_u32(), ratio.one_in().get()))
            .collect();
        assert_eq!(ratios, [(1, 512), (2, 65536), (4, 256)]);
        assert!(Plan::default().nic_ratios().is_empty());
    }

    /// Samplers and VPCs as bolero draws them
    type Drawn = (Vec<(Option<u8>, Option<u8>, Option<u8>)>, Vec<u8>);

    /// Turn what bolero drew into samplers and VPCs.  Samplers use VNIs 1 to 4 or any VNI, and a
    /// rate of 1 to 3 or none.  The set of VPCs holds some of VNIs 1 to 4.
    fn drawn((samplers, vpcs): &Drawn) -> (Vec<ValidatedSampler>, Vec<u32>) {
        let some = |n: u8| u32::from(n % 4) + 1;
        let samplers = samplers
            .iter()
            .take(8)
            .map(|&(f, t, r)| sampler(f.map(some), t.map(some), r.map(|r| u32::from(r % 4))))
            .collect();
        let vpcs = vpcs.iter().take(4).map(|&n| some(n)).collect();
        (samplers, vpcs)
    }

    /// Every pair of a source VNI and a destination we look up.  VNI 5 does not belong to any VPC.
    fn every_key() -> impl Iterator<Item = (Vni, Option<Vni>)> {
        (1..=5).flat_map(|from| {
            std::iter::once(None)
                .chain((1..=4).map(|to| Some(vni(to))))
                .map(move |to| (vni(from), to))
        })
    }

    /// Check that `lookup` agrees with trying the samplers one at a time in configured order.  It
    /// should find the first sampler that matches a packet's source and destination VPCs.  It
    /// should only miss packets we never sample.  We never sample a packet if its source VPC is
    /// not in the configuration or if the first sampler that matches it has no rate.
    #[test]
    fn lookup_is_first_match() {
        bolero::check!().with_type::<Drawn>().for_each(|drawn| {
            let (samplers, vpcs) = super::tests::drawn(drawn);
            let plan = plan(samplers.clone(), &vpcs);
            for (from, to) in every_key() {
                let first = vpcs
                    .contains(&from.as_u32())
                    .then(|| {
                        samplers.iter().position(|s| {
                            s.from.is_none_or(|f| f == from) && s.to.is_none_or(|t| Some(t) == to)
                        })
                    })
                    .flatten();
                match plan.lookup(from, to) {
                    Some(found) => {
                        assert_eq!(Some(found.sampler), first);
                        assert_eq!(plan.source_vni(found.source), Some(from));
                    }
                    None => assert!(first.is_none_or(|i| samplers[i].rate.is_none())),
                }
            }
        });
    }

    /// Check that the `rte_acl` table finds the same rule as the reference table for every packet,
    /// when we look the packets up in a batch
    #[test]
    #[dpdk::with_eal]
    fn dpdk_and_reference_tables_agree() {
        bolero::check!().with_type::<Drawn>().for_each(|drawn| {
            let (samplers, vpcs) = super::tests::drawn(drawn);
            let reference = plan(samplers.clone(), &vpcs);
            let export = ValidatedFlowExport {
                exporters: reference.exporters.to_vec(),
                samplers,
            };
            let dpdk = Plan::new(&export, vpcs.iter().copied().map(vni), Backend::Dpdk).unwrap();
            let keys: Vec<SampleKey> = every_key()
                .map(|(from, to)| SampleKey::new(from, to))
                .collect();
            let mut found = vec![None; keys.len()];
            dpdk.lookup_batch(&keys, &mut found).unwrap();
            let expected: Vec<Option<Match>> = every_key()
                .map(|(from, to)| reference.lookup(from, to))
                .collect();
            let found: Vec<Option<Match>> =
                found.into_iter().map(Option::<&Match>::copied).collect();
            assert_eq!(found, expected);
        });
    }

    /// Check that VPC logical interface indices are above every 24-bit index
    #[test]
    fn vpc_interfaces_are_above_2_to_the_24() {
        assert_eq!(if_index(vni(1)), 0x0100_0001);
        assert_eq!(if_index(vni(Vni::MAX)), 0x01FF_FFFF);
    }
}
