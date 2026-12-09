// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Port forwarding table objects for concurrent accesses
//! from datapath and configuration / management

use super::super::build_port_forwarding_configuration;
use super::PortFwTableError;
use super::lpmmap::LpmMap;
use super::objects::{PortFwEntry, PortFwKey, PortFwTable};
use crate::portfw::flows::migrate_port_forwarded_flows;
use config::GenId;
use config::external::overlay::vpc::ValidatedVpcTable;
use flow_entry::flow_table::table::FlowTable;
use left_right::{Absorb, ReadGuard, ReadHandle, ReadHandleFactory, WriteHandle};
use std::collections::HashMap;

#[allow(unused)]
use tracing::{debug, error, warn};

enum PortFwTableChange {
    Update(Vec<PortFwEntry>),
}

impl Absorb<PortFwTableChange> for PortFwTable {
    fn absorb_first(&mut self, operation: &mut PortFwTableChange, _other: &Self) {
        match operation {
            PortFwTableChange::Update(ruleset) => self.update(&ruleset.clone()),
        }
    }
    fn sync_with(&mut self, _first: &Self) {}
}

pub struct PortFwTableWriter(WriteHandle<PortFwTable, PortFwTableChange>);
pub struct PortFwTableReader(ReadHandle<PortFwTable>);

pub fn validate_ruleset(ruleset: &[PortFwEntry]) -> Result<(), PortFwTableError> {
    let mut mappings: HashMap<PortFwKey, LpmMap<&PortFwEntry>> = HashMap::new();
    for rule in ruleset {
        let ranges = mappings.entry(rule.key).or_default();
        if ranges
            .get(rule.ext_prefix, rule.ext_ports)
            .is_some_and(|existing| existing.matches(rule))
        {
            continue;
        }
        ranges
            .insert(rule.ext_prefix, rule.ext_ports, rule)
            .map_err(|e| PortFwTableError::OverlappingRange(e.to_string()))?;
    }
    Ok(())
}

impl PortFwTableWriter {
    #[must_use]
    #[allow(clippy::new_without_default)]
    pub fn new() -> PortFwTableWriter {
        let (mut write, _) = left_right::new::<PortFwTable, PortFwTableChange>();
        write.publish();
        PortFwTableWriter(write)
    }
    #[must_use]
    pub fn enter(&self) -> Option<ReadGuard<'_, PortFwTable>> {
        self.0.enter()
    }
    #[must_use]
    pub fn reader(&self) -> PortFwTableReader {
        PortFwTableReader(self.0.clone())
    }
    pub fn update_table(&mut self, ruleset: &[PortFwEntry]) -> Result<(), PortFwTableError> {
        validate_ruleset(ruleset)?;
        self.0.append(PortFwTableChange::Update(ruleset.to_vec()));
        self.0.publish();
        self.0.publish(); // intended
        Ok(())
    }
    /// Install `ruleset` and migrate live port-forwarded flows to `genid`.
    ///
    /// Use this during configuration apply, before publishing the generation. The ACL stage
    /// runs before port forwarding and rejects stale flows; [`Self::update_table`] alone does
    /// not update their generations.
    pub fn update_table_and_flows(
        &mut self,
        ruleset: &[PortFwEntry],
        flow_table: &FlowTable,
        genid: GenId,
    ) -> Result<(), PortFwTableError> {
        self.update_table(ruleset)?;
        let Some(table) = self.enter() else {
            error!("Port-forwarding table is unreadable; live flows keep their old generation");
            debug_assert!(false, "a writer can always read its own table");
            return Ok(());
        };
        drop(migrate_port_forwarded_flows(flow_table, &table, genid));
        Ok(())
    }

    /// Build and install rules from `vpc_table`, then migrate flows to `genid`. See
    /// [`Self::update_table_and_flows`] for generation ordering.
    pub fn update_from_vpc_table(
        &mut self,
        vpc_table: &ValidatedVpcTable,
        flow_table: &FlowTable,
        genid: GenId,
    ) -> Result<(), PortFwTableError> {
        let ruleset = build_port_forwarding_configuration(vpc_table)
            .map_err(|e| PortFwTableError::Unsupported(e.to_string()))?;
        self.update_table_and_flows(&ruleset, flow_table, genid)
    }
}

#[derive(Debug)]
pub struct PortFwTableReaderFactory(ReadHandleFactory<PortFwTable>);
impl PortFwTableReaderFactory {
    #[must_use]
    pub fn handle(&self) -> PortFwTableReader {
        PortFwTableReader(self.0.handle())
    }
}

impl PortFwTableReader {
    #[must_use]
    pub fn enter(&self) -> Option<ReadGuard<'_, PortFwTable>> {
        self.0.enter()
    }
    #[must_use]
    pub fn factory(&self) -> PortFwTableReaderFactory {
        PortFwTableReaderFactory(self.0.factory())
    }
    #[must_use]
    pub fn inner(&self) -> ReadHandle<PortFwTable> {
        self.0.clone()
    }
}

#[cfg(test)]
mod test {
    use crate::portfw::portfwtable::access::{PortFwTableWriter, validate_ruleset};
    use crate::portfw::{PortFwEntry, PortFwKey};
    use lpm::prefix::Prefix;
    use net::flows::nat_state::FlowTimeout;
    use net::ip::NextHeader;
    use net::packet::VpcDiscriminant;
    use std::str::FromStr;
    use tracing_test::traced_test;

    fn build_sample_port_forwarding_rule(dst_port: u16) -> PortFwEntry {
        build_sample_rule_with_timeouts(dst_port, None, None)
    }

    fn build_sample_rule_with_timeouts(
        dst_port: u16,
        init_timeout: Option<FlowTimeout>,
        estab_timeout: Option<FlowTimeout>,
    ) -> PortFwEntry {
        let key = PortFwKey::new(
            VpcDiscriminant::VNI(2000.try_into().unwrap()),
            NextHeader::TCP,
        );
        PortFwEntry::new(
            key,
            VpcDiscriminant::VNI(3000.try_into().unwrap()),
            Prefix::from_str("70.71.72.73/32").unwrap(),
            Prefix::from_str("192.168.1.1/32").unwrap(),
            (dst_port, dst_port),
            (22, 22),
            init_timeout,
            estab_timeout,
        )
        .unwrap()
    }

    #[test]
    fn a_ruleset_the_table_cannot_hold_is_refused() {
        let rule = |ext: (u16, u16), int: (u16, u16)| {
            PortFwEntry::new(
                PortFwKey::new(
                    VpcDiscriminant::VNI(2000.try_into().unwrap()),
                    NextHeader::TCP,
                ),
                VpcDiscriminant::VNI(3000.try_into().unwrap()),
                Prefix::from_str("70.71.72.73/32").unwrap(),
                Prefix::from_str("192.168.1.1/32").unwrap(),
                ext,
                int,
                None,
                None,
            )
            .unwrap()
        };

        let mut writer = PortFwTableWriter::new();
        writer
            .update_table(&[rule((3000, 3009), (30, 39)), rule((3010, 3019), (40, 49))])
            .expect("rules that do not overlap are installable together");

        let refused =
            writer.update_table(&[rule((3000, 3009), (30, 39)), rule((3005, 3014), (50, 59))]);
        assert!(
            refused.is_err(),
            "a ruleset whose rules claim overlapping external ports was accepted by the writer, \
             so the table now holds fewer rules than the caller believes it asked for"
        );
    }

    #[test]
    fn ruleset_validation_preserves_timeouts() {
        bolero::check!()
            .with_type::<(u16, u16)>()
            .for_each(|&(initial, established)| {
                // the rules' timeouts (up to 1 second over these) must fit a FlowTimeout
                let init = initial.min(u16::MAX - 2) + 1;
                let estab = established.min(u16::MAX - 4) + 3;
                let rule = |init, estab| {
                    let (init, estab) =
                        (FlowTimeout::from_secs(init), FlowTimeout::from_secs(estab));
                    build_sample_rule_with_timeouts(22, Some(init), Some(estab))
                };
                let rules = [rule(init, estab), rule(init + 1, estab + 1)];
                let before = rules
                    .each_ref()
                    .map(|rule| (rule.init_timeout(), rule.estab_timeout()));

                validate_ruleset(&rules).expect("matching mappings are accepted");

                assert_eq!(
                    rules
                        .each_ref()
                        .map(|rule| (rule.init_timeout(), rule.estab_timeout())),
                    before,
                    "validation must not update the supplied rules' shared timeouts"
                );
            });
    }

    #[test]
    fn rejected_ruleset_preserves_published_timeouts() {
        let original = build_sample_port_forwarding_rule(22);
        let replacement = build_sample_rule_with_timeouts(
            22,
            Some(FlowTimeout::from_secs(
                original.init_timeout().as_secs() + 1,
            )),
            Some(FlowTimeout::from_secs(
                original.estab_timeout().as_secs() + 1,
            )),
        );
        let mut conflicting = build_sample_port_forwarding_rule(22);
        conflicting.int_prefix = "192.168.1.2/32".parse().unwrap();
        let rules = [original.clone(), replacement, conflicting];
        let before = rules
            .each_ref()
            .map(|rule| (rule.init_timeout(), rule.estab_timeout()));
        let mut writer = PortFwTableWriter::new();
        writer
            .update_table(std::slice::from_ref(&original))
            .unwrap();
        let reader = writer.reader();

        assert!(writer.update_table(&rules).is_err());

        let published = reader.enter().unwrap();
        assert_eq!(published.values().count(), 1);
        let stored = published.lookup_rule(&original).unwrap();
        assert_eq!((stored.init_timeout(), stored.estab_timeout()), before[0]);
        assert_eq!(
            rules
                .each_ref()
                .map(|rule| (rule.init_timeout(), rule.estab_timeout())),
            before
        );
    }

    #[test]
    fn ruleset_validation_scopes_conflicts_by_key_and_prefix() {
        let original = build_sample_port_forwarding_rule(22);
        let mut different_protocol = original.clone();
        different_protocol.key = PortFwKey::new(original.key.src_vpcd(), NextHeader::UDP);
        let mut different_vpc = original.clone();
        different_vpc.key = PortFwKey::new(
            VpcDiscriminant::VNI(4000.try_into().unwrap()),
            NextHeader::TCP,
        );
        let mut covering_prefix = original.clone();
        covering_prefix.ext_prefix = "70.71.72.0/24".parse().unwrap();
        covering_prefix.int_prefix = "192.168.1.0/24".parse().unwrap();

        validate_ruleset(&[original, different_protocol, different_vpc, covering_prefix])
            .expect("port ranges in different keys or prefixes do not conflict");
    }

    #[test]
    #[cfg_attr(not(emulated), traced_test)]
    fn test_port_forwarding_access_remove_rules_drops_refs() {
        let mut pfw_table_w = PortFwTableWriter::new();
        let reader = pfw_table_w.reader();
        let rule = build_sample_port_forwarding_rule(22);
        let weak;

        // add a ruleset with one rule
        pfw_table_w
            .update_table(std::slice::from_ref(&rule))
            .unwrap();
        if let Some(pfwtable) = reader.enter() {
            println!("{}", pfwtable.as_ref());
            assert!(pfwtable.contains_rule(&rule));
            weak = pfwtable.lookup_rule_ref(&rule).unwrap();
            assert!(weak.upgrade().is_some());
        } else {
            unreachable!()
        }
        // remove ruleset
        pfw_table_w.update_table(&[]).unwrap();
        if let Some(pfwtable) = reader.enter() {
            println!("{}", pfwtable.as_ref());
            assert!(!pfwtable.contains_rule(&rule));
        }
        // check that ref has been invalidated
        assert!(weak.upgrade().is_none());
    }

    // Flows copy the timeouts of their rule, and only take new ones when the table's version
    // changes. So a timeout change must bump the version, and must not reach the rules the
    // caller installed before.
    #[test]
    fn a_timeout_change_takes_a_table_update() {
        let mut writer = PortFwTableWriter::new();
        let reader = writer.reader();
        let rule = build_sample_port_forwarding_rule(22);
        writer.update_table(std::slice::from_ref(&rule)).unwrap();
        let version = reader.enter().unwrap().version();
        let installed = (rule.init_timeout(), rule.estab_timeout());

        let changed = build_sample_rule_with_timeouts(
            22,
            Some(FlowTimeout::from_secs(installed.0.as_secs() + 1)),
            Some(FlowTimeout::from_secs(installed.1.as_secs() + 1)),
        );
        writer.update_table(std::slice::from_ref(&changed)).unwrap();

        let table = reader.enter().unwrap();
        let stored = table.lookup_rule(&rule).unwrap();
        assert_eq!(
            (stored.init_timeout(), stored.estab_timeout()),
            (changed.init_timeout(), changed.estab_timeout())
        );
        assert_ne!(
            table.version(),
            version,
            "the update did not bump the version"
        );
        assert_eq!(
            (rule.init_timeout(), rule.estab_timeout()),
            installed,
            "the update changed the caller's rule"
        );
    }

    // Flows on an unchanged table keep the fast path
    #[test]
    fn an_unchanged_ruleset_keeps_the_version() {
        let mut writer = PortFwTableWriter::new();
        let reader = writer.reader();
        let rules = [
            build_sample_port_forwarding_rule(1),
            build_sample_port_forwarding_rule(2),
        ];
        writer.update_table(&rules).unwrap();
        let version = reader.enter().unwrap().version();

        writer.update_table(&rules).unwrap();
        assert_eq!(reader.enter().unwrap().version(), version);

        writer.update_table(&rules[..1]).unwrap();
        assert_ne!(reader.enter().unwrap().version(), version);
    }

    #[test]
    #[cfg_attr(not(emulated), traced_test)]
    fn test_port_forwarding_access_modify_rules() {
        let mut pfw_table_w = PortFwTableWriter::new();
        let reader = pfw_table_w.reader();
        let rule = build_sample_port_forwarding_rule(22);

        // add a ruleset with one rule
        pfw_table_w
            .update_table(std::slice::from_ref(&rule))
            .unwrap();
        assert!(reader.enter().unwrap().contains_rule(&rule));

        // add the same rule again but with distinct timeouts
        let rule = build_sample_rule_with_timeouts(
            22,
            Some(FlowTimeout::from_secs(10)),
            Some(FlowTimeout::from_secs(123)),
        );

        // check that rule has been changed
        pfw_table_w
            .update_table(std::slice::from_ref(&rule))
            .unwrap();
        if let Some(pfwtable) = reader.enter() {
            assert!(pfwtable.contains_rule(&rule));
            let stored = pfwtable.lookup_rule(&rule).unwrap().as_ref();
            assert_eq!(stored.init_timeout(), rule.init_timeout());
            assert_eq!(stored.estab_timeout(), rule.estab_timeout());
        }
    }

    #[test]
    #[cfg_attr(not(emulated), traced_test)]
    fn test_port_forwarding_access_replace_ruleset() {
        let mut pfwt_w = PortFwTableWriter::new();
        let reader = pfwt_w.reader();

        // build a sample ruleset with 3 rules. The rules map a single port to port 22
        // all of them have the same key and will be stored within the same group.
        let r1 = build_sample_port_forwarding_rule(1);
        let r2 = build_sample_port_forwarding_rule(2);
        let r3 = build_sample_port_forwarding_rule(3);

        let w1;
        let w2;
        let w3;

        // update the table with it
        let ruleset = [r1.clone(), r2.clone(), r3.clone()];
        pfwt_w.update_table(&ruleset).unwrap();
        if let Some(pfwtable) = reader.enter() {
            println!("{}", pfwtable.as_ref());
            assert!(pfwtable.contains_rule(&r1));
            assert!(pfwtable.contains_rule(&r2));
            assert!(pfwtable.contains_rule(&r3));
            w1 = pfwtable.lookup_rule_ref(&r1).unwrap();
            w2 = pfwtable.lookup_rule_ref(&r2).unwrap();
            w3 = pfwtable.lookup_rule_ref(&r3).unwrap();
        } else {
            unreachable!()
        }
        drop(reader);

        // create a fourth rule
        let r4 = build_sample_port_forwarding_rule(4); // FIXME: test key collisions

        // modify rule r2
        let r2mod = build_sample_rule_with_timeouts(
            2,
            Some(FlowTimeout::from_secs(10 * 60)),
            Some(FlowTimeout::from_secs(2 * 60 * 60)),
        );

        // update the table with [r2mod, r3, r4]
        pfwt_w
            .update_table(&[r2mod.clone(), r3.clone(), r4.clone()])
            .unwrap();

        let reader = pfwt_w.reader();
        if let Some(pfwtable) = reader.enter() {
            println!("{}", pfwtable.as_ref());
            assert!(!pfwtable.contains_rule(&r1), "Should be gone");
            assert!(pfwtable.contains_rule(&r2mod), "Should remain");
            assert!(pfwtable.contains_rule(&r3), "Should remain");
            assert!(pfwtable.contains_rule(&r4), "Should remain");

            assert!(w1.upgrade().is_none());
            assert!(w2.upgrade().is_none(), "modified, so replaced");
            assert!(w3.upgrade().is_some());
        }
    }
}
