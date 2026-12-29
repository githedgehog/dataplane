// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

#![cfg(feature = "dpdk")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use dataplane_acl::table::{Backend, Table, build_table};
use lookup::Lookup;
use match_action::{Erased, ExactSpec, MaskSpec, MatchKey};

#[derive(MatchKey, Debug, Clone, Copy)]
struct VniPair {
    #[exact]
    src_vni: u32,
    #[mask]
    dst_vni: u32,
}

/// For each source VNI in 1..=8: send traffic to VNI 100 to one action, and everything else to
/// another.  Source VNIs 9 and up match nothing.
fn table(backend: Backend) -> Table<VniPair, u32> {
    let rules = (1..=8)
        .flat_map(|src| {
            [
                (src, MaskSpec::exact(100), src * 10),
                (src, MaskSpec::wildcard(), src * 10 + 1),
            ]
        })
        .map(|(src, dst_vni, action)| {
            let rule = VniPairRule {
                src_vni: ExactSpec::new(src),
                dst_vni,
            };
            (rule, rule.into_backend_fields::<Erased>(), action)
        })
        .collect();
    build_table(backend, "table_batch", rules).expect("build_table")
}

/// More keys than one rte_acl batch takes, so the table has to split them up.
fn keys() -> Vec<VniPair> {
    (0..80)
        .map(|i| VniPair {
            src_vni: i % 10,
            dst_vni: if i % 3 == 0 { 100 } else { i },
        })
        .collect()
}

#[test]
#[dpdk::with_eal]
fn batches_agree_with_single_lookups_on_both_backends() {
    let keys = keys();
    let dpdk = table(Backend::Dpdk);
    let reference = table(Backend::Reference);
    let mut from_dpdk = vec![None; keys.len()];
    let mut from_reference = vec![None; keys.len()];
    dpdk.lookup_batch(&keys, &mut from_dpdk)
        .expect("dpdk batch");
    reference
        .lookup_batch(&keys, &mut from_reference)
        .expect("reference batch");
    let single: Vec<Option<&u32>> = keys.iter().map(|k| reference.lookup(k)).collect();
    assert_eq!(from_dpdk, single);
    assert_eq!(from_reference, single);
    assert!(single.iter().any(Option::is_none));
    assert!(single.contains(&Some(&30)));
    assert!(single.contains(&Some(&31)));
}

#[test]
fn batches_need_one_output_per_key() {
    let table = table(Backend::Reference);
    let mut out = vec![None; 2];
    assert!(table.lookup_batch(&keys(), &mut out).is_err());
    let empty: Table<VniPair, u32> = Table::empty();
    let mut out = vec![Some(&0); 3];
    empty
        .lookup_batch(&keys()[..3], &mut out)
        .expect("empty batch");
    assert_eq!(out, [None, None, None]);
}
