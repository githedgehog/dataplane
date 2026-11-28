// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Cutting a table into buckets, each planned on its own (a decision tree's first cut, as in
//! HiCuts): a front level keyed on the top bits of a few fields jumps to its bucket's plan.
//!
//! Why: a plan's combination levels grow with the product of its fields' classes (`Θ(n²)` for
//! two fields of overlapping ranges), and a bucket's classes are only those of the rules in it.
//! A rule is copied into every bucket it touches, clipped to it; within a bucket it spans whole
//! on the cut field, it adds no boundaries there. Notes: `slice1-step5/RESULTS.md`, "Cutting".

use std::collections::BTreeMap;

use crate::rules::{Rule, Set, Table, max_of};

/// A cut: a field, and how many of its top bits key the front level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cut {
    /// The field.
    pub field: usize,
    /// Its top bits the front level keys on.
    pub bits: u8,
}

/// A bucket: the cut fields' top bits, and the table of the rules touching it, clipped. Its
/// table means what the cut table means for keys in the bucket only: a rule holding the whole
/// bucket on a cut field is a wildcard there.
#[derive(Clone, Debug)]
pub struct Bucket<A> {
    /// Per cut, the value of its field's top bits (unshifted: the bucket's first value).
    pub at: Vec<u128>,
    /// The rules touching the bucket, clipped to it, in order; the table's default.
    pub table: Table<A>,
}

/// Why a table wasn't cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Uncut {
    /// A cut's field isn't in the table, or keys on more bits than it has.
    Malformed(Cut),
    /// The buckets would pass the limit.
    Buckets {
        /// The limit.
        limit: usize,
    },
}

/// The buckets of `table` cut by `cuts`, those some rule touches; a key in none of them takes
/// the default. At most `limit` buckets.
///
/// # Errors
///
/// If a cut is malformed, or the buckets would pass `limit`.
pub fn cut<A: Clone>(
    table: &Table<A>,
    cuts: &[Cut],
    limit: usize,
) -> Result<Vec<Bucket<A>>, Uncut> {
    for cut in cuts {
        match table.fields.get(cut.field) {
            Some(f) if cut.bits <= f.width => {}
            _ => return Err(Uncut::Malformed(*cut)),
        }
    }
    let host = |cut: &Cut| table.fields[cut.field].width - cut.bits;
    let mut buckets: BTreeMap<Vec<u128>, Vec<Rule<A>>> = BTreeMap::new();
    for rule in &table.rules {
        // Per cut, the buckets the rule touches (their first values), counting up to the
        // limit.
        let mut spans: Vec<Vec<u128>> = Vec::with_capacity(cuts.len());
        for cut in cuts {
            let shift = host(cut);
            let mut at: Vec<u128> = Vec::new();
            for iv in rule.matches[cut.field].intervals() {
                let (first, last) = if shift >= 128 {
                    (0, 0)
                } else {
                    (iv.lo >> shift, iv.hi >> shift)
                };
                if last - first >= limit as u128 {
                    return Err(Uncut::Buckets { limit });
                }
                for b in first..=last {
                    let b = if shift >= 128 { 0 } else { b << shift };
                    if at.last() != Some(&b) {
                        at.push(b);
                    }
                }
            }
            spans.push(at);
        }
        // Every combination of the cut fields' buckets.
        let mut combos: Vec<Vec<u128>> = vec![Vec::new()];
        for span in &spans {
            combos = combos
                .iter()
                .flat_map(|c| {
                    span.iter().map(move |&b| {
                        let mut c = c.clone();
                        c.push(b);
                        c
                    })
                })
                .collect();
            if combos.len() > limit {
                return Err(Uncut::Buckets { limit });
            }
        }
        for at in combos {
            let mut matches = rule.matches.clone();
            for (cut, &lo) in cuts.iter().zip(&at) {
                let hi = lo | max_of(host(cut));
                // Touched, so not empty. A rule holding the whole bucket holds any value that
                // reaches it: a wildcard, as the planner's truncation and sparse core see one.
                let width = table.fields[cut.field].width;
                if let Some(clipped) = matches[cut.field].clip(lo, hi) {
                    matches[cut.field] = if clipped == Set::range(lo, hi) {
                        Set::any(width)
                    } else {
                        clipped
                    };
                }
            }
            buckets.entry(at).or_default().push(Rule {
                matches,
                action: rule.action.clone(),
            });
            if buckets.len() > limit {
                return Err(Uncut::Buckets { limit });
            }
        }
    }
    Ok(buckets
        .into_iter()
        .map(|(at, rules)| Bucket {
            at,
            table: Table {
                fields: table.fields.clone(),
                rules,
                default: table.default.clone(),
            },
        })
        .collect())
}

/// The bucket of `key`, if any: `buckets` as [`cut`] made them.
#[must_use]
pub fn bucket_of<'a, A>(
    buckets: &'a [Bucket<A>],
    cuts: &[Cut],
    key: &[u128],
) -> Option<&'a Bucket<A>> {
    let fields = &buckets.first()?.table.fields;
    let at: Vec<u128> = cuts
        .iter()
        .map(|cut| {
            let host = max_of(fields[cut.field].width - cut.bits);
            key[cut.field] & !host
        })
        .collect();
    buckets
        .binary_search_by(|b| b.at.cmp(&at))
        .ok()
        .map(|i| &buckets[i])
}
