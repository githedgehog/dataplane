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
use std::hash::Hash;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::backend::{Backend, Cost, Unfit};
use crate::plan::{Entries, Level, Part, Plan, Step, Then};
use crate::rfc::{self, NoFit, Refusal};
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

/// How many buckets each rule touches, on average, if `table` were cut by `cuts`: what a cut
/// costs in copies (each copies its rule's field levels), cheaply, without cutting. Rules
/// touching more than `limit` buckets count as `limit`.
#[must_use]
pub fn copies<A>(table: &Table<A>, cuts: &[Cut], limit: u128) -> f64 {
    if table.rules.is_empty() {
        return 1.0;
    }
    let mut total = 0u128;
    for rule in &table.rules {
        let mut touched = 1u128;
        for cut in cuts {
            let shift = u32::from(table.fields[cut.field].width - cut.bits);
            let n: u128 = rule.matches[cut.field]
                .intervals()
                .iter()
                .map(|iv| {
                    if shift >= 128 {
                        1
                    } else {
                        (iv.hi >> shift) - (iv.lo >> shift) + 1
                    }
                })
                .sum();
            touched = touched.saturating_mul(n).min(limit);
        }
        total += touched;
    }
    #[allow(clippy::cast_precision_loss)] // a ratio
    let ratio = total as f64 / table.rules.len() as f64;
    ratio
}

/// The top bits every rule's values on `field` share, the wildcards' none: where a cut of the
/// field starts being worth anything (all of an ACL's addresses in one /24 share 24).
#[must_use]
pub fn common_bits<A>(table: &Table<A>, field: usize) -> u8 {
    let width = table.fields[field].width;
    let (mut lo, mut hi) = (u128::MAX, 0u128);
    for rule in &table.rules {
        for iv in rule.matches[field].intervals() {
            lo = lo.min(iv.lo);
            hi = hi.max(iv.hi);
        }
    }
    if lo > hi {
        return 0;
    }
    // Leading bits of the width where lo and hi agree.
    let differ = lo ^ hi;
    let used = 128 - differ.leading_zeros();
    width.saturating_sub(u8::try_from(used).unwrap_or(width))
}

/// One plan of a cut table: a front level keyed on the cut fields' top bits, each bucket's
/// entry its plan's entry (`plans[i]` is `buckets[i]`'s), the miss the table's default; then
/// every bucket's levels.
#[must_use]
pub fn assemble<A: Clone + Eq + Hash>(
    table: &Table<A>,
    cuts: &[Cut],
    buckets: &[Bucket<A>],
    plans: Vec<Plan<A>>,
) -> Plan<A> {
    let key: Vec<Part> = cuts
        .iter()
        .map(|c| Part::Field {
            field: c.field,
            len: c.bits,
        })
        .collect();
    let mut front = Level {
        name: format!(
            "cut {}",
            cuts.iter()
                .map(|c| format!("{}/{}", table.fields[c.field].name, c.bits))
                .collect::<Vec<_>>()
                .join("+")
        ),
        entries: Entries::for_key(&key, &table.fields),
        key,
        miss: Step::done(table.default.clone()),
    };
    let mut levels: Vec<Level<A>> = Vec::new();
    let shift = |step: &mut Step<A>, by: usize| {
        if let Then::Goto(id) = &mut step.then {
            *id += by;
        }
    };
    for (bucket, plan) in buckets.iter().zip(plans) {
        // The front is level 0.
        let by = 1 + levels.len();
        let mut entry = plan.entry;
        shift(&mut entry, by);
        front.entries.insert(&bucket.at, entry);
        for mut level in plan.levels {
            for step in level.entries.steps_mut() {
                shift(step, by);
            }
            shift(&mut level.miss, by);
            levels.push(level);
        }
    }
    levels.insert(0, front);
    Plan {
        fields: table.fields.clone(),
        levels,
        entry: Step::goto(0),
        registers: vec![32; table.fields.len()],
    }
}

/// Why a cut has no plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoCut {
    /// The table wasn't cut.
    Uncut(Uncut),
    /// A bucket had no plan that fits behind the front level.
    Bucket(NoFit),
    /// The assembled plan doesn't fit.
    Unfit(Unfit),
    /// The buckets' entries passed the weight to beat: the cut can't be the lighter plan.
    Heavier {
        /// The buckets' entries when given up.
        entries: usize,
    },
}

/// `table` cut by `cuts`, each bucket planned on its own ([`rfc::plan_whole`]) within what the
/// front level leaves of `backend`'s budget, on every core; and its cost. At most `limit`
/// buckets. Given up as soon as the buckets' entries pass `beat`, a weight to beat (a plan's
/// weight is never less than its entries): the largest buckets are planned first, so a cut
/// that can't win shows it early.
///
/// # Errors
///
/// If the table can't be cut, a bucket has no plan, or the whole doesn't fit.
pub fn plan<A, B>(
    table: &Table<A>,
    cuts: &[Cut],
    backend: &B,
    limit: usize,
    beat: Option<u128>,
) -> Result<(Plan<A>, Cost), NoCut>
where
    A: Clone + Eq + Hash + Send + Sync,
    B: Backend + Sync,
{
    let buckets = cut(table, cuts, limit).map_err(NoCut::Uncut)?;
    let behind = backend.reserving(1);
    let next = AtomicUsize::new(0);
    // Levels planned so far, the front's included: past the backend's groups, the cut is given
    // up as soon as the workers see it.
    let groups = AtomicUsize::new(1);
    let cap = backend.max_groups();
    let entries = AtomicUsize::new(0);
    let beat = beat.map_or(usize::MAX, |w| usize::try_from(w).unwrap_or(usize::MAX));
    let mut order: Vec<usize> = (0..buckets.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(buckets[i].table.rules.len()));
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .min(buckets.len().max(1));
    let mut planned: Vec<(usize, Result<Plan<A>, NoFit>)> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        if groups.load(Ordering::Relaxed) > cap
                            || entries.load(Ordering::Relaxed) > beat
                        {
                            break;
                        }
                        let Some(&i) = order.get(next.fetch_add(1, Ordering::Relaxed)) else {
                            break;
                        };
                        let plan = rfc::plan_whole(&buckets[i].table, &behind).map(|(p, _)| p);
                        if let Ok(p) = &plan {
                            groups.fetch_add(p.levels.len(), Ordering::Relaxed);
                            entries.fetch_add(p.entries(), Ordering::Relaxed);
                        }
                        mine.push((i, plan));
                    }
                    mine
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().unwrap_or_default())
            .collect()
    });
    let have = groups.load(Ordering::Relaxed);
    if have > cap {
        return Err(NoCut::Unfit(Unfit::Groups { have, cap }));
    }
    let entries = entries.load(Ordering::Relaxed);
    if entries > beat {
        return Err(NoCut::Heavier { entries });
    }
    if planned.len() != buckets.len() {
        // A worker panicked: its buckets have no plan.
        return Err(NoCut::Bucket(NoFit::Refused(Refusal::Entries {
            entries: 0,
        })));
    }
    planned.sort_unstable_by_key(|(i, _)| *i);
    let plans = planned
        .into_iter()
        .map(|(_, p)| p)
        .collect::<Result<Vec<_>, _>>()
        .map_err(NoCut::Bucket)?;
    let plan = assemble(table, cuts, &buckets, plans);
    let cost = backend.assess(&plan).map_err(NoCut::Unfit)?;
    Ok((plan, cost))
}

/// The cuts worth trying for `table`, of at most `limit` buckets: each wide field (over 8 bits)
/// cut 3, 5 or 7 bits below what its rules share ([`common_bits`]), where each rule lands in at
/// most 2.5 buckets on average ([`copies`]: a rule wildcarding the field lands in all); then the
/// two cheapest fields together, 3 and 4 bits each, at most 3 copies.
#[must_use]
pub fn shapes<A>(table: &Table<A>, limit: usize) -> Vec<Vec<Cut>> {
    let limit = limit as u128;
    let below = |field: usize, k: u8| -> Option<Cut> {
        let width = table.fields[field].width;
        let bits = common_bits(table, field).saturating_add(k).min(width);
        (bits > common_bits(table, field) && (1u128 << (bits - common_bits(table, field))) <= limit)
            .then_some(Cut { field, bits })
    };
    let wide: Vec<usize> = (0..table.fields.len())
        .filter(|&f| table.fields[f].width > 8)
        .collect();
    let mut shapes = Vec::new();
    let mut cheapest: Vec<(f64, usize)> = Vec::new();
    for &f in &wide {
        for k in [3u8, 5, 7] {
            let Some(cut) = below(f, k) else { continue };
            let rho = copies(table, &[cut], limit);
            if k == 3 {
                cheapest.push((rho, f));
            }
            if rho <= 2.5 {
                shapes.push(vec![cut]);
            }
        }
    }
    cheapest.sort_by(|a, b| a.0.total_cmp(&b.0));
    if let [(_, f), (_, g), ..] = cheapest[..] {
        for k in [3u8, 4] {
            let (Some(a), Some(b)) = (below(f, k), below(g, k)) else {
                continue;
            };
            let pair = vec![a, b];
            if copies(table, &pair, limit) <= 3.0 {
                shapes.push(pair);
            }
        }
    }
    shapes
}
