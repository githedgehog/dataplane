// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! A planner by recursive flow classification (RFC), the first strategy: `PLANNER.md`, and the
//! spike that sized it (`notes/match-action-dag/spike-rfc`).
//!
//! - **Phase 0, per field:** cut the field's values into elementary intervals, each carrying the
//!   set of rules whose field holds it, and number the distinct sets: the field's classes. The
//!   largest class is the miss, so its values need no entries. A narrow field becomes one exact
//!   level over its values; a wide one a level per prefix length its pieces use (disjoint, so
//!   in any order).
//! - **Combining:** two fields' (or groups') classes cross into the classes of both, as an
//!   exact level on the two registers; the most common result is the miss. Pairs go smallest
//!   product first. The last combination ends with the action.
//! - **Verdict-aware truncation:** a class's rule set only matters up to its first rule that
//!   holds whatever the fields not yet looked at are: that rule wins over every later one. Cut
//!   there, and classes that differ only in dead rules merge. With every field looked at, a
//!   class is its first rule.
//!
//! Plans are checked against [`Table::first_match`]; see the tests.

use crate::backend::{Backend, Cost, Unfit};
use crate::plan::{Entries, Level, LevelId, Part, Plan, Reg, Step, Then};
use crate::rules::{Field, Interval, Table, max_of};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;

/// A set of rules, by index: bit `i` is rule `i`.
pub(crate) type Bits = Vec<u64>;

/// A pair of classes enumerated by a combination, and the class it crosses to.
type Pair = ((u32, u32), u32);

fn and(a: &Bits, b: &Bits) -> Bits {
    a.iter().zip(b).map(|(x, y)| x & y).collect()
}

fn first(bits: &Bits) -> Option<usize> {
    bits.iter()
        .enumerate()
        .find(|(_, w)| **w != 0)
        .map(|(i, w)| i * 64 + w.trailing_zeros() as usize)
}

/// The first rule in both `a` and `b`, without making their intersection.
fn first_and(a: &Bits, b: &Bits) -> Option<usize> {
    a.iter()
        .zip(b)
        .enumerate()
        .find(|(_, (x, y))| *x & *y != 0)
        .map(|(i, (x, y))| i * 64 + (x & y).trailing_zeros() as usize)
}

/// A join's depth-first walk over one rule's tuples of classes (`Planner::join_each`).
struct Walk<'w> {
    groups: &'w [Group],
    /// Per depth, the rules that hold whatever the fields not yet looked at are.
    universals: &'w [Bits],
    /// Tuples left to consider before giving up ([`Options::max_product`]).
    budget: usize,
}

impl Walk<'_> {
    /// Extend the tuple `picked[..g]`, whose classes share `shared[g]`, by each class of group
    /// `g` holding `rule` (`lists[g]`), pruning a partial tuple once an earlier rule holds in
    /// it whatever the remaining groups' classes are (it would be first, not `rule`); `emit`
    /// each whole tuple whose first shared rule is `rule`. `false` if the budget ran out or
    /// `emit` asked to stop.
    fn from(
        &mut self,
        g: usize,
        rule: usize,
        lists: &[&[u32]],
        shared: &mut [Bits],
        picked: &mut [u32],
        emit: &mut dyn FnMut(&[u32]) -> bool,
    ) -> bool {
        for &id in lists[g] {
            let Some(left) = self.budget.checked_sub(1) else {
                return false;
            };
            self.budget = left;
            let (before, after) = shared.split_at_mut(g + 1);
            let next = &mut after[0];
            for ((n, a), b) in next
                .iter_mut()
                .zip(&before[g])
                .zip(&self.groups[g].classes[id as usize])
            {
                *n = a & b;
            }
            if first_and(next, &self.universals[g]).is_some_and(|winner| winner < rule) {
                continue;
            }
            picked[g] = id;
            if g + 1 == self.groups.len() {
                if first(&shared[g + 1]) == Some(rule) && !emit(picked) {
                    return false;
                }
            } else if !self.from(g + 1, rule, lists, shared, picked, emit) {
                return false;
            }
        }
        true
    }
}

/// The most common of `items`.
fn most_common<T: Eq + Hash>(items: impl Iterator<Item = T>) -> Option<T> {
    let mut count: HashMap<T, usize> = HashMap::new();
    for item in items {
        *count.entry(item).or_default() += 1;
    }
    count
        .into_iter()
        .max_by_key(|(_, n)| *n)
        .map(|(item, _)| item)
}

/// The rules in `bits`, in order.
fn ones(bits: &Bits) -> impl Iterator<Item = usize> + '_ {
    bits.iter().enumerate().flat_map(|(i, &w)| {
        let mut w = w;
        std::iter::from_fn(move || {
            (w != 0).then(|| {
                let b = w.trailing_zeros() as usize;
                w &= w - 1;
                i * 64 + b
            })
        })
    })
}

/// Clear every bit after `index`.
fn keep_through(bits: &mut Bits, index: usize) {
    let (word, bit) = (index / 64, index % 64);
    if let Some(w) = bits.get_mut(word) {
        *w &= if bit == 63 {
            u64::MAX
        } else {
            (1 << (bit + 1)) - 1
        };
    }
    for w in bits.iter_mut().skip(word + 1) {
        *w = 0;
    }
}

/// Tuning, and what makes a plan too big to make.
#[derive(Clone, Debug)]
pub struct Options {
    /// Fields at most this wide are classified by one exact level over their values.
    pub narrow: u8,
    /// The largest cross product a combination may enumerate.
    pub max_product: usize,
    /// Up to this product, a combination enumerates every pair and makes the most common result
    /// the miss; beyond it, only pairs sharing a non-core rule, with the core as the miss.
    pub dense: usize,
    /// The entries a wide field's levels may expand to, to take fewer levels (controlled prefix
    /// expansion).
    pub expand: usize,
    /// Fuse the narrowest field with another narrow one into one exact level over both (at most
    /// 24 bits of key together), saving a level and a combination.
    pub fuse: bool,
    /// Look every group's classes up in one final level (a join), when its enumeration is
    /// within [`Options::max_product`], instead of combining them pairwise.
    pub join: bool,
    /// The entries a plan may have in all: past it, the plan is refused (and a join given up
    /// for pairwise combination). At about 32 bytes an entry, 16M is half a gigabyte.
    pub max_entries: usize,
    /// The most levels a packet may pass: a plan sure to pass more is refused as soon as it is
    /// (every level of an RFC plan is on one chain, so the levels made so far are a lower bound
    /// on its worst path).
    pub max_path: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            narrow: 16,
            max_product: 4_000_000,
            dense: 1_000_000,
            expand: 1 << 20,
            fuse: true,
            join: true,
            max_entries: 16 << 20,
            max_path: usize::MAX,
        }
    }
}

/// Why no plan was made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A combination's cross product is beyond [`Options::max_product`].
    Product {
        /// Which.
        stage: String,
        /// How big.
        product: usize,
    },
    /// The table is malformed.
    Malformed(String),
    /// The plan would have more than [`Options::max_entries`] entries.
    Entries {
        /// How many it had when refused.
        entries: usize,
    },
    /// The plan would pass more than [`Options::max_path`] levels.
    Path {
        /// At least how many.
        levels: usize,
    },
    /// An earlier candidate made the same field levels with the same options for the rest:
    /// the same plan.
    Same,
}

/// What decides a plan once its field levels are made: each level's name, key and entries, and
/// the options the rest depends on. Two candidates alike in it make the same plan.
type Signature = (Vec<(String, Vec<Part>, usize)>, bool, usize, usize, bool);

/// What a stage of the plan came to, for sizing.
#[derive(Clone, Debug)]
pub struct Stage {
    /// Which.
    pub name: String,
    /// Classes out.
    pub classes: usize,
    /// Levels it took.
    pub levels: usize,
    /// Entries over its levels.
    pub entries: usize,
}

/// A group of fields looked at, and its classes.
pub(crate) struct Group {
    /// Fields covered, as a bit mask.
    pub(crate) covered: u32,
    /// Class id -> rule set.
    pub(crate) classes: Vec<Bits>,
    /// The register holding the class id; `None` if there is one class only (nothing to look
    /// up: every packet is in it).
    pub(crate) reg: Option<Reg>,
}

/// Two fields' classes together, for a fused level.
pub(crate) struct Fusion {
    /// Class id -> rule set.
    pub(crate) classes: Vec<Bits>,
    /// Each field's values, per its own class.
    pub(crate) values: [Vec<Vec<Interval>>; 2],
    /// Per pair of the fields' classes: the class they fuse to, and how many value pairs.
    pub(crate) cross: Vec<(usize, usize, u32, u128)>,
    /// The class with the most value pairs: the miss.
    pub(crate) common: u32,
}

/// Where a stage's levels go next: patched once the next stage exists.
const CONTINUE: LevelId = usize::MAX;

pub(crate) struct Planner<'t, A> {
    table: &'t Table<A>,
    words: usize,
    options: &'t Options,
    levels: Vec<Level<A>>,
    /// Per stage, its first level (if it has any).
    stages: Vec<Option<LevelId>>,
    report: Vec<Stage>,
    universal: HashMap<u32, Bits>,
    /// Whether a level already ends with the action.
    ended: bool,
    /// Entries over the levels made so far.
    total: usize,
}

impl<'t, A: Clone + Eq + Hash> Planner<'t, A> {
    /// A planner for `table`.
    pub(crate) fn new(table: &'t Table<A>, options: &'t Options) -> Self {
        Planner {
            table,
            words: table.rules.len().div_ceil(64).max(1),
            options,
            levels: Vec::new(),
            stages: Vec::new(),
            report: Vec::new(),
            universal: HashMap::new(),
            ended: false,
            total: 0,
        }
    }

    /// The table's default action.
    pub(crate) fn table_default(&self) -> A {
        self.table.default.clone()
    }

    fn all_fields(&self) -> u32 {
        (1u32 << self.table.fields.len()) - 1
    }

    /// The rules that hold for every value of every field outside `covered`.
    fn universal_outside(&mut self, covered: u32) -> &Bits {
        let (table, words) = (self.table, self.words);
        self.universal.entry(covered).or_insert_with(|| {
            let mut bits = vec![0; words];
            for (i, rule) in table.rules.iter().enumerate() {
                let any = rule
                    .matches
                    .iter()
                    .zip(&table.fields)
                    .enumerate()
                    .all(|(f, (set, field))| covered & 1 << f != 0 || set.is_any(field.width));
                if any {
                    bits[i / 64] |= 1 << (i % 64);
                }
            }
            bits
        })
    }

    /// Cut `bits` after its first rule that holds whatever the fields outside `covered` are.
    pub(crate) fn truncate(&mut self, mut bits: Bits, covered: u32) -> Bits {
        let universal = self.universal_outside(covered);
        if let Some(winner) = first(&and(&bits, universal)) {
            keep_through(&mut bits, winner);
        }
        bits
    }

    /// The action of a class whose fields are all looked at: its first rule's, or the default.
    pub(crate) fn action_of(&self, bits: &Bits) -> A {
        first(bits).map_or_else(
            || self.table.default.clone(),
            |i| self.table.rules[i].action.clone(),
        )
    }

    /// Refuse the plan if its entries are past [`Options::max_entries`].
    fn within_budget(&self) -> Result<(), Refusal> {
        if self.total > self.options.max_entries {
            return Err(Refusal::Entries {
                entries: self.total,
            });
        }
        Ok(())
    }

    fn push_level(&mut self, level: Level<A>) -> LevelId {
        self.total += level.entries.len();
        self.levels.push(level);
        self.levels.len() - 1
    }

    /// Field `f`'s elementary intervals, merged where adjacent ones share a class, and its
    /// classes: a sweep over the boundaries of every rule's intervals on `f`.
    pub(crate) fn elementary(&mut self, f: usize) -> (Vec<Bits>, Vec<(Interval, u32)>) {
        let field = self.table.fields[f];
        let covered = 1u32 << f;
        let mut any = vec![0u64; self.words];
        let mut edges: BTreeMap<u128, (Vec<usize>, Vec<usize>)> = BTreeMap::new();
        edges.entry(0).or_default();
        for (i, rule) in self.table.rules.iter().enumerate() {
            let set = &rule.matches[f];
            if set.is_any(field.width) {
                any[i / 64] |= 1 << (i % 64);
                continue;
            }
            for iv in set.intervals() {
                edges.entry(iv.lo).or_default().0.push(i);
                if iv.hi < max_of(field.width) {
                    edges.entry(iv.hi + 1).or_default().1.push(i);
                }
            }
        }
        let points: Vec<u128> = edges.keys().copied().collect();
        let mut current = any;
        let mut ids: HashMap<Bits, u32> = HashMap::new();
        let mut classes: Vec<Bits> = Vec::new();
        let mut intervals: Vec<(Interval, u32)> = Vec::new();
        for (n, at) in points.iter().enumerate() {
            let (starts, ends) = &edges[at];
            for &i in ends {
                current[i / 64] &= !(1 << (i % 64));
            }
            for &i in starts {
                current[i / 64] |= 1 << (i % 64);
            }
            let hi = points
                .get(n + 1)
                .map_or(max_of(field.width), |next| next - 1);
            let bits = self.truncate(current.clone(), covered);
            let id = *ids.entry(bits.clone()).or_insert_with(|| {
                classes.push(bits);
                u32::try_from(classes.len() - 1).unwrap_or(u32::MAX)
            });
            match intervals.last_mut() {
                Some((last, last_id)) if *last_id == id => last.hi = hi,
                _ => intervals.push((Interval { lo: *at, hi }, id)),
            }
        }
        (classes, intervals)
    }

    /// Field `f`'s miss: the class with the most entries to spare.
    pub(crate) fn field_default(&self, f: usize, intervals: &[(Interval, u32)]) -> u32 {
        let field = self.table.fields[f];
        let cost = |iv: &Interval| -> u128 {
            if field.width <= self.options.narrow {
                iv.hi - iv.lo + 1
            } else {
                pieces(iv.lo, iv.hi, field.width).len() as u128
            }
        };
        let mut weight: HashMap<u32, u128> = HashMap::new();
        for (iv, id) in intervals {
            *weight.entry(*id).or_default() += cost(iv);
        }
        weight
            .iter()
            .max_by_key(|(id, w)| (**w, std::cmp::Reverse(**id)))
            .map_or(0, |(id, _)| *id)
    }

    /// Phase 0 for field `f`: its classes, and the levels that look them up into `reg`.
    fn field(&mut self, f: usize, reg: Reg) -> Group {
        let field = self.table.fields[f];
        let covered = 1u32 << f;
        let (classes, intervals) = self.elementary(f);
        if classes.len() == 1 {
            self.stages.push(None);
            self.report.push(Stage {
                name: field.name.to_string(),
                classes: 1,
                levels: 0,
                entries: 0,
            });
            return Group {
                covered,
                classes,
                reg: None,
            };
        }
        let default = self.field_default(f, &intervals);
        let first_level = self.levels.len();
        let (levels, entries) = self.field_levels(f, reg, &intervals, default);
        self.report.push(Stage {
            name: field.name.to_string(),
            classes: classes.len(),
            levels,
            entries,
        });
        self.stages.push(Some(first_level));
        Group {
            covered,
            classes,
            reg: Some(reg),
        }
    }

    /// Fields `f` and `g`'s classes together.
    pub(crate) fn fusion_of(&mut self, f: usize, g: usize) -> Fusion {
        let covered = 1u32 << f | 1u32 << g;
        let (cf, ivf) = self.elementary(f);
        let (cg, ivg) = self.elementary(g);
        let span = |iv: &Interval| iv.hi - iv.lo + 1;
        // Values per class, per field.
        let mut vf: Vec<Vec<Interval>> = vec![Vec::new(); cf.len()];
        for (iv, id) in &ivf {
            vf[*id as usize].push(*iv);
        }
        let mut vg: Vec<Vec<Interval>> = vec![Vec::new(); cg.len()];
        for (iv, id) in &ivg {
            vg[*id as usize].push(*iv);
        }
        let size = |ivs: &Vec<Interval>| ivs.iter().map(span).sum::<u128>();
        let mut ids: HashMap<Bits, u32> = HashMap::new();
        let mut classes: Vec<Bits> = Vec::new();
        let mut cross: Vec<(usize, usize, u32, u128)> = Vec::new();
        for (a, ba) in cf.iter().enumerate() {
            for (b, bb) in cg.iter().enumerate() {
                let bits = self.truncate(and(ba, bb), covered);
                let id = *ids.entry(bits.clone()).or_insert_with(|| {
                    classes.push(bits);
                    u32::try_from(classes.len() - 1).unwrap_or(u32::MAX)
                });
                cross.push((a, b, id, size(&vf[a]) * size(&vg[b])));
            }
        }
        let mut weight: HashMap<u32, u128> = HashMap::new();
        for (_, _, id, n) in &cross {
            *weight.entry(*id).or_default() += n;
        }
        let common = weight
            .iter()
            .max_by_key(|(id, w)| (**w, std::cmp::Reverse(**id)))
            .map_or(0, |(id, _)| *id);
        Fusion {
            classes,
            values: [vf, vg],
            cross,
            common,
        }
    }

    /// Phase 0 for fields `f` and `g` together: one exact level over both values, into `reg`.
    /// Entries are the value pairs whose class isn't the most common one, enumerated class pair
    /// by class pair.
    fn fused(&mut self, f: usize, g: usize, reg: Reg) -> Group {
        let covered = 1u32 << f | 1u32 << g;
        let Fusion {
            classes,
            values: [vf, vg],
            cross,
            common,
        } = self.fusion_of(f, g);
        let (wf, wg) = (self.table.fields[f], self.table.fields[g]);
        let key = vec![
            Part::Field {
                field: f,
                len: wf.width,
            },
            Part::Field {
                field: g,
                len: wg.width,
            },
        ];
        let mut entries = Entries::for_key(&key, &self.table.fields);
        for (a, b, id, _) in cross.iter().filter(|c| c.2 != common) {
            for x in vf[*a].iter().flat_map(|iv| iv.lo..=iv.hi) {
                for y in vg[*b].iter().flat_map(|iv| iv.lo..=iv.hi) {
                    entries.insert(&[x, y], Step::write_goto(reg, *id, CONTINUE));
                }
            }
        }
        let n = entries.len();
        let id = self.push_level(Level {
            name: format!("{}+{} (exact)", wf.name, wg.name),
            key,
            entries,
            miss: Step::write_goto(reg, common, CONTINUE),
        });
        self.stages.push(Some(id));
        self.report.push(Stage {
            name: format!("{}+{}", wf.name, wg.name),
            classes: classes.len(),
            levels: 1,
            entries: n,
        });
        Group {
            covered,
            classes,
            reg: Some(reg),
        }
    }

    /// The entries [`Planner::fused`] would make for `f` and `g`, without making them.
    pub(crate) fn fused_entries(&mut self, f: usize, g: usize) -> u128 {
        let covered = 1u32 << f | 1u32 << g;
        let (cf, ivf) = self.elementary(f);
        let (cg, ivg) = self.elementary(g);
        let mut sf = vec![0u128; cf.len()];
        for (iv, id) in &ivf {
            sf[*id as usize] += iv.hi - iv.lo + 1;
        }
        let mut sg = vec![0u128; cg.len()];
        for (iv, id) in &ivg {
            sg[*id as usize] += iv.hi - iv.lo + 1;
        }
        let mut weight: HashMap<Bits, u128> = HashMap::new();
        for (a, ba) in cf.iter().enumerate() {
            for (b, bb) in cg.iter().enumerate() {
                let bits = self.truncate(and(ba, bb), covered);
                *weight.entry(bits).or_default() += sf[a] * sg[b];
            }
        }
        let total: u128 = weight.values().sum();
        total - weight.values().max().copied().unwrap_or(0)
    }

    /// The pair of fields to fuse, if any: the narrowest field with the other narrow field
    /// (at most 24 bits of key together) that takes the fewest entries, if that is within the
    /// expansion cap.
    fn fusion(&mut self) -> Option<(usize, usize)> {
        let fields = self.table.fields.clone();
        let narrow: Vec<usize> = (0..fields.len())
            .filter(|&f| fields[f].width <= self.options.narrow)
            .collect();
        let &first = narrow.iter().min_by_key(|&&f| fields[f].width)?;
        let cap = self.options.expand as u128;
        narrow
            .iter()
            .copied()
            .filter(|&g| {
                g != first && u32::from(fields[first].width) + u32::from(fields[g].width) <= 24
            })
            .map(|g| (self.fused_entries(first, g), g))
            .filter(|(n, _)| *n <= cap)
            .min()
            .map(|(_, g)| (first.min(g), first.max(g)))
    }

    /// The join's entries: `emit(class per group, action)` for every tuple of classes whose
    /// first shared rule's action isn't the default. `false` if the enumeration passed
    /// [`Options::max_product`] or `emit` asked to stop (by returning `false`).
    pub(crate) fn join_each(
        &mut self,
        groups: &[Group],
        emit: &mut dyn FnMut(&[u32], &A) -> bool,
    ) -> bool {
        let default = self.table.default.clone();
        // Rule -> the classes holding it, per group: dense, by rule.
        let rules = self.table.rules.len();
        let holders: Vec<Vec<Vec<u32>>> = groups
            .iter()
            .map(|g| {
                let mut index: Vec<Vec<u32>> = vec![Vec::new(); rules];
                for (id, bits) in g.classes.iter().enumerate() {
                    for rule in ones(bits) {
                        if let Some(holding) = index.get_mut(rule) {
                            holding.push(u32::try_from(id).unwrap_or(u32::MAX));
                        }
                    }
                }
                index
            })
            .collect();
        // Per depth: the rules that hold whatever the fields not yet looked at are.
        let universals: Vec<Bits> = (0..groups.len())
            .map(|g| {
                let covered = groups[..=g].iter().fold(0, |c, group| c | group.covered);
                self.universal_outside(covered).clone()
            })
            .collect();
        // Per depth, the rules the classes picked so far share; reused, not allocated per tuple.
        let mut shared: Vec<Bits> = vec![vec![u64::MAX; self.words]; groups.len() + 1];
        let mut picked = vec![0u32; groups.len()];
        let mut walk = Walk {
            groups,
            universals: &universals,
            budget: self.options.max_product,
        };
        for (rule, r) in self.table.rules.iter().enumerate() {
            if r.action == default {
                continue;
            }
            let lists: Vec<&[u32]> = holders.iter().map(|h| h[rule].as_slice()).collect();
            if lists.iter().any(|l| l.is_empty()) {
                continue;
            }
            let mut emit_rule = |picked: &[u32]| emit(picked, &r.action);
            if !walk.from(0, rule, &lists, &mut shared, &mut picked, &mut emit_rule) {
                return false;
            }
        }
        true
    }

    /// One level over every group's register, ending with the action: `None` if its
    /// enumeration would pass [`Options::max_product`].
    ///
    /// The miss is the table's default. A tuple of classes needs an entry only if its first
    /// shared rule's action isn't the default; such tuples are enumerated rule by rule, from the
    /// classes holding the rule in each group, and kept only where that rule is the first they
    /// share. Rules a class truncated away are dead in it, so first shared is first match.
    fn join(&mut self, groups: &[Group]) -> Option<LevelId> {
        let default = self.table.default.clone();
        let key: Vec<Part> = groups.iter().filter_map(|g| g.reg.map(Part::Reg)).collect();
        let mut entries = Entries::for_key(&key, &self.table.fields);
        let budget = self.options.max_entries.saturating_sub(self.total);
        let mut values: Vec<u128> = Vec::with_capacity(groups.len());
        // An entry's step is its action's: a few, interned once each.
        let mut ids: Vec<(A, u32)> = Vec::new();
        let done = self.join_each(groups, &mut |picked, action| {
            values.clear();
            values.extend(
                groups
                    .iter()
                    .zip(picked)
                    .filter(|(group, _)| group.reg.is_some())
                    .map(|(_, &id)| u128::from(id)),
            );
            let id = if let Some((_, id)) = ids.iter().find(|(a, _)| a == action) {
                *id
            } else {
                let id = entries.intern(Step::done(action.clone()));
                ids.push((action.clone(), id));
                id
            };
            entries.insert_interned(&values, id);
            entries.len() <= budget
        });
        if !done {
            return None;
        }
        let n = entries.len();
        let id = self.push_level(Level {
            name: "join".to_string(),
            key,
            entries,
            miss: Step::done(default),
        });
        self.report.push(Stage {
            name: "join".to_string(),
            classes: 0,
            levels: 1,
            entries: n,
        });
        Some(id)
    }

    /// The levels classifying field `f` into `reg`, all but the `default` class's values:
    /// how many levels, and entries.
    fn field_levels(
        &mut self,
        f: usize,
        reg: Reg,
        intervals: &[(Interval, u32)],
        default: u32,
    ) -> (usize, usize) {
        let field = self.table.fields[f];
        let first_level = self.levels.len();
        if field.width <= self.options.narrow {
            let key = vec![Part::Field {
                field: f,
                len: field.width,
            }];
            let mut entries = Entries::for_key(&key, &self.table.fields);
            for (iv, id) in intervals.iter().filter(|(_, id)| *id != default) {
                for v in iv.lo..=iv.hi {
                    entries.insert(&[v], Step::write_goto(reg, *id, CONTINUE));
                }
            }
            let n = entries.len();
            self.push_level(Level {
                name: format!("{} (exact)", field.name),
                key,
                entries,
                miss: Step::write_goto(reg, default, CONTINUE),
            });
            (1, n)
        } else {
            // The pieces, by length; then the lengths to key levels on (controlled prefix
            // expansion: a piece goes to the shortest chosen length at least its own, as
            // 2^(target - length) entries).
            let mut by_len: BTreeMap<u8, Vec<(u128, u32)>> = BTreeMap::new();
            for (iv, id) in intervals.iter().filter(|(_, id)| *id != default) {
                for (lo, len) in pieces(iv.lo, iv.hi, field.width) {
                    by_len.entry(len).or_default().push((lo, *id));
                }
            }
            let counts: Vec<(u8, usize)> = by_len.iter().map(|(l, v)| (*l, v.len())).collect();
            let targets = expansion_targets(&counts, self.options.expand);
            let mut levels: BTreeMap<std::cmp::Reverse<u8>, Entries<A>> = BTreeMap::new();
            for (len, pieces) in by_len {
                let target = targets
                    .iter()
                    .copied()
                    .find(|&t| t >= len)
                    .unwrap_or_else(|| unreachable!("the longest length is a target"));
                let step = 1u128 << (field.width - target);
                let copies = 1u128 << (target - len);
                let fields = &self.table.fields;
                let level = levels.entry(std::cmp::Reverse(target)).or_insert_with(|| {
                    Entries::for_key(
                        &[Part::Field {
                            field: f,
                            len: target,
                        }],
                        fields,
                    )
                });
                for (lo, id) in pieces {
                    for k in 0..copies {
                        level.insert(&[lo + k * step], Step::write_goto(reg, id, CONTINUE));
                    }
                }
            }
            let count = levels.len();
            let mut n = 0;
            for (k, (std::cmp::Reverse(len), entries)) in levels.into_iter().enumerate() {
                n += entries.len();
                let next = first_level + k + 1;
                let miss = if k + 1 == count {
                    Step::write_goto(reg, default, CONTINUE)
                } else {
                    Step::goto(next)
                };
                self.push_level(Level {
                    name: format!("{} /{len}", field.name),
                    key: vec![Part::Field { field: f, len }],
                    entries,
                    miss,
                });
            }
            (count, n)
        }
    }

    /// Cross two groups into one: classes of both, looked up by an exact level on their
    /// registers into `a`'s register. With every field covered, the level ends with the action.
    ///
    /// Sparse: the rules in every class of both sides (the core) are in every crossing, so a
    /// pair sharing no other rule crosses to the core exactly. The core is the miss, and only
    /// pairs sharing a non-core rule are enumerated, through an index from rules to classes.
    fn combine(&mut self, a: &Group, b: &Group) -> Result<Group, Refusal> {
        let covered = a.covered | b.covered;
        let name = format!("{} x {}", self.names(a.covered), self.names(b.covered));
        // With one side constant, nothing to look up: the other side's ids now name the
        // crossed classes.
        let (ra, rb) = match (a.reg, b.reg) {
            (Some(ra), Some(rb)) => (ra, rb),
            (Some(r), None) | (None, Some(r)) => {
                let (other, one) = if a.reg.is_some() { (a, b) } else { (b, a) };
                let relabeled = other
                    .classes
                    .iter()
                    .map(|c| self.truncate(and(c, &one.classes[0]), covered))
                    .collect();
                self.stages.push(None);
                return Ok(Group {
                    covered,
                    classes: relabeled,
                    reg: Some(r),
                });
            }
            (None, None) => {
                let bits = self.truncate(and(&a.classes[0], &b.classes[0]), covered);
                self.stages.push(None);
                return Ok(Group {
                    covered,
                    classes: vec![bits],
                    reg: None,
                });
            }
        };
        let dense = a.classes.len() * b.classes.len() <= self.options.dense;
        let (classes, pairs) = self.cross(a, b, covered, dense, &name)?;
        // The miss: the core, when sparse (the pairs not enumerated cross to it); else the most
        // common result.
        let key = vec![Part::Reg(ra), Part::Reg(rb)];
        let mut entries = Entries::for_key(&key, &self.table.fields);
        let miss = if covered == self.all_fields() {
            let actions: Vec<A> = classes.iter().map(|c| self.action_of(c)).collect();
            let common = if dense {
                most_common(pairs.iter().map(|(_, id)| &actions[*id as usize]))
                    .unwrap_or(&actions[0])
                    .clone()
            } else {
                actions[0].clone()
            };
            for ((ia, ib), id) in &pairs {
                let action = &actions[*id as usize];
                if *action != common {
                    entries.insert(
                        &[u128::from(*ia), u128::from(*ib)],
                        Step::done(action.clone()),
                    );
                }
            }
            self.ended = true;
            Step::done(common)
        } else {
            let common = if dense {
                most_common(pairs.iter().map(|(_, id)| id)).map_or(0, |id| *id)
            } else {
                0
            };
            for ((ia, ib), id) in &pairs {
                if *id != common {
                    entries.insert(
                        &[u128::from(*ia), u128::from(*ib)],
                        Step::write_goto(ra, *id, CONTINUE),
                    );
                }
            }
            Step::write_goto(ra, common, CONTINUE)
        };
        let n = entries.len();
        let id = self.push_level(Level {
            name: name.clone(),
            key,
            entries,
            miss,
        });
        self.stages.push(Some(id));
        self.report.push(Stage {
            name,
            classes: classes.len(),
            levels: 1,
            entries: n,
        });
        Ok(Group {
            covered,
            classes,
            reg: Some(ra),
        })
    }

    /// The classes two groups cross to, and the pairs enumerated: every pair if `dense`, else
    /// those sharing a non-core rule. Class 0 is the core's.
    pub(crate) fn cross(
        &mut self,
        a: &Group,
        b: &Group,
        covered: u32,
        dense: bool,
        name: &str,
    ) -> Result<(Vec<Bits>, Vec<Pair>), Refusal> {
        let core = a
            .classes
            .iter()
            .chain(&b.classes)
            .fold(vec![u64::MAX; self.words], |acc, c| and(&acc, c));
        // Rule -> the classes of `b` holding it, for rules outside the core.
        let mut holders: HashMap<usize, Vec<u32>> = HashMap::new();
        for (ib, bits) in b.classes.iter().enumerate() {
            for rule in ones(bits).filter(|&r| core[r / 64] & 1 << (r % 64) == 0) {
                holders
                    .entry(rule)
                    .or_default()
                    .push(u32::try_from(ib).unwrap_or(u32::MAX));
            }
        }
        let core_bits = self.truncate(core, covered);
        let mut ids: HashMap<Bits, u32> = HashMap::from([(core_bits.clone(), 0)]);
        let mut classes: Vec<Bits> = vec![core_bits];
        let mut pairs: Vec<Pair> = Vec::new();
        let mut seen = vec![u32::MAX; b.classes.len()];
        for (ia, ba) in a.classes.iter().enumerate() {
            let ia32 = u32::try_from(ia).unwrap_or(u32::MAX);
            // Dense: every pair. Sparse: the pairs sharing a non-core rule.
            let candidates: Vec<u32> = if dense {
                (0..u32::try_from(b.classes.len()).unwrap_or(u32::MAX)).collect()
            } else {
                let mut out = Vec::new();
                for rule in ones(ba) {
                    for &ib in holders.get(&rule).map_or(&[][..], Vec::as_slice) {
                        if seen[ib as usize] != ia32 {
                            seen[ib as usize] = ia32;
                            out.push(ib);
                        }
                    }
                }
                out
            };
            for ib in candidates {
                {
                    if pairs.len() >= self.options.max_product {
                        return Err(Refusal::Product {
                            stage: name.to_string(),
                            product: pairs.len(),
                        });
                    }
                    let bits = self.truncate(and(ba, &b.classes[ib as usize]), covered);
                    let id = *ids.entry(bits.clone()).or_insert_with(|| {
                        classes.push(bits);
                        u32::try_from(classes.len() - 1).unwrap_or(u32::MAX)
                    });
                    pairs.push(((ia32, ib), id));
                }
            }
        }
        Ok((classes, pairs))
    }

    /// After the last combination: the action, if it is constant; else, if no level ends with
    /// it yet, a level looking it up from the last group's register.
    fn finish(&mut self, last: Option<Group>) -> Option<A> {
        let all = self.all_fields();
        let group = last?;
        let Some(reg) = group.reg else {
            let bits = self.truncate(group.classes[0].clone(), all);
            return Some(self.action_of(&bits));
        };
        if self.ended {
            return None;
        }
        let actions: Vec<A> = group
            .classes
            .iter()
            .map(|c| {
                let bits = self.truncate(c.clone(), all);
                self.action_of(&bits)
            })
            .collect();
        let common =
            most_common(actions.iter()).map_or_else(|| self.table.default.clone(), Clone::clone);
        let key = vec![Part::Reg(reg)];
        let mut entries = Entries::for_key(&key, &self.table.fields);
        for (id, a) in actions.iter().enumerate().filter(|(_, a)| **a != common) {
            entries.insert(&[id as u128], Step::done(a.clone()));
        }
        let id = self.push_level(Level {
            name: "action".to_string(),
            key,
            entries,
            miss: Step::done(common),
        });
        self.stages.push(Some(id));
        None
    }

    fn names(&self, covered: u32) -> String {
        self.table
            .fields
            .iter()
            .enumerate()
            .filter(|(f, _)| covered & 1 << f != 0)
            .map(|(_, field)| field.name)
            .collect::<Vec<_>>()
            .join("+")
    }
}

/// The prefix lengths to key a wide field's levels on: the fewest that keep the entries
/// within `cap`, and among those the fewest entries. `counts` is the pieces per length, sorted
/// by length. The longest length is always a target. A piece of length `l` costs
/// `2^(t - l)` entries at the shortest target `t >= l`.
pub(crate) fn expansion_targets(counts: &[(u8, usize)], cap: usize) -> Vec<u8> {
    let k = counts.len();
    if k == 0 {
        return Vec::new();
    }
    // cost(p, i): pieces of lengths p+1..=i expanded to length i. Saturating: anything past
    // the cap is as bad as infinite.
    let cost = |p: usize, i: usize| -> usize {
        counts[p + 1..=i].iter().fold(0usize, |sum, &(len, n)| {
            let shift = u32::from(counts[i].0 - len);
            let each = 1usize.checked_shl(shift).unwrap_or(usize::MAX);
            sum.saturating_add(n.saturating_mul(each))
        })
    };
    // best[m][i]: least entries covering lengths 0..=i with m targets, the last at i; and the
    // previous target.
    let mut best = vec![vec![(usize::MAX, usize::MAX); k]; k + 1];
    for i in 0..k {
        let all = counts[..=i].iter().fold(0usize, |sum, &(len, n)| {
            let each = 1usize
                .checked_shl(u32::from(counts[i].0 - len))
                .unwrap_or(usize::MAX);
            sum.saturating_add(n.saturating_mul(each))
        });
        best[1][i] = (all, usize::MAX);
    }
    for m in 2..=k {
        for i in m - 1..k {
            for p in m - 2..i {
                let (before, _) = best[m - 1][p];
                if before == usize::MAX {
                    continue;
                }
                let total = before.saturating_add(cost(p, i));
                if total < best[m][i].0 {
                    best[m][i] = (total, p);
                }
            }
        }
    }
    let m = (1..=k).find(|&m| best[m][k - 1].0 <= cap).unwrap_or(k);
    let mut targets = Vec::with_capacity(m);
    let (mut at, mut left) = (k - 1, m);
    while left > 0 {
        targets.push(counts[at].0);
        let (_, previous) = best[left][at];
        left -= 1;
        if left == 0 {
            break;
        }
        at = previous;
    }
    targets.sort_unstable();
    targets
}

/// Disjoint aligned prefixes covering `lo..=hi` of a `width`-bit field: `(value, length)`.
#[must_use]
pub fn pieces(mut lo: u128, hi: u128, width: u8) -> Vec<(u128, u8)> {
    let mut out = Vec::new();
    loop {
        // The largest aligned block at `lo` that fits.
        let align = if lo == 0 {
            u32::from(width)
        } else {
            lo.trailing_zeros().min(u32::from(width))
        };
        let mut size_log = align;
        while size_log > 0 && (size_log >= 128 || lo + ((1u128 << size_log) - 1) > hi) {
            size_log -= 1;
        }
        let len = width - u8::try_from(size_log).unwrap_or(width);
        out.push((lo, len));
        let end = if size_log >= 128 {
            u128::MAX
        } else {
            lo + ((1u128 << size_log) - 1)
        };
        if end >= hi {
            return out;
        }
        lo = end + 1;
    }
}

/// Chain the stages: each level's `CONTINUE` goes to the next stage's first level. Returns the
/// first stages' first levels, in order.
fn chain<A>(levels: &mut [Level<A>], stages: &[Option<LevelId>]) -> Vec<LevelId> {
    let firsts: Vec<LevelId> = stages.iter().filter_map(|s| *s).collect();
    let mut owner = vec![0usize; levels.len()];
    for (k, &start) in firsts.iter().enumerate() {
        let end = firsts.get(k + 1).copied().unwrap_or(levels.len());
        for o in &mut owner[start..end] {
            *o = k;
        }
    }
    for (id, level) in levels.iter_mut().enumerate() {
        let next = firsts.get(owner[id] + 1).copied();
        for step in level
            .entries
            .steps_mut()
            .chain(std::iter::once(&mut level.miss))
        {
            if matches!(step.then, Then::Goto(CONTINUE)) {
                step.then = next.map_or_else(
                    || unreachable!("the last stage ends with an action"),
                    Then::Goto,
                );
            }
        }
    }
    firsts
}

/// A plan for `table`, and what its stages came to.
///
/// # Errors
///
/// If the table is malformed, or a combination is too big.
pub fn plan<A: Clone + Eq + Hash>(
    table: &Table<A>,
    options: &Options,
) -> Result<(Plan<A>, Vec<Stage>), Refusal> {
    plan_unless(table, options, &mut HashSet::new())
}

/// [`plan`], refused ([`Refusal::Same`]) if its field levels' [`Signature`] is in `seen`; else
/// it is added.
fn plan_unless<A: Clone + Eq + Hash>(
    table: &Table<A>,
    options: &Options,
    seen: &mut HashSet<Signature>,
) -> Result<(Plan<A>, Vec<Stage>), Refusal> {
    table.check().map_err(Refusal::Malformed)?;
    let fields: Vec<Field> = table.fields.clone();
    let mut planner = Planner::new(table, options);
    let fusion = if options.fuse { planner.fusion() } else { None };
    let mut groups: Vec<Group> = Vec::new();
    for f in 0..fields.len() {
        let reg = u8::try_from(f).unwrap_or(u8::MAX);
        match fusion {
            Some((a, b)) if f == a => groups.push(planner.fused(a, b, reg)),
            Some((_, b)) if f == b => {}
            _ => groups.push(planner.field(f, reg)),
        }
    }
    planner.within_budget()?;
    let signature: Signature = (
        planner
            .levels
            .iter()
            .map(|l| (l.name.clone(), l.key.clone(), l.entries.len()))
            .collect(),
        options.join,
        options.dense,
        options.max_product,
        options.fuse,
    );
    if !seen.insert(signature) {
        return Err(Refusal::Same);
    }
    // The field levels are on the chain, and so is at least one more level if two groups have
    // classes to combine.
    let combining = usize::from(groups.iter().filter(|g| g.reg.is_some()).count() > 1);
    if planner.levels.len() + combining > options.max_path {
        return Err(Refusal::Path {
            levels: planner.levels.len() + combining,
        });
    }
    // One join over every group, if its enumeration is small enough; else combine pairwise.
    if options.join
        && groups.iter().filter(|g| g.reg.is_some()).count() > 2
        && let Some(level) = planner.join(&groups)
    {
        planner.stages.push(Some(level));
        planner.ended = true;
        groups.clear();
    }
    // Combine, smallest product first.
    while groups.len() > 1 {
        let mut best = (usize::MAX, 0, 1);
        for i in 0..groups.len() {
            for j in i + 1..groups.len() {
                let product = groups[i].classes.len() * groups[j].classes.len();
                if product < best.0 {
                    best = (product, i, j);
                }
            }
        }
        let b = groups.remove(best.2);
        let a = groups.remove(best.1);
        groups.push(planner.combine(&a, &b)?);
        planner.within_budget()?;
        if planner.levels.len() + usize::from(groups.len() > 1) > options.max_path {
            return Err(Refusal::Path {
                levels: planner.levels.len(),
            });
        }
    }
    // Empty if joined: the join ends with the action.
    let last = groups.pop();
    let entry_action = planner.finish(last);
    let firsts = chain(&mut planner.levels, &planner.stages);
    let entry = match (entry_action, firsts.first()) {
        (Some(action), _) => Step::done(action),
        (None, Some(&start)) => Step::goto(start),
        (None, None) => Step::done(table.default.clone()),
    };
    let registers = vec![32; fields.len()];
    Ok((
        Plan {
            fields,
            levels: planner.levels,
            entry,
            registers,
        },
        planner.report,
    ))
}

/// The options [`plan_within`] tries, in order: today's defaults first, then fields of more than
/// eight bits (ports too) as prefix lengths, each a level of its own (a longest-prefix match:
/// a range becomes a few prefixes, not every value), with less or more of them expanded back
/// together, joined or combined pairwise. Expansion trades entries for levels; a join trades a
/// cross product's entries for fewer levels. The expansion caps are absolute, so small ones
/// (256, 1024) are there for small tables (a cut's buckets): under a large cap, a table of a
/// few rules expands its ports almost back to exact values.
#[must_use]
pub fn candidates() -> Vec<Options> {
    let mut candidates = vec![Options::default()];
    for join in [false, true] {
        for expand in [1 << 12, 0, 1 << 8, 1 << 10, 1 << 16, 1 << 20] {
            candidates.push(Options {
                narrow: 8,
                expand,
                join,
                ..Options::default()
            });
        }
    }
    candidates
}

/// Why [`plan_within`] has no plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoFit {
    /// No candidate planned: the defaults' refusal.
    Refused(Refusal),
    /// Every plan made was unfit for the backend: the defaults' plan's reason, or the first's.
    Unfit(Unfit),
}

/// Past this weight, or when it doesn't fit, [`plan_within`] also tries cutting the table
/// ([`crate::cut`]). Below it, a cut's extra groups and lookup aren't worth planning for.
pub const CUT_ABOVE: u128 = 20_000;

/// The weight per rule past which a plan has a cross product to tame, so [`plan_within`] tries
/// cutting it. A plan of field levels and a join of single classes takes a few entries a rule
/// (exact ACLs: about 3 a rule, `notes/.../slice1-step5/RESULTS.md`, "rule counts"), which no
/// cut improves on; ranges' and prefixes' cross products take hundreds to thousands a rule.
pub const CUT_PER_RULE: u128 = 16;

/// The buckets a cut [`plan_within`] tries may have: each is a few groups.
pub const CUT_BUCKETS: usize = 256;

/// The plan of `table` that weighs least on `backend`, of the whole table's ([`plan_whole`])
/// and, if the defaults' plan weighs past [`CUT_ABOVE`] and [`CUT_PER_RULE`] a rule, or doesn't
/// fit, the table's cuts'
/// ([`crate::cut::shapes`]): a front level on a few fields' top bits, then a plan per bucket.
/// Cutting tames the cross product of two fields' classes when the rules don't wildcard the cut
/// field. The cuts are tried before the whole table's other candidates, so that those give up
/// as soon as they pass the best cut's weight.
///
/// # Errors
///
/// [`NoFit`] if neither the whole table nor a cut has a plan `backend` can run: the whole's
/// reason.
pub fn plan_within<A, B>(table: &Table<A>, backend: &B) -> Result<(Plan<A>, Cost), NoFit>
where
    A: Clone + Eq + Hash + Send + Sync,
    B: Backend + Sync,
{
    let mut candidates = whole_candidates(table).into_iter();
    let (mut why, mut seen) = (None, HashSet::new());
    // Is the table heavy: past `CUT_ABOVE`, and past `CUT_PER_RULE` a rule (a cross product
    // to tame, not a plan linear in its rules)? The defaults' plan, its entries capped there: a
    // heavy table's is given up after that many, where planning it whole could take seconds. A
    // plan within the cap is whole, and kept.
    let heavy = CUT_ABOVE.max(CUT_PER_RULE.saturating_mul(table.rules.len() as u128));
    let mut probe = candidates.next().unwrap_or_default();
    probe.max_entries = usize::try_from(heavy).unwrap_or(usize::MAX);
    let mut probe_seen = HashSet::new();
    let mut best = best_of(table, backend, [probe], None, &mut None, &mut probe_seen);
    if best.as_ref().is_none_or(|(_, _, weight)| *weight > heavy) {
        // Heavy, or no fit: the defaults are planned again below, uncapped.
        best = None;
        candidates = whole_candidates(table).into_iter();
        // Fewest buckets first: a light cut early lets the others give up early.
        let mut shapes = crate::cut::shapes(table, CUT_BUCKETS);
        shapes.sort_by_key(|cuts| cuts.iter().map(|c| u32::from(c.bits)).sum::<u32>());
        for cuts in shapes {
            let to_beat = best.as_ref().map(|(_, _, weight)| *weight);
            let Ok((plan, cost)) = crate::cut::plan(table, &cuts, backend, CUT_BUCKETS, to_beat)
            else {
                continue;
            };
            let weight = backend.weigh(&cost);
            let better = best
                .as_ref()
                .is_none_or(|(_, b, w)| (weight, cost.worst_path) < (*w, b.worst_path));
            if better {
                best = Some((plan, cost, weight));
            }
        }
    } else {
        seen = probe_seen;
    }
    best_of(table, backend, candidates, best, &mut why, &mut seen)
        .map(|(plan, cost, _)| (plan, cost))
        .ok_or_else(|| why.unwrap_or(NoFit::Refused(Refusal::Entries { entries: 0 })))
}

/// The whole table's candidates: the defaults alone for a table of no rules (every candidate
/// plans its default action alone), else [`candidates`].
fn whole_candidates<A>(table: &Table<A>) -> Vec<Options> {
    if table.rules.is_empty() {
        vec![Options::default()]
    } else {
        candidates()
    }
}

/// The plan of `table` that weighs least on `backend` ([`Backend::weigh`]), then has the fewest
/// levels on its worst path, of those [`candidates`] make that `backend` can run, and its cost.
/// Each candidate after a fitting plan is capped at that plan's weight in entries
/// ([`Options::max_entries`]: a weight is never less than the entries), so it gives up as soon
/// as it can't do better.
///
/// # Errors
///
/// [`NoFit`] if no candidate makes a plan `backend` can run.
pub fn plan_whole<A: Clone + Eq + Hash, B: Backend>(
    table: &Table<A>,
    backend: &B,
) -> Result<(Plan<A>, Cost), NoFit> {
    let mut why = None;
    best_of(
        table,
        backend,
        whole_candidates(table),
        None,
        &mut why,
        &mut HashSet::new(),
    )
    .map(|(plan, cost, _)| (plan, cost))
    .ok_or_else(|| why.unwrap_or(NoFit::Refused(Refusal::Entries { entries: 0 })))
}

/// The best of `best` and the plans `candidates` make of `table` that `backend` can run, and its
/// weight. Each candidate is capped at the best weight so far, and within `backend`'s path.
/// `why` keeps why candidates failed: an unfit plan says more than a refusal.
fn best_of<A: Clone + Eq + Hash, B: Backend>(
    table: &Table<A>,
    backend: &B,
    candidates: impl IntoIterator<Item = Options>,
    mut best: Option<(Plan<A>, Cost, u128)>,
    why: &mut Option<NoFit>,
    seen: &mut HashSet<Signature>,
) -> Option<(Plan<A>, Cost, u128)> {
    for mut options in candidates {
        options.max_path = backend.max_path();
        if let Some((_, _, weight)) = &best {
            let weight = usize::try_from(*weight).unwrap_or(usize::MAX);
            options.max_entries = options.max_entries.min(weight);
        }
        let plan = match plan_unless(table, &options, seen) {
            Ok((plan, _)) => plan,
            Err(Refusal::Same) => continue,
            Err(refusal) => {
                why.get_or_insert(NoFit::Refused(refusal));
                continue;
            }
        };
        let cost = match backend.assess(&plan) {
            Ok(cost) => cost,
            Err(unfit) => {
                if !matches!(why, Some(NoFit::Unfit(_))) {
                    *why = Some(NoFit::Unfit(unfit));
                }
                continue;
            }
        };
        let weight = backend.weigh(&cost);
        let better = best
            .as_ref()
            .is_none_or(|(_, b, w)| (weight, cost.worst_path) < (*w, b.worst_path));
        if better {
            best = Some((plan, cost, weight));
        }
    }
    best
}
