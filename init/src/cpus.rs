// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Which CPUs the dataplane's roles run on ([`CpuPlan`]), chosen from the machine's topology, the
//! CPUs this process may use and where the NICs are.
//!
//! The data workers busy-poll, so each wants a core of its own: its SMT siblings are left idle,
//! and cores sharing the workers' last-level cache are kept quiet too when there is room
//! elsewhere, so a burst of planning or routing doesn't evict their flow state. The workers take
//! the cores nearest the NICs, packed into as few caches as there are workers for. The control
//! worker takes a core of its own as well, in a cache the workers don't use if there is one.
//! Everything else shares what is left (housekeeping).
//!
//! With too few cores the plan degrades in steps, each said loudly: first SMT siblings share a
//! core, then roles share CPUs.

use std::collections::BTreeMap;

use args::CpuPlan;
use hardware::cpu::CpuTopology;

/// What a plan is made from.
pub(crate) struct Ask<'a> {
    pub(crate) topology: &'a CpuTopology,
    /// The CPUs this process may use (its affinity, within its cpuset), by OS index.
    pub(crate) allowed: &'a [usize],
    /// CPUs near the NICs, by OS index; empty if unknown.
    pub(crate) near: &'a [usize],
    /// Data workers to place; at least one.
    pub(crate) workers: usize,
}

/// A plan, and what about it falls short of the ideal.
pub(crate) struct Planned {
    pub(crate) plan: CpuPlan,
    pub(crate) warnings: Vec<String>,
}

/// A core, as far as this process may use it.
struct Core {
    /// Its allowed PUs, ascending.
    pus: Vec<usize>,
    llc: Option<u64>,
    near: bool,
}

/// Cores grouped by last-level cache, in the order the workers take them: caches with the most
/// cores near the NICs first, then the largest, then by lowest CPU. Cores in a cache by lowest
/// CPU.
fn domains(ask: &Ask<'_>) -> Vec<Vec<Core>> {
    let mut cores: BTreeMap<u64, Core> = BTreeMap::new();
    for &os in ask.allowed {
        // A CPU the scan didn't see is a core of its own, in no cache.
        let (core, llc) = match ask.topology.pus.iter().find(|p| p.os == os) {
            Some(pu) => (pu.core, pu.llc),
            None => (u64::MAX - os as u64, None),
        };
        let entry = cores.entry(core).or_insert(Core {
            pus: Vec::new(),
            llc,
            near: false,
        });
        entry.pus.push(os);
        entry.near |= ask.near.contains(&os);
    }
    let mut by_llc: BTreeMap<Option<u64>, Vec<Core>> = BTreeMap::new();
    for mut core in cores.into_values() {
        core.pus.sort_unstable();
        by_llc.entry(core.llc).or_default().push(core);
    }
    let mut domains: Vec<Vec<Core>> = by_llc.into_values().collect();
    for d in &mut domains {
        d.sort_by_key(|c| c.pus[0]);
    }
    domains.sort_by_key(|d| {
        (
            std::cmp::Reverse(d.iter().filter(|c| c.near).count()),
            std::cmp::Reverse(d.len()),
            d[0].pus[0],
        )
    });
    domains
}

#[allow(clippy::cast_possible_truncation)] // CPU indices are far below 2^32
fn cpus(v: &[usize]) -> Vec<u32> {
    let mut v: Vec<u32> = v.iter().map(|&c| c as u32).collect();
    v.sort_unstable();
    v
}

/// The plan for `ask`, or `None` if no CPU is allowed.
#[allow(clippy::cast_possible_truncation)] // CPU indices are far below 2^32
pub(crate) fn plan(ask: &Ask<'_>) -> Option<Planned> {
    let domains = domains(ask);
    let cores: usize = domains.iter().map(Vec::len).sum();
    let pus: Vec<usize> = {
        // Each core's first CPU, in the workers' order, then the siblings.
        let ordered: Vec<&Core> = domains.iter().flatten().collect();
        let deepest = ordered.iter().map(|c| c.pus.len()).max()?;
        (0..deepest)
            .flat_map(|i| ordered.iter().filter_map(move |c| c.pus.get(i).copied()))
            .collect()
    };
    let w = ask.workers.max(1);
    if cores >= w + 2 {
        return Some(whole_cores(domains, w));
    }
    let warnings;
    let plan = if pus.len() >= w + 2 {
        warnings = vec![format!(
            "{cores} core(s) for {w} data worker(s), the control worker and everything else: \
             they share cores with their SMT siblings, and busy-polling workers slow each other"
        )];
        CpuPlan {
            workers: cpus(&pus[..w]),
            control: pus[pus.len() - 1] as u32,
            housekeeping: cpus(&pus[w..pus.len() - 1]),
            idle: Vec::new(),
        }
    } else {
        warnings = vec![format!(
            "only {} CPU(s) for {w} data worker(s), the control worker and everything else: \
             they share CPUs, and the gateway will not perform as it should",
            pus.len()
        )];
        let last = pus[pus.len() - 1];
        let shared = if pus.len() == 1 {
            &pus[..]
        } else {
            &pus[..pus.len() - 1]
        };
        CpuPlan {
            workers: (0..w).map(|i| shared[i % shared.len()] as u32).collect(),
            control: last as u32,
            housekeeping: vec![last as u32],
            idle: Vec::new(),
        }
    };
    Some(Planned { plan, warnings })
}

/// The plan with a core per data worker, one for the control worker and at least one to share.
#[allow(clippy::cast_possible_truncation)] // CPU indices are far below 2^32
fn whole_cores(mut domains: Vec<Vec<Core>>, w: usize) -> Planned {
    let mut workers = Vec::with_capacity(w);
    let mut idle = Vec::new();
    // Workers take cores in order; remember which caches they use.
    let mut used = vec![false; domains.len()];
    'take: for (d, domain) in domains.iter_mut().enumerate() {
        while !domain.is_empty() {
            if workers.len() == w {
                break 'take;
            }
            let core = domain.remove(0);
            workers.push(core.pus[0]);
            idle.extend_from_slice(&core.pus[1..]);
            used[d] = true;
        }
    }
    // The control worker: the last core of the last cache without workers, else of any cache.
    // There is one: at least two cores are left.
    let free = (0..domains.len())
        .rev()
        .find(|&d| !used[d] && !domains[d].is_empty());
    let d = free.unwrap_or_else(|| {
        (0..domains.len())
            .rev()
            .find(|&d| !domains[d].is_empty())
            .unwrap_or_default()
    });
    let control = domains[d].pop().map_or(0, |core| {
        idle.extend_from_slice(&core.pus[1..]);
        core.pus[0]
    });
    // Everything else: cores in caches without workers, then (only if those are too few) the
    // workers' caches' spare cores.
    let mut housekeeping = Vec::new();
    let mut spare = Vec::new();
    for (d, domain) in domains.iter().enumerate() {
        for core in domain {
            if used[d] {
                spare.extend_from_slice(&core.pus);
            } else {
                housekeeping.extend_from_slice(&core.pus);
            }
        }
    }
    if housekeeping.len() < 2 {
        housekeeping.append(&mut spare);
    }
    idle.append(&mut spare);
    Planned {
        plan: CpuPlan {
            workers: workers.iter().map(|&c| c as u32).collect(),
            control: control as u32,
            housekeeping: cpus(&housekeeping),
            idle: cpus(&idle),
        },
        warnings: Vec::new(),
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // small CPU indices
mod tests {
    use super::{Ask, plan};
    use hardware::cpu::{CpuTopology, Pu};
    use std::collections::BTreeSet;

    /// `cores` cores of `smt` threads, `per_llc` cores to a cache; sibling `t` of core `c` is
    /// CPU `t * cores + c`, as Linux numbers them.
    fn topology(cores: usize, smt: usize, per_llc: usize) -> CpuTopology {
        let mut pus: Vec<Pu> = (0..cores)
            .flat_map(|c| {
                (0..smt).map(move |t| Pu {
                    os: t * cores + c,
                    core: c as u64,
                    llc: Some((c / per_llc) as u64),
                    numa: Some(0),
                })
            })
            .collect();
        pus.sort_unstable();
        CpuTopology { pus }
    }

    /// The bench: 32 SMT2 cores, 8 to a CCD, the container's cpuset 8-23,40-55.
    #[test]
    fn the_bench_box() {
        let t = topology(32, 2, 8);
        let allowed: Vec<usize> = (8..24).chain(40..56).collect();
        let near: Vec<usize> = (0..64).collect();
        let p = plan(&Ask {
            topology: &t,
            allowed: &allowed,
            near: &near,
            workers: 4,
        })
        .unwrap();
        assert_eq!(p.warnings, Vec::<String>::new());
        assert_eq!(p.plan.workers, vec![8, 9, 10, 11]);
        // The other CCD: its last core.
        assert_eq!(p.plan.control, 23);
        assert_eq!(
            p.plan.housekeeping,
            (16..23).chain(48..55).map(|c| c as u32).collect::<Vec<_>>()
        );
        // The workers' and control's siblings, and the workers' CCD's spare cores.
        assert!(
            p.plan.idle.contains(&40) && p.plan.idle.contains(&55) && p.plan.idle.contains(&12)
        );
    }

    #[test]
    fn every_allowed_cpu_has_one_role_and_workers_have_their_cores() {
        bolero::check!()
            .with_type::<(u8, bool, u8, u64, u8, u8)>()
            .for_each(|&(cores, smt, per_llc, mask, workers, near)| {
                let cores = usize::from(cores % 24) + 1;
                let smt = if smt { 2 } else { 1 };
                let per_llc = usize::from(per_llc % 8) + 1;
                let t = topology(cores, smt, per_llc);
                let allowed: Vec<usize> =
                    (0..cores * smt).filter(|&c| mask >> c & 1 == 1).collect();
                let near: Vec<usize> = (0..cores * smt)
                    .filter(|&c| {
                        (c % cores) / per_llc == usize::from(near) % cores.div_ceil(per_llc)
                    })
                    .collect();
                let workers = usize::from(workers % 12) + 1;
                let ask = Ask {
                    topology: &t,
                    allowed: &allowed,
                    near: &near,
                    workers,
                };
                let Some(p) = plan(&ask) else {
                    assert_eq!(allowed, Vec::<usize>::new());
                    return;
                };
                let p_ = &p.plan;
                let allowed_set: BTreeSet<u32> = allowed.iter().map(|&c| c as u32).collect();
                let all: Vec<u32> = p_
                    .workers
                    .iter()
                    .chain([&p_.control])
                    .chain(&p_.housekeeping)
                    .chain(&p_.idle)
                    .copied()
                    .collect();
                assert_eq!(p_.workers.len(), workers);
                assert_ne!(p_.housekeeping, Vec::<u32>::new());
                assert!(
                    all.iter().all(|c| allowed_set.contains(c)),
                    "{p_:?} outside {allowed:?}"
                );
                let distinct: BTreeSet<u32> = all.iter().copied().collect();
                let core_of = |c: u32| c as usize % cores;
                let used_cores: BTreeSet<usize> = allowed.iter().map(|&c| c % cores).collect();
                if allowed.len() >= workers + 2 {
                    // Nothing shared, nothing lost.
                    assert_eq!(distinct.len(), all.len(), "{p_:?}");
                    assert_eq!(distinct, allowed_set, "{p_:?}");
                }
                if used_cores.len() >= workers + 2 {
                    assert_eq!(p.warnings, Vec::<String>::new());
                    // Each worker and the control worker alone on its core.
                    let mut busy: Vec<usize> = p_.workers.iter().map(|&c| core_of(c)).collect();
                    busy.push(core_of(p_.control));
                    let unique: BTreeSet<usize> = busy.iter().copied().collect();
                    assert_eq!(unique.len(), busy.len(), "{p_:?}");
                    assert!(
                        p_.housekeeping
                            .iter()
                            .all(|&c| !unique.contains(&core_of(c))),
                        "{p_:?}"
                    );
                } else {
                    assert_ne!(p.warnings, Vec::<String>::new());
                }
            });
    }
}
