// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! What cutting a planned ACL into buckets would take on mlx5 (`planner::cut`), on paper.
//!
//! `acl_cut <gateway.yaml>...` compiles each configuration's planned ACLs as installing does, and
//! for each protocol table with rules plans it whole, then cut by its port fields' top bits (one
//! field, then both), each bucket planned on its own (`rfc::plan_within`). Per shape it reports
//! the NIC rules (a front entry per bucket, then per level its entries and a miss), the groups
//! (a level is a group), the worst path (the front, then the worst bucket's) and the planning
//! time, and checks on probe keys that the cut means what the table means.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use acl_filter::AclFilterContext;
use config::ExternalConfig;
use dataplane_nic_offload::acl::AclVerdict;
use dataplane_nic_offload::program::{Exclusions, Program};
use k8s_intf::gateway_agent_crd::{GatewayAgent, GatewayAgentSpec};
use planner::backend::Mlx5;
use planner::cut::{Bucket, Cut, bucket_of, cut};
use planner::generate::{Lcg, probes};
use planner::plan::Plan;
use planner::rfc;
use planner::rules::Table;
use rate_limit::{IngressRules, PeeringRules, RateLimits};

/// The program installing would compile for the configuration at `path`.
fn program(path: &str) -> Program {
    let yaml = std::fs::read_to_string(path).expect("a readable configuration");
    let spec: GatewayAgentSpec = serde_yaml_ng::from_str(&yaml).expect("a gateway agent spec");
    let mut agent = GatewayAgent::new("acl-cut", spec);
    agent.metadata.generation = Some(1);
    agent.metadata.namespace = Some("default".to_string());
    let external = ExternalConfig::try_from(&agent).expect("a convertible configuration");
    let overlay = external.overlay.validate().expect("a valid overlay");
    let acls = AclFilterContext::reference(&overlay).expect("ACLs the filter takes");
    let destinations = flow_filter::FlowFilterContext::reference(&overlay).destinations();
    Program::compile(
        &acls,
        &RateLimits::<PeeringRules>::empty(),
        &RateLimits::<IngressRules>::empty(),
        &destinations,
        &Exclusions::default(),
    )
}

/// What a set of plans takes on mlx5.
#[derive(Default)]
struct Size {
    /// NIC rules: per level, its entries and a miss.
    rules: usize,
    /// Levels, each a group.
    groups: usize,
    /// The worst path.
    depth: usize,
    /// Buckets with no plan that fits (left to software).
    unplanned: usize,
}

impl Size {
    fn add(&mut self, plan: &Plan<AclVerdict>) {
        self.rules += plan
            .levels
            .iter()
            .map(|l| l.entries.len() + 1)
            .sum::<usize>();
        self.groups += plan.levels.len();
        self.depth = self.depth.max(plan.worst_path().unwrap_or(0));
    }
}

/// Plan every bucket, on every core.
fn plan_all(buckets: &[Bucket<AclVerdict>]) -> Vec<Option<Plan<AclVerdict>>> {
    let budget = Mlx5::at(50e6);
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(8, |n| n.get());
    let mut out: Vec<Option<Plan<AclVerdict>>> = vec![None; buckets.len()];
    let done: Vec<Vec<(usize, Option<Plan<AclVerdict>>)>> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let mut mine = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(b) = buckets.get(i) else { break };
                        mine.push((i, rfc::plan_within(&b.table, &budget).ok().map(|p| p.0)));
                    }
                    mine
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().unwrap()).collect()
    });
    for (i, plan) in done.into_iter().flatten() {
        out[i] = plan;
    }
    out
}

fn report(table: &Table<AclVerdict>, name: &str, shape: &str, cuts: &[Cut]) {
    let start = Instant::now();
    let buckets = match cut(table, cuts, 1 << 16) {
        Ok(b) => b,
        Err(e) => {
            println!("    {name:5} {shape:14} not cut: {e:?}");
            return;
        }
    };
    let plans = plan_all(&buckets);
    let took = start.elapsed();
    let mut size = Size::default();
    for plan in &plans {
        match plan {
            Some(p) => size.add(p),
            None => size.unplanned += 1,
        }
    }
    // The front: an entry per bucket and a miss; one more level on the path, unless cut not
    // at all.
    if !cuts.is_empty() {
        size.rules += buckets.len() + 1;
        size.groups += 1;
        size.depth += 1;
    }
    // The cut means what the table means.
    let mut rng = Lcg::new(1);
    let mut wrong = 0;
    for key in probes(table, &mut rng, 20_000) {
        let want = *table.first_match(&key);
        let got = match bucket_of(&buckets, cuts, &key) {
            None => table.default,
            Some(b) => {
                let i = buckets.partition_point(|x| x.at < b.at);
                match &plans[i] {
                    Some(p) => p.run(&key).action,
                    None => *b.table.first_match(&key),
                }
            }
        };
        wrong += usize::from(want != got);
    }
    // `ACL_CUT_SHOW=<shape>`: each bucket's plan, level by level.
    if std::env::var("ACL_CUT_SHOW").is_ok_and(|s| s == shape) {
        for (b, plan) in buckets.iter().zip(&plans) {
            let levels: Vec<String> = plan
                .iter()
                .flat_map(|p| &p.levels)
                .map(|l| format!("{} {}", l.name, l.entries.len()))
                .collect();
            println!(
                "      {:x?}: {} rule(s): {}",
                b.at,
                b.table.rules.len(),
                levels.join(", ")
            );
        }
    }
    let copies: usize = buckets.iter().map(|b| b.table.rules.len()).sum();
    println!(
        "    {name:5} {shape:14} {:6} bucket(s) {:5.2} copies/rule  {:9} rule(s) {:6} group(s) depth {:3}  unplanned {}  {took:6.1?}{}",
        buckets.len(),
        copies as f64 / table.rules.len().max(1) as f64,
        size.rules,
        size.groups,
        size.depth,
        size.unplanned,
        if wrong == 0 {
            String::new()
        } else {
            format!("  WRONG on {wrong} probe(s)")
        }
    );
}

fn main() {
    let shapes: Vec<(String, Vec<Cut>)> = {
        let (sport, dport) = (2, 3);
        let mut shapes = vec![("whole".to_string(), Vec::new())];
        for bits in [3u8, 4, 5, 7, 9] {
            shapes.push((format!("sport/{bits}"), vec![Cut { field: sport, bits }]));
        }
        for bits in [3u8, 4, 5, 7, 9] {
            shapes.push((format!("dport/{bits}"), vec![Cut { field: dport, bits }]));
        }
        let (src, dst) = (0, 1);
        for bits in [26u8, 28, 30] {
            shapes.push((format!("src/{bits}"), vec![Cut { field: src, bits }]));
            shapes.push((format!("dst/{bits}"), vec![Cut { field: dst, bits }]));
        }
        shapes.push((
            "src+dst/28+28".to_string(),
            vec![
                Cut {
                    field: src,
                    bits: 28,
                },
                Cut {
                    field: dst,
                    bits: 28,
                },
            ],
        ));
        for bits in [3u8, 4, 5, 6] {
            shapes.push((
                format!("both/{bits}+{bits}"),
                vec![Cut { field: sport, bits }, Cut { field: dport, bits }],
            ));
        }
        shapes
    };
    for path in std::env::args().skip(1) {
        let program = program(&path);
        println!("{path}:");
        for acl in &program.acls {
            for (name, table) in [("udp", &acl.udp), ("tcp", &acl.tcp)] {
                if table.rules.is_empty() {
                    continue;
                }
                println!("  {name}: {} rule(s)", table.rules.len());
                for (shape, cuts) in &shapes {
                    report(table, name, shape, cuts);
                }
            }
        }
    }
}
