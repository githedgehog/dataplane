// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Where a planned ACL's planning time goes (slice 1 step 5c-2).
//!
//! `plan_time <gateway.yaml>` compiles the configuration's planned ACLs as installing does, then
//! for each one's UDP table times `rfc::plan_within`, each whole-table candidate (within the mlx5
//! budget's path) and each cut `cut::shapes` proposes, with what each came to. Run it on the
//! cores the gateway's control plane gets (`taskset`) to see what a configuration change costs
//! there.

use acl_filter::AclFilterContext;
use config::ExternalConfig;
use dataplane_nic_offload::program::{Exclusions, Program};
use k8s_intf::gateway_agent_crd::{GatewayAgent, GatewayAgentSpec};
use planner::backend::{Backend, Mlx5};
use planner::rfc;
use rate_limit::{IngressRules, PeeringRules, RateLimits};
use std::time::Instant;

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

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let program = program(&path);
    let b = Mlx5::at(50e6);
    for acl in &program.acls {
        let t = &acl.udp;
        let s = Instant::now();
        let r = rfc::plan_within(t, &b);
        println!(
            "plan_within: {:8.1?} {:?}",
            s.elapsed(),
            r.map(|(_, c)| (b.weigh(&c), c.worst_path, c.groups))
        );
        for (i, mut o) in rfc::candidates().into_iter().enumerate() {
            o.max_path = b.max_path();
            let s = Instant::now();
            let r = rfc::plan(t, &o);
            let took = s.elapsed();
            let what = match &r {
                Ok((p, _)) => match b.assess(p) {
                    Ok(c) => format!("weight {} path {}", b.weigh(&c), c.worst_path),
                    Err(u) => format!("unfit {u:?}"),
                },
                Err(e) => format!("refused {e:?}"),
            };
            println!(
                "cand {i:2} narrow {} expand {:7} join {}: {took:8.1?} {what}",
                o.narrow, o.expand, o.join
            );
        }
        for cuts in planner::cut::shapes(t, rfc::CUT_BUCKETS) {
            let s = Instant::now();
            let r = planner::cut::plan(t, &cuts, &b, rfc::CUT_BUCKETS, None);
            println!(
                "cut {cuts:?}: {:8.1?} {:?}",
                s.elapsed(),
                r.map(|(_, c)| (b.weigh(&c), c.worst_path))
                    .map_err(|e| format!("{e:?}").chars().take(80).collect::<String>())
            );
        }
    }
}
