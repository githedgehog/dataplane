// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! How big a gateway configuration's planned ACLs get on mlx5 (slice 1 step 5c-2).
//!
//! `acl_size <gateway.yaml> [<pci>]` compiles the configuration's ACLs as installing does (the ACL
//! filter, the flow filter's destinations, [`Program::compile`]), then reports for each planned ACL
//! and protocol: its rules, the rule planner's plan (levels, entries, registers, worst path) and
//! the NIC budget's verdict; then the mlx5 plan's rules and groups by kind. With a PCI address, it
//! also installs the plan on that port (`dv_flow_en=2`, decapsulating, as the gateway runs) and
//! reports how long that took and what the NIC refused. Installing requires DPDK device
//! privileges.
//!
//! `acl_size <gateway.yaml> <pci> <other.yaml> [<third.yaml>]` holds both banks at once, as a
//! flip does: the first configuration's plan in bank A (active), the other's in bank B, then the
//! selector turned to B, then the third's (or the first's) in A, replacing what A held, while B
//! classifies: the next change. It reports each step's time, the planned ACL rules each bank
//! holds, and what the NIC refused.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Instant;

use acl_filter::AclFilterContext;
use config::ExternalConfig;
use dataplane_nic_offload::acl::AclVerdict;
use dataplane_nic_offload::mlx5::{Group, Plan, Port, RESOURCES, Role, with_installed};
use dataplane_nic_offload::program::{Exclusions, Program};
use dpdk::dev::{DevConfig, RxOffload, TxOffloadConfig};
use dpdk::flow::template::{TemplateAction, TemplateFlows};
use dpdk::mem::{PoolConfig, PoolParams};
use dpdk::queue::rx::{RxQueueConfig, RxQueueIndex};
use dpdk::queue::tx::{TxQueueConfig, TxQueueIndex};
use dpdk::socket;
use k8s_intf::gateway_agent_crd::{GatewayAgent, GatewayAgentSpec};
use net::packet::{Bank, Stamp};
use net::vxlan::Vni;
use planner::backend::{Backend, Mlx5};
use planner::rfc;
use planner::rules::Table;
use rate_limit::{IngressRules, PeeringRules, RateLimits};
use rekon::{SyncObserve, SyncReconcile};

/// The program installing would compile for the configuration at `path`.
fn program(path: &str) -> Program {
    let yaml = std::fs::read_to_string(path).expect("a readable configuration");
    let spec: GatewayAgentSpec = serde_yaml_ng::from_str(&yaml).expect("a gateway agent spec");
    // As the k8s-less watcher makes it.
    let mut agent = GatewayAgent::new("acl-size", spec);
    agent.metadata.generation = Some(1);
    agent.metadata.namespace = Some("default".to_string());
    let external = ExternalConfig::try_from(&agent).expect("a convertible configuration");
    let overlay = external.overlay.validate().expect("a valid overlay");
    let acls = AclFilterContext::reference(&overlay).expect("ACLs the filter takes");
    let destinations = flow_filter::FlowFilterContext::reference(&overlay).destinations();
    // The rate limits don't change what is planned of ACLs: leave them out.
    Program::compile(
        &acls,
        &RateLimits::<PeeringRules>::empty(),
        &RateLimits::<IngressRules>::empty(),
        &destinations,
        &Exclusions::default(),
    )
}

/// The planner's view of one protocol's table.
fn report_table(name: &str, table: &Table<AclVerdict>) {
    let denies = table
        .rules
        .iter()
        .filter(|r| r.action == AclVerdict::Deny)
        .count();
    let start = Instant::now();
    let planned = rfc::plan_within(table, &Mlx5::at(50e6));
    let took = start.elapsed();
    let Ok((plan, _)) = planned else {
        println!(
            "    {name:5}: {} rule(s), no plan: {planned:?}",
            table.rules.len()
        );
        return;
    };
    let mut levels: Vec<String> = plan
        .levels
        .iter()
        .take(12)
        .map(|l| format!("{} {}+1", l.name, l.entries.len()))
        .collect();
    if plan.levels.len() > 12 {
        levels.push(format!("... {} more", plan.levels.len() - 12));
    }
    let fit = Mlx5::at(50e6).assess(&plan);
    println!(
        "    {name:5}: {} rule(s) ({denies} deny), planned in {took:.1?}: {} level(s) [{}], {} register(s), budget {}",
        table.rules.len(),
        plan.levels.len(),
        levels.join(", "),
        plan.registers.len(),
        match &fit {
            Ok(cost) => format!(
                "fits (worst path {}, {} entries, largest level {})",
                cost.worst_path, cost.entries, cost.largest_level
            ),
            Err(unfit) => format!("UNFIT {unfit:?}"),
        }
    );
}

/// The NIC rules of `plan`'s VPCs, by kind of group.
fn report_plan(plan: &Plan) {
    let mut by_kind: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for vpc in plan.vpcs.values() {
        let mut groups: BTreeMap<&str, std::collections::BTreeSet<Group>> = BTreeMap::new();
        for table in &vpc.tables {
            let kind = match table.group {
                Group::AclDispatch(_) => "ACL dispatch",
                Group::Acl(..) => "ACL levels",
                Group::Deny(_) => "per-rule denies",
                Group::Police(_) | Group::Color(_) => "rate limits",
                Group::Ingress(_) | Group::IngressColor(..) => "ingress",
                Group::Exit(_) => "exit",
                _ => "other",
            };
            by_kind.entry(kind).or_default().0 += table.rules.len();
            groups.entry(kind).or_default().insert(table.group);
        }
        for (kind, groups) in groups {
            by_kind.entry(kind).or_default().1 += groups.len();
        }
    }
    let acl_rules: usize = plan
        .vpcs
        .values()
        .flat_map(|v| &v.tables)
        .flat_map(|t| &t.rules)
        .filter(|r| matches!(r.role, Role::Acl(_)))
        .count();
    println!("  mlx5 plan, one bank: {acl_rules} rule(s) of planned ACLs");
    for (kind, (rules, groups)) in by_kind {
        println!("    {kind:16} {rules:7} rule(s) in {groups:4} group(s)");
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .expect("usage: acl_size <gateway.yaml> [<pci> [<other.yaml> [<third.yaml>]]]");
    let pci = args.next();
    let other = args.next();
    let third = args.next().map(|third| program_of(&third));
    let program = program(&path);
    println!(
        "{path}: {} planned ACL(s), {} per-rule deny(s), {} refused",
        program.acls.len(),
        program.denies.len(),
        program.refused.len()
    );
    for acl in &program.acls {
        println!("  ACL of VPC {} ({:?}):", acl.src.as_u32(), acl.peering);
        report_table("udp", &acl.udp);
        report_table("tcp", &acl.tcp);
        report_table("other", &acl.other);
    }
    // Any VTEP: nothing is sent.
    let vteps: BTreeMap<Vni, Ipv4Addr> = program
        .acls
        .iter()
        .flat_map(|a| a.peering.vnis())
        .chain(program.denies.iter().map(|d| d.matches.src_vni))
        .map(|vni| (vni, Ipv4Addr::new(192, 0, 2, 2)))
        .collect();
    let fate = TemplateAction::Queue(RxQueueIndex(0));
    let start = Instant::now();
    let plan = Plan::new(&program, &vteps, &fate, true).expect("a plan");
    println!("  lowered in {:.1?}", start.elapsed());
    report_plan(&plan);
    let other = other.map(|other| program_of(&other));
    if let Some(pci) = pci {
        let lower = |program: &Program, bank: Bank| {
            let start = Instant::now();
            let plan = Plan::new(program, &vteps, &fate, true)
                .expect("a plan")
                .in_bank(bank);
            println!("  lowered for bank {bank:?} in {:.1?}", start.elapsed());
            plan
        };
        let flows_of = |flows: &TemplateFlows<'_>| match &other {
            None => install(&pci, flows, &plan),
            Some(other) => both_banks(
                &pci,
                flows,
                &|bank| lower(&program, bank),
                &|bank| lower(other, bank),
                &|bank| lower(third.as_ref().unwrap_or(&program), bank),
            ),
        };
        on_port(&pci, flows_of);
    }
}

/// The program of `path`, said briefly.
fn program_of(path: &str) -> Program {
    let program = program(path);
    println!(
        "{path}: {} planned ACL(s), {} per-rule deny(s), {} refused",
        program.acls.len(),
        program.denies.len(),
        program.refused.len()
    );
    program
}

/// Rules of planned ACLs `port` holds in banks A and B.
fn acl_rules(port: &mut Port<'_>, target: Bank) -> (usize, usize) {
    let count = |port: &mut Port<'_>, bank| {
        port.target(bank);
        port.installed(|role| matches!(role, Role::Acl(_)))
    };
    let held = (count(port, Bank::A), count(port, Bank::B));
    port.target(target);
    held
}

/// Reconcile `port`'s `bank` with `plan` (of it), and say how long it took and what was refused.
fn step(pci: &str, what: &str, port: &mut Port<'_>, bank: Bank, plan: &Plan) -> bool {
    port.target(bank);
    let start = Instant::now();
    let observed = port.observe();
    match port.reconcile(plan, observed) {
        Ok(reconciled) => {
            let took = start.elapsed();
            let refused = reconciled.refused;
            let (a, b) = acl_rules(port, bank);
            println!(
                "  {what}: {took:.1?}, planned ACL rules held: A {a}, B {b}, {}",
                if refused.is_empty() {
                    "nothing refused".to_string()
                } else {
                    format!("REFUSED {} rule(s), first {:?}", refused.len(), refused[0])
                }
            );
            true
        }
        Err(e) => {
            println!("  {what} on {pci} FAILED: {e}");
            false
        }
    }
}

/// Both banks full at once: `first` in A, `second` in B, flip to B, `third` in A.
fn both_banks(
    pci: &str,
    flows: &TemplateFlows<'_>,
    first: &dyn Fn(Bank) -> Plan,
    second: &dyn Fn(Bank) -> Plan,
    third: &dyn Fn(Bank) -> Plan,
) {
    let mut port = Port::new(flows).stamping(Stamp::new(Bank::A, 1));
    if !step(pci, "bank A (first)", &mut port, Bank::A, &first(Bank::A)) {
        return;
    }
    if !step(
        pci,
        "bank B (other), A live",
        &mut port,
        Bank::B,
        &second(Bank::B),
    ) {
        return;
    }
    let start = Instant::now();
    match port.restamp(Stamp::new(Bank::B, 2)) {
        Ok(()) => println!("  flipped to B in {:.1?}", start.elapsed()),
        Err(e) => {
            println!("  flip to B FAILED: {e}");
            return;
        }
    }
    if !step(
        pci,
        "bank A replaced (third), B live",
        &mut port,
        Bank::A,
        &third(Bank::A),
    ) {
        return;
    }
    let start = Instant::now();
    drop(port);
    println!("  removed everything in {:.1?}", start.elapsed());
}

/// Run `f` with the template flows of `pci`, started as the gateway runs it (decapsulating).
fn on_port(pci: &str, f: impl FnOnce(&TemplateFlows<'_>)) {
    let eal = dpdk::eal::init([
        "--in-memory".to_string(),
        "--lcores".to_string(),
        dpdk::eal::main_lcore_arg(),
        "--no-huge".to_string(),
        "-m".to_string(),
        "2048".to_string(),
        "-a".to_string(),
        format!("{pci},dv_flow_en=2"),
        "--log-level=pmd.net.mlx5:error".to_string(),
    ]);
    let index = eal
        .dev
        .iter()
        .find(|d| d.name().is_ok_and(|name| name == pci))
        .unwrap()
        .index();
    let mut dev = DevConfig {
        num_rx_queues: 1,
        num_tx_queues: 1,
        num_hairpin_queues: 0,
        tx_offloads: TxOffloadConfig::none(),
        rx_offloads: RxOffload::NONE,
        mtu: None,
        rss: None,
        rx_interrupts: false,
    }
    .apply(eal.claim(index).unwrap())
    .map_err(|e| e.error)
    .unwrap();
    dev.isolate().unwrap();
    // `ACL_SIZE_COUNTERS` overrides the counters reserved (each counted rule takes one).
    let counters = std::env::var("ACL_SIZE_COUNTERS")
        .ok()
        .and_then(|c| c.parse().ok())
        .unwrap_or(RESOURCES.counters);
    dev.configure_templates(&dpdk::flow::template::TemplateConfig {
        counters,
        ..RESOURCES
    })
    .unwrap();
    let pool = eal
        .mem
        .new_pkt_pool(
            PoolConfig::new(
                "probe".to_string(),
                PoolParams {
                    size: 1023,
                    cache_size: 0,
                    ..Default::default()
                },
            )
            .unwrap(),
        )
        .unwrap();
    dev.new_rx_queue(RxQueueConfig {
        queue_index: RxQueueIndex(0),
        num_descriptors: 256,
        socket_preference: socket::Preference::Dev(index),
        offloads: RxOffload::NONE,
        pool,
    })
    .unwrap();
    dev.new_tx_queue(TxQueueConfig {
        queue_index: TxQueueIndex(0),
        num_descriptors: 256,
        socket_preference: socket::Preference::Dev(index),
        config: (),
    })
    .unwrap();
    let dev = dev.start().map_err(|e| e.error).unwrap();
    let flows = TemplateFlows::new(&dev).unwrap();
    f(&flows);
}

/// Install `plan` through `flows`, and say how long that took and what the NIC refused.
fn install(pci: &str, flows: &TemplateFlows<'_>, plan: &Plan) {
    let start = Instant::now();
    let refused = with_installed(flows, plan, |installed| {
        let took = start.elapsed();
        let refused: Vec<(Role, String)> = installed
            .refused()
            .iter()
            .map(|(role, why)| (*role, why.to_string()))
            .collect();
        (took, refused)
    });
    match refused {
        Ok((took, refused)) if refused.is_empty() => {
            println!("  installed on {pci} in {took:.1?}, nothing refused");
        }
        Ok((took, refused)) => println!(
            "  installed on {pci} in {took:.1?}; REFUSED {} rule(s), first {:?}",
            refused.len(),
            refused[0]
        ),
        Err(e) => println!("  install on {pci} FAILED: {e}"),
    }
}
