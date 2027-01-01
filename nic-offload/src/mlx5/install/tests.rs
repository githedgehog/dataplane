// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Exercise reconciliation through the DPDK wrappers with queued PMD faults.

#![allow(clippy::unwrap_used)] // Fixture setup failures fail the test.

use super::*;
use crate::program::{DenyRule, Match, PoliceMeter, PoliceRule, Prefix};
use dpdk::flow::FlowError;
use dpdk::flow::template::TemplateAction;
use dpdk::flow::template::testing::{Fixture, Outcome};
use dpdk::queue::rx::RxQueueIndex;

fn vni(value: u32) -> Vni {
    Vni::new_checked(value).unwrap()
}

fn plan(sources: &[u32]) -> Plan {
    let program = Program {
        denies: sources
            .iter()
            .enumerate()
            .map(|(row, &source)| DenyRule {
                origin: Origin::Acl { v6: false, row },
                peering: Peering::new(vni(source), vni(1000)),
                matches: Match {
                    src_vni: vni(source),
                    source: Prefix::V4(Ipv4Addr::UNSPECIFIED, 0),
                    destination: Prefix::V4(Ipv4Addr::new(10, 0, 0, 0), 8),
                    proto: None,
                    src_port: None,
                    dst_port: None,
                    tcp_flags: None,
                },
                level: 8,
            })
            .collect(),
        ..Program::default()
    };
    let vteps = sources
        .iter()
        .map(|&v| (vni(v), Ipv4Addr::new(192, 0, 2, 1)))
        .collect();
    Plan::new(&program, &vteps, &TemplateAction::Queue(RxQueueIndex(0))).unwrap()
}

fn any_to(destination: Prefix, source: u32) -> Match {
    Match {
        src_vni: vni(source),
        source: Prefix::V4(Ipv4Addr::UNSPECIFIED, 0),
        destination,
        proto: None,
        src_port: None,
        dst_port: None,
        tcp_flags: None,
    }
}

/// A program with one rate limit from VPC 100, charging a meter named `name` at `rate` bytes/s.
fn policed(name: &str, rate: u64) -> Program {
    Program {
        meters: vec![PoliceMeter {
            name: name.to_string(),
            unit: rate_limit::Unit::Bytes,
            billing: rate_limit::Billing::Ip,
            scope: crate::program::Scope::Peering,
            profile: policer::Profile::new(
                policer::Rate::new(std::num::NonZeroU64::new(rate).unwrap()),
                100_000,
                None,
                0,
            )
            .unwrap(),
            lease_slack: [0, 0],
        }],
        rules: vec![PoliceRule {
            rule: 0,
            peering: Peering::new(vni(100), vni(1000)),
            matches: any_to(Prefix::V4(Ipv4Addr::new(10, 0, 0, 0), 8), 100),
            meter: 0,
            level: 8,
        }],
        ..Program::default()
    }
}

fn planned(program: &Program) -> Plan {
    let vteps = [(vni(100), Ipv4Addr::new(192, 0, 2, 1))].into();
    Plan::new(program, &vteps, &TemplateAction::Queue(RxQueueIndex(0))).unwrap()
}

/// Meters the next plan does not want are removed before its new ones are made, so a port near
/// its reserved meters can still change every meter.
#[test]
fn unwanted_meters_go_before_new_ones_are_made() {
    let (old, new) = (
        planned(&policed("m", 1_000_000)),
        planned(&policed("m", 2_000_000)),
    );
    // How many removals changing the meter takes, the last of them its old color rules'.
    let removals = {
        let fixture = Fixture::new();
        let flows = fixture.flows();
        let mut port = Port::new(&flows);
        port.reconcile(&old, port.observe()).unwrap();
        let before = fixture.calls("destroy");
        port.reconcile(&new, port.observe()).unwrap();
        fixture.calls("destroy") - before
    };
    let fixture = Fixture::new();
    let flows = fixture.flows();
    let mut port = Port::new(&flows);
    port.reconcile(&old, port.observe()).unwrap();
    let made = fixture.calls("meter_create");
    fixture.fail_after("destroy", removals - 1, Outcome::Reject);
    assert!(matches!(
        port.reconcile(&new, port.observe()),
        Err(Error::Lost { .. })
    ));
    assert_eq!(fixture.calls("meter_create"), made);
}

/// A refused rule of no program rule (here a source VPC's catch-all) stands for every peering of
/// that VPC's rules, whose generation was not attached.
#[test]
fn a_refused_catch_all_leaves_its_vpcs_peerings_out() {
    let mut program = policed("m", 1_000_000);
    program.denies.push(DenyRule {
        origin: Origin::Acl { v6: false, row: 0 },
        peering: Peering::new(vni(100), vni(2000)),
        matches: any_to(Prefix::V4(Ipv4Addr::new(10, 1, 0, 0), 16), 100),
        level: 16,
    });
    let refused = [(Role::CatchAll(Group::Police(vni(100))), Error::TableRefused)];
    assert_eq!(
        peerings(&program, &refused).unwrap().peerings,
        [
            Peering::new(vni(100), vni(1000)),
            Peering::new(vni(100), vni(2000))
        ]
        .into()
    );
    let unknown = [(Role::CatchAll(Group::Police(vni(300))), Error::TableRefused)];
    assert_eq!(
        peerings(&program, &unknown),
        Err(Role::CatchAll(Group::Police(vni(300))))
    );
}

/// What the NIC enforces is what is attached: the peerings of the attached VPCs' rules.
#[test]
fn attached_peerings_follow_the_generations() {
    let fixture = Fixture::new();
    let flows = fixture.flows();
    let mut port = Port::new(&flows);
    port.reconcile(&plan(&[100, 200]), port.observe()).unwrap();
    assert_eq!(
        port.attached_peerings(),
        [
            Peering::new(vni(100), vni(1000)),
            Peering::new(vni(200), vni(1000))
        ]
        .into()
    );
    port.reconcile(&plan(&[200]), port.observe()).unwrap();
    assert_eq!(
        port.attached_peerings(),
        [Peering::new(vni(200), vni(1000))].into()
    );
}

#[test]
fn completion_errors_require_poisoning_but_clean_refusals_do_not() {
    for error in [
        TemplateError::Timeout("creation"),
        TemplateError::OperationFailed("creation"),
        TemplateError::Completion {
            what: "creation",
            source: FlowError::Unspecified("pull failed".into()),
        },
        TemplateError::Pending,
    ] {
        assert!(unknown_state(&error), "{error}");
    }
    assert!(!unknown_state(&TemplateError::Flow(FlowError::Item(
        "refused".into()
    ))));
}

#[test]
fn failed_switch_insertion_detaches_known_rules_and_tracks_the_unknown_one() {
    for failure in [Outcome::PushError, Outcome::PullError] {
        for root_fails in [false, true] {
            let fixture = Fixture::new();
            let flows = fixture.flows();
            let mut port = Port::new(&flows);
            port.reconcile(&plan(&[100]), port.observe()).unwrap();
            let destroys = fixture.calls("destroy");
            let recycled = port.groups.free.clone();
            // The new generation has a deny and a catch-all, then its switch is inserted.
            fixture.fail_after("create", 2, failure);
            if root_fails {
                fixture.fail("destroy", Outcome::Reject);
            }
            let error = port
                .reconcile(&plan(&[100, 200]), port.observe())
                .unwrap_err();
            assert!(matches!(
                error,
                Error::Lost {
                    source: TemplateError::Completion { .. },
                    ..
                }
            ));
            assert!(port.poisoned());
            assert_eq!(port.stale(), root_fails);
            assert!(port.root.is_none());
            assert_eq!(
                fixture.calls("destroy") - destroys,
                if root_fails { 2 } else { 1 }
            );
            assert_eq!(
                port.switch.as_ref().unwrap().rules.len(),
                usize::from(!root_fails)
            );
            assert!(!port.vpcs.contains_key(&vni(200)));
            assert_eq!(
                port.groups.free, recycled,
                "an uncertain switch may reach its group"
            );
            assert!(matches!(
                port.reconcile(&plan(&[100]), port.observe()),
                Err(Error::Poisoned)
            ));
        }
    }
}

#[test]
fn rejected_switch_insertion_leaves_existing_policy_and_reclaims_the_unused_group() {
    let fixture = Fixture::new();
    let flows = fixture.flows();
    let mut port = Port::new(&flows);
    port.reconcile(&plan(&[100]), port.observe()).unwrap();
    fixture.fail_after("create", 2, Outcome::Reject);
    let result = port.reconcile(&plan(&[100, 200]), port.observe()).unwrap();
    assert!(
        result
            .refused
            .iter()
            .any(|(role, _)| *role == Role::Switch(vni(200)))
    );
    assert!(!port.poisoned());
    assert!(!port.stale());
    assert!(port.root.is_some());
    assert_eq!(
        port.switch
            .as_ref()
            .unwrap()
            .rules
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        [vni(100)]
    );
    assert_eq!(port.groups.free.len(), 1);
}

#[test]
fn failed_switch_removal_is_remembered_when_root_removal_also_fails() {
    let fixture = Fixture::new();
    let flows = fixture.flows();
    let mut port = Port::new(&flows);
    port.reconcile(&plan(&[100, 200]), port.observe()).unwrap();
    let destroys = fixture.calls("destroy");
    fixture.fail("destroy", Outcome::Reject); // The removed switch handle is consumed.
    fixture.fail("destroy", Outcome::Reject); // Root removal fails too.
    assert!(matches!(port.remove(vni(100)), Err(Error::Lost { .. })));
    assert!(port.poisoned() && port.stale());
    assert!(port.switch.as_ref().unwrap().rules.is_empty());
    assert_eq!(fixture.calls("destroy") - destroys, 3); // Still remove the other VPC's switch.
    assert_eq!(port.groups.free, [] as [u32; 0]);
}

#[test]
fn failed_root_removal_can_still_detach_all_known_switches() {
    let fixture = Fixture::new();
    let flows = fixture.flows();
    let mut port = Port::new(&flows);
    port.reconcile(&plan(&[100, 200]), port.observe()).unwrap();
    fixture.fail("destroy", Outcome::Reject);
    assert!(matches!(port.clear(), Err(Error::Lost { .. })));
    assert!(port.poisoned());
    assert!(!port.stale());
    assert!(port.switch.as_ref().unwrap().rules.is_empty());
}

#[test]
fn uncertain_root_creation_is_recorded_before_poisoning() {
    let fixture = Fixture::new();
    let flows = fixture.flows();
    let mut port = Port::new(&flows);
    fixture.fail_after("create", 1, Outcome::PullError); // Catch-all, then root.
    assert!(matches!(
        port.reconcile(&plan(&[100]), port.observe()),
        Err(Error::Lost { .. })
    ));
    assert!(port.poisoned() && port.root_lingers);
    assert!(!port.stale(), "the switch has no VPC rules to reach");
    assert!(port.vpcs.is_empty());
}

/// A refused ingress rule leaves that rule in software alone: not its meter, which every VPC's
/// rules charge, nor its VPC. A refused color rule of a meter leaves the meter in software.
#[test]
fn a_refused_ingress_rule_or_meter_stays_in_software_alone() {
    use crate::program::{IngressRule, IngressVerdict, Scope};
    let mut program = policed("ingress/m", 1_000_000);
    program.meters[0].scope = Scope::Ingress;
    program.rules.clear();
    program.ingress = [100, 200]
        .into_iter()
        .enumerate()
        .map(|(row, source)| IngressRule {
            origin: Origin::Ingress { v6: false, row },
            matches: any_to(Prefix::V4(Ipv4Addr::new(10, 0, 0, 0), 8), source),
            verdict: IngressVerdict::Police(0, None),
            layer: 0,
            fragments: true,
        })
        .collect();
    let refused =
        |program: &Program, role| peerings(program, &[(role, Error::MeterNotMade)]).unwrap();
    assert_eq!(
        refused(&program, Role::Ingress(1)),
        Exclusions {
            ingress_rules: [(false, 1)].into(),
            ..Exclusions::default()
        }
    );
    assert_eq!(
        refused(
            &program,
            Role::VpcColor(vni(200), 0, dpdk::flow::template::Color::Green)
        ),
        Exclusions {
            ingress_meters: ["ingress/m".to_string()].into(),
            ..Exclusions::default()
        }
    );
    // A meter that was not made has every rule charging it refused: they all pass.
    assert_eq!(
        peerings(
            &program,
            &[
                (Role::Ingress(0), Error::MeterNotMade),
                (Role::Ingress(1), Error::MeterNotMade)
            ]
        )
        .unwrap(),
        Exclusions {
            ingress_rules: [(false, 0), (false, 1)].into(),
            ..Exclusions::default()
        }
    );
    // A refused pass is its VPC's: nothing less is left to software.
    program.ingress[1].verdict = IngressVerdict::Pass;
    assert_eq!(
        refused(&program, Role::Ingress(1)),
        Exclusions {
            vpcs: [vni(200)].into(),
            ..Exclusions::default()
        }
    );
}

fn ratio(rate: u32) -> SampleRatio {
    SampleRatio::for_rate(std::num::NonZeroU32::new(rate).unwrap())
}

fn sampled_plan(program: &Program, rate: Option<u32>) -> Plan {
    let vteps = [(vni(100), Ipv4Addr::new(192, 0, 2, 1))].into();
    let fate = TemplateAction::Queue(RxQueueIndex(0));
    let ratios = rate.map(|rate| (vni(100), ratio(rate)));
    Plan::with_sampling(program, &vteps, &fate, &ratios.into_iter().collect()).unwrap()
}

/// Check that a new ratio rebuilds the VPC's rules, and that the same ratio does not.  The totals of
/// the pick group keep what the old rules counted.
#[test]
fn a_new_ratio_rebuilds_the_vpc_and_keeps_its_totals() {
    let program = policed("m", 1_000_000);
    let fixture = Fixture::new();
    let flows = fixture.flows();
    let mut port = Port::new(&flows);
    let mut follow = |rate| {
        let before = fixture.calls("create");
        let plan = sampled_plan(&program, rate);
        let reconciled = port.reconcile(&plan, port.observe()).unwrap();
        assert!(reconciled.refused.is_empty());
        let picked = port.sampled().get(&vni(100)).copied();
        (fixture.calls("create") > before, picked)
    };
    let counts = |n| {
        Some(NicCounts {
            dropped: n,
            picked: n,
        })
    };
    assert_eq!(follow(None), (true, None));
    fixture.count(5);
    assert_eq!(follow(Some(1000)), (true, counts(5)));
    // Rates that lead to the same ratio change nothing in the NIC
    assert_eq!(follow(Some(1001)), (false, counts(5)));
    // The old rules counted 5, and the fixture says that the new ones did too
    assert_eq!(follow(Some(5000)), (true, counts(10)));
    assert_eq!(follow(None), (true, counts(10)));
}

/// Check that a peering meter's totals include what it colored for a VPC we sample, whose packets
/// do not go through the meter's own color group
#[test]
fn meter_totals_include_sampled_vpcs() {
    let program = policed("m", 1_000_000);
    let fixture = Fixture::new();
    let flows = fixture.flows();
    let mut port = Port::new(&flows);
    let plan = sampled_plan(&program, Some(1000));
    port.reconcile(&plan, port.observe()).unwrap();
    fixture.count(1);
    let totals = port.meter_totals();
    let (passed, dropped) = totals.values().next().unwrap();
    // The fixture has every rule count one packet.  There are three colors in each group.
    assert_eq!((totals.len(), passed.packets, dropped.packets), (1, 4, 2));
}

/// Check that we report only what is new to flow export, and never go back
#[test]
fn only_new_drops_are_reported() {
    let status = FlowExportStatus::default();
    let mut report = SampleReport::default();
    let mut totals = |dropped, picked| {
        report.report(&[(vni(100), NicCounts { dropped, picked })].into(), &status);
        let totals = status.totals().vpcs;
        totals.get(&vni(100)).map(|t| (t.nic_dropped, t.nic_picked))
    };
    assert_eq!(totals(0, 0), None);
    assert_eq!(totals(300, 1), Some((300, 1)));
    assert_eq!(totals(300, 1), Some((300, 1)));
    assert_eq!(totals(0, 0), Some((300, 1)));
    assert_eq!(totals(310, 2), Some((310, 2)));
}

/// What [`install`] installed
struct InstalledPolicy {
    /// Whether [`install_policy`] returned a program
    done: bool,
    peerings: BTreeSet<Peering>,
    /// The attached source VPCs, and whether the NIC picks samples from them
    vpcs: BTreeMap<u32, bool>,
    /// How often we tried to insert a rule
    creates: usize,
    poisoned: bool,
}

/// Install a policy that drops packets from VPCs 100 and 200, with samplers for both.  The NIC
/// refuses the rules that `refuse` gives.  Each one is the number of rules to accept first, counted
/// from the last refused one.
fn install(refuse: &[usize]) -> InstalledPolicy {
    let overlay = crate::differential::an_overlay_that_drops();
    let backend = acl::table::Backend::Reference;
    let limits: rate_limit::RateLimitWriter<rate_limit::PeeringRules> =
        rate_limit::RateLimitWriter::new(
            rate_limit::RateLimits::empty(),
            std::num::NonZeroUsize::MIN,
        );
    limits.apply(&overlay, backend).unwrap();
    let vpcs = [vni(100), vni(200)];
    let seen = Seen {
        filter: &acl_filter::AclFilterContext::reference(&overlay).unwrap(),
        limits: &limits.load(),
        ingress: &rate_limit::RateLimits::empty(),
        destinations: &crate::differential::destinations(&overlay),
        // VPC 300 only receives, but its peering needs a VTEP too
        vteps: &[100, 200, 300]
            .map(|v| (vni(v), Ipv4Addr::new(192, 0, 2, 1)))
            .into(),
        sampling: &vpcs.map(|v| (v, ratio(1000))).into(),
    };
    let fixture = Fixture::new();
    let flows = fixture.flows();
    let mut port = Port::new(&flows);
    for &skip in refuse {
        fixture.fail_after("create", skip, Outcome::Reject);
    }
    let fate = TemplateAction::Queue(RxQueueIndex(0));
    let program = install_policy(&mut port, "test", &seen, &fate, &|| false);
    InstalledPolicy {
        done: program.is_some(),
        peerings: port.attached_peerings(),
        vpcs: port
            .vpcs
            .iter()
            .map(|(vni, g)| (vni.as_u32(), g.spec.sampling.is_some()))
            .collect(),
        creates: fixture.calls("create"),
        poisoned: port.poisoned(),
    }
}

/// Check that the NIC enforces the whole policy when it refuses any one rule while we sample.  We
/// give up on sampling before we give up on any of the policy.
#[test]
fn a_refused_rule_turns_off_sampling_first() {
    let whole = install(&[]);
    assert!(whole.done);
    assert_eq!(whole.vpcs, [(100, true), (200, true)].into());
    assert!(!whole.peerings.is_empty());
    let mut turned_off: BTreeSet<Vec<u32>> = BTreeSet::new();
    for refused in 0..whole.creates {
        let installed = install(&[refused]);
        assert!(installed.done && !installed.poisoned, "rule {refused}");
        assert_eq!(installed.peerings, whole.peerings, "rule {refused}");
        assert_eq!(installed.vpcs.len(), 2, "rule {refused}");
        let off = installed.vpcs.iter().filter(|(_, on)| !**on);
        turned_off.insert(off.map(|(&vni, _)| vni).collect());
    }
    // A VPC's rules only turn off its own sampling, and the rules for every VPC turn off all
    assert_eq!(turned_off, [vec![100], vec![200], vec![100, 200]].into());
}

/// Check that we always finish when the NIC refuses two rules.  If the NIC refuses rules of VPC 100
/// with and without sampling, we leave some of its policy in software and still sample what is left.
#[test]
fn a_rule_refused_without_sampling_is_left_out() {
    let whole = install(&[]);
    let mut still_sampled = 0;
    for first in 0..whole.creates {
        let only_100 = install(&[first]).vpcs == [(100, false), (200, true)].into();
        for second in 0..whole.creates {
            let installed = install(&[first, second]);
            assert!(!installed.poisoned, "{first} {second}");
            if only_100 && installed.done && installed.peerings.len() < whole.peerings.len() {
                // We leave all of the VPC in software if the NIC refused a rule for the whole VPC
                let sampled = installed.vpcs.get(&100);
                assert_ne!(sampled, Some(&false), "{first} {second}");
                still_sampled += usize::from(sampled.is_some());
            }
        }
    }
    assert!(still_sampled > 0);
}

/// Check that we try each VPC only once without sampling, and no VPC that we do not sample
#[test]
fn sampling_is_turned_off_once() {
    let wanted: BTreeMap<_, _> = [(vni(1), ratio(300)), (vni(2), ratio(5000))].into();
    let mut sampling = Sampling::new(wanted.clone());
    assert_eq!(sampling.on(), wanted);
    assert!(!sampling.retry("test", [vni(3)]));
    assert!(sampling.retry("test", [vni(1), vni(3)]));
    assert_eq!(sampling.on(), [(vni(2), ratio(5000))].into());
    assert!(!sampling.retry("test", [vni(1)]));
    sampling.turn_on(&[vni(1)].into());
    assert_eq!(sampling.on(), wanted);
}

/// Check that a refused rule of a pick group stands for its VPC's policy, like the VPC's switch rule
#[test]
fn a_refused_pick_rule_leaves_its_vpcs_peerings_out() {
    let program = policed("m", 1_000_000);
    let refused = |role| peerings(&program, &[(role, Error::TableRefused)]);
    let whole = refused(Role::Switch(vni(100))).unwrap();
    for role in [
        Role::Picked(vni(100)),
        Role::NotPicked(vni(100)),
        Role::VpcColor(vni(100), 0, Color::Red),
    ] {
        assert_eq!(refused(role).unwrap(), whole);
    }
}
