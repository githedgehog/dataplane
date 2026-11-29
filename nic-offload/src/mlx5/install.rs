// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! A [`Plan`] installed on a port, and kept in step with the policy: [`Port`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::rc::Rc;
use std::time::Duration;

use dpdk::dev::{Dev, Started};
use dpdk::flow::template::{
    Color, Counts, MeterProfileId, MeterUnit, SharedActionsTemplate, SharedArg, SharedMeter,
    SharedPatternTemplate, SharedRule, SharedTable, TableConfig, TemplateAction, TemplateError,
    TemplateFlows,
};
use dpdk::flow::{FlowGroup, Ingress, ItemShape};
use net::vxlan::Vni;
use rekon::{SyncCreate, SyncObserve, SyncReconcile, SyncRemove};
use tracing::{error, info, warn};

use super::{
    Arg, Error, Group, IngressSpec, MeterKey, Plan, PlannedTable, PlannedVpc, Role, SELECTOR,
    SWITCH, TRAP, TRAP_DECAPPED, VpcSpec, bank_tag, unknown_state,
};
use crate::Policy;
use crate::program::{Exclusions, IngressVerdict, Origin, Peering, Program, Scope};
use net::packet::{Bank, Mark, Stamp};
use std::num::NonZero;

#[cfg(test)]
mod tests;

/// How often the rules are checked against the published policy.
const POLL: Duration = Duration::from_millis(200);
/// How often a port looks for a restamp while it waits for the policy to change: a flip waits on
/// every port.
const STAMP_POLL: Duration = Duration::from_millis(1);
/// How often hardware counters are reported.
const REPORT: Duration = Duration::from_secs(10);
/// The highest flow group mlx5 hardware steering takes (BlueField-3: 32762 groups).
const MAX_GROUP: u32 = 32_000;

type Rule<'t> = SharedRule<'t, Ingress>;
type Table<'t> = SharedTable<'t, Ingress>;

/// Addresses of the generations [`Port::forget`] kept after their port was lost. One per loss,
/// for the life of the process.
#[allow(
    clippy::disallowed_types,
    reason = "what a lost port keeps outlives the port, and any model execution"
)]
static FORGOTTEN: concurrency::process_global::Mutex<Vec<usize>> =
    concurrency::process_global::Mutex::new(Vec::new());

/// Flow group numbers: 0 is the root, 1 the switch, 2 and 3 the traps, 4 the selector, the rest
/// are handed out and taken back.
#[derive(Debug)]
struct Groups {
    next: u32,
    free: Vec<u32>,
}

impl Groups {
    fn take(&mut self) -> Result<FlowGroup, Error> {
        if let Some(group) = self.free.pop() {
            return Ok(FlowGroup(group));
        }
        if self.next > MAX_GROUP {
            return Err(Error::NoGroup);
        }
        self.next += 1;
        Ok(FlowGroup(self.next - 1))
    }

    fn give(&mut self, group: FlowGroup) {
        self.free.push(group.0);
    }
}

/// The switch table, its catch-all, and the switch rule of each attached VPC.
#[derive(Debug)]
struct Switch<'t> {
    // Fields drop in order: the switch rules before the catch-all, rules before their tables.
    /// Per bank ([`bank`]).
    rules: [BTreeMap<Vni, Rule<'t>>; 2],
    catch_all: Rule<'t>,
    /// The rules delivering exceptions encapsulated, ahead of the switch rules (decapsulation).
    exceptions: Vec<Rule<'t>>,
    table: Table<'t>,
    exception_tables: Vec<Table<'t>>,
}

/// A trap table and its one rule, which stamps what reaches it, with where software resumes.
#[derive(Debug)]
struct TrapRule<'t> {
    // Fields drop in order: the rule before its table.
    rule: Rule<'t>,
    table: Table<'t>,
    /// The planned rule's actions template, for updates in place.
    actions: usize,
    /// The node it traps at (`None`: the root).
    node: Option<NonZero<u8>>,
    /// The bank whose packets it stamps.
    bank: Bank,
}

/// The selector table and its one rule, which writes the bank packets are classified under.
#[derive(Debug)]
struct SelectorRule<'t> {
    // Fields drop in order: the rule before its table.
    rule: Rule<'t>,
    table: Table<'t>,
    /// The planned rule's actions template, for updates in place.
    actions: usize,
}

/// `bank`'s index into the port's per-bank state.
const fn bank(bank: Bank) -> usize {
    match bank {
        Bank::A => 0,
        Bank::B => 1,
    }
}

/// The meters a generation's rules charge.
fn spec_meters(spec: &VpcSpec) -> impl Iterator<Item = &MeterKey> {
    spec.ingress
        .iter()
        .flat_map(|(_, _, _, verdict)| match verdict {
            IngressSpec::Police(first, then) => [Some(first), then.as_ref()],
            _ => [None, None],
        })
        .flatten()
        .chain(spec.limits.iter().map(|(_, _, meter)| meter))
}

/// What the trap rule trapping at `node` writes for `stamp`.
fn trap_mark(stamp: Stamp, node: Option<NonZero<u8>>) -> u32 {
    Mark::new(stamp, node.map(|node| net::packet::Trap::new(node, 0))).to_bits()
}

/// A source VPC's generation of rules.
#[derive(Debug)]
struct Generation<'t> {
    /// Its source VPC.
    vni: Vni,
    spec: VpcSpec,
    /// The names of the meters its ingress color rules count, by their index in the plan it was
    /// built from: what they counted is the meter's, by name, across plans.
    meter_names: BTreeMap<usize, MeterName>,
    entry: FlowGroup,
    rules: Vec<(Role, Rule<'t>)>,
    tables: Vec<Table<'t>>,
    groups: Vec<FlowGroup>,
}

/// A meter, and its color group.
#[derive(Debug)]
struct InstalledMeter<'t> {
    key: MeterKey,
    /// Its color group, if its plan gives it one (a peering meter's).
    colors: Option<MeterColors<'t>>,
    meter: SharedMeter<'t, Ingress>,
}

/// A meter's color group.
#[derive(Debug)]
struct MeterColors<'t> {
    // Fields drop in order: the rules before their table.
    rules: Vec<(Color, Rule<'t>)>,
    table: Table<'t>,
    group: FlowGroup,
}

/// A meter component, by its meter's policy and name, and what it counts (`bits` or `pkts`, as
/// software's meters are labelled): a meter whose two components the NIC chains has one of each.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MeterName {
    /// The policy it is of.
    pub scope: Scope,
    /// The meter's name.
    pub name: String,
    /// What it counts.
    pub unit: &'static str,
}

impl MeterName {
    fn of(key: &MeterKey) -> MeterName {
        let unit = match key.profile.unit {
            MeterUnit::Bytes => "bits",
            MeterUnit::Packets => "pkts",
        };
        MeterName {
            scope: key.scope,
            name: key.name.clone(),
            unit,
        }
    }
}

impl Generation<'_> {
    /// What its ingress drop rules dropped so far.
    fn ingress_dropped(&self) -> u64 {
        self.rules
            .iter()
            .filter(|(role, _)| matches!(role, Role::Ingress(_)))
            .map(|(_, rule)| rule.counts().unwrap_or_default().packets)
            .sum()
    }

    /// What its ingress color rules counted, by meter name: passed (green and yellow), and
    /// dropped (red).
    fn meter_counts(&self) -> BTreeMap<MeterName, (Counts, Counts)> {
        let mut totals: BTreeMap<MeterName, (Counts, Counts)> = BTreeMap::new();
        for (role, rule) in &self.rules {
            let Role::IngressColor(_, meter, color) = *role else {
                continue;
            };
            let Some(name) = self.meter_names.get(&meter) else {
                continue;
            };
            let total = totals.entry(name.clone()).or_default();
            let sum = if color == Color::Red {
                &mut total.1
            } else {
                &mut total.0
            };
            add(sum, rule.counts().unwrap_or_default());
        }
        totals
    }
}

impl InstalledMeter<'_> {
    /// What it passed (green and yellow) and dropped (red) so far.
    fn counts(&self) -> (Counts, Counts) {
        let (mut passed, mut dropped) = (Counts::default(), Counts::default());
        for (color, rule) in self.colors.iter().flat_map(|c| &c.rules) {
            let sum = if *color == Color::Red {
                &mut dropped
            } else {
                &mut passed
            };
            add(sum, rule.counts().unwrap_or_default());
        }
        (passed, dropped)
    }
}

fn add(sum: &mut Counts, counts: Counts) {
    sum.packets += counts.packets;
    sum.bytes += counts.bytes;
}

/// What a port holds, as its reconciler knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// The attached VPCs, and what their generations enforce.
    pub vpcs: BTreeMap<Vni, VpcSpec>,
    /// The meters.
    pub meters: Vec<MeterKey>,
    /// Whether the port's offload is off for good ([`Error::Lost`]).
    pub poisoned: bool,
}

/// What a reconciliation did not do: rules of the program the NIC refused, with why. Their
/// VPCs were not attached.
#[derive(Debug, Default)]
pub struct Reconciled {
    /// The refused rules, by role, with the NIC's reason.
    pub refused: Vec<(Role, Error)>,
}

/// Reconcile a port's rules one source VPC at a time.
///
/// Detach by removing the VPC's switch rule, then destroy its unreachable generation.
/// Attach by building an unreachable generation, then inserting its switch rule.
/// A changed VPC uses software between these steps, so stale policy cannot remain active.
/// Unchanged VPCs and meter token states are preserved; incomplete generations are never attached.
///
/// Uncertain operations disable offload until restart: remove the root rule, or all VPC switch
/// rules if root removal fails. This preserves control-plane steering.
/// [`Port::stale`] reports failure of both paths.
/// Reuse group numbers only after their tables are confirmed removed.
#[derive(Debug)]
pub struct Port<'t> {
    // Fields drop in order: the root first, so no packet enters what goes next.
    root: Option<Rule<'t>>,
    /// With decapsulation, between the root and the switch.
    selector: Option<SelectorRule<'t>>,
    switch: Option<Switch<'t>>,
    /// Per bank ([`bank`]): each bank's VPC generations, which its switch rules jump to.
    vpcs: [BTreeMap<Vni, Generation<'t>>; 2],
    /// After the generations, which jump to them.
    traps: Vec<TrapRule<'t>>,
    /// Per bank: the stamp its trap rules write, of the configuration generation it holds.
    stamps: [Stamp; 2],
    /// The bank the selector writes: what packets are classified under now.
    active: Bank,
    /// The bank reconciling works on ([`Port::target`]).
    target: Bank,
    meters: Vec<InstalledMeter<'t>>,
    flows: &'t TemplateFlows<'t>,
    patterns: Vec<(Vec<ItemShape>, SharedPatternTemplate<'t, Ingress>)>,
    actions: Vec<(Vec<TemplateAction>, SharedActionsTemplate<'t, Ingress>)>,
    groups: Groups,
    next_profile: u32,
    /// For the plan being reconciled: its meters' indices into `meters`.
    plan_meters: Vec<Option<usize>>,
    poisoned: bool,
    /// A root rule whose insertion or removal was not confirmed may still be in the NIC.
    root_lingers: bool,
    /// A switch rule may still exist without a usable handle after failed insertion or removal.
    switch_lingers: bool,
    /// What the ACL denies of torn-down generations dropped, so the total never goes back.
    retired_denied: u64,
    /// What removed meters passed and dropped, by name, for the names the policy still has.
    retired_meters: BTreeMap<MeterName, (Counts, Counts)>,
    /// What the ingress drop rules of torn-down generations dropped, by source VPC.
    retired_ingress: BTreeMap<Vni, u64>,
}

impl<'t> Port<'t> {
    /// A port with nothing installed, programmed through `flows`.
    #[must_use]
    pub fn new(flows: &'t TemplateFlows<'t>) -> Port<'t> {
        Port {
            root: None,
            selector: None,
            switch: None,
            vpcs: [BTreeMap::new(), BTreeMap::new()],
            traps: Vec::new(),
            // Bank B holds no generation until the first flip to it.
            stamps: [Stamp::new(Bank::A, 1), Stamp::new(Bank::B, 0)],
            active: Bank::A,
            target: Bank::A,
            meters: Vec::new(),
            flows,
            patterns: Vec::new(),
            actions: Vec::new(),
            groups: Groups {
                next: 5,
                free: Vec::new(),
            },
            next_profile: 0,
            plan_meters: Vec::new(),
            poisoned: false,
            root_lingers: false,
            switch_lingers: false,
            retired_denied: 0,
            retired_meters: BTreeMap::new(),
            retired_ingress: BTreeMap::new(),
        }
    }

    /// The same port, classifying under `stamp`'s bank, stamped with `stamp`, from the start.
    #[must_use]
    pub fn stamping(mut self, stamp: Stamp) -> Port<'t> {
        self.stamps[bank(stamp.bank())] = stamp;
        self.active = stamp.bank();
        self.target = stamp.bank();
        self
    }

    /// The stamp of what packets are classified under now.
    #[must_use]
    pub fn stamp(&self) -> Stamp {
        self.stamps[bank(self.active)]
    }

    /// The bank packets are classified under now.
    #[must_use]
    pub fn active(&self) -> Bank {
        self.active
    }

    /// Reconcile `bank` from now on: plans to reconcile must be of it ([`Plan::in_bank`]).
    pub fn target(&mut self, bank: Bank) {
        self.target = bank;
    }

    /// Classify under `stamp` from now on: its bank's trap rules rewritten in place to write it,
    /// then, if that bank is not the active one, the selector flipped to it (the train track:
    /// the bank must hold the generation's rules first, [`Port::target`] and reconcile). Before
    /// the rules are installed, they are installed with it.
    ///
    /// # Errors
    ///
    /// If a rule could not be rewritten. Any failure loses the port ([`Port::lose`]): a rule left
    /// stamping or selecting an old generation would have its packets dropped as stale once that
    /// generation retires, so nothing the port holds may stay reachable.
    pub fn restamp(&mut self, stamp: Stamp) -> Result<(), Error> {
        let to = stamp.bank();
        let mut failed = None;
        for trap in self.traps.iter_mut().filter(|trap| trap.bank == to) {
            let args = [SharedArg::Mark(trap_mark(stamp, trap.node))];
            if let Err(e) = trap.table.update(&mut trap.rule, trap.actions, &args) {
                failed = Some(e);
                break;
            }
        }
        if let Some(e) = failed {
            return Err(self.lose("restamping a trap rule", e));
        }
        self.stamps[bank(to)] = stamp;
        if self.active != to {
            if let Some(selector) = &mut self.selector {
                let args = [SharedArg::Tag(bank_tag(to))];
                if let Err(e) = selector
                    .table
                    .update(&mut selector.rule, selector.actions, &args)
                {
                    return Err(self.lose("flipping the selector", e));
                }
            }
            self.active = to;
        }
        Ok(())
    }

    /// Whether the NIC stamps what this port receives: its trap rule is installed, and the port
    /// not lost.
    #[must_use]
    pub fn stamps(&self) -> bool {
        !self.traps.is_empty() && !self.poisoned
    }

    /// Whether the port's offload is off for good.
    #[must_use]
    pub fn poisoned(&self) -> bool {
        self.poisoned
    }

    /// Whether the NIC may still enforce an old policy: the port was lost, and neither its root
    /// rule nor its VPCs' switch rules could be removed.
    #[must_use]
    pub fn stale(&self) -> bool {
        self.root_lingers && self.switch_lingers
    }

    /// Turn offload off for good on this port, as `what` failed with `source`, and make what the
    /// NIC holds unreachable ([`Port::detach_all`]).
    fn lose(&mut self, what: &'static str, source: TemplateError) -> Error {
        error!(
            "{what}: the NIC's rules are no longer known ({source}): offload is off on this port until it restarts"
        );
        self.poisoned = true;
        self.detach_all();
        Error::Lost { what, source }
    }

    /// Make the port's offload unreachable without touching its other rules: remove the root
    /// rule, or failing that every VPC's switch rule, so that the root leads only to the switch's
    /// catch-all, which sends everything to software.
    fn detach_all(&mut self) {
        if let Some(root) = self.root.take() {
            match root.destroy() {
                Ok(()) => {
                    self.root_lingers = false;
                    return;
                }
                Err(e) => {
                    error!("the root rule could not be removed ({e}): detaching every VPC instead");
                    self.root_lingers = true;
                }
            }
        }
        if !self.root_lingers {
            return;
        }
        let rules = self
            .switch
            .as_mut()
            .map_or_default(|s| std::mem::take(&mut s.rules));
        for (vni, rule) in rules.into_iter().flatten() {
            if let Err(e) = rule.destroy() {
                error!(
                    "VPC {vni}'s switch rule could not be removed either ({e}): the NIC may enforce a stale policy until the port restarts"
                );
                self.switch_lingers = true;
            }
        }
        if self.stale() {
            error!(
                "the root and an unconfirmed switch rule may still reach a policy: the NIC may enforce it until the port restarts"
            );
        }
    }

    /// Destroy `rules`; a failure loses the port.
    fn destroy_rules<W>(
        &mut self,
        what: &'static str,
        rules: impl IntoIterator<Item = (W, Rule<'t>)>,
    ) -> Result<(), Error> {
        let mut failed = None;
        for (_, rule) in rules {
            if let Err(e) = rule.destroy() {
                failed.get_or_insert(e);
            }
        }
        match failed {
            None => Ok(()),
            Some(e) => Err(self.lose(what, e)),
        }
    }

    /// Destroy `tables`, whose rules are gone, and then hand `groups` out again; a failure loses
    /// the port, and the groups are not handed out again.
    fn destroy_tables(
        &mut self,
        what: &'static str,
        tables: impl IntoIterator<Item = Table<'t>>,
        groups: impl IntoIterator<Item = FlowGroup>,
    ) -> Result<(), Error> {
        let mut failed = None;
        for table in tables {
            if let Err(e) = table.destroy() {
                failed.get_or_insert(e);
            }
        }
        if let Some(e) = failed {
            return Err(self.lose(what, e));
        }
        for group in groups {
            self.groups.give(group);
        }
        Ok(())
    }

    /// Insert a rule; an operation that leaves the NIC's state unknown loses the port, a refusal is
    /// returned as `Ok(Err(..))`.
    fn insert(
        &mut self,
        what: &'static str,
        table: &Table<'t>,
        rule: &super::PlannedRule,
        args: &[SharedArg<'t, Ingress>],
    ) -> Result<Result<Rule<'t>, Error>, Error> {
        match table.insert(0, &rule.pattern, rule.actions, args) {
            Ok(installed) => Ok(Ok(installed)),
            Err(e) if unknown_state(&e) => Err(self.lose(what, e)),
            Err(e) => Ok(Err(e.into())),
        }
    }

    /// The pattern template of `plan`'s pattern `index`, made or reused by shape.
    fn pattern(
        &mut self,
        plan: &Plan,
        index: usize,
    ) -> Result<SharedPatternTemplate<'t, Ingress>, Error> {
        let pattern = &plan.patterns[index];
        if let Some((_, template)) = self.patterns.iter().find(|(s, _)| s == pattern.shapes()) {
            return Ok(Rc::clone(template));
        }
        let template = Rc::new(self.flows.pattern_template::<Ingress, _>(pattern)?);
        self.patterns
            .push((pattern.shapes().to_vec(), Rc::clone(&template)));
        Ok(template)
    }

    /// The actions template of `plan`'s actions `index`, made or reused.
    fn actions(
        &mut self,
        plan: &Plan,
        index: usize,
    ) -> Result<SharedActionsTemplate<'t, Ingress>, Error> {
        let actions = &plan.actions[index];
        if let Some((_, template)) = self.actions.iter().find(|(a, _)| a == actions) {
            return Ok(Rc::clone(template));
        }
        let template = Rc::new(self.flows.actions_template::<Ingress>(actions)?);
        self.actions.push((actions.clone(), Rc::clone(&template)));
        Ok(template)
    }

    /// Create `planned`'s table in `group`.
    fn table(
        &mut self,
        plan: &Plan,
        planned: &PlannedTable,
        group: FlowGroup,
    ) -> Result<Table<'t>, Error> {
        let pattern = self.pattern(plan, planned.pattern)?;
        let actions = planned
            .actions
            .iter()
            .map(|&a| self.actions(plan, a))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(SharedTable::new(
            self.flows,
            TableConfig {
                group,
                priority: planned.priority,
                capacity: planned.capacity,
            },
            &[pattern],
            &actions,
        )?)
    }

    /// The arguments of a rule: groups numbered by `group`, meters from the installed ones.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MeterNotMade`] if an argument names a meter of the plan that is not
    /// installed, and `group`'s error for a group it cannot number.
    fn args(
        &self,
        args: &[Arg],
        group: &dyn Fn(Group) -> Result<FlowGroup, Error>,
    ) -> Result<Vec<SharedArg<'t, Ingress>>, Error> {
        args.iter()
            .map(|&arg| match arg {
                Arg::Jump(g) => group(g).map(SharedArg::Jump),
                Arg::Meter(m) => Ok(SharedArg::Meter(self.installed_meter(m)?.meter.clone())),
                Arg::Mark(id) => Ok(SharedArg::Mark(id)),
                // A trap rule's stamp is its bank's (`fixed`); the active bank's otherwise.
                Arg::Stamp(node) => Ok(SharedArg::Mark(trap_mark(self.stamp(), node))),
                Arg::Meta(value) => Ok(SharedArg::Meta(value)),
                Arg::Select => Ok(SharedArg::Tag(bank_tag(self.active))),
                Arg::Tag(value) => Ok(SharedArg::Tag(value)),
            })
            .collect()
    }

    /// The installed meter of the plan's meter `index`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MeterNotMade`] if it is not installed.
    fn installed_meter(&self, index: usize) -> Result<&InstalledMeter<'t>, Error> {
        self.plan_meters
            .get(index)
            .copied()
            .flatten()
            .and_then(|installed| self.meters.get(installed))
            .ok_or(Error::MeterNotMade)
    }

    /// The group number of `group`, in a generation whose own groups are `own`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MeterNotMade`] for the color group of a meter that is not installed, and
    /// [`Error::NoSuchGroup`] for a generation's group not in `own`.
    fn number(&self, group: Group, own: &BTreeMap<Group, FlowGroup>) -> Result<FlowGroup, Error> {
        match group {
            Group::Root => Ok(FlowGroup(0)),
            Group::Switch => Ok(SWITCH),
            Group::Trap => Ok(TRAP),
            Group::TrapDecapped => Ok(TRAP_DECAPPED),
            Group::Selector => Ok(SELECTOR),
            Group::Color(m) => self
                .installed_meter(m)?
                .colors
                .as_ref()
                .map(|c| c.group)
                .ok_or(Error::NoSuchGroup(group)),
            Group::Ingress(_)
            | Group::IngressColor(..)
            | Group::Deny(_)
            | Group::Police(_)
            | Group::Exit(_)
            | Group::AclDispatch(_)
            | Group::Acl(..) => own.get(&group).copied().ok_or(Error::NoSuchGroup(group)),
        }
    }

    /// Make sure of the traps, the switch table, its catch-all, the selector and the root, in
    /// that order.
    fn fixed(&mut self, plan: &Plan) -> Result<(), Error> {
        let [root, switch, catch_all, exceptions @ ..] = plan.fixed.as_slice() else {
            return Ok(());
        };
        if self.traps.is_empty() {
            for planned in &plan.traps {
                let group = if planned.group == Group::TrapDecapped {
                    TRAP_DECAPPED
                } else {
                    TRAP
                };
                // One table per trap group, a rule per bank in it: the table owns its rules'
                // template, so every rule but the first shares the first's table.
                let table = self.table(plan, planned, group)?;
                for rule in &planned.rules {
                    let (node, of) = match (rule.args.as_slice(), rule.role) {
                        ([Arg::Stamp(node)], Role::Trap(_, of)) => (*node, of),
                        _ => return Err(Error::NoSuchGroup(planned.group)),
                    };
                    let args = [SharedArg::Mark(trap_mark(self.stamps[bank(of)], node))];
                    let installed = self.insert("inserting a trap rule", &table, rule, &args)??;
                    self.traps.push(TrapRule {
                        rule: installed,
                        table: table.clone(),
                        actions: rule.actions,
                        node,
                        bank: of,
                    });
                }
            }
        }
        if self.switch.is_none() {
            let table = self.table(plan, switch, SWITCH)?;
            let catch_all_table = self.table(plan, catch_all, SWITCH)?;
            let catch_all = self.insert(
                "inserting the switch's catch-all",
                &catch_all_table,
                &catch_all.rules[0],
                &[],
            )??;
            let mut exception_rules = Vec::with_capacity(exceptions.len());
            let mut exception_tables = Vec::with_capacity(exceptions.len());
            for planned in exceptions {
                let table = self.table(plan, planned, SWITCH)?;
                exception_rules.push(self.insert(
                    "inserting a switch exception",
                    &table,
                    &planned.rules[0],
                    &[],
                )??);
                exception_tables.push(table);
            }
            self.switch = Some(Switch {
                rules: [BTreeMap::new(), BTreeMap::new()],
                catch_all,
                exceptions: exception_rules,
                table,
                exception_tables,
            });
        }
        if let Some(planned) = &plan.selector
            && self.selector.is_none()
        {
            let table = self.table(plan, planned, SELECTOR)?;
            let rule = &planned.rules[0];
            let args = self.args(&rule.args, &|g| Err(Error::NoSuchGroup(g)))?;
            let installed = self.insert("inserting the selector rule", &table, rule, &args)??;
            self.selector = Some(SelectorRule {
                rule: installed,
                table,
                actions: rule.actions,
            });
        }
        if self.root.is_none() {
            let table = self.table(plan, root, FlowGroup(0))?;
            let rule = &root.rules[0];
            match table.insert(0, &rule.pattern, rule.actions, &[]) {
                Ok(installed) => self.root = Some(installed),
                Err(e) if unknown_state(&e) => {
                    self.root_lingers = true;
                    return Err(self.lose("inserting the root rule", e));
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Make sure of `plan`'s meters, reusing installed ones by key; a meter that cannot be made
    /// is left out, and so are the rules that charge it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Lost`] if the port was lost; refusals are returned by meter.
    fn meters(&mut self, plan: &Plan) -> Result<Vec<(usize, Error)>, Error> {
        let mut failed = Vec::new();
        let installed = MeterIndex::new(self.meters.iter().map(|m| &m.key));
        let found: Vec<Option<usize>> = plan
            .meters
            .iter()
            .map(|planned| installed.find(&planned.key))
            .collect();
        self.plan_meters = Vec::with_capacity(plan.meters.len());
        for (index, found) in found.into_iter().enumerate() {
            if let Some(found) = found {
                self.plan_meters.push(Some(found));
                continue;
            }
            match self.meter(plan, index)? {
                Ok(meter) => {
                    self.meters.push(meter);
                    self.plan_meters.push(Some(self.meters.len() - 1));
                }
                Err(e) => {
                    failed.push((index, e));
                    self.plan_meters.push(None);
                }
            }
        }
        Ok(failed)
    }

    /// Make the meter `index` of `plan` and its color group: `Ok(Err(..))` if refused (what was
    /// made of it is removed again), `Err` if the port was lost.
    fn meter(
        &mut self,
        plan: &Plan,
        index: usize,
    ) -> Result<Result<InstalledMeter<'t>, Error>, Error> {
        let planned = &plan.meters[index];
        self.next_profile += 1;
        let profile = match self
            .flows
            .meter_profile(MeterProfileId(self.next_profile), &planned.key.profile)
        {
            Ok(profile) => Rc::new(profile),
            Err(e) => return Ok(Err(e.into())),
        };
        let meter = match SharedMeter::new(self.flows, &profile) {
            Ok(meter) => meter,
            Err(e) if unknown_state(&e) => return Err(self.lose("making a meter", e)),
            Err(e) => return Ok(Err(e.into())),
        };
        let Some(planned_colors) = &planned.colors else {
            return Ok(Ok(InstalledMeter {
                key: planned.key.clone(),
                colors: None,
                meter,
            }));
        };
        let group = match self.groups.take() {
            Ok(group) => group,
            Err(e) => return Ok(Err(e)),
        };
        let table = match self.table(plan, planned_colors, group) {
            Ok(table) => table,
            Err(e) => {
                self.groups.give(group);
                return Ok(Err(e));
            }
        };
        let mut rules = Vec::new();
        for rule in &planned_colors.rules {
            let Role::Color(_, color) = rule.role else {
                unreachable!("a color table holds color rules")
            };
            match self.insert("inserting a color rule", &table, rule, &[])? {
                Ok(installed) => rules.push((color, installed)),
                Err(e) => {
                    self.destroy_rules("removing a refused meter's color rules", rules)?;
                    self.destroy_tables(
                        "removing a refused meter's color table",
                        [table],
                        [group],
                    )?;
                    return Ok(Err(e));
                }
            }
        }
        Ok(Ok(InstalledMeter {
            key: planned.key.clone(),
            colors: Some(MeterColors {
                rules,
                table,
                group,
            }),
            meter,
        }))
    }

    /// Remove an installed meter: its color rules, then its table, then (with its handle) the
    /// meter; its group is handed out again.
    fn unmake(&mut self, meter: InstalledMeter<'t>) -> Result<(), Error> {
        let (passed, dropped) = meter.counts();
        let retired = self
            .retired_meters
            .entry(MeterName::of(&meter.key))
            .or_default();
        add(&mut retired.0, passed);
        add(&mut retired.1, dropped);
        let Some(MeterColors {
            rules,
            table,
            group,
        }) = meter.colors
        else {
            return Ok(());
        };
        self.destroy_rules("removing a meter's color rules", rules)?;
        self.destroy_tables("removing a meter's color table", [table], [group])
    }

    /// Build `planned`'s generation, unreachable; on a refusal, what was built is removed again
    /// and the refused rules returned.
    fn build(
        &mut self,
        plan: &Plan,
        vni: Vni,
        planned: &PlannedVpc,
    ) -> Result<Result<Generation<'t>, Vec<(Role, Error)>>, Error> {
        let mut own = BTreeMap::new();
        let mut generation = Generation {
            vni,
            spec: planned.spec.clone(),
            meter_names: planned
                .tables
                .iter()
                .filter_map(|t| match t.group {
                    Group::IngressColor(_, m) => Some((m, MeterName::of(&plan.meters.get(m)?.key))),
                    _ => None,
                })
                .collect(),
            entry: FlowGroup(0),
            rules: Vec::new(),
            tables: Vec::new(),
            groups: Vec::new(),
        };
        let mut refused = Vec::new();
        for table in &planned.tables {
            if let std::collections::btree_map::Entry::Vacant(entry) = own.entry(table.group) {
                let group = match self.groups.take() {
                    Ok(group) => group,
                    Err(e) => {
                        // Nothing was built in them yet.
                        for group in generation.groups.drain(..) {
                            self.groups.give(group);
                        }
                        return Err(e);
                    }
                };
                entry.insert(group);
                generation.groups.push(group);
            }
        }
        generation.entry = own[&planned.entry];
        for planned_table in &planned.tables {
            let number = own[&planned_table.group];
            let table = match self.table(plan, planned_table, number) {
                Ok(table) => table,
                Err(e) => {
                    let mut rules = planned_table.rules.iter();
                    if let Some(first) = rules.next() {
                        refused.push((first.role, e));
                        refused.extend(rules.map(|r| (r.role, Error::TableRefused)));
                    }
                    continue;
                }
            };
            for rule in &planned_table.rules {
                let group = |g| self.number(g, &own);
                let args = match self.args(&rule.args, &group) {
                    Ok(args) => args,
                    Err(e) => {
                        refused.push((rule.role, e));
                        continue;
                    }
                };
                match self.insert("inserting a generation's rule", &table, rule, &args) {
                    Ok(Ok(installed)) => generation.rules.push((rule.role, installed)),
                    Ok(Err(e)) => refused.push((rule.role, e)),
                    Err(lost) => {
                        // What is already built stays, unreachable, with the port lost.
                        generation.tables.push(table);
                        Self::forget(generation);
                        return Err(lost);
                    }
                }
            }
            generation.tables.push(table);
        }
        if refused.is_empty() {
            return Ok(Ok(generation));
        }
        self.teardown(generation)?;
        Ok(Err(refused))
    }

    /// Remove a detached generation's rules, then its tables, and take its groups back.
    fn teardown(&mut self, generation: Generation<'t>) -> Result<(), Error> {
        self.retired_denied += generation
            .rules
            .iter()
            .filter(|(role, _)| matches!(role, Role::Deny(_)))
            .map(|(_, rule)| rule.counts().unwrap_or_default().packets)
            .sum::<u64>();
        *self.retired_ingress.entry(generation.vni).or_default() += generation.ingress_dropped();
        for (name, (passed, dropped)) in generation.meter_counts() {
            let retired = self.retired_meters.entry(name).or_default();
            add(&mut retired.0, passed);
            add(&mut retired.1, dropped);
        }
        let Generation {
            rules,
            tables,
            groups,
            ..
        } = generation;
        self.destroy_rules("removing a generation's rules", rules)?;
        self.destroy_tables("removing a generation's tables", tables, groups)
    }

    /// Retain an unreachable generation after losing the port; port stop removes its native state.
    /// Keep its address in [`FORGOTTEN`] so `LeakSanitizer` recognizes the deliberate retention.
    fn forget(generation: Generation<'t>) {
        let raw = Box::into_raw(Box::new(generation));
        FORGOTTEN
            .lock()
            .unwrap_or_else(concurrency::process_global::PoisonError::into_inner)
            .push(raw.expose_provenance());
    }

    /// Remove everything: the root first, then the rest.
    fn clear(&mut self) -> Result<(), Error> {
        if let Some(root) = self.root.take()
            && let Err(e) = root.destroy()
        {
            self.root_lingers = true;
            return Err(self.lose("removing the root rule", e));
        }
        let target = self.target;
        for of in [Bank::A, Bank::B] {
            self.target = of;
            let vnis: Vec<Vni> = self.vpcs[bank(of)].keys().copied().collect();
            for vni in vnis {
                self.remove(vni)?;
            }
        }
        self.target = target;
        if let Some(switch) = self.switch.take() {
            let Switch {
                rules,
                catch_all,
                exceptions,
                table,
                exception_tables,
            } = switch;
            let rules = rules
                .into_iter()
                .flatten()
                .map(|(vni, rule)| (Some(vni), rule))
                .chain([(None, catch_all)])
                .chain(exceptions.into_iter().map(|rule| (None, rule)));
            self.destroy_rules("removing the switch rules", rules)?;
            drop(table);
            drop(exception_tables);
        }
        if let Some(SelectorRule { rule, table, .. }) = self.selector.take() {
            self.destroy_rules("removing the selector rule", [((), rule)])?;
            drop(table);
        }
        for TrapRule { rule, table, .. } in std::mem::take(&mut self.traps) {
            self.destroy_rules("removing a trap rule", [((), rule)])?;
            drop(table);
        }
        for meter in std::mem::take(&mut self.meters) {
            self.unmake(meter)?;
        }
        self.plan_meters.clear();
        Ok(())
    }

    /// Drop templates no table uses any more.
    fn prune(&mut self) {
        self.patterns.retain(|(_, t)| Rc::strong_count(t) > 1);
        self.actions.retain(|(_, t)| Rc::strong_count(t) > 1);
    }

    /// What each counting rule has counted so far, by role, for the plan last reconciled.
    /// Hardware counters lag (by about half a second on a BlueField-3).
    #[must_use]
    pub fn counts(&self) -> Vec<(Role, Counts)> {
        let mut counts: Vec<(Role, Counts)> = self.vpcs[bank(self.active)]
            .values()
            .flat_map(|g| &g.rules)
            .filter(|(role, _)| {
                matches!(
                    role,
                    Role::Deny(_) | Role::Ingress(_) | Role::IngressColor(..)
                )
            })
            .map(|(role, rule)| (*role, rule.counts().unwrap_or_default()))
            .collect();
        for (index, installed) in self.plan_meters.iter().enumerate() {
            let Some(meter) = installed.and_then(|i| self.meters.get(i)) else {
                continue;
            };
            for (color, rule) in meter.colors.iter().flat_map(|c| &c.rules) {
                counts.push((
                    Role::Color(index, *color),
                    rule.counts().unwrap_or_default(),
                ));
            }
        }
        counts
    }

    /// What the NIC's ACL denies dropped on this port, ever (up to the counters' lag).
    #[must_use]
    pub fn denied_total(&self) -> u64 {
        self.retired_denied
            + self
                .counts()
                .iter()
                .filter(|(role, _)| matches!(role, Role::Deny(_)))
                .map(|(_, c)| c.packets)
                .sum::<u64>()
    }

    /// What each named meter passed and dropped in the NIC on this port, since the policy last
    /// gained a meter of that name (up to the counters' lag).
    #[must_use]
    pub fn meter_totals(&self) -> BTreeMap<MeterName, (Counts, Counts)> {
        let mut totals = self.retired_meters.clone();
        for meter in &self.meters {
            let (passed, dropped) = meter.counts();
            let total = totals.entry(MeterName::of(&meter.key)).or_default();
            add(&mut total.0, passed);
            add(&mut total.1, dropped);
        }
        // Ingress meters count in their source VPCs' color groups, in either bank.
        for generation in self.vpcs.iter().flat_map(BTreeMap::values) {
            for (name, (passed, dropped)) in generation.meter_counts() {
                let total = totals.entry(name).or_default();
                add(&mut total.0, passed);
                add(&mut total.1, dropped);
            }
        }
        totals
    }

    /// What the NIC's ingress drop rules dropped on this port, by source VPC, ever (up to the
    /// counters' lag).
    #[must_use]
    pub fn ingress_dropped(&self) -> BTreeMap<Vni, u64> {
        let mut totals = self.retired_ingress.clone();
        for (vni, generation) in self.vpcs.iter().flatten() {
            *totals.entry(*vni).or_default() += generation.ingress_dropped();
        }
        totals
    }

    /// Detach the VPCs whose generation `plan` changes or leaves out; the rest stay attached.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Lost`] if the port was lost.
    pub fn detach_changed(&mut self, plan: &Plan) -> Result<(), Error> {
        let changed: Vec<Vni> = self.vpcs[bank(self.target)]
            .iter()
            .filter(|(vni, generation)| {
                plan.vpcs
                    .get(*vni)
                    .is_none_or(|planned| planned.spec != generation.spec)
            })
            .map(|(vni, _)| *vni)
            .collect();
        for vni in changed {
            self.remove(vni)?;
        }
        Ok(())
    }

    /// The peerings the NIC enforces: those of the attached VPCs' rules.
    #[must_use]
    pub fn attached_peerings(&self) -> BTreeSet<Peering> {
        self.vpcs[bank(self.active)]
            .values()
            .flat_map(|g| g.spec.peerings.iter().copied())
            .collect()
    }

    /// How many rules of the bank last reconciled (the target: banked, it is installed before
    /// the selector turns to it) have a role `which` accepts.
    #[must_use]
    pub fn installed(&self, which: impl Fn(Role) -> bool) -> usize {
        self.vpcs[bank(self.target)]
            .values()
            .flat_map(|g| &g.rules)
            .filter(|(role, _)| which(*role))
            .count()
    }
}

impl SyncObserve for Port<'_> {
    type Observation<'a>
        = Observed
    where
        Self: 'a;

    fn observe(&self) -> Observed {
        Observed {
            vpcs: self.vpcs[bank(self.target)]
                .iter()
                .map(|(&vni, g)| (vni, g.spec.clone()))
                .collect(),
            meters: self.meters.iter().map(|m| m.key.clone()).collect(),
            poisoned: self.poisoned,
        }
    }
}

impl SyncCreate for Port<'_> {
    /// A plan, and the VPC of it to attach.
    type Requirement<'a>
        = (&'a Plan, Vni)
    where
        Self: 'a;
    /// The refused rules, if the generation was not attached; an error if the port failed.
    type Outcome<'a>
        = Result<Vec<(Role, Error)>, Error>
    where
        Self: 'a;

    /// Build the VPC's generation aside, then attach it with its switch rule.
    fn create<'a>(&mut self, (plan, vni): (&'a Plan, Vni)) -> Self::Outcome<'a>
    where
        Self: 'a,
    {
        let Some(planned) = plan.vpcs.get(&vni) else {
            return Ok(Vec::new());
        };
        let generation = match self.build(plan, vni, planned)? {
            Ok(generation) => generation,
            Err(refused) => return Ok(refused),
        };
        let Some(rule) = plan
            .fixed
            .get(1)
            .and_then(|t| t.rules.iter().find(|r| r.role == Role::Switch(vni)))
        else {
            self.teardown(generation)?;
            return Ok(Vec::new());
        };
        let entry = generation.entry;
        // The planned arguments, with the generation's entry for its jump.
        let args: Result<Vec<SharedArg<'_, Ingress>>, Error> = rule
            .args
            .iter()
            .map(|arg| match *arg {
                Arg::Mark(id) => Ok(SharedArg::Mark(id)),
                Arg::Meta(value) => Ok(SharedArg::Meta(value)),
                Arg::Jump(_) => Ok(SharedArg::Jump(entry)),
                // A switch rule charges no meter, nor stamps, nor selects.
                Arg::Meter(_) | Arg::Stamp(_) | Arg::Select | Arg::Tag(_) => {
                    Err(Error::MeterNotMade)
                }
            })
            .collect();
        let args = match args {
            Ok(args) => args,
            Err(e) => {
                self.teardown(generation)?;
                return Err(e);
            }
        };
        let Some(switch) = self.switch.as_mut() else {
            self.teardown(generation)?;
            return Err(Error::NoSwitch);
        };
        // Leave every existing switch rule reachable by lose()/detach_all() if insertion fails.
        let inserted = switch.table.insert(0, &rule.pattern, rule.actions, &args);
        match inserted {
            Ok(installed) => {
                switch.rules[bank(self.target)].insert(vni, installed);
                self.vpcs[bank(self.target)].insert(vni, generation);
                Ok(Vec::new())
            }
            Err(e) if unknown_state(&e) => {
                // The new switch may already reach this generation, but no handle was returned.
                // Removing the known switch rules alone cannot prove that the port is detached.
                self.switch_lingers = true;
                Self::forget(generation);
                Err(self.lose("inserting a switch rule", e))
            }
            Err(e) => {
                let mut refused = vec![(Role::Switch(vni), e.into())];
                refused.extend(
                    generation
                        .rules
                        .iter()
                        .map(|(role, _)| (*role, Error::SwitchRefused)),
                );
                self.teardown(generation)?;
                Ok(refused)
            }
        }
    }
}

impl SyncRemove for Port<'_> {
    /// The VPC to detach.
    type Observation<'a>
        = Vni
    where
        Self: 'a;
    type Outcome<'a>
        = Result<(), Error>
    where
        Self: 'a;

    /// Detach the VPC (its traffic goes to software), then tear its generation down.
    fn remove<'a>(&mut self, vni: Vni) -> Self::Outcome<'a>
    where
        Self: 'a,
    {
        let of = bank(self.target);
        if let Some(rule) = self.switch.as_mut().and_then(|s| s.rules[of].remove(&vni))
            && let Err(e) = rule.destroy()
        {
            self.switch_lingers = true;
            return Err(self.lose("removing a switch rule", e));
        }
        match self.vpcs[of].remove(&vni) {
            Some(generation) => self.teardown(generation),
            None => Ok(()),
        }
    }
}

impl SyncReconcile for Port<'_> {
    type Requirement<'a>
        = &'a Plan
    where
        Self: 'a;
    type Observation<'a>
        = Observed
    where
        Self: 'a;
    type Outcome<'a>
        = Result<Reconciled, Error>
    where
        Self: 'a;

    /// Detach the VPCs whose policy changed or went, make sure of the fixed rules and the
    /// meters, and attach the VPCs not attached.
    fn reconcile<'a>(&mut self, plan: &'a Plan, observed: Observed) -> Self::Outcome<'a>
    where
        Self: 'a,
    {
        if observed.poisoned {
            return Err(Error::Poisoned);
        }
        for (vni, spec) in &observed.vpcs {
            if plan
                .vpcs
                .get(vni)
                .is_none_or(|planned| planned.spec != *spec)
            {
                self.remove(*vni)?;
            }
        }
        let other = &self.vpcs[1 - bank(self.target)];
        if plan.vpcs.is_empty() {
            // The other bank may still hold a generation in use: only an empty port is cleared.
            if other.is_empty() {
                self.clear()?;
                self.retired_meters.clear();
                self.prune();
            }
            return Ok(Reconciled::default());
        }
        // The other bank's generations keep charging their meters.
        let others: Vec<MeterKey> = other
            .values()
            .flat_map(|generation| spec_meters(&generation.spec))
            .cloned()
            .collect();
        // Meters the plan does not want go before new ones are made, which may need their room:
        // no attached generation charges them, as an attached one's spec (its meters with it) is
        // the plan's.
        let wanted = MeterIndex::new(plan.meters.iter().map(|m| &m.key));
        let mut kept = Vec::new();
        for meter in std::mem::take(&mut self.meters) {
            if wanted.find(&meter.key).is_some() || others.contains(&meter.key) {
                kept.push(meter);
            } else {
                self.unmake(meter)?;
            }
        }
        self.meters = kept;
        // A removed meter's counts are kept while the policy still has a meter of its name, so
        // its totals never go back; a name the policy dropped goes with them.
        self.retired_meters
            .retain(|name, _| wanted.has_name(name.scope, &name.name));
        self.fixed(plan)?;
        let mut reconciled = Reconciled::default();
        let failed = self.meters(plan)?;
        if !failed.is_empty() {
            let mut charging: HashMap<usize, Vec<Role>> = HashMap::new();
            for rule in plan
                .vpcs
                .values()
                .flat_map(|vpc| vpc.tables.iter().flat_map(|t| &t.rules))
            {
                for arg in &rule.args {
                    if let Arg::Meter(meter) = *arg {
                        charging.entry(meter).or_default().push(rule.role);
                    }
                }
            }
            for (meter, why) in failed {
                let mut roles = charging.remove(&meter).unwrap_or_default().into_iter();
                if let Some(first) = roles.next() {
                    reconciled.refused.push((first, why));
                    reconciled
                        .refused
                        .extend(roles.map(|role| (role, Error::MeterNotMade)));
                }
            }
        }
        let attach: Vec<Vni> = plan
            .vpcs
            .keys()
            .filter(|vni| !self.vpcs[bank(self.target)].contains_key(vni))
            .copied()
            .collect();
        for vni in attach {
            reconciled.refused.extend(self.create((plan, vni))?);
        }
        self.prune();
        Ok(reconciled)
    }
}

impl Drop for Port<'_> {
    fn drop(&mut self) {
        if let Err(e) = self.clear() {
            warn!("the NIC's rules could not all be removed: {e}");
        }
    }
}

/// Meter keys, indexed by name: a port may hold tens of thousands of meters, and matching
/// plans against them one by one would be quadratic.
struct MeterIndex<'k> {
    keys: Vec<&'k MeterKey>,
    by_name: HashMap<(Scope, &'k str), Vec<usize>>,
}

impl<'k> MeterIndex<'k> {
    fn new(keys: impl IntoIterator<Item = &'k MeterKey>) -> MeterIndex<'k> {
        let keys: Vec<&MeterKey> = keys.into_iter().collect();
        let mut by_name: HashMap<(Scope, &str), Vec<usize>> = HashMap::new();
        for (index, key) in keys.iter().enumerate() {
            by_name
                .entry((key.scope, key.name.as_str()))
                .or_default()
                .push(index);
        }
        MeterIndex { keys, by_name }
    }

    /// The index of `key`, if it is here.
    fn find(&self, key: &MeterKey) -> Option<usize> {
        self.by_name
            .get(&(key.scope, key.name.as_str()))?
            .iter()
            .copied()
            .find(|&index| self.keys[index] == key)
    }

    /// Whether a key of `scope` named `name` is here.
    fn has_name(&self, scope: Scope, name: &str) -> bool {
        self.by_name.contains_key(&(scope, name))
    }
}

/// The rules of a plan while it is installed by [`with_installed`].
#[derive(Debug)]
pub struct Installed<'a, 't> {
    port: &'a Port<'t>,
    refused: &'a [(Role, Error)],
}

impl Installed<'_, '_> {
    /// The rules of the program the NIC refused, and why: their VPCs were not attached.
    #[must_use]
    pub fn refused(&self) -> &[(Role, Error)] {
        self.refused
    }

    /// What each counting rule has counted so far, by role; see [`Port::counts`].
    #[must_use]
    pub fn counts(&self) -> Vec<(Role, Counts)> {
        self.port.counts()
    }

    /// How many installed rules have a role `which` accepts.
    #[must_use]
    pub fn installed(&self, which: impl Fn(Role) -> bool) -> usize {
        self.port.installed(which)
    }
}

/// Install `plan` on `flows`' port, call `f` while it is installed, and remove it again.
///
/// VPCs with a rule the NIC refused are not attached: their rules are listed in
/// [`Installed::refused`].
///
/// # Errors
///
/// Returns the first failure of what the plan cannot do without (the root, the switch); whatever
/// was installed is removed again.
pub fn with_installed<'t, R>(
    flows: &'t TemplateFlows<'t>,
    plan: &Plan,
    f: impl FnOnce(&Installed<'_, 't>) -> R,
) -> Result<R, Error> {
    let mut port = Port::new(flows);
    let observed = port.observe();
    let reconciled = port.reconcile(plan, observed)?;
    let result = f(&Installed {
        port: &port,
        refused: &reconciled.refused,
    });
    drop(port);
    Ok(result)
}

/// The peerings a refused rule of role `role` is of: what must stay in software with it.
fn role_peerings(program: &Program, refused: Role) -> Vec<Peering> {
    match refused {
        Role::Police(rule) => program
            .rules
            .get(rule)
            .map(|r| r.peering)
            .into_iter()
            .collect(),
        Role::Deny(deny) => program
            .denies
            .get(deny)
            .map(|d| d.peering)
            .into_iter()
            .collect(),
        Role::Switch(vni)
        | Role::Pass(vni)
        | Role::CatchAll(Group::Deny(vni) | Group::Police(vni) | Group::AclDispatch(vni)) => {
            program
                .denies
                .iter()
                .filter(|d| d.matches.src_vni == vni)
                .map(|d| d.peering)
                .chain(
                    program
                        .rules
                        .iter()
                        .filter(|r| r.matches.src_vni == vni)
                        .map(|r| r.peering),
                )
                .chain(
                    program
                        .acls
                        .iter()
                        .filter(|acl| acl.src == vni)
                        .map(|acl| acl.peering),
                )
                .collect()
        }
        // The VPC isn't attached: its planned ACL's peering, and the rest of its rules', stay in
        // software.
        Role::Acl(vni) => role_peerings(program, Role::Switch(vni)),
        Role::Color(meter, _) => program
            .rules
            .iter()
            .filter(|r| r.meter == meter)
            .map(|r| r.peering)
            .collect(),
        Role::Root
        | Role::Ingress(_)
        | Role::IngressColor(..)
        | Role::Exception(_)
        | Role::Trap(..)
        | Role::Selector
        | Role::CatchAll(
            Group::Root
            | Group::Switch
            | Group::Trap
            | Group::TrapDecapped
            | Group::Selector
            | Group::Color(_)
            | Group::Ingress(_)
            | Group::IngressColor(..)
            | Group::Exit(_)
            | Group::Acl(..),
        ) => Vec::new(),
    }
}

/// Map refused rules to software exclusions:
///
/// - An ingress rule excludes itself; an ingress color rule excludes its meter.
/// - A generation rule excludes the VPC if it has ingress rules, otherwise all its peerings.
/// - Peering rate-limit, deny and color rules exclude the affected peerings.
///
/// # Errors
///
/// Returns the first refused rule with no corresponding policy in `program`.
pub(crate) fn peerings(program: &Program, refused: &[(Role, Error)]) -> Result<Exclusions, Role> {
    let mut excluded = Exclusions::default();
    let has_ingress = |vni: Vni| program.ingress.iter().any(|r| r.matches.src_vni == vni);
    for (role, _) in refused {
        // Refused for its pattern or its meter: either way, passing it to software is exact.
        if let Role::Ingress(rule) = *role
            && let Some(r) = program.ingress.get(rule)
            && r.verdict != IngressVerdict::Pass
            && let Origin::Ingress { v6, row } = r.origin
        {
            excluded.ingress_rules.insert((v6, row));
            continue;
        }
        let ingress_meter = match *role {
            Role::IngressColor(_, meter, _) => Some(meter),
            _ => None,
        };
        if let Some(meter) = ingress_meter.and_then(|m| program.meters.get(m))
            && meter.scope == Scope::Ingress
        {
            excluded.ingress_meters.insert(meter.name.clone());
            continue;
        }
        let generation = match *role {
            Role::Switch(vni)
            | Role::Pass(vni)
            | Role::Acl(vni)
            | Role::IngressColor(vni, ..)
            | Role::CatchAll(
                Group::Deny(vni)
                | Group::Police(vni)
                | Group::AclDispatch(vni)
                | Group::Ingress(vni)
                | Group::IngressColor(vni, _),
            ) => Some(vni),
            Role::Ingress(rule) => program.ingress.get(rule).map(|r| r.matches.src_vni),
            _ => None,
        };
        if let Some(vni) = generation
            && has_ingress(vni)
        {
            excluded.vpcs.insert(vni);
            continue;
        }
        let of_role = role_peerings(program, *role);
        if of_role.is_empty() {
            // A VPC the NIC only decapsulates for: software decapsulates it instead.
            if let Role::Switch(vni) | Role::CatchAll(Group::Exit(vni)) = *role {
                excluded.vpcs.insert(vni);
                continue;
            }
            return Err(*role);
        }
        excluded.peerings.extend(of_role);
    }
    Ok(excluded)
}

/// Program `dev`'s port until `stop`. Without [`Policy::stamping`], follow the policy published
/// through `policy`'s readers, in bank A. With it, install each generation the configuration
/// publisher asks for in its stamp's bank, then turn the selector to it ([`Port::restamp`]), and
/// confirm. `stamps` tells the port's workers whether its NIC stamps what it receives.
pub fn run(
    dev: &Dev<'_, Started>,
    port_name: &str,
    policy: &Policy,
    fate: &TemplateAction,
    stamps: &concurrency::sync::atomic::AtomicBool,
    stop: &dyn Fn() -> bool,
) {
    let flows = match TemplateFlows::new(dev) {
        Ok(flows) => flows,
        Err(e) => {
            warn!("port {port_name}: no NIC offload: {e}");
            return;
        }
    };
    let round = Round {
        port_name,
        policy,
        fate,
        stamps,
    };
    match &policy.stamping {
        Some(stamping) => run_banked(&flows, &round, stamping, stop),
        None => run_following(&flows, &round, stop),
    }
}

/// What every round of installing on one port shares.
struct Round<'a> {
    port_name: &'a str,
    policy: &'a Policy,
    fate: &'a TemplateAction,
    stamps: &'a concurrency::sync::atomic::AtomicBool,
}

impl Round<'_> {
    /// The VPCs whose VTEPs matter to `inputs`: those the flow filter names, and those the
    /// ingress policy has rules for (peered or not).
    fn vteps(&self, inputs: &crate::Inputs) -> (BTreeSet<Vni>, BTreeMap<Vni, Ipv4Addr>) {
        let vnis: BTreeSet<Vni> = inputs
            .routing
            .destinations()
            .iter()
            .flat_map(|d| [d.src_vni, d.dst_vni])
            .chain(crate::program::ingress_vpcs(&inputs.ingress))
            .collect();
        let vteps = self.policy.vteps.vteps(&vnis);
        (vnis, vteps)
    }

    /// Install `inputs` with `vteps` into `port`'s target bank; give up if `changed`.
    fn install(
        &self,
        port: &mut Port<'_>,
        inputs: &crate::Inputs,
        vteps: &BTreeMap<Vni, Ipv4Addr>,
        changed: &dyn Fn() -> bool,
    ) {
        let port_name = self.port_name;
        if !inputs.rate_limits.attempt_offloads() {
            info!(
                "port {port_name}: NIC offload is turned off; software alone enforces the policy"
            );
        }
        let destinations = inputs.routing.destinations();
        let seen = Seen {
            filter: &inputs.acls,
            limits: &inputs.rate_limits,
            ingress: &inputs.ingress,
            destinations: &destinations,
            vteps,
            decap: self.policy.decap,
            decapped_trap: self.policy.decapped_trap,
        };
        // Conservatively stamping while installing, which may add the trap rules: a worker must
        // not count this port's queues drained of a generation while it may be stamping one.
        self.stamps.store(
            self.policy.decap && !port.poisoned(),
            concurrency::sync::atomic::Ordering::Release,
        );
        let program = install_policy(port, port_name, &seen, self.fate, changed);
        self.stamps
            .store(port.stamps(), concurrency::sync::atomic::Ordering::Release);
        installed(port_name, port, program.as_ref(), self.policy.decap);
        // Every peering the flow filter routes, but those an attached VPC's rules are of: what
        // the NIC holds, whatever this round of installing came to.
        let in_nic = port.attached_peerings();
        let in_software = destinations
            .iter()
            .map(|d| Peering::new(d.src_vni, d.dst_vni))
            .filter(|peering| !in_nic.contains(peering))
            .collect::<BTreeSet<_>>()
            .len();
        state(port_name, port, in_software);
    }
}

/// Follow the policy `round`'s readers publish, in bank A, until `stop`.
fn run_following(flows: &TemplateFlows<'_>, round: &Round<'_>, stop: &dyn Fn() -> bool) {
    let mut port = Port::new(flows);
    // Bench proof of concept: NIC encap contexts, served while idle.
    let mut egress = crate::encap::EgressState::default();
    while !stop() {
        let inputs = crate::Inputs::load(round.policy);
        let (vnis, vteps) = round.vteps(&inputs);
        let changed = || {
            stop()
                || !crate::Inputs::load(round.policy).same(&inputs)
                || round.policy.vteps.vteps(&vnis) != vteps
        };
        round.install(&mut port, &inputs, &vteps, &changed);
        let mut next_report = clock::deadline(REPORT);
        while !changed() {
            crate::encap::serve(flows, round.port_name, &mut egress);
            std::thread::sleep(POLL);
            if clock::now() >= next_report {
                report(round.port_name, &port);
                next_report = clock::deadline(REPORT);
            }
        }
        report(round.port_name, &port);
    }
}

/// Install each generation `stamping` asks for in its stamp's bank, turn the selector to it, and
/// confirm, until `stop`. A VTEP change (routing, not a generation) reinstalls the active bank
/// in place, VPC by VPC, from the same generation's policy.
fn run_banked(
    flows: &TemplateFlows<'_>,
    round: &Round<'_>,
    stamping: &crate::Stamping,
    stop: &dyn Fn() -> bool,
) {
    let port_name = round.port_name;
    let applied = stamping.register();
    let (first, _) = stamping.wanted();
    let mut port = Port::new(flows).stamping(first);
    // Bench proof of concept: NIC encap contexts, served while idle.
    let mut egress = crate::encap::EgressState::default();
    // The generation the active bank holds, and the VTEPs it was installed with.
    let mut served: Option<(net::packet::Stamp, BTreeMap<Vni, Ipv4Addr>)> = None;
    let mut next_report = clock::deadline(REPORT);
    let mut next_poll = clock::now();
    while !stop() {
        let (stamp, inputs) = stamping.wanted();
        let new = served.as_ref().is_none_or(|(served, _)| *served != stamp);
        // VTEPs are polled every POLL, and at each new generation.
        let polled = (new || clock::now() >= next_poll).then(|| round.vteps(&inputs));
        if polled.is_some() {
            next_poll = clock::deadline(POLL);
        }
        let moved = polled
            .as_ref()
            .is_some_and(|(_, vteps)| served.as_ref().is_some_and(|(_, v)| v != vteps));
        if let Some((vnis, vteps)) = polled.filter(|_| new || moved) {
            port.target(stamp.bank());
            let changed = || stop() || round.policy.vteps.vteps(&vnis) != vteps;
            round.install(&mut port, &inputs, &vteps, &changed);
            if new {
                match port.restamp(stamp) {
                    Ok(()) => info!(
                        "port {port_name}: NIC classifies under {stamp:?}, bank {:?}",
                        port.active()
                    ),
                    // The port is lost: nothing it holds is reachable, so nothing classifies under
                    // the old generation (unless its root could not be removed, which `lose`
                    // reports).
                    Err(e) => error!("port {port_name}: could not turn to {stamp:?}: {e}"),
                }
            }
            round
                .stamps
                .store(port.stamps(), concurrency::sync::atomic::Ordering::Release);
            applied.store(
                stamp.to_bits(),
                concurrency::sync::atomic::Ordering::Release,
            );
            served = Some((stamp, vteps));
        }
        if clock::now() >= next_report {
            report(port_name, &port);
            next_report = clock::deadline(REPORT);
        }
        crate::encap::serve(flows, port_name, &mut egress);
        std::thread::sleep(STAMP_POLL);
    }
}

/// Say what installing `program` (`None`: it failed) came to on `port`.
fn installed(port_name: &str, port: &Port<'_>, program: Option<&Program>, decap: bool) {
    if let Some(program) = program
        && (!program.denies.is_empty()
            || !program.rules.is_empty()
            || !program.ingress.is_empty()
            || !program.acls.is_empty())
    {
        info!(
            "port {port_name}: NIC enforcing {} ingress rule(s), {} ACL deny(s), {} planned ACL rule(s) and {} rate limit(s) for {} source VPC(s)",
            port.installed(|role| matches!(role, Role::Ingress(_))),
            port.installed(|role| matches!(role, Role::Deny(_))),
            port.installed(|role| matches!(role, Role::Acl(_))),
            port.installed(|role| matches!(role, Role::Police(_))),
            port.vpcs[bank(port.target)].len(),
        );
    }
    if decap && program.is_some() && !port.vpcs[bank(port.active)].is_empty() {
        info!(
            "port {port_name}: NIC decapsulating the VXLAN of {} VPC(s)",
            port.vpcs[bank(port.active)].len()
        );
    }
}

/// The policy as seen together: the ACLs, the rate limits, the ingress policy, where flow-filter
/// routes, and the VTEPs.
struct Seen<'a> {
    filter: &'a acl_filter::AclFilterContext,
    limits: &'a rate_limit::RateLimits<rate_limit::PeeringRules>,
    ingress: &'a rate_limit::RateLimits<rate_limit::IngressRules>,
    destinations: &'a [flow_filter::Destination],
    vteps: &'a BTreeMap<Vni, Ipv4Addr>,
    /// Whether the NIC decapsulates what it delivers of switched VPCs.
    decap: bool,
    /// Where software resumes what VPC generations deliver decapsulated.
    decapped_trap: Option<std::num::NonZero<u8>>,
}

/// The VTEPs of the VPCs not left in software.
fn planned_vteps(
    vteps: &BTreeMap<Vni, Ipv4Addr>,
    excluded: &Exclusions,
    offloading: bool,
) -> BTreeMap<Vni, Ipv4Addr> {
    // Offload turned off leaves decapsulation to software too: no VPC is switched.
    vteps
        .iter()
        .filter(|_| offloading)
        .filter(|(vni, _)| !excluded.vpcs.contains(vni))
        .map(|(&vni, &vtep)| (vni, vtep))
        .collect()
}

/// `program` lowered onto the port, but for what `excluded` leaves in software.
fn planned(
    program: &Program,
    excluded: &Exclusions,
    seen: &Seen<'_>,
    fate: &TemplateAction,
    bank: Bank,
) -> Result<Plan, Error> {
    Ok(super::Plan::new(
        program,
        &planned_vteps(seen.vteps, excluded, seen.limits.attempt_offloads()),
        fate,
        seen.decap,
    )?
    .trapping_decapped_at(seen.decapped_trap)
    .in_bank(bank))
}

/// Compile the policy into a program, and reconcile `port` with it: the program installed, or
/// `None` if offload failed, or the policy changed meanwhile. Peerings the NIC refused, that ran
/// out of meters, or with a VPC without a VTEP are left in software.
fn install_policy(
    port: &mut Port<'_>,
    port_name: &str,
    seen: &Seen<'_>,
    fate: &TemplateAction,
    changed: &dyn Fn() -> bool,
) -> Option<Program> {
    let Seen {
        filter,
        limits,
        ingress,
        destinations,
        vteps,
        ..
    } = *seen;
    // What is left in software: refused by the NIC, over its meters, or of a VPC without a VTEP.
    let mut excluded = Exclusions::default();
    loop {
        let program = Program::compile(filter, limits, ingress, destinations, &excluded);
        // Without its VTEP, a VPC's VXLAN can't be told from transit.
        let homeless: BTreeSet<Vni> = program
            .denies
            .iter()
            .flat_map(|d| d.peering.vnis())
            .chain(program.rules.iter().flat_map(|r| r.peering.vnis()))
            .chain(program.ingress.iter().map(|r| r.matches.src_vni))
            .chain(program.acls.iter().flat_map(|acl| acl.peering.vnis()))
            .filter(|vni| !vteps.contains_key(vni))
            .collect();
        if !homeless.is_empty() {
            for vni in &homeless {
                info!(
                    "port {port_name}: VPC {} stays in software, with its peerings: it has no IPv4 VTEP",
                    vni.as_u32()
                );
            }
            excluded.vpcs.extend(homeless);
            continue;
        }
        // Meters faster than the NIC can meter stay in software, with their peerings.
        let unfit = super::unfit(&program);
        if !unfit.is_subset(&excluded) {
            excluded.extend(unfit);
            continue;
        }
        if let Some(over) = super::over_meters(&program) {
            // Leaving nothing more out would compile the same program again.
            if over.is_subset(&excluded) {
                give_up(
                    port,
                    port_name,
                    &"more meters than the NIC holds, of no rule",
                );
                break None;
            }
            excluded.extend(over);
            continue;
        }
        // The ACLs, the rate limits and the routing are published apart: compile only from what
        // was seen together.
        if changed() {
            // Software may already enforce a policy newer than the NIC's: detach the VPCs this
            // program changes before compiling again, so that a policy republished faster than
            // it compiles never leaves the NIC enforcing an old one.
            let detached = match planned(&program, &excluded, seen, fate, port.target) {
                Ok(plan) => port.detach_changed(&plan),
                Err(_) => port.clear(),
            };
            if let Err(e) = detached {
                error!("port {port_name}: {e}");
            }
            break None;
        }
        let mut reported = BTreeSet::new();
        for (peering, origin, refusal) in &program.refused {
            if reported.insert(*peering) {
                info!("port {port_name}: the {peering} stays in software: {origin}: {refusal:?}");
            }
        }
        let outcome = planned(&program, &excluded, seen, fate, port.target).and_then(|plan| {
            let observed = port.observe();
            port.reconcile(&plan, observed)
        });
        match outcome {
            Ok(reconciled) if reconciled.refused.is_empty() => break Some(program),
            Ok(reconciled) => {
                let Ok(refused) = peerings(&program, &reconciled.refused) else {
                    // Leaving no peering out would install the same plan again.
                    give_up(port, port_name, &"the NIC refused a rule of no peering");
                    break None;
                };
                warn_refused(port_name, &program, &reconciled.refused);
                if refused.is_subset(&excluded) {
                    break Some(program);
                }
                excluded.extend(refused);
            }
            Err(e @ (Error::Lost { .. } | Error::Poisoned)) => {
                error!("port {port_name}: {e}");
                break None;
            }
            Err(e) => {
                give_up(port, port_name, &e);
                break None;
            }
        }
    }
}

/// Log what the NIC refused of `program`, by the software rule it came from where there is one.
fn warn_refused(port_name: &str, program: &Program, refused: &[(Role, Error)]) {
    for (role, why) in refused {
        let origin = match *role {
            Role::Police(rule) => program.rules.get(rule).map(|r| Origin::RateLimit(r.rule)),
            Role::Deny(deny) => program.denies.get(deny).map(|d| d.origin),
            Role::Ingress(rule) => program.ingress.get(rule).map(|r| r.origin),
            _ => None,
        };
        if let Some(origin) = origin {
            warn!("port {port_name}: the NIC refused {origin}: {why}");
        } else {
            warn!("port {port_name}: the NIC refused {role:?}: {why}");
        }
    }
}

/// Turn the port's offload off until the policy changes, as installing it failed with `why`:
/// nothing of an old policy may stay in the NIC while software enforces a new one.
fn give_up(port: &mut Port<'_>, port_name: &str, why: &dyn std::fmt::Display) {
    match port.clear() {
        Ok(()) => error!(
            "port {port_name}: NIC offload failed, software only until the next change: {why}"
        ),
        Err(lost) => error!("port {port_name}: NIC offload failed ({why}), and {lost}"),
    }
}

/// Export the port's offload state: the source VPCs attached, whether the port is lost (and may
/// still enforce an old policy), and how many peerings have no rule in the NIC.
fn state(port_name: &str, port: &Port<'_>, in_software: usize) {
    let port_label = port_name.to_string();
    #[allow(clippy::cast_precision_loss)] // counts far below 2^52
    {
        metrics::gauge!("nic_offload_vpcs", "port" => port_label.clone())
            .set(port.vpcs[bank(port.active)].len() as f64);
        metrics::gauge!("nic_offload_peerings_in_software", "port" => port_label.clone())
            .set(in_software as f64);
    }
    let flag = |on: bool| if on { 1.0 } else { 0.0 };
    metrics::gauge!("nic_offload_poisoned", "port" => port_label.clone())
        .set(flag(port.poisoned()));
    // The alarm: the NIC may still enforce a policy software has moved on from.
    metrics::gauge!("nic_offload_stale_policy", "port" => port_label).set(flag(port.stale()));
}

/// Export cumulative hardware meter and ACL-drop counts.
/// Counts survive rule removal while the policy retains the meter name.
/// Removing and later re-adding a name resets its counter.
fn report(port_name: &str, port: &Port<'_>) {
    metrics::counter!("acl_nic_dropped_packets_total", "port" => port_name.to_string())
        .absolute(port.denied_total());
    for (vni, dropped) in port.ingress_dropped() {
        metrics::counter!(
            "nic_offload_ingress_dropped_packets_total",
            "port" => port_name.to_string(),
            "vni" => vni.as_u32().to_string()
        )
        .absolute(dropped);
    }
    for (MeterName { scope, name, unit }, (passed, dropped)) in port.meter_totals() {
        info!(
            "port {port_name}: meter {name} ({unit}) in the NIC: passed {} packets, dropped {} packets",
            passed.packets, dropped.packets
        );
        for (result, counts) in [("conforming", passed), ("over_limit", dropped)] {
            metrics::counter!(
                "rate_limit_nic_packets_total",
                "port" => port_name.to_string(),
                "policy" => scope.label(),
                "meter" => name.clone(),
                "unit" => unit,
                "result" => result
            )
            .absolute(counts.packets);
        }
    }
}
