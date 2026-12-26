// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Context table build (Routes).
//!
//! The routing decision is a two-stage ACL lookup, one stage per direction, over
//! four wide tables: `{remote, local} x {v4, v6}`. Source VPC, destination VPC and
//! L4 protocol are carried as *key fields* (exact / mask), not as separate
//! per-VPC / per-protocol tables, so a single classifier call (and, later, a
//! single batched call) resolves a heterogeneous batch.
//!
//! - Stage 1 (`remote`): match the destination against every peer's public
//!   prefixes, scoped to the source VPC, yielding a [`Verdict`] (dst VPC + dst NAT).
//! - Stage 2 (`local`): using that dst VPC, match the source against that peering's
//!   private prefixes, yielding the source NAT mode.
//!
//! A "default" (catch-all) expose lowers to a lowest-priority `/0` rule, so
//! longest-prefix-match (encoded in the rule priority, see [`rule_priority`])
//! handles it uniformly.
//!
//! Masquerade destinations cannot accept new connections and port-forwarding
//! sources cannot initiate them, so neither may answer a lookup on its own. Their
//! rules are still in the tables, keyed on the revalidation information an
//! outdated flow supplies: the destination VPC for the former, the source NAT mode
//! for the latter. Each stage therefore asks what the flow vouches for first, and
//! runs a second, ungated pass over the misses. A packet on an established flow
//! keeps the peering and the NAT mode that flow was built on, even where an expose
//! covers the same address ungated; the ungated pass is what answers for forward
//! traffic, which carries no flow information of its own.
//! A stage-2 miss is still reported distinctly (see [`LookupResult`]): a packet
//! whose flow the NF, not the tables, has to resolve reaches it without any
//! revalidation information.

use crate::{NatMode, NatRequirement};
use acl::dpdk::dyn_table::predicate_to_chunks;
use acl::dpdk::install::install_table;
use acl::dpdk::lookup::{DpdkAclLookup, MAX_BATCH};
use acl::dpdk::rule::{AclFieldChunks, RuleSpec};
#[cfg(any(test, feature = "reference"))]
use acl::reference::table::{RefRule, ReferenceTable};
use config::external::loadbalancer::ValidatedLbPeering;
use config::external::overlay::ValidatedOverlay;
use config::external::overlay::acl::{AclAction, AclScope, ValidatedAcl};
use dpdk::acl::{CategoryMask, Priority};
#[cfg(any(test, feature = "reference"))]
use lookup::Lookup;
use lpm::prefix::Prefix;
use lpm::prefix::with_ports::{KeyPort, L4Protocol, PORT_RANGE_WILDCARD};
use match_action::{
    Erased, ExactSpec, FieldPredicate, FixedSize, MaskSpec, MatchKey, PrefixSpec, RangeSpec,
};
use net::flows::FlowInfo;
use net::ip::NextHeader;
use net::packet::{LbId, VpcDiscriminant};
use net::vxlan::Vni;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZero;
#[cfg(test)]
use tracing::debug;

/// A resolved route: destination VPC, destination NAT mode, source NAT mode. All `Copy`, so batch
/// results can be extracted and the context guard dropped before packet metadata is mutated.
type Route = (VpcDiscriminant, NatMode, NatMode);

/// One lookup outcome. The two miss variants are distinct because the NF's fallback differs:
/// a destination miss means no peering covers the packet at all (drop, fail closed), while a
/// source miss can still be legitimate reply traffic from a port-forwarding-only source, whose
/// rules are deliberately absent from the local tables (the NF resolves it against flow state).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LookupResult {
    /// Both stages matched.
    Route(Route),
    /// Stage 1 resolved the destination VPC, but the source matched nothing.
    SourceMiss(VpcDiscriminant),
    /// Stage 1 matched nothing: no peering covers this destination (also used for IP-version
    /// mismatches).
    DestinationMiss,
}

/// One packet's routing question, IP-version-agnostic (partitioned by version inside
/// [`FlowFilterContext::lookup_batch`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct LookupInput {
    pub(crate) src_vpcd: VpcDiscriminant,
    pub(crate) dst_vpcd: Option<VpcDiscriminant>,
    pub(crate) src_ip: IpAddr,
    pub(crate) dst_ip: IpAddr,
    pub(crate) proto: NextHeader,
    pub(crate) ports: Option<(NonZero<u16>, NonZero<u16>)>,
    pub(crate) gate: SourceGate,
}

/// Result of a stage-1 (remote/destination) match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Verdict {
    pub(super) nat_mode: NatMode,
    pub(super) dst_vpcd: VpcDiscriminant,
}

/// A single IP-version's batched query (partitioned by IP version, so the address type is
/// concrete; every other field is carried verbatim from the [`LookupInput`]).
struct Query<I> {
    src_vni: Vni,
    dst_vni: GateVni,
    proto: NextHeader,
    src_ip: I,
    dst_ip: I,
    src_port: KeyPort,
    dst_port: KeyPort,
    gate: SourceGate,
}

/// Lower a config L4 protocol to a bitmask predicate: a specific protocol matches exactly (every
/// bit significant); "any" wildcards the field (no bit significant).
fn proto_mask(proto: L4Protocol) -> MaskSpec<NextHeader> {
    match proto {
        L4Protocol::Tcp => MaskSpec::exact(NextHeader::TCP),
        L4Protocol::Udp => MaskSpec::exact(NextHeader::UDP),
        L4Protocol::Any => MaskSpec::wildcard(),
    }
}

/// The VNI that keys the tables, `None` for a load balancer: the tables hold no rules for one
fn key_vni(vpcd: VpcDiscriminant) -> Option<Vni> {
    Vni::try_from(vpcd).ok()
}

/// The destination VPC a stage-1 rule is gated on, or `None` for a rule an ungated lookup reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub(super) struct GateVni(pub(crate) Option<Vni>);

impl GateVni {
    const UNGATED: Self = Self(None);
}

impl From<Option<Vni>> for GateVni {
    fn from(vni: Option<Vni>) -> Self {
        Self(vni)
    }
}

impl FixedSize for GateVni {
    const SIZE: usize = Vni::SIZE;
    fn write_be(&self, out: &mut [u8]) {
        self.0.map_or(0, Vni::as_u32).write_be(out);
    }
}

/// A flag to gate what a stage-2 entry answers for:
///
/// - "revalidation of reply traffic associated with port-forwarding, with outdated flow info"
/// - everything else ([`Ungated`])
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum SourceGate {
    #[default]
    Ungated,
    PortFwdReply,
}

impl SourceGate {
    #[cfg(test)] // Currently only used in tests
    pub(crate) fn is_gated(self) -> bool {
        self != Self::Ungated
    }
}

impl FixedSize for SourceGate {
    const SIZE: usize = u8::SIZE;
    fn write_be(&self, out: &mut [u8]) {
        match self {
            Self::Ungated => 0u8,
            Self::PortFwdReply => 1u8,
        }
        .write_be(out);
    }
}

// -------------------------------------------------------------------------------------------------
// Keys.
//
// "proto" is first because rte_acl requires a one-byte first field; a #[mask] NextHeader satisfies
// that (one byte, and it lowers to the same Bitmask field type as #[exact]). VNIs are exact 4-byte
// fields -- see the FixedSize impl on Vni: the key encoding is padded to 4 bytes because classifier
// fields must be 1, 2, or 4 bytes wide, so it is NOT the 24-bit VXLAN wire encoding.

/// Stage-1 key: "which peer does this destination belong to, for this source VPC?"
#[derive(Debug, MatchKey, Clone, PartialEq, Eq)]
pub(super) struct RemoteKey<I> {
    #[mask]
    proto: NextHeader,
    #[exact]
    #[cli(column_name = "src-vni")]
    src_vni: Vni,
    #[exact]
    #[cli(column_name = "dst-vni")]
    dst_vni: GateVni,
    #[prefix]
    #[cli(column_name = "destination")]
    dst_ip: I,
    #[range]
    #[cli(column_name = "dst-port")]
    dst_port: KeyPort,
}

/// Stage-2 key: "is this source allowed to reach that peer, and with what source NAT?"
#[derive(Debug, MatchKey, Clone, PartialEq, Eq)]
pub(super) struct LocalKey<I> {
    #[mask]
    proto: NextHeader,
    #[exact]
    #[cli(column_name = "src-vni")]
    src_vni: Vni,
    #[exact]
    #[cli(column_name = "dst-vni")]
    dst_vni: VpcDiscriminant,
    #[prefix]
    #[cli(column_name = "source")]
    src_ip: I,
    #[range]
    #[cli(column_name = "src-port")]
    src_port: KeyPort,
    #[exact]
    #[cli(column_name = "gate")]
    gate: SourceGate,
}

// -------------------------------------------------------------------------------------------------
// Backend selection.
//
// Every rule is lowered once to backend-neutral FieldPredicate-s (via the Erased backend); each
// backend then consumes those. Reference is the linear-scan differential oracle (no EAL); Dpdk is
// the production, batchable rte_acl backend. This is the single place the backend choice lives.

/// The backend used to build the production context: the batchable rte_acl backend. Requires EAL
/// to be initialized (done once in `dataplane::main`). The reference backend is not compiled into
/// production builds (it is `cfg(test)`-gated).
pub(super) const PRODUCTION_BACKEND: Backend = Backend::Dpdk;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Backend {
    Dpdk,
    #[cfg(any(test, feature = "reference"))]
    Reference,
}

/// One backend-neutral, already-lowered rule.
///
/// `fields` is the erased form the backends consume; `rule` is the same rule with its field types
/// intact, which is what the table retains for the CLI (see [`RuleRow`]).
struct NeutralRule<K: MatchKey, A> {
    priority: u32,
    fields: Vec<FieldPredicate>,
    rule: K::Rule,
    action: A,
}

/// A typed rule and its action, retained for display in match order.
///
/// The rule's priority is deliberately not carried here. It is an internal encoding of
/// (prefix length, port-forwarding bit) -- see [`rule_priority`] -- with no meaning outside this
/// module and no stability across releases. Position in [`AnyTable::rules`] already expresses the
/// only thing the priority says that an operator can act on: which rule is consulted first.
pub(super) struct RuleRow<K: MatchKey, A> {
    pub(super) rule: K::Rule,
    pub(super) action: A,
}

/// A classifier and its rules.
///
/// Typed rules are retained because rte_acl cannot expose installed rules.
pub(super) struct AnyTable<K: MatchKey, A> {
    classifier: Classifier<K, A>,
    rules: Box<[RuleRow<K, A>]>,
}

/// The classifier backing a table. `Dpdk` is production (and exposes `lookup_batch` for the batched
/// fast path); `Reference` is the test/opt-in linear-scan oracle; `Empty` matches nothing.
#[allow(clippy::large_enum_variant)] // backend reprs differ in size; boxing would add a hot-path indirection
enum Classifier<K: MatchKey, A> {
    /// No rules: every lookup misses. Used for the default context and zero-rule tables (avoids
    /// asking rte_acl to build an empty context).
    Empty,
    Dpdk(DpdkAclLookup<K, A>),
    #[cfg(any(test, feature = "reference"))]
    Reference(ReferenceTable<K, A>),
}

impl<K: MatchKey, A> AnyTable<K, A> {
    /// A table that matches nothing.
    pub(super) fn empty() -> Self {
        Self {
            classifier: Classifier::Empty,
            rules: Box::new([]),
        }
    }

    // Single-key lookup: only the test oracle uses it (production runs lookup_batch()).
    #[cfg(test)]
    fn lookup(&self, key: &K) -> Option<&A> {
        match &self.classifier {
            Classifier::Empty => None,
            Classifier::Dpdk(table) => table.lookup(key),
            Classifier::Reference(table) => table.lookup(key),
        }
    }

    /// Classify a batch of keys (`keys.len() <= MAX_BATCH`, `out.len() == keys.len()`), writing one
    /// result per key. The `Dpdk` backend does this in a single rte_acl call; the others loop.
    fn lookup_batch<'a>(&'a self, keys: &[K], out: &mut [Option<&'a A>]) {
        match &self.classifier {
            Classifier::Empty => out.iter_mut().for_each(|slot| *slot = None),
            Classifier::Dpdk(table) => table
                .lookup_batch(keys, out)
                .expect("caller chunks to MAX_BATCH with a matching output length"),
            #[cfg(any(test, feature = "reference"))]
            Classifier::Reference(table) => {
                for (key, slot) in keys.iter().zip(out.iter_mut()) {
                    *slot = table.lookup(key);
                }
            }
        }
    }

    pub(super) fn len(&self) -> usize {
        self.rules.len()
    }

    /// The rules this table was built from, in match order: index 0 is consulted first.
    pub(super) fn rules(&self) -> &[RuleRow<K, A>] {
        &self.rules
    }
}

impl<K: MatchKey, A> fmt::Debug for AnyTable<K, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.classifier {
            Classifier::Empty => "empty",
            Classifier::Dpdk(_) => "dpdk",
            #[cfg(any(test, feature = "reference"))]
            Classifier::Reference(_) => "reference",
        };
        write!(f, "AnyTable::{kind}({} rules)", self.len())
    }
}

// DPDK's ACL registry survives model-checker executions. Its name counter must also persist to
// avoid reusing a live context's name.
use concurrency::process_global::atomic::{AtomicU64, Ordering};

static TABLE_SEQ: AtomicU64 = AtomicU64::new(0);

fn next_in_sequence() -> u64 {
    TABLE_SEQ.fetch_add(1, Ordering::Relaxed)
}

/// A process-unique rte_acl context name (rte_acl rejects duplicate names).
fn table_name(base: &str) -> String {
    format!("flow_filter_{base}_{}", next_in_sequence())
}

/// Build one table from backend-neutral rules using the selected backend.
fn build_table<K: MatchKey, A: Copy>(
    backend: Backend,
    base_name: &str,
    mut rules: Vec<NeutralRule<K, A>>,
) -> Result<AnyTable<K, A>, String>
where
    K::Rule: Copy,
{
    // Descending priority is match order. The reference backend needs it (it is first-match, so
    // this is what reproduces rte_acl's highest-priority-wins), and the CLI dump reads top-down.
    // rte_acl takes each priority explicitly, so the order is immaterial to it.
    //
    // The sort is stable, so equal-priority rules keep the order the overlay walk emitted them in.
    // That only decides the *display* order among them: rules that can both match a packet never
    // share a priority (see rule_priority), so ties are rules that partition the key space.
    rules.sort_by_key(|rule| Reverse(rule.priority));
    let rows: Box<[RuleRow<K, A>]> = rules
        .iter()
        .map(|rule| RuleRow {
            rule: rule.rule,
            action: rule.action,
        })
        .collect();

    let classifier = match backend {
        Backend::Dpdk => {
            // A zero-rule table matches nothing; represent it as Empty rather than asking rte_acl
            // to build an empty context
            if rules.is_empty() {
                return Ok(AnyTable::empty());
            }
            let specs = K::field_specs();
            let max = NonZero::new(u32::try_from(rules.len()).unwrap_or(u32::MAX)).unwrap();
            let mut specs_out = Vec::with_capacity(rules.len());
            for rule in rules {
                let chunks: Vec<AclFieldChunks> = rule
                    .fields
                    .iter()
                    .zip(specs)
                    .map(|(pred, spec)| predicate_to_chunks(pred, spec.size))
                    .collect();
                let priority =
                    Priority::new(i32::try_from(rule.priority).map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?;
                specs_out.push(
                    RuleSpec::<K, A>::new(
                        priority,
                        CategoryMask::new(1).map_err(|e| e.to_string())?,
                        chunks,
                        rule.action,
                    )
                    .map_err(|e| e.to_string())?,
                );
            }
            install_table::<K, A>(&table_name(base_name), max, specs_out)
                .map(Classifier::Dpdk)
                .map_err(|e| e.to_string())?
        }
        #[cfg(any(test, feature = "reference"))]
        Backend::Reference => {
            let rules = rules
                .into_iter()
                .map(|r| RefRule::new(r.fields, r.action))
                .collect();
            Classifier::Reference(ReferenceTable::new(rules))
        }
    };
    Ok(AnyTable {
        classifier,
        rules: rows,
    })
}

// -------------------------------------------------------------------------------------------------
// Rule accumulation.
//
// Walk the overlay once, emitting each expose prefix as a rule into the correct
// "{remote, local} x {v4, v6}" bucket. The IP version is taken from each concrete prefix; defaults
// (which carry no prefix) use the peering's version.

/// Rule priority: longest-prefix-match, with port forwarding beating an equal-length overlap.
///
/// Config validation guarantees that rules with intersecting match sets never share a prefix
/// length, with one exception: a port-forwarding public range may overlap a masquerade public
/// range of the same length. Port forwarding must win that tie (a masquerade destination can only
/// carry reply traffic), so the priority reserves its low bit for it; everything else keeps pure
/// prefix-length ordering.
fn rule_priority(ip_range: Prefix, port_forwarding: bool) -> u32 {
    ((u32::from(ip_range.length()) + 1) << 1) | u32::from(port_forwarding)
}

/// Lower a stage-1 (remote) rule into the v4 or v6 bucket according to its prefix.
#[allow(clippy::too_many_arguments)] // internal builder; grouping the fields would not aid clarity
fn emit_remote(
    v4: &mut Vec<NeutralRule<RemoteKey<Ipv4Addr>, Verdict>>,
    v6: &mut Vec<NeutralRule<RemoteKey<Ipv6Addr>, Verdict>>,
    src_vni: Vni,
    dst_vni: GateVni,
    ip_range: Prefix,
    port_range: RangeSpec<KeyPort>,
    proto: MaskSpec<NextHeader>,
    action: Verdict,
) {
    let priority = rule_priority(
        ip_range,
        action.nat_mode == Some(NatRequirement::PortForwarding),
    );
    match ip_range {
        Prefix::IPV4(prefix) => {
            let rule = RemoteKeyRule::<Ipv4Addr> {
                proto,
                src_vni: ExactSpec::new(src_vni),
                dst_vni: ExactSpec::new(dst_vni),
                dst_ip: PrefixSpec::from(prefix),
                dst_port: port_range,
            };
            v4.push(NeutralRule {
                priority,
                fields: rule.into_backend_fields::<Erased>(),
                rule,
                action,
            });
        }
        Prefix::IPV6(prefix) => {
            let rule = RemoteKeyRule::<Ipv6Addr> {
                proto,
                src_vni: ExactSpec::new(src_vni),
                dst_vni: ExactSpec::new(dst_vni),
                dst_ip: PrefixSpec::from(prefix),
                dst_port: port_range,
            };
            v6.push(NeutralRule {
                priority,
                fields: rule.into_backend_fields::<Erased>(),
                rule,
                action,
            });
        }
    }
}

/// Lower a stage-2 (local) rule into the v4 or v6 bucket according to its prefix.
#[allow(clippy::too_many_arguments)] // internal builder; grouping the fields would not aid clarity
fn emit_local(
    v4: &mut Vec<NeutralRule<LocalKey<Ipv4Addr>, NatMode>>,
    v6: &mut Vec<NeutralRule<LocalKey<Ipv6Addr>, NatMode>>,
    src_vni: Vni,
    dst_vni: VpcDiscriminant,
    ip_range: Prefix,
    port_range: RangeSpec<KeyPort>,
    proto: MaskSpec<NextHeader>,
    gate: SourceGate,
    action: NatMode,
) {
    // Port-forwarding sources are the only local rules a masquerade rule can overlap, and the
    // "nat_mode" key already keeps the two apart, so the tie-break bit is always clear here;
    // local rules keep pure prefix-length ordering.
    let priority = rule_priority(ip_range, false);
    match ip_range {
        Prefix::IPV4(prefix) => {
            let rule = LocalKeyRule::<Ipv4Addr> {
                proto,
                src_vni: ExactSpec::new(src_vni),
                dst_vni: ExactSpec::new(dst_vni),
                src_ip: PrefixSpec::from(prefix),
                src_port: port_range,
                gate: ExactSpec::new(gate),
            };
            v4.push(NeutralRule {
                priority,
                fields: rule.into_backend_fields::<Erased>(),
                rule,
                action,
            });
        }
        Prefix::IPV6(prefix) => {
            let rule = LocalKeyRule::<Ipv6Addr> {
                proto,
                src_vni: ExactSpec::new(src_vni),
                dst_vni: ExactSpec::new(dst_vni),
                src_ip: PrefixSpec::from(prefix),
                src_port: port_range,
                gate: ExactSpec::new(gate),
            };
            v6.push(NeutralRule {
                priority,
                fields: rule.into_backend_fields::<Erased>(),
                rule,
                action,
            });
        }
    }
}

#[derive(Default)]
struct RuleSet {
    remote_v4: Vec<NeutralRule<RemoteKey<Ipv4Addr>, Verdict>>,
    remote_v6: Vec<NeutralRule<RemoteKey<Ipv6Addr>, Verdict>>,
    local_v4: Vec<NeutralRule<LocalKey<Ipv4Addr>, NatMode>>,
    local_v6: Vec<NeutralRule<LocalKey<Ipv6Addr>, NatMode>>,
}

impl RuleSet {
    fn from_overlay(overlay: &ValidatedOverlay, lb_ids: &BTreeMap<String, LbId>) -> Self {
        let mut rules = Self::default();
        rules.add_load_balancers(overlay, lb_ids);
        for vpc in overlay.vpc_table().values() {
            let src_vni = vpc.vni();
            for peering in vpc.peerings() {
                let remote_vni = peering.remote_vni();
                let remote_vpcd = VpcDiscriminant::from_vni(remote_vni);
                let default_ip = || {
                    if peering.is_v4() {
                        Prefix::root_v4()
                    } else {
                        Prefix::root_v6()
                    }
                };

                // Stage 1: peer's public prefixes -> Verdict{dst VPC, dst NAT}. Masquerade
                // destinations cannot receive connections, so their rules are gated on the peer
                // VNI: only a lookup revalidating against that very VPC -- reply traffic on an
                // established masquerade flow -- reaches them. Everything else is ungated, which
                // is what an ordinary lookup asks with.
                for expose in peering.remote().valexp() {
                    let proto = proto_mask(expose.nat_proto().unwrap_or(L4Protocol::Any));
                    let action = Verdict {
                        nat_mode: NatRequirement::from_expose(expose),
                        dst_vpcd: remote_vpcd,
                    };
                    let dst_vni = GateVni::from(expose.has_masquerade().then_some(remote_vni));
                    for prefix in expose.public_ips() {
                        emit_remote(
                            &mut rules.remote_v4,
                            &mut rules.remote_v6,
                            src_vni,
                            dst_vni,
                            prefix.prefix(),
                            prefix.into(),
                            proto,
                            action,
                        );
                    }
                }
                if peering.remote().has_default_expose() {
                    emit_remote(
                        &mut rules.remote_v4,
                        &mut rules.remote_v6,
                        src_vni,
                        GateVni::UNGATED,
                        default_ip(),
                        PORT_RANGE_WILDCARD,
                        proto_mask(L4Protocol::Any),
                        Verdict {
                            nat_mode: None,
                            dst_vpcd: remote_vpcd,
                        },
                    );
                }

                // Stage 2: source's private prefixes -> source NAT mode. Port-forwarding sources
                // cannot initiate connections, so, symmetrically, their rules are gated on the
                // NAT mode they require: only a lookup revalidating against port forwarding
                // reaches them.
                for expose in peering.local().valexp() {
                    let proto = proto_mask(expose.nat_proto().unwrap_or(L4Protocol::Any));
                    let action = NatRequirement::from_expose(expose);
                    let gate = if expose.has_port_forwarding() {
                        SourceGate::PortFwdReply
                    } else {
                        SourceGate::Ungated
                    };
                    for prefix in expose.ips() {
                        emit_local(
                            &mut rules.local_v4,
                            &mut rules.local_v6,
                            src_vni,
                            remote_vpcd,
                            prefix.prefix(),
                            prefix.into(),
                            proto,
                            gate,
                            action,
                        );
                    }
                }
                if peering.local().has_default_expose() {
                    emit_local(
                        &mut rules.local_v4,
                        &mut rules.local_v6,
                        src_vni,
                        remote_vpcd,
                        default_ip(),
                        PORT_RANGE_WILDCARD,
                        proto_mask(L4Protocol::Any),
                        SourceGate::Ungated,
                        None,
                    );
                }
            }
        }
        rules
    }
}

impl RuleSet {
    /// Admit the clients of load balancers: TCP to the presented address and the port of each
    /// listener a client may reach (stage 1), from the client's exposed prefixes (stage 2). The
    /// destination is the load balancer: its stage picks the backend and the backend's VPC.
    ///
    /// A load balancer without an id in `lb_ids` gets no rules, so its clients are not admitted.
    fn add_load_balancers(&mut self, overlay: &ValidatedOverlay, lb_ids: &BTreeMap<String, LbId>) {
        let tcp = proto_mask(L4Protocol::Tcp);
        for vpc in overlay.vpc_table().values() {
            let src_vni = vpc.vni();
            for admission in vpc
                .lb_peerings()
                .iter()
                .filter_map(ValidatedLbPeering::admission)
            {
                let Some(id) = lb_ids.get(admission.load_balancer()) else {
                    continue;
                };
                let dst_vpcd = VpcDiscriminant::LoadBalancer(*id);
                let presented = Prefix::from(IpAddr::V4(admission.presented()));
                for port in admission.ports() {
                    let port = KeyPort::new(Some(*port));
                    emit_remote(
                        &mut self.remote_v4,
                        &mut self.remote_v6,
                        src_vni,
                        GateVni::UNGATED,
                        presented,
                        RangeSpec::new(port, port),
                        tcp,
                        Verdict {
                            nat_mode: None,
                            dst_vpcd,
                        },
                    );
                }
                let client = admission.client();
                for expose in client.valexp() {
                    for prefix in expose.ips() {
                        emit_local(
                            &mut self.local_v4,
                            &mut self.local_v6,
                            src_vni,
                            dst_vpcd,
                            prefix.prefix(),
                            prefix.into(),
                            tcp,
                            SourceGate::Ungated,
                            None,
                        );
                    }
                }
                if client.has_default_expose() {
                    emit_local(
                        &mut self.local_v4,
                        &mut self.local_v6,
                        src_vni,
                        dst_vpcd,
                        Prefix::root_v4(),
                        PORT_RANGE_WILDCARD,
                        tcp,
                        SourceGate::Ungated,
                        None,
                    );
                }
            }
        }
    }
}

// -------------------------------------------------------------------------------------------------
// The four tables.

pub struct FlowFilterContext {
    pub(super) remote_v4: AnyTable<RemoteKey<Ipv4Addr>, Verdict>,
    pub(super) local_v4: AnyTable<LocalKey<Ipv4Addr>, NatMode>,
    pub(super) remote_v6: AnyTable<RemoteKey<Ipv6Addr>, Verdict>,
    pub(super) local_v6: AnyTable<LocalKey<Ipv6Addr>, NatMode>,
    // Pairs of (source, destination) VNIs for peerings whose flows must be tracked, in both
    // directions
    tracked_peerings: HashSet<(Vni, Vni)>,
}

impl Default for FlowFilterContext {
    fn default() -> Self {
        Self {
            remote_v4: AnyTable::empty(),
            local_v4: AnyTable::empty(),
            remote_v6: AnyTable::empty(),
            local_v6: AnyTable::empty(),
            tracked_peerings: HashSet::new(),
        }
    }
}

impl fmt::Debug for FlowFilterContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlowFilterContext")
            .field("remote_v4", &self.remote_v4)
            .field("local_v4", &self.local_v4)
            .field("remote_v6", &self.remote_v6)
            .field("local_v6", &self.local_v6)
            .field("tracked_peerings", &self.tracked_peerings)
            .finish()
    }
}

/// A destination of the first stage, which picks the destination VPC: from `src_vni`, an
/// address in `prefix` belongs to `dst_vni`, unless an earlier destination in
/// [`FlowFilterContext::destinations`] takes it first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    /// The source VPC.
    pub src_vni: Vni,
    /// The destination VPC.
    pub dst_vni: Vni,
    /// The destination prefix (the peer's public addresses).
    pub prefix: Prefix,
    /// Whether only a lookup gated on `dst_vni` reaches it (replies on a masquerade flow): an
    /// ordinary lookup does not.
    pub gated: bool,
    /// Whether it also constrains the protocol or ports (port forwarding): it takes only some of
    /// `prefix`'s traffic.
    pub partial: bool,
}

/// The prefix of a table rule, whose length is valid by construction.
fn whole(addr: IpAddr, len: u8) -> Prefix {
    Prefix::try_from((addr, len)).unwrap_or_else(|_| unreachable!("a rule's prefix is valid"))
}

impl FlowFilterContext {
    /// Destinations in match order, IPv4 then IPv6; the first matching destination wins.
    /// Matches use source VPC and destination, plus protocol and ports for [`Destination::partial`].
    /// Gated destinations match only lookups gated on their `dst_vni`.
    /// Ungated destinations match only ordinary lookups.
    #[must_use]
    pub fn destinations(&self) -> Vec<Destination> {
        fn route<I: FixedSize>(
            row: &RuleRow<RemoteKey<I>, Verdict>,
            prefix: impl Fn(&PrefixSpec<I>) -> Prefix,
        ) -> Option<Destination> {
            Some(Destination {
                src_vni: row.rule.src_vni.value,
                dst_vni: key_vni(row.action.dst_vpcd)?,
                prefix: prefix(&row.rule.dst_ip),
                gated: row.rule.dst_vni.value.0.is_some(),
                partial: row.rule.proto != proto_mask(L4Protocol::Any)
                    || row.rule.dst_port != PORT_RANGE_WILDCARD,
            })
        }
        self.remote_v4
            .rules()
            .iter()
            .filter_map(|row| route(row, |p| whole(IpAddr::V4(p.value), p.len)))
            .chain(
                self.remote_v6
                    .rules()
                    .iter()
                    .filter_map(|row| route(row, |p| whole(IpAddr::V6(p.value), p.len))),
            )
            .collect()
    }

    /// Build the four tables from a validated overlay using `backend`.
    ///
    /// # Errors
    ///
    /// Returns the backend build error (only the `Dpdk` backend can fail; `Reference` is infallible).
    pub(super) fn build(
        overlay: &ValidatedOverlay,
        lb_ids: &BTreeMap<String, LbId>,
        backend: Backend,
    ) -> Result<Self, String> {
        let rules = RuleSet::from_overlay(overlay, lb_ids);
        Ok(Self {
            remote_v4: build_table(backend, "remote_v4", rules.remote_v4)?,
            local_v4: build_table(backend, "local_v4", rules.local_v4)?,
            remote_v6: build_table(backend, "remote_v6", rules.remote_v6)?,
            local_v6: build_table(backend, "local_v6", rules.local_v6)?,
            tracked_peerings: Self::tracked_peerings(overlay),
        })
    }

    // Flows need tracking for peerings with ACL rules of scope "flow" that allow traffic: the ACL
    // stage relies on them to let replies through. The ACL stage then drops the request for the
    // packets that such a rule does not allow.
    fn tracked_peerings(overlay: &ValidatedOverlay) -> HashSet<(Vni, Vni)> {
        let allows_flows = |acl: &ValidatedAcl| {
            acl.rules()
                .iter()
                .any(|rule| rule.action() == AclAction::Allow && rule.scope() == AclScope::Flow)
        };
        let mut tracked = HashSet::new();
        for vpc in overlay.vpc_table().values() {
            for peering in vpc.peerings() {
                if peering.acl().as_ref().is_some_and(allows_flows) {
                    tracked.insert((vpc.vni(), peering.remote_vni()));
                    tracked.insert((peering.remote_vni(), vpc.vni()));
                }
            }
        }
        tracked
    }

    /// Tell if a tracked flow, without masquerade or port forwarding, is still valid for this
    /// context. This is the case if its packets would still be routed to the same VPC, without
    /// masquerade or port forwarding, with the same static NAT requirements, and on a peering that
    /// still requires flow tracking.
    #[must_use]
    pub fn keeps_tracked_flow(&self, flow: &FlowInfo) -> bool {
        let key = flow.flowkey();
        let (Some(src_vpcd), Some(dst_vpcd)) = (key.src_vpcd(), flow.get_dst_vpcd()) else {
            return false;
        };
        let input = LookupInput {
            src_vpcd,
            dst_vpcd: None,
            src_ip: key.src_ip(),
            dst_ip: key.dst_ip(),
            proto: key.proto(),
            ports: key.src_port().zip(key.dst_port()),
            gate: SourceGate::Ungated,
        };
        let mut result = [LookupResult::DestinationMiss];
        self.lookup_batch(&[input], &mut result);
        let LookupResult::Route((route_dst_vpcd, dst_nat, src_nat)) = result[0] else {
            return false;
        };
        let flags = flow.get_flags();
        let static_matches = |nat: NatMode, flow_static: bool| match nat {
            None => !flow_static,
            Some(NatRequirement::Static) => flow_static,
            Some(NatRequirement::Masquerade | NatRequirement::PortForwarding) => false,
        };
        route_dst_vpcd == dst_vpcd
            && static_matches(src_nat, flags.requires_static_nat_src())
            && static_matches(dst_nat, flags.requires_static_nat_dst())
            && self.requires_flow_tracking(src_vpcd, dst_vpcd)
    }

    /// Tell if the flows from `src_vpcd` to `dst_vpcd` must be tracked.
    pub(crate) fn requires_flow_tracking(
        &self,
        src_vpcd: VpcDiscriminant,
        dst_vpcd: VpcDiscriminant,
    ) -> bool {
        match (key_vni(src_vpcd), key_vni(dst_vpcd)) {
            (Some(src_vni), Some(dst_vni)) => self.tracked_peerings.contains(&(src_vni, dst_vni)),
            _ => false,
        }
    }

    // Single-key lookup: the readable per-packet oracle used by tests; production runs
    // lookup_batch. The differential test cross-checks the two against each other.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn lookup(
        &self,
        src_vpcd: VpcDiscriminant,
        dst_vpcd: Option<VpcDiscriminant>,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        proto: NextHeader,
        ports: Option<(NonZero<u16>, NonZero<u16>)>,
        gate: SourceGate,
    ) -> LookupResult {
        let Some(src_vni) = key_vni(src_vpcd) else {
            return LookupResult::DestinationMiss;
        };
        let dst_vni = GateVni::from(dst_vpcd.and_then(key_vni));
        let (src_port, dst_port) = ports.unzip();
        let (src_port, dst_port) = (KeyPort::new(src_port), KeyPort::new(dst_port));

        match (src_ip, dst_ip) {
            (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) => {
                let Some(verdict) = self.remote_v4.lookup(&RemoteKey {
                    proto,
                    src_vni,
                    dst_vni,
                    dst_ip,
                    dst_port,
                }) else {
                    return LookupResult::DestinationMiss;
                };
                match self.local_v4.lookup(&LocalKey {
                    proto,
                    src_vni,
                    dst_vni: verdict.dst_vpcd,
                    src_ip,
                    src_port,
                    gate,
                }) {
                    Some(src_nat_mode) => {
                        LookupResult::Route((verdict.dst_vpcd, verdict.nat_mode, *src_nat_mode))
                    }
                    None => LookupResult::SourceMiss(verdict.dst_vpcd),
                }
            }
            (IpAddr::V6(src_ip), IpAddr::V6(dst_ip)) => {
                let Some(verdict) = self.remote_v6.lookup(&RemoteKey {
                    proto,
                    src_vni,
                    dst_vni,
                    dst_ip,
                    dst_port,
                }) else {
                    return LookupResult::DestinationMiss;
                };
                match self.local_v6.lookup(&LocalKey {
                    proto,
                    src_vni,
                    dst_vni: verdict.dst_vpcd,
                    src_ip,
                    src_port,
                    gate,
                }) {
                    Some(src_nat_mode) => {
                        LookupResult::Route((verdict.dst_vpcd, verdict.nat_mode, *src_nat_mode))
                    }
                    None => LookupResult::SourceMiss(verdict.dst_vpcd),
                }
            }
            _ => {
                debug!(
                    "Source and destination IP versions do not match: src_ip={src_ip:?}, dst_ip={dst_ip:?}",
                );
                LookupResult::DestinationMiss
            }
        }
    }

    /// Batched form of [`lookup`](Self::lookup): resolve one [`LookupResult`] per input into `out`
    /// (`out.len() == inputs.len()`). Inputs are partitioned by IP version into per-version index
    /// lists (packets are never reordered), and each version runs the two-pass lookup in
    /// `MAX_BATCH`-sized rte_acl calls. IP-version mismatches resolve to
    /// [`LookupResult::DestinationMiss`] (as in `lookup`).
    pub(crate) fn lookup_batch(&self, inputs: &[LookupInput], out: &mut [LookupResult]) {
        debug_assert_eq!(inputs.len(), out.len());

        let mut v4_idx: Vec<usize> = Vec::new();
        let mut v4_q: Vec<Query<Ipv4Addr>> = Vec::new();
        let mut v6_idx: Vec<usize> = Vec::new();
        let mut v6_q: Vec<Query<Ipv6Addr>> = Vec::new();

        for (i, input) in inputs.iter().enumerate() {
            out[i] = LookupResult::DestinationMiss;
            let proto = input.proto;
            let Some(src_vni) = key_vni(input.src_vpcd) else {
                continue; // a load balancer is never a source: leave the DestinationMiss
            };
            let dst_vni = GateVni::from(input.dst_vpcd.and_then(key_vni));
            let (src_port, dst_port) = input.ports.unzip();
            let (src_port, dst_port) = (KeyPort::new(src_port), KeyPort::new(dst_port));
            let gate = input.gate;
            match (input.src_ip, input.dst_ip) {
                (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) => {
                    v4_idx.push(i);
                    v4_q.push(Query {
                        src_vni,
                        dst_vni,
                        proto,
                        src_ip,
                        dst_ip,
                        src_port,
                        dst_port,
                        gate,
                    });
                }
                (IpAddr::V6(src_ip), IpAddr::V6(dst_ip)) => {
                    v6_idx.push(i);
                    v6_q.push(Query {
                        src_vni,
                        dst_vni,
                        proto,
                        src_ip,
                        dst_ip,
                        src_port,
                        dst_port,
                        gate,
                    });
                }
                _ => { /* version mismatch: leave "out[i] = DestinationMiss" */ }
            }
        }

        lookup_versioned(&self.remote_v4, &self.local_v4, &v4_q, &v4_idx, out);
        lookup_versioned(&self.remote_v6, &self.local_v6, &v6_q, &v6_idx, out);
    }
}

/// The two-pass batched lookup for one IP version. `queries[k]` corresponds to output slot
/// `out[idx[k]]`. Runs in `MAX_BATCH`-sized rte_acl calls: stage 1 (destination -> [`Verdict`]),
/// then stage 2 (source -> source NAT) over the stage-1 hits only.
fn lookup_versioned<I: FixedSize + Copy>(
    remote: &AnyTable<RemoteKey<I>, Verdict>,
    local: &AnyTable<LocalKey<I>, NatMode>,
    queries: &[Query<I>],
    idx: &[usize],
    out: &mut [LookupResult],
) where
    RemoteKey<I>: MatchKey + std::fmt::Debug,
    LocalKey<I>: MatchKey,
{
    for (q_chunk, i_chunk) in queries.chunks(MAX_BATCH).zip(idx.chunks(MAX_BATCH)) {
        // Stage 1: destination -> Verdict.
        let remote_keys: Vec<RemoteKey<I>> = q_chunk
            .iter()
            .map(|q| RemoteKey {
                proto: q.proto,
                src_vni: q.src_vni,
                dst_vni: q.dst_vni,
                dst_ip: q.dst_ip,
                dst_port: q.dst_port,
            })
            .collect();
        let mut verdicts: Vec<Option<&Verdict>> = vec![None; q_chunk.len()];
        remote.lookup_batch(&remote_keys, &mut verdicts);

        // Stage 2: for the hits only, source -> source NAT.
        // Port-forwarding rules use the NAT mode as part of the key, to dissociate keys from any
        // keys associated to overlapping forward masquerade prefixes.
        let mut local_keys: Vec<LocalKey<I>> = Vec::new();
        let mut hit_pos: Vec<usize> = Vec::new();
        for (pos, verdict) in verdicts.iter().enumerate() {
            if let Some(verdict) = verdict {
                let q = &q_chunk[pos];
                local_keys.push(LocalKey {
                    proto: q.proto,
                    src_vni: q.src_vni,
                    dst_vni: verdict.dst_vpcd,
                    src_ip: q.src_ip,
                    src_port: q.src_port,
                    gate: q.gate,
                });
                hit_pos.push(pos);
            }
        }
        let mut nat_modes: Vec<Option<&NatMode>> = vec![None; local_keys.len()];
        local.lookup_batch(&local_keys, &mut nat_modes);

        // Scatter results back to the caller's output positions. A stage-1 miss stays
        // DestinationMiss; a stage-1 hit whose source matched nothing becomes SourceMiss.
        for (hit, &pos) in hit_pos.iter().enumerate() {
            let verdict = verdicts[pos].unwrap_or_else(|| unreachable!("hit_pos tracks Some"));
            out[i_chunk[pos]] = match nat_modes[hit] {
                Some(nat_mode) => {
                    LookupResult::Route((verdict.dst_vpcd, verdict.nat_mode, *nat_mode))
                }
                None => LookupResult::SourceMiss(verdict.dst_vpcd),
            };
        }
    }
}

// -------------------------------------------------------------------------------------------------

#[cfg(test)]
mod unit_tests {
    use super::*;

    /// Asserted at the bit level rather than against `MaskSpec::exact`/`wildcard`, which would
    /// restate `proto_mask`'s own definition. rte_acl sees only these bytes.
    #[test]
    fn proto_mask_makes_every_bit_significant_except_for_any() {
        let tcp = proto_mask(L4Protocol::Tcp);
        assert_eq!((tcp.value, tcp.mask.as_u8()), (NextHeader::TCP, 0xff));
        let udp = proto_mask(L4Protocol::Udp);
        assert_eq!((udp.value, udp.mask.as_u8()), (NextHeader::UDP, 0xff));
        assert_eq!(proto_mask(L4Protocol::Any).mask.as_u8(), 0x00);
    }

    #[test]
    fn remote_key_has_five_fields_local_has_six() {
        assert_eq!(RemoteKey::<Ipv4Addr>::N, 5);
        assert_eq!(LocalKey::<Ipv4Addr>::N, 6);
    }

    #[test]
    fn default_tables_are_empty() {
        let tables = FlowFilterContext::default();
        assert_eq!(tables.remote_v4.len(), 0);
        assert_eq!(tables.local_v6.len(), 0);
    }

    /// The masked-byte lowering of the protocol constraint is equivalent to its direct
    /// semantics for EVERY possible packet protocol and every rule protocol.
    ///
    /// Protocols other than TCP and UDP match only the zero-mask `Any` rules.
    #[test]
    fn proto_lowering_matches_direct_semantics() {
        use match_action::Accepts;

        bolero::check!().with_type::<u8>().for_each(|&raw| {
            let packet = NextHeader::new(raw);
            for rule in [L4Protocol::Tcp, L4Protocol::Udp, L4Protocol::Any] {
                // Ask the spec rather than re-deriving the comparison: this is the same `Accepts`
                // impl the reference backend matches through.
                let lowered = proto_mask(rule).accepts(&packet);
                let direct = match rule {
                    L4Protocol::Any => true,
                    L4Protocol::Tcp => packet == NextHeader::TCP,
                    L4Protocol::Udp => packet == NextHeader::UDP,
                };
                assert_eq!(lowered, direct, "protocol {raw}, rule {rule:?}");
            }
        });
    }

    /// `rule_priority` embeds the intended precedence order exactly: lexicographic in
    /// (prefix length, port-forwarding bit). A longer prefix always wins regardless of the
    /// tie-break bit; at equal length port forwarding wins; equal inputs tie. Every produced
    /// value is a valid rte_acl priority (>= 1).
    #[test]
    fn priority_is_lexicographic_in_length_then_port_forwarding() {
        use lpm::prefix::{IpPrefix, Ipv6Prefix};
        use std::net::Ipv6Addr;
        let prefix_of_len = |len: u8| {
            Prefix::IPV6(Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, len).expect("valid length"))
        };
        bolero::check!()
            .with_type::<(u8, bool, u8, bool)>()
            .for_each(|&(len_a, fw_a, len_b, fw_b)| {
                let (len_a, len_b) = (len_a % 129, len_b % 129);
                let prio_a = rule_priority(prefix_of_len(len_a), fw_a);
                let prio_b = rule_priority(prefix_of_len(len_b), fw_b);
                assert_eq!(
                    prio_a.cmp(&prio_b),
                    (len_a, fw_a).cmp(&(len_b, fw_b)),
                    "priority order diverges from (length, port-forwarding) order for \
                     ({len_a}, {fw_a}) vs ({len_b}, {fw_b})",
                );
                assert!(prio_a >= 1, "priority must be a valid rte_acl priority");
            });
    }
}
