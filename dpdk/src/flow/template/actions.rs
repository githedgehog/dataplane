// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Actions templates and the per-rule arguments they take.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{from_ref, null};

use dpdk_sys::{
    rte_eth_hash_function, rte_flow_action, rte_flow_action_handle, rte_flow_action_jump,
    rte_flow_action_mark, rte_flow_action_modify_field, rte_flow_action_queue,
    rte_flow_action_raw_encap, rte_flow_action_rss, rte_flow_action_type as at, rte_flow_field_id,
    rte_flow_modify_op,
};

use crate::flow::{Domain, FlowGroup};
use crate::queue::rx::RxQueueIndex;

use super::counter::Counter;
use super::meter::Meter;

/// The largest per-rule mark ([`RuleArg::Mark`]) that arrives as itself.
///
/// mlx5 stores `id + 1` in a 24-bit register, so that zero can mean "no mark", and reports
/// `0xffffff` there as no mark: an `id` of `0xfffffe` or `0xffffff` arrives unmarked, and wider
/// values are truncated. The PMD reserves the ids from `0xfffff0` (`MLX5_FLOW_MARK_MAX`) up and
/// rejects them in a template, but does not check per-rule values. Measured on BlueField-3 and
/// ConnectX-8 with DPDK 26.07: `0..=0xfffffd` arrive, `0xfffffe` and `0xffffff` do not.
pub const MAX_MARK: u32 = 0x00ff_ffef;

/// An action in an [`ActionsTemplate`](super::ActionsTemplate).
///
/// [`Meter`](TemplateAction::Meter) and [`JumpPerRule`](TemplateAction::JumpPerRule) are chosen
/// per rule, with a [`RuleArg`]; the template fixes every other action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateAction {
    /// Continue in another group.
    Jump(FlowGroup),
    /// Continue in the group each rule names with [`RuleArg::Jump`].
    JumpPerRule,
    /// Deliver to a receive queue of this port.
    Queue(RxQueueIndex),
    /// Spread over receive queues of this port by hash, with the device's default key.
    Rss(RssTarget),
    /// Mark the packet with a value, which arrives with it ([`Mbuf::rx_mark`](crate::mem::Mbuf::rx_mark)).
    Mark(u32),
    /// Mark the packet with the value each rule names with [`RuleArg::Mark`].
    ///
    /// A rule's mark must be at most [`MAX_MARK`]: mlx5 would install a larger one without error,
    /// and deliver it as no mark, or truncated.
    MarkPerRule,
    /// Remove the outer Ethernet, IP, UDP and VXLAN headers: the inner frame is what arrives.
    ///
    /// mlx5 orders it after a mark and before counting and the fate; the pattern must match the
    /// VXLAN header.
    VxlanDecap,
    /// Count the rule's packets and bytes; see [`TemplateRule::counts`](super::TemplateRule::counts).
    Count,
    /// Drop.
    Drop,
    /// Return the packet to the kernel driver of a bifurcated port, as if no rule had matched.
    SendToKernel,
    /// Color the packet with a per-rule [`Meter`]; match the color in a later group.
    Meter,
    /// Set the packet's META to the value each rule names with [`RuleArg::Meta`]: it arrives
    /// with the packet ([`Mbuf::rx_meta`](crate::mem::Mbuf::rx_meta)) if not zero.
    ///
    /// A modify-header action: mlx5 orders it after decapsulation, counting and metering, and
    /// before the fate.
    MetaPerRule,
    /// Set TAG register `index` to the value each rule names with [`RuleArg::Tag`], for a later
    /// group to match ([`Pattern::tag`](super::Pattern::tag)). A modify-header action, as
    /// [`MetaPerRule`](TemplateAction::MetaPerRule).
    TagPerRule(u8),
    /// Prepend the `size` bytes of headers each rule gives with [`RuleArg::Encap`] (a raw
    /// encapsulation): on egress, the outer Ethernet, IP, UDP and VXLAN headers of a tunnel.
    ///
    /// mlx5 takes the data per rule because the template's mask carries none; every rule's data
    /// must be `size` bytes. With an IPv4 underlay the NIC fills the outer IPv4 total length and
    /// checksum and the UDP length, and a UDP source port of 0 is replaced by a hash of the inner
    /// flow (`notes/hw-offload/ENCAP-DECAP.md`). mlx5 wants a count before it.
    EncapPerRule {
        /// The length of every rule's headers.
        size: usize,
    },
    /// Count into the shared [`Counter`] each rule names with [`RuleArg::Counter`].
    ///
    /// Unlike [`Count`](TemplateAction::Count), the count belongs to the counter, not the rule: it
    /// survives in-place updates and removal of the rule, and rules of several tables (both banks
    /// of a generation, say) can share it.
    CountShared,
}

/// The queues and hash types of a [`TemplateAction::Rss`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RssTarget {
    /// The queues to spread over.
    pub queues: Vec<RxQueueIndex>,
    /// The `RTE_ETH_RSS_*` hash types.
    pub types: u64,
}

impl TemplateAction {
    /// Whether a rule supplies this action's configuration.
    pub(crate) fn per_rule(&self) -> bool {
        matches!(
            self,
            TemplateAction::Meter
                | TemplateAction::JumpPerRule
                | TemplateAction::MarkPerRule
                | TemplateAction::MetaPerRule
                | TemplateAction::TagPerRule(_)
                | TemplateAction::EncapPerRule { .. }
                | TemplateAction::CountShared
        )
    }
}

/// A rule's configuration for one per-rule action of its template, in template order.
#[derive(Debug, Copy, Clone)]
pub enum RuleArg<'a, D: Domain> {
    /// The meter for a [`TemplateAction::Meter`].
    Meter(&'a Meter<'a, D>),
    /// The group for a [`TemplateAction::JumpPerRule`].
    Jump(FlowGroup),
    /// The value for a [`TemplateAction::MarkPerRule`].
    Mark(u32),
    /// The value for a [`TemplateAction::MetaPerRule`].
    Meta(u32),
    /// The value for a [`TemplateAction::TagPerRule`].
    Tag(u32),
    /// The headers for a [`TemplateAction::EncapPerRule`], of its size.
    Encap(&'a [u8]),
    /// The counter for a [`TemplateAction::CountShared`].
    Counter(&'a Counter<'a, D>),
}

/// The configuration an action points at.
#[derive(Debug)]
enum Conf {
    None,
    Jump(rte_flow_action_jump),
    Queue(rte_flow_action_queue),
    Handle(*mut rte_flow_action_handle),
    Mark(rte_flow_action_mark),
    ModifyField(ModifyField),
    /// `rss.queue` points into `queues`, whose heap allocation does not move with the action.
    Rss {
        rss: rte_flow_action_rss,
        _queues: Box<[u16]>,
    },
    /// `encap.data` points into `data` (or is null, for a template), whose heap allocation does
    /// not move with the action.
    RawEncap {
        encap: rte_flow_action_raw_encap,
        _data: Option<Box<[u8]>>,
    },
}

/// An action and the configuration it points at, kept in place while the PMD reads them.
#[derive(Debug)]
pub(crate) struct OwnedAction {
    type_: at::Type,
    conf: Conf,
}

impl OwnedAction {
    fn new(type_: at::Type, conf: Conf) -> OwnedAction {
        OwnedAction { type_, conf }
    }

    fn ffi(&self) -> rte_flow_action {
        let conf: *const c_void = match &self.conf {
            Conf::None => null(),
            Conf::Jump(jump) => from_ref(jump).cast(),
            Conf::Queue(queue) => from_ref(queue).cast(),
            Conf::Handle(handle) => handle.cast_const().cast(),
            Conf::Mark(mark) => from_ref(mark).cast(),
            Conf::ModifyField(ModifyField(field)) => from_ref(field).cast(),
            Conf::Rss { rss, .. } => from_ref(rss).cast(),
            Conf::RawEncap { encap, .. } => from_ref(encap).cast(),
        };
        rte_flow_action {
            type_: self.type_,
            conf,
        }
    }
}

/// The END-terminated action array for `actions`, pointing into them: keep `actions` alive and
/// unmoved while the PMD reads the result.
pub(crate) fn lower(actions: &[OwnedAction]) -> Vec<rte_flow_action> {
    let mut lowered: Vec<_> = actions.iter().map(OwnedAction::ffi).collect();
    lowered.push(rte_flow_action {
        type_: at::RTE_FLOW_ACTION_TYPE_END,
        conf: null(),
    });
    lowered
}

/// A modify-field configuration (whose bindings implement no `Debug`: unions).
#[derive(Clone, Copy)]
struct ModifyField(rte_flow_action_modify_field);

impl core::fmt::Debug for ModifyField {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ModifyField")
            .field("dst", &self.0.dst.field)
            .field("width", &self.0.width)
            .finish_non_exhaustive()
    }
}

/// A register a modify-field sets from an immediate: META, or TAG register `index`.
#[derive(Clone, Copy)]
enum Register {
    Meta,
    Tag(u8),
}

impl Register {
    fn field(self) -> rte_flow_field_id::Type {
        match self {
            Register::Meta => rte_flow_field_id::RTE_FLOW_FIELD_META,
            Register::Tag(_) => rte_flow_field_id::RTE_FLOW_FIELD_TAG,
        }
    }

    fn index(self) -> u8 {
        match self {
            Register::Meta => 0,
            Register::Tag(index) => index,
        }
    }
}

/// Set META to `value`: a modify-field from an immediate, the whole 32 bits.
fn set_meta(value: u32) -> OwnedAction {
    set_register(Register::Meta, value)
}

/// Set `register` to `value`: a modify-field from an immediate, the whole 32 bits.
fn set_register(register: Register, value: u32) -> OwnedAction {
    // SAFETY: zero is valid for every field of this C struct.
    let mut field: rte_flow_action_modify_field = unsafe { core::mem::zeroed() };
    field.operation = rte_flow_modify_op::RTE_FLOW_MODIFY_SET;
    field.dst.field = register.field();
    field.dst.annon1.annon1.annon1.annon1.annon1.tag_index = register.index();
    field.src.field = rte_flow_field_id::RTE_FLOW_FIELD_VALUE;
    // `rte_flow_item_meta.data` is a host-order `u32`.
    let mut immediate = [0u8; 16];
    immediate[..4].copy_from_slice(&value.to_ne_bytes());
    field.src.annon1.value = immediate;
    field.width = 32;
    OwnedAction::new(
        at::RTE_FLOW_ACTION_TYPE_MODIFY_FIELD,
        Conf::ModifyField(ModifyField(field)),
    )
}

/// The mask of a per-rule [`set_meta`]: the destination fixed, every bit of it; the immediate
/// left zero, which leaves it to each rule. (The immediate shares a union with the source's level
/// and offset, so nothing else of the source is set.) As proved on mlx5 HWS in
/// `notes/match-action-dag/spike-trap/trapspike.c`.
fn set_meta_mask() -> OwnedAction {
    set_register_mask(Register::Meta)
}

/// The mask of a per-rule [`set_register`]; see [`set_meta_mask`].
fn set_register_mask(register: Register) -> OwnedAction {
    // SAFETY: zero is valid for every field of this C struct.
    let mut field: rte_flow_action_modify_field = unsafe { core::mem::zeroed() };
    field.operation = rte_flow_modify_op::RTE_FLOW_MODIFY_SET;
    field.dst.field = register.field();
    // Writing a union's field is safe: these are the destination's level, tag index and offset.
    field.dst.annon1.annon1.annon1.annon1.level = u8::MAX;
    field.dst.annon1.annon1.annon1.annon1.annon1.tag_index = u8::MAX;
    field.dst.annon1.annon1.offset = u32::MAX;
    field.src.field = rte_flow_field_id::RTE_FLOW_FIELD_VALUE;
    field.width = u32::MAX;
    OwnedAction::new(
        at::RTE_FLOW_ACTION_TYPE_MODIFY_FIELD,
        Conf::ModifyField(ModifyField(field)),
    )
}

/// A raw encapsulation of `size` bytes: `data`'s, or none (a template's, leaving them to rules).
fn raw_encap(size: usize, data: Option<Box<[u8]>>) -> OwnedAction {
    // SAFETY: zero is valid for every field of this C struct.
    let mut encap: rte_flow_action_raw_encap = unsafe { core::mem::zeroed() };
    encap.size = size;
    if let Some(data) = &data {
        // The PMD only reads the data.
        encap.data = data.as_ptr().cast_mut();
    }
    OwnedAction::new(
        at::RTE_FLOW_ACTION_TYPE_RAW_ENCAP,
        Conf::RawEncap { encap, _data: data },
    )
}

/// The fixed part of `action`: what the template and every rule pass for it.
fn fixed(action: &TemplateAction) -> OwnedAction {
    match *action {
        TemplateAction::Jump(group) => OwnedAction::new(
            at::RTE_FLOW_ACTION_TYPE_JUMP,
            Conf::Jump(rte_flow_action_jump { group: group.0 }),
        ),
        TemplateAction::Queue(queue) => OwnedAction::new(
            at::RTE_FLOW_ACTION_TYPE_QUEUE,
            Conf::Queue(rte_flow_action_queue {
                index: queue.as_u16(),
            }),
        ),
        TemplateAction::Rss(ref target) => {
            let queues: Box<[u16]> = target.queues.iter().map(RxQueueIndex::as_u16).collect();
            // SAFETY: zero is valid for every field of this C struct.
            let mut rss: rte_flow_action_rss = unsafe { core::mem::zeroed() };
            rss.func = rte_eth_hash_function::RTE_ETH_HASH_FUNCTION_DEFAULT;
            rss.types = target.types;
            // Bounded by the device's queue count, far below u32::MAX.
            rss.queue_num = u32::try_from(queues.len()).unwrap_or(u32::MAX);
            rss.queue = queues.as_ptr();
            OwnedAction::new(
                at::RTE_FLOW_ACTION_TYPE_RSS,
                Conf::Rss {
                    rss,
                    _queues: queues,
                },
            )
        }
        TemplateAction::Count => OwnedAction::new(at::RTE_FLOW_ACTION_TYPE_COUNT, Conf::None),
        TemplateAction::Drop => OwnedAction::new(at::RTE_FLOW_ACTION_TYPE_DROP, Conf::None),
        TemplateAction::SendToKernel => {
            OwnedAction::new(at::RTE_FLOW_ACTION_TYPE_SEND_TO_KERNEL, Conf::None)
        }
        TemplateAction::Mark(id) => OwnedAction::new(
            at::RTE_FLOW_ACTION_TYPE_MARK,
            Conf::Mark(rte_flow_action_mark { id }),
        ),
        // The rule names the meter or group: no configuration in the template.
        TemplateAction::Meter => OwnedAction::new(at::RTE_FLOW_ACTION_TYPE_INDIRECT, Conf::None),
        TemplateAction::JumpPerRule => OwnedAction::new(at::RTE_FLOW_ACTION_TYPE_JUMP, Conf::None),
        TemplateAction::MarkPerRule => OwnedAction::new(at::RTE_FLOW_ACTION_TYPE_MARK, Conf::None),
        TemplateAction::MetaPerRule => set_meta(0),
        TemplateAction::TagPerRule(index) => set_register(Register::Tag(index), 0),
        TemplateAction::VxlanDecap => {
            OwnedAction::new(at::RTE_FLOW_ACTION_TYPE_VXLAN_DECAP, Conf::None)
        }
        TemplateAction::EncapPerRule { size } => raw_encap(size, None),
        // The rule names the counter: no configuration in the template.
        TemplateAction::CountShared => {
            OwnedAction::new(at::RTE_FLOW_ACTION_TYPE_INDIRECT, Conf::None)
        }
    }
}

/// Template actions and masks.
///
/// A configured mask fixes the action for all rules; a null configuration permits per-rule values.
/// mlx5 applies this to indirect handles too (`__flow_hw_actions_translate`).
/// Per-rule meters therefore use an unconfigured `INDIRECT` action and `METER_MARK` mask.
pub(crate) fn template(actions: &[TemplateAction]) -> (Vec<OwnedAction>, Vec<OwnedAction>) {
    let values = actions.iter().map(fixed).collect();
    let masks = actions
        .iter()
        .map(|action| match *action {
            TemplateAction::Jump(_) => OwnedAction::new(
                at::RTE_FLOW_ACTION_TYPE_JUMP,
                Conf::Jump(rte_flow_action_jump { group: u32::MAX }),
            ),
            TemplateAction::Queue(_) => OwnedAction::new(
                at::RTE_FLOW_ACTION_TYPE_QUEUE,
                Conf::Queue(rte_flow_action_queue { index: u16::MAX }),
            ),
            TemplateAction::Meter => {
                OwnedAction::new(at::RTE_FLOW_ACTION_TYPE_METER_MARK, Conf::None)
            }
            // As for meters: the mask names the indirect action's type, the rule its handle.
            TemplateAction::CountShared => {
                OwnedAction::new(at::RTE_FLOW_ACTION_TYPE_COUNT, Conf::None)
            }
            TemplateAction::Mark(_) => OwnedAction::new(
                at::RTE_FLOW_ACTION_TYPE_MARK,
                Conf::Mark(rte_flow_action_mark { id: u32::MAX }),
            ),
            TemplateAction::MetaPerRule => set_meta_mask(),
            TemplateAction::TagPerRule(index) => set_register_mask(Register::Tag(index)),
            ref other => fixed(other),
        })
        .collect();
    (values, masks)
}

/// The per-rule arguments do not fit the template.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArgumentError {
    /// The rule gave more or fewer arguments than the template has per-rule actions.
    #[error(
        "the actions template takes {expected} per-rule argument(s), but the rule gave {given}"
    )]
    Count {
        /// Per-rule actions in the template.
        expected: usize,
        /// Arguments the rule supplied.
        given: usize,
    },
    /// An argument is not for the per-rule action in its position.
    #[error("per-rule argument {index} is not for a {action:?} action")]
    Kind {
        /// The argument's position.
        index: usize,
        /// The per-rule action in that position.
        action: TemplateAction,
    },
    /// A rule's encapsulation headers are not the template's size.
    #[error("per-rule argument {index} encapsulates {given} byte(s), the template {size}")]
    EncapSize {
        /// The argument's position.
        index: usize,
        /// The template's size.
        size: usize,
        /// The rule's.
        given: usize,
    },
    /// A per-rule mark would not arrive as itself; see [`MAX_MARK`].
    #[error(
        "per-rule argument {index} marks {id:#x}, above the largest deliverable mark {MAX_MARK:#x}"
    )]
    Mark {
        /// The argument's position.
        index: usize,
        /// The mark the rule gave.
        id: u32,
    },
}

/// A rule's actions: the template's, with each per-rule action taken from `args` in order.
pub(crate) fn rule<D: Domain>(
    actions: &[TemplateAction],
    args: &[RuleArg<'_, D>],
) -> Result<Vec<OwnedAction>, ArgumentError> {
    let expected = actions.iter().filter(|a| a.per_rule()).count();
    if expected != args.len() {
        return Err(ArgumentError::Count {
            expected,
            given: args.len(),
        });
    }
    let mut args = args.iter().enumerate();
    actions
        .iter()
        .map(|action| {
            if !action.per_rule() {
                return Ok(fixed(action));
            }
            // The counts were checked above.
            let Some((index, arg)) = args.next() else {
                unreachable!()
            };
            match (action, arg) {
                (TemplateAction::Meter, RuleArg::Meter(meter)) => Ok(OwnedAction::new(
                    at::RTE_FLOW_ACTION_TYPE_INDIRECT,
                    Conf::Handle(meter.raw()),
                )),
                (TemplateAction::CountShared, RuleArg::Counter(counter)) => Ok(OwnedAction::new(
                    at::RTE_FLOW_ACTION_TYPE_INDIRECT,
                    Conf::Handle(counter.raw()),
                )),
                (TemplateAction::JumpPerRule, RuleArg::Jump(group)) => Ok(OwnedAction::new(
                    at::RTE_FLOW_ACTION_TYPE_JUMP,
                    Conf::Jump(rte_flow_action_jump { group: group.0 }),
                )),
                (TemplateAction::MarkPerRule, RuleArg::Mark(id)) if *id > MAX_MARK => {
                    Err(ArgumentError::Mark { index, id: *id })
                }
                (TemplateAction::MarkPerRule, RuleArg::Mark(id)) => Ok(OwnedAction::new(
                    at::RTE_FLOW_ACTION_TYPE_MARK,
                    Conf::Mark(rte_flow_action_mark { id: *id }),
                )),
                (TemplateAction::MetaPerRule, RuleArg::Meta(value)) => Ok(set_meta(*value)),
                (TemplateAction::TagPerRule(index), RuleArg::Tag(value)) => {
                    Ok(set_register(Register::Tag(*index), *value))
                }
                (TemplateAction::EncapPerRule { size }, RuleArg::Encap(data))
                    if data.len() != *size =>
                {
                    Err(ArgumentError::EncapSize {
                        index,
                        size: *size,
                        given: data.len(),
                    })
                }
                (TemplateAction::EncapPerRule { size }, RuleArg::Encap(data)) => {
                    Ok(raw_encap(*size, Some(Box::from(*data))))
                }
                _ => Err(ArgumentError::Kind {
                    index,
                    action: action.clone(),
                }),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn types(actions: &[OwnedAction]) -> Vec<at::Type> {
        actions.iter().map(|a| a.type_).collect()
    }

    #[test]
    fn a_per_rule_meter_leaves_its_handle_to_the_rule() {
        let (values, masks) =
            template(&[TemplateAction::Meter, TemplateAction::Jump(FlowGroup(2))]);
        assert_eq!(
            types(&values),
            [
                at::RTE_FLOW_ACTION_TYPE_INDIRECT,
                at::RTE_FLOW_ACTION_TYPE_JUMP
            ]
        );
        assert_eq!(
            types(&masks),
            [
                at::RTE_FLOW_ACTION_TYPE_METER_MARK,
                at::RTE_FLOW_ACTION_TYPE_JUMP
            ]
        );
        let lowered_values = lower(&values);
        let lowered_masks = lower(&masks);
        assert!(lowered_values[0].conf.is_null());
        assert!(
            lowered_masks[0].conf.is_null(),
            "a masked handle is shared by every rule"
        );
        assert!(!lowered_masks[1].conf.is_null(), "the jump target is fixed");
        assert_eq!(lowered_masks[2].type_, at::RTE_FLOW_ACTION_TYPE_END);
    }

    #[test]
    fn a_shared_counter_leaves_its_handle_to_the_rule() {
        let actions = [
            TemplateAction::CountShared,
            TemplateAction::Jump(FlowGroup(2)),
        ];
        let (values, masks) = template(&actions);
        assert_eq!(
            types(&values),
            [
                at::RTE_FLOW_ACTION_TYPE_INDIRECT,
                at::RTE_FLOW_ACTION_TYPE_JUMP
            ]
        );
        assert_eq!(
            types(&masks),
            [
                at::RTE_FLOW_ACTION_TYPE_COUNT,
                at::RTE_FLOW_ACTION_TYPE_JUMP
            ]
        );
        assert!(lower(&values)[0].conf.is_null());
        assert!(
            lower(&masks)[0].conf.is_null(),
            "a masked handle would be shared by every rule of the template"
        );
        assert_eq!(
            rule::<crate::flow::Egress>(&actions, &[RuleArg::Mark(1)]).err(),
            Some(ArgumentError::Kind {
                index: 0,
                action: TemplateAction::CountShared
            })
        );
    }

    #[test]
    fn encapsulation_headers_are_per_rule_and_of_the_templates_size() {
        let actions = [
            TemplateAction::Count,
            TemplateAction::EncapPerRule { size: 4 },
        ];
        let (values, masks) = template(&actions);
        let (values, masks) = (lower(&values), lower(&masks));
        // SAFETY: a raw encap's configuration is an `rte_flow_action_raw_encap`.
        let (value, mask) = unsafe {
            (
                &*values[1].conf.cast::<rte_flow_action_raw_encap>(),
                &*masks[1].conf.cast::<rte_flow_action_raw_encap>(),
            )
        };
        assert!(
            value.data.is_null() && mask.data.is_null(),
            "no data in the template: mlx5 then takes it per rule"
        );
        assert_eq!((value.size, mask.size), (4, 4));
        let headers = [1u8, 2, 3, 4];
        let owned =
            rule::<crate::flow::Egress>(&actions, &[RuleArg::Encap(&headers)]).unwrap_or_default();
        let lowered = lower(&owned);
        // SAFETY: as above.
        let encap = unsafe { &*lowered[1].conf.cast::<rte_flow_action_raw_encap>() };
        // SAFETY: the rule's data is `size` bytes, kept alive by `owned`.
        let data = unsafe { core::slice::from_raw_parts(encap.data, encap.size) };
        assert_eq!(data, headers);
        assert_eq!(
            rule::<crate::flow::Egress>(&actions, &[RuleArg::Encap(&headers[..3])]).err(),
            Some(ArgumentError::EncapSize {
                index: 0,
                size: 4,
                given: 3
            })
        );
    }

    #[test]
    fn rules_must_supply_exactly_the_per_rule_arguments() {
        let actions = [TemplateAction::Count, TemplateAction::SendToKernel];
        let none: [RuleArg<'_, crate::flow::Ingress>; 0] = [];
        assert_eq!(
            types(&rule(&actions, &none).unwrap_or_default()),
            [
                at::RTE_FLOW_ACTION_TYPE_COUNT,
                at::RTE_FLOW_ACTION_TYPE_SEND_TO_KERNEL
            ]
        );
        assert_eq!(
            rule(&[TemplateAction::Meter], &none).err(),
            Some(ArgumentError::Count {
                expected: 1,
                given: 0
            })
        );
        assert_eq!(
            rule::<crate::flow::Ingress>(&[TemplateAction::Meter], &[RuleArg::Jump(FlowGroup(3))])
                .err(),
            Some(ArgumentError::Kind {
                index: 0,
                action: TemplateAction::Meter
            })
        );
    }

    /// A per-rule mark lowers exactly when it would arrive as itself, and then carries it.
    #[test]
    fn a_per_rule_mark_lowers_only_if_deliverable() {
        bolero::check!().with_type::<u32>().for_each(|&id| {
            let lowered = rule::<crate::flow::Ingress>(
                &[TemplateAction::Count, TemplateAction::MarkPerRule],
                &[RuleArg::Mark(id)],
            );
            if id > MAX_MARK {
                assert_eq!(lowered.err(), Some(ArgumentError::Mark { index: 0, id }));
                return;
            }
            let actions = lowered.unwrap_or_else(|e| panic!("mark {id:#x}: {e}"));
            assert_eq!(
                types(&actions),
                [
                    at::RTE_FLOW_ACTION_TYPE_COUNT,
                    at::RTE_FLOW_ACTION_TYPE_MARK
                ]
            );
            let Conf::Mark(mark) = &actions[1].conf else {
                panic!("a mark action without a mark: {:?}", actions[1].conf)
            };
            assert_eq!(mark.id, id);
        });
    }

    /// A per-rule META leaves its value to the rule, and the rule's value is what it sets.
    #[test]
    fn a_per_rule_meta_sets_the_rules_value() {
        let (values, masks) = template(&[TemplateAction::MetaPerRule]);
        let modify = |actions: &[OwnedAction]| match &actions[0].conf {
            Conf::ModifyField(ModifyField(field)) => *field,
            other => panic!("not a modify-field: {other:?}"),
        };
        let mask = modify(&masks);
        assert_eq!(mask.dst.field, rte_flow_field_id::RTE_FLOW_FIELD_META);
        assert_eq!(mask.width, u32::MAX);
        // SAFETY: the immediate view of the union, which the mask leaves zero.
        assert_eq!(unsafe { mask.src.annon1.value }, [0; 16]);
        assert_eq!(modify(&values).width, 32);
        bolero::check!().with_type::<u32>().for_each(|&value| {
            let actions = rule::<crate::flow::Ingress>(
                &[TemplateAction::MetaPerRule],
                &[RuleArg::Meta(value)],
            )
            .unwrap_or_else(|e| panic!("{e}"));
            let field = modify(&actions);
            assert_eq!(field.operation, rte_flow_modify_op::RTE_FLOW_MODIFY_SET);
            // SAFETY: the immediate view of the union, which `set_meta` writes.
            let immediate = unsafe { field.src.annon1.value };
            assert_eq!(immediate[..4], value.to_ne_bytes());
            assert_eq!(immediate[4..], [0; 12]);
        });
    }

    /// A per-rule TAG write sets its template's register to the rule's value.
    #[test]
    fn a_per_rule_tag_sets_its_register_to_the_rules_value() {
        let actions =
            rule::<crate::flow::Ingress>(&[TemplateAction::TagPerRule(3)], &[RuleArg::Tag(2)])
                .unwrap_or_else(|e| panic!("{e}"));
        let Conf::ModifyField(ModifyField(field)) = &actions[0].conf else {
            panic!("not a modify-field: {:?}", actions[0].conf)
        };
        assert_eq!(field.dst.field, rte_flow_field_id::RTE_FLOW_FIELD_TAG);
        // SAFETY: the views of the unions that `set_register` writes.
        let (index, immediate) = unsafe {
            (
                field.dst.annon1.annon1.annon1.annon1.annon1.tag_index,
                field.src.annon1.value,
            )
        };
        assert_eq!(index, 3);
        assert_eq!(immediate[..4], 2u32.to_ne_bytes());
        assert_eq!(
            rule::<crate::flow::Ingress>(&[TemplateAction::TagPerRule(3)], &[RuleArg::Meta(2)])
                .err(),
            Some(ArgumentError::Kind {
                index: 0,
                action: TemplateAction::TagPerRule(3)
            })
        );
    }

    #[test]
    fn a_per_rule_jump_takes_the_rules_group() {
        let (_, masks) = template(&[TemplateAction::JumpPerRule]);
        assert!(lower(&masks)[0].conf.is_null());
        let actions = rule::<crate::flow::Ingress>(
            &[TemplateAction::Count, TemplateAction::JumpPerRule],
            &[RuleArg::Jump(FlowGroup(7))],
        )
        .unwrap_or_default();
        let lowered = lower(&actions);
        assert_eq!(lowered[1].type_, at::RTE_FLOW_ACTION_TYPE_JUMP);
        // SAFETY: a JUMP action points at an `rte_flow_action_jump`, alive with `actions`.
        assert_eq!(
            unsafe { (*lowered[1].conf.cast::<rte_flow_action_jump>()).group },
            7
        );
    }
}
