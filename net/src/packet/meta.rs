// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

#![allow(missing_docs)] // TODO

use crate::FlowKey;
use crate::flows::conn_tracking::SynProxyState;
use crate::flows::{FlowInfo, FlowInfoFlags};
use crate::interface::InterfaceIndex;
use crate::ip::dscp::Dscp;
use crate::ip::ecn::Ecn;
use crate::tcp::TcpFlags;
use crate::vxlan::Vni;

use bitflags::bitflags;
use concurrency::sync::Arc;
use serde::Serialize;
use std::fmt::Display;
use std::net::IpAddr;
use std::num::{NonZeroU8, NonZeroU32};
use strum_macros::{EnumCount, EnumIter, FromRepr, IntoStaticStr};
use tracing::error;

/// Every VRF is univocally identified with a numerical VRF id
pub type VrfId = u32;

/// A bridge domain identifier.
#[derive(Copy, Clone, Debug, Default)]
pub struct BridgeDomain(u32);
#[allow(unused)]
impl BridgeDomain {
    #[must_use]
    pub fn get_id(&self) -> u32 {
        self.0
    }
    #[must_use]
    pub fn with_id(id: u32) -> Self {
        Self(id)
    }
}

/// A dataplane-level discriminant to identify (traffic pertaining to) a Vpc
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq, Ord, PartialOrd, Serialize)]
#[cfg_attr(any(test, feature = "bolero"), derive(bolero::TypeGenerator))]
pub enum VpcDiscriminant {
    VNI(Vni),
}

impl VpcDiscriminant {
    #[must_use]
    pub fn from_vni(vni: Vni) -> Self {
        Self::VNI(vni)
    }
}
impl AsRef<VpcDiscriminant> for VpcDiscriminant {
    fn as_ref(&self) -> &VpcDiscriminant {
        self
    }
}

impl From<Vni> for VpcDiscriminant {
    fn from(vni: Vni) -> Self {
        Self::VNI(vni)
    }
}

impl TryFrom<VpcDiscriminant> for Vni {
    type Error = ();

    fn try_from(value: VpcDiscriminant) -> Result<Self, Self::Error> {
        match value {
            VpcDiscriminant::VNI(vni) => Ok(vni),
        }
    }
}

impl Display for VpcDiscriminant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VpcDiscriminant::VNI(vni) => write!(f, "VNI({vni})"),
        }
    }
}

#[repr(u8)]
#[allow(unused)]
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq, EnumCount, EnumIter, FromRepr, IntoStaticStr)]
pub enum DoneReason {
    InternalFailure,      /* catch-all for internal issues */
    InterfaceUnknown,     /* the interface cannot be found */
    InterfaceDetached,    /* interface has not been attached to any VRF */
    InterfaceAdmDown,     /* interface is admin down */
    InterfaceOperDown,    /* interface is oper down : no link */
    InterfaceUnsupported, /* the operation is not supported on the interface */
    NotEthernet,          /* could not get eth header */
    Unhandled,            /* there exists no support to handle this type of packet */
    MacNotForUs,          /* frame is not broadcast nor for us */
    InvalidDstMac,        /* dropped the packet since it had to have an invalid destination mac */
    MissingEtherType,     /* couldn't determine ethertype to use */
    NotIp,                /* could not get IP header or packet is not IP */
    ArpOutOfResources,    /* required ARP/ND resolution but had no resources to admit packet */
    ArpDaemonDrop,        /* the packet reached the ARP/ND daemon, which dropped it */
    RouteFailure,         /* missing routing information */
    RouteDrop,            /* routing explicitly requests pkts to be dropped */
    HopLimitExceeded,     /* TTL / Hop count was exceeded */
    MissL2resolution,     /* adjacency failure: we don't know mac of some ip next-hop */
    VxlanDecapFailure,    /* Failed to decap a Vxlan packet */
    VxlanEncapFailure,    /* Failed to encap a packet in vxlan */
    VxlanNotForUs,        /* Got vxlan packet not for us */
    Filtered,             /* The packet was administratively filtered */
    AclDropped,           /* The packet was dropped by an ACL rule */
    RateLimited,          /* Dropped by a rate-limit rule */
    IngressDropped,       /* Dropped by a drop rule of the gateway's ingress policy */
    NatOutOfResources,    /* can't do NAT due to lack of resources */
    FlowCapacityExceeded, /* could not create flow state: flow table capacity exceeded */
    NatUnsupportedProto,  /* unsupported transport protocol for NATing */
    NatFailure,           /* It was not possible to NAT the packet */
    NatNotPortForwarded,  /* Packet was sent to port forwarder and it rejected it */
    Malformed,            /* the packet does not conform / is malformed */
    Unroutable,           /* we don't have state to forward the packet */
    InvalidChecksum,      /* the validation of a checksum for this packet failed */
    IcmpErrorIncomplete,  /* the packet is an ICMP error but it does not contain data it should */
    InternalDrop,         /* the packet was dropped internally due to a queue being full */
    Local,                /* the packet has to be locally consumed by kernel */
    LocalFiltered,        /* addressed to us, but not to a protocol the kernel may receive */
    Delivered,            /* the packet buffer was delivered by the pipeline for xmit */
    DeparseError, /* the packet was delivered to driver, but not sent due to serialization issue */
    NoBuffRoomXmit, /* the packet was delivered to driver, but not serialized due to lack of buffer headroom */
    NoBuffRoom, /* the packet had to be dropped due to lack of buffer room (e.g. when rebuffering) */
}

bitflags! {
    /// Each flag is a bit of its own, given by its position. A bit shared by two flags is a
    /// compile-time error (see the assertion below).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    struct MetaFlags: u32 {
        const NATTED_SRC          = 1 << 0; /* set to true if source address of a packet has been NATed */
        const NATTED_DST          = 1 << 1; /* set to true if destination address of a packet has been NATed */
        const REFR_CHKSUM         = 1 << 2; /* if true, an indication that packet checksums need to be refreshed */
        const IS_OVERLAY          = 1 << 3; /* Packet was obtained by decapsulation and belongs to a VPC */
        const REQ_MASQUERADE      = 1 << 4; /* Packet requires masquerade (source and/or destination) */
        const REQ_PORT_FORWARDING = 1 << 5; /* Packet requires port forwarding */
        const REQ_STATIC_NAT_SRC  = 1 << 6; /* Packet requires static NAT (source) */
        const REQ_STATIC_NAT_DST  = 1 << 7; /* Packet requires static NAT (destination) */
        const FORCE_FLOW_TRACKING = 1 << 8; /* We need to track this flow, e.g. to apply stateful user ACLs */
        const NEED_ARPND          = 1 << 9; /* Need ARP/ND resolution */
        const SYN_OVER_RATE       = 1 << 10; /* A rate limiter rule on SYNs let the packet through in excess of a committed rate */
    }
}

// No two flags of [`MetaFlags`] share a bit: their union has a bit per flag
const _: () = assert!(
    MetaFlags::all().bits().count_ones() as usize == <MetaFlags as bitflags::Flags>::FLAGS.len(),
    "two MetaFlags flags share a bit"
);

/// The location of a packet's flow export sample
///
/// The tag stays on the packet from the stage that sampled it to the end of the pipeline, where we
/// fill in what happened to the packet.  The sample stays with the worker that took it, and only
/// for the burst we took it in.  The epoch identifies that burst.
///
/// The epoch wraps after 2^16 bursts, which a busy worker gets through in well under a second.  A
/// stage that holds a packet past its burst must clear the packet's tag so that the tag never
/// refers to the sample of another packet.
///
/// The epoch is in the upper 16 bits and the slot plus one is in the lower 16.  The tag is never
/// zero this way, so an `Option<SampleTag>` takes 4 bytes in the metadata of every packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SampleTag(NonZeroU32);

impl SampleTag {
    /// Create the tag for the sample in `slot` of the burst `epoch`.  Returns `None` for slot
    /// `u16::MAX`, which does not fit.
    #[must_use]
    pub fn new(epoch: u16, slot: u16) -> Option<Self> {
        let slot = slot.checked_add(1)?;
        NonZeroU32::new(u32::from(epoch) << 16 | u32::from(slot)).map(Self)
    }

    /// Return the burst we took the sample in
    #[must_use]
    pub fn epoch(self) -> u16 {
        let [a, b, _, _] = self.0.get().to_be_bytes();
        u16::from_be_bytes([a, b])
    }

    /// Return the slot that holds the sample
    #[must_use]
    pub fn slot(self) -> u16 {
        let [_, _, a, b] = self.0.get().to_be_bytes();
        u16::from_be_bytes([a, b]) - 1
    }
}

/// How often the NIC picks a packet it is about to drop and sends it to the software for the flow
/// export to sample.  This is always 1 in a power of two since the NIC matches random bits.
///
/// The NIC marks the packets it picks with [`SampleRatio::mark`] so that the software knows the
/// ratio the NIC used, even while the NIC is changing to a new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SampleRatio(NonZeroU8);

impl SampleRatio {
    /// The fewest random bits we use.  The NIC picks at most 1 in 256 packets so that sampling does
    /// not send a flood back to the software.
    const MIN_BITS: u8 = 8;
    /// The most random bits mlx5 can match
    const MAX_BITS: u8 = 16;

    /// Return the ratio the NIC should use for samplers that want one packet in `rate`.
    ///
    /// The NIC picks at least as many packets as the samplers want, as long as [`Self::one_in`]
    /// allows it, and the software discards the extra ones.
    #[must_use]
    pub fn for_rate(rate: NonZeroU32) -> Self {
        // At most 31, so it fits
        #[allow(clippy::cast_possible_truncation)]
        let bits = (rate.ilog2() as u8).clamp(Self::MIN_BITS, Self::MAX_BITS);
        Self(NonZeroU8::new(bits).unwrap_or(NonZeroU8::MIN))
    }

    /// The NIC picks one packet in this many on average.  This is from 256 to 65536.
    #[must_use]
    pub fn one_in(self) -> NonZeroU32 {
        NonZeroU32::new(1 << self.0.get()).unwrap_or(NonZeroU32::MIN)
    }

    /// The random bits that must be zero for the NIC to pick a packet
    #[must_use]
    pub fn mask(self) -> u16 {
        u16::MAX >> (Self::MAX_BITS - self.0.get())
    }

    /// The flow mark of the packets the NIC picks with this ratio
    #[must_use]
    pub fn mark(self) -> u32 {
        u32::from(self.0.get())
    }

    /// Return the ratio that the flow mark `mark` stands for, if it is one of ours
    #[must_use]
    pub fn from_mark(mark: u32) -> Option<Self> {
        let bits = u8::try_from(mark).ok()?;
        if !(Self::MIN_BITS..=Self::MAX_BITS).contains(&bits) {
            return None;
        }
        NonZeroU8::new(bits).map(Self)
    }
}

#[allow(unused)]
#[derive(Debug, Default, Clone)]
pub struct PacketMeta {
    flags: MetaFlags,
    pub iif: Option<InterfaceIndex>, /* incoming interface: set by ingress stage */
    pub oif: Option<InterfaceIndex>, /* outgoing interface - set by IO manager for outgoing traffic or forwarding functions */
    pub nh_addr: Option<IpAddr>,     /* IP address of next-hop */
    pub vrf: Option<VrfId>,          /* for IP packet, the VRF to use to route it */
    pub done: Option<DoneReason>, /* if Some, the reason why a packet was marked as done, including delivery to NF */
    pub src_vpcd: Option<VpcDiscriminant>, /* the vpc discriminant of a received encapsulated packet */
    pub outer_ip_len: Option<u16>, /* length of a decapsulated packet's outer IP packet, as received */
    pub dst_vpcd: Option<VpcDiscriminant>, /* the vpc discriminant of a packet to be (or already) re-encapsulated by the gateway */
    pub flow_info: Option<Arc<FlowInfo>>, /* flow specific information that can be looked up in the flow table */
    pub dscp: Option<Dscp>,               /* Dscp to preserve for egress traffic */
    pub ecn: Option<Ecn>,                 /* Ecn to preserve for egress traffic */
    pub flow_key: Option<Box<FlowKey>>,   /* the flow key to use for NAT flow creation */
    pub tcp_flags: Option<TcpFlags>,      /* TCP flags seen by the ACL stage, for new flows */
    pub syn_proxy: Option<Arc<SynProxyState>>, /* state for new flows set up by the SYN proxy */
    pub sample: Option<SampleTag>, /* where the flow export keeps the packet's sample, if any */
    pub nic_sample: Option<SampleRatio>, /* set if the NIC picked the packet for a sample */
    #[cfg(feature = "test_meta")]
    pub test: Option<Box<TestMeta>>,
}

// Every packet carries this, so think twice before you raise the size.  We skip the check under
// loom because its `Arc` is larger than a pointer.
#[cfg(all(target_pointer_width = "64", not(feature = "test_meta")))]
const _: () = assert!(
    size_of::<PacketMeta>() == 88 || size_of::<Arc<FlowInfo>>() != size_of::<usize>(),
    "the size of PacketMeta changed"
);

#[cfg(feature = "test_meta")]
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TestMeta {
    pub id: u64,
}
impl PacketMeta {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn set_flag(&mut self, flag: MetaFlags, value: bool) {
        if value {
            self.flags.insert(flag);
        } else {
            self.flags.remove(flag);
        }
    }

    /// Tell if the packet has been marked as done (see [`Self::done`]).
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.done.is_some()
    }

    #[must_use]
    pub fn is_src_natted(&self) -> bool {
        self.flags.contains(MetaFlags::NATTED_SRC)
    }
    pub fn src_natted(&mut self, value: bool) {
        self.set_flag(MetaFlags::NATTED_SRC, value);
    }
    #[must_use]
    pub fn is_dst_natted(&self) -> bool {
        self.flags.contains(MetaFlags::NATTED_DST)
    }
    pub fn dst_natted(&mut self, value: bool) {
        self.set_flag(MetaFlags::NATTED_DST, value);
    }
    #[must_use]
    pub fn is_natted(&self) -> bool {
        self.is_src_natted() || self.is_dst_natted()
    }

    #[must_use]
    pub fn requires_masquerade(&self) -> bool {
        self.flags.contains(MetaFlags::REQ_MASQUERADE)
    }
    pub fn set_masquerade(&mut self, value: bool) {
        self.set_flag(MetaFlags::REQ_MASQUERADE, value);
    }
    #[must_use]
    pub fn requires_port_forwarding(&self) -> bool {
        self.flags.contains(MetaFlags::REQ_PORT_FORWARDING)
    }
    pub fn set_port_forwarding(&mut self, value: bool) {
        self.set_flag(MetaFlags::REQ_PORT_FORWARDING, value);
    }
    #[must_use]
    pub fn requires_static_nat_src(&self) -> bool {
        self.flags.contains(MetaFlags::REQ_STATIC_NAT_SRC)
    }
    pub fn set_static_nat_src(&mut self, value: bool) {
        self.set_flag(MetaFlags::REQ_STATIC_NAT_SRC, value);
    }
    #[must_use]
    pub fn requires_static_nat_dst(&self) -> bool {
        self.flags.contains(MetaFlags::REQ_STATIC_NAT_DST)
    }
    pub fn set_static_nat_dst(&mut self, value: bool) {
        self.set_flag(MetaFlags::REQ_STATIC_NAT_DST, value);
    }
    #[must_use]
    pub fn requires_static_nat(&self) -> bool {
        self.requires_static_nat_src() || self.requires_static_nat_dst()
    }

    /// Forget the flows of the packet and what NAT and flow tracking it requires, for a packet
    /// that a stage turns into a reply to its sender, before NAT.
    pub fn clear_flow_state(&mut self) {
        self.flow_info = None;
        self.flow_key = None;
        self.tcp_flags = None;
        self.syn_proxy = None;
        self.flags.remove(
            MetaFlags::REQ_MASQUERADE
                | MetaFlags::REQ_PORT_FORWARDING
                | MetaFlags::REQ_STATIC_NAT_SRC
                | MetaFlags::REQ_STATIC_NAT_DST
                | MetaFlags::FORCE_FLOW_TRACKING,
        );
    }

    /// Tell if the NAT or flow-tracking stages will create flows for the connection of the
    /// packet: if it requires masquerade or port forwarding, or if flow tracking is forced.
    #[must_use]
    pub fn gets_flows(&self) -> bool {
        self.requires_masquerade()
            || self.requires_port_forwarding()
            || self.has_forced_flow_tracking()
    }

    #[must_use]
    pub fn has_forced_flow_tracking(&self) -> bool {
        self.flags.contains(MetaFlags::FORCE_FLOW_TRACKING)
    }
    pub fn set_forced_flow_tracking(&mut self, value: bool) {
        self.set_flag(MetaFlags::FORCE_FLOW_TRACKING, value);
    }

    /// Tell if a rate limiter rule that requires the SYN flag let the packet through in excess of
    /// a committed rate: its meter colored it yellow, or red with an action other than dropping
    /// it.
    #[must_use]
    pub fn is_syn_over_rate(&self) -> bool {
        self.flags.contains(MetaFlags::SYN_OVER_RATE)
    }
    pub fn set_syn_over_rate(&mut self, value: bool) {
        self.set_flag(MetaFlags::SYN_OVER_RATE, value);
    }

    #[must_use]
    pub fn is_overlay(&self) -> bool {
        self.flags.contains(MetaFlags::IS_OVERLAY)
    }

    pub fn set_overlay(&mut self, value: bool) {
        self.set_flag(MetaFlags::IS_OVERLAY, value);
    }

    #[must_use]
    pub fn checksum_refresh(&self) -> bool {
        self.flags.contains(MetaFlags::REFR_CHKSUM)
    }
    pub fn set_checksum_refresh(&mut self, value: bool) {
        self.set_flag(MetaFlags::REFR_CHKSUM, value);
    }

    #[must_use]
    pub fn compute_flow_flags_forward(&self) -> FlowInfoFlags {
        let mut flags = FlowInfoFlags::default();
        flags.insert(FlowInfoFlags::INITIATOR);

        if self.requires_static_nat_src() {
            flags |= FlowInfoFlags::REQ_STATIC_NAT_SRC;
        }
        if self.requires_static_nat_dst() {
            flags |= FlowInfoFlags::REQ_STATIC_NAT_DST;
        }
        flags
    }

    #[must_use]
    pub fn compute_flow_flags_reverse(&self) -> FlowInfoFlags {
        let mut flags = FlowInfoFlags::default();
        if self.requires_static_nat_src() {
            flags |= FlowInfoFlags::REQ_STATIC_NAT_DST;
        }
        if self.requires_static_nat_dst() {
            flags |= FlowInfoFlags::REQ_STATIC_NAT_SRC;
        }
        flags
    }

    #[must_use]
    pub fn need_arp_nd(&self) -> bool {
        self.flags.contains(MetaFlags::NEED_ARPND)
    }
    pub fn set_need_arp_nd(&mut self, value: bool) {
        self.set_flag(MetaFlags::NEED_ARPND, value);
    }
}
impl Drop for PacketMeta {
    fn drop(&mut self) {
        if self.done.is_none() {
            error!("Attempted to drop packet with unspecified verdict!");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Check that a tag gives back the epoch and slot it was made from
    #[test]
    fn sample_tags_round_trip() {
        bolero::check!()
            .with_type::<(u16, u16)>()
            .for_each(|&(epoch, slot)| match SampleTag::new(epoch, slot) {
                Some(tag) => assert_eq!((tag.epoch(), tag.slot()), (epoch, slot)),
                None => assert_eq!(slot, u16::MAX),
            });
        assert_eq!(size_of::<Option<SampleTag>>(), 4);
    }

    /// Check that the NIC picks 1 in the largest power of two that is not above the rate, within
    /// its limits, and that the mask and the mark agree with the ratio
    #[test]
    fn sample_ratios_are_powers_of_two_the_nic_can_match() {
        bolero::check!()
            .with_type::<NonZeroU32>()
            .for_each(|&rate| {
                let ratio = SampleRatio::for_rate(rate);
                let one_in = ratio.one_in().get();
                assert!(one_in.is_power_of_two());
                assert!((256..=65536).contains(&one_in));
                if rate.get() >= 256 {
                    assert!(one_in <= rate.get());
                    assert!(one_in == 65536 || rate.get() / 2 < one_in);
                }
                assert_eq!(1 << ratio.mask().count_ones(), one_in);
                assert_eq!(SampleRatio::from_mark(ratio.mark()), Some(ratio));
            });
    }

    /// Check that we do not take marks that are not ours for a ratio
    #[test]
    fn other_marks_are_not_ratios() {
        bolero::check!().with_type::<u32>().for_each(|&mark| {
            let ratio = SampleRatio::from_mark(mark);
            assert_eq!(ratio.is_some(), (8..=16).contains(&mark));
            assert!(ratio.is_none_or(|r| r.mark() == mark));
        });
    }
}
