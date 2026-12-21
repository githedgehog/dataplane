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
use std::num::NonZero;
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

/// The identifier of a load balancer, unique on this gateway only
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq, Ord, PartialOrd, Serialize)]
pub struct LbId(NonZero<u32>);

impl LbId {
    /// The largest id: the top bit stays free to tell ids from VNIs in table keys
    pub const MAX: u32 = (1 << 31) - 1;

    /// Create a new [`LbId`] from a `u32`.
    ///
    /// # Errors
    ///
    /// Returns an [`InvalidLbId`] error if the value is 0 or greater than [`LbId::MAX`].
    pub fn new_checked(id: u32) -> Result<Self, InvalidLbId> {
        match NonZero::new(id) {
            None => Err(InvalidLbId::ReservedZero),
            _ if id > Self::MAX => Err(InvalidLbId::TooLarge(id)),
            Some(id) => Ok(Self(id)),
        }
    }

    /// Get the value of the [`LbId`] as a `u32`.
    #[must_use]
    pub fn as_u32(self) -> u32 {
        self.0.get()
    }
}

/// Errors that can occur when converting a `u32` to an [`LbId`]
#[derive(Copy, Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidLbId {
    /// Zero is not a legal id
    #[error("Zero is not a legal load-balancer id")]
    ReservedZero,
    /// The (illegal) value used, above [`LbId::MAX`]
    #[error("The value {0} is too large to be a load-balancer id (max is {MAX})", MAX = LbId::MAX)]
    TooLarge(u32),
}

impl Display for LbId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(any(test, feature = "bolero"))]
impl bolero::TypeGenerator for LbId {
    fn generate<D: bolero::Driver>(driver: &mut D) -> Option<Self> {
        Self::new_checked(driver.produce::<u32>()? % Self::MAX + 1).ok()
    }
}

/// A dataplane-level discriminant to identify (traffic pertaining to) a Vpc
#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq, Ord, PartialOrd, Serialize)]
#[cfg_attr(any(test, feature = "bolero"), derive(bolero::TypeGenerator))]
pub enum VpcDiscriminant {
    VNI(Vni),
    /// A load balancer, which has no network of its own: never a source, and not routable
    LoadBalancer(LbId),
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
            VpcDiscriminant::LoadBalancer(_) => Err(()),
        }
    }
}

impl Display for VpcDiscriminant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VpcDiscriminant::VNI(vni) => write!(f, "VNI({vni})"),
            VpcDiscriminant::LoadBalancer(id) => write!(f, "LB({id})"),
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
    NotLoadBalanced,      /* Packet was sent to a load balancer and it rejected it */
    Malformed,            /* the packet does not conform / is malformed */
    Unroutable,           /* we don't have state to forward the packet */
    InvalidChecksum,      /* the validation of a checksum for this packet failed */
    IcmpErrorIncomplete,  /* the packet is an ICMP error but it does not contain data it should */
    InternalDrop,         /* the packet was dropped internally due to a queue being full */
    Local,                /* the packet has to be locally consumed by kernel */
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
    }
}

// No two flags of [`MetaFlags`] share a bit: their union has a bit per flag
const _: () = assert!(
    MetaFlags::all().bits().count_ones() as usize == <MetaFlags as bitflags::Flags>::FLAGS.len(),
    "two MetaFlags flags share a bit"
);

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
    #[cfg(feature = "test_meta")]
    pub test: Option<Box<TestMeta>>,
}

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
    use super::{InvalidLbId, LbId, VpcDiscriminant};
    use crate::vxlan::Vni;

    #[test]
    fn a_load_balancer_id_keeps_the_top_bit_free() {
        assert_eq!(LbId::new_checked(0), Err(InvalidLbId::ReservedZero));
        assert_eq!(LbId::new_checked(1).map(LbId::as_u32), Ok(1));
        assert_eq!(
            LbId::new_checked(LbId::MAX).map(LbId::as_u32),
            Ok(LbId::MAX)
        );
        assert_eq!(
            LbId::new_checked(LbId::MAX + 1),
            Err(InvalidLbId::TooLarge(LbId::MAX + 1))
        );
    }

    #[test]
    fn a_load_balancer_has_no_vni() {
        let lb = VpcDiscriminant::LoadBalancer(LbId::new_checked(7).unwrap());
        assert_eq!(Vni::try_from(lb), Err(()));
        assert_eq!(lb.to_string(), "LB(7)");

        let vni = Vni::new_checked(7).unwrap();
        assert_eq!(Vni::try_from(VpcDiscriminant::from_vni(vni)), Ok(vni));
        assert_ne!(lb, VpcDiscriminant::from_vni(vni));
    }
}
