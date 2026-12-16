// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Flow keys

#![allow(missing_docs)]

use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::num::NonZero;

use crate::buffer::PacketBufferMut;
use crate::headers::{
    EmbeddedTransport, Net, Transport, TryEmbeddedHeaders, TryEmbeddedTransport, TryHeaders,
    TryInnerIp, TryIp, TryTransport,
};
use crate::icmp_any::TruncatedIcmpAny;
use crate::icmp4::Icmp4Type;
use crate::icmp4::{Icmp4, TruncatedIcmp4};
use crate::icmp6::Icmp6Type;
use crate::icmp6::{Icmp6, TruncatedIcmp6};
use crate::ip::{NextHeader, UnicastIpAddr};
use crate::ipv4::UnicastIpv4Addr;
use crate::ipv6::UnicastIpv6Addr;
use crate::packet::Packet;
use crate::packet::VpcDiscriminant;
use crate::packet::icmp_err::IcmpErrorPacket;
use crate::tcp::{TcpPort, TcpPortError};
use crate::udp::{UdpPort, UdpPortError};

#[derive(Debug, thiserror::Error)]
/// Errors that may occur when building a `FlowKey`
pub enum FlowKeyError {
    #[error("Failed to build flow key")]
    NoFlowKeyData,
    #[error("Failed to access embedded headers")]
    NoEmbeddedHeaders,
    #[error("Failed to build key for embedded: packet is not icmp error message")]
    NotIcmpError,
    #[error("Failed to build key for embedded: embedded packet has no {0} header")]
    EmbeddedMissingHeader(&'static str),
    #[error("Failed to build key for embedded: inner icmp has no identifier")]
    EmbeddedMissingIcmpId,
    #[error("Failed to build flow key: {0} is not a unicast address")]
    NotUnicast(IpAddr),
}

trait HashSrc {
    fn hash_src<H: Hasher>(&self, state: &mut H);
}

trait HashDst {
    fn hash_dst<H: Hasher>(&self, state: &mut H);
}

trait SrcDstPort {
    type Port: PartialEq + Eq + PartialOrd + Ord + Hash;
    fn src_port(&self) -> &Self::Port;
    fn dst_port(&self) -> &Self::Port;

    fn symmetric_eq(&self, other: &Self) -> bool {
        (self.src_port() == other.src_port() && self.dst_port() == other.dst_port())
            || (self.src_port() == other.dst_port() && self.dst_port() == other.src_port())
    }

    fn hash_src<H: Hasher>(&self, state: &mut H) {
        self.src_port().hash(state);
    }

    fn hash_dst<H: Hasher>(&self, state: &mut H) {
        self.dst_port().hash(state);
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialOrd, Ord)]
pub struct TcpProtoKey {
    pub src_port: TcpPort,
    pub dst_port: TcpPort,
}

impl TryFrom<(u16, u16)> for TcpProtoKey {
    type Error = TcpPortError;
    fn try_from(value: (u16, u16)) -> Result<Self, Self::Error> {
        Ok(Self {
            src_port: TcpPort::new_checked(value.0)?,
            dst_port: TcpPort::new_checked(value.1)?,
        })
    }
}
impl From<(TcpPort, TcpPort)> for TcpProtoKey {
    fn from(value: (TcpPort, TcpPort)) -> Self {
        Self {
            src_port: value.0,
            dst_port: value.1,
        }
    }
}

impl From<(NonZero<u16>, NonZero<u16>)> for TcpProtoKey {
    fn from(value: (NonZero<u16>, NonZero<u16>)) -> Self {
        Self {
            src_port: TcpPort::new(value.0),
            dst_port: TcpPort::new(value.1),
        }
    }
}

impl TcpProtoKey {
    #[must_use]
    pub fn reverse(&self) -> Self {
        Self {
            src_port: self.dst_port,
            dst_port: self.src_port,
        }
    }
}
impl SrcDstPort for TcpProtoKey {
    type Port = TcpPort;
    fn src_port(&self) -> &Self::Port {
        &self.src_port
    }
    fn dst_port(&self) -> &Self::Port {
        &self.dst_port
    }
}

impl PartialEq for TcpProtoKey {
    fn eq(&self, other: &Self) -> bool {
        self.symmetric_eq(other)
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialOrd, Ord)]
pub struct UdpProtoKey {
    pub src_port: UdpPort,
    pub dst_port: UdpPort,
}

impl TryFrom<(u16, u16)> for UdpProtoKey {
    type Error = UdpPortError;
    fn try_from(value: (u16, u16)) -> Result<Self, Self::Error> {
        Ok(Self {
            src_port: UdpPort::new_checked(value.0)?,
            dst_port: UdpPort::new_checked(value.1)?,
        })
    }
}
impl From<(UdpPort, UdpPort)> for UdpProtoKey {
    fn from(value: (UdpPort, UdpPort)) -> Self {
        Self {
            src_port: value.0,
            dst_port: value.1,
        }
    }
}

impl From<(NonZero<u16>, NonZero<u16>)> for UdpProtoKey {
    fn from(value: (NonZero<u16>, NonZero<u16>)) -> Self {
        Self {
            src_port: UdpPort::new(value.0),
            dst_port: UdpPort::new(value.1),
        }
    }
}

impl UdpProtoKey {
    #[must_use]
    pub fn reverse(&self) -> Self {
        Self {
            src_port: self.dst_port,
            dst_port: self.src_port,
        }
    }
}
impl SrcDstPort for UdpProtoKey {
    type Port = UdpPort;
    fn src_port(&self) -> &Self::Port {
        &self.src_port
    }
    fn dst_port(&self) -> &Self::Port {
        &self.dst_port
    }
}

impl PartialEq for UdpProtoKey {
    fn eq(&self, other: &Self) -> bool {
        self.symmetric_eq(other)
    }
}

type IcmpIdentifier = u16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum InnerIcmpProtoKey {
    QueryMsgData(IcmpIdentifier),
    Unsupported,
}

impl InnerIcmpProtoKey {
    fn new_icmp_v4(icmp: &TruncatedIcmp4) -> Self {
        if icmp.is_query_message()
            && let Some(id) = icmp.identifier()
        {
            InnerIcmpProtoKey::QueryMsgData(id)
        } else {
            InnerIcmpProtoKey::Unsupported
        }
    }

    fn new_icmp_v6(icmp: &TruncatedIcmp6) -> Self {
        if icmp.is_query_message()
            && let Some(id) = icmp.identifier()
        {
            InnerIcmpProtoKey::QueryMsgData(id)
        } else {
            InnerIcmpProtoKey::Unsupported
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum InnerIpProtoKey {
    Tcp(TcpProtoKey),
    Udp(UdpProtoKey),
    Icmp(InnerIcmpProtoKey),
}

impl InnerIpProtoKey {
    #[must_use]
    pub fn reverse(&self) -> Self {
        match self {
            InnerIpProtoKey::Tcp(tcp) => InnerIpProtoKey::Tcp(tcp.reverse()),
            InnerIpProtoKey::Udp(udp) => InnerIpProtoKey::Udp(udp.reverse()),
            InnerIpProtoKey::Icmp(_) => *self,
        }
    }
}

impl From<InnerIpProtoKey> for IpProtoKey {
    fn from(value: InnerIpProtoKey) -> Self {
        match value {
            InnerIpProtoKey::Tcp(tcp) => IpProtoKey::Tcp(tcp),
            InnerIpProtoKey::Udp(udp) => IpProtoKey::Udp(udp),
            InnerIpProtoKey::Icmp(icmp) => match icmp {
                InnerIcmpProtoKey::QueryMsgData(id) => {
                    IpProtoKey::Icmp(IcmpProtoKey::QueryMsgData(id))
                }
                InnerIcmpProtoKey::Unsupported => IpProtoKey::Icmp(IcmpProtoKey::Unsupported),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FlowAddrs {
    V4 {
        src: UnicastIpv4Addr,
        dst: UnicastIpv4Addr,
    },
    V6 {
        src: UnicastIpv6Addr,
        dst: UnicastIpv6Addr,
    },
}

impl FlowAddrs {
    /// # Errors
    ///
    /// Returns [`FlowKeyError::NotUnicast`] if the destination address is not unicast.
    pub fn from_net(net: &Net) -> Result<Self, FlowKeyError> {
        match net {
            Net::Ipv4(ip) => {
                let dst = ip.destination();
                Ok(FlowAddrs::V4 {
                    src: ip.source(),
                    dst: UnicastIpv4Addr::new(dst)
                        .map_err(|_| FlowKeyError::NotUnicast(IpAddr::V4(dst)))?,
                })
            }
            Net::Ipv6(ip) => {
                let dst = ip.destination();
                Ok(FlowAddrs::V6 {
                    src: ip.source(),
                    dst: UnicastIpv6Addr::new(dst)
                        .map_err(|_| FlowKeyError::NotUnicast(IpAddr::V6(dst)))?,
                })
            }
        }
    }

    #[must_use]
    pub fn new(src: UnicastIpAddr, dst: UnicastIpAddr) -> Option<Self> {
        match (src, dst) {
            (UnicastIpAddr::V4(src), UnicastIpAddr::V4(dst)) => Some(FlowAddrs::V4 { src, dst }),
            (UnicastIpAddr::V6(src), UnicastIpAddr::V6(dst)) => Some(FlowAddrs::V6 { src, dst }),
            _ => None,
        }
    }

    #[must_use]
    pub fn with_dst(self, dst: UnicastIpAddr) -> Option<Self> {
        Self::new(self.src_unicast(), dst)
    }

    #[must_use]
    pub fn reverse(self) -> Self {
        match self {
            FlowAddrs::V4 { src, dst } => FlowAddrs::V4 { src: dst, dst: src },
            FlowAddrs::V6 { src, dst } => FlowAddrs::V6 { src: dst, dst: src },
        }
    }

    #[must_use]
    pub fn src(&self) -> IpAddr {
        match self {
            FlowAddrs::V4 { src, .. } => IpAddr::V4(src.inner()),
            FlowAddrs::V6 { src, .. } => IpAddr::V6(src.inner()),
        }
    }

    #[must_use]
    pub fn src_unicast(&self) -> UnicastIpAddr {
        match self {
            FlowAddrs::V4 { src, .. } => UnicastIpAddr::V4(*src),
            FlowAddrs::V6 { src, .. } => UnicastIpAddr::V6(*src),
        }
    }

    #[must_use]
    pub fn dst(&self) -> IpAddr {
        match self {
            FlowAddrs::V4 { dst, .. } => IpAddr::V4(dst.inner()),
            FlowAddrs::V6 { dst, .. } => IpAddr::V6(dst.inner()),
        }
    }

    #[must_use]
    pub fn dst_unicast(&self) -> UnicastIpAddr {
        match self {
            FlowAddrs::V4 { dst, .. } => UnicastIpAddr::V4(*dst),
            FlowAddrs::V6 { dst, .. } => UnicastIpAddr::V6(*dst),
        }
    }

    #[must_use]
    pub fn is_ipv4(&self) -> bool {
        matches!(self, FlowAddrs::V4 { .. })
    }

    fn hash_src<H: Hasher>(&self, state: &mut H) {
        self.src().hash(state);
    }

    fn hash_dst<H: Hasher>(&self, state: &mut H) {
        self.dst().hash(state);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EmbeddedPacketData {
    addrs: FlowAddrs,
    proto_key_info: InnerIpProtoKey,
}

impl EmbeddedPacketData {
    pub fn try_from_packet<Buf: PacketBufferMut>(packet: &Packet<Buf>) -> Option<Self> {
        let headers = packet.embedded_headers()?;

        let addrs = FlowAddrs::from_net(headers.try_inner_ip()?).ok()?;

        let transport = headers.try_embedded_transport()?;
        let proto_key_info = match transport {
            EmbeddedTransport::Tcp(tcp) => InnerIpProtoKey::Tcp(TcpProtoKey {
                src_port: tcp.source(),
                dst_port: tcp.destination(),
            }),
            EmbeddedTransport::Udp(udp) => InnerIpProtoKey::Udp(UdpProtoKey {
                src_port: udp.source(),
                dst_port: udp.destination(),
            }),
            EmbeddedTransport::Icmp4(icmp) => {
                InnerIpProtoKey::Icmp(InnerIcmpProtoKey::new_icmp_v4(icmp))
            }
            EmbeddedTransport::Icmp6(icmp) => {
                InnerIpProtoKey::Icmp(InnerIcmpProtoKey::new_icmp_v6(icmp))
            }
        };
        Some(Self {
            addrs,
            proto_key_info,
        })
    }
    #[must_use]
    pub fn addrs(&self) -> FlowAddrs {
        self.addrs
    }
    #[must_use]
    pub fn src_ip(&self) -> IpAddr {
        self.addrs.src()
    }
    #[must_use]
    pub fn dst_ip(&self) -> IpAddr {
        self.addrs.dst()
    }
    #[must_use]
    pub fn proto_key_info(&self) -> &InnerIpProtoKey {
        &self.proto_key_info
    }
    #[must_use]
    pub fn reverse(&self) -> Self {
        Self {
            addrs: self.addrs.reverse(),
            proto_key_info: self.proto_key_info.reverse(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IcmpProtoKey {
    QueryMsgData(IcmpIdentifier),
    ErrorMsgData(Option<EmbeddedPacketData>),
    Unsupported,
}

impl IcmpProtoKey {
    fn new_icmp_v4<Buf: PacketBufferMut>(packet: &Packet<Buf>, icmp: &Icmp4) -> Self {
        match icmp.icmp_type() {
            Icmp4Type::EchoRequest(v) => IcmpProtoKey::QueryMsgData(v.id),
            Icmp4Type::EchoReply(v) => IcmpProtoKey::QueryMsgData(v.id),
            _ if icmp.is_error_message() => {
                IcmpProtoKey::ErrorMsgData(EmbeddedPacketData::try_from_packet(packet))
            }
            _ => IcmpProtoKey::Unsupported,
        }
    }

    fn new_icmp_v6<Buf: PacketBufferMut>(packet: &Packet<Buf>, icmp: &Icmp6) -> Self {
        match icmp.icmp_type() {
            Icmp6Type::EchoRequest(v) => IcmpProtoKey::QueryMsgData(v.id),
            Icmp6Type::EchoReply(v) => IcmpProtoKey::QueryMsgData(v.id),
            _ if icmp.is_error_message() => {
                IcmpProtoKey::ErrorMsgData(EmbeddedPacketData::try_from_packet(packet))
            }
            _ => IcmpProtoKey::Unsupported,
        }
    }

    #[must_use]
    pub fn reverse(&self) -> Self {
        match self {
            IcmpProtoKey::QueryMsgData(id) => IcmpProtoKey::QueryMsgData(*id),
            IcmpProtoKey::ErrorMsgData(inner) => {
                IcmpProtoKey::ErrorMsgData(inner.as_ref().map(EmbeddedPacketData::reverse))
            }
            IcmpProtoKey::Unsupported => IcmpProtoKey::Unsupported,
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, PartialOrd, Ord, thiserror::Error)]
pub enum IpProtoKeyError {
    #[error("Variant does not use ports (e.g. ICMP)")]
    NoPortsForType,
    #[error("Variant, or variant's value, does not use identifier (e.g. TCP, ICMP Error message)")]
    NoIdentifierForType,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, PartialOrd, Ord)]
pub enum IpProtoKey {
    Tcp(TcpProtoKey),
    Udp(UdpProtoKey),
    Icmp(IcmpProtoKey),
}

// This implementation is only valid for UDP and TCP
impl From<(NextHeader, NonZero<u16>, NonZero<u16>)> for IpProtoKey {
    fn from((proto, src_port, dst_port): (NextHeader, NonZero<u16>, NonZero<u16>)) -> Self {
        debug_assert!(
            proto == NextHeader::UDP || proto == NextHeader::TCP,
            "Only valid for UDP/TCP"
        );
        match proto {
            NextHeader::UDP => IpProtoKey::Udp(UdpProtoKey::from((src_port, dst_port))),
            NextHeader::TCP => IpProtoKey::Tcp(TcpProtoKey::from((src_port, dst_port))),
            _ => unreachable!(),
        }
    }
}

impl IpProtoKey {
    #[must_use]
    pub fn reverse(&self) -> Self {
        match self {
            IpProtoKey::Tcp(tcp) => IpProtoKey::Tcp(tcp.reverse()),
            IpProtoKey::Udp(udp) => IpProtoKey::Udp(udp.reverse()),
            IpProtoKey::Icmp(icmp) => IpProtoKey::Icmp(icmp.reverse()),
        }
    }

    /// Sets the source port of the flow key.
    ///
    /// # Errors
    ///
    /// Returns [`IpProtoKeyError::NoPortsForType`] if the [`IpProtoKey`] enum value does not have a
    /// source port.
    pub fn try_set_src_port(&mut self, port: NonZero<u16>) -> Result<(), IpProtoKeyError> {
        match self {
            IpProtoKey::Tcp(tcp) => tcp.src_port = TcpPort::new(port),
            IpProtoKey::Udp(udp) => udp.src_port = UdpPort::new(port),
            IpProtoKey::Icmp(_) => return Err(IpProtoKeyError::NoPortsForType),
        }
        Ok(())
    }

    /// Sets the destination port of the flow key.
    ///
    /// # Errors
    ///
    /// Returns [`IpProtoKeyError::NoPortsForType`] if the [`IpProtoKey`] enum value does not have a
    /// destination port.
    pub fn try_set_dst_port(&mut self, port: NonZero<u16>) -> Result<(), IpProtoKeyError> {
        match self {
            IpProtoKey::Tcp(tcp) => tcp.dst_port = TcpPort::new(port),
            IpProtoKey::Udp(udp) => udp.dst_port = UdpPort::new(port),
            IpProtoKey::Icmp(_) => return Err(IpProtoKeyError::NoPortsForType),
        }
        Ok(())
    }

    /// Sets the ICMP Query identifier of the flow key, if possible
    ///
    /// # Errors
    ///
    /// Returns [`IpProtoKeyError::NoIdentifierForType`] if the [`IpProtoKey`] enum value does not
    /// have an identifier.
    pub fn try_set_identifier(&mut self, identifier: u16) -> Result<(), IpProtoKeyError> {
        if let IpProtoKey::Icmp(IcmpProtoKey::QueryMsgData(_)) = self {
            *self = IpProtoKey::Icmp(IcmpProtoKey::QueryMsgData(identifier));
            return Ok(());
        }
        Err(IpProtoKeyError::NoIdentifierForType)
    }
}

impl HashSrc for IpProtoKey {
    fn hash_src<H: Hasher>(&self, state: &mut H) {
        match self {
            IpProtoKey::Tcp(tcp) => tcp.hash_src(state),
            IpProtoKey::Udp(udp) => udp.hash_src(state),
            IpProtoKey::Icmp(_) => (),
        }
    }
}

impl HashDst for IpProtoKey {
    fn hash_dst<H: Hasher>(&self, state: &mut H) {
        match self {
            IpProtoKey::Tcp(tcp) => tcp.hash_dst(state),
            IpProtoKey::Udp(udp) => udp.hash_dst(state),
            IpProtoKey::Icmp(_) => (),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Ord, PartialOrd)]
pub struct FlowKey {
    src_vpcd: Option<VpcDiscriminant>,
    addrs: FlowAddrs,
    proto_key_info: IpProtoKey,
}

impl FlowKey {
    /// Create a flow key.
    ///
    /// Flow keys are unidirectional: packets with src -> dst will match, but
    /// dst -> src will not.
    #[must_use]
    pub fn new(
        src_vpcd: Option<VpcDiscriminant>,
        addrs: FlowAddrs,
        proto_key_info: IpProtoKey,
    ) -> Self {
        Self {
            src_vpcd,
            addrs,
            proto_key_info,
        }
    }

    #[must_use]
    pub fn addrs(&self) -> FlowAddrs {
        self.addrs
    }

    #[must_use]
    pub fn src_vpcd(&self) -> Option<VpcDiscriminant> {
        self.src_vpcd
    }

    #[must_use]
    pub fn src_ip(&self) -> IpAddr {
        self.addrs.src()
    }

    #[must_use]
    pub fn dst_ip(&self) -> IpAddr {
        self.addrs.dst()
    }

    #[must_use]
    pub fn icmp_id(&self) -> Option<u16> {
        match &self.proto_key_info {
            IpProtoKey::Icmp(IcmpProtoKey::QueryMsgData(id)) => Some(*id),
            _ => None,
        }
    }

    #[must_use]
    pub fn src_port(&self) -> Option<NonZero<u16>> {
        match self.proto_key_info {
            IpProtoKey::Tcp(tcp) => Some(tcp.src_port.into()),
            IpProtoKey::Udp(udp) => Some(udp.src_port.into()),
            IpProtoKey::Icmp(_) => None,
        }
    }

    #[must_use]
    pub fn dst_port(&self) -> Option<NonZero<u16>> {
        match self.proto_key_info {
            IpProtoKey::Tcp(tcp) => Some(tcp.dst_port.into()),
            IpProtoKey::Udp(udp) => Some(udp.dst_port.into()),
            IpProtoKey::Icmp(_) => None,
        }
    }

    #[must_use]
    pub fn ports(&self) -> Option<(NonZero<u16>, NonZero<u16>)> {
        match self.proto_key_info {
            IpProtoKey::Tcp(tcp) => Some((tcp.src_port.into(), tcp.dst_port.into())),
            IpProtoKey::Udp(udp) => Some((udp.src_port.into(), udp.dst_port.into())),
            IpProtoKey::Icmp(_) => None,
        }
    }

    #[must_use]
    pub fn proto(&self) -> NextHeader {
        match self.proto_key_info {
            IpProtoKey::Tcp(_) => NextHeader::TCP,
            IpProtoKey::Udp(_) => NextHeader::UDP,
            IpProtoKey::Icmp(_) => {
                if self.addrs.is_ipv4() {
                    NextHeader::ICMP
                } else {
                    NextHeader::ICMP6
                }
            }
        }
    }

    #[must_use]
    pub fn with_dst_ip(mut self, address: UnicastIpAddr) -> Option<Self> {
        self.addrs = self.addrs.with_dst(address)?;
        Some(self)
    }

    pub fn set_ip_proto_key(&mut self, proto_key_info: IpProtoKey) {
        self.proto_key_info = proto_key_info;
    }

    #[must_use]
    pub fn proto_key_info(&self) -> &IpProtoKey {
        &self.proto_key_info
    }

    #[must_use]
    pub fn reverse(&self, src_vpcd: Option<VpcDiscriminant>) -> Self {
        Self {
            src_vpcd,
            addrs: self.addrs.reverse(),
            proto_key_info: self.proto_key_info.reverse(),
        }
    }
}

impl Hash for FlowKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.src_vpcd.hash(state);
        self.addrs.hash_src(state);
        self.proto_key_info.hash_src(state);
        self.addrs.hash_dst(state);
        self.proto_key_info.hash_dst(state);
    }
}

impl<Buf: PacketBufferMut> TryFrom<&Packet<Buf>> for FlowKey {
    type Error = FlowKeyError;
    fn try_from(packet: &Packet<Buf>) -> Result<Self, Self::Error> {
        // A non-first fragment carries no transport header. The parser may still read one from
        // the fragment's payload, and ports taken from there would match some unrelated flow.
        if packet.headers().is_non_first_fragment() {
            return Err(FlowKeyError::NoFlowKeyData);
        }
        let addrs = FlowAddrs::from_net(
            packet
                .headers()
                .try_ip()
                .ok_or(FlowKeyError::NoFlowKeyData)?,
        )?;

        let transport = packet
            .headers()
            .try_transport()
            .ok_or(FlowKeyError::NoFlowKeyData)?;
        let ip_proto_key = match transport {
            Transport::Tcp(tcp) => IpProtoKey::Tcp(TcpProtoKey {
                src_port: tcp.source(),
                dst_port: tcp.destination(),
            }),
            Transport::Udp(udp) => IpProtoKey::Udp(UdpProtoKey {
                src_port: udp.source(),
                dst_port: udp.destination(),
            }),
            Transport::Icmp4(icmp) => IpProtoKey::Icmp(IcmpProtoKey::new_icmp_v4(packet, icmp)),
            Transport::Icmp6(icmp) => IpProtoKey::Icmp(IcmpProtoKey::new_icmp_v6(packet, icmp)),
            #[allow(unreachable_patterns)]
            _ => return Err(FlowKeyError::NoFlowKeyData),
        };

        let src_vpcd = packet.meta().src_vpcd;
        Ok(FlowKey::new(src_vpcd, addrs, ip_proto_key))
    }
}

impl IcmpErrorPacket<'_> {
    /// Build a `FlowKey` for the inner packet embedded in `packet` if it is an ICMP error packet.
    /// This function does not set any `VpcDiscriminant` and will fail if:
    ///
    /// - the packet is not an ICMP error packet
    /// - the headers for the embedded packet are not accessible as a whole
    /// - the ip or transport header is not readable
    /// - if the embedded packet is ICMP but has no identifier (is not an Echo Request / Echo Reply)
    ///
    /// # Errors
    ///
    /// This function returns a `FlowKey` on success and `FlowKeyError` otherwise.
    pub fn embedded_flowkey(&self) -> Result<FlowKey, FlowKeyError> {
        let addrs = FlowAddrs::from_net(self.inner_net())?;

        // build the protocol key
        let proto_key = match self.inner_transport() {
            EmbeddedTransport::Tcp(tcp) => {
                IpProtoKey::Tcp(TcpProtoKey::from((tcp.source(), tcp.destination())))
            }
            EmbeddedTransport::Udp(udp) => {
                IpProtoKey::Udp(UdpProtoKey::from((udp.source(), udp.destination())))
            }
            EmbeddedTransport::Icmp4(icmp) if let Some(icmp_id) = icmp.identifier() => {
                IpProtoKey::Icmp(IcmpProtoKey::QueryMsgData(icmp_id))
            }
            EmbeddedTransport::Icmp6(icmp6) if let Some(icmp_id) = icmp6.identifier() => {
                IpProtoKey::Icmp(IcmpProtoKey::QueryMsgData(icmp_id))
            }
            EmbeddedTransport::Icmp4(_) | EmbeddedTransport::Icmp6(_) => {
                // we can only get an id if the packet is echo request / echo reply.
                // that's fine because ICMP errors should not be sent for ICMP errors.
                return Err(FlowKeyError::EmbeddedMissingIcmpId);
            }
        };
        Ok(FlowKey::new(None, addrs, proto_key))
    }
}

#[cfg(any(test, feature = "bolero"))]
mod contract {
    use super::{
        EmbeddedPacketData, FlowAddrs, FlowKey, IcmpProtoKey, InnerIcmpProtoKey, InnerIpProtoKey,
        IpProtoKey, TcpProtoKey, UdpProtoKey,
    };
    use bolero::{Driver, TypeGenerator};

    impl TypeGenerator for TcpProtoKey {
        fn generate<D: Driver>(driver: &mut D) -> Option<Self> {
            let src_port = driver.produce()?;
            let dst_port = driver.produce()?;
            Some(TcpProtoKey { src_port, dst_port })
        }
    }

    impl TypeGenerator for UdpProtoKey {
        fn generate<D: Driver>(driver: &mut D) -> Option<Self> {
            let src_port = driver.produce()?;
            let dst_port = driver.produce()?;
            Some(UdpProtoKey { src_port, dst_port })
        }
    }

    impl TypeGenerator for InnerIcmpProtoKey {
        fn generate<D: Driver>(driver: &mut D) -> Option<Self> {
            // More weight to QueryMsgData
            if driver.produce::<u8>()? % 8 == 0 {
                Some(InnerIcmpProtoKey::Unsupported)
            } else {
                let id = driver.produce()?;
                Some(InnerIcmpProtoKey::QueryMsgData(id))
            }
        }
    }

    impl TypeGenerator for InnerIpProtoKey {
        fn generate<D: Driver>(driver: &mut D) -> Option<Self> {
            match driver.produce::<u8>()? % 3 {
                0 => {
                    let tcp = TcpProtoKey::generate(driver)?;
                    Some(InnerIpProtoKey::Tcp(tcp))
                }
                1 => {
                    let udp = UdpProtoKey::generate(driver)?;
                    Some(InnerIpProtoKey::Udp(udp))
                }
                _ => {
                    let icmp = InnerIcmpProtoKey::generate(driver)?;
                    Some(InnerIpProtoKey::Icmp(icmp))
                }
            }
        }
    }

    impl TypeGenerator for FlowAddrs {
        fn generate<D: Driver>(driver: &mut D) -> Option<Self> {
            if driver.produce::<bool>()? {
                Some(FlowAddrs::V6 {
                    src: driver.produce()?,
                    dst: driver.produce()?,
                })
            } else {
                Some(FlowAddrs::V4 {
                    src: driver.produce()?,
                    dst: driver.produce()?,
                })
            }
        }
    }

    impl TypeGenerator for EmbeddedPacketData {
        fn generate<D: Driver>(driver: &mut D) -> Option<Self> {
            let addrs = FlowAddrs::generate(driver)?;
            let proto_key_info = InnerIpProtoKey::generate(driver)?;
            Some(EmbeddedPacketData {
                addrs,
                proto_key_info,
            })
        }
    }

    impl TypeGenerator for IcmpProtoKey {
        fn generate<D: Driver>(driver: &mut D) -> Option<Self> {
            let variant = driver.produce::<u8>()?;
            match variant % 3 {
                0 => {
                    let id = driver.produce()?;
                    Some(IcmpProtoKey::QueryMsgData(id))
                }
                1 => {
                    let variant = driver.produce::<u8>()?;
                    let inner = match variant % 2 {
                        0 => None,
                        _ => Some(EmbeddedPacketData::generate(driver)?),
                    };
                    Some(IcmpProtoKey::ErrorMsgData(inner))
                }
                _ => Some(IcmpProtoKey::Unsupported),
            }
        }
    }

    impl TypeGenerator for IpProtoKey {
        fn generate<D: Driver>(driver: &mut D) -> Option<Self> {
            // Pick a variant at random
            let variant = driver.produce::<u8>()?;
            match variant % 3 {
                0 => {
                    let tcp = TcpProtoKey::generate(driver)?;
                    Some(IpProtoKey::Tcp(tcp))
                }
                1 => {
                    let udp = UdpProtoKey::generate(driver)?;
                    Some(IpProtoKey::Udp(udp))
                }
                _ => {
                    let icmp = IcmpProtoKey::generate(driver)?;
                    Some(IpProtoKey::Icmp(icmp))
                }
            }
        }
    }

    impl TypeGenerator for FlowKey {
        fn generate<D: bolero::Driver>(driver: &mut D) -> Option<Self> {
            // sources are always VNIs: a load balancer is never one
            let src_vpcd = driver
                .produce::<crate::vxlan::Vni>()
                .map(crate::packet::VpcDiscriminant::from_vni);
            let addrs = FlowAddrs::generate(driver)?;
            let proto_key_info = super::IpProtoKey::generate(driver)?;
            Some(FlowKey::new(src_vpcd, addrs, proto_key_info))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffer::TestBuffer;
    use crate::headers::{EmbeddedTransport, TryInnerIpMut, TryIpv6};
    use crate::ipv4::addr::UnicastIpv4Addr;
    use crate::packet::contract::{CommonPacket, IcmpErrorMsg};
    use crate::packet::{Packet, VpcDiscriminant};
    use crate::vxlan::Vni;
    use ahash::AHasher;
    use bolero::{Driver, ValueGenerator};

    fn v4_addrs(src: &str, dst: &str) -> FlowAddrs {
        FlowAddrs::V4 {
            src: UnicastIpv4Addr::new(src.parse().unwrap()).unwrap(),
            dst: UnicastIpv4Addr::new(dst.parse().unwrap()).unwrap(),
        }
    }

    #[test]
    fn a_packet_to_a_multicast_destination_has_no_flow_key() {
        for (src, dst) in [("1.2.3.4", "224.0.0.5"), ("1.2.3.4", "255.255.255.255")] {
            let mut ip = crate::ipv4::Ipv4::default();
            ip.set_source(
                UnicastIpv4Addr::new(src.parse().unwrap_or_else(|_| unreachable!()))
                    .unwrap_or_else(|_| unreachable!()),
            );
            ip.set_destination(dst.parse().unwrap_or_else(|_| unreachable!()));
            let net = Net::Ipv4(ip);
            let err = FlowAddrs::from_net(&net)
                .expect_err("a non-unicast destination must not produce a flow key");
            assert!(
                matches!(err, FlowKeyError::NotUnicast(got) if got.to_string() == dst),
                "expected NotUnicast({dst}), got {err}"
            );
        }
    }

    #[test]
    fn test_flow_key_reverse() {
        let flow_key = FlowKey::new(
            Some(VpcDiscriminant::VNI(Vni::new_checked(1).unwrap())),
            v4_addrs("1.2.3.4", "4.5.6.7"),
            IpProtoKey::Tcp(TcpProtoKey {
                src_port: TcpPort::new_checked(1025).unwrap(),
                dst_port: TcpPort::new_checked(2048).unwrap(),
            }),
        );

        let reverse_flow_key = flow_key.reverse(None);
        assert_eq!(flow_key.src_ip(), reverse_flow_key.dst_ip());
        assert_eq!(flow_key.dst_ip(), reverse_flow_key.src_ip());
        assert_eq!(
            flow_key.proto_key_info,
            reverse_flow_key.proto_key_info.reverse()
        );
    }

    #[test]
    fn test_flow_key_uni_hash() {
        let flow_key = FlowKey::new(
            None,
            v4_addrs("1.2.3.4", "4.5.6.7"),
            IpProtoKey::Tcp(TcpProtoKey {
                src_port: TcpPort::new_checked(1025).unwrap(),
                dst_port: TcpPort::new_checked(2048).unwrap(),
            }),
        );

        let reverse_flow_key = flow_key.reverse(None);

        // Reverse should not be equal to the original
        assert_ne!(flow_key, reverse_flow_key);

        // Hash should be different
        let mut hash = AHasher::default();
        let mut reverse_hash = AHasher::default();
        flow_key.hash(&mut hash);
        reverse_flow_key.hash(&mut reverse_hash);
        assert_ne!(hash.finish(), reverse_hash.finish());
    }

    /// An Ethernet frame holding one fragment, at `offset` (in 8-octet units), of a datagram
    /// whose fragment body starts with what looks like a TCP header.
    fn fragment_frame(offset: u16, more: bool, v6: bool) -> Vec<u8> {
        use etherparse::{
            IpFragOffset, IpNumber, Ipv4Header, Ipv6FragmentHeader, Ipv6Header, TcpHeader,
        };
        let offset = IpFragOffset::try_new(offset).unwrap_or_else(|_| unreachable!());
        let tcp = TcpHeader::new(1234, 8001, 0, 0);
        let mut body = Vec::new();
        tcp.write(&mut body).unwrap_or_else(|_| unreachable!());
        let mut frame = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2];
        if v6 {
            frame.extend_from_slice(&[0x86, 0xdd]);
            let fragment = Ipv6FragmentHeader::new(IpNumber::TCP, offset, more, 1);
            let ip = Ipv6Header {
                #[allow(clippy::cast_possible_truncation)] // small test datagram
                payload_length: (fragment.header_len() + body.len()) as u16,
                next_header: IpNumber::IPV6_FRAGMENTATION_HEADER,
                hop_limit: 64,
                source: [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                destination: [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                ..Ipv6Header::default()
            };
            ip.write(&mut frame).unwrap_or_else(|_| unreachable!());
            frame.extend_from_slice(&fragment.to_bytes());
        } else {
            frame.extend_from_slice(&[0x08, 0x00]);
            #[allow(clippy::cast_possible_truncation)] // small test datagram
            let mut ip = Ipv4Header::new(
                body.len() as u16,
                64,
                IpNumber::TCP,
                [10, 0, 0, 1],
                [10, 0, 0, 2],
            )
            .unwrap_or_else(|_| unreachable!());
            ip.dont_fragment = false;
            ip.more_fragments = more;
            ip.fragment_offset = offset;
            ip.header_checksum = ip.calc_header_checksum();
            ip.write(&mut frame).unwrap_or_else(|_| unreachable!());
        }
        frame.extend_from_slice(&body);
        frame
    }

    #[test]
    fn a_non_first_fragment_has_no_flow_key() {
        bolero::check!()
            .with_type::<(u16, bool, bool)>()
            .for_each(|&(raw_offset, more, v6)| {
                // Compare a first (or atomic) fragment with a non-first one.
                for offset in [0, 1 + raw_offset % etherparse::IpFragOffset::MAX_U16] {
                    let frame = fragment_frame(offset, more, v6);
                    let packet = Packet::new(TestBuffer::from_raw_data(&frame))
                        .unwrap_or_else(|e| unreachable!("{e:?}"));
                    let key = FlowKey::try_from(&packet);
                    if offset == 0 {
                        assert!(key.is_ok(), "the first fragment carries its ports: {key:?}");
                    } else {
                        assert!(
                            matches!(key, Err(FlowKeyError::NoFlowKeyData)),
                            "offset {offset} keyed on its payload: {key:?}"
                        );
                    }
                }
            });
    }

    fn addrs_for<D: Driver>(v6: bool, driver: &mut D) -> Option<FlowAddrs> {
        if v6 {
            Some(FlowAddrs::V6 {
                src: driver.produce()?,
                dst: driver.produce()?,
            })
        } else {
            Some(FlowAddrs::V4 {
                src: driver.produce()?,
                dst: driver.produce()?,
            })
        }
    }

    /// Set the packet fields based on the flow key
    ///
    /// # Panics
    ///
    /// This function panics if the packet has a different transport protocol than the flow key.
    /// It also panics if the packet IP address family does not match the flow key.
    fn set_packet_fields(packet: &mut Packet<TestBuffer>, flow_key: &FlowKey) {
        packet
            .set_ip_source(flow_key.addrs().src_unicast())
            .unwrap();
        packet.set_ip_destination(flow_key.dst_ip()).unwrap();
        match flow_key.proto_key_info {
            IpProtoKey::Tcp(tcp) => {
                packet.set_tcp_source_port(tcp.src_port).unwrap();
                packet.set_tcp_destination_port(tcp.dst_port).unwrap();
            }
            IpProtoKey::Udp(udp) => {
                packet.set_udp_source_port(udp.src_port).unwrap();
                packet.set_udp_destination_port(udp.dst_port).unwrap();
            }
            IpProtoKey::Icmp(icmp) => match icmp {
                IcmpProtoKey::QueryMsgData(id) => {
                    packet.set_icmp_query_identifier(id).unwrap();
                }
                IcmpProtoKey::ErrorMsgData(Some(data)) => {
                    match data.proto_key_info() {
                        InnerIpProtoKey::Tcp(tcp) => {
                            packet
                                .set_icmp_error_message_data_with_ports(
                                    &data.src_ip(),
                                    &data.dst_ip(),
                                    (*tcp.src_port()).into(),
                                    (*tcp.dst_port()).into(),
                                )
                                .unwrap();
                        }
                        InnerIpProtoKey::Udp(udp) => {
                            packet
                                .set_icmp_error_message_data_with_ports(
                                    &data.src_ip(),
                                    &data.dst_ip(),
                                    (*udp.src_port()).into(),
                                    (*udp.dst_port()).into(),
                                )
                                .unwrap();
                        }
                        InnerIpProtoKey::Icmp(icmp) => match icmp {
                            InnerIcmpProtoKey::QueryMsgData(id) => {
                                packet
                                    .set_icmp_error_message_data_with_identifier(
                                        &data.src_ip(),
                                        &data.dst_ip(),
                                        *id,
                                    )
                                    .unwrap();
                            }
                            InnerIcmpProtoKey::Unsupported => {
                                // Still need to set inner IPs so extraction
                                // finds the addresses we expect.
                                let ip = packet.try_inner_ip_mut().unwrap();
                                ip.try_set_source(data.addrs().src_unicast()).unwrap();
                                ip.try_set_destination(data.dst_ip()).unwrap();
                            }
                        },
                    }
                }
                IcmpProtoKey::ErrorMsgData(None) | IcmpProtoKey::Unsupported => {}
            },
        }
        // The setters leave the transport checksum alone; a packet built here computes it.
        packet.update_checksums();
    }

    struct FlowKeyAndPacket;
    impl FlowKeyAndPacket {
        /// Build the expected [`EmbeddedPacketData`] by inspecting the
        /// packet's embedded transport and generating matching inner
        /// addresses and proto-key values.
        fn embedded_data_for<D: Driver>(
            packet: &Packet<TestBuffer>,
            v6: bool,
            driver: &mut D,
        ) -> Option<EmbeddedPacketData> {
            let headers = packet.embedded_headers()?;
            let transport = headers.try_embedded_transport()?;
            let proto_key_info = match transport {
                EmbeddedTransport::Tcp(_) => InnerIpProtoKey::Tcp(TcpProtoKey {
                    src_port: driver.produce()?,
                    dst_port: driver.produce()?,
                }),
                EmbeddedTransport::Udp(_) => InnerIpProtoKey::Udp(UdpProtoKey {
                    src_port: driver.produce()?,
                    dst_port: driver.produce()?,
                }),
                EmbeddedTransport::Icmp4(icmp) => {
                    // Must mirror InnerIcmpProtoKey::new_icmp_v4: check
                    // both is_query AND that the identifier is accessible
                    // (truncated headers might lack the id field).
                    if icmp.is_query_message() && icmp.identifier().is_some() {
                        InnerIpProtoKey::Icmp(InnerIcmpProtoKey::QueryMsgData(driver.produce()?))
                    } else {
                        InnerIpProtoKey::Icmp(InnerIcmpProtoKey::Unsupported)
                    }
                }
                EmbeddedTransport::Icmp6(icmp) => {
                    if icmp.is_query_message() && icmp.identifier().is_some() {
                        InnerIpProtoKey::Icmp(InnerIcmpProtoKey::QueryMsgData(driver.produce()?))
                    } else {
                        InnerIpProtoKey::Icmp(InnerIcmpProtoKey::Unsupported)
                    }
                }
            };
            let addrs = addrs_for(v6, driver)?;
            Some(EmbeddedPacketData {
                addrs,
                proto_key_info,
            })
        }
    }
    impl ValueGenerator for FlowKeyAndPacket {
        type Output = (Option<FlowKey>, Packet<TestBuffer>);
        fn generate<D: Driver>(&self, driver: &mut D) -> Option<Self::Output> {
            // Half the time, generate an ICMP error packet with embedded
            // headers so the ErrorMsgData(Some(..)) path is exercised.
            let use_icmp_error = driver.produce::<bool>()?;
            let packet = if use_icmp_error {
                IcmpErrorMsg.generate(driver)?
            } else {
                CommonPacket.generate(driver)?
            };
            let v6 = packet.headers().try_ipv6().is_some();
            let addrs = addrs_for(v6, driver)?;

            let src_vpcd = packet.meta().src_vpcd;

            // What a non-first fragment's transport header holds is payload: no key.
            if packet.headers().is_non_first_fragment() {
                return Some((None, packet));
            }

            let transport = packet.headers().try_transport()?;
            let proto = match transport {
                Transport::Tcp(_) => Some(IpProtoKey::Tcp(TcpProtoKey {
                    src_port: driver.produce()?,
                    dst_port: driver.produce()?,
                })),
                Transport::Udp(_) => Some(IpProtoKey::Udp(UdpProtoKey {
                    src_port: driver.produce()?,
                    dst_port: driver.produce()?,
                })),
                Transport::Icmp4(icmp) => match icmp.icmp_type() {
                    Icmp4Type::EchoRequest(_) | Icmp4Type::EchoReply(_) => Some(IpProtoKey::Icmp(
                        IcmpProtoKey::QueryMsgData(driver.produce()?),
                    )),
                    _ if icmp.is_error_message() => {
                        let embedded = Self::embedded_data_for(&packet, v6, driver);
                        Some(IpProtoKey::Icmp(IcmpProtoKey::ErrorMsgData(embedded)))
                    }
                    _ => Some(IpProtoKey::Icmp(IcmpProtoKey::Unsupported)),
                },
                Transport::Icmp6(icmp) => match icmp.icmp_type() {
                    Icmp6Type::EchoRequest(_) | Icmp6Type::EchoReply(_) => Some(IpProtoKey::Icmp(
                        IcmpProtoKey::QueryMsgData(driver.produce()?),
                    )),
                    _ if icmp.is_error_message() => {
                        let embedded = Self::embedded_data_for(&packet, v6, driver);
                        Some(IpProtoKey::Icmp(IcmpProtoKey::ErrorMsgData(embedded)))
                    }
                    _ => Some(IpProtoKey::Icmp(IcmpProtoKey::Unsupported)),
                },
            };
            if let Some(proto) = proto {
                let (flow_key, mut packet) = (FlowKey::new(src_vpcd, addrs, proto), packet);
                set_packet_fields(&mut packet, &flow_key);
                Some((Some(flow_key), packet))
            } else {
                Some((None, packet))
            }
        }
    }

    #[test]
    fn test_flow_key_data_from_packet() {
        bolero::check!()
            .with_generator(FlowKeyAndPacket)
            .for_each(|(flow_key, packet)| match flow_key {
                Some(_) => {
                    let gen_flow_key = FlowKey::try_from(packet).unwrap();
                    assert_eq!(
                        gen_flow_key,
                        flow_key.unwrap(),
                        "Flow key mismatch: {gen_flow_key:#?} != {:#?}",
                        flow_key.unwrap()
                    );
                }
                None => {
                    assert!(FlowKey::try_from(packet).is_err());
                }
            });
    }
}
