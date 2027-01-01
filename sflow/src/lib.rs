// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

#![deny(
    unsafe_code,
    missing_docs,
    clippy::all,
    clippy::pedantic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

//! Encode sFlow version 5 datagrams of flow samples
//!
//! This crate only builds the bytes of a datagram.  It does not decide what to sample and it does
//! not send anything.  It covers what the gateway exports, which is expanded flow samples with
//! sampled header records and the VNI records from the tunnel structures.
//!
//! We always write expanded samples and never compact ones.  The specification does not allow
//! mixing the two, and it requires the expanded form once an `ifIndex` reaches 2^24.  The
//! gateway's logical interfaces for VPCs have indices that large.
//!
//! The formats come from two specifications.
//! - [sFlow version 5](https://sflow.org/sflow_version_5.txt) defines the datagram and its
//!   samples.
//! - [sFlow tunnel structures](https://sflow.org/sflow_tunnels.txt) defines the VNI records.
//!
//! Both use XDR ([RFC 4506](https://www.rfc-editor.org/rfc/rfc4506)).  XDR writes integers as
//! big-endian 32-bit words.  It writes variable-length opaque data as a 32-bit length followed by
//! the bytes, padded with zeros to a multiple of four.
//!
//! # Why we wrote our own encoder
//!
//! When we wrote this crate (December 2026) almost every sFlow crate on crates.io only parsed
//! datagrams for use in a collector.  This includes `sflow-parser`, `flowparser-sflow` and
//! `sflow`.  The one crate that also encodes sFlow version 5 is `rustflow_core` (0.26,
//! BSD-3-Clause).  It writes expanded flow samples and sampled header records, which is most of
//! what we need.  We did not use it for four reasons.
//! - It is young.  It had about a thousand downloads, a single maintainer and 26 releases of a
//!   0.x API, so we would be tying the gateway to an API that still moves.
//! - It always pulls in `bytes`, `jiff`, `num_enum`, `rustc-hash`, `socket2`, `strum` and
//!   `winnow`, which is about 12,000 lines of code for the one function we would call.
//! - It encodes a whole datagram from owned values.  Our exporter adds samples one at a time and
//!   needs [`Datagram::push`] to tell it when the next sample would go past the size limit.  With
//!   `rustflow_core` the exporter would have to compute the size of each sample itself.
//! - It has no type for the VNI records from the tunnel structures.  We would have to write their
//!   bytes ourselves through its generic record anyway.
//!
//! Its testing is good.  It checks its parser against captures whose expected values were written
//! by hand from each section of the specification, independently of the parser, and Wireshark
//! reads every capture as a cross-check.  Its encoder is tested by parsing those captures,
//! encoding the result and parsing it again, and by a fuzzer that does the same.  Its conformance
//! cases do not cover the tunnel structures.
//!
//! Our tests check what we write with `sflow-parser`, which shares no code with us.  Its CI
//! checks its types against the XDR definitions in the sFlow specifications, including the
//! tunnel structures.
//!
//! This encoder is small, so replacing it is cheap.  We should replace it if a well-maintained
//! crate appears that can write samples one at a time into a fixed-size datagram, or if
//! `rustflow_core` settles down and supports that and the VNI records.

use std::net::IpAddr;

#[cfg(test)]
mod tests;

/// The sFlow version this crate writes
pub const VERSION: u32 = 5;

/// The standard sFlow enterprise.  All the formats this crate writes belong to it.
const STANDARD: u32 = 0;
/// `flow_sample_expanded` (enterprise 0, format 3)
const FLOW_SAMPLE_EXPANDED: u32 = 3;
/// `sampled_header` (enterprise 0, format 1)
const SAMPLED_HEADER: u32 = 1;
/// `extended_vni_egress` (enterprise 0, format 1029)
const VNI_EGRESS: u32 = 1029;
/// `extended_vni_ingress` (enterprise 0, format 1030)
const VNI_INGRESS: u32 = 1030;

/// Pack a 20-bit enterprise and a 12-bit format into one `data_format` word
//= https://sflow.org/sflow_version_5.txt#section-5
//# - The most significant 20 bits correspond to the SMI Private Enterprise
//# Code of the entity responsible for the structure definition. A value
//# of zero is used to denote standard structures defined by sflow.org.
//= https://sflow.org/sflow_version_5.txt#section-5
//# - The least significant 12 bits are a structure format number assigned
//# by the enterprise
const fn data_format(enterprise: u32, format: u32) -> u32 {
    (enterprise << 12) | format
}

/// The address types for the agent address in a datagram's `address` union
const ADDRESS_IPV4: u32 = 1;
const ADDRESS_IPV6: u32 = 2;

/// The kind of a data source.  The gateway only uses interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceType {
    /// The source is an interface (`ifIndex`)
    IfIndex,
}

impl SourceType {
    //= https://sflow.org/sflow_version_5.txt#section-5
    //# 0 = ifIndex
    fn code(self) -> u32 {
        match self {
            SourceType::IfIndex => 0,
        }
    }
}

/// What we took a sample from.  Each data source has its own sequence numbers and sample pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DataSource {
    /// The kind of the data source
    pub kind: SourceType,
    /// The index of the data source within its kind (e.g., an `ifIndex`)
    pub index: u32,
}

/// The reason we discarded a packet.  We report it as an output interface of format 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscardReason {
    /// An ICMP destination unreachable code (0 to 255)
    Unreachable(u8),
    /// Unknown (256)
    Unknown,
    /// TTL exceeded (257)
    TtlExceeded,
    /// ACL (258)
    Acl,
    /// No buffer space (259)
    NoBufferSpace,
    /// RED (260)
    Red,
    /// Traffic shaping or rate limiting (261)
    RateLimit,
    /// Packet too big for a protocol that does not support fragmentation (262)
    TooBig,
}

impl DiscardReason {
    //= https://sflow.org/sflow_version_5.txt#section-5
    //# 0 - 255 use ICMP Destination Unreachable codes
    //= https://sflow.org/sflow_version_5.txt#section-5
    //# 256 = unknown
    //# 257 = ttl exceeded
    //# 258 = ACL
    //# 259 = no buffer space
    //# 260 = RED
    //# 261 = traffic shaping/rate limiting
    //# 262 = packet too big (for protocols that don't
    //# support fragmentation)
    /// Return the reason code
    #[must_use]
    pub fn code(self) -> u32 {
        match self {
            DiscardReason::Unreachable(code) => u32::from(code),
            DiscardReason::Unknown => 256,
            DiscardReason::TtlExceeded => 257,
            DiscardReason::Acl => 258,
            DiscardReason::NoBufferSpace => 259,
            DiscardReason::Red => 260,
            DiscardReason::RateLimit => 261,
            DiscardReason::TooBig => 262,
        }
    }
}

/// The input or output interface of a sample, encoded as an `interface_expanded`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interface {
    /// An unknown interface (format 0, value 0)
    Unknown,
    /// A single interface given by its `ifIndex` (format 0)
    IfIndex(u32),
    /// The device itself (format 0, value `0x3FFFFFFF`).  As an input this means the device sent
    /// the packet.  As an output it means the packet went to the device.
    Internal,
    /// We discarded the packet for the given reason (format 1)
    Discarded(DiscardReason),
    /// Several interfaces (format 2).  The value is the number of interfaces, or 0 if there is more
    /// than one and we don't know how many.
    Multiple(u32),
}

impl Interface {
    /// The `ifIndex` value for the device itself
    const INTERNAL: u32 = 0x3FFF_FFFF;

    //= https://sflow.org/sflow_version_5.txt#section-5
    //# 0 if interface is not known.
    //= https://sflow.org/sflow_version_5.txt#section-5
    //# - format = 0 single interface
    //# value is ifIndex of the interface.
    //= https://sflow.org/sflow_version_5.txt#section-5
    //# In the output field,
    //# this value is used to indicate packets for which the
    //# destination was the device itself
    //= https://sflow.org/sflow_version_5.txt#section-5
    //# - format = 1 packet discarded
    //# value is a reason code.
    //= https://sflow.org/sflow_version_5.txt#section-5
    //# - format = 2 multiple destination interfaces
    //# value is the number of interfaces. A value of 0
    //# indicates an unknown number greater than 1.
    fn format_value(self) -> (u32, u32) {
        match self {
            Interface::Unknown => (0, 0),
            Interface::IfIndex(index) => (0, index),
            Interface::Internal => (0, Self::INTERNAL),
            Interface::Discarded(reason) => (1, reason.code()),
            Interface::Multiple(count) => (2, count),
        }
    }
}

/// The protocol of the first header in a [`SampledHeader`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderProtocol {
    /// Ethernet (1)
    Ethernet,
    /// IPv4 (11)
    Ipv4,
    /// IPv6 (12)
    Ipv6,
}

impl HeaderProtocol {
    //= https://sflow.org/sflow_version_5.txt#section-5
    //# ETHERNET-ISO88023    = 1,
    //= https://sflow.org/sflow_version_5.txt#section-5
    //# IPv4                 = 11,
    //# IPv6                 = 12,
    fn code(self) -> u32 {
        match self {
            HeaderProtocol::Ethernet => 1,
            HeaderProtocol::Ipv4 => 11,
            HeaderProtocol::Ipv6 => 12,
        }
    }
}

/// The first bytes of a sampled packet (`sampled_header`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SampledHeader<'a> {
    /// The protocol of the first header in `header`
    pub protocol: HeaderProtocol,
    /// The length of the whole packet before sampling.  For Ethernet the specification counts the
    /// frame check sequence even if the hardware stripped it.
    pub frame_length: u32,
    /// The number of bytes removed from the packet before we copied `header` from it.  This count
    /// includes the frame check sequence, so it is at least 4 for Ethernet.
    pub stripped: u32,
    /// The first bytes of the packet
    pub header: &'a [u8],
}

/// A record in a flow sample
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowRecord<'a> {
    /// The first bytes of the packet
    SampledHeader(SampledHeader<'a>),
    /// The VNI of the tunnel the packet arrived on (`extended_vni_ingress`).  We need this record
    /// since the sampled header does not include the VNI.
    VniIngress(u32),
    /// The VNI of the tunnel the packet leaves on (`extended_vni_egress`).  We need this record
    /// since the sampled header does not include the VNI.
    VniEgress(u32),
}

/// One sampled packet, encoded as a `flow_sample_expanded`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowSample<'a> {
    /// The number of flow samples the data source has generated, including this one.  It restarts
    /// whenever `sample_pool` restarts.
    pub sequence: u32,
    /// The data source we took the sample from
    pub source: DataSource,
    /// On average we sample one packet out of every `sampling_rate` packets
    pub sampling_rate: u32,
    /// The number of packets we could have sampled since the data source started, whether we
    /// sampled them or not.
    pub sample_pool: u32,
    /// The number of samples we dropped for lack of resources since the data source started
    pub drops: u32,
    /// The interface the packet came in on
    pub input: Interface,
    /// The interface the packet went out, or the reason we discarded it
    pub output: Interface,
    /// The records that describe the packet
    pub records: &'a [FlowRecord<'a>],
}

/// The header of a datagram
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatagramHeader {
    /// The address of the agent that sends the datagram
    pub agent: IpAddr,
    /// The ID of the sub-agent.  Each sub-agent of an agent has its own sequence numbers.
    pub sub_agent_id: u32,
    /// The number of datagrams the sub-agent has sent, including this one
    pub sequence: u32,
    /// Milliseconds since the agent started.  This value wraps around.
    pub uptime_ms: u32,
}

/// The reason we could not add a sample to a datagram
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PushError {
    /// The datagram has no room for the sample.  The caller should send the datagram and add the
    /// sample to the next one.
    #[error("the datagram has no room for the sample")]
    Full,
    /// The sample does not fit even in an empty datagram
    #[error("the sample is larger than a datagram")]
    TooLarge,
    /// A datagram holds at most [`u32::MAX`] samples and a record holds at most [`u32::MAX`] bytes
    #[error("too many samples or records")]
    Overflow,
}

/// A datagram that we fill with samples up to a size limit
///
/// [`Datagram::restart`] reuses the buffer for the next datagram.  The caller can set the sequence
/// number and uptime when it sends the datagram.
#[derive(Debug, Clone)]
pub struct Datagram {
    bytes: Vec<u8>,
    limit: usize,
    /// The offset of the sample count, which we update as we add samples
    count_at: usize,
    samples: u32,
}

impl Datagram {
    /// Create an empty datagram with `header` that samples can grow up to `limit` bytes
    #[must_use]
    pub fn new(header: &DatagramHeader, limit: usize) -> Self {
        let mut datagram = Datagram {
            // A datagram fits in one IP packet, so we never reserve more than `u16::MAX` bytes
            bytes: Vec::with_capacity(limit.min(u16::MAX.into())),
            limit,
            count_at: 0,
            samples: 0,
        };
        datagram.restart(header);
        datagram
    }

    //= https://sflow.org/sflow_version_5.txt#section-5
    //# VERSION5 = 5
    //= https://sflow.org/sflow_version_5.txt#section-5
    //# enum address_type {
    //# UNKNOWN  = 0,
    //# IP_V4    = 1,
    //# IP_V6    = 2
    //# }
    /// Empty the datagram and give it `header`
    pub fn restart(&mut self, header: &DatagramHeader) {
        self.bytes.clear();
        self.samples = 0;
        put(&mut self.bytes, VERSION);
        match header.agent {
            IpAddr::V4(address) => {
                put(&mut self.bytes, ADDRESS_IPV4);
                self.bytes.extend_from_slice(&address.octets());
            }
            IpAddr::V6(address) => {
                put(&mut self.bytes, ADDRESS_IPV6);
                self.bytes.extend_from_slice(&address.octets());
            }
        }
        put(&mut self.bytes, header.sub_agent_id);
        put(&mut self.bytes, header.sequence);
        put(&mut self.bytes, header.uptime_ms);
        self.count_at = self.bytes.len();
        put(&mut self.bytes, 0);
    }

    /// Set the datagram's sequence number.  We only know it once we are about to send the
    /// datagram.
    pub fn set_sequence(&mut self, sequence: u32) {
        // The sequence number follows the version, the agent address, and the sub-agent ID
        let at = self.count_at - 8;
        self.bytes[at..at + 4].copy_from_slice(&sequence.to_be_bytes());
    }

    //= https://sflow.org/sflow_version_5.txt#section-5
    //# Should be set as close to
    //# datagram transmission time as possible.
    /// Set the datagram's uptime to the time we send it
    pub fn set_uptime(&mut self, uptime_ms: u32) {
        let at = self.count_at - 4;
        self.bytes[at..at + 4].copy_from_slice(&uptime_ms.to_be_bytes());
    }

    /// Add `sample` if there is room for it
    ///
    /// # Errors
    ///
    /// Returns an error if we cannot add the sample.  The datagram stays unchanged in that case.
    pub fn push(&mut self, sample: &FlowSample<'_>) -> Result<(), PushError> {
        let count = self.samples.checked_add(1).ok_or(PushError::Overflow)?;
        let start = self.bytes.len();
        let written = write_sample(&mut self.bytes, sample);
        let fits = self.bytes.len() <= self.limit;
        if written.is_err() || !fits {
            let alone = self.bytes.len() - start + self.count_at + 4;
            self.bytes.truncate(start);
            return Err(match written {
                Err(e) => e,
                Ok(()) if alone > self.limit => PushError::TooLarge,
                Ok(()) => PushError::Full,
            });
        }
        self.samples = count;
        self.bytes[self.count_at..self.count_at + 4].copy_from_slice(&count.to_be_bytes());
        Ok(())
    }

    /// Return the number of samples in the datagram
    #[must_use]
    pub fn samples(&self) -> u32 {
        self.samples
    }

    /// Return true if the datagram holds no samples
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples == 0
    }

    /// Return the bytes of the datagram, ready to send
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

fn put(bytes: &mut Vec<u8>, word: u32) {
    bytes.extend_from_slice(&word.to_be_bytes());
}

//= https://sflow.org/sflow_version_5.txt#section-5
//# An sFlow implementor should use the standard structures
//# where possible, even if they can only be partially
//# populated.
/// Write a record of type `format` as a `data_format` followed by an opaque that `body` fills in
fn put_record(
    bytes: &mut Vec<u8>,
    format: u32,
    body: impl FnOnce(&mut Vec<u8>) -> Result<(), PushError>,
) -> Result<(), PushError> {
    put(bytes, data_format(STANDARD, format));
    let length_at = bytes.len();
    put(bytes, 0);
    body(bytes)?;
    let length = u32::try_from(bytes.len() - length_at - 4).map_err(|_| PushError::Overflow)?;
    bytes[length_at..length_at + 4].copy_from_slice(&length.to_be_bytes());
    Ok(())
}

//= https://sflow.org/sflow_version_5.txt#section-5
//# The format of the sFlow datagram is specified using the XDR standard
//# [32].
/// Write variable-length opaque data as its length, its bytes, and zeros up to a multiple of four
fn put_opaque(bytes: &mut Vec<u8>, data: &[u8]) -> Result<(), PushError> {
    put(
        bytes,
        u32::try_from(data.len()).map_err(|_| PushError::Overflow)?,
    );
    bytes.extend_from_slice(data);
    bytes.resize(bytes.len() + (4 - data.len() % 4) % 4, 0);
    Ok(())
}

//= https://sflow.org/sflow_version_5.txt#section-5
//# An agent must not mix compact/expanded encodings.
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=exception
//= reason=The gateway uses large interface indices because its VPC interfaces start at 2^24
//# If an agent
//# will never use ifIndex numbers >= 2^24 then it must use compact
//# encodings for all interfaces.
//= https://sflow.org/sflow_version_5.txt#section-5
//# Otherwise the expanded formats must
//# be used for all interfaces.
//= https://sflow.org/sflow_version_5.txt#section-5
//# /* Format of a single expanded flow sample */
//# /* opaque = sample_data; enterprise = 0; format = 3 */
fn write_sample(bytes: &mut Vec<u8>, sample: &FlowSample<'_>) -> Result<(), PushError> {
    put_record(bytes, FLOW_SAMPLE_EXPANDED, |bytes| {
        put(bytes, sample.sequence);
        put(bytes, sample.source.kind.code());
        put(bytes, sample.source.index);
        put(bytes, sample.sampling_rate);
        put(bytes, sample.sample_pool);
        put(bytes, sample.drops);
        for interface in [sample.input, sample.output] {
            let (format, value) = interface.format_value();
            put(bytes, format);
            put(bytes, value);
        }
        put(
            bytes,
            u32::try_from(sample.records.len()).map_err(|_| PushError::Overflow)?,
        );
        for record in sample.records {
            write_record(bytes, record)?;
        }
        Ok(())
    })
}

//= https://sflow.org/sflow_version_5.txt#section-5
//# /* Raw Packet Header */
//# /* opaque = flow_data; enterprise = 0; format = 1 */
//= https://sflow.org/sflow_tunnels.txt#section-3
//# /* opaque_flow_data; enterprise = 0; format = 1029 */
//# struct extended_vni_egress {
//# unsigned int vni;
//# }
//= https://sflow.org/sflow_tunnels.txt#section-3
//# /* opaque_flow_data; enterprise = 0; format = 1030 */
//# struct extended_vni_ingress {
//# unsigned int vni;
//# }
fn write_record(bytes: &mut Vec<u8>, record: &FlowRecord<'_>) -> Result<(), PushError> {
    match record {
        FlowRecord::SampledHeader(header) => put_record(bytes, SAMPLED_HEADER, |bytes| {
            put(bytes, header.protocol.code());
            put(bytes, header.frame_length);
            put(bytes, header.stripped);
            put_opaque(bytes, header.header)
        }),
        FlowRecord::VniIngress(vni) => put_record(bytes, VNI_INGRESS, |bytes| {
            put(bytes, *vni);
            Ok(())
        }),
        FlowRecord::VniEgress(vni) => put_record(bytes, VNI_EGRESS, |bytes| {
            put(bytes, *vni);
            Ok(())
        }),
    }
}
