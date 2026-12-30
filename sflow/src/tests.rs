// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

#![allow(clippy::unwrap_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::*;

const HEADER: DatagramHeader = DatagramHeader {
    agent: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
    sub_agent_id: 0,
    sequence: 7,
    uptime_ms: 1000,
};

/// Build a sample like the ones the gateway sends.  It has an inner frame sampled at ingress and
/// both VNIs.
fn sample<'a>(header: &'a [u8], records: &'a mut Vec<FlowRecord<'a>>) -> FlowSample<'a> {
    records.extend([
        FlowRecord::SampledHeader(SampledHeader {
            protocol: HeaderProtocol::Ethernet,
            frame_length: 1504,
            stripped: 4,
            header,
        }),
        FlowRecord::VniIngress(3000),
        FlowRecord::VniEgress(3001),
    ]);
    FlowSample {
        sequence: 1,
        source: DataSource {
            kind: SourceType::IfIndex,
            index: 0x0100_0BB8,
        },
        sampling_rate: 1000,
        sample_pool: 1000,
        drops: 0,
        input: Interface::IfIndex(0x0100_0BB8),
        output: Interface::IfIndex(0x0100_0BB9),
        records,
    }
}

fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_be_bytes()).collect()
}

/// Check the bytes word by word against the XDR in the specifications.  We try sampled headers that
/// need 0 to 3 bytes of padding.
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# The format of the sFlow datagram is specified using the XDR standard
//# [32].
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# VERSION5 = 5
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# An sFlow implementor should use the standard structures
//# where possible, even if they can only be partially
//# populated.
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# An agent must not mix compact/expanded encodings.
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# Otherwise the expanded formats must
//# be used for all interfaces.
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# /* Format of a single expanded flow sample */
//# /* opaque = sample_data; enterprise = 0; format = 3 */
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# /* Raw Packet Header */
//# /* opaque = flow_data; enterprise = 0; format = 1 */
//= https://sflow.org/sflow_tunnels.txt#section-3
//= type=test
//# /* opaque_flow_data; enterprise = 0; format = 1029 */
//# struct extended_vni_egress {
//# unsigned int vni;
//# }
//= https://sflow.org/sflow_tunnels.txt#section-3
//= type=test
//# /* opaque_flow_data; enterprise = 0; format = 1030 */
//# struct extended_vni_ingress {
//# unsigned int vni;
//# }
#[test]
fn a_datagram_is_encoded_as_specified() {
    for length in 5..=8 {
        check_encoding(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22][..length]);
    }
}

/// Check the datagram for a sample with the 5 to 8 bytes in `header`, which we pad to 8
fn check_encoding(header: &[u8]) {
    let mut records = Vec::new();
    let mut datagram = Datagram::new(&HEADER, 1400);
    datagram.push(&sample(header, &mut records)).unwrap();
    let mut expected = words(&[
        5,           // version
        1,           // address type (IPv4)
        0x0A00_0001, // 10.0.0.1
        0,           // sub-agent ID
        7,           // sequence number
        1000,        // uptime
        1,           // one sample
        3,           // flow_sample_expanded (enterprise 0, format 3)
        0,           // sample length, which we fill in below
        1,           // sequence number
        0,           // source type (ifIndex)
        0x0100_0BB8, // source index
        1000,        // sampling rate
        1000,        // sample pool
        0,           // drops
        0,           // input format (ifIndex)
        0x0100_0BB8, // input
        0,           // output format (ifIndex)
        0x0100_0BB9, // output
        3,           // three records
        1,           // sampled_header (enterprise 0, format 1)
        4 * 4 + 8,   // record length is four words plus the header padded to eight
        1,           // protocol (Ethernet)
        1504,        // frame length
        4,           // stripped
        u32::try_from(header.len()).unwrap(),
    ]);
    expected.extend(header);
    expected.resize(expected.len().next_multiple_of(4), 0);
    expected.extend(words(&[
        1030, // extended_vni_ingress
        4,    // record length
        3000, // VNI
        1029, // extended_vni_egress
        4, 3001,
    ]));
    // The sample length is 11 words of fields up to and including the record count, plus the
    // sampled header record (2 words of format and length, 4 of fields, 2 of padded bytes), plus
    // two VNI records of 3 words each.
    let sample_length = (11 + 2 + 4 + 2 + 2 * 3) * 4;
    expected[8 * 4..9 * 4].copy_from_slice(&u32::to_be_bytes(sample_length));
    assert_eq!(datagram.bytes(), expected.as_slice());
    assert_eq!(expected.len(), 7 * 4 + 8 + sample_length as usize);
}

/// Check that an IPv4 agent address uses type 1 and 4 bytes, and an IPv6 one type 2 and 16 bytes.
/// Also check that we can set the sequence number and uptime before sending.
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# enum address_type {
//# UNKNOWN  = 0,
//# IP_V4    = 1,
//# IP_V6    = 2
//# }
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# Should be set as close to
//# datagram transmission time as possible.
#[test]
fn ipv6_agents_and_late_sequence_numbers() {
    let v4 = Datagram::new(&HEADER, 1400);
    assert_eq!(v4.bytes(), words(&[5, 1, 0x0A00_0001, 0, 7, 1000, 0]));

    let header = DatagramHeader {
        agent: IpAddr::V6(Ipv6Addr::LOCALHOST),
        ..HEADER
    };
    let mut datagram = Datagram::new(&header, 1400);
    datagram.set_sequence(42);
    datagram.set_uptime(2000);
    let mut expected = words(&[5, 2]);
    expected.extend(Ipv6Addr::LOCALHOST.octets());
    expected.extend(words(&[0, 42, 2000, 0]));
    assert_eq!(datagram.bytes(), expected.as_slice());
    assert!(datagram.is_empty());
}

/// Check that a full datagram refuses a sample and stays unchanged.  Also check that we report a
/// sample larger than any datagram as `TooLarge` so that the caller drops it instead of sending
/// empty datagrams forever.
#[test]
fn a_full_datagram_is_left_unchanged() {
    let header = [0u8; 128];
    let mut records = Vec::new();
    let sample = sample(&header, &mut records);
    let mut one = Datagram::new(&HEADER, 0);
    let empty = one.bytes().to_vec();
    assert_eq!(one.push(&sample), Err(PushError::TooLarge));
    assert_eq!(one.bytes(), empty.as_slice());

    let mut probe = Datagram::new(&HEADER, usize::MAX);
    probe.push(&sample).unwrap();
    let with_one = probe.bytes().len();
    let mut datagram = Datagram::new(&HEADER, with_one * 2 - empty.len());
    datagram.push(&sample).unwrap();
    datagram.push(&sample).unwrap();
    let full = datagram.bytes().to_vec();
    assert_eq!(datagram.push(&sample), Err(PushError::Full));
    assert_eq!(datagram.bytes(), full.as_slice());
    assert_eq!(datagram.samples(), 2);

    datagram.restart(&HEADER);
    assert_eq!(datagram.bytes(), empty.as_slice());
    assert!(datagram.is_empty());
}

/// Check that discard reasons and special interfaces use the codes from the specification
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# 0 if interface is not known.
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# - format = 0 single interface
//# value is ifIndex of the interface.
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# In the output field,
//# this value is used to indicate packets for which the
//# destination was the device itself
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# - format = 1 packet discarded
//# value is a reason code.
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# - format = 2 multiple destination interfaces
//# value is the number of interfaces. A value of 0
//# indicates an unknown number greater than 1.
#[test]
fn interfaces_have_their_formats() {
    let cases = [
        (Interface::Unknown, (0, 0)),
        (Interface::IfIndex(2), (0, 2)),
        (Interface::Internal, (0, 0x3FFF_FFFF)),
        (Interface::Discarded(DiscardReason::Acl), (1, 258)),
        (Interface::Discarded(DiscardReason::RateLimit), (1, 261)),
        (
            Interface::Discarded(DiscardReason::Unreachable(13)),
            (1, 13),
        ),
        (Interface::Multiple(7), (2, 7)),
    ];
    for (interface, expected) in cases {
        assert_eq!(interface.format_value(), expected, "{interface:?}");
    }
}

/// Check the code of every discard reason
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# 0 - 255 use ICMP Destination Unreachable codes
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# 256 = unknown
//# 257 = ttl exceeded
//# 258 = ACL
//# 259 = no buffer space
//# 260 = RED
//# 261 = traffic shaping/rate limiting
//# 262 = packet too big (for protocols that don't
//# support fragmentation)
#[test]
fn discard_reasons_have_their_codes() {
    let cases = [
        (DiscardReason::Unreachable(0), 0),
        (DiscardReason::Unreachable(255), 255),
        (DiscardReason::Unknown, 256),
        (DiscardReason::TtlExceeded, 257),
        (DiscardReason::Acl, 258),
        (DiscardReason::NoBufferSpace, 259),
        (DiscardReason::Red, 260),
        (DiscardReason::RateLimit, 261),
        (DiscardReason::TooBig, 262),
    ];
    for (reason, code) in cases {
        assert_eq!(reason.code(), code, "{reason:?}");
    }
}

/// Check the codes of the header protocols and the data source type
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# 0 = ifIndex
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# ETHERNET-ISO88023    = 1,
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# IPv4                 = 11,
//# IPv6                 = 12,
#[test]
fn protocols_and_sources_have_their_codes() {
    assert_eq!(HeaderProtocol::Ethernet.code(), 1);
    assert_eq!(HeaderProtocol::Ipv4.code(), 11);
    assert_eq!(HeaderProtocol::Ipv6.code(), 12);
    assert_eq!(SourceType::IfIndex.code(), 0);
}

/// Check that the enterprise goes above the 12 bits of the format.  Everything we write has
/// enterprise 0, so the other tests cannot tell.
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# - The most significant 20 bits correspond to the SMI Private Enterprise
//# Code of the entity responsible for the structure definition. A value
//# of zero is used to denote standard structures defined by sflow.org.
//= https://sflow.org/sflow_version_5.txt#section-5
//= type=test
//# - The least significant 12 bits are a structure format number assigned
//# by the enterprise
#[test]
fn a_data_format_holds_the_enterprise_and_the_format() {
    assert_eq!(data_format(STANDARD, 3), 3);
    assert_eq!(data_format(1, 0xFFF), 0x1FFF);
}

/// Check that `sflow-parser`, which shares no code with us, reads every field with the value we
/// encoded
#[test]
fn another_parser_reads_what_we_encode() {
    bolero::check!()
        .with_type::<(Vec<u8>, [u32; 9], bool)>()
        .for_each(|(header, fields, v6)| {
            let records = [
                FlowRecord::SampledHeader(SampledHeader {
                    protocol: HeaderProtocol::Ipv4,
                    frame_length: fields[0],
                    stripped: fields[1],
                    header,
                }),
                FlowRecord::VniEgress(fields[2]),
            ];
            let sample = FlowSample {
                sequence: fields[3],
                source: DataSource {
                    kind: SourceType::IfIndex,
                    index: fields[4],
                },
                sampling_rate: fields[5],
                sample_pool: fields[6],
                drops: fields[7],
                input: Interface::IfIndex(fields[8]),
                output: Interface::Discarded(DiscardReason::Red),
                records: &records,
            };
            let agent = if *v6 {
                IpAddr::V6(Ipv6Addr::from(u128::from(fields[0])))
            } else {
                IpAddr::V4(Ipv4Addr::from(fields[0]))
            };
            let mut datagram = Datagram::new(&DatagramHeader { agent, ..HEADER }, usize::MAX);
            datagram.push(&sample).unwrap();

            parsed_the_same(datagram.bytes(), agent, fields, header);
        });
}

/// Check that `sflow-parser` reads the sample in `bytes` with the values in `fields` and `header`
fn parsed_the_same(bytes: &[u8], agent: IpAddr, fields: &[u32; 9], header: &Vec<u8>) {
    let read = sflow_parser::parse_datagram(bytes).unwrap();
    let address = match read.agent_address {
        sflow_parser::models::Address::IPv4(a) => IpAddr::V4(a),
        sflow_parser::models::Address::IPv6(a) => IpAddr::V6(a),
        sflow_parser::models::Address::Unknown => panic!("no agent address"),
    };
    assert_eq!(
        (address, read.sequence_number, read.samples.len()),
        (agent, 7, 1)
    );
    let sflow_parser::SampleData::FlowSampleExpanded(one) = &read.samples[0].sample_data else {
        panic!("not an expanded flow sample: {:?}", read.samples[0]);
    };
    assert_eq!(
        (one.sequence_number, one.source_id.source_id_type),
        (fields[3], 0)
    );
    assert_eq!(
        (one.source_id.source_id_index, one.sampling_rate),
        (fields[4], fields[5])
    );
    assert_eq!(
        (
            one.sample_pool,
            one.drops,
            one.input.format,
            one.input.value
        ),
        (fields[6], fields[7], 0, fields[8])
    );
    assert_eq!((one.output.format, one.output.value), (1, 260));
    let [first, second] = &one.flow_records[..] else {
        panic!("not two records: {:?}", one.flow_records);
    };
    let sflow_parser::models::FlowData::SampledHeader(h) = &first.flow_data else {
        panic!("not a sampled header: {first:?}");
    };
    assert_eq!(
        (h.protocol as u32, h.frame_length, h.stripped, &h.header),
        (11, fields[0], fields[1], header)
    );
    let sflow_parser::models::FlowData::ExtendedVniEgress(vni) = &second.flow_data else {
        panic!("not a VNI egress record: {second:?}");
    };
    assert_eq!(vni.vni, fields[2]);
    assert!(sflow_parser::parse_datagram(&bytes[..bytes.len() - 1]).is_err());
}
