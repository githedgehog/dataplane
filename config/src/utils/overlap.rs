// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

use crate::ConfigError;
use crate::external::overlay::vpcpeering::ValidatedExpose;
use lpm::prefix::{IpRangeWithPorts, Prefix, PrefixPortsSet, PrefixWithOptionalPorts};

pub fn check_private_prefixes_dont_overlap(
    expose_left: &ValidatedExpose,
    expose_right: &ValidatedExpose,
) -> Result<(), ConfigError> {
    if port_forwarding_with_distinct_l4_protocols(expose_left, expose_right) {
        return Ok(());
    }
    check_prefixes_dont_overlap(expose_left.ips(), expose_right.ips())
}

// Check for overlap for the lists of public prefixes.
// Depending on whether exposes require NAT, this can be:
// - expose_left.as_range / expose_right.as_range
// - expose_left.ips      / expose_right.as_range
// - expose_left.as_range / expose_right.ips
// - expose_left.ips      / expose_right.ips
pub fn check_public_prefixes_dont_overlap(
    expose_left: &ValidatedExpose,
    expose_right: &ValidatedExpose,
) -> Result<(), ConfigError> {
    if port_forwarding_with_distinct_l4_protocols(expose_left, expose_right) {
        return Ok(());
    }
    check_prefixes_dont_overlap(expose_left.public_ips(), expose_right.public_ips())
}

// If the two expose blocks have port forwarding set up, one for TCP and one for UDP, then there is
// no overlap.
fn port_forwarding_with_distinct_l4_protocols(
    expose_left: &ValidatedExpose,
    expose_right: &ValidatedExpose,
) -> bool {
    expose_left.has_port_forwarding()
        && expose_right.has_port_forwarding()
        && expose_left.nat_proto().is_some_and(|proto_left| {
            expose_right
                .nat_proto()
                .is_some_and(|proto_right| proto_left.intersection(&proto_right).is_none())
        })
}

// Validate that two sets of prefixes, with their exclusion prefixes applied, don't overlap
fn check_prefixes_dont_overlap(
    prefixes_left: &PrefixPortsSet,
    prefixes_right: &PrefixPortsSet,
) -> Result<(), ConfigError> {
    for prefix_left in prefixes_left {
        for prefix_right in prefixes_right {
            if prefix_left.overlaps(prefix_right) {
                return Err(ConfigError::OverlappingPrefixes(
                    *prefix_left,
                    *prefix_right,
                ));
            }
        }
    }
    Ok(())
}

fn merge_overlapping_prefixes(prefixes: &mut PrefixPortsSet) {
    let mut prefixes_to_merge = prefixes.iter().copied().collect::<Vec<_>>();
    let mut merged_prefixes = PrefixPortsSet::default();

    'next_prefix: while let Some(prefix_left) = prefixes_to_merge.pop() {
        for prefix_right in &prefixes_to_merge {
            if prefix_left.overlaps(prefix_right) {
                let fragments_left = prefix_left.subtract(prefix_right);
                prefixes_to_merge.extend(fragments_left);
                continue 'next_prefix;
            }
        }
        merged_prefixes.insert(prefix_left);
    }

    *prefixes = merged_prefixes;
}

fn merge_contiguous_prefixes(prefixes: &mut PrefixPortsSet) {
    let mut uses_ports = false;
    let mut did_merge = false;
    let mut merged_prefixes = PrefixPortsSet::default();

    // Sort the exclusion prefixes by length in ascending order (meaning a /16 comes before a /24).
    // Then start processing from the end of the vector, so we can merge smaller prefixes (bigger
    // mask lengths) together before trying to merge the results into larger ones.
    let mut sorted_prefixes = prefixes.iter().copied().collect::<Vec<_>>();
    sorted_prefixes.sort_by_key(|p| p.prefix().length());

    'next_prefix: while let Some(prefix_left) = sorted_prefixes.pop() {
        if prefix_left.ports().is_some() {
            uses_ports = true;
        }
        for (index_right, prefix_right) in sorted_prefixes.iter().enumerate() {
            if let Some(merged_prefix) = prefix_left.merge(prefix_right) {
                did_merge = true;
                sorted_prefixes.remove(index_right);
                // Get the new index based on the new prefix length, so we can re-insert it and
                // preserve the length order, to potentially merge this prefix again with one of the
                // same size later - including prefixes we'll only create later by merging together
                // other smaller prefixes.
                let new_index = sorted_prefixes
                    .iter()
                    .position(|p| p.prefix().length() > merged_prefix.prefix().length())
                    .unwrap_or(sorted_prefixes.len());
                sorted_prefixes.insert(new_index, merged_prefix);
                continue 'next_prefix;
            }
        }
        merged_prefixes.insert(prefix_left);
    }
    *prefixes = merged_prefixes;

    // If we merged any prefixes and we have prefixes with ports, then maybe we produced a set of
    // prefixes that could now be merged again. Recursively call the function until no more merges
    // are possible.
    //
    // If we don't use port ranges, then sorting the prefixes by length ensures that we merge
    // prefixes from longest to shortest (/32 together then /31 together, etc.), so we process new
    // "mergeable" pairs without needing another pass.
    if uses_ports && did_merge {
        merge_contiguous_prefixes(prefixes);
    }
}

// Normalize a set of prefixes that carry no port ranges.
//
// Two CIDR prefixes are either disjoint or nested, they never partially overlap. Once sorted by
// network address then by length, a prefix's covered prefixes come right after it, and two sibling
// halves of a parent prefix are adjacent. A single pass with a stack then drops covered prefixes
// and merges siblings, cascading to the parent levels as needed. This runs in O(n log n), where the
// generic version below is quadratic.
fn normalize_without_ports(prefix_set: &mut PrefixPortsSet) {
    let mut sorted: Vec<Prefix> = prefix_set
        .iter()
        .map(PrefixWithOptionalPorts::prefix)
        .collect();
    sorted.sort_unstable_by_key(|p| (p.network(), p.length()));

    let mut stack: Vec<Prefix> = Vec::with_capacity(sorted.len());
    for prefix in sorted {
        if stack.last().is_some_and(|top| top.covers(&prefix)) {
            continue;
        }
        let mut current = prefix;
        // Prefixes in the stack are disjoint and sorted, so only the top one can be a sibling
        while let Some(top) = stack.last()
            && top.length() == current.length()
            && let Some(parent) = top.merge(&current)
        {
            stack.pop();
            current = parent;
        }
        stack.push(current);
    }

    *prefix_set = stack
        .into_iter()
        .map(PrefixWithOptionalPorts::from)
        .collect();
}

pub fn normalize(prefix_set: &mut PrefixPortsSet) {
    if prefix_set.iter().all(|p| p.ports().is_none()) {
        normalize_without_ports(prefix_set);
        return;
    }
    merge_overlapping_prefixes(prefix_set);
    merge_contiguous_prefixes(prefix_set);
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm::prefix::{PortRange, PrefixWithOptionalPorts};

    #[test]
    fn test_merge_contiguous_prefixes_simple() {
        let mut prefixes = PrefixPortsSet::from([
            PrefixWithOptionalPorts::new("192.168.0.0/24".parse().unwrap(), None),
            PrefixWithOptionalPorts::new("192.168.1.0/24".parse().unwrap(), None),
        ]);
        merge_contiguous_prefixes(&mut prefixes);
        assert_eq!(prefixes.len(), 1, "{prefixes:?}");
        assert_eq!(
            prefixes.iter().next().unwrap(),
            &PrefixWithOptionalPorts::new("192.168.0.0/23".parse().unwrap(), None)
        );
    }

    #[test]
    fn test_merge_contiguous_prefixes_complex() {
        let mut prefixes = PrefixPortsSet::from([
            PrefixWithOptionalPorts::new("192.168.0.0/24".parse().unwrap(), None),
            PrefixWithOptionalPorts::new("192.168.2.0/23".parse().unwrap(), None),
            PrefixWithOptionalPorts::new("192.168.8.0/21".parse().unwrap(), None),
            PrefixWithOptionalPorts::new("192.168.5.0/24".parse().unwrap(), None),
            PrefixWithOptionalPorts::new("192.168.1.0/24".parse().unwrap(), None),
            PrefixWithOptionalPorts::new("192.168.6.0/24".parse().unwrap(), None),
            PrefixWithOptionalPorts::new("192.168.7.0/24".parse().unwrap(), None),
            PrefixWithOptionalPorts::new("192.168.4.0/24".parse().unwrap(), None),
        ]);
        merge_contiguous_prefixes(&mut prefixes);
        assert_eq!(prefixes.len(), 1, "{prefixes:?}");
        assert_eq!(
            prefixes.iter().next().unwrap(),
            &PrefixWithOptionalPorts::new("192.168.0.0/20".parse().unwrap(), None)
        );
    }

    #[test]
    fn test_merge_contiguous_port_ranges() {
        let mut prefixes = PrefixPortsSet::from([
            PrefixWithOptionalPorts::new(
                "192.168.0.0/24".parse().unwrap(),
                Some(PortRange::new(80, 80).unwrap()),
            ),
            PrefixWithOptionalPorts::new(
                "192.168.0.0/24".parse().unwrap(),
                Some(PortRange::new(81, 100).unwrap()),
            ),
            PrefixWithOptionalPorts::new(
                "192.168.0.0/24".parse().unwrap(),
                Some(PortRange::new(1, 79).unwrap()),
            ),
            PrefixWithOptionalPorts::new(
                "192.168.0.0/24".parse().unwrap(),
                Some(PortRange::new(101, 180).unwrap()),
            ),
        ]);
        merge_contiguous_prefixes(&mut prefixes);
        assert_eq!(prefixes.len(), 1, "{prefixes:?}");
        assert_eq!(
            prefixes.iter().next().unwrap(),
            &PrefixWithOptionalPorts::new(
                "192.168.0.0/24".parse().unwrap(),
                Some(PortRange::new(1, 180).unwrap())
            )
        );
    }

    #[test]
    fn test_merge_contiguous_prefixes_and_ports() {
        let mut prefixes = PrefixPortsSet::from([
            PrefixWithOptionalPorts::new(
                "192.168.0.0/24".parse().unwrap(),
                Some(PortRange::new(80, 100).unwrap()),
            ),
            PrefixWithOptionalPorts::new(
                "192.168.1.0/24".parse().unwrap(),
                Some(PortRange::new(80, 100).unwrap()),
            ), // merges with 192.168.0.0/24, 80-100 to do 192.168.0.0/23, 80-100
            PrefixWithOptionalPorts::new(
                "192.168.0.0/23".parse().unwrap(),
                Some(PortRange::new(101, 200).unwrap()),
            ), // merges with 192.168.0.0/23, 80-100 to do 192.168.0.0/23, 101-200
            PrefixWithOptionalPorts::new(
                "192.168.2.0/23".parse().unwrap(),
                Some(PortRange::new(80, 200).unwrap()),
            ), // merges with 192.168.0.0/23, 80-200 to do 192.168.0.0/22, 80-200
            PrefixWithOptionalPorts::new(
                "192.168.4.0/24".parse().unwrap(),
                Some(PortRange::new(80, 80).unwrap()),
            ),
            PrefixWithOptionalPorts::new(
                "192.168.4.0/24".parse().unwrap(),
                Some(PortRange::new(81, 110).unwrap()),
            ), // merges with 192.168.4.0/24, 80-80 to do 192.168.4.0/24, 80-110
            PrefixWithOptionalPorts::new(
                "192.168.5.0/24".parse().unwrap(),
                Some(PortRange::new(80, 110).unwrap()),
            ), // merges with 192.168.4.0/24, 80-110 to do 192.168.4.0/23, 80-110
            PrefixWithOptionalPorts::new(
                "192.168.4.0/23".parse().unwrap(),
                Some(PortRange::new(110, 200).unwrap()),
            ), // merges with 192.168.4.0/23, 80-110 to do 192.168.4.0/23, 80-200
            PrefixWithOptionalPorts::new(
                "192.168.6.0/23".parse().unwrap(),
                Some(PortRange::new(80, 200).unwrap()),
            ), // merges with 192.168.4.0/23, 80-200 to do 192.168.4.0/22, 80-200;
            // then merges with 192.168.0.0/22, 80-200 to do 192.168.0.0/21, 80-200
            PrefixWithOptionalPorts::new(
                "192.168.8.0/21".parse().unwrap(),
                Some(PortRange::new(80, 200).unwrap()),
            ), // merges with 192.168.0.0/21, 80-200 to do 192.168.0.0/20, 80-200
        ]);
        merge_contiguous_prefixes(&mut prefixes);
        assert_eq!(prefixes.len(), 1, "{prefixes:?}");
        assert_eq!(
            prefixes.iter().next().unwrap(),
            &PrefixWithOptionalPorts::new(
                "192.168.0.0/20".parse().unwrap(),
                Some(PortRange::new(80, 200).unwrap())
            )
        );
    }

    #[test]
    fn test_merge_contiguous_prefixes_full_mix() {
        let mut prefixes = PrefixPortsSet::from([
            // Same prefixes and ports as in test_merge_contiguous_prefixes_and_ports(), with a
            // different order, and the addition of more prefixes to cover all ports, plus more
            // prefixes without associated port ranges.
            PrefixWithOptionalPorts::new(
                "192.168.0.0/20".parse().unwrap(),
                Some(PortRange::new(0, 79).unwrap()),
            ),
            PrefixWithOptionalPorts::new(
                "192.168.0.0/24".parse().unwrap(),
                Some(PortRange::new(80, 100).unwrap()),
            ),
            PrefixWithOptionalPorts::new(
                "192.168.1.0/24".parse().unwrap(),
                Some(PortRange::new(80, 100).unwrap()),
            ),
            PrefixWithOptionalPorts::new("192.168.16.0/21".parse().unwrap(), None),
            PrefixWithOptionalPorts::new(
                "192.168.4.0/24".parse().unwrap(),
                Some(PortRange::new(80, 80).unwrap()),
            ),
            PrefixWithOptionalPorts::new(
                "192.168.0.0/23".parse().unwrap(),
                Some(PortRange::new(101, 200).unwrap()),
            ),
            PrefixWithOptionalPorts::new(
                "192.168.2.0/23".parse().unwrap(),
                Some(PortRange::new(80, 200).unwrap()),
            ),
            PrefixWithOptionalPorts::new(
                "192.168.4.0/24".parse().unwrap(),
                Some(PortRange::new(81, 110).unwrap()),
            ),
            PrefixWithOptionalPorts::new(
                "192.168.5.0/24".parse().unwrap(),
                Some(PortRange::new(80, 110).unwrap()),
            ),
            PrefixWithOptionalPorts::new(
                "192.168.6.0/23".parse().unwrap(),
                Some(PortRange::new(80, 200).unwrap()),
            ),
            PrefixWithOptionalPorts::new("192.168.24.0/21".parse().unwrap(), None),
            PrefixWithOptionalPorts::new(
                "192.168.8.0/21".parse().unwrap(),
                Some(PortRange::new(80, 200).unwrap()),
            ),
            PrefixWithOptionalPorts::new(
                "192.168.4.0/23".parse().unwrap(),
                Some(PortRange::new(110, 200).unwrap()),
            ),
            PrefixWithOptionalPorts::new(
                "192.168.0.0/20".parse().unwrap(),
                Some(PortRange::new(201, u16::MAX).unwrap()),
            ),
        ]);
        merge_contiguous_prefixes(&mut prefixes);
        assert_eq!(prefixes.len(), 1, "{prefixes:?}");
        assert_eq!(
            prefixes.iter().next().unwrap(),
            &PrefixWithOptionalPorts::new("192.168.0.0/19".parse().unwrap(), None)
        );
    }
}

#[cfg(test)]
mod bolero_tests {
    use super::*;
    use lpm::prefix::PortRange;
    use std::ops::Bound::{Excluded, Unbounded};

    // The first and last address of `prefix`, each with its first and last port.
    fn corners(prefix: &PrefixWithOptionalPorts) -> Vec<PrefixWithOptionalPorts> {
        let ports = prefix.ports().unwrap_or(PortRange::new_max_range());
        let length = if prefix.prefix().is_ipv4() {
            Prefix::MAX_LEN_IPV4
        } else {
            Prefix::MAX_LEN_IPV6
        };
        [prefix.prefix().network(), prefix.prefix().last_address()]
            .into_iter()
            .flat_map(|address| {
                let host = Prefix::try_from((address, length)).unwrap();
                [ports.start(), ports.end()]
                    .map(|port| PrefixWithOptionalPorts::new(host, Some(PortRange::single(port))))
            })
            .collect()
    }

    #[test]
    fn test_merge_overlapping_prefixes() {
        bolero::check!()
            .with_type()
            .for_each(|set: &PrefixPortsSet| {
                let mut set_clone = set.clone();
                merge_overlapping_prefixes(&mut set_clone);
                for prefix_left in &set_clone {
                    for prefix_right in set_clone.range((Excluded(prefix_left), Unbounded)) {
                        assert!(!prefix_left.overlaps(prefix_right));
                    }
                }
                // Merging neither drops nor adds addresses and ports.
                for corner in set.iter().flat_map(corners) {
                    assert!(set_clone.iter().any(|merged| merged.overlaps(&corner)));
                }
                for merged in &set_clone {
                    assert!(set.iter().any(|prefix| prefix.covers(merged)));
                }
            });
    }

    // Reference implementation for prefixes without ports: the generic, quadratic algorithm
    fn normalize_generic(set: &PrefixPortsSet) -> PrefixPortsSet {
        let mut set = set.clone();
        merge_overlapping_prefixes(&mut set);
        merge_contiguous_prefixes(&mut set);
        set
    }

    fn normalize_fast(set: &PrefixPortsSet) -> PrefixPortsSet {
        let mut set = set.clone();
        normalize_without_ports(&mut set);
        set
    }

    // Arbitrary prefixes rarely overlap or touch, so draw them from small IPv4 and IPv6 ranges,
    // where nested and sibling prefixes are frequent.
    #[test]
    fn test_normalize_without_ports_matches_generic_dense() {
        bolero::check!()
            .with_type::<Vec<(bool, u16, u8)>>()
            .for_each(|entries| {
                let set: PrefixPortsSet = entries
                    .iter()
                    .take(256)
                    .map(|&(is_v6, bits, len)| {
                        let len = len % 13;
                        let bits = u32::from(bits & 0x0fff) & !((1u32 << (12 - len)) - 1);
                        let prefix = if is_v6 {
                            let addr =
                                std::net::Ipv6Addr::from(0x2001_0db8_u128 << 96 | u128::from(bits));
                            Prefix::try_from((std::net::IpAddr::V6(addr), 116 + len)).unwrap()
                        } else {
                            let addr = std::net::Ipv4Addr::from(0x0a00_0000 | bits);
                            Prefix::try_from((std::net::IpAddr::V4(addr), 20 + len)).unwrap()
                        };
                        PrefixWithOptionalPorts::from(prefix)
                    })
                    .collect();
                assert_eq!(normalize_fast(&set), normalize_generic(&set));
            });
    }
}
