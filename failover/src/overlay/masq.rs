// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Index to determine the group (and leader) that a packet destined to some masquerade address and
//! port belongs to. This is meant to be used when the peering that a packet corresponds to cannot
//! be determined without flow state, as occurs with masqueraded traffic. It may be replaced by a
//! dpdk acl later.

use lpm::prefix::{PortRange, Prefix, PrefixPortsSet};
use lpm::trie::{IpPortPrefixTrie, ValueWithAssociatedRanges};
use net::packet::VpcDiscriminant;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::ops::RangeBounds;

/// The ports of the masquerade endpoints sharing a prefix, each with the index of its group in
/// [`OverlayMap::groups`](super::OverlayMap). `None` stands for all ports.
#[derive(Debug, Clone)]
pub(crate) struct MasqPorts(pub(crate) Vec<(Option<PortRange>, usize)>);

impl MasqPorts {
    fn group(&self, port: u16) -> Option<usize> {
        self.0
            .iter()
            .find(|(range, _)| range.is_none_or(|r| r.contains(&port)))
            .map(|(_, index)| *index)
    }
}

impl ValueWithAssociatedRanges for MasqPorts {
    fn covers_all_ports(&self) -> bool {
        self.0.iter().any(|(range, _)| range.is_none())
    }
    fn covers_port(&self, port: u16) -> bool {
        self.group(port).is_some()
    }
}

/// Masquerade addresses and ports, as seen from each VPC, to the index of the group that owns them.
/// Whether an address is a masquerade one depends on the VPC the traffic comes from. From a given
/// VPC, the config validation ensures that overlapping masquerade endpoints share a group.
#[derive(Clone, Default)]
pub(crate) struct MasqEndpoints(BTreeMap<VpcDiscriminant, IpPortPrefixTrie<MasqPorts>>);

impl MasqEndpoints {
    /// Add the `endpoints` of the group at `index`, as seen from `src`
    pub(crate) fn insert(
        &mut self,
        src: VpcDiscriminant,
        endpoints: &PrefixPortsSet,
        index: usize,
    ) {
        let trie = self.0.entry(src).or_default();
        for p in endpoints {
            let entry = (p.ports(), index);
            match trie.get_mut(p.prefix()) {
                Some(MasqPorts(ports)) => ports.push(entry),
                None => trie.insert(p.prefix(), MasqPorts(vec![entry])),
            }
        }
    }

    /// The index of the group that owns the given address and port (or icmp id), as seen from `src`
    pub(crate) fn lookup(&self, src: VpcDiscriminant, address: IpAddr, port: u16) -> Option<usize> {
        let (_, ports) = self.0.get(&src)?.lookup(&address, Some(port))?;
        ports.group(port)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (VpcDiscriminant, Prefix, &MasqPorts)> {
        self.0
            .iter()
            .flat_map(|(src, trie)| trie.iter().map(|(prefix, ports)| (*src, prefix, ports)))
    }
}
