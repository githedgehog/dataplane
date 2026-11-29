// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The machine's processing units as placement sees them: per hardware thread (hwloc's PU), its
//! core, its last-level cache and its NUMA node; and which PUs are near a PCI device.
//!
//! A view of a [`Node`] scan, so it needs no hwloc itself, and tests can build one directly.

use crate::pci::address::PciAddress;
use crate::{Node, NodeAttributes};

/// A hardware thread (hwloc's PU), where it sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pu {
    /// The OS's index for it: what `sched_setaffinity` takes.
    pub os: usize,
    /// Its core: PUs with the same core are SMT siblings. A scan id, comparable only within one
    /// topology.
    pub core: u64,
    /// The last-level cache it shares (an L3 on most machines; a CCD's L3 on AMD), if the scan
    /// found any.
    pub llc: Option<u64>,
    /// Its NUMA node's OS index, if the scan found one.
    pub numa: Option<u32>,
}

/// The machine's PUs, by OS index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpuTopology {
    pub pus: Vec<Pu>,
}

/// A node type that is input/output rather than compute or memory.
fn is_io(node: &Node) -> bool {
    matches!(node.type_(), "Bridge" | "PCIDevice" | "OSDevice" | "Misc")
}

/// The NUMA node attached to `node` as a memory child, if it has one.
fn numa_child(node: &Node) -> Option<u32> {
    node.children()
        .iter()
        .find(|c| c.type_() == "NUMANode")
        .and_then(Node::os_index)
        .and_then(|i| u32::try_from(i).ok())
}

impl CpuTopology {
    /// The PUs in `scan`, sorted by OS index.
    #[must_use]
    pub fn of(scan: &Node) -> CpuTopology {
        /// `llc` is the level of the cache `at.llc` names: the first data cache met going down
        /// is the last level, as caches nest from the last inward.
        fn walk(node: &Node, mut at: Pu, mut llc: Option<u8>, out: &mut Vec<Pu>) {
            if let Some(numa) = numa_child(node) {
                at.numa = Some(numa);
            }
            match node.type_() {
                "Core" => at.core = *node.id().as_ref(),
                "PU" => {
                    if let Some(os) = node.os_index() {
                        // A PU with no core above it is its own core.
                        if at.core == u64::MAX {
                            at.core = *node.id().as_ref();
                        }
                        out.push(Pu { os, ..at });
                    }
                    return;
                }
                kind if llc.is_none() && kind.starts_with('L') && kind.ends_with("Cache") => {
                    // Instruction caches (`L1ICache`) don't parse, so are skipped.
                    if let Ok(level) = kind[1..kind.len() - "Cache".len()].parse::<u8>() {
                        llc = Some(level);
                        at.llc = Some(*node.id().as_ref());
                    }
                }
                _ => {}
            }
            for child in node.children() {
                if !is_io(child) && child.type_() != "NUMANode" {
                    walk(child, at, llc, out);
                }
            }
        }
        let mut pus = Vec::new();
        let start = Pu {
            os: 0,
            core: u64::MAX,
            llc: None,
            numa: None,
        };
        walk(scan, start, None, &mut pus);
        pus.sort_unstable();
        pus.dedup_by_key(|p| p.os);
        CpuTopology { pus }
    }

    /// The OS indices of the PUs near the PCI device at `address`: those under its nearest
    /// non-I/O ancestor (on a NUMA machine, that node's package or group). `None` if the scan has
    /// no such device.
    #[must_use]
    pub fn near(scan: &Node, address: PciAddress) -> Option<Vec<usize>> {
        fn find<'a>(node: &'a Node, address: PciAddress, path: &mut Vec<&'a Node>) -> bool {
            if let Some(NodeAttributes::Pci(dev)) = node.attributes()
                && dev.address() == address
            {
                return true;
            }
            path.push(node);
            for child in node.children() {
                if find(child, address, path) {
                    return true;
                }
            }
            path.pop();
            false
        }
        let mut path = Vec::new();
        if !find(scan, address, &mut path) {
            return None;
        }
        let ancestor = path.iter().rev().find(|n| !is_io(n))?;
        let mut near: Vec<usize> = CpuTopology::of(ancestor).pus.iter().map(|p| p.os).collect();
        near.sort_unstable();
        Some(near)
    }
}

#[cfg(test)]
mod tests {
    use super::{CpuTopology, Pu};
    use crate::Node;
    use id::Id;
    use std::collections::BTreeMap;

    fn node(id: u64, type_: &str, os: Option<usize>, children: Vec<Node>) -> Node {
        Node {
            id: Id::from(id),
            type_: type_.to_string(),
            subtype: None,
            os_index: os,
            name: None,
            properties: BTreeMap::new(),
            attributes: None,
            children,
        }
    }

    /// Two packages, each a NUMA node with an L3 over two SMT2 cores.
    fn machine() -> Node {
        let mut id = 100;
        let mut packages = Vec::new();
        for pkg in 0..2usize {
            let mut cores = Vec::new();
            for core in 0..2usize {
                let first = pkg * 2 + core;
                let pus = vec![
                    node(first as u64, "PU", Some(first), vec![]),
                    node(first as u64 + 50, "PU", Some(first + 4), vec![]),
                ];
                id += 1;
                let core = node(id, "Core", Some(first), pus);
                id += 1;
                cores.push(node(id, "L2Cache", None, vec![core]));
            }
            id += 1;
            let l3 = node(id, "L3Cache", None, cores);
            id += 1;
            let numa = node(id, "NUMANode", Some(pkg), vec![]);
            id += 1;
            packages.push(node(id, "Package", Some(pkg), vec![l3, numa]));
        }
        node(1, "Machine", None, packages)
    }

    #[test]
    fn pus_know_their_core_cache_and_node() {
        let t = CpuTopology::of(&machine());
        assert_eq!(t.pus.len(), 8);
        let by_os = |os: usize| -> Pu { *t.pus.iter().find(|p| p.os == os).unwrap() };
        // SMT siblings share a core, not with the next core.
        assert_eq!(by_os(0).core, by_os(4).core);
        assert_ne!(by_os(0).core, by_os(1).core);
        // The packages' L3s and nodes.
        assert_eq!(by_os(0).llc, by_os(1).llc);
        assert_ne!(by_os(0).llc, by_os(2).llc);
        assert_eq!(by_os(1).numa, Some(0));
        assert_eq!(by_os(7).numa, Some(1));
        assert!(t.pus.windows(2).all(|w| w[0].os < w[1].os));
    }
}
