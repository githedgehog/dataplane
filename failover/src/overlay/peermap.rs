// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Index of the peerings in the data path

use net::packet::VpcDiscriminant;
use rapidhash::fast::RandomState;
use std::collections::HashMap;

/// The id of a peering in the data path.
/// N.B. given a packet, the peering id may not be known nor it may be
/// possible to determine it without flow state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeeringId(pub(crate) (VpcDiscriminant, VpcDiscriminant));
impl PeeringId {
    #[must_use]
    pub fn from_pair(a: VpcDiscriminant, b: VpcDiscriminant) -> Self {
        Self((a.min(b), a.max(b)))
    }
}

/// The index of the group of each peering, in the groups of the [`OverlayMap`](super::OverlayMap)
#[derive(Debug, Clone, Default)]
pub(crate) struct PeeringIdMap(HashMap<PeeringId, usize, RandomState>);

impl PeeringIdMap {
    /// The index of the group of `peering`, if it has one
    #[inline]
    pub(crate) fn lookup(&self, peering: PeeringId) -> Option<usize> {
        self.0.get(&peering).copied()
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&PeeringId, &usize)> {
        self.0.iter()
    }
}

impl FromIterator<(PeeringId, usize)> for PeeringIdMap {
    fn from_iter<I: IntoIterator<Item = (PeeringId, usize)>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}
