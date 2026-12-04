// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The state a masqueraded flow carries.
//! Note: [`MasqueradeState`] was moved to `net` so that it could be kept inline with the flow.
//! Trait [`MasqueradeStateExt`] allows building and reading it.

use super::apalloc::Allocation;
use super::nf::{Masquerade, MasqueradeError};
use crate::nat_flows::NatData;
use crate::{NatEndpoint, NatPort, NatTranslationData};
use net::flows::FlowInfoLocked;
use net::flows::nat_state::{MappingHold, MasqueradeState, NatFlowState, Owned};
use net::flows::nat_state::{Nat, NatAction};
use net::ip::UnicastIpAddr;
use std::time::Duration;

/// What masquerade does with a [`MasqueradeState`].
pub(crate) trait MasqueradeStateExt: Sized {
    fn new_pair(
        alloc: Allocation,
        src_ip: UnicastIpAddr,
        src_port: NatPort,
        idle_timeout: Duration,
    ) -> Result<(Self, Self), MasqueradeError>;
    fn allocation(&self) -> Option<&Allocation>;
    fn reverse_translation_data(&self) -> NatTranslationData;
    fn set_allocation(&mut self, allocation: Allocation);
    /// Push the outbound half's hold on its mapping out, for an outbound packet.
    fn refresh_mapping(&self);
}

fn holding(allocation: Allocation) -> MappingHold {
    MappingHold::new(allocation.deadline(), Owned::new(allocation))
}

impl MasqueradeStateExt for MasqueradeState {
    fn new_pair(
        alloc: Allocation,
        src_ip: UnicastIpAddr,
        src_port: NatPort,
        idle_timeout: Duration,
    ) -> Result<(Self, Self), MasqueradeError> {
        let use_ip = UnicastIpAddr::try_from(alloc.ip())
            .map_err(|_| MasqueradeError::PoolAddressNotUnicast(alloc.ip()))?;
        // Masquerade does not use the initial timeout yet: see Masquerade::refresh_masquerade_state.
        let nat = |action, use_ip, use_port| Nat {
            action,
            use_ip,
            use_port,
            init_timeout: Masquerade::MASQUERADE_ONEWAY_TIMEOUT,
            estab_timeout: idle_timeout,
        };
        let snat = Self {
            nat: nat(NatAction::SrcNat, use_ip, alloc.port()),
            mapping: Some(holding(alloc)),
        };
        let dnat = Self {
            nat: nat(NatAction::DstNat, src_ip, src_port),
            mapping: None,
        };
        Ok((snat, dnat))
    }

    fn allocation(&self) -> Option<&Allocation> {
        self.mapping.as_ref()?.owner::<Allocation>()
    }

    fn reverse_translation_data(&self) -> NatTranslationData {
        let endpoint = NatEndpoint::with_port(self.nat.use_ip.inner(), self.nat.use_port);
        NatTranslationData::reverse_of(self.nat.action, endpoint)
    }

    fn set_allocation(&mut self, allocation: Allocation) {
        self.mapping = Some(holding(allocation));
    }

    fn refresh_mapping(&self) {
        if let Some(hold) = &self.mapping {
            hold.refresh();
        }
    }
}

impl NatData for MasqueradeState {
    fn try_get(locked: &FlowInfoLocked) -> Option<&Self> {
        match &locked.nat {
            NatFlowState::Masquerade(state) => Some(state),
            _ => None,
        }
    }

    fn set(self, locked: &mut FlowInfoLocked) {
        locked.nat = NatFlowState::Masquerade(self);
    }
}
