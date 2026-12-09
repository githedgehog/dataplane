// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The state a masqueraded flow carries.
//! Note: [`MasqueradeState`] was moved to `net` so that it could be kept inline with the flow.
//! Trait [`MasqueradeStateExt`] allows building and reading it.

use super::apalloc::Allocation;
use super::nf::MasqueradeError;
use crate::{NatEndpoint, NatPort, NatTranslationData};
use net::flows::nat_state::{FlowTimeout, Nat, NatAction};
use net::flows::nat_state::{MappingHold, MasqueradeState, Owned};
use net::ip::UnicastIpAddr;

/// What masquerade does with a [`MasqueradeState`].
pub(crate) trait MasqueradeStateExt: Sized {
    fn new_pair(
        alloc: Allocation,
        src_ip: UnicastIpAddr,
        src_port: NatPort,
        idle_timeout: FlowTimeout,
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
        idle_timeout: FlowTimeout,
    ) -> Result<(Self, Self), MasqueradeError> {
        let use_ip = UnicastIpAddr::try_from(alloc.ip())
            .map_err(|_| MasqueradeError::PoolAddressNotUnicast(alloc.ip()))?;

        let snat_nat = Nat::new(NatAction::SrcNat, use_ip, alloc.port(), idle_timeout);
        let dnat_nat = Nat::new(NatAction::DstNat, src_ip, src_port, idle_timeout);
        let snat = MasqueradeState::new(snat_nat, Some(holding(alloc)));
        let dnat = MasqueradeState::new(dnat_nat, None);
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
