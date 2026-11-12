// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Router interface configuration

use crate::RouterError;
use crate::config::RouterConfig;
use crate::interfaces::iftable::IfTable;
use net::interface::{InterfaceIndex, InterfaceName};
use tracing::{debug, warn};

use crate::interfaces::iftablerw::IfTableWriter;
use crate::interfaces::interface::{AttachConfig, Attachment, IfState};
use crate::interfaces::interface::{Interface, RouterInterfaceConfig};
use crate::interfaces::kernel::OperStateSource;
use crate::rib::VrfTable;
///////////////////////////////////////////////////////////////////////////////////////
/// Structure used to summarize a plan for reconfiguring [`Interface`]s
///////////////////////////////////////////////////////////////////////////////////////
pub(crate) struct ReconfigInterfacePlan {
    #[allow(unused)]
    to_keep: Vec<InterfaceIndex>, /* interfaces to keep as is */
    to_delete: Vec<InterfaceIndex>,        /* interfaces to delete */
    to_modify: Vec<RouterInterfaceConfig>, /* interfaces to change */
    to_add: Vec<RouterInterfaceConfig>,    /* interfaces to add */
}

impl ReconfigInterfacePlan {
    ///////////////////////////////////////////////////////////////////////////////////
    /// Build a [`ReconfigInterfacePlan`] given a [`RouterConfig`] and an [`IfTable`]
    ///////////////////////////////////////////////////////////////////////////////////
    #[must_use]
    pub(crate) fn generate(config: &RouterConfig, iftable: &IfTable) -> Self {
        let mut to_delete: Vec<InterfaceIndex> = vec![];
        let mut to_keep: Vec<InterfaceIndex> = vec![];
        let mut to_modify: Vec<RouterInterfaceConfig> = vec![];
        let mut to_add: Vec<RouterInterfaceConfig> = vec![];

        for iface in iftable.values() {
            let ifindex = iface.ifindex;
            if let Some(cfg) = config.get_interface(ifindex) {
                if iface.as_config() == *cfg {
                    to_keep.push(ifindex);
                } else {
                    to_modify.push(cfg.clone());
                }
            } else {
                to_delete.push(ifindex);
            }
        }
        for cfg in config.interfaces() {
            if !iftable.contains(cfg.ifindex) {
                to_add.push(cfg.clone());
            }
        }
        ReconfigInterfacePlan {
            to_keep,
            to_delete,
            to_modify,
            to_add,
        }
    }

    fn enforce_deletions(&self, iftw: &mut IfTableWriter) {
        for ifindex in &self.to_delete {
            let _ = iftw.del_interface(*ifindex);
        }
    }
    fn enforce_additions(
        &self,
        iftw: &mut IfTableWriter,
        vrftable: &VrfTable,
    ) -> Result<(), RouterError> {
        for ifconfig in &self.to_add {
            iftw.add_interface(ifconfig.clone())?;
            // attach
            match ifconfig.attach_cfg {
                Some(AttachConfig::Vrf(vrfid)) => {
                    iftw.attach_interface_to_vrf(ifconfig.ifindex, vrfid, vrftable)?;
                }
                Some(AttachConfig::BridgeDomain) => todo!(),
                _ => {}
            }
        }
        Ok(())
    }
    fn enforce_changes(
        &self,
        iftw: &mut IfTableWriter,
        vrftable: &VrfTable,
    ) -> Result<(), RouterError> {
        for ifconfig in &self.to_modify {
            debug!("Interface w/ ifindex {} requires changes", ifconfig.ifindex);
            iftw.mod_interface(ifconfig.clone())?;
            // attach / re-attach / detach
            match ifconfig.attach_cfg {
                None => {
                    let _ = iftw.detach_interface(ifconfig.ifindex);
                }
                Some(AttachConfig::Vrf(vrfid)) => {
                    iftw.attach_interface_to_vrf(ifconfig.ifindex, vrfid, vrftable)?;
                }
                Some(AttachConfig::BridgeDomain) => todo!(),
            }
        }
        Ok(())
    }

    pub(crate) fn apply(
        &self,
        iftw: &mut IfTableWriter,
        vrftable: &VrfTable,
    ) -> Result<(), RouterError> {
        self.enforce_deletions(iftw);
        self.enforce_changes(iftw, vrftable)?;
        self.enforce_additions(iftw, vrftable)?;
        debug!("Successfully applied interface configurations");
        Ok(())
    }
}

/// Give the interfaces whose operational state no event has reported the state the kernel has.
///
/// The router learns the operational state of an interface from interface events, and drops the
/// events of the interfaces it does not know yet, which are all of them at startup: management only
/// configures the router once the taps are dressed. Read on the router thread, as the config is
/// applied, so that every event dropped before reported a change this read sees, and every change
/// after it comes as an event the router handles after the config. A state an event reported is
/// never overridden.
pub(crate) fn seed_oper_states(iftw: &mut IfTableWriter, source: OperStateSource) {
    let unknown: Vec<(InterfaceIndex, InterfaceName)> = {
        let iftable = iftw.enter().unwrap_or_else(|| unreachable!());
        iftable
            .values()
            .filter(|iface| iface.oper_state == IfState::Unknown)
            .map(|iface| (iface.ifindex, iface.name.clone()))
            .collect()
    };
    if unknown.is_empty() {
        return;
    }
    let observed = source();
    for (ifindex, name) in unknown {
        let Some(state) = observed.get(&name) else {
            debug!("The kernel has no interface {name}: its operational state stays unknown");
            continue;
        };
        if let Err(e) = iftw.set_iface_oper_state(ifindex, *state) {
            warn!("Could not set the operational state of {name} to {state}: {e}");
        }
    }
}

impl Interface {
    ///////////////////////////////////////////////////////////////////////////////////////////
    /// Build the [`RouterInterfaceConfig`] object that would lead to having a certain [`Interface`]
    /// in its current state.
    ///////////////////////////////////////////////////////////////////////////////////////////
    #[must_use]
    pub(crate) fn as_config(&self) -> RouterInterfaceConfig {
        RouterInterfaceConfig {
            ifindex: self.ifindex,
            name: self.name.clone(),
            description: self.description.clone(),
            iftype: self.iftype.clone(),
            mac: self.mac,
            admin_state: self.admin_state,
            mtu: self.mtu,
            attach_cfg: self.attachment.as_ref().map(Attachment::as_config),
        }
    }
}

impl Attachment {
    #[must_use]
    pub(crate) fn as_config(&self) -> AttachConfig {
        match self {
            Attachment::Vrf(vrfid) => AttachConfig::Vrf(*vrfid),
            Attachment::BridgeDomain => AttachConfig::BridgeDomain,
        }
    }
}
