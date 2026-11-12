// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Router interface configuration

use crate::RouterError;
use crate::config::RouterConfig;
use crate::interfaces::iftable::IfTable;
use net::interface::InterfaceIndex;
use tracing::debug;

use crate::interfaces::iftablerw::IfTableWriter;
use crate::interfaces::interface::{AttachConfig, Attachment};
use crate::interfaces::interface::{Interface, RouterInterfaceConfig};
use crate::rib::VrfTable;
///////////////////////////////////////////////////////////////////////////////////////
/// Structure used to summarize a plan for reconfiguring [`Interface`]s. Interfaces are learnt
/// from the kernel: a plan configures or unconfigures them, but never adds or deletes them.
///////////////////////////////////////////////////////////////////////////////////////
pub(crate) struct ReconfigInterfacePlan {
    to_configure: Vec<(InterfaceIndex, RouterInterfaceConfig)>, /* interfaces to (re)configure */
    to_unconfigure: Vec<InterfaceIndex>,                        /* interfaces to unconfigure */
}

impl ReconfigInterfacePlan {
    ///////////////////////////////////////////////////////////////////////////////////
    /// Build a [`ReconfigInterfacePlan`] given a [`RouterConfig`] and an [`IfTable`]
    ///////////////////////////////////////////////////////////////////////////////////
    #[must_use]
    pub(crate) fn generate(config: &RouterConfig, iftable: &IfTable) -> Self {
        let mut to_configure = vec![];
        let mut to_unconfigure = vec![];

        for iface in iftable.values() {
            if let Some(cfg) = config.get_interface(&iface.name) {
                if iface.as_config() != *cfg {
                    to_configure.push((iface.ifindex, cfg.clone()));
                }
            } else if iface.description.is_some() || iface.attachment.is_some() {
                to_unconfigure.push(iface.ifindex);
            }
        }
        for cfg in config.interfaces() {
            if !iftable.values().any(|iface| iface.name == cfg.name) {
                debug!("Interface {} is not known yet", cfg.name);
            }
        }
        ReconfigInterfacePlan {
            to_configure,
            to_unconfigure,
        }
    }

    pub(crate) fn apply(
        &self,
        iftw: &mut IfTableWriter,
        vrftable: &VrfTable,
    ) -> Result<(), RouterError> {
        // remove configurations
        for ifindex in &self.to_unconfigure {
            iftw.unconfigure_interface(*ifindex)?;
        }
        // add configurations
        for (ifindex, ifconfig) in &self.to_configure {
            iftw.configure_interface(*ifindex, ifconfig, vrftable)?;
        }
        debug!("Successfully applied interface configurations");
        Ok(())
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
            name: self.name.clone(),
            description: self.description.clone(),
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
