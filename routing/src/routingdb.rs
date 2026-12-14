// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Routing database keeps most of the routing information in memory

use crate::config::RouterConfig;
use crate::evpn::{RmacStore, Vtep};
use crate::fib::fibtable::FibTableWriter;
use crate::interfaces::iftablerw::IfTableWriter;
use crate::interfaces::kernel::{OperStateSource, kernel_oper_states};
use crate::rib::vrftable::VrfTable;
use std::collections::HashMap;
use tracing::debug;

/// Routing database
pub(crate) struct RoutingDb {
    pub vrftable: VrfTable,
    pub rmac_store: RmacStore,
    pub vtep: Option<Vtep>,
    pub iftw: IfTableWriter,
    pub config: Option<RouterConfig>,
    /// Where the operational state of interfaces that no event has reported is read.
    pub oper_states: OperStateSource,
}

#[allow(clippy::new_without_default)]
impl RoutingDb {
    #[must_use]
    pub fn new(fibtable: FibTableWriter, iftw: IfTableWriter) -> Self {
        Self {
            vrftable: VrfTable::new(fibtable),
            rmac_store: RmacStore::new(),
            vtep: None,
            iftw,
            config: None,
            oper_states: if cfg!(test) {
                // The interfaces the unit tests of this crate configure are made up, and whether
                // the host happens to have one of the same name, up or down, must not change what
                // they see. Tests of the read itself, and of what the router does with it, say
                // what the kernel has.
                HashMap::new
            } else {
                kernel_oper_states
            },
        }
    }
    pub fn set_config(&mut self, config: RouterConfig) {
        debug!("Storing router config for gen {}", config.genid());
        self.config = Some(config);
    }
    #[must_use]
    pub fn have_config(&self) -> bool {
        match &self.config {
            Some(config) => config.genid() != 0,
            None => false,
        }
    }
    #[must_use]
    pub fn current_config(&self) -> Option<i64> {
        self.config.as_ref().map(RouterConfig::genid)
    }
}
