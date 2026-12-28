// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

pub use crate::fib::fibobjects::FibGroup;
pub use crate::fib::fibtype::{Fib, FibReader, FibWriter};
pub use crate::rib::nexthop::{FwAction, NhopKey};
pub use crate::rib::vrf::RouteOrigin;

use std::collections::BTreeMap;

use lpm::prefix::Prefix;
use net::eth::mac::SourceMac;
use net::interface::{InterfaceIndex, InterfaceName};
use net::vxlan::Vni;

use crate::evpn::Vtep;

use crate::fib::fibtable::{FibTableReader, FibTableReaderFactory, FibTableWriter};
use crate::interfaces::iftablerw::{IfTableReader, IfTableReaderFactory, IfTableWriter};
use crate::interfaces::interface::{IfState, IfType, RouterInterfaceSpec};
use crate::rib::vrf::VrfId;

pub struct RouterTables {
    fib_table: FibTableWriter,
    fibs: BTreeMap<VrfId, FibWriter>,
    interfaces: IfTableWriter,
    fib_reader: FibTableReader,
    if_reader: IfTableReader,
}

impl Default for RouterTables {
    fn default() -> Self {
        Self::new()
    }
}

impl RouterTables {
    #[must_use]
    pub fn new() -> Self {
        let (fib_table, fib_reader) = FibTableWriter::new();
        let (interfaces, if_reader) = IfTableWriter::new();
        Self {
            fib_table,
            fibs: BTreeMap::new(),
            interfaces,
            fib_reader,
            if_reader,
        }
    }

    /// Add a vrf.
    /// # Panics
    ///    This method panics if a fib already exists for the given `vrfid`
    pub fn vrf(&mut self, vrfid: VrfId, vni: Option<Vni>) -> &mut Self {
        let (fib, _) = FibWriter::new(vrfid);
        self.fib_table
            .register_fib(vrfid, vni, fib.factory())
            .expect("fib should not be registered");
        self.fibs.insert(vrfid, fib);
        self
    }

    pub fn vtep(&mut self, vrfid: VrfId, vtep: Vtep) -> &mut Self {
        let fib = self.fib_mut(vrfid);
        fib.set_vtep(Some(vtep));
        fib.publish();
        self
    }

    pub fn nexthop(&mut self, vrfid: VrfId, key: &NhopKey, group: &FibGroup) -> &mut Self {
        self.fib_mut(vrfid).register_fibgroup(key, group, true);
        self
    }

    pub fn route(&mut self, vrfid: VrfId, prefix: Prefix, keys: Vec<NhopKey>) -> &mut Self {
        self.fib_mut(vrfid).add_fibroute(prefix, keys, true);
        self
    }

    pub fn route_via(
        &mut self,
        vrfid: VrfId,
        prefix: Prefix,
        key: NhopKey,
        group: &FibGroup,
    ) -> &mut Self {
        self.nexthop(vrfid, &key, group);
        self.route(vrfid, prefix, vec![key])
    }

    /// # Panics
    ///
    /// Panics if `ifindex` is already in use.
    pub fn interface(
        &mut self,
        ifindex: InterfaceIndex,
        name: InterfaceName,
        mac: SourceMac,
    ) -> &mut Self {
        let spec = RouterInterfaceSpec {
            ifindex,
            name,
            iftype: IfType::Ethernet,
            mac: Some(mac),
            admin_state: IfState::Up,
            oper_state: IfState::Up,
            mtu: None,
        };
        let update = self.interfaces.add_interface(spec);
        assert!(update.created, "interface index is already in use");
        self
    }

    pub fn interface_state(
        &mut self,
        ifindex: InterfaceIndex,
        admin: IfState,
        oper: IfState,
    ) -> &mut Self {
        if let Ok(mut spec) = self.interfaces.get_interface_spec(ifindex) {
            spec.admin_state = admin;
            spec.oper_state = oper;
            self.interfaces.add_interface(spec);
        }
        self
    }

    /// # Panics
    ///
    /// Panics if there is no fib for `vrfid`; call `vrf` before `attach`.
    pub fn attach(&mut self, ifindex: InterfaceIndex, vrfid: VrfId) -> &mut Self {
        assert!(
            self.fibs.contains_key(&vrfid),
            "no fib for vrf {vrfid}: call `vrf` before `attach`"
        );
        self.interfaces.attach_interface_to_fib(ifindex, vrfid);
        self
    }

    #[must_use]
    pub fn interfaces(&self) -> IfTableReader {
        self.if_reader.clone()
    }

    #[must_use]
    pub fn fibs(&self) -> FibTableReader {
        self.fib_reader.clone()
    }

    #[must_use]
    pub fn interface_factory(&self) -> IfTableReaderFactory {
        self.if_reader.factory()
    }

    #[must_use]
    pub fn fib_factory(&self) -> FibTableReaderFactory {
        self.fib_reader.factory()
    }

    fn fib_mut(&mut self, vrfid: VrfId) -> &mut FibWriter {
        self.fibs
            .get_mut(&vrfid)
            .unwrap_or_else(|| panic!("no fib for vrf {vrfid}: call `vrf` first"))
    }
}
