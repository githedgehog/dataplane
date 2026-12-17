// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Interfaces module

pub(crate) mod iftable;
pub(crate) mod iftablerw;
pub(crate) mod interface;

#[cfg(test)]
pub mod tests {

    use crate::RouterError;
    use crate::RouterVrfConfig;
    use crate::VrfId;
    use crate::fib::fibtable::FibTableWriter;
    use crate::interfaces::iftable::IfTable;
    use crate::interfaces::iftablerw::{IfTableReader, IfTableWriter};
    use crate::interfaces::interface::{
        AttachConfig, IfDataDot1q, IfState, IfType, RouterInterfaceConfig, RouterInterfaceSpec,
    };
    use crate::rib::VrfTable;
    use net::eth::mac::SourceMac;
    use net::interface::Mtu;
    use net::interface::address::IfAddr;
    use net::interface::{InterfaceIndex, InterfaceName};
    use net::vlan::Vid;
    use std::net::IpAddr;
    use std::str::FromStr;

    // build the spec of a sample interface
    pub(crate) fn build_test_spec(
        ifname: &str,
        ifindex: u32,
        iftype: IfType,
        mac: Option<&str>,
    ) -> RouterInterfaceSpec {
        RouterInterfaceSpec {
            ifindex: InterfaceIndex::try_new(ifindex).expect("bad ifindex"),
            name: InterfaceName::try_from(ifname).expect("Illegal ifname"),
            iftype,
            mac: mac.map(|mac| SourceMac::try_from(mac).expect("Bad mac")),
            admin_state: IfState::Up,
            oper_state: IfState::Unknown,
            mtu: None,
        }
    }

    // build the specs of sample interfaces to build a sample iftable
    pub(crate) fn build_interface_specs() -> Vec<RouterInterfaceSpec> {
        let dot1q = |vid| IfType::Dot1q(IfDataDot1q::new(Vid::new(vid).unwrap()));
        vec![
            build_test_spec("Loopback", 1, IfType::Loopback, None),
            build_test_spec("eth0", 2, IfType::Ethernet, Some("00:aa:00:00:00:01")),
            build_test_spec("eth1", 3, IfType::Ethernet, Some("00:bb:00:00:00:02")),
            build_test_spec("eth2", 4, IfType::Ethernet, Some("00:cc:00:00:00:03")),
            build_test_spec("eth1.100", 5, dot1q(100), Some("00:bb:00:00:00:02")),
            build_test_spec("eth1.200", 6, dot1q(200), Some("00:bb:00:00:00:02")),
        ]
    }

    // build a sample iftable from the given specs
    pub(crate) fn sample_iftable(specs: &[RouterInterfaceSpec]) -> IfTable {
        let mut iftable = IfTable::new();
        for spec in specs {
            iftable.add_interface(spec);
        }
        assert_eq!(iftable.len(), specs.len());
        iftable
    }

    // create a test interface table and display it
    pub fn build_test_iftable() -> IfTable {
        let iftable = sample_iftable(&build_interface_specs());
        println!("{iftable}");
        iftable
    }

    // Build a left-right iftable for the test iftable built above
    pub fn build_test_iftable_left_right() -> (IfTableWriter, IfTableReader) {
        let iftable = build_test_iftable();
        IfTableWriter::new_with_data(iftable)
    }

    #[test]
    fn test_iftable_basic() {
        const VRFID: VrfId = 123;
        const IF_NAME: &str = "ethernet";
        const IF_DESC: &str = "My interface";
        const IF_ADDRESS: &str = "10.0.1.1";
        const IF_MAC: &str = "00:aa:00:00:00:01";

        let mut iftable = IfTable::new();

        // learn interface
        let mut spec = build_test_spec(IF_NAME, 1, IfType::Ethernet, Some(IF_MAC));
        spec.mtu = Some(Mtu::MIN);
        let ifindex = spec.ifindex;
        iftable.add_interface(&spec);
        assert_eq!(iftable.len(), 1);

        // configure description
        iftable
            .set_description(ifindex, Some(IF_DESC.to_string()))
            .unwrap();
        assert!(
            !iftable
                .get_interface(ifindex)
                .unwrap()
                .is_attached_to_vrf(VRFID)
        );

        // attach to vrf
        iftable.attach_iface_to_vrf(ifindex, VRFID).unwrap();

        // update adm/oper state
        iftable.set_admin_state(ifindex, IfState::Down).unwrap();
        iftable.set_oper_state(ifindex, IfState::Up).unwrap();

        // Add same address twice
        let address = IpAddr::from_str(IF_ADDRESS).expect("Bad address");
        let ifaddr = IfAddr::new(address, 24).unwrap();
        iftable.add_ifaddr(ifindex, ifaddr).unwrap();
        iftable.add_ifaddr(ifindex, ifaddr).unwrap();

        // get interface from the table and check
        let interface = iftable.get_interface(ifindex).unwrap();
        assert_eq!(interface.ifindex, ifindex);
        assert_eq!(interface.name.to_string().as_str(), IF_NAME);
        assert_eq!(interface.admin_state, IfState::Down);
        assert_eq!(interface.oper_state, IfState::Up);
        assert_eq!(interface.description.as_deref(), Some(IF_DESC));
        assert!(interface.has_address(ifaddr.address()));
        assert_eq!(&interface.get_mac().unwrap().to_string(), IF_MAC);
        assert!(interface.is_attached_to_vrf(VRFID));
        assert_eq!(interface.vrf_attachment(), Some(VRFID));
        let _ = interface;

        // remove address
        iftable.del_ifaddr(ifindex, ifaddr).unwrap();
        let r = iftable.del_ifaddr(ifindex, ifaddr);
        assert!(r.is_err_and(|e| matches!(e, RouterError::NoSuchAddress(_))));

        // detach
        iftable.detach_from_vrf(ifindex).unwrap();

        // toggle states
        iftable.set_admin_state(ifindex, IfState::Up).unwrap();
        iftable.set_oper_state(ifindex, IfState::Down).unwrap();

        // check
        let interface = iftable.get_interface_mut(ifindex).unwrap();
        assert_eq!(interface.admin_state, IfState::Up);
        assert_eq!(interface.oper_state, IfState::Down);
        assert!(!interface.is_attached_to_vrf(VRFID));
        assert!(!interface.has_address(ifaddr.address()));

        // remove interface
        iftable.del_interface(ifindex).unwrap();
        assert!(iftable.get_interface(ifindex).is_none());
        let r = iftable.del_interface(ifindex);
        assert!(r.is_err_and(|e| matches!(e, RouterError::NoSuchInterface(_))));
        assert_eq!(iftable.len(), 0);
    }

    #[track_caller]
    fn compare(reference: &IfTable, reader: &IfTableReader) {
        let wrapped = reader.enter().unwrap();
        similar_asserts::assert_eq!(&*wrapped, reference);
    }

    #[test]
    /// Test that an iftable writer behaves like an iftable
    #[allow(clippy::too_many_lines)]
    fn test_iftable_writer() {
        const VRFID: VrfId = 123;
        const IF_NAME: &str = "ethernet-1";
        const IF_NAME_MOD: &str = "FastEthernet-1";
        const IF_DESC: &str = "My interface";
        const IF_ADDRESS: &str = "10.0.1.1";
        const IF_MAC: &str = "00:aa:00:00:00:01";
        const IF_MAC_MOD: &str = "00:bb:00:00:00:02";

        let vrfconfig = RouterVrfConfig::new(VRFID, "some vrf");
        let (fibtw, _fibtr) = FibTableWriter::new();
        let mut vrftable = VrfTable::new(fibtw);
        vrftable.add_vrf(&vrfconfig).unwrap();

        // iftables: iftable acts as reference
        let mut iftable = IfTable::new();
        let (mut iftw, iftr) = IfTableWriter::new();

        // one interface
        let mut spec = build_test_spec(IF_NAME, 1, IfType::Ethernet, Some(IF_MAC));
        spec.mtu = Some(Mtu::MIN);
        let ifindex = spec.ifindex;

        // test interface additions
        iftable.add_interface(&spec);
        assert!(iftw.add_interface(spec.clone()).created);
        compare(&iftable, &iftr);

        // test configuration: description and attachment to vrf
        let mut config = RouterInterfaceConfig::new(spec.name.clone());
        config.set_description(IF_DESC);
        config.set_attach_cfg(Some(AttachConfig::Vrf(VRFID)));
        iftable
            .set_description(ifindex, Some(IF_DESC.to_string()))
            .unwrap();
        iftable.attach_iface_to_vrf(ifindex, VRFID).unwrap();
        iftw.configure_interface(ifindex, &config, &vrftable)
            .unwrap();
        compare(&iftable, &iftr);
        assert_eq!(iftable.get_interface(ifindex).unwrap().as_config(), config);

        // test modify interface properties
        spec.mtu = Some(Mtu::MAX);
        spec.mac = Some(SourceMac::try_from(IF_MAC_MOD).unwrap());
        iftable.add_interface(&spec);
        assert!(!iftw.add_interface(spec.clone()).unchanged());
        compare(&iftable, &iftr);

        // test unconfiguration: the interface is kept
        iftable.set_description(ifindex, None).unwrap();
        iftable.detach_from_vrf(ifindex).unwrap();
        iftw.unconfigure_interface(ifindex).unwrap();
        compare(&iftable, &iftr);
        assert_eq!(
            iftable.get_interface(ifindex).unwrap().as_config(),
            RouterInterfaceConfig::new(spec.name.clone())
        );

        // re-attach to vrf
        iftable.attach_iface_to_vrf(ifindex, VRFID).unwrap();
        iftw.attach_interface_to_vrf(ifindex, VRFID, &vrftable)
            .unwrap();
        compare(&iftable, &iftr);

        // test add address
        let address = IpAddr::from_str(IF_ADDRESS).expect("Bad address");
        let ifaddr = IfAddr::new(address, 24).unwrap();
        iftable.add_ifaddr(ifindex, ifaddr).unwrap();
        iftw.add_ip_address(ifindex, ifaddr).unwrap();
        compare(&iftable, &iftr);

        // test add duplicate address: neither fail but don't add twice
        iftable.add_ifaddr(ifindex, ifaddr).unwrap();
        iftw.add_ip_address(ifindex, ifaddr).unwrap();
        compare(&iftable, &iftr);

        // test address removal
        iftable.del_ifaddr(ifindex, ifaddr).unwrap();
        iftw.del_ip_address(ifindex, ifaddr).unwrap();
        compare(&iftable, &iftr);

        // test removal non-existent address
        let r1 = iftable.del_ifaddr(ifindex, ifaddr);
        let r2 = iftw.del_ip_address(ifindex, ifaddr);
        assert!(r1.is_err());
        assert_eq!(r1, r2);
        compare(&iftable, &iftr);

        // test set admin state
        iftable.set_admin_state(ifindex, IfState::Down).unwrap();
        let mut spec = iftw.get_interface_spec(ifindex).unwrap();
        spec.admin_state = IfState::Down;
        iftw.add_interface(spec);
        compare(&iftable, &iftr);

        // test set mtu
        let mtu = Mtu::try_from(1685).expect("Bad mtu");
        iftable.set_mtu(ifindex, mtu).unwrap();
        let mut spec = iftw.get_interface_spec(ifindex).unwrap();
        spec.mtu = Some(mtu);
        iftw.add_interface(spec);
        compare(&iftable, &iftr);

        // test set oper state
        iftable.set_oper_state(ifindex, IfState::Up).unwrap();
        let mut spec = iftw.get_interface_spec(ifindex).unwrap();
        spec.oper_state = IfState::Up;
        iftw.add_interface(spec);
        compare(&iftable, &iftr);

        // test detach from vrf
        iftable.detach_from_vrf(ifindex).unwrap();
        iftw.detach_interface(ifindex).unwrap();
        compare(&iftable, &iftr);

        // test update of interface name
        let new_name = InterfaceName::try_from(IF_NAME_MOD).expect("Illegal ifname");
        let mut spec = iftable.get_interface(ifindex).unwrap().as_spec();
        spec.name.clone_from(&new_name);
        iftable.add_interface(&spec);
        let mut spec = iftw.get_interface_spec(ifindex).unwrap();
        spec.name = new_name;
        iftw.add_interface(spec);
        compare(&iftable, &iftr);

        // test that updating a non-existing interface creates it, and updating it again does not
        let spec = RouterInterfaceSpec {
            ifindex: InterfaceIndex::try_new(4096).unwrap(),
            name: InterfaceName::try_from("created").unwrap(),
            iftype: IfType::Loopback,
            mac: None,
            admin_state: IfState::Up,
            oper_state: IfState::Up,
            mtu: None,
        };
        iftable.add_interface(&spec);
        assert!(iftw.add_interface(spec.clone()).created);
        compare(&iftable, &iftr);
        let update = iftw.add_interface(spec.clone());
        assert!(!update.created && update.unchanged());
        assert_eq!(iftable.get_interface(spec.ifindex).unwrap().as_spec(), spec);
        iftable.del_interface(spec.ifindex).unwrap();
        iftw.del_interface(spec.ifindex).unwrap();
        compare(&iftable, &iftr);

        // test detach non-existing interface
        let non_existent_index = InterfaceIndex::try_new(8192).unwrap();
        assert!(iftable.get_interface(non_existent_index).is_none());
        let r1 = iftable.detach_from_vrf(non_existent_index);
        let r2 = iftw.detach_interface(non_existent_index);
        assert!(r1.is_err());
        assert_eq!(r1, r2);
        compare(&iftable, &iftr);

        // test interface removal
        iftable.del_interface(ifindex).unwrap();
        iftw.del_interface(ifindex).unwrap();
        compare(&iftable, &iftr);

        // test interface removal reject
        let r1 = iftable.del_interface(ifindex);
        let r2 = iftw.del_interface(ifindex);
        assert_eq!(r1, r2);
        compare(&iftable, &iftr);

        // test configuration of non existent interface
        let r1 = iftable.set_description(ifindex, None);
        let r2 = iftw.configure_interface(ifindex, &config, &vrftable);
        assert_eq!(r1, r2);
        compare(&iftable, &iftr);
    }

    #[test]
    /// Test that recovery of interface config from interface itself
    fn test_interface_config_from_interface() {
        let mut iftable = sample_iftable(&build_interface_specs());
        let ifindexes: Vec<InterfaceIndex> = iftable.values().map(|iface| iface.ifindex).collect();
        for ifindex in ifindexes {
            let name = iftable.get_interface(ifindex).unwrap().name.clone();
            let mut config = RouterInterfaceConfig::new(name);
            assert_eq!(iftable.get_interface(ifindex).unwrap().as_config(), config);

            config.set_description(&format!("interface with index {ifindex}"));
            iftable
                .set_description(ifindex, config.description.clone())
                .unwrap();
            iftable.attach_iface_to_vrf(ifindex, 1).unwrap();
            config.set_attach_cfg(Some(AttachConfig::Vrf(1)));
            assert_eq!(iftable.get_interface(ifindex).unwrap().as_config(), config);
        }
    }
}

#[cfg(test)]
/// Test interface processing of `EthEvent`s. These tests do not require netlink
/// and check if we correctly set the state of interfaces from `EthEvent`s
mod event_processing {
    use super::tests::build_test_iftable_left_right;
    use crate::fib::fibtable::FibTableWriter;
    use crate::interfaces::iftablerw::IfTableWriter;
    use crate::interfaces::interface::IfState;
    use crate::interfaces::interface::{IfType, Interface};
    use crate::router::ctl::handle_ifevent;
    use crate::routingdb::RoutingDb;
    use interface_manager::monitor::{EthEvent, EthEventOp};
    use net::eth::mac::{Mac, SourceMac};
    use net::interface::InterfaceIndex;
    use tracing_test::traced_test;

    // generate the event the kernel would send for the given interface
    fn gen_event(iface: &Interface) -> EthEvent {
        let ifup = match iface.admin_state {
            IfState::Up => true,
            IfState::Down | IfState::Unknown => false,
        };
        let ifrunning = match iface.oper_state {
            IfState::Up => true,
            IfState::Down | IfState::Unknown => false,
        };
        let iflowerup = true;
        EthEvent::new(
            iface.ifindex,
            iface.name.clone(),
            ifup,
            iflowerup,
            ifrunning,
        )
        .set_mac(iface.mac)
        .set_mtu(iface.mtu)
        .set_loopback(iface.iftype == IfType::Loopback)
    }

    // the interfaces of the table that events are reported for
    fn evented_interfaces(iftw: &IfTableWriter) -> Vec<Interface> {
        iftw.enter()
            .unwrap()
            .values()
            .filter(|iface| matches!(iface.iftype, IfType::Ethernet | IfType::Loopback))
            .cloned()
            .collect()
    }

    // build a routing db, without config, with the given interface table writer
    pub(crate) fn test_db(iftw: IfTableWriter) -> RoutingDb {
        let (fibtw, _fibtr) = FibTableWriter::new();
        RoutingDb::new(fibtw, iftw)
    }

    // get interface (clone) from iftable reader
    pub(crate) fn get_interface(iftw: &IfTableWriter, ifindex: InterfaceIndex) -> Interface {
        iftw.enter()
            .unwrap()
            .get_interface(ifindex)
            .expect("Not found")
            .clone()
    }

    #[track_caller]
    pub(crate) fn compare_interface(reference: &Interface, updated: &Interface) {
        similar_asserts::assert_eq!(reference, updated);
    }

    fn toggle(state: IfState) -> IfState {
        match state {
            IfState::Up => IfState::Down,
            IfState::Down => IfState::Up,
            IfState::Unknown => unreachable!(),
        }
    }
    fn toggle_adm(iface: &mut Interface) {
        iface.set_admin_state(toggle(iface.admin_state));
    }
    fn toggle_oper(iface: &mut Interface) {
        iface.set_oper_state(toggle(iface.oper_state));
    }

    // Initialize oper state of all interfaces to match their admin state
    fn init_oper_state(iftw: &mut IfTableWriter) {
        let iftable = unsafe { iftw.raw_write_handle().as_mut() };
        iftable
            .values_mut()
            .for_each(|iface| iface.set_oper_state(iface.admin_state));
        iftw.publish();
        println!("Updated oper state of all interfaces");
    }

    #[test]
    fn test_interface_event_process() {
        let (mut iftw, _) = build_test_iftable_left_right();
        init_oper_state(&mut iftw);
        let mut db = test_db(iftw);

        let initial: Vec<Interface> = db.iftw.enter().unwrap().values().cloned().collect();
        let mut reference = evented_interfaces(&db.iftw);

        for iface in &mut reference {
            // toggle admin state, generate event and check
            toggle_adm(iface);
            let event = gen_event(iface);
            handle_ifevent(&event, &mut db);
            let updated = get_interface(&db.iftw, iface.ifindex);
            compare_interface(iface, &updated);

            // toggle admin state BACK
            toggle_adm(iface);
            let event = gen_event(iface);
            handle_ifevent(&event, &mut db);
            let updated = get_interface(&db.iftw, iface.ifindex);
            compare_interface(iface, &updated);

            // toggle oper state, generate event and check
            toggle_oper(iface);
            let event = gen_event(iface);
            handle_ifevent(&event, &mut db);
            let updated = get_interface(&db.iftw, iface.ifindex);
            compare_interface(iface, &updated);

            // toggle admin state BACK
            toggle_oper(iface);
            let event = gen_event(iface);
            handle_ifevent(&event, &mut db);
            let updated = get_interface(&db.iftw, iface.ifindex);
            compare_interface(iface, &updated);
        }

        // all interfaces should remain as they were
        let last: Vec<Interface> = db.iftw.enter().unwrap().values().cloned().collect();
        similar_asserts::assert_eq!(initial, last);
    }

    fn change_mac(mac: SourceMac) -> SourceMac {
        let mut raw = *mac.inner().as_mut();
        raw[5] = 15 - raw[5];
        raw[0] = 0x02;
        let reversed = Mac::from(raw);
        SourceMac::try_from(reversed).unwrap()
    }

    // change the mac of an interface if it has one
    // returns false if the interface has no mac (nothing changed)
    fn change_interface_mac(iface: &mut Interface) -> bool {
        let Some(mac) = iface.get_mac() else {
            return false;
        };
        let changed = change_mac(mac);
        iface.set_mac(changed);
        true
    }

    #[test]
    #[traced_test]
    fn test_interface_change_mac_event() {
        let (mut iftw, _) = build_test_iftable_left_right();
        init_oper_state(&mut iftw);
        let mut db = test_db(iftw);

        // we include interfaces without a mac in reference
        let mut reference = evented_interfaces(&db.iftw);

        for iface in &mut reference {
            // change mac of reference interface
            if change_interface_mac(iface) {
                // mac changed, generate event
                let event = gen_event(iface).set_mac(iface.get_mac());
                handle_ifevent(&event, &mut db);
            } else {
                // reference iface has no mac. Generate event that includes one,
                // along with an admin state change
                let admin_state = match iface.admin_state {
                    IfState::Up => IfState::Down,
                    IfState::Down | IfState::Unknown => IfState::Up,
                };
                iface.set_admin_state(admin_state);
                let nobodys = Mac::try_from("02:01:02:02:04:05").unwrap();
                let nobodys = SourceMac::try_from(nobodys).unwrap();
                iface.set_mac(nobodys);
                let event = gen_event(iface);

                // the whole event is applied, mac included
                handle_ifevent(&event, &mut db);
            }
            // retrieve interface and compare to reference (already updated)
            let updated = get_interface(&db.iftw, iface.ifindex);
            compare_interface(iface, &updated);
        }
    }

    #[test]
    fn test_interface_delete_event() {
        let (iftw, _) = build_test_iftable_left_right();
        let mut db = test_db(iftw);
        let initial: Vec<Interface> = db.iftw.enter().unwrap().values().cloned().collect();

        let deleted = evented_interfaces(&db.iftw);
        for iface in &deleted {
            let event = gen_event(iface).set_op(EthEventOp::Del);
            handle_ifevent(&event, &mut db);
            assert!(!db.iftw.enter().unwrap().contains(iface.ifindex));

            // deleting again does nothing
            handle_ifevent(&event, &mut db);
        }

        // only the deleted interfaces are gone
        let remaining: Vec<Interface> = db.iftw.enter().unwrap().values().cloned().collect();
        let expected: Vec<Interface> = initial
            .into_iter()
            .filter(|iface| !deleted.contains(iface))
            .collect();
        similar_asserts::assert_eq!(expected, remaining);
    }
}

#[cfg(test)]
/// Small module to generate netlink messages as the kernel would do
mod netlink_generator {
    use net::eth::mac::Mac;
    use rtnetlink::packet_core::{NetlinkHeader, NetlinkMessage, NetlinkPayload};
    use rtnetlink::packet_route::link::{
        LinkAttribute, LinkFlags, LinkHeader, LinkLayerType, LinkMessage, State,
    };
    use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};

    fn build_link_header(index: u32, flags: LinkFlags) -> LinkHeader {
        LinkHeader {
            interface_family: AddressFamily::default(), // don't care
            index,
            link_layer_type: LinkLayerType::Ether,
            flags,
            change_mask: LinkFlags::empty(),
        }
    }
    fn build_link_message(
        ifindex: u32,
        ifname: &str,
        flags: LinkFlags,
        oper_state: Option<State>,
        mac: Option<Mac>,
        mtu: Option<u32>,
    ) -> LinkMessage {
        let mut link_msg = LinkMessage::default();
        link_msg.header = build_link_header(ifindex, flags);
        link_msg
            .attributes
            .push(LinkAttribute::IfName(ifname.to_string()));
        if let Some(state) = oper_state {
            link_msg.attributes.push(LinkAttribute::OperState(state));
        }
        if let Some(mac) = mac {
            link_msg
                .attributes
                .push(LinkAttribute::Address(mac.as_ref().into()));
        }
        if let Some(mtu) = mtu {
            link_msg.attributes.push(LinkAttribute::Mtu(mtu));
        }
        link_msg
    }

    // build a netlink message with an inner message for an interface with the
    // given ifindex, name, flags and operstate
    pub(super) fn build_netlink_msg(
        ifindex: u32,
        ifname: &str,
        flags: LinkFlags,
        oper_state: Option<State>,
        mac: Option<Mac>,
        mtu: Option<u32>,
    ) -> NetlinkMessage<RouteNetlinkMessage> {
        let link_msg = build_link_message(ifindex, ifname, flags, oper_state, mac, mtu);
        let rnlink_newlink = RouteNetlinkMessage::NewLink(link_msg);
        let payload = NetlinkPayload::InnerMessage(rnlink_newlink);
        NetlinkMessage::new(NetlinkHeader::default(), payload)
    }
}

#[cfg(test)]
mod test_netlink_event_handling {
    use super::event_processing::{get_interface, test_db};
    use super::netlink_generator::build_netlink_msg;
    use super::tests::{build_interface_specs, sample_iftable};
    use crate::IfState;
    use crate::interfaces::iftablerw::IfTableWriter;
    use crate::interfaces::interface::{IfType, Interface};
    use crate::router::ctl::handle_ifevent;
    use crate::routingdb::RoutingDb;
    use interface_manager::monitor::InterfaceMonitor;
    use net::eth::mac::{Mac, SourceMac};
    use net::interface::{InterfaceName, Mtu};
    use rtnetlink::packet_core::NetlinkMessage;
    use rtnetlink::packet_route::RouteNetlinkMessage;
    use rtnetlink::packet_route::link::{LinkFlags, State};

    // a struct representing a netlink message and the state an interface
    // we expect to be after processing it
    struct MsgAndExpectation {
        msg: NetlinkMessage<RouteNetlinkMessage>, // message we'd get from netlink
        iface: Interface,                         // expected state of interface (clone)
    }

    // netlink builders and expectations
    fn ifup(mut iface: Interface) -> MsgAndExpectation {
        let msg = build_netlink_msg(
            iface.ifindex.to_u32(),
            iface.name.as_ref(),
            LinkFlags::Up | LinkFlags::Running,
            None,
            iface.mac.map(SourceMac::inner),
            iface.mtu.map(u32::from),
        );
        iface.set_admin_state(IfState::Up); // have if up
        iface.set_oper_state(IfState::Up); // have running flag
        MsgAndExpectation { msg, iface }
    }

    fn ifup_with_opstate(mut iface: Interface) -> MsgAndExpectation {
        let msg = build_netlink_msg(
            iface.ifindex.to_u32(),
            iface.name.as_ref(),
            LinkFlags::Up,
            Some(State::Up),
            iface.mac.map(SourceMac::inner),
            iface.mtu.map(u32::from),
        );
        iface.set_admin_state(IfState::Up); // have if up
        iface.set_oper_state(IfState::Up); // no ifrunning but have oper state
        MsgAndExpectation { msg, iface }
    }
    fn ifdown(mut iface: Interface) -> MsgAndExpectation {
        let msg = build_netlink_msg(
            iface.ifindex.to_u32(),
            iface.name.as_ref(),
            LinkFlags::empty(),
            None,
            iface.mac.map(SourceMac::inner),
            iface.mtu.map(u32::from),
        );
        iface.set_admin_state(IfState::Down); // no if up
        iface.set_oper_state(IfState::Down); // no ifrunning nor oper state
        MsgAndExpectation { msg, iface }
    }
    fn ifup_lower_down(mut iface: Interface) -> MsgAndExpectation {
        let msg = build_netlink_msg(
            iface.ifindex.to_u32(),
            iface.name.as_ref(),
            LinkFlags::Up,
            None,
            iface.mac.map(SourceMac::inner),
            iface.mtu.map(u32::from),
        );
        iface.set_admin_state(IfState::Up); // if up
        iface.set_oper_state(IfState::Down); // have only up, no running
        MsgAndExpectation { msg, iface }
    }
    fn ifup_oper_down(mut iface: Interface) -> MsgAndExpectation {
        let msg = build_netlink_msg(
            iface.ifindex.to_u32(),
            iface.name.as_ref(),
            LinkFlags::Up | LinkFlags::LowerUp,
            Some(State::Down),
            iface.mac.map(SourceMac::inner),
            iface.mtu.map(u32::from),
        );
        iface.set_admin_state(IfState::Up); // if up
        iface.set_oper_state(IfState::Down); // oper_state wins
        MsgAndExpectation { msg, iface }
    }

    fn ifup_mac_and_name_change(mut iface: Interface) -> MsgAndExpectation {
        let mac = Mac::try_from("02:0a:0b:0c:0d:ff").expect("Bad mac");
        let new_name = InterfaceName::try_from(format!("mod-{}", iface.name)).expect("Bad name");
        let msg = build_netlink_msg(
            iface.ifindex.to_u32(),
            new_name.as_ref(),
            LinkFlags::Up,
            Some(State::Dormant),
            Some(mac),
            iface.mtu.map(u32::from),
        );
        iface.set_admin_state(IfState::Up); // if up
        iface.set_oper_state(IfState::Down); // oper_state wins but it is dormant
        iface.set_mac(SourceMac::try_from(mac).expect("should meet the source mac requirements"));
        iface.name = new_name;
        MsgAndExpectation { msg, iface }
    }

    fn if_mtu_change(mut iface: Interface) -> MsgAndExpectation {
        let msg = build_netlink_msg(
            iface.ifindex.to_u32(),
            iface.name.as_ref(),
            LinkFlags::Up | LinkFlags::LowerUp,
            Some(State::Up),
            iface.mac.map(SourceMac::inner),
            Some(1714),
        );
        iface.set_admin_state(IfState::Up);
        iface.set_oper_state(IfState::Up);
        iface.set_mtu(Some(Mtu::try_from(1714).unwrap()));
        MsgAndExpectation { msg, iface }
    }

    // main test function: gets a MsgAndExpectation processes the msg and checks the expectation is met
    #[track_caller]
    fn netlink_ev_process(db: &mut RoutingDb, test: MsgAndExpectation) {
        // process the event as the interface monitor would
        let ev = InterfaceMonitor::netlink_to_event(test.msg).unwrap();

        // process the event as the router would and check that the state
        // since we build events for existing interfaces only.
        // interface is in the expected state
        handle_ifevent(&ev, db);
        let updated = get_interface(&db.iftw, test.iface.ifindex);
        similar_asserts::assert_eq!(updated, test.iface);
    }

    #[test]
    fn test_process_netlink_event() {
        // build a sample iftable from configs. Interfaces are ethernet and have macs
        let specs: Vec<_> = build_interface_specs()
            .into_iter()
            .filter(|spec| spec.mac.is_some() && spec.iftype == IfType::Ethernet)
            .collect();

        let iftable = sample_iftable(&specs);
        assert!(!iftable.is_empty(), "sample iftable has no interface");

        // build iftable writer from clone of the iftable
        // N.B. we don't care about interfaces' initial state
        let (iftw, _iftr) = IfTableWriter::new_with_data(iftable.clone());
        let mut db = test_db(iftw);

        // generate misc events for the existing interfaces and check that the
        // interfaces are updated as we expect
        for ifindex in iftable.values().map(|iface| iface.ifindex) {
            let events: [fn(Interface) -> MsgAndExpectation; 7] = [
                ifup,
                ifup_with_opstate,
                ifdown,
                ifup_lower_down,
                ifup_oper_down,
                ifup_mac_and_name_change,
                if_mtu_change,
            ];
            // execute each of the events, providing each the latest state of the interface,
            // since the events update it
            for event in events {
                let iface = get_interface(&db.iftw, ifindex);
                netlink_ev_process(&mut db, event(iface));
            }
        }
    }
}
