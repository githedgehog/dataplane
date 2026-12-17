// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Functions to build router configurations

use crate::processor::confbuild::namegen::VpcInterfacesNames;

use tracing::debug;

use config::internal::interfaces::interface::{InterfaceConfig, InterfaceType};
use config::internal::routing::vrf::VrfConfig;
use config::{ConfigError, InternalConfig, ValidatedGwConfig};
use net::interface::{InterfaceProperties, MultiIndexInterfaceMap};

use routing::AttachConfig;
use routing::{Render, RouterConfig, RouterInterfaceConfig, RouterVrfConfig, VrfId, Vtep};

// Add the config for the VTEP for the router
fn generate_router_vtep_config(internal: &InternalConfig, router_config: &mut RouterConfig) {
    if let Some(vconfig) = internal.get_vtep() {
        let vtep = Vtep::new(vconfig.address, vconfig.mac);
        router_config.set_vtep(vtep);
    }
}

// Add the config for a VRF for the router
fn generate_router_vrf_config(
    internal: &InternalConfig,
    kernel_ifaces: &MultiIndexInterfaceMap,
    router_config: &mut RouterConfig,
) -> Result<(), ConfigError> {
    // Get the VRFs from the internal config and build the vrf configs for the router.
    // The default VRF is not configured here: it always exists in the vrftable.
    // The pieces not needed by the router go to FRR directly.
    // The kernel interfaces are used to learn the table id and ifindex of the vrfs.
    // The vni is learnt from the configuration.
    for vrf in internal.vrfs.vpc_vrfs() {
        let vpcid = vrf.vpc_id.as_ref().unwrap_or_else(|| unreachable!());
        let name = vpcid.vrf_name();
        let kvrf = kernel_ifaces.get_by_name(&name).ok_or_else(|| {
            ConfigError::InternalFailure(format!("Unable to find kernel vrf '{name}'"))
        })?;
        let tableid = kvrf
            .get_vrf_properties()
            .map(|p| p.route_table_id)
            .ok_or_else(|| {
                ConfigError::InternalFailure(format!("Kernel interface '{name}' is not a vrf"))
            })?;
        let ifindex = kvrf.index;
        let vni = vrf.vni.unwrap_or_else(|| unreachable!()); // VPC must have vni

        debug!("Building cfg for vrf:{name} id:{vpcid} tblid:{tableid} index:{ifindex} vni:{vni}");
        let vrfconfig = RouterVrfConfig::new(kvrf.index.into(), kvrf.name.as_ref())
            .set_vni(vrf.vni)
            .set_vpcname(&vrf.vpcname.clone().unwrap_or_else(|| "--".to_string()))
            .set_tableid(tableid);

        router_config.add_vrf(vrfconfig);
    }
    Ok(())
}

/// Build an interface config for the router from the interface configuration
fn build_router_interface_config(
    if_config: &InterfaceConfig,
    vrfid: VrfId,
) -> RouterInterfaceConfig {
    let mut new = RouterInterfaceConfig::new(if_config.name.clone());

    // set description: this is never set at the moment
    if let Some(description) = &if_config.description {
        new.set_description(description);
    }
    new.set_attach_cfg(Some(AttachConfig::Vrf(vrfid)));
    new
}

fn get_vrf_ifindex(
    vrf_cfg: &VrfConfig,
    router_config: &RouterConfig,
) -> Result<VrfId, ConfigError> {
    if vrf_cfg.default {
        Ok(0)
    } else {
        let name = &vrf_cfg.name;
        router_config
            .get_vrfid(name)
            .ok_or(ConfigError::InternalFailure(format!(
                "Unable to determine ifindex for vrf {name}"
            )))
    }
}

/// Check that the interface of a config exists in the kernel and has the type the config says
fn check_kernel_interface(
    if_config: &InterfaceConfig,
    kernel_ifaces: &MultiIndexInterfaceMap,
) -> Result<(), ConfigError> {
    let name = &if_config.name;
    let Some(kiface) = kernel_ifaces.get_by_name(name) else {
        return Err(ConfigError::FailureApply(format!(
            "Interface '{name}' does not exist"
        )));
    };
    // the config only specifies loopbacks and ethernet interfaces, which are taps
    let expected = if if_config.iftype == InterfaceType::Loopback {
        InterfaceProperties::Loopback
    } else {
        InterfaceProperties::Tap
    };
    if kiface.properties != expected {
        return Err(ConfigError::FailureApply(format!(
            "Type mismatch for interface '{name}': config {:?}, kernel {:?}",
            if_config.iftype, kiface.properties
        )));
    }
    Ok(())
}

fn generate_router_interface_config_per_vrf(
    vrf_cfg: &VrfConfig,
    kernel_ifaces: &MultiIndexInterfaceMap,
    router_config: &mut RouterConfig,
) -> Result<(), ConfigError> {
    debug!("Building interface config for vrf {}", vrf_cfg.name);
    let vrfid = get_vrf_ifindex(vrf_cfg, router_config)?;

    // loop over all of the interface configurations in the VRF. Skip VTEPs as our vtep is mapped to multiple kernel interfaces
    for if_config in vrf_cfg.interfaces.values().filter(|ifc| !ifc.is_vtep()) {
        check_kernel_interface(if_config, kernel_ifaces)?;
        router_config.add_interface(build_router_interface_config(if_config, vrfid));
    }
    Ok(())
}

fn generate_router_interfaces_config(
    internal: &InternalConfig,
    kernel_ifaces: &MultiIndexInterfaceMap,
    router_config: &mut RouterConfig,
) -> Result<(), ConfigError> {
    for vrf_cfg in internal.vrfs.all_vrfs() {
        generate_router_interface_config_per_vrf(vrf_cfg, kernel_ifaces, router_config)?;
    }
    Ok(())
}
pub(crate) fn generate_router_config(
    kernel_ifaces: &MultiIndexInterfaceMap,
    config: &ValidatedGwConfig,
) -> Result<RouterConfig, ConfigError> {
    let genid = config.genid();
    debug!("Generating router config for genid {genid}...");

    // get internal config -- should not fail by construction
    let internal = config.internal().unwrap_or_else(|| unreachable!());

    // create an empty RouterConfig
    let mut router_config = RouterConfig::new(genid);

    // add the vrf configs
    generate_router_vrf_config(internal, kernel_ifaces, &mut router_config)?;

    // add the vtep config
    generate_router_vtep_config(internal, &mut router_config);

    // add the interface configs: must be done after generating the vrf configs
    // as the latter assigns the ifindices (vrfids) to the vrfs
    #[cfg(test)]
    let gen_intf_cfg = false;
    #[cfg(not(test))]
    let gen_intf_cfg = true;
    if gen_intf_cfg {
        generate_router_interfaces_config(internal, kernel_ifaces, &mut router_config)?;
    }

    // set frr config as part of the router config
    let frr_cfg = internal.render(&genid);
    router_config.set_frr_config(frr_cfg.to_string());

    Ok(router_config)
}

#[cfg(test)]
mod tests {
    use super::generate_router_interface_config_per_vrf;
    use config::ConfigError;
    use config::internal::interfaces::interface::{IfEthConfig, InterfaceConfig, InterfaceType};
    use config::internal::routing::vrf::VrfConfig;
    use net::interface::{
        AdminState, Interface, InterfaceIndex, InterfaceName, InterfaceProperties,
        MultiIndexInterfaceMap, OperationalState,
    };
    use routing::RouterConfig;

    fn kernel_iface(
        name: &InterfaceName,
        index: u32,
        properties: InterfaceProperties,
    ) -> Interface {
        Interface {
            index: InterfaceIndex::try_new(index).unwrap(),
            name: name.clone(),
            mac: None,
            mtu: None,
            admin_state: AdminState::Up,
            operational_state: OperationalState::Up,
            controller: None,
            properties,
        }
    }

    #[test]
    fn test_configured_interfaces_must_exist_in_kernel() {
        let name = InterfaceName::try_from("tap0").unwrap();
        let mut vrf_cfg = VrfConfig::new("default", None, true);
        vrf_cfg.add_interface_config(InterfaceConfig::new(
            name.clone(),
            InterfaceType::Ethernet(IfEthConfig { mac: None }),
        ));
        let mut kernel_ifaces = MultiIndexInterfaceMap::default();

        // the interface is not in the kernel
        let mut router_config = RouterConfig::new(1);
        let result =
            generate_router_interface_config_per_vrf(&vrf_cfg, &kernel_ifaces, &mut router_config);
        assert!(matches!(result, Err(ConfigError::FailureApply(_))));

        // the interface is in the kernel
        kernel_ifaces
            .try_insert(kernel_iface(&name, 10, InterfaceProperties::Tap))
            .unwrap();
        let mut router_config = RouterConfig::new(1);
        generate_router_interface_config_per_vrf(&vrf_cfg, &kernel_ifaces, &mut router_config)
            .expect("Should succeed");
    }

    #[test]
    fn test_configured_interfaces_must_have_kernel_type() {
        let tap = InterfaceName::try_from("tap0").unwrap();
        let lo = InterfaceName::try_from("lo").unwrap();
        let mut kernel_ifaces = MultiIndexInterfaceMap::default();
        kernel_ifaces
            .try_insert(kernel_iface(&tap, 10, InterfaceProperties::Tap))
            .unwrap();
        kernel_ifaces
            .try_insert(kernel_iface(&lo, 1, InterfaceProperties::Loopback))
            .unwrap();

        let ethernet = InterfaceType::Ethernet(IfEthConfig { mac: None });
        let cases = [
            (&tap, ethernet.clone(), true),
            (&lo, InterfaceType::Loopback, true),
            (&tap, InterfaceType::Loopback, false),
            (&lo, ethernet, false),
        ];
        for (name, iftype, valid) in cases {
            let mut vrf_cfg = VrfConfig::new("default", None, true);
            vrf_cfg.add_interface_config(InterfaceConfig::new(name.clone(), iftype.clone()));
            let mut router_config = RouterConfig::new(1);
            let result = generate_router_interface_config_per_vrf(
                &vrf_cfg,
                &kernel_ifaces,
                &mut router_config,
            );
            if valid {
                assert!(result.is_ok(), "{name} as {iftype:?}: {result:?}");
            } else {
                assert!(
                    matches!(result, Err(ConfigError::FailureApply(_))),
                    "{name} as {iftype:?}: {result:?}"
                );
            }
        }
    }
}
