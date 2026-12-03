// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

#[cfg(test)]
mod test {
    use k8s_intf::gateway_agent_crd::GatewayAgentGatewayInterfaces;
    use net::interface::InterfaceAddress;

    use crate::converters::k8s::ToK8sConversionError;
    use crate::internal::interfaces::interface::{InterfaceConfig, InterfaceType};

    /// CRD encoding of internal interfaces. Nothing writes the gateway spec back to k8s,
    /// so this only serves tests checking that the CRD decode is complete.
    impl TryFrom<&InterfaceConfig> for GatewayAgentGatewayInterfaces {
        type Error = ToK8sConversionError;

        fn try_from(if_config: &InterfaceConfig) -> Result<Self, Self::Error> {
            if InterfaceType::Ethernet != if_config.iftype {
                return Err(ToK8sConversionError::Unsupported(format!(
                    "Unsupported interface type on interface {}, only Ethernet is supported in CRD",
                    if_config.name
                )));
            }

            let mtu = if_config.mtu.map(|m| m.to_u32());
            let pci = if_config.pci.as_ref().map(ToString::to_string);

            let ips = if_config
                .addresses
                .iter()
                .map(InterfaceAddress::to_string)
                .collect::<Vec<String>>();

            Ok(GatewayAgentGatewayInterfaces {
                ips: if ips.is_empty() { None } else { Some(ips) },
                kernel: None,
                mtu,
                pci,
            })
        }
    }
}
