// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

/// CRD encoding of internal BGP neighbors. Nothing writes the gateway spec back to k8s,
/// so this only serves tests checking that the CRD decode is complete.
#[cfg(test)]
mod tests {
    use k8s_intf::gateway_agent_crd::GatewayAgentGatewayNeighbors;

    use crate::converters::k8s::ToK8sConversionError;
    use crate::internal::routing::bgp::{BgpNeighType, BgpNeighbor, BgpUpdateSource};

    impl TryFrom<&BgpNeighbor> for GatewayAgentGatewayNeighbors {
        type Error = ToK8sConversionError;

        /// Encode an internal BGP neighbor back into a CRD entry.
        ///
        /// A numbered peer keeps its address, with `source` carrying an interface
        /// update-source if it has one. An unnumbered peer has no address and maps
        /// back to its interface name in `source`, mirroring `BgpNeighSpec::try_from`.
        ///
        /// # Errors
        ///
        /// Returns [`ToK8sConversionError`] for neighbors the CRD cannot express:
        /// peer groups, a neighbor with no type set, an address-valued
        /// update-source, or a neighbor with no remote ASN.
        fn try_from(neighbor: &BgpNeighbor) -> Result<Self, Self::Error> {
            let (ip, source) = match neighbor.ntype() {
                BgpNeighType::Host(addr) => {
                    let source = neighbor
                        .update_source
                        .as_ref()
                        .map(|source| match source {
                            BgpUpdateSource::Interface(intf) => Ok(intf.clone()),
                            BgpUpdateSource::Address(_) => Err(ToK8sConversionError::Unsupported(
                                "Unsupported BgpUpdateSource type".to_string(),
                            )),
                        })
                        .transpose()?;
                    (Some(addr.to_string()), source)
                }
                BgpNeighType::Interface(ifname) => (None, Some(ifname.to_string())),
                BgpNeighType::PeerGroup(name) => {
                    return Err(ToK8sConversionError::Unsupported(format!(
                        "Peer group type not supported in CRD: {name}"
                    )));
                }
            };

            // Get remote ASN safely
            let asn = neighbor.remote_as.as_ref().ok_or_else(|| {
                ToK8sConversionError::MissingData("Missing remote ASN for BGP neighbor".to_string())
            })?;

            Ok(GatewayAgentGatewayNeighbors {
                asn: Some(*asn),
                ip,
                source,
            })
        }
    }
}
