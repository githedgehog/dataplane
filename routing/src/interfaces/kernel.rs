// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The operational state of interfaces, as the kernel has it

use crate::interfaces::interface::IfState;
use net::interface::InterfaceName;
use nix::net::if_::InterfaceFlags;
use std::collections::HashMap;
use tracing::warn;

/// Where the router reads the operational state of interfaces whose state no event has reported.
///
/// A plain function, so that tests can stand in for the kernel.
pub(crate) type OperStateSource = fn() -> HashMap<InterfaceName, IfState>;

/// The operational state of every interface in the network namespace of the calling thread.
///
/// `IFF_RUNNING` is set when the kernel deems the operational state up (or unknown, as for a tap
/// with carrier), which is how the router reads interface events too. The kernel updates it when
/// it sends the event that reports the change, so whatever an event dropped before this read
/// reported is in it, and any change after it comes as an event.
pub(crate) fn kernel_oper_states() -> HashMap<InterfaceName, IfState> {
    let addresses = match nix::ifaddrs::getifaddrs() {
        Ok(addresses) => addresses,
        Err(e) => {
            warn!("Could not read the operational state of the interfaces: {e}");
            return HashMap::new();
        }
    };
    addresses
        .filter_map(|address| {
            let name = InterfaceName::try_from(address.interface_name.as_str()).ok()?;
            let running = address.flags.contains(InterfaceFlags::IFF_RUNNING);
            Some((name, IfState::from(running)))
        })
        .collect()
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::kernel_oper_states;
    use crate::interfaces::interface::IfState;
    use net::interface::InterfaceName;
    use rtnetlink::{LinkUnspec, LinkVeth};
    use std::time::Duration;

    /// The state read follows the carrier of the interface.
    #[n_vm::test]
    async fn the_kernel_oper_state_follows_the_carrier() {
        const NAME: &str = "dp0";
        // the carrier of a veth follows the admin state of its peer
        const PEER: &str = "dp0-peer";
        let (connection, netlink, _) = rtnetlink::new_connection().unwrap();
        tokio::spawn(connection);
        netlink
            .link()
            .add(LinkVeth::new(NAME, PEER).up().build())
            .execute()
            .await
            .unwrap_or_else(|e| panic!("could not create {NAME}: {e}"));

        let name = InterfaceName::try_from(NAME).unwrap();
        for (carrier, expected) in [(false, IfState::Down), (true, IfState::Up)] {
            let peer = LinkUnspec::new_with_name(PEER);
            let peer = if carrier { peer.up() } else { peer.down() };
            netlink
                .link()
                .set(peer.build())
                .execute()
                .await
                .unwrap_or_else(|e| panic!("could not set the admin state of {PEER}: {e}"));
            // the kernel publishes a change of carrier a little later (linkwatch), along with the
            // event that reports it
            let mut observed = None;
            for _ in 0..50 {
                observed = kernel_oper_states().get(&name).copied();
                if observed == Some(expected) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert_eq!(observed, Some(expected), "carrier {carrier}");
        }
    }
}
