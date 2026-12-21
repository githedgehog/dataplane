// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Migrate live load-balanced flows across configuration changes

use flow_entry::flow_table::FlowInfo;
use flow_entry::flow_table::table::FlowTable;
use nat::nat_flows::NatData;

use crate::flow_state::{LbDirection, LbState};
use crate::table::LbTable;

#[allow(unused)]
use tracing::debug;

/// Move the load-balanced flows that `table` still serves to `genid`, and invalidate the others.
///
/// A flow is served while its listener has its backend: a backend removed from a listener loses
/// its connections.
pub(crate) fn migrate_flows(flow_table: &FlowTable, table: &LbTable, genid: i64) {
    let (mut carried, mut dropped) = (0u64, 0u64);
    let guard = flow_table.for_each_flow_filtered(
        |_, flow| flow.is_active(),
        |flow_key, flow| {
            // Visit each pair once, through its reverse flow
            let Some(state) = reverse_state(flow) else {
                return;
            };
            if table.serving(state.listener(), state.backend()).is_some() {
                flow.set_genid_pair(genid);
                carried += 1;
            } else {
                debug!("Load-balanced flow {flow_key} is no longer served");
                flow.invalidate_pair();
                dropped += 1;
            }
        },
    );
    drop(guard);
    debug!("Load-balanced flows moved to gen {genid}: carried {carried}, invalidated {dropped}");
}

/// Clone the state of a reverse flow, releasing the flow's lock before migration changes it
fn reverse_state(flow: &FlowInfo) -> Option<LbState> {
    let locked = flow.locked.read();
    LbState::try_get(&locked)
        .filter(|state| state.direction() == LbDirection::FromBackend)
        .cloned()
}
