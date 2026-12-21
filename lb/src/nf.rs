// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The load-balancing stage

use concurrency::sync::Arc;
use flow_entry::flow_table::WorkerFlowTable;
use nat::nat_flows::{HalfFlow, InstallError, install_pair};
use nat::translate::{dnat_packet, snat_packet};
use net::buffer::PacketBufferMut;
use net::flows::ConnState;
use net::flows::conn_tracking::advance_flow;
use net::headers::{TryIp, TryTcp, UpperLayerProto};
use net::ip::{NextHeader, UnicastIpAddr};
use net::packet::{DoneReason, LbId, Packet, VpcDiscriminant};
use pipeline::{NetworkFunction, PipelineData};
use std::num::NonZero;
use std::time::Duration;

use crate::flow_state::{LbDirection, LbState, flow_keys, packet_state};
use crate::table::{LbListener, LbTable, LbTableReader, ListenerKey};

#[allow(unused)]
use tracing::{debug, error, trace, warn};

/// How long a connection may take to become established
const HALF_OPEN_TIMEOUT: Duration = Duration::from_secs(10);

/// A load balancer: sends each new TCP connection to a listener to one of its backends, round
/// robin, and translates the packets of the connection both ways.
///
/// It handles the packets addressed to a load balancer ([`VpcDiscriminant::LoadBalancer`]), and
/// those of load-balanced flows. It leaves the others alone.
pub struct LoadBalancer {
    name: String,
    flow_table: WorkerFlowTable,
    tables: LbTableReader,
    pipeline_data: Arc<PipelineData>,
}

impl LoadBalancer {
    /// Create a load balancer reading the listeners from `tables`
    #[must_use]
    pub fn new(name: &str, tables: LbTableReader, flow_table: WorkerFlowTable) -> Self {
        Self {
            name: name.to_string(),
            flow_table,
            tables,
            pipeline_data: Arc::new(PipelineData::default()),
        }
    }

    fn process_packet<Buf: PacketBufferMut>(&self, packet: &mut Packet<Buf>, table: &LbTable) {
        if let Some(state) = packet_state(packet) {
            self.continue_connection(packet, table, &state);
        } else if let Some(VpcDiscriminant::LoadBalancer(lb)) = packet.meta().dst_vpcd {
            self.open_connection(packet, table, lb);
        }
    }

    /// A packet of a load-balanced flow
    fn continue_connection<Buf: PacketBufferMut>(
        &self,
        packet: &mut Packet<Buf>,
        table: &LbTable,
        state: &LbState,
    ) {
        let nfi = &self.name;
        let Some(listener) = table.serving(state.listener(), state.backend()) else {
            debug!("{nfi}: the listener of the flow no longer has its backend, dropping");
            packet.done(DoneReason::NotLoadBalanced);
            packet.invalidate_flows();
            return;
        };
        if let Err(e) = translate(packet, state) {
            debug!("{nfi}: failed to translate packet: {e}");
            packet.done(DoneReason::InternalFailure);
            return;
        }
        self.refresh(packet, listener);
    }

    /// The first packet of a connection to a load balancer
    fn open_connection<Buf: PacketBufferMut>(
        &self,
        packet: &mut Packet<Buf>,
        table: &LbTable,
        lb: LbId,
    ) {
        let nfi = &self.name;
        let (presented, port) = match opening_destination(packet) {
            Ok(destination) => destination,
            Err(e) => {
                debug!("{nfi}: no connection to open: {e}, dropping");
                packet.done(DoneReason::NotLoadBalanced);
                return;
            }
        };
        let key = ListenerKey { lb, port };
        let Some(backend) = table.get(&key).and_then(LbListener::select) else {
            debug!("{nfi}: no listener at port {port} of load balancer {lb}, or no backend");
            packet.done(DoneReason::NotLoadBalanced);
            return;
        };
        let Some(client) = packet.meta().src_vpcd else {
            error!("{nfi}: packet lacks src vpc annotation, dropping");
            packet.done(DoneReason::InternalFailure);
            return;
        };
        let (forward_key, reverse_key) = match flow_keys(packet, &backend) {
            Ok(keys) => keys,
            Err(e) => {
                debug!("{nfi}: failed to build the flow keys of the connection: {e}");
                packet.done(DoneReason::InternalFailure);
                return;
            }
        };

        let (forward_state, reverse_state) = LbState::pair(key, backend, (presented, port));
        // Later packets from the client keep the load balancer as destination: this stage
        // switches them to the backend's VPC
        let forward = HalfFlow {
            key: forward_key,
            state: forward_state,
            dst_vpcd: VpcDiscriminant::LoadBalancer(lb),
        };
        let reverse = HalfFlow {
            key: reverse_key,
            state: reverse_state,
            dst_vpcd: client,
        };
        let genid = self.pipeline_data.staging_genid();
        let installed = install_pair(
            &self.flow_table,
            packet.meta(),
            HALF_OPEN_TIMEOUT,
            forward,
            reverse,
            || Some(genid),
        );
        let outcome = match installed {
            Ok(outcome) => outcome,
            Err(InstallError::ReverseOccupied) => {
                packet.done(DoneReason::NotLoadBalanced);
                return;
            }
            Err(InstallError::SynProxyConflict) => {
                packet.done(DoneReason::Filtered);
                return;
            }
            Err(e @ InstallError::CapacityExceeded) => {
                warn!("{nfi}: failed to insert load-balanced flow pair: {e}");
                packet.done(DoneReason::FlowCapacityExceeded);
                return;
            }
            Err(e @ (InstallError::Flow(_) | InstallError::NotAdmitted)) => {
                debug!("{nfi}: failed to build load-balanced flow pair: {e}");
                packet.done(DoneReason::InternalFailure);
                return;
            }
        };

        // Translate as the pair in the table says: another worker may have opened it first, to
        // another backend
        let Some(state) = outcome.with_state(LbState::clone) else {
            error!("{nfi}: load-balanced flow {forward_key} carries no load-balancing state");
            packet.done(DoneReason::InternalFailure);
            outcome.abandon();
            return;
        };
        if let Err(e) = translate(packet, &state) {
            debug!("{nfi}: failed to translate the first packet: {e}");
            packet.done(DoneReason::InternalFailure);
            outcome.abandon();
        }
    }

    /// Extend the flows of the packet, with the idle timeout of `listener` once established
    fn refresh<Buf: PacketBufferMut>(&self, packet: &Packet<Buf>, listener: &LbListener) {
        let Some(flow) = packet.meta().flow_info.as_ref() else {
            return;
        };
        let status = advance_flow(packet, flow, |status| match status {
            ConnState::Established => Some(listener.idle_timeout()),
            _ => Some(HALF_OPEN_TIMEOUT),
        });
        if status.is_some_and(|status| !status.is_terminal()) {
            flow.set_genid(self.pipeline_data.staging_genid());
        }
    }
}

/// Why a packet without a load-balanced flow cannot open a connection
#[derive(Debug, thiserror::Error)]
enum NoOpening {
    #[error("not TCP")]
    NotTcp,
    #[error("not a SYN")]
    NotSyn,
    #[error("destination is not unicast")]
    NotUnicast,
}

/// The destination of a packet that opens a connection: a TCP SYN
fn opening_destination<Buf: PacketBufferMut>(
    packet: &Packet<Buf>,
) -> Result<(UnicastIpAddr, NonZero<u16>), NoOpening> {
    if packet.upper_layer_proto() != UpperLayerProto::Carried(NextHeader::TCP) {
        return Err(NoOpening::NotTcp);
    }
    let tcp = packet.try_tcp().ok_or(NoOpening::NotTcp)?;
    if !tcp.is_first_segment() {
        return Err(NoOpening::NotSyn);
    }
    let destination = packet.try_ip().ok_or(NoOpening::NotTcp)?.dst_addr();
    let ip = UnicastIpAddr::try_from(destination).map_err(|_| NoOpening::NotUnicast)?;
    Ok((ip, tcp.destination().into()))
}

/// Rewrite the destination to the backend, or the source back to what the client reached
fn translate<Buf: PacketBufferMut>(
    packet: &mut Packet<Buf>,
    state: &LbState,
) -> Result<bool, nat::translate::NatPacketError> {
    match state.direction() {
        LbDirection::ToBackend => {
            let modified = dnat_packet(packet, state.use_ip().inner(), state.use_port())?;
            packet.meta_mut().dst_vpcd = Some(state.backend().vpcd);
            Ok(modified)
        }
        LbDirection::FromBackend => snat_packet(packet, state.use_ip(), state.use_port()),
    }
}

impl<Buf: PacketBufferMut> NetworkFunction<Buf> for LoadBalancer {
    fn process_burst(&mut self, burst: &mut Vec<Packet<Buf>>) {
        let table = self.tables.load();
        for packet in burst.iter_mut() {
            if !packet.is_done() && !packet.is_icmp_error() {
                self.process_packet(packet, &table);
            }
        }
    }

    fn set_data(&mut self, data: Arc<PipelineData>) {
        self.pipeline_data = data;
    }
}
