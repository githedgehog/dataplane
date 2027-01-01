// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

#![deny(
    unsafe_code,
    missing_docs,
    clippy::all,
    clippy::pedantic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

//! Flow export samples the packets the gateway forwards and sends the samples to collectors.
//!
//! See `docs/flow-export.md` for the design.
//!
//! - [`Plan`] holds the validated settings in a form the workers can use.  A
//!   [`FlowExportWriter`] publishes the plan to the workers.
//! - [`SampleStage`] samples packets as they arrive from their VPC, after decapsulation and
//!   before NAT.  It keeps the samples in the worker's [`WorkerSamples`] until the end of the
//!   pipeline, where we know what happened to each packet.
//! - [`ReportStage`] runs at the end of the pipeline.  It fills in what happened to each sampled
//!   packet and queues the samples as [`Record`]s for the exporter.
//! - The [`Exporter`] runs on a separate thread.  It turns the records into sFlow datagrams and
//!   sends them to the collectors.  The exporter keeps the counts for each data source from the
//!   workers' samples so that the workers do not share any state.
//! - [`FlowExportStatus`] holds the exporter's counts for metrics and [`FlowExportCli`].

mod export;
mod plan;
mod report;
mod sample;
mod samples;
mod status;

#[cfg(test)]
mod tests;

pub use acl::table::Backend;
pub use export::{ExportCounts, Exporter, Transport, Udp, spawn};
pub use plan::{FlowExportReader, FlowExportWriter, Plan, PlanError, PlanSampler, if_index};
pub use report::{Record, ReportStage, queue};
pub use sample::SampleStage;
pub use samples::{Pending, WorkerSamples};
pub use status::{FlowExportCli, FlowExportStatus, NicCounts, Totals, VpcTotals};
