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
//! - [`Plan`] arranges the validated settings for workers, and a [`FlowExportWriter`] publishes
//!   it to them.
//! - [`SampleStage`] samples packets as they arrive from their VPC, decapsulated and before NAT,
//!   and keeps their samples in the worker's [`WorkerSamples`] until the end of the pipeline,
//!   where their fate is known.
//! - [`ReportStage`], at the end of the pipeline, completes the samples with their packets' fate,
//!   and queues them as [`Record`]s for the exporter.
//! - The [`Exporter`], on a thread of its own, turns them into sFlow datagrams and sends them to
//!   collectors. It keeps the counts of each data source, from the workers' samples, so that
//!   workers share nothing.

mod export;
mod plan;
mod report;
mod sample;
mod samples;

#[cfg(test)]
mod tests;

pub use acl::table::Backend;
pub use export::{ExportCounts, Exporter, Transport, Udp, spawn};
pub use plan::{FlowExportReader, FlowExportWriter, Plan, PlanError, PlanSampler, if_index};
pub use report::{Record, ReportStage, queue};
pub use sample::SampleStage;
pub use samples::{Pending, WorkerSamples};
