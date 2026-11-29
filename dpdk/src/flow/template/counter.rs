// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Shared counters (`COUNT` indirect actions), which rules count into through
//! [`TemplateAction::CountShared`](super::TemplateAction::CountShared).

use core::marker::PhantomData;
use core::ptr::NonNull;

#[cfg(any(test, feature = "template-test"))]
use super::testing::ffi as dpdk_sys;

use dpdk_sys::{
    rte_flow_action, rte_flow_action_handle, rte_flow_action_handle_query,
    rte_flow_action_type as at, rte_flow_async_action_handle_create,
    rte_flow_async_action_handle_destroy, rte_flow_error, rte_flow_indir_action_conf,
    rte_flow_op_attr, rte_flow_query_count,
};
use tracing::warn;

use crate::dev::DevIndex;
use crate::flow::{Domain, FlowError, SetDirection};

use super::lifetime::Resource;
use super::{Counts, QUEUE, TemplateError, TemplateFlows, check};

/// A shared `COUNT` indirect action, destroyed on drop: what every rule using it matched,
/// whatever their table, bank or actions, and across in-place updates of those rules (a rule's
/// own [`TemplateAction::Count`](super::TemplateAction::Count) starts again at each update).
///
/// Created and destroyed on the context's flow queue, as [`Meter`](super::Meter)s are.
#[derive(Debug)]
pub struct Counter<'p, D: Domain> {
    flows: &'p TemplateFlows<'p>,
    handle: NonNull<rte_flow_action_handle>,
    pub(super) resource: Resource,
    pending: bool,
    _domain: PhantomData<D>,
}

impl<'p, D: Domain> Counter<'p, D> {
    /// Create a counter, and wait for it to be created.
    pub(crate) fn new(flows: &'p TemplateFlows<'p>) -> Result<Counter<'p, D>, TemplateError> {
        // SAFETY: zero is valid for this C struct.
        let mut conf: rte_flow_indir_action_conf = unsafe { core::mem::zeroed() };
        conf.set_direction(D::DIRECTION);
        let action = rte_flow_action {
            type_: at::RTE_FLOW_ACTION_TYPE_COUNT,
            conf: core::ptr::null(),
        };
        // SAFETY: zero is valid for this C struct; a cleared `postpone` pushes at once.
        let op_attr: rte_flow_op_attr = unsafe { core::mem::zeroed() };
        // SAFETY: an all-zero `rte_flow_error` is a valid out-parameter.
        let mut error: rte_flow_error = unsafe { core::mem::zeroed() };
        let tag = flows.tag();
        // SAFETY: the attributes and `action` outlive the call; the PMD copies them. The queue is
        // the context's own.
        let handle = unsafe {
            rte_flow_async_action_handle_create(
                flows.port().as_u16(),
                QUEUE,
                &raw const op_attr,
                &raw const conf,
                &raw const action,
                tag,
                &raw mut error,
            )
        };
        let handle = NonNull::new(handle).ok_or_else(|| FlowError::from_raw(&error))?;
        let mut counter = Counter {
            flows,
            handle,
            resource: Resource::default(),
            pending: true,
            _domain: PhantomData,
        };
        let result = flows.complete("counter creation", tag);
        counter.pending = result.as_ref().is_err_and(TemplateError::is_pending);
        result?;
        Ok(counter)
    }

    /// The port the counter is on.
    #[must_use]
    pub fn port(&self) -> DevIndex {
        self.flows.port()
    }

    pub(crate) fn raw(&self) -> *mut rte_flow_action_handle {
        self.handle.as_ptr()
    }

    /// What the rules using the counter matched so far. mlx5 refreshes counters in the background:
    /// what was counted in the last moments may not show yet.
    ///
    /// # Errors
    ///
    /// Returns [`TemplateError::Pending`] if creation did not complete, or the PMD's error.
    pub fn counts(&self) -> Result<Counts, TemplateError> {
        if self.pending {
            return Err(TemplateError::Pending);
        }
        // SAFETY: zero is valid for this C struct; a clear `reset` bit keeps the counter.
        let mut count: rte_flow_query_count = unsafe { core::mem::zeroed() };
        let port = self.flows.port().as_u16();
        // SAFETY: the handle is live; the output outlives the call.
        check(|error| unsafe {
            rte_flow_action_handle_query(port, self.handle.as_ptr(), (&raw mut count).cast(), error)
        })?;
        Ok(Counts {
            packets: count.hits,
            bytes: count.bytes,
        })
    }
}

impl<D: Domain> Drop for Counter<'_, D> {
    fn drop(&mut self) {
        let port = self.flows.port();
        if self.pending || self.resource.in_use() {
            let why = if self.pending {
                "its creation did not complete"
            } else {
                "native rules still use it"
            };
            warn!("keeping a counter on port {port} until it closes: {why}");
            return;
        }
        // SAFETY: zero is valid for this C struct; a cleared `postpone` pushes at once.
        let op_attr: rte_flow_op_attr = unsafe { core::mem::zeroed() };
        // SAFETY: an all-zero `rte_flow_error` is a valid out-parameter.
        let mut error: rte_flow_error = unsafe { core::mem::zeroed() };
        let tag = self.flows.tag();
        // SAFETY: the handle is live and owned by `self`; rules using it borrow `self`.
        let ret = unsafe {
            rte_flow_async_action_handle_destroy(
                port.as_u16(),
                QUEUE,
                &raw const op_attr,
                self.handle.as_ptr(),
                tag,
                &raw mut error,
            )
        };
        let result = if ret == 0 {
            self.flows.complete("counter destruction", tag)
        } else {
            Err(FlowError::from_raw(&error).into())
        };
        if let Err(e) = result {
            warn!("failed to destroy a counter on port {port}: {e}");
        }
    }
}
