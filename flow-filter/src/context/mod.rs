// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Context table build

use concurrency::slot::Slot;
use concurrency::sync::Arc;
use config::ConfigError;
use config::external::overlay::ValidatedOverlay;
use net::packet::LbId;
use std::collections::BTreeMap;

mod display;
mod tables;
#[cfg(test)]
pub(crate) mod tests;

use tables::PRODUCTION_BACKEND;
pub use tables::{Destination, FlowFilterContext};
pub(crate) use tables::{LookupInput, LookupResult, SourceGate};

/// Without the ids of the load balancers: their clients are not admitted
impl TryFrom<&ValidatedOverlay> for FlowFilterContext {
    type Error = ConfigError;

    fn try_from(overlay: &ValidatedOverlay) -> Result<Self, Self::Error> {
        FlowFilterContext::new(overlay, &BTreeMap::new())
    }
}

impl FlowFilterContext {
    /// Build the production context, admitting the clients of the load balancers with the ids
    /// they have on this gateway
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::FailureApply`] if the classifier cannot be built.
    pub fn new(
        overlay: &ValidatedOverlay,
        lb_ids: &BTreeMap<String, LbId>,
    ) -> Result<Self, ConfigError> {
        FlowFilterContext::build(overlay, lb_ids, PRODUCTION_BACKEND)
            .map_err(ConfigError::FailureApply)
    }

    /// Build a context using the reference backend, for tests that want the fast, EAL-free oracle
    /// (production goes through `new`, which uses the rte_acl backend).
    #[cfg(test)]
    pub(crate) fn for_test(overlay: &ValidatedOverlay) -> Self {
        FlowFilterContext::reference(overlay)
    }

    /// Build a context with the reference (linear-scan) classifier, for crates that check against
    /// the flow filter in tests: no EAL needed.
    #[cfg(any(test, feature = "reference"))]
    #[must_use]
    pub fn reference(overlay: &ValidatedOverlay) -> Self {
        FlowFilterContext::build(overlay, &BTreeMap::new(), tables::Backend::Reference)
            .unwrap_or_else(|_| unreachable!("the reference backend's build is infallible"))
    }
}

/// Control-plane handle used to hot-swap the context.
#[derive(Debug, Clone)]
pub struct FlowFilterContextWriter(Arc<Slot<FlowFilterContext>>);

impl Default for FlowFilterContextWriter {
    fn default() -> Self {
        Self(Arc::new(Slot::from_pointee(FlowFilterContext::default())))
    }
}

impl FlowFilterContextWriter {
    /// Create a new handle with a default context.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Atomically publish a new context on reconfiguration.
    pub fn store(&self, context: FlowFilterContext) {
        self.0.store(Arc::new(context));
    }

    /// Obtain a reader for the context.
    #[must_use]
    pub fn get_reader(&self) -> FlowFilterContextReader {
        FlowFilterContextReader(Arc::clone(&self.0))
    }

    /// Obtain a reader factory for the context.
    #[must_use]
    pub fn get_reader_factory(&self) -> FlowFilterContextReaderFactory {
        FlowFilterContextReaderFactory(self.get_reader())
    }
}

#[derive(Debug, Clone)]
pub struct FlowFilterContextReader(Arc<Slot<FlowFilterContext>>);

impl FlowFilterContextReader {
    /// Load the current context for read-only access.
    #[must_use]
    pub fn load(&self) -> Arc<FlowFilterContext> {
        self.0.load_full()
    }

    /// Access the inner context
    #[must_use]
    pub fn inner(&self) -> Arc<Slot<FlowFilterContext>> {
        self.0.clone()
    }
}

#[derive(Debug, Clone)]
pub struct FlowFilterContextReaderFactory(FlowFilterContextReader);

impl FlowFilterContextReaderFactory {
    /// Obtain a reader from the factory.
    #[must_use]
    pub fn handle(&self) -> FlowFilterContextReader {
        self.0.clone()
    }
}
