// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! The listeners of the load balancers, and their publication to the workers

use concurrency::slot::Slot;
use concurrency::sync::Arc;
use concurrency::sync::atomic::{AtomicUsize, Ordering};
use flow_entry::flow_table::table::FlowTable;
use net::ip::UnicastIpAddr;
use net::packet::{LbId, VpcDiscriminant};
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt::Display;
use std::num::NonZero;
use std::time::Duration;

use crate::flows::migrate_flows;

/// Where a listener is reached: its load balancer, and its port
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ListenerKey {
    /// The load balancer
    pub lb: LbId,
    /// The port of the listener
    pub port: NonZero<u16>,
}

impl Display for ListenerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "lb {} port {}", self.lb, self.port)
    }
}

/// A backend of a listener
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LbBackend {
    /// The VPC of the backend
    pub vpcd: VpcDiscriminant,
    /// The address of the backend
    pub ip: UnicastIpAddr,
    /// The port of the backend
    pub port: NonZero<u16>,
}

impl Display for LbBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{} at {}", self.ip, self.port, self.vpcd)
    }
}

/// A listener: its backends, and how long its established connections may idle
#[derive(Debug)]
pub struct LbListener {
    backends: Vec<LbBackend>,
    idle_timeout: Duration,
    // Round-robin cursor, shared by the workers: only the spread matters, so relaxed ordering does
    next: AtomicUsize,
}

impl LbListener {
    /// Create a listener with `backends`
    #[must_use]
    pub fn new(backends: Vec<LbBackend>, idle_timeout: Duration) -> Self {
        Self {
            backends,
            idle_timeout,
            next: AtomicUsize::new(0),
        }
    }

    /// The backends of the listener
    #[must_use]
    pub fn backends(&self) -> &[LbBackend] {
        &self.backends
    }

    /// How long an established connection may idle
    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// Pick the backend of a new connection, round robin, if the listener has any
    #[must_use]
    pub fn select(&self) -> Option<LbBackend> {
        if self.backends.is_empty() {
            return None;
        }
        let next = self.next.fetch_add(1, Ordering::Relaxed);
        self.backends.get(next % self.backends.len()).copied()
    }

    /// Whether `backend` is a backend of the listener
    #[must_use]
    pub fn has_backend(&self, backend: &LbBackend) -> bool {
        self.backends.contains(backend)
    }
}

/// A listener was added twice to an [`LbTable`]
#[derive(Debug, thiserror::Error)]
#[error("duplicate listener: {0}")]
pub struct DuplicateListener(pub ListenerKey);

/// The listeners of all load balancers
#[derive(Debug, Default)]
pub struct LbTable(HashMap<ListenerKey, LbListener>);

impl LbTable {
    /// Create an empty table
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a listener
    ///
    /// # Errors
    ///
    /// Returns [`DuplicateListener`] if the table has a listener at `key` already.
    pub fn add(&mut self, key: ListenerKey, listener: LbListener) -> Result<(), DuplicateListener> {
        match self.0.entry(key) {
            Entry::Occupied(_) => Err(DuplicateListener(key)),
            Entry::Vacant(entry) => {
                entry.insert(listener);
                Ok(())
            }
        }
    }

    /// The listener at `key`
    #[must_use]
    pub fn get(&self, key: &ListenerKey) -> Option<&LbListener> {
        self.0.get(key)
    }

    /// The listener at `key`, if it still has `backend`
    #[must_use]
    pub fn serving(&self, key: &ListenerKey, backend: &LbBackend) -> Option<&LbListener> {
        self.get(key)
            .filter(|listener| listener.has_backend(backend))
    }

    /// The number of listeners
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the table has no listeners
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Control-plane handle to publish the table
#[derive(Debug, Clone)]
pub struct LbTableWriter(Arc<Slot<LbTable>>);

impl Default for LbTableWriter {
    fn default() -> Self {
        Self(Arc::new(Slot::from_pointee(LbTable::default())))
    }
}

impl LbTableWriter {
    /// Create a writer with an empty table
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish `table`, and move the load-balanced flows it still serves to `genid`, invalidating
    /// the others.
    ///
    /// Call before publishing the generation: earlier stages reject flows of older ones.
    pub fn update(&self, table: LbTable, flow_table: &FlowTable, genid: i64) {
        let table = Arc::new(table);
        self.0.store(table.clone());
        migrate_flows(flow_table, &table, genid);
    }

    /// A reader of the table
    #[must_use]
    pub fn reader(&self) -> LbTableReader {
        LbTableReader(self.0.clone())
    }

    /// A factory of readers, one per worker
    #[must_use]
    pub fn reader_factory(&self) -> LbTableReaderFactory {
        LbTableReaderFactory(self.reader())
    }
}

/// Worker handle to read the table
#[derive(Debug, Clone)]
pub struct LbTableReader(Arc<Slot<LbTable>>);

impl LbTableReader {
    /// The current table
    #[must_use]
    pub fn load(&self) -> Arc<LbTable> {
        self.0.load_full()
    }
}

/// Hands out a reader per worker
#[derive(Debug, Clone)]
pub struct LbTableReaderFactory(LbTableReader);

impl LbTableReaderFactory {
    /// A reader for a worker
    #[must_use]
    pub fn handle(&self) -> LbTableReader {
        self.0.clone()
    }
}
