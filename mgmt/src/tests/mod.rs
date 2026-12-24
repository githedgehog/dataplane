// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Mgmt tests

#[cfg(test)]
mod mgmt;
#[cfg(test)]
mod reconcile;

/// Adds `n` to a statistic about a generator, if bolero generated this input.
///
/// A replayed fuzz corpus (see `BOLERO_CORPUS_DIRS` in `bolero`) was chosen for the coverage
/// it reaches, not drawn from the generator's distribution, so it would skew a rate the
/// generator-health checks assert on. The property's own assertions still run on it.
#[cfg(test)]
pub(crate) fn count_generated(
    counter: &concurrency::process_global::atomic::AtomicUsize,
    n: usize,
) {
    if bolero::current_context().is_none_or(|ctx| ctx.input.file.is_none()) {
        counter.fetch_add(n, concurrency::process_global::atomic::Ordering::Relaxed);
    }
}
