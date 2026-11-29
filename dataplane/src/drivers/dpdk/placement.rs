// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Which CPUs the DPDK driver's threads run on.
//!
//! Init places them (`args::CpuPlan`): each data worker and the control worker on a CPU of its
//! own, chosen from the machine's topology, and everything else on the housekeeping CPUs, which the
//! process inherits from init. Without a plan, the control worker busy-polls alone on the last CPU
//! the process may use, and the data workers keep to the others.

use nix::sched::{CpuSet, sched_getaffinity, sched_setaffinity};
use nix::unistd::Pid;
use tracing::{info, warn};

/// Where the control worker and the data workers run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Placement {
    /// The control worker's CPU.
    pub(crate) control: Option<usize>,
    /// The data workers' CPUs, if they are kept off the control worker's.
    pub(crate) data: Option<Vec<usize>>,
    /// Each data worker's own CPU, by worker index, from init's plan.
    pub(crate) workers: Option<Vec<usize>>,
}

impl Placement {
    /// Placement over the `allowed` CPUs, in ascending order: the control worker on the last, the
    /// data workers on the others. With a single CPU there are no others, so the data workers are
    /// left where they are, sharing it.
    pub(crate) fn over(allowed: &[usize]) -> Placement {
        match allowed.split_last() {
            None => Placement {
                control: None,
                data: None,
                workers: None,
            },
            Some((&control, [])) => Placement {
                control: Some(control),
                data: None,
                workers: None,
            },
            Some((&control, rest)) => Placement {
                control: Some(control),
                data: Some(rest.to_vec()),
                workers: None,
            },
        }
    }

    /// Placement as init planned it.
    pub(crate) fn of_plan(plan: &args::CpuPlan) -> Placement {
        let cpu = |c: u32| c as usize;
        info!("placing the dataplane's workers as init planned: {plan}");
        Placement {
            control: Some(cpu(plan.control)),
            data: None,
            workers: Some(plan.workers.iter().copied().map(cpu).collect()),
        }
    }

    /// Where data worker `id` runs: its own CPU if planned, else the data workers' CPUs, else
    /// anywhere.
    pub(crate) fn worker(&self, id: usize) -> Option<Vec<usize>> {
        match self.workers.as_ref().and_then(|w| w.get(id)) {
            Some(&cpu) => Some(vec![cpu]),
            None => self.data.clone(),
        }
    }

    /// Placement over the CPUs the calling thread may use, which for the datapath thread is the
    /// process's mask. No placement if the mask cannot be read.
    pub(crate) fn of_this_process() -> Placement {
        match allowed() {
            Ok(allowed) => {
                let placement = Placement::over(&allowed);
                info!(
                    "the control worker will run on CPU {:?}, the data workers on {:?}",
                    placement.control, placement.data
                );
                placement
            }
            Err(e) => {
                warn!("could not read the CPUs this process may use ({e}); not pinning any worker");
                Placement::over(&[])
            }
        }
    }
}

/// The CPUs the calling thread may run on, in ascending order.
fn allowed() -> nix::Result<Vec<usize>> {
    let set = sched_getaffinity(Pid::from_raw(0))?;
    Ok((0..CpuSet::count())
        .filter(|&cpu| set.is_set(cpu).unwrap_or(false))
        .collect())
}

/// The isolated cgroup's `cgroup.threads`, if init isolated the busy CPUs: the workers and the
/// control worker join it before pinning, as only it may use their CPUs.
static ISOLATED: std::sync::OnceLock<std::fs::File> = std::sync::OnceLock::new();

/// Have the workers and the control worker join the isolated cgroup whose `cgroup.threads` this is.
pub(crate) fn isolate_with(threads: std::fs::File) {
    let _ = ISOLATED.set(threads);
}

/// Move the calling thread into the isolated cgroup, if there is one.
fn join_isolated(what: &str) {
    use std::io::Write;
    if let Some(mut threads) = ISOLATED.get() {
        // `0` is the calling thread; one write per move.
        if let Err(e) = threads.write_all(b"0") {
            warn!("{what} could not join the isolated CPUs' cgroup: {e}");
        }
    }
}

/// Keep the calling thread to `cpus`, logging (as `what`) if it cannot be.
pub(crate) fn pin(what: &str, cpus: &[usize]) {
    join_isolated(what);
    let mut set = CpuSet::new();
    for &cpu in cpus {
        if let Err(e) = set.set(cpu) {
            warn!("{what} cannot be pinned to CPU {cpu}: {e}");
            return;
        }
    }
    // Pid 0 is the calling thread, not the process.
    if let Err(e) = sched_setaffinity(Pid::from_raw(0), &set) {
        warn!(
            "{what} could not be pinned to CPUs {cpus:?}: {e}; it floats over the process's CPUs"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::Placement;

    #[test]
    fn the_control_worker_has_the_last_cpu_to_itself() {
        bolero::check!().with_type::<Vec<u8>>().for_each(|cpus| {
            let mut allowed: Vec<usize> = cpus.iter().map(|&c| usize::from(c)).collect();
            allowed.sort_unstable();
            allowed.dedup();
            let placement = Placement::over(&allowed);
            assert_eq!(placement.control, allowed.last().copied());
            match &placement.data {
                // Only a single CPU leaves the data workers where they are.
                None => assert!(allowed.len() <= 1),
                Some(data) => {
                    let control = placement.control.unwrap();
                    assert!(!data.contains(&control));
                    let mut all = data.clone();
                    all.push(control);
                    assert_eq!(all, allowed);
                }
            }
        });
    }
}
