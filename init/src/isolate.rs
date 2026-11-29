// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Keep the host off the CPUs the dataplane's busy threads run on, at runtime: no reboot, no kernel
//! command line, only what a privileged process can change and put back.
//!
//! The workers' and control worker's CPUs, and their idle SMT siblings (`CpuPlan`), become a cgroup
//! v2 *isolated partition*: the scheduler stops balancing onto them, unbound workqueues and unbound
//! kthreads leave them, and every other cgroup on the host loses them from its effective CPUs. The
//! partition is a threaded child (`isolated`) of this process's cgroup, beside another
//! (`housekeeping`) that every process of ours moves into: a partition holds only its own CPUs, and
//! the busy threads share a process with everything else. Each ancestor up to the root's child
//! hands the CPUs down in `cpuset.cpus.exclusive`, which makes `isolated` a remote partition.
//!
//! The dataplane's busy threads join `isolated` themselves, through `cgroup.threads` opened here
//! and handed over (`LaunchConfiguration::STANDARD_ISOLATED_THREADS_FD`): the kernel checks a
//! migration against the credentials that opened the file, so this works for a process that has
//! given up its privileges.
//!
//! Interrupts don't follow partitions: every IRQ that can be moved is kept to the housekeeping
//! CPUs.
//!
//! What this changes outside our own cgroup (ancestors' exclusive CPUs, IRQ affinities) is recorded
//! and put back by [`Isolation::undo`]. A crash leaves it changed until the next start or a reboot;
//! all of it is runtime state.
//!
//! Needs the host's cgroup namespace (a container's own namespace hides the ancestors). Anything
//! that fails is logged loudly and the rest carries on: isolation is worth having, not worth failing
//! to start over.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use args::CpuPlan;
use tracing::{info, warn};

const ROOT: &str = "/sys/fs/cgroup";
/// This process's cgroup's children.
const HOUSEKEEPING: &str = "housekeeping";
const ISOLATED: &str = "isolated";

/// A CPU list as the kernel writes them (`0-3,8`), from OS indices.
fn list(cpus: &[u32]) -> String {
    let mut cpus = cpus.to_vec();
    cpus.sort_unstable();
    cpus.dedup();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < cpus.len() {
        let mut j = i;
        while j + 1 < cpus.len() && cpus[j + 1] == cpus[j] + 1 {
            j += 1;
        }
        out.push(if i == j {
            cpus[i].to_string()
        } else {
            format!("{}-{}", cpus[i], cpus[j])
        });
        i = j + 1;
    }
    out.join(",")
}

/// The CPUs in a kernel CPU list (`0-3,8`).
fn parse(text: &str) -> Vec<u32> {
    text.trim()
        .split(',')
        .filter(|s| !s.is_empty())
        .flat_map(|r| {
            let (a, b) = r.split_once('-').unwrap_or((r, r));
            match (a.parse::<u32>(), b.parse::<u32>()) {
                (Ok(a), Ok(b)) => (a..=b).collect(),
                _ => Vec::new(),
            }
        })
        .collect()
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// Write `value` to a cgroup or proc file. An empty value is written as a newline: cgroupfs only
/// clears a file on an actual write, and `std::fs::write` of nothing makes none (it answers the
/// open alone with ENOENT).
fn write(path: &Path, value: &str) -> Result<(), String> {
    let value = if value.is_empty() { "\n" } else { value };
    std::fs::write(path, value)
        .map_err(|e| format!("cannot write {value:?} to {}: {e}", path.display()))
}

/// This process's cgroup, as the host sees it, or `None` if this process is at the root of its
/// cgroup namespace (a container's own namespace, which hides the ancestors).
fn own_cgroup() -> Result<Option<PathBuf>, String> {
    let text = read(Path::new("/proc/self/cgroup"))?;
    let path = text
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or("no cgroup v2 entry in /proc/self/cgroup")?;
    if path == "/" {
        return Ok(None);
    }
    Ok(Some(PathBuf::from(ROOT).join(path.trim_start_matches('/'))))
}

/// A file to put back: held open, as init later mounts a fresh sysfs over `/sys`, which hides the
/// cgroup hierarchy from paths (but not from descriptors).
struct Held {
    file: File,
    path: PathBuf,
    was: String,
}

impl Held {
    /// `path`, opened for writing, with `was` to write back.
    fn open(path: &Path, was: &str) -> Result<Held, String> {
        let file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        Ok(Held {
            file,
            path: path.to_path_buf(),
            was: was.trim().to_string(),
        })
    }

    /// Write `value` (empty as a newline) through the held descriptor.
    fn put(&self, value: &str) -> std::io::Result<()> {
        use std::io::Write;
        let value = if value.is_empty() { "\n" } else { value };
        (&self.file).write_all(value.as_bytes())
    }

    /// Put back what was there, logging a failure.
    fn restore(&self) {
        if let Err(e) = self.put(&self.was) {
            warn!(
                "cannot write {:?} to {}: {e}",
                self.was,
                self.path.display()
            );
        }
    }
}

/// What was changed outside our own cgroup, to put back.
#[derive(Default)]
struct Undo {
    /// The isolated partition's `cpuset.cpus.partition` and `cpuset.cpus.exclusive`, to dissolve it.
    partition: Vec<Held>,
    /// Ancestors' `cpuset.cpus.exclusive`, outermost first, as they were.
    exclusive: Vec<Held>,
    /// IRQs' `smp_affinity_list`, as they were.
    irqs: Vec<Held>,
    /// `/proc/irq/default_smp_affinity`, as it was.
    default_irq: Option<Held>,
}

/// The isolation in force, and how to undo it.
pub(crate) struct Isolation {
    /// `isolated/cgroup.threads`, open for writing: for the dataplane's busy threads.
    pub(crate) threads: File,
    undo: Undo,
    /// The root cgroup's `cpuset.cpus.isolated`, held for reporting after `/sys` is remounted.
    isolated: Option<File>,
}

/// Isolate `busy` (some of `plan`'s workers', control worker's and idle CPUs) from the host, the
/// rest of `plan` on its housekeeping CPUs, or say why not. `psi`: whether the isolated cgroup keeps
/// pressure-stall accounting.
pub(crate) fn isolate(plan: &CpuPlan, busy: &[u32], psi: bool) -> Result<Isolation, String> {
    let own = own_cgroup()?.ok_or(
        "this process is at the root of its cgroup namespace; isolating CPUs needs the host's \
         (a privileged container with the host cgroup namespace)",
    )?;
    let busy = list(busy);
    let housekeeping = list(&plan.housekeeping);
    let mut undo = Undo::default();
    let result = partition(&own, &busy, &housekeeping, &mut undo).and_then(|()| {
        if !psi {
            write(&own.join(ISOLATED).join("cgroup.pressure"), "0")?;
        }
        OpenOptions::new()
            .write(true)
            .open(own.join(ISOLATED).join("cgroup.threads"))
            .map_err(|e| format!("cannot open the isolated cgroup's threads: {e}"))
    });
    let threads = match result {
        Ok(threads) => threads,
        Err(e) => {
            put_back(&undo);
            return Err(e);
        }
    };
    keep_irqs(&housekeeping, &mut undo);
    info!(
        "CPUs {busy} isolated from the host (kernel's isolated CPUs now {}); everything else on {housekeeping}",
        read(&Path::new(ROOT).join("cpuset.cpus.isolated"))
            .unwrap_or_default()
            .trim()
    );
    let isolated = File::open(Path::new(ROOT).join("cpuset.cpus.isolated")).ok();
    Ok(Isolation {
        threads,
        undo,
        isolated,
    })
}

/// Hand `busy` down to `own` and make it the isolated partition `own/isolated`, everything of ours
/// moving to `own/housekeeping`.
fn partition(own: &Path, busy: &str, housekeeping: &str, undo: &mut Undo) -> Result<(), String> {
    // The ancestors, outermost first: from the root's child to `own`.
    let relative = own.strip_prefix(ROOT).map_err(|e| e.to_string())?;
    let mut ancestors = Vec::new();
    let mut at = PathBuf::from(ROOT);
    for part in relative.components() {
        at.push(part);
        ancestors.push(at.clone());
    }
    for dir in &ancestors {
        let parent = dir.parent().unwrap_or(Path::new(ROOT));
        write(&parent.join("cgroup.subtree_control"), "+cpuset")?;
        let file = dir.join("cpuset.cpus.exclusive");
        let was = read(&file)?;
        let held = Held::open(&file, &was)?;
        let mut cpus = parse(&was);
        cpus.extend(parse(busy));
        write(&file, &list(&cpus))?;
        undo.exclusive.push(held);
    }
    for (child, cpus) in [(HOUSEKEEPING, housekeeping), (ISOLATED, busy)] {
        let dir = own.join(child);
        if !dir.exists() {
            std::fs::create_dir(&dir)
                .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }
        write(&dir.join("cgroup.type"), "threaded")?;
        // Enabled in `own` only once it is a threaded domain, which a threaded child makes it.
        write(&own.join("cgroup.subtree_control"), "+cpuset")?;
        write(&dir.join("cpuset.cpus"), cpus)?;
    }
    let isolated = own.join(ISOLATED);
    undo.partition = vec![
        Held::open(&isolated.join("cpuset.cpus.partition"), "member")?,
        Held::open(&isolated.join("cpuset.cpus.exclusive"), "")?,
    ];
    write(&isolated.join("cpuset.cpus.exclusive"), busy)?;
    write(&isolated.join("cpuset.cpus.partition"), "isolated")?;
    let state = read(&isolated.join("cpuset.cpus.partition"))?;
    if state.trim() != "isolated" {
        return Err(format!(
            "the isolated partition did not take: {}",
            state.trim()
        ));
    }
    // Everything of ours (this process, FRR, the dataplane once started) to housekeeping.
    for pid in read(&own.join("cgroup.procs"))?.lines() {
        if let Err(e) = write(&own.join(HOUSEKEEPING).join("cgroup.procs"), pid) {
            warn!("{e}");
        }
    }
    Ok(())
}

/// Every IRQ that can be moved, and the default for new ones, to `housekeeping`.
fn keep_irqs(housekeeping: &str, undo: &mut Undo) {
    let default = Path::new("/proc/irq/default_smp_affinity");
    if let Ok(was) = read(default) {
        // The default is a mask, not a list.
        let mask = parse(housekeeping)
            .iter()
            .fold(vec![0u32; 64], |mut words, &cpu| {
                if let Some(w) = words.get_mut(cpu as usize / 32) {
                    *w |= 1 << (cpu % 32);
                }
                words
            });
        let last = mask.iter().rposition(|&w| w != 0).unwrap_or(0);
        let text = mask[..=last]
            .iter()
            .rev()
            .map(|w| format!("{w:08x}"))
            .collect::<Vec<_>>()
            .join(",");
        match Held::open(default, &was).and_then(|held| write(default, &text).map(|()| held)) {
            Ok(held) => undo.default_irq = Some(held),
            Err(e) => warn!("{e}"),
        }
    }
    let (mut moved, mut fixed) = (0, 0);
    if let Ok(entries) = std::fs::read_dir("/proc/irq") {
        for entry in entries.flatten() {
            let file = entry.path().join("smp_affinity_list");
            let Ok(was) = read(&file) else { continue };
            // Managed IRQs (and some others) refuse: they stay where the kernel put them.
            match Held::open(&file, &was) {
                Ok(held) if write(&file, housekeeping).is_ok() => {
                    undo.irqs.push(held);
                    moved += 1;
                }
                _ => fixed += 1,
            }
        }
    }
    info!("{moved} IRQ(s) kept to CPUs {housekeeping}; {fixed} the kernel would not move");
}

/// Put back what [`isolate`] changed outside our cgroup, and dissolve the partition, all through
/// descriptors held since.
fn put_back(undo: &Undo) {
    for held in &undo.partition {
        held.restore();
    }
    // Innermost first: a parent's exclusive CPUs must cover its children's.
    for held in undo.exclusive.iter().rev() {
        held.restore();
    }
    // IRQs freed since (the dataplane's own, once it has stopped) refuse with EIO: nothing to put
    // back there.
    let gone = undo
        .irqs
        .iter()
        .chain(&undo.default_irq)
        .filter(|held| held.put(&held.was).is_err())
        .count();
    if gone > 0 {
        info!("{gone} IRQ(s) not put back: freed since");
    }
}

impl Isolation {
    /// Give the CPUs back to the host.
    pub(crate) fn undo(&self) {
        use std::io::{Read, Seek};
        info!("undoing CPU isolation");
        put_back(&self.undo);
        let mut now = String::new();
        if let Some(mut file) = self.isolated.as_ref() {
            let _ = file.rewind().and_then(|()| file.read_to_string(&mut now));
        }
        info!(
            "CPU isolation undone (kernel's isolated CPUs now [{}])",
            now.trim()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{list, parse};

    #[test]
    fn cpu_lists_round_trip() {
        bolero::check!().with_type::<Vec<u8>>().for_each(|cpus| {
            let mut cpus: Vec<u32> = cpus.iter().map(|&c| u32::from(c)).collect();
            cpus.sort_unstable();
            cpus.dedup();
            assert_eq!(parse(&list(&cpus)), cpus);
        });
        assert_eq!(list(&[8, 9, 10, 23, 40]), "8-10,23,40");
    }
}
