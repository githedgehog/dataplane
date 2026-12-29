// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Docker container management for the host tier of `#[n_vm::test]` tests.

use std::path::{Path, PathBuf};

use bollard::models::{
    ContainerCreateBody, DeviceMapping, HostConfig, MountBindOptions, RestartPolicy,
    RestartPolicyNameEnum,
};
use bollard::query_parameters::{
    CreateContainerOptions, CreateImageOptionsBuilder, InspectContainerOptions,
    RemoveContainerOptionsBuilder, RemoveImageOptions, StartContainerOptions,
};
use n_vm_protocol::{
    CONTAINER_PLATFORM, ENV_ACCEL, ENV_BACKEND, ENV_IN_TEST_CONTAINER, ENV_MARKER_VALUE,
    ENV_WORKSPACE, LABEL_HOST_PID, LABEL_OWNER, LABEL_OWNER_VALUE, LABEL_TEST, ScratchRoots,
    VM_ENV_DIR, VM_ROOT_SHARE_PATH, VM_RUN_DIR, VM_TEST_BIN_DIR, VM_WORKSPACE_DIR,
};
use tokio::sync::oneshot;
use tokio_stream::StreamExt;
use tracing::warn;

use crate::backend::{BackendResolution, EffectiveBackend, is_cross_arch};
use crate::config::Accel;
use crate::error::ContainerError;

/// Resolves the host cargo workspace root to share with the guest.
///
/// Prefers [`ENV_WORKSPACE`]; otherwise walks up from the current directory
/// for a `Cargo.toml` declaring `[workspace]`.  The walk is required because
/// cargo runs a test with the working directory set to the *package* root,
/// while `file!()` is recorded relative to the *workspace* root.
///
/// Returns `None` when no workspace is found, which is not an error: a
/// caller outside a cargo workspace simply gets no `/workspace` in the
/// guest.
/// How long the fuzzing engine says this run's campaign will take, in whole
/// seconds.
///
/// Derived from the forwarded engine arguments rather than declared, because
/// nothing compiled into the test knows it: `cargo bolero test -T 10min`
/// chooses it at the command line, and the test binary learns it from
/// `BOLERO_LIBFUZZER_ARGS`.
///
/// The workspace remap does not apply -- this reads a duration, not a path --
/// so it deliberately looks at the raw value rather than at what
/// `write_forwarded_env` will carry into the guest.
fn engine_time_limit() -> Option<u64> {
    let args = std::env::var(n_vm_protocol::ENV_LIBFUZZER_ARGS).ok()?;
    n_vm_protocol::max_total_time(&args).map(|d| d.as_secs())
}

/// A share the host tier has decided to open.
///
/// The host half of [`crate::config::ActiveShare`]: this side knows the host
/// directory to bind-mount, the other side knows only what arrived.
struct ResolvedShare {
    share: n_vm_protocol::GuestShare,
    host_dir: PathBuf,
    guest_path: String,
}

/// Chooses which host directories a fuzz target may write to, and the one
/// it may only read.
///
/// The engine is asked first, and answers for both windows.  `cargo-bolero`
/// computes them from `--corpus-dir` and from its own `fuzz_dir()`
/// derivation, and puts them on the command line it hands to libfuzzer --
/// so they are already decided by the time this tier runs, and deriving
/// them independently here would mean reimplementing that derivation and
/// drifting from it.  That drift is exactly what broke persistence: `n-vm`
/// made `__fuzz__` writable while `just fuzz` pointed the corpus at
/// `.fuzz-corpus/<target>`, which the read-only share then served, so every
/// campaign started from `0 files found` and saved nothing.
///
/// Without an engine there is no command line to read, and the corpus falls
/// back to `bolero`'s own default beside the test.  There is no crashes
/// window in that case: the fallback directory encloses both.
///
/// Seed directories -- every positional after the first, and `replayed`, those
/// a test without an engine replays -- are only read.  Most need nothing: the
/// guest sees the workspace and the Nix store read-only, and a seed inside a
/// directory another share opens is read through that share.  The one left over gets the
/// read-only seeds window; a campaign kept outside the workspace has its
/// corpus read this way, by its merge and by a replay.
///
/// An ordinary VM test opens no window but that one: it may hold a property
/// too, with inputs to replay, but nothing in it asks to write.
///
/// The report has a window too, but no say in this plan; see
/// [`StagedReport`].
///
/// `engine` is passed in rather than read here so this stays a pure
/// function of its inputs, matching [`Accel::from_env`]'s convention -- a
/// test of it should not have to mutate the process environment.
///
/// # Errors
///
/// A test that asked for a corpus and cannot be given one is an error, not
/// a warning.  The guest has no way to report "I had no writable corpus" --
/// the write just lands on the read-only root share and surfaces as a bare
/// `ReadOnlyFilesystem` several tiers from the cause, which is how the
/// remapped-`file!()` bug hid.  So is more than one seed directory the
/// guest cannot see, which would otherwise surface as an engine reading an
/// empty directory.  And so is a directory to write to that holds the
/// workspace, all of which the guest could then write to.
fn plan_fuzz_shares(
    vm_config: &crate::config::VmConfig,
    engine: &str,
    replayed: &[PathBuf],
    workspace: &Path,
) -> Result<Vec<(n_vm_protocol::GuestShare, PathBuf)>, ContainerError> {
    if !vm_config.is_fuzz_target() {
        let seeds = unreachable_seeds(replayed.to_vec(), &[], workspace)?;
        return Ok(seeds
            .map(|dir| (n_vm_protocol::SEEDS_SHARE, dir))
            .into_iter()
            .collect());
    }
    let dirs = n_vm_protocol::fuzz_dirs(engine);
    let absolute = |dir: &str| absolute(Path::new(dir), workspace);

    let corpus = match dirs.corpus {
        Some(dir) => absolute(dir),
        None => {
            let (file, crate_dir) = vm_config.source_file.unwrap_or(("<none>", "<none>"));
            let rel = vm_config.corpus_rel_dir().ok_or_else(|| {
                ContainerError::CorpusDirUnresolvable {
                    file: file.to_owned(),
                    crate_dir: crate_dir.to_owned(),
                }
            })?;
            workspace.join(rel)
        }
    };

    let crashes = dirs.crashes.map(absolute).filter(|dir| *dir != corpus);
    for (share, dir) in [
        (n_vm_protocol::CORPUS_SHARE, Some(&corpus)),
        (n_vm_protocol::CRASHES_SHARE, crashes.as_ref()),
    ] {
        let Some(dir) = dir else { continue };
        if resolved(workspace).starts_with(resolved(dir)) {
            return Err(ContainerError::ShareHoldsWorkspace {
                role: share.role,
                dir: dir.clone(),
            });
        }
    }
    let open: Vec<&Path> = [Some(corpus.as_path()), crashes.as_deref()]
        .into_iter()
        .flatten()
        .collect();
    let seeds = dirs.seeds.iter().map(|dir| absolute(dir));
    let seeds = unreachable_seeds(seeds.chain(replayed.iter().cloned()), &open, workspace)?;

    // `GUEST_SHARES` order, which every tier relies on: the container
    // resolves in it, and the QEMU backend numbers chardevs by it.
    Ok([
        (n_vm_protocol::CORPUS_SHARE, Some(corpus)),
        (n_vm_protocol::CRASHES_SHARE, crashes),
        (n_vm_protocol::SEEDS_SHARE, seeds),
    ]
    .into_iter()
    .filter_map(|(share, dir)| dir.map(|dir| (share, dir)))
    .collect())
}

/// The one of `seeds` that the guest sees neither in the workspace, the Nix
/// store nor the `open` directories, if there is one.
///
/// # Errors
///
/// [`ContainerError::SeedsUnreachable`] if there are several: there is one
/// window for them.
fn unreachable_seeds(
    seeds: impl IntoIterator<Item = PathBuf>,
    open: &[&Path],
    workspace: &Path,
) -> Result<Option<PathBuf>, ContainerError> {
    let mut shown = vec![workspace, Path::new(n_vm_protocol::NIX_STORE_DIR)];
    shown.extend(open);
    let mut dirs: Vec<PathBuf> = seeds
        .into_iter()
        .filter(|dir| !shown.iter().any(|base| shows(base, dir)))
        .collect();
    dirs.sort();
    dirs.dedup();
    if dirs.len() > 1 {
        return Err(ContainerError::SeedsUnreachable { dirs });
    }
    Ok(dirs.pop())
}

/// Whether a guest that is shown `base` finds `dir` in it.
///
/// Not if a symlink leads there: what the link names is probably not in the
/// guest, and an engine takes a directory it cannot read for an empty one.
fn shows(base: &Path, dir: &Path) -> bool {
    // Every path is under the empty one, which stands for no workspace.
    if base.as_os_str().is_empty() {
        return false;
    }
    let Ok(rel) = dir.strip_prefix(base) else {
        return false;
    };
    resolved(dir) == resolved(base).join(rel)
}

/// `path` from the workspace, the guest's working directory, and without `.` or
/// `..`.
///
/// The guest may see each parent of a path somewhere else, so `..` would lead it
/// astray. Other symlinks stay, for [`shows`] to find. The result is the same
/// once the directory exists: it is asked for before that and after.
fn absolute(path: &Path, workspace: &Path) -> PathBuf {
    use std::path::Component;
    let path = workspace.join(path);
    path.components().fold(PathBuf::new(), |mut out, c| {
        if c == Component::ParentDir {
            // The parent of what a symlink names, not of the symlink.
            out = resolved(&out);
            out.pop();
        } else {
            out.push(c);
        }
        out
    })
}

/// `path` with the symlinks in as much of it as exists followed.
fn resolved(path: &Path) -> PathBuf {
    path.canonicalize()
        .unwrap_or_else(|_| match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => resolved(parent).join(name),
            _ => path.to_owned(),
        })
}

/// What the guest gets for `value`, that of the variable `name`: `dirs` pairs
/// the directories it sees with where it sees them, for
/// [`n_vm_protocol::remap_paths`].
///
/// Each directory that the shares were planned for is made [`absolute`], as it
/// was for the plan, and then rewritten by itself: the workspace may have a
/// space in its path, which would split it in the engine's arguments.
fn guest_value(name: &str, value: &str, workspace: &Path, dirs: &[(&str, &str)]) -> String {
    let remap = |value: &str| n_vm_protocol::remap_paths(value, dirs);
    if workspace.as_os_str().is_empty() {
        return remap(value);
    }
    let dir = |dir: &str| remap(&absolute(Path::new(dir), workspace).to_string_lossy());
    match name {
        n_vm_protocol::ENV_CORPUS_DIRS => value
            .split(':')
            .filter(|path| !path.is_empty())
            .map(dir)
            .collect::<Vec<_>>()
            .join(":"),
        n_vm_protocol::ENV_LIBFUZZER_ARGS => value
            .split_whitespace()
            .map(
                |arg| match arg.strip_prefix(n_vm_protocol::ARTIFACT_PREFIX_FLAG) {
                    Some(prefix) if !prefix.is_empty() => {
                        let (parent, file) = n_vm_protocol::split_artifact_prefix(prefix);
                        let parent = dir(parent);
                        let parent = parent.trim_end_matches('/');
                        format!("{}{parent}/{file}", n_vm_protocol::ARTIFACT_PREFIX_FLAG)
                    }
                    _ if arg.starts_with('-') => remap(arg),
                    _ => dir(arg),
                },
            )
            .collect::<Vec<_>>()
            .join(" "),
        _ => remap(value),
    }
}

/// Where the guest mounts a share of `host_dir`: over its read-only self if the
/// workspace shows it, and otherwise where there can be a mount point.
///
/// The kernel command line carries the path, so one with whitespace in it goes
/// there too.  So do the shares whose files the guest is told of by their guest
/// path alone: nothing looks for those in the workspace.
fn guest_path(share: n_vm_protocol::GuestShare, host_dir: &Path, workspace: &Path) -> String {
    let elsewhere = format!("{}/{}", n_vm_protocol::GUEST_SHARES_DIR, share.role);
    if [n_vm_protocol::REPORT_SHARE, n_vm_protocol::COVERAGE_SHARE].contains(&share) {
        return elsewhere;
    }
    match host_dir.strip_prefix(workspace) {
        // Joining an empty path would add a separator.
        Ok(rel) if rel.as_os_str().is_empty() => format!("/{VM_WORKSPACE_DIR}"),
        Ok(rel)
            if shows(workspace, host_dir)
                && !rel.to_string_lossy().contains(char::is_whitespace) =>
        {
            format!("/{VM_WORKSPACE_DIR}/{}", rel.display())
        }
        _ => elsewhere,
    }
}

/// The directory a guest writes bolero's report to, on its way to where
/// `BOLERO_REPORT` wants it.
///
/// Writing a report takes a writable directory, and the one it is wanted in
/// may hold anything: for `BOLERO_REPORT=$PWD/report.json`, the checkout the
/// guest must not write to.  So the guest gets this one, with nothing else in
/// it, and dropping this moves the report on.  That is the end of the run,
/// however it ends but by `SIGKILL`; `std::process::exit` runs no destructors
/// and needs this dropped first.  A report that cannot be moved stays here.
struct StagedReport {
    dir: PathBuf,
    destination: PathBuf,
}

impl StagedReport {
    /// The report's name in the staging directory.
    const FILE: &str = "report.json";

    /// Stages the report that `value`, that of `BOLERO_REPORT`, asks for, if
    /// it does, in a new directory `dir`.
    ///
    /// One for `/dev/stdout` too: what the guest prints there reaches the host
    /// among the rest of the test's output, with a tag before each line.
    fn new(value: &str, workspace: &Path, dir: PathBuf) -> Result<Option<Self>, ContainerError> {
        // Relative to the workspace, the guest's working directory.
        let destination = Self::follow(workspace.join(value));
        if value.is_empty() {
            return Ok(None);
        }
        if destination.is_symlink() && Stream::named_by(&destination).is_none() {
            let source = nix::errno::Errno::ELOOP.into();
            return Err(Self::error(&destination, source));
        }
        // What an earlier process with this ID left is not this run's.
        let _ = std::fs::remove_dir_all(&dir);
        for path in [destination.parent(), dir.parent()].into_iter().flatten() {
            std::fs::create_dir_all(path).map_err(|e| Self::error(path, e))?;
        }
        std::fs::create_dir(&dir).map_err(|e| Self::error(&dir, e))?;
        Ok(Some(Self { dir, destination }))
    }

    fn error(path: &Path, source: std::io::Error) -> ContainerError {
        ContainerError::ShareDirCreate {
            role: n_vm_protocol::REPORT_SHARE.role,
            path: path.to_owned(),
            source,
        }
    }

    /// What `path` names once its symlinks are followed, whether or not that
    /// exists yet, or the stream they lead to.
    fn follow(mut path: PathBuf) -> PathBuf {
        // As many links as Linux follows.
        for _ in 0..40 {
            if Stream::named_by(&path).is_some() {
                break;
            }
            let Ok(target) = std::fs::read_link(&path) else {
                break;
            };
            path = path.parent().map_or(target.clone(), |dir| dir.join(target));
        }
        path
    }

    /// Moves the report, if the guest wrote one, to its destination, as bolero
    /// would have written it there: whole if that is a file, and otherwise,
    /// for a pipe or a device, by writing to it.
    fn deliver(&self) -> std::io::Result<()> {
        let staged = self.dir.join(Self::FILE);
        // Not through a link: the guest made this file, and could have it name
        // one of the host's.
        match std::fs::symlink_metadata(&staged) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => return Err(std::io::Error::other("the guest's report is not a file")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
        let destination = &self.destination;
        let stream = if let Some(stream) = Stream::named_by(destination) {
            Some(stream.open(destination)?)
        } else if std::fs::metadata(destination).is_ok_and(|there| !there.is_file()) {
            Some(std::fs::File::options().write(true).open(destination)?)
        } else {
            None
        };
        if let Some(mut out) = stream {
            return std::io::Write::write_all(&mut out, &std::fs::read(&staged)?);
        }
        // A copy, since the two may be on different filesystems.
        let (partial, mut out) = Self::partial(destination)?;
        std::fs::File::open(&staged)
            .and_then(|mut report| std::io::copy(&mut report, &mut out))
            .and_then(|_| std::fs::rename(&partial, destination))
            .inspect_err(|_| {
                let _ = std::fs::remove_file(&partial);
            })
    }

    /// Creates a file beside `destination` that no other run writes to and that
    /// was not there before.
    fn partial(destination: &Path) -> std::io::Result<(PathBuf, std::fs::File)> {
        let mut attempt = 0u32;
        loop {
            let mut path = destination.to_owned().into_os_string();
            path.push(format!(".{}-{attempt}.partial", std::process::id()));
            match std::fs::File::create_new(&path) {
                Ok(file) => return Ok((path.into(), file)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => attempt += 1,
                Err(e) => return Err(e),
            }
        }
    }
}

/// A path that names an open file by its descriptor, as bolero tells it from
/// one that names a file.
enum Stream {
    /// Open in this process.
    Own(std::os::fd::RawFd),
    /// Open in another one.
    Other,
}

impl Stream {
    fn named_by(path: &Path) -> Option<Self> {
        let path = path.to_str()?;
        let (own, fd) = match path {
            "/dev/stdout" => (true, "1"),
            "/dev/stderr" => (true, "2"),
            _ => match path.strip_prefix("/dev/fd/") {
                Some(fd) => (true, fd),
                None => {
                    let (process, fd) = path.strip_prefix("/proc/")?.split_once("/fd/")?;
                    let own = matches!(process, "self" | "thread-self")
                        || process.parse() == Ok(std::process::id());
                    (own, fd)
                }
            },
        };
        let fd = fd.parse().ok().filter(|fd| *fd >= 0)?;
        Some(if own { Self::Own(fd) } else { Self::Other })
    }

    /// Opens the stream that `path` names, to write after what is there.
    ///
    /// Opening the path anew would start at the beginning of a file, over what
    /// was written through the descriptor.  A duplicate of one of this process's
    /// shares its offset, so that what comes next follows the report, too.
    fn open(&self, path: &Path) -> std::io::Result<std::fs::File> {
        use nix::libc::{F_DUPFD_CLOEXEC, F_GETFD, FD_CLOEXEC, fcntl};
        let Self::Own(fd) = *self else {
            return std::fs::File::options().append(true).open(path);
        };
        // By number, since a `BorrowedFd` may only name an open descriptor.
        // SAFETY: this reads a flag, or fails if `fd` is not open.
        let flags = unsafe { fcntl(fd, F_GETFD) };
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // The user's came here through an `exec`.  One that would not survive
        // that is this process's own, such as its connection to Docker.
        if flags & FD_CLOEXEC != 0 {
            return Err(nix::errno::Errno::EBADF.into());
        }
        // SAFETY: this makes a new descriptor, or fails if `fd` is not open.
        let copy = unsafe { fcntl(fd, F_DUPFD_CLOEXEC, 0) };
        if copy < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: just opened, and nothing else has it.
        let copy = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(copy) };
        Ok(copy.into())
    }
}

impl Drop for StagedReport {
    fn drop(&mut self) {
        if let Err(e) = self.deliver() {
            eprintln!(
                "n-vm: could not write the report to {}: {e}; what the guest wrote is in {}",
                self.destination.display(),
                self.dir.display()
            );
            return;
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Creates the planned directories and works out where the guest sees them.
///
/// # Errors
///
/// Propagates [`plan_fuzz_shares`], and reports a directory that cannot
/// be created.  A seed directory that does not exist opens no window: the
/// engine finds it missing in the guest just as it would outside one.
fn resolve_shares(
    vm_config: &crate::config::VmConfig,
    test_name: &str,
    report: Option<&StagedReport>,
) -> Result<Vec<ResolvedShare>, ContainerError> {
    let workspace = workspace_root();
    if vm_config.is_fuzz_target() && workspace.is_none() {
        return Err(ContainerError::CorpusWithoutWorkspace);
    }
    let workspace = workspace.unwrap_or_default();

    // The raw values, before `write_forwarded_env` rewrites them: these are
    // host paths, and this tier is the only one that can act on them.
    let engine = std::env::var(n_vm_protocol::ENV_LIBFUZZER_ARGS).unwrap_or_default();
    let replayed = std::env::var_os(n_vm_protocol::ENV_CORPUS_DIRS).unwrap_or_default();
    let replayed: Vec<PathBuf> = std::env::split_paths(&replayed)
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(|dir| absolute(&dir, &workspace))
        .filter(|dir| dir.is_absolute() && dir.is_dir())
        .collect();

    // `GUEST_SHARES` order again.
    let mut planned: Vec<_> = report
        .map(|report| (n_vm_protocol::REPORT_SHARE, report.dir.clone()))
        .into_iter()
        .collect();
    planned.extend(plan_fuzz_shares(vm_config, &engine, &replayed, &workspace)?);
    let coverage = std::env::var(n_vm_protocol::ENV_LLVM_PROFILE_FILE).unwrap_or_default();
    if let Some(dir) = coverage_dir(&coverage, test_name) {
        // A test does not need its coverage to pass.
        match create_container_profile(&dir) {
            Ok(()) => planned.push((n_vm_protocol::COVERAGE_SHARE, dir)),
            Err(e) => eprintln!(
                "n-vm: no coverage from the container or the guest: cannot write to {}: {e}",
                dir.display()
            ),
        }
    }

    planned
        .into_iter()
        .filter(|(share, host_dir)| share.writable || host_dir.is_dir())
        .map(|(share, host_dir)| {
            // Created here, as the invoking user: the guest sees the
            // workspace read-only and so cannot create it, and creating it
            // here keeps ownership right without relying on virtiofsd's uid
            // squashing for the directory itself.
            if share.writable {
                std::fs::create_dir_all(&host_dir).map_err(|source| {
                    ContainerError::ShareDirCreate {
                        role: share.role,
                        path: host_dir.clone(),
                        source,
                    }
                })?;
            }
            Ok(ResolvedShare {
                share,
                guest_path: guest_path(share, &host_dir, &workspace),
                host_dir,
            })
        })
        .collect()
}

/// The directory a VM test's container tier and guest write their coverage
/// profiles to, if this is a coverage run: one of its own, under the
/// directory of `profile_file` (the value of `LLVM_PROFILE_FILE`), so that
/// tests running at once never share a file.  `llvm-profdata` merges what
/// it finds there with the host's profiles.
///
/// A relative `profile_file` is the profile runtime's, resolved against this
/// process's working directory, as the host tier's own profile is.
/// `/dev/null` asks for no profile.
fn coverage_dir(profile_file: &str, test_name: &str) -> Option<PathBuf> {
    if profile_file == "/dev/null" {
        return None;
    }
    let dir = Path::new(n_vm_protocol::coverage_dir(profile_file)?);
    let dir = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(dir)
    };
    let test: String = test_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    Some(
        dir.join("vm")
            .join(format!("{test}-{}", std::process::id())),
    )
}

/// Creates `dir` and the file in it that the container tier writes its profile
/// to, so that the host user owns it.  The container tier runs as root and
/// writes through the bind mount, with no virtiofsd to give the file the host
/// user; the profile runtime rewrites a file that exists in place, owner and
/// all.
fn create_container_profile(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(n_vm_protocol::COVERAGE_CONTAINER_FILE);
    std::fs::create_dir_all(dir)?;
    std::fs::write(&path, b"")?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
}

fn workspace_root() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var(ENV_WORKSPACE) {
        let path = PathBuf::from(dir);
        return path.canonicalize().ok().or(Some(path));
    }

    let cwd = std::env::current_dir().ok()?;
    cwd.ancestors()
        .find(|dir| {
            let manifest = dir.join("Cargo.toml");
            std::fs::read_to_string(&manifest).is_ok_and(|text| {
                text.lines()
                    .any(|line| line.trim_start().starts_with("[workspace"))
            })
        })
        .map(Path::to_path_buf)
}

/// Linux capabilities required inside the test container.
const REQUIRED_CAPS: [&str; 16] = [
    "SETPCAP",          // modify own capability bounding set (capset(2))
    "SETUID",           // virtiofsd UID mapping (--translate-uid)
    "SETGID",           // drop supplemental groups (setgroups(2))
    "CHOWN",            // serve chown/fchown FUSE ops
    "DAC_OVERRIDE",     // bypass file read/write/execute permission checks
    "DAC_READ_SEARCH",  // bypass directory read and execute permission checks
    "FOWNER",           // bypass checks requiring file UID == process UID
    "FSETID",           // preserve set-user-ID / set-group-ID bits
    "MKNOD",            // serve mknod FUSE ops (device special files)
    "SETFCAP",          // serve file-capability xattrs
    "SYS_RESOURCE",     // override RLIMIT_NOFILE (--rlimit-nofile=0)
    "SYS_RAWIO",        // raw I/O port access (af-packet, DPDK)
    "IPC_LOCK",         // mlock hugepage-backed guest memory
    "NET_ADMIN",        // tap device creation, interface configuration
    "NET_RAW",          // raw socket access in network tests
    "NET_BIND_SERVICE", // vsock listeners
];

/// Device nodes that must be mapped into the container.
const REQUIRED_DEVICES: [&str; 4] = [
    "/dev/kvm",         // to launch VMs
    "/dev/vhost-vsock", // for vsock communication with the VM
    "/dev/vhost-net",   // for vhost-net backed network interfaces
    "/dev/net/tun",     // for tap device creation
];

/// The result of running a test inside a Docker container.
#[derive(Debug)]
pub struct ContainerTestResult {
    /// The exit code of the container's main process, if available.
    pub exit_code: Option<i64>,
}

/// The outcome of the host tier: the test ran in a container, or it was
/// skipped because the requested backend cannot run on this host.
#[derive(Debug)]
pub enum ContainerOutcome {
    /// The test ran; carries the container's exit status.
    Ran(ContainerTestResult),
    /// The test was skipped (e.g. cloud-hypervisor requested for a
    /// cross-architecture guest).  `reason` is shown to the developer.
    Skipped {
        /// Human-readable explanation for the skip.
        reason: String,
    },
}

/// Parameters that vary per test invocation.
struct ContainerParams {
    /// Full path to the test binary (e.g. `/path/to/deps/my_test-abc123`).
    bin_path: PathBuf,
    /// Canonicalized directory that contains the test binary.
    bin_dir: PathBuf,
    /// Fully-qualified test name (e.g. `module::test_name`).
    test_name: String,
    /// Effective UID of the calling process.
    uid: nix::unistd::Uid,
    /// Effective GID of the calling process.
    gid: nix::unistd::Gid,
    /// Groups owning required device nodes and the Docker socket.
    device_groups: Vec<nix::unistd::Gid>,
    /// Resolved `testroot` and `vmroot` directories.
    scratch_roots: ScratchRoots,
}

impl ContainerParams {
    /// Resolves all parameters needed to configure the test container.
    ///
    /// # Errors
    ///
    /// Returns a [`ContainerError`] if any filesystem lookup or validation
    /// step fails.
    fn resolve<F: FnOnce()>() -> Result<Self, ContainerError> {
        let identity = crate::test_identity::TestIdentity::resolve::<F>();
        let test_name = identity.test_name;

        let bin_path =
            std::fs::read_link("/proc/self/exe").map_err(ContainerError::BinaryPathRead)?;

        let bin_parent = bin_path
            .parent()
            .ok_or_else(|| ContainerError::NoParentDirectory {
                path: bin_path.clone(),
            })?;

        let bin_dir =
            std::fs::canonicalize(bin_parent).map_err(ContainerError::BinaryPathCanonicalize)?;

        // Docker mount sources, targets, and commands require UTF-8 strings.
        if bin_dir.to_str().is_none() {
            return Err(ContainerError::NonUtf8Path { path: bin_dir });
        }
        if bin_path.to_str().is_none() {
            return Err(ContainerError::NonUtf8Path { path: bin_path });
        }

        let device_groups = Self::resolve_device_groups()?;

        let scratch_roots = ScratchRoots::resolve().map_err(ContainerError::ScratchRootResolve)?;

        Ok(Self {
            bin_path,
            bin_dir,
            test_name: test_name.to_owned(),
            uid: nix::unistd::getuid(),
            gid: nix::unistd::getgid(),
            device_groups,
            scratch_roots,
        })
    }

    /// Resolves the groups that own [`REQUIRED_DEVICES`] and the Docker socket.
    ///
    /// # Errors
    ///
    /// Returns [`ContainerError::DeviceNotAccessible`] if any required
    /// device or the Docker socket cannot be `stat`'d.
    fn resolve_device_groups() -> Result<Vec<nix::unistd::Gid>, ContainerError> {
        use std::os::unix::fs::MetadataExt;

        // Non-Unix Docker endpoints have no local socket group to add.
        let docker_socket_path: Option<String> = match std::env::var("DOCKER_HOST") {
            Ok(host) => match host.strip_prefix("unix://") {
                Some(path) => Some(path.to_string()),
                // Non-Unix schemes (e.g. tcp://) have no local socket.
                None if host.contains("://") => None,
                // Bare path with no scheme -- treat as a Unix socket path.
                None => Some(host),
            },
            Err(_) => Some("/var/run/docker.sock".into()),
        };

        let required_files: Vec<String> = REQUIRED_DEVICES
            .iter()
            .map(|&s| s.to_string())
            .chain(docker_socket_path)
            .collect();

        let mut groups: Vec<nix::unistd::Gid> = required_files
            .iter()
            .map(|path| {
                std::fs::metadata(path)
                    .map(|m| nix::unistd::Gid::from_raw(m.gid()))
                    .map_err(|source| ContainerError::DeviceNotAccessible {
                        path: PathBuf::from(path),
                        source,
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;

        groups.sort_unstable_by_key(|g| g.as_raw());
        groups.dedup_by_key(|g| g.as_raw());
        Ok(groups)
    }

    /// Returns the test binary path as a UTF-8 string slice.
    fn bin_path_str(&self) -> &str {
        self.bin_path
            .to_str()
            .expect("validated as UTF-8 in resolve()")
    }

    /// Returns the test binary directory as a UTF-8 string slice.
    fn bin_dir_str(&self) -> &str {
        self.bin_dir
            .to_str()
            .expect("validated as UTF-8 in resolve()")
    }

    /// Builds the [`ContainerCreateBody`] for this test invocation.
    ///
    /// `backend` and `accel` are the host-tier-resolved choices, passed to
    /// the container tier via [`ENV_BACKEND`] / [`ENV_ACCEL`] so it can
    /// dispatch to the right hypervisor without a compile-time pick.
    fn build_config(
        &self,
        backend: EffectiveBackend,
        accel: Accel,
        qemu_user: Option<&str>,
        shares: &[ResolvedShare],
        env_host_dir: Option<&Path>,
    ) -> ContainerCreateBody {
        ContainerCreateBody {
            entrypoint: None,
            cmd: Some(self.build_test_command(qemu_user)),
            network_disabled: Some(true),
            // Let `n-vm-reap` identify containers left behind by SIGKILL.
            labels: Some(
                [
                    (LABEL_OWNER.to_owned(), LABEL_OWNER_VALUE.to_owned()),
                    (LABEL_TEST.to_owned(), self.test_name.clone()),
                    (LABEL_HOST_PID.to_owned(), std::process::id().to_string()),
                ]
                .into_iter()
                .collect(),
            ),
            env: Some(
                vec![
                    format!("{ENV_IN_TEST_CONTAINER}={ENV_MARKER_VALUE}"),
                    format!("{ENV_BACKEND}={}", backend.as_env()),
                    format!("{ENV_ACCEL}={}", accel.as_env()),
                    format!("{}={}", n_vm_protocol::ENV_HOST_UID, self.uid.as_raw()),
                    format!("{}={}", n_vm_protocol::ENV_HOST_GID, self.gid.as_raw()),
                    "RUST_BACKTRACE=1".into(),
                ]
                .into_iter()
                // Forwarded only when set: an absent variable must leave the
                // container tier on the manifest's default rather than on an
                // empty string that names no profile.
                .chain(
                    std::env::var(n_vm_protocol::ENV_PROFILE)
                        .ok()
                        .filter(|v| !v.is_empty())
                        .map(|v| format!("{}={v}", n_vm_protocol::ENV_PROFILE)),
                )
                // How long the engine says the guest's work will take.  Read
                // from *this* tier's environment because that is where the
                // fuzz supervisor set it; the container tier never sees the
                // invocation that chose it.  Absent when nothing declared
                // one, which leaves the VM budget exactly where it was.
                .chain(
                    engine_time_limit()
                        .map(|secs| format!("{}={secs}", n_vm_protocol::ENV_ENGINE_TIME_LIMIT)),
                )
                // The VM timeout multiplier, for the same reason as the line
                // above: the tier that computes the timeout runs *inside* this
                // container, and a container's environment is this list and
                // nothing else. Set on the host and not carried here, it reads
                // as having no effect at all -- which is what a coverage run
                // saw, its unit tests seeing 180s while the guest it launched
                // was still shot at 60s.
                .chain(
                    std::env::var(n_vm_protocol::ENV_OVERHEAD_SCALE)
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                        .map(|v| format!("{}={v}", n_vm_protocol::ENV_OVERHEAD_SCALE)),
                )
                // Where each window lands in the guest.  Only the
                // host tier can know this: the guest path is a host path put
                // through the workspace remap, and the container has never
                // seen the host's workspace.
                .chain(
                    shares
                        .iter()
                        .map(|active| format!("{}={}", active.share.env_key, active.guest_path)),
                )
                // A coverage build's container tier writes its profile through
                // the coverage share's bind mount, to the file the host tier
                // made for it.
                .chain(
                    shares
                        .iter()
                        .any(|active| active.share == n_vm_protocol::COVERAGE_SHARE)
                        .then(|| {
                            format!(
                                "{}={}/{}",
                                n_vm_protocol::ENV_LLVM_PROFILE_FILE,
                                n_vm_protocol::COVERAGE_SHARE_PATH,
                                n_vm_protocol::COVERAGE_CONTAINER_FILE,
                            )
                        }),
                )
                // Same "only when set" discipline: virtiofsd runs in this
                // tier, so the override has to reach it here.
                .chain(
                    std::env::var(n_vm_protocol::ENV_VIRTIOFS_CACHE)
                        .ok()
                        .filter(|v| !v.is_empty())
                        .map(|v| format!("{}={v}", n_vm_protocol::ENV_VIRTIOFS_CACHE)),
                )
                .collect(),
            ),
            user: Some("0:0".into()),
            host_config: Some(HostConfig {
                devices: Some(Self::build_device_mappings()),
                group_add: Some(
                    self.device_groups
                        .iter()
                        .map(|g| g.as_raw().to_string())
                        .collect(),
                ),
                init: Some(true),
                network_mode: Some("none".into()),
                restart_policy: Some(RestartPolicy {
                    name: Some(RestartPolicyNameEnum::NO),
                    ..Default::default()
                }),
                auto_remove: Some(false),
                readonly_rootfs: Some(true),
                mounts: Some(self.build_mounts(shares, env_host_dir)),
                tmpfs: Some(self.build_tmpfs()),
                privileged: Some(false),
                cap_add: Some(REQUIRED_CAPS.iter().map(|&c| c.into()).collect()),
                cap_drop: Some(vec!["ALL".into()]),
                // QEMU needs AF_VSOCK sockets, and virtiofsd needs FUSE
                // operations Docker's default seccomp/AppArmor profiles block.
                security_opt: Some(vec![
                    "seccomp=unconfined".into(),
                    "apparmor=unconfined".into(),
                ]),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// Builds Docker device mappings from [`REQUIRED_DEVICES`].
    fn build_device_mappings() -> Vec<DeviceMapping> {
        REQUIRED_DEVICES
            .iter()
            .map(|&path| DeviceMapping {
                path_on_host: Some(path.into()),
                path_in_container: Some(path.into()),
                cgroup_permissions: Some("rwm".into()),
            })
            .collect()
    }

    /// Builds the test binary command line for the container entrypoint.
    ///
    /// When `qemu_user` is `Some`, the binary is a foreign architecture
    /// relative to the container, so it is run under that user-mode QEMU
    /// interpreter -- mirroring how `scripts/test-runner.sh` wraps the
    /// host-tier invocation (`qemu-<arch> <bin> ...`).  The interpreter is
    /// an absolute `/nix/store` path, available in the container via the
    /// bind-mounted store, so no host `binfmt_misc` registration is needed.
    fn build_test_command(&self, qemu_user: Option<&str>) -> Vec<String> {
        let mut cmd = Vec::new();
        if let Some(interp) = qemu_user {
            cmd.push(interp.to_owned());
        }
        cmd.extend([
            self.bin_path_str().to_owned(),
            self.test_name.clone(),
            "--exact".into(),
            "--no-capture".into(),
            "--format=terse".into(),
        ]);
        cmd
    }

    /// Builds the bind mounts for the test binary directory.
    fn build_mounts(
        &self,
        shares: &[ResolvedShare],
        env_host_dir: Option<&Path>,
    ) -> Vec<bollard::models::Mount> {
        Self::build_mounts_in(
            n_vm_protocol::host_share_dir().as_deref(),
            self,
            shares,
            env_host_dir,
        )
    }

    /// [`build_mounts`](Self::build_mounts) with the host share given rather
    /// than read from the environment.
    ///
    /// Split out because the share is process-wide state that changes every
    /// mount source: a test asserting a source cannot be correct both with and
    /// without it, and CI sets it for the whole job.
    fn build_mounts_in(
        share: Option<&str>,
        params: &Self,
        shares: &[ResolvedShare],
        env_host_dir: Option<&Path>,
    ) -> Vec<bollard::models::Mount> {
        let this = params;
        let bin_dir = this.bin_dir_str();
        let mut mounts = vec![
            Self::read_only_bind_mount(bin_dir, bin_dir.to_owned()),
            Self::read_only_bind_mount(bin_dir, format!("{VM_ROOT_SHARE_PATH}/{VM_TEST_BIN_DIR}")),
        ];

        // The forwarded environment, read-only: the guest only reads it, and
        // the root share is served `--readonly` regardless.  A directory
        // rather than the file itself, because the `vmroot` derivation can
        // only pre-create a directory as a mount point.
        if let Some(env_dir) = env_host_dir
            && let Some(env_dir) = env_dir.to_str()
        {
            mounts.push(Self::read_only_bind_mount(
                env_dir,
                format!("{VM_ROOT_SHARE_PATH}/{VM_ENV_DIR}"),
            ));
        }

        mounts.extend(Self::build_scratch_mounts_in(
            share,
            &this.scratch_roots,
            shares,
        ));

        Self::parents_first(mounts)
    }

    fn parents_first(mut mounts: Vec<bollard::models::Mount>) -> Vec<bollard::models::Mount> {
        mounts.sort_by_key(|mount| {
            mount.target.as_deref().map_or(0, |target| {
                target.split('/').filter(|s| !s.is_empty()).count()
            })
        });
        mounts
    }

    /// A directory for what this run hands its container, `kind` of it, and
    /// under a name of its own: nextest runs each test in its own process and
    /// several containers are created in parallel, so a shared one would race.
    ///
    /// Under `<share>/tmp` when a host share is configured, else the ordinary
    /// temporary directory: this path is a bind mount source, so the daemon
    /// has to be able to resolve it, and a container-local /tmp is exactly
    /// what it cannot.  Getting this wrong is silent in the worst way -- the
    /// daemon would create an empty directory and the guest would come up with
    /// no environment at all, which nothing else can report.
    fn handover_dir(&self, kind: &str) -> PathBuf {
        let parent = match n_vm_protocol::host_share_dir() {
            Some(share) => PathBuf::from(share).join(n_vm_protocol::HOST_SHARE_TMP_SUBDIR),
            None => std::env::temp_dir(),
        };
        parent.join(format!(
            "n-vm-{kind}-{}-{}",
            std::process::id(),
            self.test_name.replace("::", "_"),
        ))
    }

    /// What the guest gets of `vars`, this process's environment, sorted.
    ///
    /// `extra` is the value of `N_VM_FORWARD_ENV`.
    fn forwarded_vars(
        vars: impl Iterator<Item = (String, String)>,
        extra: Option<&str>,
        workspace: &Path,
        rss_limit_mib: Option<u32>,
        shares: &[ResolvedShare],
    ) -> Vec<(String, String)> {
        // Values are rewritten, not just carried. A forwarded variable that names a host path
        // points nowhere in the guest, where the workspace lives at `/workspace` rather than at
        // whatever it is called here, and a share from outside it somewhere else again -- see
        // `remap_workspace_paths`, and `BOLERO_LIBFUZZER_ARGS` for why it matters.
        let guest_workspace = format!("/{VM_WORKSPACE_DIR}");
        let mut dirs = vec![(
            workspace.to_str().unwrap_or_default(),
            guest_workspace.as_str(),
        )];
        dirs.extend(
            shares
                .iter()
                .filter_map(|active| Some((active.host_dir.to_str()?, active.guest_path.as_str()))),
        );
        let mut vars: Vec<(String, String)> = vars
            .filter(|(name, _)| n_vm_protocol::is_forwarded(name, extra))
            .map(|(name, value)| {
                let value = guest_value(&name, &value, workspace, &dirs);
                // The one forwarded value this tier reads rather than carries. A libfuzzer
                // command line can ask the fuzzer to supervise copies of itself, which in the
                // guest means `system(3)` against a root that has no shell -- see
                // `strip_multiprocess_flags`.
                let value = if name == n_vm_protocol::ENV_LIBFUZZER_ARGS {
                    let value = n_vm_protocol::strip_multiprocess_flags(&value);
                    // The other thing this tier decides rather than carries.
                    // libfuzzer's default `-rss_limit_mb` is twice the
                    // default guest, so it is the guest kernel that notices
                    // the growth first -- and it kills the engine, which
                    // loses the input that caused it.
                    match rss_limit_mib {
                        Some(limit) => n_vm_protocol::with_rss_limit(&value, limit),
                        None => value,
                    }
                } else {
                    value
                };
                (name, value)
            })
            .collect();
        // The host's path for it.  Only a fuzz target gets a share for its
        // report, and another test that holds a property could not write there.
        vars.retain(|(name, _)| name != n_vm_protocol::ENV_REPORT);
        // Not carried but chosen: the guest writes its profiles and its
        // report to its mounts of their shares, not where the host would.
        for active in shares {
            let (name, file) = match active.share {
                n_vm_protocol::COVERAGE_SHARE => (
                    n_vm_protocol::ENV_LLVM_PROFILE_FILE,
                    n_vm_protocol::COVERAGE_GUEST_PATTERN,
                ),
                n_vm_protocol::REPORT_SHARE => (n_vm_protocol::ENV_REPORT, StagedReport::FILE),
                _ => continue,
            };
            vars.retain(|(var, _)| var != name);
            vars.push((name.to_owned(), format!("{}/{file}", active.guest_path)));
        }
        // Stable order, so the same environment produces the same bytes and
        // this stays out of the way when diffing a failing run against a
        // passing one.
        vars.sort();
        vars
    }

    /// Writes the variables this tier should carry into the guest, returning
    /// the host directory to bind-mount at [`VM_ENV_DIR`].
    ///
    /// `Ok(None)` when there is nothing to forward, so the ordinary case
    /// adds no file and no mount.
    ///
    /// # Errors
    ///
    /// Returns [`ContainerError::EnvFileWrite`] if the file cannot be
    /// written.  Deliberately an error rather than a warning that carries
    /// on, per `development/code/error-handling.md`: the guest cannot report
    /// "I was given no environment", and a bolero test that loses
    /// `BOLERO_LIBFUZZER_ARGS` does not fail -- it quietly stops fuzzing and
    /// still passes.  This is the only place the loss is visible.
    fn write_forwarded_env(
        &self,
        rss_limit_mib: Option<u32>,
        shares: &[ResolvedShare],
    ) -> Result<Option<PathBuf>, ContainerError> {
        let extra = std::env::var(n_vm_protocol::ENV_FORWARD).ok();
        let workspace = workspace_root().unwrap_or_default();
        let vars = Self::forwarded_vars(
            std::env::vars(),
            extra.as_deref(),
            &workspace,
            rss_limit_mib,
            shares,
        );
        if vars.is_empty() {
            return Ok(None);
        }
        let dir = self.handover_dir("env");
        let path = dir.join(n_vm_protocol::ENV_FILE_NAME);

        let encoded =
            n_vm_protocol::encode_environ(vars.iter().map(|(k, v)| (k.as_str(), v.as_str())));

        std::fs::create_dir_all(&dir)
            .and_then(|()| std::fs::write(&path, &encoded))
            .map_err(|source| ContainerError::EnvFileWrite {
                path: path.clone(),
                source,
            })?;

        tracing::debug!(
            "forwarding {} variable(s) to the guest via {}: {}",
            vars.len(),
            path.display(),
            vars.iter()
                .map(|(k, _)| k.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        );

        Ok(Some(dir))
    }

    /// Builds the additional bind mounts required in scratch mode.
    fn build_scratch_mounts_in(
        share: Option<&str>,
        roots: &ScratchRoots,
        shares: &[ResolvedShare],
    ) -> Vec<bollard::models::Mount> {
        let visible = |path: &str| n_vm_protocol::host_visible_path_in(share, path);
        let vm_root = roots
            .vm_root
            .to_str()
            .expect("vm_root validated as canonicalized path");

        let mut mounts = Vec::new();

        // The *source* of every mount below is resolved by the daemon, which
        // may be outside this container; the target is not. So sources go
        // through `host_visible_path` and targets stay as the guest expects.
        mounts.push(Self::read_only_bind_mount(
            &visible(n_vm_protocol::NIX_STORE_DIR),
            n_vm_protocol::NIX_STORE_DIR.to_owned(),
        ));

        // Mount each first-level testroot entry at the container root.
        if let Ok(entries) = std::fs::read_dir(&roots.test_root) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                let path = entry.path();
                // Resolved, because a first-level entry may be a symlink into
                // another store path -- `n-vm-manifest.json` points at the
                // kernel image. The daemon resolves a mount source in its own
                // namespace, where an absolute /nix/store target means nothing,
                // and answers a source it cannot stat by trying to create it:
                // "mkdir .../n-vm-manifest.json: file exists".
                let Some(entry_source) = std::fs::canonicalize(&path)
                    .unwrap_or(path.clone())
                    .to_str()
                    .map(str::to_owned)
                else {
                    continue;
                };
                if path.is_dir() || path.is_file() {
                    mounts.push(Self::read_only_bind_mount(
                        &visible(&entry_source),
                        format!("/{name}"),
                    ));
                }
            }
        }

        mounts.push(Self::read_only_bind_mount(
            &visible(vm_root),
            VM_ROOT_SHARE_PATH.to_owned(),
        ));

        // Guest binaries keep /nix/store rpaths; expose the real store via virtiofs.
        mounts.push(Self::read_only_bind_mount(
            &visible(n_vm_protocol::NIX_STORE_DIR),
            format!("{VM_ROOT_SHARE_PATH}/nix/store"),
        ));

        // QEMU and cloud-hypervisor allocate hugepage-backed memory here.
        mounts.push(Self::rw_bind_mount(
            "/dev/hugepages",
            "/dev/hugepages".to_owned(),
        ));

        // The cargo workspace, so that compile-time-captured relative paths
        // (`file!()`) resolve in the guest -- see `VM_WORKSPACE_DIR`.
        //
        // Read-only, matching what the guest actually gets: virtiofsd serves
        // the whole share with `--readonly`, so a read-write bind mount here
        // would claim an access the guest does not have.  Enough for reading
        // an existing corpus; persisting newly-generated inputs back to the
        // host tree needs the virtiofsd flag relaxed as well.
        //
        // Absent for an out-of-workspace caller, in which case the guest
        // simply has no /workspace and `n-it` leaves the working directory
        // alone.
        if let Some(workspace) = workspace_root()
            && let Some(workspace) = workspace.to_str()
        {
            mounts.push(Self::read_only_bind_mount(
                workspace,
                format!("{VM_ROOT_SHARE_PATH}/{VM_WORKSPACE_DIR}"),
            ));
        }

        // The guest's shares, one bind mount each.  Mounted *outside*
        // the root share so that the root's virtiofs daemon never serves
        // them: a separate daemon shares each path and only that path,
        // which keeps the read/write split enforced by the server rather
        // than by the guest's mount flags.  The seeds window is read-only
        // here as well as at its daemon.
        for active in shares {
            // Resolved, as the entries of the test root are: in the daemon's
            // namespace, a symlink into the store leads nowhere.
            let source = active.host_dir.canonicalize();
            if let Some(host) = source.as_ref().unwrap_or(&active.host_dir).to_str() {
                let host = &visible(host);
                let target = active.share.container_path.to_owned();
                mounts.push(if active.share.writable {
                    Self::rw_bind_mount(host, target)
                } else {
                    Self::read_only_bind_mount(host, target)
                });
            }
        }

        mounts
    }

    /// Builds the tmpfs mounts for the container.
    fn build_tmpfs(&self) -> std::collections::HashMap<String, String> {
        let mut map = std::collections::HashMap::new();
        map.insert(
            VM_RUN_DIR.into(),
            format!(
                "nodev,noexec,nosuid,uid={uid},gid={gid}",
                uid = self.uid.as_raw(),
                gid = self.gid.as_raw(),
            ),
        );
        map
    }

    /// Creates a read-only private bind mount from `source` to `target`.
    fn read_only_bind_mount(source: &str, target: String) -> bollard::models::Mount {
        bollard::models::Mount {
            source: Some(source.into()),
            target: Some(target),
            typ: Some(bollard::models::MountType::BIND),
            read_only: Some(true),
            bind_options: Some(MountBindOptions {
                propagation: Some(bollard::models::MountBindOptionsPropagationEnum::PRIVATE),
                non_recursive: Some(true),
                create_mountpoint: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// Creates a read-write private bind mount from `source` to `target`.
    fn rw_bind_mount(source: &str, target: String) -> bollard::models::Mount {
        bollard::models::Mount {
            source: Some(source.into()),
            target: Some(target),
            typ: Some(bollard::models::MountType::BIND),
            read_only: Some(false),
            bind_options: Some(MountBindOptions {
                propagation: Some(bollard::models::MountBindOptionsPropagationEnum::PRIVATE),
                non_recursive: Some(true),
                create_mountpoint: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        }
    }
}

/// Imports a private, untagged image and returns its immutable ID.
async fn create_scratch_image(client: &bollard::Docker) -> Result<String, ContainerError> {
    // A nonce keeps ownership distinct even if imports share a creation timestamp.
    let options = CreateImageOptionsBuilder::default()
        .from_src("-")
        .message(&format!("n-vm scratch {:032x}", rand::random::<u128>()))
        .build();
    // Two 512-byte end-of-archive records form an empty tar archive.
    let mut import = client.create_image(
        Some(options),
        Some(bollard::body_full(vec![0u8; 1024].into())),
        None,
    );
    let mut image_id = None;
    while let Some(progress) = import.next().await {
        let progress = progress.map_err(|e| ContainerError::ScratchImageCreate(e.to_string()))?;
        if let Some(status) = progress.status
            && status.strip_prefix("sha256:").is_some_and(|digest| {
                digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
            })
        {
            image_id = Some(status);
        }
    }
    image_id.ok_or_else(|| {
        ContainerError::ScratchImageCreate("Docker import returned no image ID".into())
    })
}

/// Resources owned by one test, removed in dependency order.
struct ContainerResources {
    image_id: String,
    container_id: Option<String>,
}

impl ContainerResources {
    async fn remove(&mut self, client: &bollard::Docker) -> Result<(), ContainerError> {
        if let Some(id) = self.container_id.as_deref() {
            match client
                .remove_container(
                    id,
                    Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                )
                .await
            {
                Ok(())
                | Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                }) => {}
                Err(e) => return Err(ContainerError::ContainerRemove(e)),
            }
            self.container_id = None;
        }
        // Do not force image removal: a container still using it must retain it.
        match client
            .remove_image(&self.image_id, None::<RemoveImageOptions>, None)
            .await
        {
            Ok(_)
            | Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(()),
            Err(e) => Err(ContainerError::ScratchImageRemove(e)),
        }
    }
}

/// Cleans up after unwinding, independently of the caller's async runtime.
struct CleanupThread {
    tx: Option<oneshot::Sender<ContainerResources>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl CleanupThread {
    fn spawn(client: bollard::Docker) -> Self {
        let (tx, rx) = oneshot::channel::<ContainerResources>();
        let thread = std::thread::Builder::new()
            .name("container-cleanup".into())
            .spawn(move || {
                let Ok(mut resources) = rx.blocking_recv() else {
                    return;
                };
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        eprintln!("n-vm: failed to build emergency cleanup runtime: {e}");
                        return;
                    }
                };
                // The host tier has no tracing subscriber.
                if let Err(e) = rt.block_on(resources.remove(&client)) {
                    eprintln!(
                        "n-vm: emergency cleanup failed for container {:?}, image {}: {e:?}",
                        resources.container_id, resources.image_id,
                    );
                }
            })
            .expect("failed to spawn container cleanup thread");
        Self {
            tx: Some(tx),
            thread: Some(thread),
        }
    }

    fn defuse(&mut self) {
        self.tx.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    fn trigger(&mut self, resources: ContainerResources) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(resources);
        }
        // Emergency cleanup must finish before a failed test process exits.
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Owns a test container and its private image through setup, execution and cleanup.
struct ContainerGuard<'a> {
    client: &'a bollard::Docker,
    resources: Option<ContainerResources>,
    cleanup: CleanupThread,
}

impl<'a> ContainerGuard<'a> {
    /// Imports an image, then creates and starts the container by image ID.
    /// The guard owns the image before the first fallible container operation.
    async fn create_and_start(
        client: &'a bollard::Docker,
        mut config: ContainerCreateBody,
    ) -> Result<ContainerGuard<'a>, ContainerError> {
        let image_id = create_scratch_image(client).await?;
        config.image = Some(image_id.clone());
        let mut guard = Self {
            client,
            resources: Some(ContainerResources {
                image_id,
                container_id: None,
            }),
            cleanup: CleanupThread::spawn(client.clone()),
        };
        let container = client
            .create_container(
                Some(CreateContainerOptions {
                    name: None,
                    platform: CONTAINER_PLATFORM.into(),
                }),
                config,
            )
            .await
            .map_err(ContainerError::ContainerCreate)?;
        guard.resources.as_mut().expect("armed guard").container_id = Some(container.id);
        client
            .start_container(guard.container_id(), None::<StartContainerOptions>)
            .await
            .map_err(ContainerError::ContainerStart)?;
        Ok(guard)
    }

    fn container_id(&self) -> &str {
        self.resources
            .as_ref()
            .and_then(|resources| resources.container_id.as_deref())
            .expect("container created before use")
    }

    /// Streams container stdout/stderr to the host's stdout/stderr until
    /// the container exits.
    ///
    /// # Errors
    ///
    /// Returns [`ContainerError::LogStream`] if the log stream encounters
    /// an error from the Docker daemon.
    async fn stream_logs(&self) -> Result<(), ContainerError> {
        let mut logs = self.client.logs(
            self.container_id(),
            Some(bollard::query_parameters::LogsOptions {
                follow: true,
                stdout: true,
                stderr: true,
                tail: "all".into(),
                ..Default::default()
            }),
        );

        while let Some(log) = logs.next().await {
            match log {
                Ok(msg) => match msg {
                    bollard::container::LogOutput::StdErr { message } => {
                        eprint!("{}", String::from_utf8_lossy(&message));
                    }
                    bollard::container::LogOutput::StdOut { message }
                    | bollard::container::LogOutput::Console { message } => {
                        print!("{}", String::from_utf8_lossy(&message));
                    }
                    bollard::container::LogOutput::StdIn { .. } => {
                        warn!("unexpected StdIn log entry from Docker");
                    }
                },
                Err(e) => {
                    return Err(ContainerError::LogStream(e));
                }
            }
        }

        Ok(())
    }

    /// Collects the exit status and removes the container and image.
    async fn into_result(mut self) -> Result<ContainerTestResult, ContainerError> {
        let state = self
            .client
            .inspect_container(self.container_id(), None::<InspectContainerOptions>)
            .await
            .map_err(ContainerError::ContainerInspect)?
            .state
            .ok_or(ContainerError::MissingState)?;
        self.remove().await?;
        Ok(ContainerTestResult {
            exit_code: state.exit_code,
        })
    }

    async fn remove(&mut self) -> Result<(), ContainerError> {
        self.resources
            .as_mut()
            .expect("armed guard")
            .remove(self.client)
            .await?;
        self.resources.take();
        self.cleanup.defuse();
        Ok(())
    }

    /// Cleans up before terminating; process exit does not run destructors,
    /// so the `report` is delivered here.
    async fn abort_on_signal(&mut self, signal: &str, report: Option<StagedReport>) -> ! {
        eprintln!(
            "n-vm: {signal} received; removing container {} and its image",
            self.container_id()
        );
        if let Err(e) = self.remove().await {
            eprintln!("n-vm: cleanup after {signal} failed: {e:?}");
        }
        drop(report);
        std::process::exit(128 + signal_number(signal));
    }
}

/// The signal number behind one of the names [`await_termination`] reports.
///
/// Only those two names are ever passed; an unrecognised one still yields a
/// failing status rather than pretending the run succeeded.
fn signal_number(signal: &str) -> i32 {
    match signal {
        "SIGINT" => nix::sys::signal::Signal::SIGINT as i32,
        "SIGTERM" => nix::sys::signal::Signal::SIGTERM as i32,
        _ => nix::sys::signal::Signal::SIGTERM as i32,
    }
}

/// Handlers for the signals that should end a run early.
///
/// `SIGINT` is watched alongside `SIGTERM` because an interactive Ctrl-C
/// leaks exactly the same way a runner's timeout does.
struct TerminationSignals {
    sigterm: tokio::signal::unix::Signal,
    sigint: tokio::signal::unix::Signal,
}

impl TerminationSignals {
    /// Registers both handlers.
    ///
    /// Separated from [`recv`](Self::recv) so that registration -- the only
    /// fallible part -- happens before the race it feeds, rather than inside
    /// it where a failure would have to unwind a log stream already underway.
    ///
    /// # Errors
    ///
    /// Returns [`ContainerError::SignalHandler`] if either handler cannot be
    /// registered.
    fn install() -> Result<Self, ContainerError> {
        use tokio::signal::unix::{SignalKind, signal};

        Ok(Self {
            sigterm: signal(SignalKind::terminate()).map_err(ContainerError::SignalHandler)?,
            sigint: signal(SignalKind::interrupt()).map_err(ContainerError::SignalHandler)?,
        })
    }

    /// Resolves when either signal arrives, naming it.
    async fn recv(&mut self) -> &'static str {
        tokio::select! {
            _ = self.sigterm.recv() => "SIGTERM",
            _ = self.sigint.recv() => "SIGINT",
        }
    }
}

impl Drop for ContainerGuard<'_> {
    fn drop(&mut self) {
        if let Some(resources) = self.resources.take() {
            self.cleanup.trigger(resources);
        }
    }
}

/// The hypervisor the selected kernel profile runs on.
///
/// `None` when it cannot be determined -- an unreadable or malformed
/// manifest -- which is deliberately *not* treated as a mismatch.  The
/// container tier reads the same file and reports that failure with a far
/// better message; skipping here would disguise a broken `testroot` as a
/// routine environment mismatch.
///
/// Read from `testroot` on the host because this is the last tier where a
/// skip can still be expressed; inside the container the only outcomes left
/// are pass and fail.
fn profile_backend(
    roots: &n_vm_protocol::ScratchRoots,
    declared: Option<&str>,
    emulation_required: bool,
) -> Option<EffectiveBackend> {
    let path = roots
        .test_root
        .join(n_vm_protocol::KERNEL_MANIFEST_PATH.trim_start_matches('/'));
    let manifest = crate::kernel_manifest::KernelManifest::load_from(&path).ok()?;
    let (name, profile) = manifest.selected(declared, emulation_required).ok()?;
    profile.backend(name).ok()
}

/// Reports a test that named a kernel profile and a backend that disagree.
///
/// A failure rather than a skip, which is what
/// [`RequestedBackend::resolve`](crate::backend::RequestedBackend::resolve)
/// would produce.  Skipping is right when the profile came from
/// `N_VM_PROFILE`: the run asked for an environment this test cannot use.
/// It is wrong when the test wrote both halves itself, because a skip is
/// reported as a pass -- so the test would go green having run nothing,
/// and the contradiction would never be seen.
///
/// `None` when the test named no profile (nothing to contradict), pinned no
/// backend (nothing contradicts it), or the two agree.
fn profile_backend_conflict(
    declared_profile: Option<&str>,
    requested: crate::backend::RequestedBackend,
    profile: Option<EffectiveBackend>,
) -> Option<ContainerError> {
    use crate::backend::RequestedBackend;

    let name = declared_profile?;
    let profile_backend = profile?;
    let requested = match requested {
        RequestedBackend::Default => return None,
        RequestedBackend::Qemu => EffectiveBackend::Qemu,
        RequestedBackend::CloudHypervisor => EffectiveBackend::CloudHypervisor,
    };
    (requested != profile_backend).then(|| ContainerError::ProfileContradictsBackend {
        profile: name.to_owned(),
        profile_backend,
        requested,
    })
}

/// Launches a Docker container and re-runs the current test binary inside it.
///
/// This is the **host-tier** entry point, called from the code generated by
/// `#[n_vm::test]` when neither `IN_VM` nor `IN_TEST_CONTAINER` is set (i.e. a
/// normal `cargo test` invocation).  It:
///
/// 1. Resolves the test identity, binary paths, and device group ownership
///    via `ContainerParams::resolve`.
/// 2. Builds the Docker container configuration via
///    `ContainerParams::build_config`.
/// 3. Creates and starts the container via
///    `ContainerGuard::create_and_start`.
/// 4. Streams container stdout/stderr to the host via
///    `ContainerGuard::stream_logs`.
/// 5. Collects the exit status and removes the container via
///    `ContainerGuard::into_result`.
///
/// The type parameter `F` is used only to derive the test name via
/// [`std::any::type_name`]; the function itself is never called in this tier.
///
/// # Errors
///
/// Returns [`ContainerError`] if any part of the container lifecycle fails
/// (Docker connection, container creation/start, log streaming, inspection,
/// or cleanup).
pub fn run_test_in_vm<F: FnOnce()>(
    _test_fn: F,
    vm_config: crate::config::VmConfig,
) -> Result<ContainerOutcome, ContainerError> {
    let requested = vm_config.backend;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("failed to build tokio runtime for test container");

    runtime.block_on(async {
        let params = ContainerParams::resolve::<F>()?;

        let client =
            bollard::Docker::connect_with_unix_defaults().map_err(ContainerError::DockerConnect)?;

        // Resolve the backend and acceleration mode against the Docker
        // daemon's real architecture.  qemu-user fakes `uname`, so the
        // daemon's self-reported arch -- not the in-process `uname` -- is
        // the reliable host signal.
        let daemon_arch = query_daemon_arch(&client).await?;
        let cross = is_cross_arch(&daemon_arch, std::env::consts::ARCH);
        let needs_qemu = vm_config.first_qemu_only_nic().is_some();
        // The selected profile decides the hypervisor unless the test asked
        // for a specific one.  Read here rather than in the container tier
        // because this is the last place a skip can be expressed.
        let profile = profile_backend(&params.scratch_roots, vm_config.kernel_profile, cross);

        if let Some(conflict) =
            profile_backend_conflict(vm_config.kernel_profile, vm_config.backend, profile)
        {
            return Err(conflict);
        }

        let (backend, accel) = match requested.resolve(cross, needs_qemu, profile) {
            BackendResolution::Run { backend, accel } => (backend, accel),
            BackendResolution::Skip { reason } => {
                return Ok(ContainerOutcome::Skipped { reason });
            }
        };

        // Skip a test that requests a capability the guest ISA can't
        // provide (rather than panicking deep in launch).  The guest ISA is
        // this binary's target arch.  Currently the only such capability is
        // the virtual IOMMU (no aarch64 SMMUv3 lowering yet); as more ISA-
        // divergent capabilities are added, their support checks belong
        // here alongside it.
        let guest_arch = crate::config::Arch::current();
        if vm_config.iommu && !guest_arch.supports_virtual_iommu() {
            return Ok(ContainerOutcome::Skipped {
                reason: format!("virtual IOMMU (iommu = true) is not supported on {guest_arch:?}"),
            });
        }

        // The same shape, one level up: a kernel profile this architecture's
        // testroot cannot carry at all.  Skipped here rather than left to the
        // manifest lookup in the container tier, which cannot tell "no
        // aarch64 image exists upstream" from "your testroot is stale" and so
        // correctly fails on both -- see `Arch::can_carry_kernel_profile`.
        //
        // Only what the *test* declared, not `N_VM_PROFILE`.  A test naming
        // `flatcar` is one test asking for something this arch cannot give,
        // and skipping it loses nothing else.  A whole run pointed at an
        // impossible profile is a different thing: skips are counted as
        // passes, so honouring the environment here would turn "this run
        // cannot do what you asked" into three hundred green skips.  That one
        // should keep failing, where the manifest error names the profiles the
        // run could have asked for instead.
        if let Some(profile) = vm_config.kernel_profile
            && !guest_arch.can_carry_kernel_profile(profile)
        {
            return Ok(ContainerOutcome::Skipped {
                reason: format!(
                    "kernel profile `{profile}` has no {guest_arch:?} image: the distribution \
                     kernels are published for x86_64 only, so no testroot for this \
                     architecture can carry it"
                ),
            });
        }

        // For a cross-arch guest, the container (daemon arch) cannot exec
        // the foreign test binary directly, so run it under user-mode QEMU
        // -- the same `qemu-<arch>` interpreter `scripts/test-runner.sh`
        // uses for the host tier.  Resolved to an absolute /nix/store path
        // (reachable in the container via the bind-mounted store), which
        // avoids any host binfmt_misc dependency.
        let qemu_user = if cross {
            let name = format!("qemu-{}", std::env::consts::ARCH);
            Some(find_on_path(&name).ok_or(ContainerError::QemuUserNotFound { name })?)
        } else {
            None
        };
        tracing::info!(
            daemon_arch = %daemon_arch,
            target_arch = std::env::consts::ARCH,
            ?backend,
            ?accel,
            qemu_user = ?qemu_user,
            "resolved hypervisor backend for this host",
        );

        // Which windows this run opens, and where each is backed.  See
        // `resolve_shares`.
        let report = match std::env::var(n_vm_protocol::ENV_REPORT) {
            Ok(value) if vm_config.is_fuzz_target() => StagedReport::new(
                &value,
                &workspace_root().unwrap_or_default(),
                params.handover_dir("report"),
            )?,
            _ => None,
        };
        let shares = resolve_shares(&vm_config, &params.test_name, report.as_ref())?;

        // Written before the container is created, so a failure here stops
        // the run rather than producing a guest that silently lost its
        // fuzzing configuration.
        let env_host_dir = params.write_forwarded_env(vm_config.fuzz_rss_limit_mib(), &shares)?;

        let config = params.build_config(
            backend,
            accel,
            qemu_user.as_deref(),
            &shares,
            env_host_dir.as_deref(),
        );

        let mut guard = ContainerGuard::create_and_start(&client, config).await?;

        // Streaming the logs is where this tier spends the test's whole
        // lifetime, so it is also where a termination signal arrives.  Racing
        // the two is what gives a signal any path to cleanup at all; see
        // [`ContainerGuard::abort_on_signal`].
        let log_result = match TerminationSignals::install() {
            Ok(mut signals) => tokio::select! {
                result = guard.stream_logs() => result,
                signal = signals.recv() => guard.abort_on_signal(signal, report).await,
            },
            // Losing the handlers costs cleanup on a kill, which is worth a
            // warning and not worth failing a run over.
            Err(e) => {
                eprintln!(
                    "n-vm: could not install termination handlers ({e}); \
                     a signal will leak the container",
                );
                guard.stream_logs().await
            }
        };

        // Explicit cleanup -- inspects the exit status and removes the
        // container.  This defuses the guard so its Drop is a no-op.
        let cleanup_result = guard.into_result().await;

        // Propagate the log streaming error first if it occurred -- it is
        // the root cause.  But if cleanup also failed, log that error so
        // the container leak is visible even though we cannot return both
        // errors.
        if let (Err(log_err), Err(cleanup_err)) = (&log_result, &cleanup_result) {
            tracing::error!(
                %log_err,
                %cleanup_err,
                "both log streaming and container cleanup failed; \
                 propagating log error, but the container may have leaked",
            );
        }
        log_result?;
        cleanup_result.map(ContainerOutcome::Ran)
    })
}

/// Queries the Docker daemon's architecture (e.g. `"x86_64"`, `"aarch64"`).
///
/// The daemon runs natively on the host, so this is reliable even when the
/// caller is an emulated (qemu-user) foreign-arch binary.
///
/// # Errors
///
/// Returns [`ContainerError::DockerInfo`] if the query fails, or
/// [`ContainerError::DockerArchUnknown`] if the daemon does not report an
/// architecture.
async fn query_daemon_arch(client: &bollard::Docker) -> Result<String, ContainerError> {
    client
        .info()
        .await
        .map_err(ContainerError::DockerInfo)?
        .architecture
        .ok_or(ContainerError::DockerArchUnknown)
}

/// Resolves an executable to its absolute path by searching `$PATH`.
///
/// Used to find the `qemu-<arch>` user-mode interpreter for cross-arch
/// tests; the resolved `/nix/store` path is reachable inside the container
/// via the bind-mounted store.
fn find_on_path(program: &str) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(program))
        .find(|candidate| candidate.is_file())
        // Canonicalized, because the result is executed *inside the
        // container*, where only `/nix/store` and the `testroot` entries are
        // mounted.  A `PATH` hit is typically `devroot/bin/<program>`, a
        // symlink in the developer's working tree that does not exist in
        // there -- so handing it over unresolved produces exit code 127 from
        // a binary that is plainly present on the host.
        .and_then(|candidate| std::fs::canonicalize(candidate).ok())
        .and_then(|p| p.to_str().map(ToOwned::to_owned))
}

#[cfg(all(test, not(miri)))]
mod lifecycle_tests;

#[cfg(test)]
mod tests {
    use super::*;

    // -- Profile / backend agreement ----------------------------------

    use crate::backend::RequestedBackend;

    /// The mistake this exists to catch: both halves named, and they
    /// describe a machine that does not exist.
    #[test]
    fn a_declared_profile_contradicting_a_pinned_backend_is_an_error() {
        let conflict = profile_backend_conflict(
            Some("flatcar"),
            RequestedBackend::CloudHypervisor,
            Some(EffectiveBackend::Qemu),
        );
        assert!(matches!(
            conflict,
            Some(ContainerError::ProfileContradictsBackend { .. })
        ));
    }

    /// Agreement is not a conflict, even though both were named.
    #[test]
    fn a_declared_profile_agreeing_with_its_backend_is_fine() {
        assert!(
            profile_backend_conflict(
                Some("flatcar"),
                RequestedBackend::Qemu,
                Some(EffectiveBackend::Qemu),
            )
            .is_none()
        );
    }

    /// An unpinned backend cannot contradict anything -- the profile
    /// chooses, which is the ordinary way to use the lever.
    #[test]
    fn a_declared_profile_alone_chooses_the_backend() {
        assert!(
            profile_backend_conflict(
                Some("flatcar"),
                RequestedBackend::Default,
                Some(EffectiveBackend::Qemu),
            )
            .is_none()
        );
    }

    /// A profile the *environment* chose is not this function's business:
    /// `resolve` skips that case, and skipping is right because the run,
    /// not the test, asked for an environment the test cannot use.
    #[test]
    fn an_environment_chosen_profile_is_left_to_resolve() {
        assert!(
            profile_backend_conflict(
                None,
                RequestedBackend::CloudHypervisor,
                Some(EffectiveBackend::Qemu),
            )
            .is_none()
        );
    }

    // -- Guest shares --------------------------------------------------

    /// The exact command line observed from `just fuzz reconcile_fuzz`,
    /// with the workspace shortened.
    const ENGINE: &str = "/ws/.fuzz-corpus/reconcile_fuzz \
         /ws/mgmt/src/tests/__fuzz__/reconcile/crashes \
         -artifact_prefix=/ws/mgmt/src/tests/__fuzz__/reconcile/crashes/ \
         -timeout=10 -max_total_time=60";

    fn fuzz_config() -> crate::config::VmConfig {
        crate::config::VmConfig {
            corpus: crate::config::CorpusPolicy::Fuzz,
            source_file: Some(("mgmt/src/tests/reconcile.rs", "/ws/mgmt")),
            ..crate::config::VmConfig::DEFAULT
        }
    }

    /// An ordinary test opens no window at all, which is the property the
    /// whole read-only guest rests on.
    #[test]
    fn a_test_that_is_not_a_fuzz_target_gets_no_share() {
        let plan = plan_fuzz_shares(
            &crate::config::VmConfig::DEFAULT,
            ENGINE,
            &[],
            Path::new("/ws"),
        )
        .expect("an ordinary test cannot fail to plan");
        assert!(plan.is_empty());
    }

    /// Two windows, in two unrelated trees, taken from the engine.
    ///
    /// The corpus is the one that used to be served read-only, so this is
    /// the case that failed: `0 files found`, and nothing saved.
    #[test]
    fn the_engine_names_both_windows() {
        let plan = plan_fuzz_shares(&fuzz_config(), ENGINE, &[], Path::new("/ws"))
            .expect("both directories are named");
        let got: Vec<_> = plan
            .iter()
            .map(|(share, dir)| (share.role, dir.to_str().expect("utf-8")))
            .collect();
        assert_eq!(
            got,
            vec![
                ("corpus", "/ws/.fuzz-corpus/reconcile_fuzz"),
                ("crashes", "/ws/mgmt/src/tests/__fuzz__/reconcile/crashes"),
            ],
        );
    }

    /// Without an engine there is no command line to read, so the corpus
    /// falls back beside the test -- and one window covers both, because
    /// `__fuzz__` encloses the crashes directory too.
    #[test]
    fn without_an_engine_the_corpus_falls_back_beside_the_test() {
        let plan = plan_fuzz_shares(&fuzz_config(), "", &[], Path::new("/ws"))
            .expect("the fallback is derivable from the source file");
        let got: Vec<_> = plan
            .iter()
            .map(|(share, dir)| (share.role, dir.to_str().expect("utf-8")))
            .collect();
        assert_eq!(got, vec![("corpus", "/ws/mgmt/src/tests/__fuzz__")]);
    }

    /// A fuzz target whose corpus cannot be derived is an error rather than
    /// a run with nowhere to write: the guest cannot report the difference.
    #[test]
    fn a_fuzz_target_without_a_derivable_corpus_is_an_error() {
        let config = crate::config::VmConfig {
            corpus: crate::config::CorpusPolicy::Fuzz,
            source_file: None,
            ..crate::config::VmConfig::DEFAULT
        };
        let err = plan_fuzz_shares(&config, "", &[], Path::new("/ws"))
            .expect_err("nothing names a corpus directory");
        assert!(matches!(err, ContainerError::CorpusDirUnresolvable { .. }));
    }

    /// `FUZZ_CORPUS_ROOT` may point anywhere, including outside the
    /// workspace.  The plan takes it as given; [`guest_path`] finds it a mount
    /// point.
    #[test]
    fn a_corpus_outside_the_workspace_is_taken_as_given() {
        let plan = plan_fuzz_shares(&fuzz_config(), "/tmp/scratch-corpus", &[], Path::new("/ws"))
            .expect("an absolute path needs no anchor");
        assert_eq!(plan[0].1.to_str().expect("utf-8"), "/tmp/scratch-corpus",);
    }

    /// A replay of a campaign kept outside the workspace reads its corpus
    /// through the seeds window, in an ordinary VM test too; one in the
    /// workspace is seen anyway.
    #[test]
    fn a_replayed_corpus_outside_the_workspace_gets_the_seeds_window() {
        let plan = |config: &crate::config::VmConfig, dirs: &[&str]| {
            let dirs: Vec<_> = dirs.iter().map(PathBuf::from).collect();
            plan_fuzz_shares(config, "", &dirs, Path::new("/ws"))
        };
        let seeds = (n_vm_protocol::SEEDS_SHARE, PathBuf::from("/c/b/t/corpus"));
        for config in [fuzz_config(), crate::config::VmConfig::DEFAULT] {
            let got = plan(&config, &["/ws/.fuzz-corpus/b/t/corpus", "/c/b/t/corpus"])
                .expect("one directory fits");
            assert_eq!(got.last(), Some(&seeds));
            let got = plan(&config, &["/ws/.fuzz-corpus/b/t/corpus"]).expect("nothing to open");
            assert!(!got.iter().any(|(share, _)| *share == seeds.0), "{got:?}");
            assert!(matches!(
                plan(&config, &["/c/a", "/c/b"]),
                Err(ContainerError::SeedsUnreachable { .. })
            ));
        }
    }

    /// The guest's root is read-only, so a directory from outside the
    /// workspace goes where a mount point can be made.
    #[test]
    fn a_share_from_outside_the_workspace_is_mounted_under_run() {
        let at = |dir: &str| guest_path(n_vm_protocol::CORPUS_SHARE, dir.as_ref(), "/ws".as_ref());
        assert_eq!(at("/ws/.fuzz-corpus/t"), "/workspace/.fuzz-corpus/t");
        assert_eq!(at("/ws"), "/workspace");
        assert_eq!(at("/ws2/t"), "/run/n-vm-shares/corpus");
        assert_eq!(at("/ws/my corpus/t"), "/run/n-vm-shares/corpus");
        for share in [n_vm_protocol::COVERAGE_SHARE, n_vm_protocol::REPORT_SHARE] {
            for ws in ["/ws", ""] {
                let at = guest_path(share, "/ws/target/vm".as_ref(), ws.as_ref());
                assert_eq!(at, format!("/run/n-vm-shares/{}", share.role));
            }
        }
    }

    /// However a directory is spelled, the guest is told where it is mounted.
    #[test]
    fn a_relative_directory_is_planned_and_forwarded_as_the_same_path() {
        let root = std::env::temp_dir().join(format!("n-vm-rel-test-{}", std::process::id()));
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join("seeds")).expect("a workspace");
        std::fs::create_dir_all(root.join("kept")).expect("a corpus");
        std::os::unix::fs::symlink(root.join("kept"), ws.join("linked")).expect("a link");
        let root = root.canonicalize().expect("there");
        let ws = root.join("ws");

        let forwarded = |name: &str, value: &str| {
            let plan = if name == n_vm_protocol::ENV_LIBFUZZER_ARGS {
                plan_fuzz_shares(&fuzz_config(), value, &[], &ws)
            } else {
                let dirs: Vec<_> = std::env::split_paths(value)
                    .filter(|dir| !dir.as_os_str().is_empty())
                    .map(|dir| absolute(&dir, &ws))
                    .collect();
                plan_fuzz_shares(&crate::config::VmConfig::DEFAULT, "", &dirs, &ws)
            };
            let at: Vec<(String, String)> = plan
                .expect("planned")
                .iter()
                .map(|(share, dir)| (dir.display().to_string(), guest_path(*share, dir, &ws)))
                .collect();
            let mut dirs = vec![(ws.to_str().expect("utf-8"), "/workspace")];
            dirs.extend(
                at.iter()
                    .map(|(host, guest)| (host.as_str(), guest.as_str())),
            );
            guest_value(name, value, &ws, &dirs)
        };
        let replay = |value: &str| forwarded(n_vm_protocol::ENV_CORPUS_DIRS, value);
        for dir in ["../kept", "linked", "./linked", "seeds/../../kept"] {
            assert_eq!(replay(dir), "/run/n-vm-shares/seeds", "{dir}");
        }
        assert_eq!(replay("seeds"), "/workspace/seeds");
        assert_eq!(replay("linked/../kept"), "/run/n-vm-shares/seeds");
        assert_eq!(
            replay("linked:./linked:seeds/."),
            "/run/n-vm-shares/seeds:/run/n-vm-shares/seeds:/workspace/seeds"
        );
        assert_eq!(replay(""), "");

        let engine = |value: &str| forwarded(n_vm_protocol::ENV_LIBFUZZER_ARGS, value);
        assert_eq!(engine("-runs=1 ../kept"), "-runs=1 /run/n-vm-shares/corpus");
        assert_eq!(
            engine("linked seeds"),
            "/run/n-vm-shares/corpus /workspace/seeds"
        );
        assert_eq!(
            engine("-artifact_prefix=../crashes/ seeds"),
            "-artifact_prefix=/run/n-vm-shares/crashes/ /workspace/seeds"
        );
        // One directory, spelled two ways, is one share.
        assert_eq!(
            engine("-artifact_prefix=seeds/../../kept/ ../kept"),
            "-artifact_prefix=/run/n-vm-shares/corpus/ /run/n-vm-shares/corpus"
        );
        assert_eq!(
            engine("-dict=seeds/words -artifact_prefix=../crashes/run- seeds"),
            "-dict=seeds/words -artifact_prefix=/run/n-vm-shares/crashes/run- /workspace/seeds"
        );
        std::fs::remove_dir_all(&root).expect("removed");
    }

    /// A directory is the same one before the run creates it and after, though a
    /// symlink on the way to it leads elsewhere, and though the workspace's path
    /// has a space in it.
    #[test]
    fn a_directory_that_does_not_exist_yet_is_planned_as_it_will_be() {
        let root = std::env::temp_dir().join(format!("n-vm-new-test-{}", std::process::id()));
        std::fs::create_dir_all(root.join("space here")).expect("a workspace");
        std::fs::create_dir_all(root.join("store/inner")).expect("a corpus root");
        let root = root.canonicalize().expect("there");
        let ws = root.join("space here");
        std::os::unix::fs::symlink("../store/inner", ws.join("via")).expect("a link");
        std::os::unix::fs::symlink("store", root.join("alias")).expect("a link");

        for (arg, host, guest) in [
            ("via/../new", "store/new", "/run/n-vm-shares/corpus"),
            (
                "via/new/../next",
                "store/inner/next",
                "/run/n-vm-shares/corpus",
            ),
            ("../alias/new", "alias/new", "/run/n-vm-shares/corpus"),
            ("relative", "space here/relative", "/workspace/relative"),
        ] {
            let run = || {
                let plan = plan_fuzz_shares(&fuzz_config(), arg, &[], &ws).expect("planned");
                let [(share, dir)] = plan.try_into().expect("one share");
                let at = guest_path(share, &dir, &ws);
                let dirs = [
                    (ws.to_str().expect("utf-8"), "/workspace"),
                    (dir.to_str().expect("utf-8"), at.as_str()),
                ];
                let value = guest_value(n_vm_protocol::ENV_LIBFUZZER_ARGS, arg, &ws, &dirs);
                (dir, value)
            };
            let before = run();
            assert_eq!(before, (root.join(host), guest.to_owned()), "{arg}");
            std::fs::create_dir_all(&before.0).expect("created");
            assert_eq!(run(), before, "{arg}");
        }
        std::fs::remove_dir_all(&root).expect("removed");
    }

    /// The guest may write to what the engine names, but not if that is the
    /// workspace: a prefix without a directory means the working directory.
    #[test]
    fn a_share_that_holds_the_workspace_is_refused() {
        let refused = |engine: &str, workspace: &Path| {
            matches!(
                plan_fuzz_shares(&fuzz_config(), engine, &[], workspace),
                Err(ContainerError::ShareHoldsWorkspace { .. })
            )
        };
        let ws = Path::new("/ws/tree");
        for engine in [
            "/c -artifact_prefix=run-",
            "/c -artifact_prefix=./",
            "/c -artifact_prefix=/ws/tree/run-",
            "/c -artifact_prefix=/run-",
            "/c -artifact_prefix=../",
            ".",
            "/ws",
        ] {
            assert!(refused(engine, ws), "{engine}");
        }
        assert!(!refused("/c -artifact_prefix=crashes/run-", ws));
        assert!(!refused("/c -artifact_prefix=/ws/tree2/", ws));

        // Nor through a link, whichever of the two is behind it.
        let root = std::env::temp_dir().join(format!("n-vm-holds-test-{}", std::process::id()));
        std::fs::create_dir_all(root.join("ws")).expect("a workspace");
        std::os::unix::fs::symlink("ws", root.join("link")).expect("a link");
        let (ws, link) = (root.join("ws"), root.join("link"));
        assert!(refused(&format!("{}/", link.display()), &ws));
        assert!(refused(
            &format!("/c -artifact_prefix={}/", link.display()),
            &ws
        ));
        assert!(refused(&ws.display().to_string(), &link));
        std::fs::remove_dir_all(&root).expect("removed");
    }

    /// A test runs whether or not its coverage can be written.
    #[test]
    fn a_profile_directory_that_cannot_be_made_is_reported() {
        let dir = coverage_dir("/dev/null/cov.profraw", "t").expect("a directory");
        assert!(create_container_profile(&dir).is_err());
    }

    /// The guest does not have what a symlink out of the workspace names, so
    /// a corpus behind one needs a window, and to be mounted elsewhere.
    #[test]
    fn a_symlink_in_the_workspace_does_not_show_what_it_names() {
        let root = std::env::temp_dir().join(format!("n-vm-link-test-{}", std::process::id()));
        let (ws, kept) = (root.join("ws"), root.join("kept/t/corpus"));
        std::fs::create_dir_all(ws.join("plain/t/corpus")).expect("a workspace");
        std::fs::create_dir_all(&kept).expect("a corpus");
        std::os::unix::fs::symlink(root.join("kept"), ws.join("linked")).expect("a link");

        let seeds = |dir: &str| unreachable_seeds([ws.join(dir)], &[], &ws).expect("one fits");
        assert_eq!(seeds("plain/t/corpus"), None);
        assert_eq!(seeds("missing"), None);
        // Nor what will be behind the link.
        let new = ws.join("linked/new");
        assert_eq!(seeds("linked/new").as_ref(), Some(&new));
        let linked = ws.join("linked/t/corpus");
        assert_eq!(seeds("linked/t/corpus").as_ref(), Some(&linked));

        let at = |dir: &Path| guest_path(n_vm_protocol::SEEDS_SHARE, dir, &ws);
        assert_eq!(at(&ws.join("plain/t/corpus")), "/workspace/plain/t/corpus");
        assert_eq!(at(&linked), "/run/n-vm-shares/seeds");
        std::fs::remove_dir_all(&root).expect("removed");
    }

    /// The guest writes its report to a directory of its own, and the end of
    /// the run puts it where it was wanted.
    #[test]
    fn a_report_is_staged_and_delivered() {
        let root = std::env::temp_dir().join(format!("n-vm-report-test-{}", std::process::id()));
        let (ws, dir) = (root.join("ws"), root.join("staged"));
        std::fs::create_dir_all(&ws).expect("a workspace");
        let new = |value: &str| StagedReport::new(value, &ws, dir.clone()).expect("staged");
        let write = |staged: &StagedReport, text: &str| {
            std::fs::write(staged.dir.join(StagedReport::FILE), text).expect("written");
        };
        assert!(new("").is_none());

        // Relative, and in a directory that is not there yet.
        let staged = new("a/report.json").expect("asked for");
        write(&staged, "one");
        let wanted = ws.join("a/report.json");
        assert!(!wanted.exists());
        drop(staged);
        assert_eq!(std::fs::read_to_string(&wanted).expect("there"), "one");
        assert!(!dir.exists());

        // Other files beside it are not touched, and nothing is left there.
        let bystander = ws.join("a/report.json.partial");
        std::fs::write(&bystander, "mine").expect("written");
        let taken = ws.join(format!("a/report.json.{}-0.partial", std::process::id()));
        std::fs::write(&taken, "theirs").expect("written");
        let staged = new("a/report.json").expect("asked for");
        write(&staged, "one");
        drop(staged);
        assert_eq!(std::fs::read_to_string(&bystander).expect("there"), "mine");
        assert_eq!(std::fs::read_to_string(&taken).expect("there"), "theirs");
        let left = std::fs::read_dir(ws.join("a")).expect("there").count();
        assert_eq!(left, 3);

        // A guest that wrote none leaves what is there, and what an earlier
        // run left in the staging directory is not taken for this one's.
        std::fs::create_dir(&dir).expect("a directory");
        std::fs::write(dir.join(StagedReport::FILE), "stale").expect("written");
        drop(new("a/report.json"));
        assert_eq!(std::fs::read_to_string(&wanted).expect("there"), "one");

        // Through the link it was asked for by, but not one the guest made.
        let link = ws.join("link.json");
        std::os::unix::fs::symlink("a/report.json", &link).expect("a link");
        let staged = new("link.json").expect("asked for");
        write(&staged, "two");
        drop(staged);
        assert_eq!(std::fs::read_to_string(&wanted).expect("there"), "two");
        assert!(link.is_symlink());
        // Also when what the link names is not there yet.
        let first = ws.join("first.json");
        std::os::unix::fs::symlink("b/new.json", &first).expect("a link");
        let staged = new("first.json").expect("asked for");
        write(&staged, "three");
        drop(staged);
        assert!(first.is_symlink());
        let made = std::fs::read_to_string(ws.join("b/new.json"));
        assert_eq!(made.expect("there"), "three");

        // A pipe is written to, not replaced.
        let pipe = ws.join("pipe");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.expect("mkfifo runs").success());
        let staged = new("pipe").expect("asked for");
        write(&staged, "four");
        let reader = {
            let pipe = pipe.clone();
            std::thread::spawn(move || std::fs::read_to_string(pipe))
        };
        drop(staged);
        assert_eq!(reader.join().expect("joined").expect("read"), "four");
        assert!(!pipe.is_file());

        // So is a descriptor that only the host has.
        let mut open = std::fs::File::create(ws.join("open")).expect("a file");
        let fd = std::os::fd::AsRawFd::as_raw_fd(&open);
        let cloexec = |file: &std::fs::File, on| {
            let flags = nix::fcntl::FdFlag::from_bits_truncate(on);
            nix::fcntl::fcntl(file, nix::fcntl::FcntlArg::F_SETFD(flags)).expect("set");
        };
        cloexec(&open, 0);
        std::io::Write::write_all(&mut open, b"before ").expect("written");
        let pid = std::process::id();
        std::os::unix::fs::symlink(format!("/dev/fd/{fd}"), ws.join("fd")).expect("a link");
        let link = ws.join("fd").display().to_string();
        for own in [
            &format!("/proc/self/fd/{fd}"),
            &format!("/dev/fd/{fd}"),
            &format!("/proc/{pid}/fd/{fd}"),
            &link,
        ] {
            let staged = new(own).expect("asked for");
            write(&staged, "five ");
            drop(staged);
        }
        // Between what else is written through it.
        std::io::Write::write_all(&mut open, b"after").expect("written");
        let made = std::fs::read_to_string(ws.join("open"));
        assert_eq!(made.expect("there"), "before five five five five after");
        // But not one that is not open, or that this process opened itself.
        cloexec(&open, nix::libc::FD_CLOEXEC);
        for not_the_users in [fd, 987_654] {
            let staged = new(&format!("/dev/fd/{not_the_users}")).expect("asked for");
            write(&staged, "lost");
            assert!(staged.deliver().is_err(), "{not_the_users}");
            assert!(staged.dir.join(StagedReport::FILE).exists());
        }
        let made = std::fs::read_to_string(ws.join("open"));
        assert_eq!(made.expect("there"), "before five five five five after");

        // Links that lead nowhere are an error, and stay.
        std::os::unix::fs::symlink("loop", ws.join("loop")).expect("a link");
        assert!(StagedReport::new("loop", &ws, dir.clone()).is_err());

        // A report that cannot be delivered is kept.
        let staged = new("gone/report.json").expect("asked for");
        write(&staged, "six");
        std::fs::remove_dir(ws.join("gone")).expect("removed");
        drop(staged);
        let kept = std::fs::read_to_string(dir.join(StagedReport::FILE));
        assert_eq!(kept.expect("there"), "six");

        let staged = new("a/report.json").expect("asked for");
        std::fs::write(ws.join("secret"), "secret").expect("written");
        std::os::unix::fs::symlink(ws.join("secret"), dir.join(StagedReport::FILE))
            .expect("a link");
        drop(staged);
        assert_eq!(std::fs::read_to_string(&wanted).expect("there"), "two");
        std::fs::remove_dir_all(&root).expect("removed");
    }

    /// The guest is told of a report only where it can write one, which is
    /// never where the host was.
    #[test]
    fn the_guest_is_told_of_a_report_only_with_its_share() {
        let report = |value: &str, shares: &[ResolvedShare]| {
            let var = |name: &str, value: &str| (name.to_owned(), value.to_owned());
            let vars = [
                var("HOME", "/root"),
                var(n_vm_protocol::ENV_REPORT, value),
                var("BOLERO_RANDOM_ITERATIONS", "3"),
            ];
            let ws = Path::new("/ws");
            ContainerParams::forwarded_vars(vars.into_iter(), None, ws, None, shares)
        };
        let iterations = ("BOLERO_RANDOM_ITERATIONS".to_owned(), "3".to_owned());
        let shares = [ResolvedShare {
            share: n_vm_protocol::REPORT_SHARE,
            host_dir: PathBuf::from("/tmp/staged"),
            guest_path: "/run/n-vm-shares/report".into(),
        }];
        let staged = (
            n_vm_protocol::ENV_REPORT.to_owned(),
            "/run/n-vm-shares/report/report.json".to_owned(),
        );
        let (without, with) = ([iterations.clone()], [iterations, staged]);
        for wanted in ["/ws/report.json", "/ws/stdout", "/dev/stdout", "/dev/fd/9"] {
            assert_eq!(report(wanted, &[]), without, "{wanted}");
            assert_eq!(report(wanted, &shares), with, "{wanted}");
        }
    }

    /// A campaign's corpus merge, with its root outside the workspace: the
    /// corpus it replaces is a seed directory nothing else opens, so it
    /// gets the read-only window.
    #[test]
    fn a_merge_outside_the_workspace_reads_its_old_corpus_through_the_seeds_window() {
        let engine = "-merge=1 -artifact_prefix=/tmp/scratch/ /c/b/t/corpus.merged /c/b/t/corpus";
        let plan = plan_fuzz_shares(&fuzz_config(), engine, &[], Path::new("/ws"))
            .expect("one seed directory fits");
        let got: Vec<_> = plan
            .iter()
            .map(|(share, dir)| (share.role, share.writable, dir.to_str().expect("utf-8")))
            .collect();
        assert_eq!(
            got,
            vec![
                ("corpus", true, "/c/b/t/corpus.merged"),
                ("crashes", true, "/tmp/scratch"),
                ("seeds", false, "/c/b/t/corpus"),
            ],
        );
    }

    /// A seed directory the guest already sees needs no window: one in the
    /// workspace, relative or not, one in the Nix store, and one inside a
    /// directory another share opens -- which is where `cargo-bolero` puts the crashes directory it
    /// passes as a seed.
    #[test]
    fn a_seed_the_guest_can_already_read_opens_no_window() {
        let engine =
            "/c/corpus /ws/seeds fuzz/seeds /c/corpus/old /nix/store/x -artifact_prefix=/a/";
        let plan = plan_fuzz_shares(&fuzz_config(), engine, &[], Path::new("/ws"))
            .expect("every seed is reachable");
        assert!(
            plan.iter().all(|(share, _)| share.role != "seeds"),
            "{plan:?}"
        );
        let plan = plan_fuzz_shares(&fuzz_config(), ENGINE, &[], Path::new("/ws"))
            .expect("every seed is reachable");
        assert!(
            plan.iter().all(|(share, _)| share.role != "seeds"),
            "{plan:?}"
        );
    }

    /// One window for seeds, so two seed directories out of the guest's
    /// sight are an error naming both, not a run that reads one of them.
    /// Named twice is still one.
    #[test]
    fn two_unreachable_seed_directories_are_an_error() {
        let plan = plan_fuzz_shares(&fuzz_config(), "/c/corpus /s/a /s/a", &[], Path::new("/ws"))
            .expect("one directory, named twice");
        assert_eq!(plan.last().map(|(share, _)| share.role), Some("seeds"));
        let err = plan_fuzz_shares(&fuzz_config(), "/c/corpus /s/b /s/a", &[], Path::new("/ws"))
            .expect_err("two directories");
        match err {
            ContainerError::SeedsUnreachable { dirs } => {
                assert_eq!(dirs, [PathBuf::from("/s/a"), PathBuf::from("/s/b")]);
            }
            other => panic!("{other:?}"),
        }
    }

    /// The container's bind mount of each window matches its writability:
    /// the seeds window cannot be written even before the daemon refuses.
    #[test]
    fn the_seeds_window_is_bind_mounted_read_only() {
        let roots = ScratchRoots {
            test_root: PathBuf::from("/nix/store/fake-test-root"),
            vm_root: PathBuf::from("/nix/store/fake-vm-root"),
        };
        let shares = [
            ResolvedShare {
                share: n_vm_protocol::CORPUS_SHARE,
                host_dir: PathBuf::from("/c/corpus.merged"),
                guest_path: "/c/corpus.merged".into(),
            },
            ResolvedShare {
                share: n_vm_protocol::SEEDS_SHARE,
                host_dir: PathBuf::from("/c/corpus"),
                guest_path: "/c/corpus".into(),
            },
        ];
        let mounts = ContainerParams::build_scratch_mounts_in(None, &roots, &shares);
        let read_only = |target: &str| {
            mounts
                .iter()
                .find(|m| m.target.as_deref() == Some(target))
                .and_then(|m| m.read_only)
        };
        assert_eq!(read_only(n_vm_protocol::CORPUS_SHARE_PATH), Some(false));
        assert_eq!(read_only(n_vm_protocol::SEEDS_SHARE_PATH), Some(true));
    }

    /// The daemon resolves a share's source, which it sees elsewhere if that is
    /// in the store.
    #[test]
    fn a_share_in_the_store_is_mounted_from_where_the_daemon_sees_it() {
        let roots = ScratchRoots {
            test_root: PathBuf::from("/nix/store/fake-test-root"),
            vm_root: PathBuf::from("/nix/store/fake-vm-root"),
        };
        let shares = [ResolvedShare {
            share: n_vm_protocol::SEEDS_SHARE,
            host_dir: PathBuf::from("/nix/store/seeds"),
            guest_path: "/run/n-vm-shares/seeds".into(),
        }];
        let mounts = ContainerParams::build_scratch_mounts_in(Some("/share"), &roots, &shares);
        let source = mounts
            .iter()
            .find(|m| m.target.as_deref() == Some(n_vm_protocol::SEEDS_SHARE_PATH))
            .and_then(|m| m.source.as_deref());
        let seen = n_vm_protocol::host_visible_path_in(Some("/share"), "/nix/store/seeds");
        assert_eq!(source, Some(seen.as_str()));
    }

    /// Each VM test's profiles get a directory of their own under the
    /// host's, so that tests running at once never write the same file.
    #[test]
    fn a_vm_test_writes_its_coverage_beside_the_hosts() {
        let dir =
            coverage_dir("/w/target/profraw/cov-%m.profraw", "tests::a::b").expect("a directory");
        assert_eq!(
            dir,
            PathBuf::from(format!(
                "/w/target/profraw/vm/tests__a__b-{}",
                std::process::id()
            ))
        );
        assert!(coverage_dir("/dev/null", "t").is_none());
        assert!(coverage_dir("", "t").is_none());
        assert!(coverage_dir("default.profraw", "t").is_none());
        let relative = coverage_dir("profraw/cov-%m.profraw", "t").expect("a directory");
        assert!(relative.is_absolute(), "{}", relative.display());
    }

    /// The container tier writes its profile through the coverage share's
    /// bind mount, and only when there is one.
    #[test]
    fn the_container_tier_writes_its_profile_to_the_coverage_share() {
        let profile = |shares: &[ResolvedShare]| {
            sample_params()
                .build_config(
                    EffectiveBackend::CloudHypervisor,
                    Accel::Kvm,
                    None,
                    shares,
                    None,
                )
                .env
                .unwrap_or_default()
                .into_iter()
                .filter(|e| e.starts_with("LLVM_PROFILE_FILE="))
                .collect::<Vec<_>>()
        };
        assert_eq!(profile(&[]), Vec::<String>::new());
        let shares = [ResolvedShare {
            share: n_vm_protocol::COVERAGE_SHARE,
            host_dir: PathBuf::from("/w/profraw/vm/t-1"),
            guest_path: "/workspace/profraw/vm/t-1".into(),
        }];
        assert_eq!(
            profile(&shares),
            ["LLVM_PROFILE_FILE=/vm.coverage/container.profraw"]
        );
    }

    /// Builds a representative [`ContainerParams`] for use in config
    /// builder tests without hitting the filesystem or process table.
    fn sample_params() -> ContainerParams {
        ContainerParams {
            bin_path: PathBuf::from("/target/debug/deps/my_test-abc123"),
            bin_dir: PathBuf::from("/target/debug/deps"),
            test_name: "tests::my_test".into(),
            uid: nix::unistd::Uid::from_raw(1000),
            gid: nix::unistd::Gid::from_raw(1000),
            device_groups: vec![
                nix::unistd::Gid::from_raw(36),
                nix::unistd::Gid::from_raw(108),
            ],
            scratch_roots: ScratchRoots {
                test_root: PathBuf::from("/nix/store/fake-test-root"),
                vm_root: PathBuf::from("/nix/store/fake-vm-root"),
            },
        }
    }

    #[test]
    fn config_leaves_image_selection_to_the_guard() {
        let config = sample_params().build_config(
            EffectiveBackend::CloudHypervisor,
            Accel::Kvm,
            None,
            &[],
            None,
        );
        assert!(config.image.is_none());
    }

    #[test]
    fn test_command_wraps_with_qemu_when_cross() {
        let p = sample_params();
        let native = p.build_test_command(None);
        assert_eq!(
            native[0],
            p.bin_path_str(),
            "native runs the binary directly"
        );

        let interp = "/nix/store/x-qemu-user/bin/qemu-aarch64";
        let cross = p.build_test_command(Some(interp));
        assert_eq!(
            cross[0], interp,
            "cross prepends the user-mode QEMU interpreter"
        );
        assert_eq!(cross[1], p.bin_path_str(), "binary follows the interpreter");
        // The remaining args (test name, --exact, ...) are identical.
        assert_eq!(cross[2..], native[1..]);
    }

    #[test]
    fn config_propagates_backend_and_accel_env() {
        let config =
            sample_params().build_config(EffectiveBackend::Qemu, Accel::Tcg, None, &[], None);
        let env = config.env.as_ref().expect("env");
        assert!(
            env.iter().any(|e| e == "N_VM_BACKEND=qemu"),
            "expected N_VM_BACKEND=qemu in {env:?}",
        );
        assert!(
            env.iter().any(|e| e == "N_VM_ACCEL=tcg"),
            "expected N_VM_ACCEL=tcg in {env:?}",
        );
    }

    #[test]
    fn config_disables_networking() {
        let config = sample_params().build_config(
            EffectiveBackend::CloudHypervisor,
            Accel::Kvm,
            None,
            &[],
            None,
        );
        assert_eq!(config.network_disabled, Some(true));
        let host = config.host_config.as_ref().expect("host_config");
        assert_eq!(host.network_mode.as_deref(), Some("none"));
    }

    #[test]
    fn config_sets_environment_variables() {
        let config = sample_params().build_config(
            EffectiveBackend::CloudHypervisor,
            Accel::Kvm,
            None,
            &[],
            None,
        );
        let env = config.env.as_ref().expect("env should be set");
        let expected = format!("{ENV_IN_TEST_CONTAINER}={ENV_MARKER_VALUE}");
        assert!(
            env.contains(&expected),
            "env should contain {expected}: {env:?}",
        );
        assert!(
            env.iter().any(|e| e == "RUST_BACKTRACE=1"),
            "env should enable RUST_BACKTRACE: {env:?}",
        );
    }

    #[test]
    fn config_runs_as_root() {
        let config = sample_params().build_config(
            EffectiveBackend::CloudHypervisor,
            Accel::Kvm,
            None,
            &[],
            None,
        );
        // The container runs as root so that capabilities in the
        // bounding set are effective without ambient-cap gymnastics.
        assert_eq!(config.user.as_deref(), Some("0:0"));
    }

    /// Running as root, the container tier cannot learn who ran the test
    /// from its own uid, and needs it for what the guest writes.
    #[test]
    fn config_names_the_host_user() {
        let config = sample_params().build_config(
            EffectiveBackend::CloudHypervisor,
            Accel::Kvm,
            None,
            &[],
            None,
        );
        let env = config.env.expect("env should be set");
        assert!(env.contains(&"N_VM_HOST_UID=1000".to_owned()), "{env:?}");
        assert!(env.contains(&"N_VM_HOST_GID=1000".to_owned()), "{env:?}");
    }

    #[test]
    fn config_passes_device_groups() {
        let params = sample_params();
        let config = params.build_config(
            EffectiveBackend::CloudHypervisor,
            Accel::Kvm,
            None,
            &[],
            None,
        );
        let host = config.host_config.as_ref().expect("host_config");
        let groups = host.group_add.as_ref().expect("group_add");
        // The sample_params use GIDs 36 and 108.
        assert!(groups.contains(&"36".to_string()));
        assert!(groups.contains(&"108".to_string()));
    }

    #[test]
    fn config_is_unprivileged_with_minimal_caps() {
        let config = sample_params().build_config(
            EffectiveBackend::CloudHypervisor,
            Accel::Kvm,
            None,
            &[],
            None,
        );
        let host = config.host_config.as_ref().expect("host_config");
        assert_eq!(host.privileged, Some(false));

        // All default caps are dropped; only REQUIRED_CAPS are added back.
        let drop = host.cap_drop.as_ref().expect("cap_drop");
        assert_eq!(drop, &["ALL"], "cap_drop should drop ALL capabilities");

        let caps = host.cap_add.as_ref().expect("cap_add");
        for required in &REQUIRED_CAPS {
            assert!(
                caps.iter().any(|c| c == *required),
                "missing required capability: {required}",
            );
        }

        // Seccomp must be disabled so that AF_VSOCK sockets (family 40)
        // are not blocked by Docker's default seccomp profile.
        let security = host.security_opt.as_ref().expect("security_opt");
        assert!(
            security.iter().any(|s| s == "seccomp=unconfined"),
            "security_opt should contain seccomp=unconfined: {security:?}",
        );

        // AppArmor must be disabled so that virtiofsd can initialise
        // its FUSE filesystem server.  Docker's `docker-default`
        // AppArmor profile restricts operations that virtiofsd needs,
        // causing it to exit before creating its Unix socket.
        assert!(
            security.iter().any(|s| s == "apparmor=unconfined"),
            "security_opt should contain apparmor=unconfined: {security:?}",
        );
    }

    #[test]
    fn config_has_readonly_rootfs() {
        let config = sample_params().build_config(
            EffectiveBackend::CloudHypervisor,
            Accel::Kvm,
            None,
            &[],
            None,
        );
        let host = config.host_config.as_ref().expect("host_config");
        assert_eq!(host.readonly_rootfs, Some(true));
    }

    #[test]
    fn config_does_not_auto_remove_and_never_restarts() {
        let config = sample_params().build_config(
            EffectiveBackend::CloudHypervisor,
            Accel::Kvm,
            None,
            &[],
            None,
        );
        let host = config.host_config.as_ref().expect("host_config");
        assert_eq!(host.auto_remove, Some(false));
        let restart = host.restart_policy.as_ref().expect("restart_policy");
        assert_eq!(restart.name, Some(RestartPolicyNameEnum::NO));
    }

    #[test]
    fn device_mappings_cover_all_required_devices() {
        let mappings = ContainerParams::build_device_mappings();
        assert_eq!(mappings.len(), REQUIRED_DEVICES.len());
        for device in &REQUIRED_DEVICES {
            let found = mappings.iter().any(|m| {
                m.path_on_host.as_deref() == Some(*device)
                    && m.path_in_container.as_deref() == Some(*device)
            });
            assert!(found, "missing device mapping for {device}");
        }
    }

    #[test]
    fn device_mappings_have_full_permissions() {
        let mappings = ContainerParams::build_device_mappings();
        for mapping in &mappings {
            assert_eq!(
                mapping.cgroup_permissions.as_deref(),
                Some("rwm"),
                "device {:?} should have rwm permissions",
                mapping.path_on_host,
            );
        }
    }

    #[test]
    fn test_command_starts_with_binary_path() {
        let params = sample_params();
        let cmd = params.build_test_command(None);
        assert_eq!(cmd[0], "/target/debug/deps/my_test-abc123");
    }

    #[test]
    fn test_command_passes_test_name_with_exact() {
        let params = sample_params();
        let cmd = params.build_test_command(None);
        assert_eq!(cmd[1], "tests::my_test");
        assert!(cmd.contains(&"--exact".to_string()));
        assert!(cmd.contains(&"--no-capture".to_string()));
        assert!(cmd.contains(&"--format=terse".to_string()));
    }

    #[test]
    fn mounts_include_bin_dir_at_original_path() {
        let params = sample_params();
        let mounts = ContainerParams::build_mounts_in(None, &params, &[], None);
        let direct = mounts
            .iter()
            .find(|m| m.target.as_deref() == Some("/target/debug/deps"));
        assert!(
            direct.is_some(),
            "should mount bin_dir at its original path"
        );
        let direct = direct.unwrap();
        assert_eq!(direct.source.as_deref(), Some("/target/debug/deps"));
        assert_eq!(direct.read_only, Some(true));
    }

    /// The guest builds its child's environment from nothing, so this mount
    /// is the only way anything reaches it.  Without it a bolero test in the
    /// guest silently drops to its random driver and still passes.
    #[test]
    fn mounts_include_the_forwarded_env_dir_when_there_is_one() {
        let params = sample_params();
        let env_dir = std::path::Path::new("/tmp/n-vm-env-1-tests_my_test");
        let mounts = ContainerParams::build_mounts_in(None, &params, &[], Some(env_dir));
        let expected_target = format!("{VM_ROOT_SHARE_PATH}/{VM_ENV_DIR}");
        let mount = mounts
            .iter()
            .find(|m| m.target.as_deref() == Some(expected_target.as_str()))
            .expect("forwarded env dir should be mounted into the root share");
        assert_eq!(
            mount.source.as_deref(),
            Some("/tmp/n-vm-env-1-tests_my_test")
        );
        // Read-only: the guest only reads this, and virtiofsd serves the
        // root share `--readonly` regardless, so a read-write mount would
        // claim an access the guest does not have.
        assert_eq!(mount.read_only, Some(true));
    }

    /// Nothing to forward must add no mount at all, so an ordinary test is
    /// unaffected by this path existing.
    #[test]
    fn no_env_dir_means_no_env_mount() {
        let mounts = ContainerParams::build_mounts_in(None, &sample_params(), &[], None);
        let unexpected = format!("{VM_ROOT_SHARE_PATH}/{VM_ENV_DIR}");
        assert!(
            !mounts
                .iter()
                .any(|m| m.target.as_deref() == Some(unexpected.as_str()))
        );
    }

    #[test]
    fn mounts_include_bin_dir_at_vm_test_bin_dir() {
        let params = sample_params();
        let mounts = ContainerParams::build_mounts_in(None, &params, &[], None);
        let expected_target = format!("{VM_ROOT_SHARE_PATH}/{VM_TEST_BIN_DIR}");
        let mirror = mounts
            .iter()
            .find(|m| m.target.as_deref() == Some(expected_target.as_str()));
        assert!(
            mirror.is_some(),
            "should mount bin_dir at {expected_target}",
        );
        let mirror = mirror.unwrap();
        assert_eq!(mirror.source.as_deref(), Some("/target/debug/deps"));
        assert_eq!(mirror.read_only, Some(true));
    }

    #[test]
    fn every_mount_follows_the_one_it_nests_inside() {
        let params = sample_params();
        let roots = ScratchRoots {
            test_root: PathBuf::from("/nix/store/fake-test-root"),
            vm_root: PathBuf::from("/nix/store/fake-vm-root"),
        };
        let params = ContainerParams {
            scratch_roots: roots,
            ..params
        };
        let mounts = ContainerParams::build_mounts_in(None, &params, &[], None);

        let targets: Vec<&str> = mounts.iter().filter_map(|m| m.target.as_deref()).collect();
        assert!(
            targets.contains(&VM_ROOT_SHARE_PATH),
            "the fixture did not produce the parent mount, so this proves nothing: {targets:?}"
        );
        let nested = format!("{VM_ROOT_SHARE_PATH}/{VM_TEST_BIN_DIR}");
        assert!(
            targets.contains(&nested.as_str()),
            "the fixture did not produce a nested mount, so this proves nothing: {targets:?}"
        );

        for (later, target) in targets.iter().enumerate() {
            for (earlier, parent) in targets.iter().enumerate() {
                if earlier <= later || !target.starts_with(&format!("{parent}/")) {
                    continue;
                }
                panic!(
                    "{target} is mounted before {parent} that contains it. runc would have to \
                     create the mountpoint in the read-only container rootfs, and the container \
                     fails to start. Order: {targets:?}"
                );
            }
        }
    }

    #[test]
    fn scratch_mounts_include_nix_store() {
        let roots = ScratchRoots {
            test_root: PathBuf::from("/nix/store/fake-test-root"),
            vm_root: PathBuf::from("/nix/store/fake-vm-root"),
        };
        let mounts = ContainerParams::build_scratch_mounts_in(None, &roots, &[]);
        let nix_mount = mounts
            .iter()
            .find(|m| m.target.as_deref() == Some("/nix/store"));
        assert!(
            nix_mount.is_some(),
            "scratch mounts should include /nix/store",
        );
        let nix_mount = nix_mount.unwrap();
        assert_eq!(nix_mount.source.as_deref(), Some("/nix/store"));
        assert_eq!(nix_mount.read_only, Some(true));
    }

    #[test]
    fn scratch_mounts_include_vm_root() {
        let roots = ScratchRoots {
            test_root: PathBuf::from("/nix/store/fake-test-root"),
            vm_root: PathBuf::from("/nix/store/fake-vm-root"),
        };
        let mounts = ContainerParams::build_scratch_mounts_in(None, &roots, &[]);
        let vm_mount = mounts
            .iter()
            .find(|m| m.target.as_deref() == Some(VM_ROOT_SHARE_PATH));
        assert!(
            vm_mount.is_some(),
            "scratch mounts should include {VM_ROOT_SHARE_PATH}",
        );
        let vm_mount = vm_mount.unwrap();
        assert_eq!(vm_mount.source.as_deref(), Some("/nix/store/fake-vm-root"),);
        assert_eq!(vm_mount.read_only, Some(true));
    }

    #[test]
    fn a_host_share_redirects_every_store_source_and_no_target() {
        // The regression this exists for: CI sets N_VM_HOST_SHARE_DIR for the
        // whole job, so `build_scratch_mounts` reading it directly made the two
        // tests above fail there and pass here. Assert both modes explicitly
        // instead, and assert the thing that actually has to hold -- sources
        // move, targets do not.
        let roots = ScratchRoots {
            test_root: PathBuf::from("/nix/store/fake-test-root"),
            vm_root: PathBuf::from("/nix/store/fake-vm-root"),
        };
        let plain = ContainerParams::build_scratch_mounts_in(None, &roots, &[]);
        let shared = ContainerParams::build_scratch_mounts_in(Some("/w/.share"), &roots, &[]);

        assert_eq!(
            plain.len(),
            shared.len(),
            "a share changes where mounts come from, never how many there are",
        );
        for (plain, shared) in plain.iter().zip(shared.iter()) {
            assert_eq!(
                plain.target, shared.target,
                "targets are resolved inside the container and must not move",
            );
            let before = plain.source.as_deref().unwrap_or_default();
            let after = shared.source.as_deref().unwrap_or_default();
            if let Some(rest) = before.strip_prefix("/nix/store") {
                assert_eq!(
                    after,
                    format!("/w/.share/nix/store{rest}"),
                    "a store source belongs under the share",
                );
            } else {
                assert_eq!(
                    before, after,
                    "{before} is not in the store and must be left alone",
                );
            }
        }
    }

    #[test]
    fn scratch_mounts_are_bind_mounts_with_expected_permissions() {
        let roots = ScratchRoots {
            test_root: PathBuf::from("/nix/store/fake-test-root"),
            vm_root: PathBuf::from("/nix/store/fake-vm-root"),
        };
        let mounts = ContainerParams::build_scratch_mounts_in(None, &roots, &[]);
        // At minimum we expect /nix/store, /vm.root, and /dev/hugepages.
        // testroot subdirectory mounts depend on what's on disk, so
        // we can't assert an exact count, but we can verify invariants
        // on whatever mounts are returned.
        assert!(
            mounts.len() >= 3,
            "scratch mounts should have at least /nix/store, /vm.root, and /dev/hugepages, got {}",
            mounts.len(),
        );
        // /dev/hugepages is the only read-write mount; everything else
        // should be read-only.
        for mount in &mounts {
            assert_eq!(
                mount.typ,
                Some(bollard::models::MountType::BIND),
                "all scratch mounts should be bind mounts",
            );
            let target = mount.target.as_deref().unwrap_or("");
            if target == "/dev/hugepages" {
                assert_eq!(
                    mount.read_only,
                    Some(false),
                    "/dev/hugepages must be read-write for hugepage allocation",
                );
            } else {
                assert_eq!(
                    mount.read_only,
                    Some(true),
                    "scratch mount {target} should be read-only",
                );
            }
        }
    }

    #[test]
    fn scratch_mounts_include_hugepages() {
        let roots = ScratchRoots {
            test_root: PathBuf::from("/nix/store/fake-test-root"),
            vm_root: PathBuf::from("/nix/store/fake-vm-root"),
        };
        let mounts = ContainerParams::build_scratch_mounts_in(None, &roots, &[]);
        let hp_mount = mounts
            .iter()
            .find(|m| m.target.as_deref() == Some("/dev/hugepages"));
        assert!(
            hp_mount.is_some(),
            "scratch mounts should include /dev/hugepages",
        );
        let hp_mount = hp_mount.unwrap();
        assert_eq!(hp_mount.source.as_deref(), Some("/dev/hugepages"));
        assert_eq!(
            hp_mount.read_only,
            Some(false),
            "/dev/hugepages must be read-write",
        );
    }

    #[test]
    fn all_mounts_are_private_non_recursive_bind_mounts() {
        let params = sample_params();
        let mounts = ContainerParams::build_mounts_in(None, &params, &[], None);
        for mount in &mounts {
            assert_eq!(mount.typ, Some(bollard::models::MountType::BIND),);
            let opts = mount.bind_options.as_ref().expect("bind_options");
            assert_eq!(
                opts.propagation,
                Some(bollard::models::MountBindOptionsPropagationEnum::PRIVATE),
            );
            assert_eq!(opts.non_recursive, Some(true));
            assert_eq!(opts.create_mountpoint, Some(true));
        }
    }

    #[test]
    fn tmpfs_mounts_vm_run_dir_with_security_flags() {
        let params = sample_params();
        let tmpfs = params.build_tmpfs();
        assert_eq!(tmpfs.len(), 1);
        let opts = tmpfs.get(VM_RUN_DIR).expect("should have VM_RUN_DIR entry");
        assert!(opts.contains("nodev"), "tmpfs should be nodev: {opts}");
        assert!(opts.contains("noexec"), "tmpfs should be noexec: {opts}");
        assert!(opts.contains("nosuid"), "tmpfs should be nosuid: {opts}");
        assert!(opts.contains("uid=1000"), "tmpfs should set uid: {opts}");
        assert!(opts.contains("gid=1000"), "tmpfs should set gid: {opts}");
    }

    #[test]
    fn read_only_bind_mount_sets_expected_fields() {
        let mount = ContainerParams::read_only_bind_mount("/src/dir", "/dst/dir".to_string());
        assert_eq!(mount.source.as_deref(), Some("/src/dir"));
        assert_eq!(mount.target.as_deref(), Some("/dst/dir"));
        assert_eq!(mount.read_only, Some(true));
        assert_eq!(mount.typ, Some(bollard::models::MountType::BIND));
    }

    /// The container tier is where the VM timeout is computed, so a scale
    /// that stays on the host is a scale that does nothing. Measured: a
    /// coverage run whose unit tests saw 180s still had its guest shot at 60s.
    #[test]
    fn the_overhead_scale_is_carried_into_the_container() {
        // SAFETY: single-threaded test process under nextest, and the value is
        // removed before returning.
        unsafe { std::env::set_var(n_vm_protocol::ENV_OVERHEAD_SCALE, "3") };
        let params = sample_params();
        let config = params.build_config(EffectiveBackend::Qemu, Accel::Tcg, None, &[], None);
        unsafe { std::env::remove_var(n_vm_protocol::ENV_OVERHEAD_SCALE) };
        let env = config.env.unwrap_or_default();
        assert!(
            env.iter()
                .any(|e| e == &format!("{}=3", n_vm_protocol::ENV_OVERHEAD_SCALE)),
            "the scale must reach the tier that uses it; got {env:?}",
        );
    }

    #[test]
    fn required_caps_has_no_duplicates() {
        let mut sorted = REQUIRED_CAPS.to_vec();
        sorted.sort();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            REQUIRED_CAPS.len(),
            "REQUIRED_CAPS contains duplicates",
        );
    }

    #[test]
    fn required_devices_has_no_duplicates() {
        let mut sorted = REQUIRED_DEVICES.to_vec();
        sorted.sort();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            REQUIRED_DEVICES.len(),
            "REQUIRED_DEVICES contains duplicates",
        );
    }

    #[test]
    fn required_devices_are_all_absolute_paths() {
        for device in &REQUIRED_DEVICES {
            assert!(
                device.starts_with('/'),
                "device path should be absolute: {device}",
            );
        }
    }
}
