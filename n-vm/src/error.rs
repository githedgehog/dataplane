// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Dedicated error types for the `n-vm` test infrastructure.
//!
//! These replace the bare `.expect()` / `panic!()` calls that previously
//! made every failure path unrecoverable, giving callers the option to
//! handle errors via [`Result`] instead.
//!
//! # Design notes
//!
//! Each tier of the nested test environment has its own error enum:
//!
//! - [`VmError`] -- failures in the **container -> VM** tier
//!   ([`run_in_vm`](crate::run_in_vm) / [`TestVm`](crate::vm::TestVm)).
//! - [`ContainerError`] -- failures in the **host -> container** tier
//!   ([`run_test_in_vm`](crate::run_test_in_vm)).
//!
//! `VmError` contains only variants that are common to every hypervisor
//! backend (process spawning, socket polling, vsock, virtiofsd, etc.).
//! Backend-specific errors (e.g. cloud-hypervisor's event-monitor pipe or
//! REST API failures) are represented by the [`Backend`](VmError::Backend)
//! variant, which wraps a `Box<dyn Error>`.  Each backend module defines
//! its own error enum (e.g.
//! [`CloudHypervisorError`](crate::cloud_hypervisor::error::CloudHypervisorError))
//! that is boxed into this variant at the [`HypervisorBackend::launch`]
//! call site.
//!
//! # Diagnostics
//!
//! Both error enums derive [`miette::Diagnostic`] in addition to
//! [`thiserror::Error`].  This gives each variant a stable error code
//! (e.g. `n_vm::kvm_not_accessible`) and, where applicable, an
//! actionable `help` hint that is rendered by miette's fancy reporter.
//! The `thiserror` Display messages and `#[source]` chains are unchanged
//! -- miette layers on top without replacing anything.
//!
//! [`HypervisorBackend::launch`]: crate::backend::HypervisorBackend::launch

use std::path::PathBuf;
use std::time::Duration;

/// Errors that can occur while launching or managing a VM in the
/// container tier.
///
/// This enum covers failure modes common to **all** hypervisor backends:
/// binary-path resolution, virtiofsd spawning, vsock listener binding,
/// KVM accessibility, hypervisor process spawning, and socket polling.
///
/// Backend-specific errors are wrapped in the [`Backend`](Self::Backend)
/// variant so that [`VmError`] does not need to know about any particular
/// hypervisor's internals.
///
/// Returned by [`TestVm::launch`](crate::vm::TestVm::launch) and
/// [`run_in_vm`](crate::run_in_vm).
#[derive(Debug, thiserror::Error, miette::Diagnostic)]
pub enum VmError {
    /// The [`VmConfig`](crate::config::VmConfig) failed validation before
    /// launch (e.g. guest memory not aligned to the hugepage size).
    #[error("invalid VM configuration: {reason}")]
    #[diagnostic(
        code(n_vm::invalid_config),
        help(
            "check the `const VmConfig` the test names with `config = ...`; \
              guest memory must be a multiple of the configured hugepage size"
        )
    )]
    InvalidConfig {
        /// Why the configuration was rejected.
        reason: String,
    },

    /// The guest kernel does not provide features the test declared it
    /// needs.
    ///
    /// A hard failure rather than a skip because the only kernels that exist
    /// today are ones *we* build from our own fragments: if such a kernel
    /// lacks a required symbol, the fragment list is wrong and silently
    /// skipping would hide that.  Once a profile can name a kernel we did
    /// not build, an unmet requirement there is a finding about that kernel
    /// rather than a bug in our config, and should be reported as a skip
    /// instead.
    #[error(
        "guest kernel is missing {} required feature(s): {}",
        missing.len(),
        missing.iter().map(|s| format!("CONFIG_{s}")).collect::<Vec<_>>().join(", "),
    )]
    #[diagnostic(
        code(n_vm::kernel_features_unmet),
        help(
            "add the symbol to the kernel config fragments in \
              nix/overlays/dataplane-dev.nix and re-run `just setup-roots`, or \
              drop it from the test's `kernel_features` if it is not actually \
              needed"
        )
    )]
    KernelFeaturesUnmet {
        /// Kconfig symbols the kernel does not provide, without the
        /// `CONFIG_` prefix.
        missing: Vec<&'static str>,
    },

    /// The guest kernel's config could not be read.
    #[error(transparent)]
    #[diagnostic(transparent)]
    KernelConfig(#[from] crate::kernel_config::KernelConfigError),

    /// The kernel manifest could not be read, or does not describe a kernel
    /// usable for this guest.
    ///
    /// Forwarded verbatim: the manifest errors already carry the diagnostic
    /// the developer needs (usually "run `just setup-roots`"), and wrapping
    /// them in a second layer of prose would bury it.
    #[error(transparent)]
    #[diagnostic(transparent)]
    KernelManifest(#[from] crate::kernel_manifest::KernelManifestError),

    /// `argv[0]` was not available, so the test binary path could not be
    /// determined.
    ///
    /// This can happen if the process was spawned without arguments (e.g.
    /// via a bare `execve` with an empty argv array).
    #[error("argv[0] missing: cannot determine test binary path")]
    #[diagnostic(
        code(n_vm::missing_argv),
        help(
            "the process was spawned without arguments -- this usually indicates \
              a bare execve with an empty argv array"
        )
    )]
    MissingArgv,

    /// The test binary path (from `argv[0]`) does not contain a `'/'`
    /// separator, so the binary name cannot be extracted.
    ///
    /// This can happen if the binary was invoked via `PATH` lookup without
    /// a directory component (e.g. `my_test` instead of `./my_test`).
    #[error("test binary path does not contain a '/' separator: {path:?}")]
    #[diagnostic(
        code(n_vm::invalid_binary_path),
        help(
            "invoke the test binary with a directory component \
              (e.g. `./my_test` instead of `my_test`)"
        )
    )]
    InvalidBinaryPath {
        /// The argv\[0\] value that could not be split.
        path: PathBuf,
    },

    /// virtiofsd failed to start.
    #[error("failed to spawn virtiofsd")]
    #[diagnostic(
        code(n_vm::virtiofsd_spawn),
        help(
            "is virtiofsd installed at the expected path? \
              check that the binary exists and is executable"
        )
    )]
    VirtiofsdSpawn(#[source] std::io::Error),

    /// A vsock listener socket could not be bound.
    ///
    /// The container tier must bind Unix sockets for each
    /// [`VsockChannel`](n_vm_protocol::VsockChannel) *before* the VM boots.
    /// This error indicates one of those binds failed.
    #[error("failed to bind vsock listener for channel `{label}` at {path:?}")]
    #[diagnostic(
        code(n_vm::vsock_bind),
        help(
            "check that the socket's parent directory exists and is writable, \
              and that no stale socket file is left over from a previous run"
        )
    )]
    VsockBind {
        /// Human-readable channel label (e.g. `"test-stdout"`).
        label: &'static str,
        /// Filesystem path that was passed to `bind()`.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// `/dev/kvm` is missing or inaccessible inside the container.
    ///
    /// Both cloud-hypervisor and QEMU require KVM for hardware-accelerated
    /// virtualisation.  This error is raised during the pre-flight check
    /// before the hypervisor process is spawned.
    #[error("/dev/kvm is not accessible")]
    #[diagnostic(
        code(n_vm::kvm_not_accessible),
        help(
            "ensure /dev/kvm exists on the host and is passed into the container \
             (--device /dev/kvm).  on the host, verify with: \
             `ls -la /dev/kvm` and check group membership with `stat /dev/kvm`"
        )
    )]
    KvmNotAccessible(#[source] std::io::Error),

    /// `/dev/hugepages` is missing or inaccessible inside the container.
    ///
    /// Both cloud-hypervisor and QEMU require hugepage-backed memory for
    /// the VM guest (cloud-hypervisor via `MemoryConfig.hugepages`, QEMU
    /// via `-object memory-backend-file,mem-path=/dev/hugepages`).
    ///
    /// In scratch-mode containers, `/dev/hugepages` must be available as
    /// a hugetlbfs mount.  Privileged containers normally inherit this
    /// from the host, but if the host kernel does not have hugetlbfs
    /// mounted at `/dev/hugepages` or the mount is not propagated into
    /// the container, QEMU/cloud-hypervisor will crash immediately with
    /// an opaque error.
    ///
    /// This pre-flight check runs alongside [`Self::KvmNotAccessible`] to
    /// surface the problem early with a clear message.
    #[error("hugepage pool unavailable")]
    #[diagnostic(
        code(n_vm::hugepages_not_accessible),
        help(
            "reserve pages of the size this VM asks for, e.g. \
             `echo 16 > /sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages`.  \
             no hugetlbfs mount is needed -- both backends allocate through memfd.  \
             note the pool is shared by every VM running at once, so a parallel \
             test run needs roughly one page per concurrent test; \
             `--test-threads=N` bounds that"
        )
    )]
    HugepagesNotAccessible(#[source] std::io::Error),

    /// The hypervisor binary could not be spawned.
    ///
    /// This is the `Command::spawn()` call for whatever hypervisor binary
    /// the active backend uses (e.g. `cloud-hypervisor`, `qemu-system-x86_64`).
    #[error("failed to spawn hypervisor process")]
    #[diagnostic(
        code(n_vm::hypervisor_spawn),
        help(
            "is the hypervisor binary installed and on PATH? \
              check that the binary exists and is executable"
        )
    )]
    HypervisorSpawn(#[source] std::io::Error),

    /// A required socket did not appear on the filesystem, or did not
    /// accept a connection, within the polling timeout.
    ///
    /// Several sockets (API socket, virtiofsd socket, etc.) are created
    /// asynchronously by child processes.  This error means the polling
    /// loop in `wait_for_socket` or `connect_to_socket` exhausted its
    /// retry budget.
    #[error("timed out waiting for socket {path:?} after {timeout:?}")]
    #[diagnostic(
        code(n_vm::socket_timeout),
        help(
            "the process responsible for creating the socket may have crashed \
              before it could do so -- check the hypervisor and virtiofsd \
              stderr output above for clues"
        )
    )]
    SocketTimeout {
        /// The socket path that was being polled.
        path: PathBuf,
        /// Total time spent polling.
        timeout: Duration,
    },

    /// An I/O error occurred while polling for, or connecting to, a
    /// socket.
    #[error("I/O error while waiting for socket {path:?}")]
    #[diagnostic(code(n_vm::socket_poll))]
    SocketPoll {
        /// The socket path that was being polled.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// A backend-specific error occurred during the hypervisor launch
    /// sequence.
    ///
    /// Each [`HypervisorBackend`](crate::backend::HypervisorBackend)
    /// implementation defines its own error type covering failure modes
    /// unique to that hypervisor (e.g. cloud-hypervisor's event-monitor
    /// pipe setup, REST API calls; QEMU's QMP handshake, etc.).  Those
    /// errors are boxed into this variant so that [`VmError`] remains
    /// backend-agnostic.
    ///
    /// The full error chain is preserved through the
    /// [`source()`](std::error::Error::source) method on the inner error,
    /// so miette's reporter will render the complete "caused by" chain.
    #[error(transparent)]
    #[diagnostic(code(n_vm::backend))]
    Backend(#[from] Box<dyn std::error::Error + Send + Sync>),
}

/// Errors that can occur while launching or managing a Docker container
/// in the host tier.
///
/// Returned by [`run_test_in_vm`](crate::run_test_in_vm).
#[derive(Debug, thiserror::Error, miette::Diagnostic)]
pub enum ContainerError {
    /// Could not read `/proc/self/exe` to determine the test binary path.
    #[error("failed to read /proc/self/exe")]
    #[diagnostic(code(n_vm::container::binary_path_read))]
    BinaryPathRead(#[source] std::io::Error),

    /// A `#[corpus]` test's corpus directory could not be derived from its
    /// compile-time source path.
    ///
    /// Reported rather than skipped: the guest cannot say "I had no writable
    /// corpus", so the write lands on the read-only root share and surfaces
    /// as a bare `ReadOnlyFilesystem` far from the cause.
    #[error("cannot derive the corpus directory for a #[corpus] test")]
    #[diagnostic(
        code(n_vm::container::corpus_dir_unresolvable),
        help(
            "`file!()` is `{file}` and the crate directory is `{crate_dir}`, \
             which share no component to anchor on.  A crate at the workspace \
             root cannot be anchored this way, because \
             `--remap-path-prefix==${{src}}` does not preserve its directory \
             name."
        )
    )]
    CorpusDirUnresolvable {
        /// The test's `file!()`, as recorded at compile time.
        file: String,
        /// The test crate's `CARGO_MANIFEST_DIR`.
        crate_dir: String,
    },

    /// The forwarded environment file could not be written on the host.
    ///
    /// Fatal rather than best-effort: the guest cannot report that it was
    /// started without the environment it needed, and the failure is
    /// otherwise silent -- a bolero test that loses `BOLERO_LIBFUZZER_ARGS`
    /// still passes, having quietly stopped fuzzing.
    #[error("failed to write the forwarded environment file {path}")]
    #[diagnostic(code(n_vm::container::env_file_write))]
    EnvFileWrite {
        /// The file that could not be written.
        path: PathBuf,
        /// The underlying filesystem error.
        #[source]
        source: std::io::Error,
    },

    /// What a writable share needs on the host could not be created.
    #[error("failed to create {path} for the {role} share")]
    #[diagnostic(code(n_vm::container::share_dir_create))]
    ShareDirCreate {
        /// Which share it was for.
        role: &'static str,
        /// The directory, or the file in it, that could not be created.
        path: PathBuf,
        /// The underlying filesystem error.
        #[source]
        source: std::io::Error,
    },

    /// A directory the engine is to write to holds the workspace, which the
    /// guest would then be able to write to.
    #[error("the {role} directory {dir} holds the workspace")]
    #[diagnostic(
        code(n_vm::container::share_holds_workspace),
        help(
            "The guest may write to that directory, and must not write to the \
             workspace.  Name one of its own, such as \
             `-artifact_prefix=crashes/run-` rather than `-artifact_prefix=run-`."
        )
    )]
    ShareHoldsWorkspace {
        /// Which share it was for.
        role: &'static str,
        /// The directory that was asked for.
        dir: PathBuf,
    },

    /// A `#[corpus]` test ran outside any cargo workspace.
    ///
    /// The corpus lives beside the test's source, so without a workspace
    /// root there is nowhere to put it.
    #[error("a #[corpus] test requires a cargo workspace, but none was found")]
    #[diagnostic(
        code(n_vm::container::corpus_without_workspace),
        help("set N_VM_WORKSPACE to the workspace root")
    )]
    CorpusWithoutWorkspace,

    /// The engine reads more than one seed directory the guest cannot see.
    ///
    /// A guest sees the workspace and the directories its shares open, and
    /// one more for seeds; each further one would cost another daemon.
    #[error("the engine reads {} seed directories outside the workspace and its shares: {}", dirs.len(), dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>().join(", "))]
    #[diagnostic(
        code(n_vm::container::seeds_unreachable),
        help(
            "a guest can be given one seed directory outside the workspace; move the others inside it"
        )
    )]
    SeedsUnreachable {
        /// The seed directories no share would open.
        dirs: Vec<PathBuf>,
    },

    /// The test named a kernel profile and a backend that disagree.
    ///
    /// A failure rather than a skip.  A profile the *environment* chose can
    /// legitimately not suit a test -- that is what `N_VM_PROFILE` sweeps
    /// are for, and skipping is right.  But a test that writes both halves
    /// itself has described a machine that does not exist, and a skip is
    /// reported as a pass, so it would go green having run nothing.
    #[error(
        "this test names kernel profile `{profile}`, which runs on {profile_backend:?}, \
         but also pins {requested:?}"
    )]
    #[diagnostic(
        code(n_vm::container::profile_contradicts_backend),
        help(
            "a profile is a (kernel, hypervisor) pair; drop the backend, or name a \
              profile that runs on it"
        )
    )]
    ProfileContradictsBackend {
        /// The profile the test named.
        profile: String,
        /// The hypervisor that profile runs on.
        profile_backend: crate::backend::EffectiveBackend,
        /// The hypervisor the test pinned.
        requested: crate::backend::EffectiveBackend,
    },

    /// Could not canonicalize the test binary's parent directory.
    #[error("failed to canonicalize test binary directory")]
    #[diagnostic(code(n_vm::container::binary_path_canonicalize))]
    BinaryPathCanonicalize(#[source] std::io::Error),

    /// The test binary path (from `/proc/self/exe`) has no parent
    /// directory component.
    ///
    /// This is unexpected for a path returned by `readlink`, which should
    /// always be absolute.
    #[error("test binary path has no parent directory: {path}")]
    #[diagnostic(code(n_vm::container::no_parent_directory))]
    NoParentDirectory {
        /// The path that had no parent.
        path: PathBuf,
    },

    /// A filesystem path required for the container configuration is not
    /// valid UTF-8.
    ///
    /// Docker and the container runtime APIs require UTF-8 strings for
    /// mount paths and command arguments.
    #[error("path is not valid UTF-8: {path:?}")]
    #[diagnostic(
        code(n_vm::container::non_utf8_path),
        help(
            "Docker requires UTF-8 mount paths and command arguments; \
              rename or move the file to a path containing only valid UTF-8"
        )
    )]
    NonUtf8Path {
        /// The path that could not be converted to a UTF-8 string.
        path: PathBuf,
    },

    /// A required device node (e.g. `/dev/kvm`) is not accessible on the
    /// host.
    #[error("required device {path:?} is not accessible")]
    #[diagnostic(
        code(n_vm::container::device_not_accessible),
        help(
            "ensure the device node exists on the host and has the correct \
              permissions -- check with `ls -la /dev/<device>`"
        )
    )]
    DeviceNotAccessible {
        /// The device path that could not be stat'd.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Could not connect to the Docker daemon.
    #[error("failed to connect to Docker daemon")]
    #[diagnostic(
        code(n_vm::container::docker_connect),
        help(
            "is the Docker daemon running? check with: \
             `systemctl status docker` or `docker info`.  \
             also verify the current user is in the `docker` group"
        )
    )]
    DockerConnect(#[source] bollard::errors::Error),

    /// The Docker daemon `info` query failed.
    #[error("failed to query Docker daemon info")]
    #[diagnostic(code(n_vm::container::docker_info))]
    DockerInfo(#[source] bollard::errors::Error),

    /// The Docker daemon did not report its architecture, so the host
    /// architecture cannot be compared against the test's target arch.
    #[error("Docker daemon did not report its architecture")]
    #[diagnostic(code(n_vm::container::docker_arch_unknown))]
    DockerArchUnknown,

    /// The user-mode QEMU interpreter needed to run a cross-architecture
    /// test binary inside the container could not be found on `$PATH`.
    #[error("user-mode QEMU interpreter `{name}` not found on PATH")]
    #[diagnostic(
        code(n_vm::container::qemu_user_not_found),
        help(
            "cross-arch in-VM tests run the foreign test binary under \
             user-mode QEMU in the container; ensure `{name}` is on PATH \
             (it is provided by the dev shell)"
        )
    )]
    QemuUserNotFound {
        /// The interpreter name searched for (e.g. `qemu-aarch64`).
        name: String,
    },

    /// Docker refused to create the container.
    #[error("failed to create Docker container")]
    #[diagnostic(code(n_vm::container::container_create))]
    ContainerCreate(#[source] bollard::errors::Error),

    /// Docker refused to start the container.
    #[error("failed to start Docker container")]
    #[diagnostic(code(n_vm::container::container_start))]
    ContainerStart(#[source] bollard::errors::Error),

    /// An error occurred while streaming container logs.
    #[error("error reading container log stream")]
    #[diagnostic(code(n_vm::container::log_stream))]
    LogStream(#[source] bollard::errors::Error),

    /// The container inspection after exit did not include a
    /// [`ContainerState`](bollard::models::ContainerState).
    #[error("container returned no state on inspection")]
    #[diagnostic(code(n_vm::container::missing_state))]
    MissingState,

    /// Docker refused the post-exit container inspection.
    #[error("failed to inspect container after exit")]
    #[diagnostic(code(n_vm::container::container_inspect))]
    ContainerInspect(#[source] bollard::errors::Error),

    /// Docker refused to remove the container.
    #[error("failed to remove container")]
    #[diagnostic(code(n_vm::container::container_remove))]
    ContainerRemove(#[source] bollard::errors::Error),

    /// A termination-signal handler could not be registered.
    ///
    /// Not fatal on its own: the run continues without the signal race, and
    /// only loses the ability to clean up when killed.
    #[error("failed to install termination signal handler")]
    #[diagnostic(
        code(n_vm::container::signal_handler),
        help("the container will leak if this process is signalled")
    )]
    SignalHandler(#[source] std::io::Error),

    /// A scratch-mode root directory environment variable is set but the
    /// path it references cannot be resolved.
    #[error("failed to resolve scratch root directory")]
    #[diagnostic(
        code(n_vm::container::scratch_root_resolve),
        help(
            "check that the scratch root environment variables point to \
              existing, accessible directories"
        )
    )]
    ScratchRootResolve(#[source] n_vm_protocol::ScratchRootError),

    /// The scratch Docker image could not be created locally.
    ///
    /// In scratch mode, a truly empty Docker image is created on-demand
    /// by importing an empty tar archive.  This error indicates that
    /// the import failed.
    #[error("failed to create scratch Docker image: {0}")]
    #[diagnostic(
        code(n_vm::container::scratch_image_create),
        help(
            "the Docker daemon could not import the empty tar archive used \
              to create the scratch image -- check Docker daemon logs for details"
        )
    )]
    ScratchImageCreate(String),

    /// Docker refused to remove the test's private scratch image.
    #[error("failed to remove scratch Docker image")]
    #[diagnostic(code(n_vm::container::scratch_image_remove))]
    ScratchImageRemove(#[source] bollard::errors::Error),
}
