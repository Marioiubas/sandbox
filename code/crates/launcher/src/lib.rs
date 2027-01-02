//! launcher: the kernel-backed half of the product (trust boundary TB2) and
//! the network topology that makes the broker the only way out (TB3).
//!
//! Backends implement [`SandboxBackend`]. `probe()` reports every layer;
//! `launch()` refuses to start the agent if any required layer is missing,
//! and the in-sandbox shim verifies the layers *after* applying them and
//! before `exec` (I2). Required layers come from the backend, never from
//! options or flags (I8).

#[cfg(all(feature = "prototype-gvisor", feature = "prototype-microvm"))]
compile_error!("one isolation tier per build: prototype-gvisor or prototype-microvm, not both (ADR-062)");

pub mod backends;
pub mod cgroup;
pub mod fs_compile;
pub mod guest;
pub mod placeholders;
pub mod reap;
pub mod shim;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::fd::OwnedFd;
use std::path::PathBuf;

pub use fs_compile::{CompiledFsPolicy, FsInputs};

/// The isolation tier a backend provides (ADR-062). A backend provides
/// exactly one, and a request runs only on a backend of the tier it names:
/// no tier stands in for another, in either direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    /// The OS process sandbox with brokered egress (Seatbelt; bubblewrap,
    /// seccomp and Landlock).
    Broker,
    /// A hardened container (a user-space kernel such as gVisor).
    Container,
    /// A microVM (a separate guest kernel, such as Firecracker).
    Microvm,
}

/// Isolation backend. Must fail closed.
pub trait SandboxBackend: Send + Sync {
    /// `"macos-seatbelt"` | `"linux-native"` | `"container"` | `"vm"`.
    fn name(&self) -> &'static str;
    /// The tier this backend provides; `None` for one that runs nothing
    /// (an unsupported OS). Deliberately no default.
    fn tier(&self) -> Option<Tier>;
    /// Report every layer, required or optional, without side effects.
    fn probe(&self) -> anyhow::Result<BackendReport>;
    /// Start `spec.argv` inside the sandbox, or return `Err` without the
    /// agent ever executing.
    fn launch(&self, spec: SandboxSpec) -> anyhow::Result<SandboxHandle>;
}

/// The only network route a sandbox gets. There is deliberately no variant
/// for "host network".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EgressEndpoint {
    /// Linux: a per-session Unix socket owned by brokerd, reached through the
    /// in-namespace bridge listening on `bridge_port` (loopback of an empty netns).
    Uds { path: PathBuf, bridge_port: u16 },
    /// macOS: a per-session loopback port; connections must carry the sentinel.
    Loopback(u16),
    /// VM hard tier (phase 2).
    Vsock(u32, u32),
}

pub struct SandboxSpec {
    pub session: String,
    pub argv: Vec<OsString>,
    pub cwd: PathBuf,
    /// Allowlisted variables, proxy variables and sentinels only (I1). The
    /// host environment is never inherited.
    pub env: BTreeMap<String, String>,
    pub fs: CompiledFsPolicy,
    pub egress: EgressEndpoint,
    /// Per-session CA merged with public roots (M1). Unused in M0.
    pub ca_bundle: Option<PathBuf>,
    /// The agent's stdin, stdout, stderr (passed from the CLI).
    pub stdio: [OwnedFd; 3],
    /// Absolute path of the terminal device on stdin, if any (macOS rule).
    pub tty_path: Option<PathBuf>,
    /// Per-session directory outside every sandbox mount (profiles, status).
    pub session_dir: PathBuf,
    /// Absolute path of `broker-sandbox-shim`; must be outside writable mounts (I5).
    pub shim: PathBuf,
    /// Per-process limits the shim sets right before exec (`broker exec`,
    /// ADR-050); a limit that cannot be set refuses the launch.
    pub rlimits: Vec<shim::Rlimit>,
    /// Limits over every process of the session together (ADR-056): Linux
    /// cgroup v2 only; a launch that asks for one the host cannot enforce
    /// is refused.
    pub aggregate: cgroup::Aggregate,
    /// Run on a copy of `cwd` and bring back only these outputs (ADR-075).
    /// Only the microVM tier does; admission refuses it for every other.
    pub copy: Option<guest::CopyIn>,
    /// Where the agent may be reached from outside (ADR-095). Only where
    /// [`INBOUND`]; every other backend refuses the launch.
    pub inbound: Option<Inbound>,
}

/// One port of the sandbox's own network, and the listening Unix socket whose
/// connections are passed on to it.
#[derive(Debug)]
pub struct Inbound {
    pub port: u16,
    pub listener: OwnedFd,
}

/// Linux: the loopback port inside the sandbox that leads to the broker.
pub const BRIDGE_PORT: u16 = 3128;

/// Whether this build's backend can let connections in (ADR-095). Seatbelt
/// cannot: its rule for one port also lets the workload listen on every
/// address of the Mac.
pub const INBOUND: bool =
    cfg!(all(target_os = "linux", not(feature = "prototype-gvisor"), not(feature = "prototype-microvm")));

impl SandboxSpec {
    /// For a backend without a way in.
    pub(crate) fn refuse_inbound(&self) -> anyhow::Result<()> {
        if self.inbound.is_some() {
            anyhow::bail!("this backend lets no connections in");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerStatus {
    pub name: String,
    pub required: bool,
    pub ok: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendReport {
    pub backend: String,
    pub layers: Vec<LayerStatus>,
    pub landlock_abi: Option<u8>,
    pub userns_allowed: Option<bool>,
    pub vz_available: Option<bool>,
}

impl BackendReport {
    /// Every required layer that is not OK.
    pub fn missing_required(&self) -> Vec<&LayerStatus> {
        self.layers.iter().filter(|l| l.required && !l.ok).collect()
    }

    pub fn ok(&self) -> bool {
        self.missing_required().is_empty()
    }
}

/// A refused launch, with the layer report from inside the sandbox when the
/// shim got far enough to write one.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct LaunchError {
    pub message: String,
    pub layers: Vec<LayerStatus>,
    /// What the request asked that this launch found it cannot have.
    pub refused: Option<guest::Refused>,
}

/// A running sandbox.
pub struct SandboxHandle {
    pub pid: u32,
    pub child: std::process::Child,
    /// Layer status as verified from inside the sandbox by the shim.
    pub verified: Vec<LayerStatus>,
    /// Paths created as placeholders for protected names; removed on teardown
    /// if still empty.
    pub placeholders: Vec<PathBuf>,
    /// Linux: the syscalls the seccomp layer refuses, as brokerd answers them
    /// (ADR-043). `None` on macOS.
    pub seccomp: Option<SeccompFeed>,
    /// The session's own cgroup when it has aggregate limits (ADR-056).
    pub cgroup: Option<cgroup::SessionCgroup>,
    /// What went into the copy the workload runs on (ADR-075).
    pub copied: Option<guest::Copied>,
}

/// One system call the Linux seccomp layer refused, as brokerd answered it
/// (ADR-043): the syscall number and plain register arguments only, never
/// anything read through a pointer the sandbox controls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeccompDenial {
    /// The calling process in brokerd's (the host's) PID namespace.
    pub pid: u32,
    /// Its `comm` while the call was held: advisory, a process can take any
    /// name (`None` if it was gone before it could be read).
    pub process: Option<String>,
    pub nr: i64,
    pub syscall: &'static str,
    /// Named plain arguments: socket domain and type, clone flags, ...
    pub args: Vec<(&'static str, u64)>,
}

/// The refused syscalls of one Linux session, in the order they were
/// answered. The kernel enforces each refusal whether or not anyone reads
/// this: it is the record, not the control.
pub struct SeccompFeed {
    pub denials: std::sync::mpsc::Receiver<SeccompDenial>,
    pub stop: SeccompStop,
}

/// Dropping this stops answering the session's notifications: brokerd
/// closes the listener, and from then on the kernel fails every notified
/// syscall with ENOSYS (still refused, no longer recorded).
pub struct SeccompStop(pub std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for SeccompStop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Fault injection for the fail-closed tests (I2): `BROKER_FAULT_INJECT` is a
/// comma-separated list of layer or step names to treat as failed. It can
/// only make a launch fail, never succeed, so it cannot weaken isolation (I8).
pub fn injected_faults() -> Vec<String> {
    std::env::var("BROKER_FAULT_INJECT")
        .map(|v| v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default()
}

/// Canary homes for the conformance suite: `BROKER_TEST_PROTECT_HOME` names a
/// directory that gets every home-relative protection of the real home (the
/// default deny-read and deny-write lists) *in addition to* the real one,
/// which keeps all of its own, so tests can probe a canary `~/.ssh` key and
/// rc files instead of the user's, which may be absent and must never be
/// written by a failing probe. Like fault injection it can only add deny
/// rules (or refuse the launch: a relative path, or one inside a writable
/// root), never remove one, so it cannot weaken isolation (I5, I8).
pub fn test_protected_homes() -> Vec<PathBuf> {
    std::env::var_os("BROKER_TEST_PROTECT_HOME").filter(|v| !v.is_empty()).map(PathBuf::from).into_iter().collect()
}

/// Mark injected layers as failed in a probe report.
pub fn apply_faults(report: &mut BackendReport) {
    let faults = injected_faults();
    for l in &mut report.layers {
        if faults.iter().any(|f| f == &l.name) {
            l.ok = false;
            l.detail = format!("fault injected ({})", l.detail);
        }
    }
}

/// The backend for this host, or an error naming why none is usable.
pub fn host_backend() -> Box<dyn SandboxBackend> {
    #[cfg(target_os = "macos")]
    {
        Box::new(backends::seatbelt::SeatbeltBackend::default())
    }
    // One backend per build, so one tier: the prototype replaces the broker
    // tier in a build that asks for it, and is absent from every other.
    #[cfg(all(target_os = "linux", feature = "prototype-gvisor"))]
    {
        Box::new(backends::gvisor::GvisorBackend::default())
    }
    #[cfg(all(target_os = "linux", feature = "prototype-microvm"))]
    {
        Box::new(backends::microvm::MicrovmBackend)
    }
    #[cfg(all(target_os = "linux", not(feature = "prototype-gvisor"), not(feature = "prototype-microvm")))]
    {
        Box::new(backends::linux::LinuxBackend::default())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Box::new(backends::unsupported::Unsupported)
    }
}

/// Signal the agent of a session whose processes are a guest kernel's, not
/// the host's to name. False where the agent is a host process (every
/// default build): the caller signals that.
pub fn signal_guest(session_dir: &std::path::Path, sig: i32) -> bool {
    #[cfg(all(target_os = "linux", feature = "prototype-gvisor"))]
    {
        backends::gvisor::signal(session_dir, sig);
        true
    }
    #[cfg(all(target_os = "linux", feature = "prototype-microvm"))]
    {
        backends::microvm::signal(session_dir, sig);
        true
    }
    #[cfg(not(all(target_os = "linux", any(feature = "prototype-gvisor", feature = "prototype-microvm"))))]
    {
        let _ = (session_dir, sig);
        false
    }
}

/// Locate `broker-sandbox-shim` next to the running executable.
pub fn default_shim_path() -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or_else(|| anyhow::anyhow!("executable has no parent directory"))?;
    let shim = dir.join("broker-sandbox-shim");
    if !shim.is_file() {
        anyhow::bail!("broker-sandbox-shim not found next to {}", exe.display());
    }
    Ok(shim.canonicalize()?)
}
