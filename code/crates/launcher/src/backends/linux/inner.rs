//! Linux-only parts of `linux-native`: probe, launch, and the inner layers
//! the shim applies inside the namespace.

use super::apparmor;
use super::bwrap::{BwrapInputs, args, read_allowlist};
use super::{BRIDGE_PORT, LinuxBackend, layer};
use crate::backends::seatbelt::check_outside_writable;
use crate::backends::spawn::spawn_with_status;
use crate::shim::{LinuxShim, ShimSpec, Verify};
use crate::{BackendReport, EgressEndpoint, LayerStatus, SandboxHandle, SandboxSpec};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Landlock ABI of the running kernel (0 = unsupported).
pub fn landlock_abi() -> u8 {
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
    // SAFETY: the documented ABI probe: NULL attr, size 0, VERSION flag.
    let v = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if v < 0 { 0 } else { v.min(255) as u8 }
}

fn seccomp_available() -> Result<String, String> {
    let arch = std::env::consts::ARCH;
    if arch != "x86_64" && arch != "aarch64" {
        return Err(format!("no verified seccomp filter for {arch}"));
    }
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    if !status.lines().any(|l| l.starts_with("Seccomp:")) {
        return Err("kernel lacks CONFIG_SECCOMP_FILTER".into());
    }
    Ok(format!("filter for {arch}"))
}

fn userns_test(bwrap: &Path) -> Result<(), String> {
    // The same namespaces and mounts a real launch uses, so `doctor` reports
    // what `run` will hit (for example a procfs that cannot be mounted
    // inside an unprivileged container). Without `--die-with-parent`: it ends
    // by itself, and a signal at the wrong moment could leave its init asleep
    // where no sweep would find it (ADR-063).
    let out = Command::new(bwrap)
        .args([
            "--unshare-user",
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--",
            "/bin/true",
        ])
        .env_clear()
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        let mut msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if let Ok(v) = std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            && v.trim() == "1"
        {
            msg.push_str(&format!(" ({})", apparmor::advice(Path::new(apparmor::PROFILES), bwrap)));
        }
        Err(msg)
    }
}

pub fn probe(b: &LinuxBackend) -> BackendReport {
    let mut layers: Vec<LayerStatus> = Vec::new();
    let abi = landlock_abi();
    let mut userns = None;
    match &b.bwrap {
        Some(p) => {
            layers.push(layer("bwrap", true, true, p.display().to_string()));
            match userns_test(p) {
                Ok(()) => {
                    userns = Some(true);
                    let mut d = String::from("unprivileged user, PID and empty network namespaces");
                    if let Some(c) = apparmor::conflict(Path::new(apparmor::PROFILES), p) {
                        d.push_str(&format!("; WARNING: bwrap fails for other programs: {c}"));
                    }
                    layers.push(layer("userns+netns", true, true, d));
                }
                Err(e) => {
                    userns = Some(false);
                    layers.push(layer("userns+netns", true, false, e));
                }
            }
        }
        None => layers.push(layer("bwrap", true, false, "bubblewrap not found in /usr/bin or /usr/local/bin")),
    }
    match seccomp_available() {
        Ok(d) => layers.push(layer("seccomp", true, true, d)),
        Err(e) => layers.push(layer("seccomp", true, false, e)),
    }
    // A record, not a control (ADR-043): without it the same syscalls fail
    // with EPERM in the kernel and are not recorded.
    match notify::available() {
        Ok(d) => layers.push(layer("seccomp_notify", false, true, d)),
        Err(e) => layers.push(layer("seccomp_notify", false, false, e)),
    }
    layers.push(layer("no_new_privs", true, true, "prctl(PR_SET_NO_NEW_PRIVS)"));
    layers.push(layer(
        "landlock_fs",
        true,
        abi >= 1,
        if abi >= 1 { format!("ABI {abi}") } else { "Landlock unsupported by this kernel".into() },
    ));
    layers.push(layer(
        "landlock_net",
        false,
        abi >= 4,
        if abi >= 4 {
            format!("TCP connect limited to the bridge port (ABI {abi})")
        } else {
            format!("needs ABI 4, kernel has {abi}; the empty netns still applies")
        },
    ));
    let mut r = BackendReport {
        backend: "linux-native".into(),
        layers,
        landlock_abi: Some(abi),
        userns_allowed: userns,
        vz_available: None,
    };
    crate::apply_faults(&mut r);
    r
}

fn kind(p: &Path) -> Option<bool> {
    std::fs::symlink_metadata(p).ok().map(|m| m.is_dir())
}

pub fn launch(b: &LinuxBackend, spec: SandboxSpec) -> anyhow::Result<SandboxHandle> {
    let report = probe(b);
    if let Some(l) = report.missing_required().first() {
        anyhow::bail!("required layer {} unavailable: {}", l.name, l.detail);
    }
    let bwrap = b.bwrap.clone().ok_or_else(|| anyhow::anyhow!("bwrap missing"))?;
    let EgressEndpoint::Uds { path: data_sock, bridge_port } = &spec.egress else {
        anyhow::bail!("linux-native requires a UDS egress endpoint");
    };
    check_outside_writable(&spec.shim, &spec.fs.writable)?;
    // A directory, or for git's `commondir`/`config.worktree` a file that git
    // reads as harmless (ADR-046), shared with this process's other sessions
    // (ADR-069); bound read-only below.
    let placeholders: Vec<PathBuf> =
        spec.fs.missing_protected.iter().filter(|p| crate::placeholders::acquire(p)).cloned().collect();
    let release = |ps: &[PathBuf]| ps.iter().for_each(|p| crate::placeholders::release(p));
    let canary = spec.session_dir.join("canary");
    std::fs::write(&canary, "broker-canary").inspect_err(|_| release(&placeholders))?;
    let mut deny_read = vec![canary];
    deny_read.extend(spec.fs.deny_read.iter().filter(|p| p.is_file()).take(4).cloned());
    let mut deny_create_in: Vec<PathBuf> = spec
        .fs
        .deny_write
        .iter()
        .filter(|p| p.is_dir() && spec.fs.writable.iter().any(|w| p.starts_with(w)))
        .take(6)
        .cloned()
        .collect();
    if let Some(h) = std::env::var_os("HOME").map(PathBuf::from).filter(|h| h.is_dir()) {
        deny_create_in.push(h);
    }
    let shim_spec = ShimSpec {
        v: 1,
        verify: Verify {
            deny_read,
            deny_create_in,
            forbidden_connect: vec![
                SocketAddr::from(([1, 1, 1, 1], 443)),
                SocketAddr::from(([169, 254, 169, 254], 80)),
            ],
            hidden: spec.fs.hidden.clone(),
            shown: spec.fs.shown(),
        },
        linux: Some(LinuxShim {
            bridge_port: *bridge_port,
            data_sock: data_sock.clone(),
            writable: spec.fs.writable.clone(),
            deny_read: spec.fs.unreadable(),
            seccomp_notify: true,
            inbound_port: spec.inbound.as_ref().map(|i| i.port),
            #[cfg(feature = "prototype-gvisor")]
            host_kernel: None,
        }),
        faults: crate::injected_faults(),
        rlimits: spec.rlimits.clone(),
    };
    // The seccomp notify channel (ADR-043): one end becomes the shim's fd 4,
    // the other is served before the shim runs, because the shim's own
    // seccomp check already waits for brokerd's answer. Fault
    // `seccomp_notify`: brokerd does not take the listener (the launch must
    // then be refused).
    let (ours, theirs) = notify::channel().inspect_err(|_| release(&placeholders))?;
    let take = !shim_spec.faults.iter().any(|f| f == "seccomp_notify");
    let feed = notify::spawn_feed(ours, Duration::from_secs(20), take);
    let encoded = shim_spec.encode();
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let argv = args(&BwrapInputs {
        fs: &spec.fs,
        cwd: &spec.cwd,
        data_sock,
        runtime_dir: runtime.as_deref(),
        shim: &spec.shim,
        shim_spec: &encoded,
        argv: &spec.argv,
        exists: &kind,
    });
    let cgroup = if spec.aggregate.is_empty() {
        None
    } else {
        match crate::cgroup::SessionCgroup::create(&spec.session, &spec.aggregate) {
            Ok(c) => Some(c),
            Err(e) => {
                drop(feed);
                release(&placeholders);
                return Err(e);
            }
        }
    };
    let mut cmd = Command::new(&bwrap);
    cmd.args(&argv).env_clear().envs(&spec.env).current_dir("/");
    let procs = cgroup.as_ref().map(|c| c.procs_fd());
    // In this order: `NOTIFY_FD`, `INBOUND_FD`.
    let extra = [theirs].into_iter().chain(spec.inbound.map(|i| i.listener)).collect();
    match spawn_with_status(cmd, spec.stdio, extra, procs, Duration::from_secs(15)) {
        Ok((child, status)) => {
            let mut verified = report.layers;
            verified.extend(status.layers);
            if let Some(c) = &cgroup {
                verified.push(LayerStatus {
                    name: "cgroup".into(),
                    required: true,
                    ok: true,
                    detail: format!("{} ({:?})", c.path().display(), spec.aggregate),
                });
            }
            Ok(SandboxHandle {
                pid: child.id(),
                child,
                verified,
                placeholders,
                seccomp: Some(feed),
                cgroup,
                copied: None,
            })
        }
        Err(e) => {
            drop(feed);
            release(&placeholders);
            Err(e)
        }
    }
}

// ---------------------------------------------------------------------------
// Inside the sandbox (called by the shim)
// ---------------------------------------------------------------------------

/// Returns the descriptors that must be closed when the agent is exec'd
/// (the seccomp listener and its channel), for the shim's last check.
pub fn apply(l: &LinuxShim, layers: &mut Vec<LayerStatus>) -> anyhow::Result<Vec<i32>> {
    #[cfg(feature = "prototype-gvisor")]
    if let Some(host) = &l.host_kernel {
        super::guest::own_kernel(host, layers)?;
    }
    // 1. No new privileges: setuid binaries cannot regain what we drop.
    // SAFETY: plain prctl.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        layers.push(layer("no_new_privs", true, false, std::io::Error::last_os_error().to_string()));
        anyhow::bail!("PR_SET_NO_NEW_PRIVS failed");
    }
    layers.push(layer("no_new_privs", true, true, "set"));

    // 2. The bridge: loopback listener in the empty netns → brokerd's UDS.
    //    Started before seccomp forbids new AF_UNIX sockets (Codex order).
    bridge::start(l.bridge_port, &l.data_sock)?;
    layers.push(layer("bridge", true, true, format!("127.0.0.1:{} -> {}", l.bridge_port, l.data_sock.display())));
    //    And, when the request names a port, the way in (ADR-095).
    if let Some(port) = l.inbound_port {
        if port == l.bridge_port {
            anyhow::bail!("port {port} is the bridge's");
        }
        inbound::start(port)?;
        layers.push(layer("inbound", true, true, format!("the scheduler's socket -> 127.0.0.1:{port}")));
    }

    // 3. Landlock. The gVisor prototype's guest kernel has none; there the
    //    mounts decide, and `own_kernel` above has shown that it is a guest.
    #[cfg(feature = "prototype-gvisor")]
    let guest = l.host_kernel.is_some();
    #[cfg(not(feature = "prototype-gvisor"))]
    let guest = false;
    if !guest {
        landlock_apply(l, layers)?;
    }

    // 4. seccomp, last: after it, no new AF_UNIX sockets, no ptrace, no bpf...
    //    The deny filter is installed last of the filters and, when the
    //    kernel can, with a listener (ADR-043).
    let installed = seccomp::apply(l.seccomp_notify)?;
    layers.push(layer(
        "seccomp",
        true,
        true,
        "AF_UNIX/raw/packet sockets, ptrace, bpf, keyctl, mount, namespaces, io_uring denied",
    ));

    // 5. Hand the listener to brokerd before any notified syscall (the shim
    //    would otherwise wait on itself), then close it and the channel.
    let mut closed = notify::hand_over(installed, l.seccomp_notify, layers)?;
    if l.inbound_port.is_some() {
        closed.push(crate::shim::INBOUND_FD);
    }

    // 6. Verify the seccomp layer from inside. With a listener this is a
    //    round trip through brokerd, which answers EPERM; ENOSYS means
    //    brokerd did not take the listener, and the launch is refused.
    // SAFETY: socket(2) with constant arguments.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd >= 0 {
        unsafe { libc::close(fd) };
        layers.push(layer("verify_seccomp", true, false, "socket(AF_UNIX) succeeded"));
        anyhow::bail!("seccomp did not block socket(AF_UNIX)");
    }
    let errno = std::io::Error::last_os_error().raw_os_error();
    if errno != Some(libc::EPERM) {
        let detail = if errno == Some(libc::ENOSYS) {
            "socket(AF_UNIX) = ENOSYS: brokerd did not answer the seccomp listener".to_string()
        } else {
            format!("socket(AF_UNIX) errno {errno:?}")
        };
        layers.push(layer("verify_seccomp", true, false, detail));
        anyhow::bail!("socket(AF_UNIX) failed with an unexpected errno");
    }
    layers.push(layer("verify_seccomp", true, true, "socket(AF_UNIX) = EPERM"));
    Ok(closed)
}

fn landlock_apply(l: &LinuxShim, layers: &mut Vec<LayerStatus>) -> anyhow::Result<()> {
    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, PathFd, Ruleset, RulesetAttr,
        RulesetCreatedAttr, RulesetStatus, Scope,
    };
    let kernel_abi = landlock_abi();
    let abi = ABI::V9;
    let read_roots = read_allowlist(Path::new("/"), &l.deny_read);
    let mut write_roots: Vec<PathBuf> = l.writable.clone();
    write_roots.push("/tmp".into());
    write_roots.push("/dev".into());

    let mut ruleset =
        Ruleset::default().set_compatibility(CompatLevel::BestEffort).handle_access(AccessFs::from_all(abi))?;
    if kernel_abi >= 4 {
        ruleset = ruleset.handle_access(AccessNet::ConnectTcp)?;
    }
    if kernel_abi >= 6 {
        ruleset = ruleset.scope(Scope::AbstractUnixSocket | Scope::Signal)?;
    }
    let mut created = ruleset.create()?;
    // Listing directory names is allowed everywhere; file contents are not.
    created = created.add_rule(PathBeneath::new(PathFd::new("/")?, AccessFs::ReadDir))?;
    for p in &read_roots {
        if let Ok(fd) = PathFd::new(p) {
            let is_dir = std::fs::metadata(p).map(|m| m.is_dir()).unwrap_or(false);
            let access =
                if is_dir { AccessFs::from_read(abi) } else { AccessFs::from_file(abi) & AccessFs::from_read(abi) };
            created = created.add_rule(PathBeneath::new(fd, access))?;
        }
    }
    for p in &write_roots {
        if let Ok(fd) = PathFd::new(p) {
            created = created.add_rule(PathBeneath::new(fd, AccessFs::from_all(abi)))?;
        }
    }
    if kernel_abi >= 4 {
        created = created.add_rule(NetPort::new(l.bridge_port, AccessNet::ConnectTcp))?;
    }
    // From ABI 7 (Linux 6.15) the agent's denials after exec reach the host's
    // audit log when the host has audit enabled (the kernel's default logs
    // only before exec). brokerd cannot read that log unprivileged; it is the
    // host administrator's record (ADR-041).
    if kernel_abi >= 7 {
        created = created.log_new_exec(true)?;
    }
    let status = created.restrict_self()?;
    let fs_ok = status.ruleset != RulesetStatus::NotEnforced;
    layers.push(layer(
        "landlock_fs",
        true,
        fs_ok,
        format!(
            "kernel ABI {kernel_abi}, {:?}, {} read roots, {} write roots, host audit after exec {}",
            status.ruleset,
            read_roots.len(),
            write_roots.len(),
            if status.log_new_exec { "on" } else { "off" }
        ),
    ));
    if !fs_ok {
        anyhow::bail!("Landlock filesystem rules were not enforced (kernel ABI {kernel_abi})");
    }
    layers.push(layer(
        "landlock_net",
        false,
        kernel_abi >= 4,
        if kernel_abi >= 4 {
            format!("connect only to port {}", l.bridge_port)
        } else {
            "not available below ABI 4".into()
        },
    ));
    let _ = BRIDGE_PORT;
    Ok(())
}

pub(crate) mod bridge;
pub(crate) mod helper;
pub(crate) mod inbound;
mod notify;
pub mod seccomp;
mod syscalls;
