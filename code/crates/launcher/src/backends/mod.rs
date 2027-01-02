//! Sandbox backends and the spawn helper they share.

#[cfg(feature = "prototype-gvisor")]
pub mod gvisor;
pub mod linux;
#[cfg(feature = "prototype-microvm")]
pub mod microvm;
pub mod seatbelt;

/// The tag every Seatbelt deny rule of a session carries (`with message`),
/// by which the daemon attributes the kernel's denial reports to the
/// session (ADR-041): `broker:<session>`, for alphanumeric session IDs only.
pub fn seatbelt_session_tag(session: &str) -> Option<String> {
    let ok = !session.is_empty() && session.len() <= 64 && session.bytes().all(|b| b.is_ascii_alphanumeric());
    ok.then(|| format!("broker:{session}"))
}

pub mod container {
    //! Docker/Podman backend: phase 2 ([[Two-Tier Isolation Design]]).
    use crate::{BackendReport, LayerStatus, SandboxBackend, SandboxHandle, SandboxSpec};

    #[derive(Default)]
    pub struct ContainerBackend;

    impl SandboxBackend for ContainerBackend {
        fn name(&self) -> &'static str {
            "container"
        }
        fn tier(&self) -> Option<crate::Tier> {
            Some(crate::Tier::Container)
        }
        fn probe(&self) -> anyhow::Result<BackendReport> {
            Ok(BackendReport {
                backend: "container".into(),
                layers: vec![LayerStatus {
                    name: "container-runtime".into(),
                    required: true,
                    ok: false,
                    detail: "container backend is phase 2".into(),
                }],
                ..Default::default()
            })
        }
        fn launch(&self, _spec: SandboxSpec) -> anyhow::Result<SandboxHandle> {
            anyhow::bail!("container backend is not available until phase 2")
        }
    }
}

pub mod vm {
    //! VM hard tier (Virtualization.framework, Cloud Hypervisor): phase 2.
    use crate::{BackendReport, LayerStatus, SandboxBackend, SandboxHandle, SandboxSpec};

    #[derive(Default)]
    pub struct VmBackend;

    impl SandboxBackend for VmBackend {
        fn name(&self) -> &'static str {
            "vm"
        }
        fn tier(&self) -> Option<crate::Tier> {
            Some(crate::Tier::Microvm)
        }
        fn probe(&self) -> anyhow::Result<BackendReport> {
            Ok(BackendReport {
                backend: "vm".into(),
                layers: vec![LayerStatus {
                    name: "hypervisor".into(),
                    required: true,
                    ok: false,
                    detail: "vm backend is phase 2".into(),
                }],
                ..Default::default()
            })
        }
        fn launch(&self, _spec: SandboxSpec) -> anyhow::Result<SandboxHandle> {
            anyhow::bail!("vm backend is not available until phase 2")
        }
    }
}

pub mod unsupported {
    use crate::{BackendReport, LayerStatus, SandboxBackend, SandboxHandle, SandboxSpec};

    pub struct Unsupported;

    impl SandboxBackend for Unsupported {
        fn name(&self) -> &'static str {
            "unsupported"
        }
        /// No tier: on an OS without a reviewed backend (Windows among
        /// them) every request is refused, never run some other way.
        fn tier(&self) -> Option<crate::Tier> {
            None
        }
        fn probe(&self) -> anyhow::Result<BackendReport> {
            Ok(BackendReport {
                backend: "unsupported".into(),
                layers: vec![LayerStatus {
                    name: "os".into(),
                    required: true,
                    ok: false,
                    detail: format!("{} is not supported", std::env::consts::OS),
                }],
                ..Default::default()
            })
        }
        fn launch(&self, _spec: SandboxSpec) -> anyhow::Result<SandboxHandle> {
            anyhow::bail!("no sandbox backend for {}", std::env::consts::OS)
        }
    }
}

pub(crate) mod spawn {
    //! Spawn a sandbox command with the agent's stdio, a fresh session, only
    //! fds 0-3 open (and up to two more for the shim), and wait for the
    //! shim's status line on fd 3.

    use crate::shim::{NOTIFY_FD, STATUS_FD, ShimStatus};
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    fn pipe_high() -> std::io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0 as RawFd; 2];
        // Close-on-exec from the start where the OS can: a process started
        // meanwhile by another thread must not hold the reading end, or the
        // shim could report to nobody and not notice.
        // SAFETY: plain pipe(2) into a two-element array.
        #[cfg(target_os = "linux")]
        let r = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        #[cfg(not(target_os = "linux"))]
        let r = unsafe { libc::pipe(fds.as_mut_ptr()) };
        if r != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut out = Vec::new();
        for fd in fds {
            // Move above the stdio/status range and set CLOEXEC.
            // SAFETY: fd is a valid descriptor we own.
            let hi = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) };
            unsafe { libc::close(fd) };
            if hi < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: hi is a fresh descriptor we own.
            out.push(unsafe { OwnedFd::from_raw_fd(hi) });
        }
        let w = out.pop().expect("two fds");
        let r = out.pop().expect("two fds");
        Ok((r, w))
    }

    fn max_fd() -> libc::c_int {
        let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: getrlimit writes into rl.
        let n = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 { rl.rlim_cur } else { 4096 };
        n.min(65_536) as libc::c_int
    }

    /// Move a descriptor above the stdio/status/notify range (fd >= 10), so
    /// the dup2 onto fds 3 and 4 in the child never clobbers it.
    pub fn fd_high(fd: OwnedFd) -> std::io::Result<OwnedFd> {
        // SAFETY: fd is a valid descriptor we own.
        let hi = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
        if hi < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: hi is a fresh descriptor we own.
        Ok(unsafe { OwnedFd::from_raw_fd(hi) })
    }

    /// `cmd` dies with brokerd from its first instant. For `runsc run`, which
    /// arms such a signal for its children only. Not for bubblewrap: see
    /// [`spawn_with_status`]. The signal follows the forking thread, which
    /// brokerd keeps for the session.
    #[cfg(all(target_os = "linux", feature = "prototype-gvisor"))]
    pub fn die_with_parent(cmd: &mut Command) {
        let parent = std::process::id();
        // SAFETY: prctl, getppid and _exit are async-signal-safe.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // Gone before the signal was armed: it will never come.
                if libc::getppid() as u32 != parent {
                    libc::_exit(crate::shim::SHIM_EXIT_REFUSED);
                }
                Ok(())
            })
        };
    }

    /// `extra`: placed from [`NOTIFY_FD`] up, in order. The sandbox's end of
    /// the seccomp notify channel (ADR-043), over which the shim sends its
    /// listener, and the inbound socket (ADR-095). The shim closes them
    /// before the agent runs.
    pub fn spawn_with_status(
        mut cmd: Command,
        stdio: [OwnedFd; 3],
        extra: Vec<OwnedFd>,
        cgroup_procs: Option<i32>,
        timeout: Duration,
    ) -> anyhow::Result<(Child, ShimStatus)> {
        let (r, w) = pipe_high()?;
        let wfd = w.as_raw_fd();
        let extra = extra.into_iter().map(fd_high).collect::<std::io::Result<Vec<_>>>()?;
        let raw: Vec<RawFd> = extra.iter().map(|n| n.as_raw_fd()).collect();
        let limit = max_fd();
        let [i, o, e] = stdio;
        cmd.stdin(Stdio::from(i)).stdout(Stdio::from(o)).stderr(Stdio::from(e));
        // No parent-death signal is set here. bubblewrap arms its own
        // (`--die-with-parent`); one that arrives earlier can kill it between
        // cloning its init and waking it, and that init then waits forever
        // (ADR-063). Without one, a sandbox whose brokerd is gone finishes
        // its setup and the shim starts no agent.
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            cmd.pre_exec(move || {
                // Into the session's cgroup before anything of the sandbox
                // runs, so every process of it is counted (ADR-056).
                if let Some(fd) = cgroup_procs
                    && libc::write(fd, b"0".as_ptr().cast(), 1) != 1
                {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::dup2(wfd, STATUS_FD) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let mut first_closed = NOTIFY_FD;
                for n in &raw {
                    if libc::dup2(*n, first_closed) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    first_closed += 1;
                }
                // Nothing of brokerd's (sockets, audit DB) crosses into the sandbox.
                for fd in first_closed..limit {
                    libc::close(fd);
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        drop(w);
        // Only the sandbox holds them now: when the shim closes its end of
        // the channel, brokerd's sees EOF, and when the sandbox is gone nobody
        // connects to the inbound socket.
        drop(extra);
        let status = read_status(r, timeout);
        match status {
            Some(st) if st.ok => Ok((child, st)),
            other => {
                // SAFETY: the child leads its own process group (setsid).
                unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                let _ = child.kill();
                let _ = child.wait();
                match other {
                    Some(st) => Err(crate::LaunchError {
                        message: format!(
                            "sandbox verification failed: {}",
                            st.error.clone().unwrap_or_else(|| "unknown".into())
                        ),
                        layers: st.layers,
                        refused: None,
                    }
                    .into()),
                    None => Err(crate::LaunchError {
                        message: "sandbox did not report readiness (a layer failed to start)".into(),
                        layers: vec![],
                        refused: None,
                    }
                    .into()),
                }
            }
        }
    }

    fn read_status(r: OwnedFd, timeout: Duration) -> Option<ShimStatus> {
        let deadline = Instant::now() + timeout;
        let mut f = std::fs::File::from(r);
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            let mut pfd = libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one pollfd.
            let n = unsafe { libc::poll(&mut pfd, 1, left.as_millis().min(i32::MAX as u128) as i32) };
            if n <= 0 {
                if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return None;
            }
            match f.read(&mut chunk) {
                Ok(0) => break,
                Ok(k) => {
                    buf.extend_from_slice(&chunk[..k]);
                    if buf.len() > 256 * 1024 {
                        return None;
                    }
                    if buf.contains(&b'\n') {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        let line = buf.split(|b| *b == b'\n').next()?;
        serde_json::from_slice(line).ok()
    }
}
