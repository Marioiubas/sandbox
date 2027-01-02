//! Linux-only: probe `runsc` and start a session in it.

use super::oci::{OciInputs, config, runsc_args};
use super::{GvisorBackend, layer};
use crate::backends::seatbelt::check_outside_writable;
use crate::backends::spawn::{die_with_parent, spawn_with_status};
use crate::shim::{LinuxShim, ShimSpec, Verify};
use crate::{BackendReport, EgressEndpoint, LayerStatus, SandboxHandle, SandboxSpec};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

/// The running kernel's release, as `uname(2)` gives it.
pub fn kernel_release() -> std::io::Result<String> {
    // SAFETY: utsname is plain data; uname fills it.
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut u) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the kernel NUL-terminates the field.
    Ok(unsafe { std::ffi::CStr::from_ptr(u.release.as_ptr()) }.to_string_lossy().into_owned())
}

/// Root's, and nobody else's to change: the program is the boundary.
fn owned_by_root(p: &Path) -> Result<(), String> {
    for q in [Some(p), p.parent()].into_iter().flatten() {
        let m = std::fs::metadata(q).map_err(|e| format!("{}: {e}", q.display()))?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(format!("{} is not root's alone to write", q.display()));
        }
    }
    Ok(())
}

fn version(runsc: &Path) -> Result<String, String> {
    let out = Command::new(runsc).arg("--version").env_clear().output().map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().next().and_then(|l| l.strip_prefix("runsc version ")).map(str::to_owned).ok_or("no version".into())
}

/// Start a guest as a session would, so `doctor` reports what a launch hits
/// (for example a user namespace the host forbids). Success is remembered
/// for this daemon's life: a launch checks itself again from inside. One at a
/// time: launches that come together wait for the first one, and need no try
/// of their own if it succeeded. If it failed each of them tries again, one
/// after the other, and a try that never returns keeps them all (ADR-074).
fn guest_starts(runsc: &Path) -> Result<(), String> {
    static OK: Mutex<bool> = Mutex::new(false);
    let mut ok = OK.lock().unwrap_or_else(|p| p.into_inner());
    if *ok {
        return Ok(());
    }
    let state = std::env::temp_dir().join(format!("broker-runsc-probe-{}", std::process::id()));
    std::fs::DirBuilder::new().mode(0o700).create(&state).map_err(|e| format!("{}: {e}", state.display()))?;
    let out = Command::new(runsc)
        .args(["--rootless", "--root"])
        .arg(&state)
        .args(["--network=none", "--platform=systrap", "--ignore-cgroups", "do", "/bin/true"])
        .env_clear()
        .output();
    let _ = std::fs::remove_dir_all(&state);
    match out {
        Ok(o) if o.status.success() => {
            *ok = true;
            Ok(())
        }
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().chars().take(400).collect()),
        Err(e) => Err(e.to_string()),
    }
}

pub fn probe(b: &GvisorBackend) -> BackendReport {
    let mut layers = Vec::new();
    match &b.runsc {
        None => layers.push(layer("runsc", true, false, "runsc not found in /usr/local/bin or /usr/bin")),
        Some(p) => match owned_by_root(p).and_then(|()| version(p)) {
            Err(e) => layers.push(layer("runsc", true, false, e)),
            Ok(v) => {
                layers.push(layer("runsc", true, true, format!("{} {v}", p.display())));
                match guest_starts(p) {
                    Ok(()) => layers.push(layer("guest_kernel", true, true, "a rootless guest starts (systrap)")),
                    Err(e) => layers.push(layer("guest_kernel", true, false, e)),
                }
            }
        },
    }
    let mut r = BackendReport { backend: "linux-gvisor-prototype".into(), layers, ..Default::default() };
    crate::apply_faults(&mut r);
    r
}

/// Send `sig` to the guest's init, which passes it to the agent. Attached
/// `runsc run` does not forward signals: one sent to it ends the guest.
/// Runs apart from the caller, which is an async task; if it fails, the
/// caller's grace period ends in a kill as for any deaf workload.
pub fn signal(session_dir: &Path, sig: i32) {
    let (Some(runsc), Some(id)) = (GvisorBackend::default().runsc, session_dir.file_name()) else { return };
    let mut cmd = Command::new(runsc);
    cmd.args(["--rootless", "--root"]).arg(session_dir.join("gvisor/state")).arg("kill").arg(id);
    cmd.arg(sig.to_string()).env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    std::thread::spawn(move || cmd.status());
}

/// SIGKILL every `runsc` process of this user started for `session_dir`,
/// which each of them names in `--root`. The cascade from `runsc run` is
/// not complete by itself: the Sentry and the gofer lead sessions of their
/// own, and one whose parent dies before it has armed its own parent-death
/// signal is left behind (runsc's `boot.go` says so). Returns the pids.
pub fn sweep(session_dir: &Path) -> Vec<i32> {
    let mut killed = Vec::new();
    // A process found may be forking: look again until a pass finds none.
    for _ in 0..32 {
        let found = kill(session_dir);
        if found.is_empty() {
            break;
        }
        for p in found {
            if !killed.contains(&p) {
                killed.push(p);
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    killed
}

/// One pass of [`sweep`]. It waits for none of them (ADR-081).
pub fn kill(session_dir: &Path) -> Vec<i32> {
    let (root, me) = (session_dir.join("gvisor/state"), unsafe { libc::getuid() });
    let found: Vec<i32> = std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.metadata().is_ok_and(|m| m.uid() == me))
        .filter(|e| std::fs::read(e.path().join("cmdline")).is_ok_and(|c| names_root(&c, &root)))
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    for p in &found {
        // SAFETY: plain kill(2) of a process just seen to be the session's.
        unsafe { libc::kill(*p, libc::SIGKILL) };
    }
    found
}

/// Whether a command line is `runsc` with exactly this `--root`. Rootless
/// `runsc` runs itself again in a user namespace, as `/proc/self/exe`.
fn names_root(cmdline: &[u8], root: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let args: Vec<&[u8]> = cmdline.split(|b| *b == 0).collect();
    let runsc =
        args[0] == b"/proc/self/exe" || args[0].rsplit(|b| *b == b'/').next().is_some_and(|n| n.starts_with(b"runsc"));
    let root = root.as_os_str().as_bytes();
    runsc
        && (args.iter().any(|a| a.strip_prefix(b"--root=") == Some(root))
            || args.windows(2).any(|w| w[0] == b"--root" && w[1] == root))
}

fn kind(p: &Path) -> Option<bool> {
    std::fs::metadata(p).ok().map(|m| m.is_dir())
}

/// The directory a session's bundle, guest root and `runsc` state live in:
/// inside the session directory, so teardown removes them with it.
fn prepare(spec: &SandboxSpec, encoded: &str, data_sock: &Path) -> anyhow::Result<(PathBuf, PathBuf)> {
    let dir = spec.session_dir.join("gvisor");
    let (state, bundle, rootfs) = (dir.join("state"), dir.join("bundle"), dir.join("rootfs"));
    for d in [&dir, &state, &bundle, &rootfs] {
        std::fs::DirBuilder::new().mode(0o700).create(d)?;
    }
    let mask = dir.join("mask");
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o000).open(&mask)?;
    let c = config(&OciInputs {
        fs: &spec.fs,
        cwd: &spec.cwd,
        env: &spec.env,
        data_sock,
        shim: &spec.shim,
        shim_spec: encoded,
        argv: &spec.argv,
        rootfs: &rootfs,
        mask: &mask,
        exists: &kind,
    })?;
    std::fs::write(bundle.join("config.json"), serde_json::to_vec(&c)?)?;
    Ok((state, bundle))
}

pub fn launch(b: &GvisorBackend, spec: SandboxSpec) -> anyhow::Result<SandboxHandle> {
    spec.refuse_inbound()?;
    let report = probe(b);
    if let Some(l) = report.missing_required().first() {
        anyhow::bail!("required layer {} unavailable: {}", l.name, l.detail);
    }
    let runsc = b.runsc.clone().ok_or_else(|| anyhow::anyhow!("runsc missing"))?;
    let egress = match &spec.egress {
        EgressEndpoint::Uds { path, bridge_port } => (path.clone(), *bridge_port),
        _ => anyhow::bail!("the gVisor prototype requires a UDS egress endpoint"),
    };
    check_outside_writable(&spec.shim, &spec.fs.writable)?;
    // `pids.max` counts the Sentry's host threads, not the guest's
    // processes: it would bound something other than what was asked for.
    if spec.aggregate.processes.is_some() {
        anyhow::bail!("limits.processes is not enforceable in the gVisor prototype");
    }
    let placeholders: Vec<PathBuf> =
        spec.fs.missing_protected.iter().filter(|p| crate::placeholders::acquire(p)).cloned().collect();
    match start(&runsc, spec, egress, report) {
        Ok(mut h) => {
            h.placeholders = placeholders;
            Ok(h)
        }
        Err(e) => {
            placeholders.iter().for_each(|p| crate::placeholders::release(p));
            Err(e)
        }
    }
}

fn start(
    runsc: &Path,
    spec: SandboxSpec,
    (data_sock, bridge_port): (PathBuf, u16),
    report: BackendReport,
) -> anyhow::Result<SandboxHandle> {
    let canary = spec.session_dir.join("canary");
    std::fs::write(&canary, "broker-canary")?;
    let mut deny_read = vec![canary];
    deny_read.extend(spec.fs.deny_read.iter().filter(|p| p.is_file()).take(8).cloned());
    let in_writable = |p: &&PathBuf| p.is_dir() && spec.fs.writable.iter().any(|w| p.starts_with(w));
    let mut deny_create_in: Vec<PathBuf> = spec.fs.deny_write.iter().filter(in_writable).take(6).cloned().collect();
    deny_create_in.extend(["/".into(), "/usr".into(), "/etc".into()]);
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
            bridge_port,
            inbound_port: None,
            data_sock: data_sock.clone(),
            writable: spec.fs.writable.clone(),
            deny_read: spec.fs.unreadable(),
            seccomp_notify: false,
            host_kernel: Some(kernel_release()?),
        }),
        faults: crate::injected_faults(),
        rlimits: spec.rlimits.clone(),
    };
    let (state, bundle) = prepare(&spec, &shim_spec.encode(), &data_sock)?;
    let cgroup = match spec.aggregate.is_empty() {
        true => None,
        false => Some(crate::cgroup::SessionCgroup::create(&spec.session, &spec.aggregate)?),
    };
    let mut cmd = Command::new(runsc);
    cmd.args(runsc_args(&state, &bundle, &spec.session)).env_clear().current_dir("/");
    let procs = cgroup.as_ref().map(|c| c.procs_fd());
    die_with_parent(&mut cmd);
    let (child, status) = spawn_with_status(cmd, spec.stdio, vec![], procs, Duration::from_secs(20))?;
    let mut verified = report.layers;
    verified.extend(status.layers);
    if let Some(c) = &cgroup {
        verified.push(LayerStatus {
            name: "cgroup".into(),
            required: true,
            ok: true,
            detail: format!("{} ({:?}), the guest kernel included", c.path().display(), spec.aggregate),
        });
    }
    Ok(SandboxHandle { pid: child.id(), child, verified, placeholders: vec![], seccomp: None, cgroup, copied: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_runsc_with_exactly_this_root_is_the_sessions() {
        let root = Path::new("/r/s/A/gvisor/state");
        let yes: [&[u8]; 4] = [
            b"/proc/self/exe\0--rootless\0--root\0/r/s/A/gvisor/state\0run\0",
            b"/usr/local/bin/runsc\0--rootless\0--root\0/r/s/A/gvisor/state\0run\0",
            b"runsc-sandbox\0--root=/r/s/A/gvisor/state\0boot\0",
            b"runsc-gofer\0--platform=systrap\0--root=/r/s/A/gvisor/state\0gofer\0",
        ];
        for c in yes {
            assert!(names_root(c, root), "{}", String::from_utf8_lossy(c));
        }
        let no: [&[u8]; 5] = [
            b"runsc\0--root\0/r/s/AB/gvisor/state\0",
            b"runsc\0--root=/r/s/A/gvisor/state2\0",
            b"vi\0--root=/r/s/A/gvisor/state\0",
            b"runsc\0--bundle\0/r/s/A/gvisor/state\0",
            b"",
        ];
        for c in no {
            assert!(!names_root(c, root), "{}", String::from_utf8_lossy(c));
        }
    }

    /// The first launches of a daemon may come together: none is refused
    /// because another one is trying whether a guest starts.
    #[test]
    fn launches_that_come_together_all_learn_that_a_guest_starts() {
        let together = std::sync::Barrier::new(8);
        std::thread::scope(|s| {
            let try_it = || {
                together.wait();
                guest_starts(Path::new("/bin/true"))
            };
            let all: Vec<_> = (0..8).map(|_| s.spawn(try_it)).collect();
            for t in all {
                assert_eq!(t.join().unwrap(), Ok(()));
            }
        });
    }

    #[test]
    fn a_program_others_could_change_is_not_the_boundary() {
        assert!(owned_by_root(Path::new("/bin/sh")).is_ok());
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("runsc");
        std::fs::write(&p, "x").unwrap();
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o777)).unwrap();
        assert!(owned_by_root(&p).is_err());
    }
}
