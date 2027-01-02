//! `macos-seatbelt`: generated SBPL applied with `/usr/bin/sandbox-exec`.

pub mod kernel_values;
pub mod sbpl;

use crate::backends::spawn::spawn_with_status;
use crate::shim::{ShimSpec, Verify};
use crate::{BackendReport, EgressEndpoint, LayerStatus, SandboxBackend, SandboxHandle, SandboxSpec};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// In the session directory, which no sandbox can write: the profile lets
/// the session read the marker and never the canary.
pub(crate) const MARKER: &str = "sandbox.mark";
pub(crate) const CANARY: &str = "canary";

/// Whether `pid` runs under the Seatbelt profile of the session whose
/// directory is `session_dir`: a sandboxed process that may read the
/// session's marker and may not read its canary. Only that profile has
/// a rule telling the two apart (another session denies both; a profile
/// that allows reading everything allows both). The sandbox is inherited
/// and cannot be left, so this holds after `setsid()`, a double fork or
/// reparenting to launchd. Asked without producing a denial report.
/// `false` once the directory is being removed: of a file that is gone the
/// kernel says that nobody may read it, a stranger included.
#[cfg(target_os = "macos")]
pub fn in_session_sandbox(pid: i32, session_dir: &Path) -> bool {
    use std::ffi::{CString, c_char, c_int};
    use std::os::unix::ffi::OsStrExt;
    unsafe extern "C" {
        fn sandbox_check(pid: libc::pid_t, operation: *const c_char, filter: c_int, ...) -> c_int;
    }
    const FILTER_PATH: c_int = 1;
    const NO_REPORT: c_int = 0x4000_0000;
    let path = |name: &str| {
        let p = session_dir.join(name).canonicalize().ok()?;
        CString::new(p.as_os_str().as_bytes()).ok()
    };
    let (Some(marker), Some(canary)) = (path(MARKER), path(CANARY)) else {
        return false;
    };
    let op = c"file-read-data";
    // SAFETY: sandbox_check(3) only reads its arguments; the path filter
    // takes one NUL-terminated string.
    let member = unsafe {
        sandbox_check(pid, std::ptr::null(), 0) == 1
            && sandbox_check(pid, op.as_ptr(), FILTER_PATH | NO_REPORT, marker.as_ptr()) == 0
            && sandbox_check(pid, op.as_ptr(), FILTER_PATH | NO_REPORT, canary.as_ptr()) == 1
    };
    // Looked at last: nothing puts it back, so it was there when asked about.
    member && session_dir.join(CANARY).symlink_metadata().is_ok()
}

pub struct SeatbeltBackend {
    /// Pinned absolute path; never looked up on PATH.
    pub sandbox_exec: PathBuf,
}

impl Default for SeatbeltBackend {
    fn default() -> Self {
        SeatbeltBackend { sandbox_exec: PathBuf::from(SANDBOX_EXEC) }
    }
}

fn layer(name: &str, required: bool, ok: bool, detail: impl Into<String>) -> LayerStatus {
    LayerStatus { name: name.into(), required, ok, detail: detail.into() }
}

/// A new directory for one probe alone: sessions that start together probe
/// together, and each removes its own when it is done.
fn own_temp_dir() -> std::io::Result<PathBuf> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let template = std::env::temp_dir().join("broker-probe-XXXXXX");
    let mut path = std::ffi::CString::new(template.as_os_str().as_bytes())?.into_bytes_with_nul();
    // SAFETY: a NUL-terminated buffer of ours, which mkdtemp(3) changes in
    // place and does not lengthen.
    if unsafe { libc::mkdtemp(path.as_mut_ptr().cast()) }.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    path.pop();
    Ok(PathBuf::from(std::ffi::OsString::from_vec(path)))
}

impl SeatbeltBackend {
    /// Apply a tiny profile that denies reading a canary file and check the
    /// denial actually happens (fail closed if Seatbelt silently no-ops).
    fn canary_check(&self) -> Result<(), String> {
        let dir = own_temp_dir().map_err(|e| format!("no directory for the probe: {e}"))?;
        let canary = dir.join("canary");
        let result = (|| {
            std::fs::write(&canary, "canary").map_err(|e| e.to_string())?;
            let canary = canary.canonicalize().map_err(|e| e.to_string())?;
            let q = sbpl::quote(&canary).ok_or("unrepresentable temp path")?;
            let profile = format!("(version 1)(allow default)(deny file-read* (literal {q}))");
            let out = Command::new(&self.sandbox_exec)
                .arg("-p")
                .arg(profile)
                .arg("/bin/cat")
                .arg(&canary)
                .env_clear()
                .output()
                .map_err(|e| format!("cannot run {}: {e}", self.sandbox_exec.display()))?;
            if out.status.success() || String::from_utf8_lossy(&out.stdout).contains("canary") {
                return Err("a Seatbelt deny rule was not enforced".into());
            }
            // Nothing to read is no denial.
            match std::fs::read(&canary) {
                Ok(c) if c == b"canary" => Ok(()),
                _ => Err("the canary was gone: this shows no denial".into()),
            }
        })();
        let _ = std::fs::remove_dir_all(&dir);
        result
    }
}

impl SandboxBackend for SeatbeltBackend {
    fn name(&self) -> &'static str {
        "macos-seatbelt"
    }

    fn tier(&self) -> Option<crate::Tier> {
        Some(crate::Tier::Broker)
    }

    fn probe(&self) -> anyhow::Result<BackendReport> {
        let mut layers = Vec::new();
        let present = self.sandbox_exec.is_file();
        layers.push(layer(
            "sandbox-exec",
            true,
            present,
            if present {
                self.sandbox_exec.display().to_string()
            } else {
                format!("{} not found", self.sandbox_exec.display())
            },
        ));
        if present {
            match self.canary_check() {
                Ok(()) => layers.push(layer("seatbelt", true, true, "deny rule enforced on a canary read")),
                Err(e) => layers.push(layer("seatbelt", true, false, e)),
            }
        }
        layers.push(layer(
            "loopback-egress",
            true,
            true,
            "network-outbound only to the session port (verified at launch)",
        ));
        let mut r =
            BackendReport { backend: self.name().into(), layers, vz_available: Some(false), ..Default::default() };
        crate::apply_faults(&mut r);
        Ok(r)
    }

    fn launch(&self, spec: SandboxSpec) -> anyhow::Result<SandboxHandle> {
        spec.refuse_inbound()?;
        let report = self.probe()?;
        if let Some(l) = report.missing_required().first() {
            anyhow::bail!("required layer {} unavailable: {}", l.name, l.detail);
        }
        let EgressEndpoint::Loopback(port) = spec.egress else {
            anyhow::bail!("macos-seatbelt requires a loopback egress endpoint");
        };
        check_outside_writable(&spec.shim, &spec.fs.writable)?;
        // macOS has no per-session resource container (ADR-056): refused,
        // never run without them.
        if !spec.aggregate.is_empty() {
            anyhow::bail!("aggregate limits are not enforceable on macOS");
        }
        let marker = spec.session_dir.join(MARKER);
        std::fs::write(&marker, b"")?;
        let marker = marker.canonicalize()?;
        let profile = sbpl::generate(&sbpl::SbplInputs {
            fs: &spec.fs,
            broker_port: port,
            tty: spec.tty_path.as_deref(),
            tag: sbpl::session_tag(&spec.session).as_deref(),
            marker: Some(&marker),
        })
        .map_err(|e| anyhow::anyhow!("cannot generate SBPL: {e}"))?;
        let profile_path = spec.session_dir.join("sandbox.sb");
        std::fs::write(&profile_path, &profile)?;

        // Verification from inside: the session canary and ~/.ssh must be
        // unreadable, protected dirs uncreatable, and any address other
        // than the broker port refused by Seatbelt itself (EPERM), not by a peer.
        let canary = spec.session_dir.join(CANARY);
        std::fs::write(&canary, "broker-canary")?;
        let mut deny_read = vec![canary];
        deny_read.extend(spec.fs.deny_read.iter().filter(|p| p.is_file()).take(4).cloned());
        let mut deny_create_in: Vec<PathBuf> =
            spec.fs.deny_write.iter().filter(|p| p.is_dir()).take(6).cloned().collect();
        if let Some(h) = std::env::var_os("HOME").map(PathBuf::from).filter(|h| h.is_dir()) {
            deny_create_in.push(h);
        }
        let other_port = if port == u16::MAX { port - 1 } else { port + 1 };
        let verify = Verify {
            deny_read,
            deny_create_in,
            forbidden_connect: vec![
                SocketAddr::from(([1, 1, 1, 1], 443)),
                SocketAddr::from(([169, 254, 169, 254], 80)),
                SocketAddr::from(([127, 0, 0, 1], other_port)),
            ],
            hidden: spec.fs.hidden.clone(),
            shown: spec.fs.shown(),
        };
        let shim_spec =
            ShimSpec { v: 1, verify, linux: None, faults: crate::injected_faults(), rlimits: spec.rlimits.clone() };

        let mut cmd = Command::new(&self.sandbox_exec);
        cmd.arg("-f").arg(&profile_path).arg(&spec.shim).arg("--spec").arg(shim_spec.encode()).arg("--");
        cmd.args(&spec.argv);
        cmd.env_clear().envs(&spec.env).current_dir(&spec.cwd);
        let (child, status) = spawn_with_status(cmd, spec.stdio, vec![], None, Duration::from_secs(15))?;
        let mut verified = report.layers;
        verified.extend(status.layers);
        Ok(SandboxHandle {
            pid: child.id(),
            child,
            verified,
            placeholders: vec![],
            seccomp: None,
            cgroup: None,
            copied: None,
        })
    }
}

/// The shim (and the broker binaries next to it) must not be writable from
/// inside, or the agent could replace the program that applies its own
/// sandbox next time (I5).
pub(crate) fn check_outside_writable(shim: &Path, writable: &[PathBuf]) -> anyhow::Result<()> {
    let shim = shim.canonicalize()?;
    if let Some(w) = writable.iter().find(|w| shim.starts_with(w)) {
        anyhow::bail!("the sandbox shim {} is inside writable root {} (I5)", shim.display(), w.display());
    }
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    /// Sessions that start at the same moment probe at the same moment.
    #[test]
    fn probes_at_the_same_time_do_not_disturb_each_other() {
        let failed: Vec<String> = std::thread::scope(|s| {
            let probes: Vec<_> = (0..8)
                .map(|_| s.spawn(|| (0..10).filter_map(|_| SeatbeltBackend::default().canary_check().err()).collect()))
                .collect();
            probes.into_iter().flat_map(|p| -> Vec<String> { p.join().unwrap() }).collect()
        });
        assert!(failed.is_empty(), "{} of 80 failed: {failed:?}", failed.len());
    }

    /// Every teardown looks at every process of this user while a session's
    /// directory may be going. One in another sandbox that may read it (of
    /// another state directory, or another product's) is no member then.
    #[test]
    fn a_stranger_is_no_member_while_the_directory_goes() {
        let d = tempfile::tempdir().unwrap();
        let mut stranger =
            Command::new(SANDBOX_EXEC).args(["-p", "(version 1)(allow default)", "/bin/sleep", "60"]).spawn().unwrap();
        let pid = stranger.id() as i32;
        std::thread::sleep(Duration::from_millis(300));
        let end = std::time::Instant::now() + Duration::from_secs(3);
        let (mut taken, mut asked) = (0, 0);
        for n in 0.. {
            if std::time::Instant::now() > end {
                break;
            }
            let dir = d.path().join(n.to_string());
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join(MARKER), b"").unwrap();
            std::fs::write(dir.join(CANARY), b"c").unwrap();
            std::thread::scope(|s| {
                s.spawn(|| {
                    std::thread::sleep(Duration::from_micros(n % 100));
                    std::fs::remove_file(dir.join(CANARY)).unwrap();
                });
                while dir.join(CANARY).exists() {
                    asked += 1;
                    taken += usize::from(in_session_sandbox(pid, &dir));
                }
            });
        }
        let _ = stranger.kill();
        let _ = stranger.wait();
        assert_eq!(taken, 0, "a stranger was taken for a member {taken} times of {asked}");
    }

    /// A read that fails because there is nothing to read is no denial.
    #[test]
    fn a_canary_that_is_gone_shows_no_denial() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let fake = d.path().join("sandbox-exec");
        std::fs::write(&fake, "#!/bin/sh\n/bin/mv \"$4\" \"$4.gone\"\nexit 1\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = SeatbeltBackend { sandbox_exec: fake }.canary_check().unwrap_err();
        assert!(err.contains("shows no denial"), "{err}");
    }
}
