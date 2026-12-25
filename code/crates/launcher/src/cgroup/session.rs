//! One session's cgroup, once made: killing what is in it, reading what it
//! recorded, removing it. All of that is done through its files.

use super::{Usage, keyed};
use std::fs;
use std::io::Write;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub(super) fn read(p: &Path) -> Result<String, String> {
    fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

pub(super) fn write(p: &Path, v: &str) -> std::io::Result<()> {
    fs::OpenOptions::new().write(true).open(p)?.write_all(v.as_bytes())
}

/// One session's cgroup. Dropping it kills what is left and removes it.
pub struct SessionCgroup {
    dir: PathBuf,
    procs: fs::File,
}

impl SessionCgroup {
    /// The cgroup at `dir`, which exists.
    pub fn at(dir: &Path) -> std::io::Result<Self> {
        let procs = fs::OpenOptions::new().write(true).custom_flags(libc::O_CLOEXEC).open(dir.join("cgroup.procs"))?;
        Ok(SessionCgroup { dir: dir.into(), procs })
    }

    /// Writing `0` here moves the writer: the forked child does it before
    /// exec (async-signal-safe `write(2)`).
    pub fn procs_fd(&self) -> RawFd {
        self.procs.as_raw_fd()
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    fn populated(&self) -> bool {
        read(&self.dir.join("cgroup.events")).ok().and_then(|t| keyed(&t, "populated")).is_none_or(|n| n != 0)
    }

    /// SIGKILL every process of the session, wherever it forked to. Waits
    /// for none of them: one that waits for its disk dies when that answers.
    pub fn kill(&self) {
        if write(&self.dir.join("cgroup.kill"), "1").is_err() {
            // Before Linux 5.14: by pid. What forks meanwhile is found by
            // the next call.
            for p in read(&self.dir.join("cgroup.procs")).unwrap_or_default().lines() {
                if let Ok(pid) = p.parse::<i32>() {
                    // SAFETY: plain kill(2).
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                }
            }
        }
    }

    /// [`kill`](Self::kill), and wait until none is left, up to 2 s: for the
    /// session's teardown, never for the thread that ends sessions on time
    /// (ADR-081). Returns whether none is left.
    pub fn kill_and_wait(&self) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        while self.populated() {
            if Instant::now() >= deadline {
                return false;
            }
            self.kill();
            std::thread::sleep(Duration::from_millis(10));
        }
        true
    }

    pub fn usage(&self) -> Usage {
        let r = |f: &str| read(&self.dir.join(f)).unwrap_or_default();
        let cpu = r("cpu.stat");
        Usage {
            memory_peak_bytes: r("memory.peak").trim().parse().ok(),
            oom_kills: keyed(&r("memory.events"), "oom_kill").unwrap_or(0),
            pids_max_hits: keyed(&r("pids.events"), "max").unwrap_or(0),
            cpu_usec: keyed(&cpu, "usage_usec"),
            cpu_throttled_periods: keyed(&cpu, "nr_throttled"),
        }
    }
}

impl Drop for SessionCgroup {
    fn drop(&mut self) {
        self.kill_and_wait();
        for _ in 0..50 {
            if fs::remove_dir(&self.dir).is_ok() || !self.dir.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
