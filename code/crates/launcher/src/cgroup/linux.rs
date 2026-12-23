//! Linux cgroup v2: taking over brokerd's delegated cgroup and making one
//! cgroup per session (see the module docs).

use super::{Aggregate, Support, Usage, cpu_max, keyed, own_path};
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const ROOT: &str = "/sys/fs/cgroup";
const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;

struct Delegation {
    root: PathBuf,
    support: Support,
}

static STATE: OnceLock<Result<Delegation, String>> = OnceLock::new();

/// Take over brokerd's delegated cgroup, once, before anything is spawned.
/// Failure only means no aggregate limits: [`support`] says why.
pub fn init() {
    let _ = STATE.get_or_init(take_over);
}

/// What this daemon can enforce. Before [`init`], nothing.
pub fn support() -> Support {
    // The microVM prototype: the machine's size, its jail's cgroup and the
    // guest's own limits, none of them this daemon's cgroup (ADR-075).
    #[cfg(feature = "prototype-microvm")]
    return Support {
        memory: true,
        pids: true,
        cpu: true,
        kill: true,
        detail: "the virtual machine's memory and its jail's cgroup".into(),
    };
    #[cfg(not(feature = "prototype-microvm"))]
    match STATE.get() {
        // In the gVisor prototype `pids.max` would count the guest kernel's
        // host threads, not the workload's processes, so it is not offered.
        #[cfg(feature = "prototype-gvisor")]
        Some(Ok(d)) => Support { pids: false, ..d.support.clone() },
        #[cfg(not(any(feature = "prototype-gvisor", feature = "prototype-microvm")))]
        Some(Ok(d)) => d.support.clone(),
        Some(Err(e)) => Support { detail: e.clone(), ..Default::default() },
        None => Support { detail: "cgroup delegation not initialised".into(), ..Default::default() },
    }
}

fn read(p: &Path) -> Result<String, String> {
    fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn write(p: &Path, v: &str) -> std::io::Result<()> {
    fs::OpenOptions::new().write(true).open(p)?.write_all(v.as_bytes())
}

fn take_over() -> Result<Delegation, String> {
    let rel = own_path(&read(Path::new("/proc/self/cgroup"))?)?;
    // SAFETY: statfs fills a plain struct for a constant, NUL-terminated path.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c"/sys/fs/cgroup".as_ptr(), &mut st) } != 0 || st.f_type as i64 != CGROUP2_SUPER_MAGIC {
        return Err("/sys/fs/cgroup is not a cgroup v2 mount".into());
    }
    let own = Path::new(ROOT).join(rel.trim_start_matches('/'));
    // SAFETY: geteuid cannot fail.
    let uid = unsafe { libc::geteuid() };
    for f in [own.clone(), own.join("cgroup.procs"), own.join("cgroup.subtree_control")] {
        let m = fs::metadata(&f).map_err(|e| format!("{}: {e}", f.display()))?;
        if m.uid() != uid {
            return Err(format!(
                "{} is not delegated to this user; start brokerd in its own delegated cgroup \
                 (systemd-run --user --scope -p Delegate=yes)",
                f.display()
            ));
        }
    }
    let me = std::process::id().to_string();
    let procs = read(&own.join("cgroup.procs"))?;
    let others = procs.lines().filter(|p| !p.is_empty() && *p != me).count();
    if others > 0 {
        return Err(format!(
            "{} also holds {others} other process(es); brokerd needs a delegated cgroup of its own",
            own.display()
        ));
    }
    // No process may stay in a cgroup whose controllers are delegated on.
    let daemon = own.join("daemon");
    match fs::create_dir(&daemon) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("{}: {e}", daemon.display())),
    }
    write(&daemon.join("cgroup.procs"), "0").map_err(|e| format!("moving brokerd to {}: {e}", daemon.display()))?;
    let available = read(&own.join("cgroup.controllers"))?;
    let mut missing = Vec::new();
    for c in ["memory", "pids", "cpu"] {
        if !available.split_whitespace().any(|a| a == c) {
            missing.push(format!("{c} not delegated"));
            continue;
        }
        if let Err(e) = write(&own.join("cgroup.subtree_control"), &format!("+{c}")) {
            missing.push(format!("+{c}: {e}"));
        }
    }
    let on = read(&own.join("cgroup.subtree_control"))?;
    let enabled = |c: &str| on.split_whitespace().any(|a| a == c);
    // Without swap accounting a workload could swap past memory.max.
    let swap = daemon.join("memory.swap.max").exists();
    if enabled("memory") && !swap {
        missing.push("memory: no swap accounting (memory.swap.max)".into());
    }
    let support = Support {
        memory: enabled("memory") && swap,
        pids: enabled("pids"),
        cpu: enabled("cpu"),
        kill: daemon.join("cgroup.kill").exists(),
        detail: if missing.is_empty() {
            format!("delegated {}", own.display())
        } else {
            format!("delegated {}; {}", own.display(), missing.join("; "))
        },
    };
    Ok(Delegation { root: own, support })
}

fn page_size() -> u64 {
    // SAFETY: sysconf has no preconditions.
    let p = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if p > 0 { p as u64 } else { 4096 }
}

/// One session's cgroup. Dropping it kills what is left and removes it.
pub struct SessionCgroup {
    dir: PathBuf,
    procs: fs::File,
}

impl SessionCgroup {
    /// Make `s-<name>` with every limit of `a` written and read back.
    pub fn create(name: &str, a: &Aggregate) -> anyhow::Result<Self> {
        let d = match STATE.get() {
            Some(Ok(d)) => d,
            Some(Err(e)) => anyhow::bail!("aggregate limits unavailable: {e}"),
            None => anyhow::bail!("aggregate limits unavailable: cgroup delegation not initialised"),
        };
        if let Err(which) = d.support.covers(a) {
            anyhow::bail!("{which}: not enforceable here ({})", d.support.detail);
        }
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            anyhow::bail!("invalid session name for a cgroup");
        }
        let dir = d.root.join(format!("s-{name}"));
        fs::create_dir(&dir).map_err(|e| anyhow::anyhow!("{}: {e}", dir.display()))?;
        let procs =
            match fs::OpenOptions::new().write(true).custom_flags(libc::O_CLOEXEC).open(dir.join("cgroup.procs")) {
                Ok(f) => f,
                Err(e) => {
                    let _ = fs::remove_dir(&dir);
                    anyhow::bail!("{}: {e}", dir.display());
                }
            };
        let cg = SessionCgroup { dir, procs };
        if let Some(m) = a.memory_bytes {
            // The kernel keeps whole pages; ask for what it will keep.
            let m = m / page_size() * page_size();
            cg.set("memory.max", &m.to_string())?;
            cg.set("memory.swap.max", "0")?;
            cg.set("memory.oom.group", "1")?;
        }
        if let Some(p) = a.processes {
            cg.set("pids.max", &p.to_string())?;
        }
        if let Some(c) = a.cpu_millicores {
            cg.set("cpu.max", &cpu_max(c))?;
        }
        Ok(cg)
    }

    fn set(&self, file: &str, value: &str) -> anyhow::Result<()> {
        let p = self.dir.join(file);
        write(&p, value).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?;
        let back = read(&p).map_err(|e| anyhow::anyhow!(e))?;
        if back.trim() != value {
            anyhow::bail!("{}: wrote {value:?}, reads {:?}", p.display(), back.trim());
        }
        Ok(())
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

    /// SIGKILL every process of the session, wherever it forked to, and
    /// wait (up to 2 s) until none is left.
    pub fn kill(&self) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while self.populated() && Instant::now() < deadline {
            if write(&self.dir.join("cgroup.kill"), "1").is_err() {
                // Before Linux 5.14: by pid, repeated until the cgroup is empty.
                for p in read(&self.dir.join("cgroup.procs")).unwrap_or_default().lines() {
                    if let Ok(pid) = p.parse::<i32>() {
                        // SAFETY: plain kill(2).
                        unsafe { libc::kill(pid, libc::SIGKILL) };
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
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
        self.kill();
        for _ in 0..50 {
            if fs::remove_dir(&self.dir).is_ok() || !self.dir.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
