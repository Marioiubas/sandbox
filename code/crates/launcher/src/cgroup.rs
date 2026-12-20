//! Aggregate limits for a whole session: a Linux cgroup v2 subtree delegated
//! to brokerd (ADR-056).
//!
//! An unprivileged process may move a process between two cgroups only if it
//! can write `cgroup.procs` of their common ancestor, so brokerd can place a
//! workload in a cgroup only inside a subtree delegated to it. brokerd needs
//! its own cgroup, holding only itself, owned by its user: systemd gives one
//! with `systemd-run --user --scope -p Delegate=yes` (how `broker` starts the
//! daemon on Linux) or a unit with `Delegate=yes`. Then, once at start:
//!
//! ```text
//! <own>/                 subtree_control: +memory +pids (+cpu where delegated)
//! <own>/daemon/          brokerd itself (no process may stay in <own>)
//! <own>/s-<session>/     one per session with aggregate limits
//! ```
//!
//! Each limit is written, then read back; a value that does not read back
//! refuses the launch. What the delegation does not provide is reported as
//! unsupported, so a request that asks for it is refused (fail closed),
//! never run without it.
//!
//! Inside the sandbox the cgroup tree is read-only (`--ro-bind / /`, the
//! cgroup namespace, and Landlock), so a workload cannot raise its own
//! limits or leave its cgroup.

use serde::{Deserialize, Serialize};

/// Aggregate limits over every process of one session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Aggregate {
    /// `memory.max`, with `memory.swap.max` 0 and `memory.oom.group` 1.
    pub memory_bytes: Option<u64>,
    /// `pids.max`: processes and threads.
    pub processes: Option<u64>,
    /// `cpu.max`: CPU time per 100 ms period, in thousandths of a CPU.
    pub cpu_millicores: Option<u64>,
}

impl Aggregate {
    pub fn is_empty(&self) -> bool {
        self.memory_bytes.is_none() && self.processes.is_none() && self.cpu_millicores.is_none()
    }
}

/// Which aggregate controls this daemon can enforce.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Support {
    pub memory: bool,
    pub pids: bool,
    pub cpu: bool,
    /// `cgroup.kill` (Linux 5.14): the whole session killed in one write.
    pub kill: bool,
    /// Why some or all are missing (for `broker doctor`).
    pub detail: String,
}

impl Support {
    pub fn covers(&self, a: &Aggregate) -> Result<(), &'static str> {
        if a.memory_bytes.is_some() && !self.memory {
            return Err("session_memory_bytes");
        }
        if a.processes.is_some() && !self.pids {
            return Err("processes");
        }
        if a.cpu_millicores.is_some() && !self.cpu {
            return Err("cpu_millicores");
        }
        Ok(())
    }
}

/// What a session's cgroup recorded, read at teardown.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// `memory.peak` (Linux 5.19), else absent.
    pub memory_peak_bytes: Option<u64>,
    /// `memory.events` `oom_kill`: processes killed at the memory limit.
    pub oom_kills: u64,
    /// `pids.events` `max`: forks refused at the process limit.
    pub pids_max_hits: u64,
    /// `cpu.stat` `usage_usec`.
    pub cpu_usec: Option<u64>,
    /// `cpu.stat` `nr_throttled`: periods the CPU limit throttled.
    pub cpu_throttled_periods: Option<u64>,
}

/// `cpu.max` for `m` millicores: quota per 100 ms period.
pub fn cpu_max(millicores: u64) -> String {
    format!("{} 100000", millicores.saturating_mul(100))
}

/// A `key value` line of a flat-keyed cgroup file.
pub fn keyed(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(' ')?;
        (k == key).then(|| v.trim().parse().ok()).flatten()
    })
}

/// The cgroup v2 path of a process, from `/proc/<pid>/cgroup` text.
pub fn own_path(proc_cgroup: &str) -> Result<String, String> {
    let mut lines = proc_cgroup.lines().filter(|l| !l.is_empty());
    let first = lines.next().ok_or("empty /proc/self/cgroup")?;
    if lines.next().is_some() {
        return Err("cgroup v1 or hybrid hierarchy (only the unified v2 hierarchy is supported)".into());
    }
    let path = first.strip_prefix("0::").ok_or("not a cgroup v2 membership")?;
    if !path.starts_with('/') || path.split('/').any(|s| s == "..") {
        return Err(format!("unexpected cgroup path {path:?}"));
    }
    Ok(path.to_string())
}

#[cfg(target_os = "linux")]
pub use linux::{SessionCgroup, init, support};

#[cfg(not(target_os = "linux"))]
pub fn support() -> Support {
    Support { detail: "aggregate limits need Linux cgroup v2; this OS has none".into(), ..Default::default() }
}

#[cfg(not(target_os = "linux"))]
pub fn init() {}

/// No cgroups here: [`support`] reports nothing, so no launch asks for one.
#[cfg(not(target_os = "linux"))]
pub struct SessionCgroup {
    _none: (),
}

#[cfg(not(target_os = "linux"))]
impl SessionCgroup {
    pub fn create(_name: &str, _a: &Aggregate) -> anyhow::Result<Self> {
        anyhow::bail!("aggregate limits need Linux cgroup v2")
    }
    pub fn kill(&self) {}
    pub fn usage(&self) -> Usage {
        Usage::default()
    }
}

#[cfg(target_os = "linux")]
mod linux;

#[cfg(test)]
mod tests;
