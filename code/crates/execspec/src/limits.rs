//! How a host enforces each limit, and what a session used (ADR-050,
//! ADR-056).

use crate::Limits;
use serde::{Deserialize, Serialize};

/// How a host enforces each limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Enforcement {
    /// Ended by the broker for the whole session.
    Session,
    /// An rlimit on each process (inherited, not a session total).
    PerProcess,
    /// Enforced by the kernel over every process of the session together
    /// (Linux cgroup v2, ADR-056).
    Aggregate,
    /// Refused if requested.
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitSupport {
    pub wall_secs: Enforcement,
    pub cpu_secs: Enforcement,
    pub file_size_bytes: Enforcement,
    pub open_files: Enforcement,
    pub memory_bytes: Enforcement,
    pub processes: Enforcement,
    pub gpus: Enforcement,
    #[serde(default = "unsupported")]
    pub session_memory_bytes: Enforcement,
    #[serde(default = "unsupported")]
    pub cpu_millicores: Enforcement,
}

fn unsupported() -> Enforcement {
    Enforcement::Unsupported
}

impl LimitSupport {
    /// What this build enforces on this OS.
    pub fn this_host() -> Self {
        LimitSupport {
            wall_secs: Enforcement::Session,
            cpu_secs: Enforcement::PerProcess,
            file_size_bytes: Enforcement::PerProcess,
            open_files: Enforcement::PerProcess,
            // macOS does not enforce RLIMIT_AS.
            memory_bytes: if cfg!(target_os = "linux") { Enforcement::PerProcess } else { Enforcement::Unsupported },
            // RLIMIT_NPROC counts every process of the user, not the
            // session's; only a delegated cgroup counts the session's
            // ([`Self::with_aggregate`]).
            processes: Enforcement::Unsupported,
            gpus: Enforcement::Unsupported,
            session_memory_bytes: Enforcement::Unsupported,
            cpu_millicores: Enforcement::Unsupported,
        }
    }

    /// With the aggregate controls a daemon verified it can enforce.
    pub fn with_aggregate(mut self, memory: bool, pids: bool, cpu: bool) -> Self {
        let on = |b| if b { Enforcement::Aggregate } else { Enforcement::Unsupported };
        self.session_memory_bytes = on(memory);
        self.processes = on(pids);
        self.cpu_millicores = on(cpu);
        self
    }

    /// The first limit `l` sets that this host cannot enforce.
    pub fn first_unsupported(&self, l: &Limits) -> Option<&'static str> {
        let asks = [
            ("wall_secs", l.wall_secs.is_some(), self.wall_secs),
            ("cpu_secs", l.cpu_secs.is_some(), self.cpu_secs),
            ("file_size_bytes", l.file_size_bytes.is_some(), self.file_size_bytes),
            ("open_files", l.open_files.is_some(), self.open_files),
            ("memory_bytes", l.memory_bytes.is_some(), self.memory_bytes),
            ("processes", l.processes.is_some(), self.processes),
            ("gpus", l.gpus > 0, self.gpus),
            ("session_memory_bytes", l.session_memory_bytes.is_some(), self.session_memory_bytes),
            ("cpu_millicores", l.cpu_millicores.is_some(), self.cpu_millicores),
        ];
        asks.into_iter().find(|(_, set, e)| *set && *e == Enforcement::Unsupported).map(|(n, ..)| n)
    }
}

/// A session's resource use as its cgroup recorded it (ADR-056).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceUsage {
    /// Highest memory use (Linux 5.19 and later).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_peak_bytes: Option<u64>,
    /// Processes the kernel killed at the memory limit.
    pub oom_kills: u64,
    /// Forks refused at the process limit.
    pub pids_max_hits: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_usec: Option<u64>,
    /// 100 ms periods in which the CPU limit throttled the session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_throttled_periods: Option<u64>,
}
