//! A fenced attempt holds its lease before anything of it runs (ADR-071):
//! the backend here renews from inside `launch`, where the workload may
//! already be running and the daemon has not heard back yet.

use crate::proto::StartParams;
use crate::session::Daemon;
use serde_json::{Value, json};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, OnceLock, Weak};

const FENCE: u64 = 7;

#[derive(Default)]
struct RenewsInLaunch {
    daemon: OnceLock<Weak<Daemon>>,
    /// Answers to a renewal with the attempt's fence and with an older one.
    answers: Mutex<Vec<Result<Value, String>>>,
    fails: bool,
}

fn renew(d: &Daemon, fence: u64) -> Result<Value, String> {
    super::rpc(d, &json!({"workspace_id": "ws", "workload_id": "job", "fence": fence, "ttl_secs": 60}))
}

impl launcher::SandboxBackend for RenewsInLaunch {
    fn name(&self) -> &'static str {
        "test"
    }
    fn tier(&self) -> Option<launcher::Tier> {
        Some(launcher::Tier::Broker)
    }
    fn probe(&self) -> anyhow::Result<launcher::BackendReport> {
        Ok(Default::default())
    }
    fn launch(&self, _: launcher::SandboxSpec) -> anyhow::Result<launcher::SandboxHandle> {
        let d = self.daemon.get().unwrap().upgrade().unwrap();
        *self.answers.lock().unwrap() = vec![renew(&d, FENCE), renew(&d, FENCE - 1)];
        anyhow::ensure!(!self.fails, "this launch fails");
        let child = std::process::Command::new("true").spawn()?;
        Ok(launcher::SandboxHandle {
            pid: child.id(),
            child,
            verified: vec![],
            placeholders: vec![],
            seccomp: None,
            cgroup: None,
            copied: None,
        })
    }
}

struct Lab {
    _d: tempfile::TempDir,
    daemon: Arc<Daemon>,
    backend: Arc<RenewsInLaunch>,
    ws: String,
}

fn lab(fails: bool) -> Lab {
    use std::os::unix::fs::DirBuilderExt;
    // Not the user's temporary directory: on macOS the session may write it,
    // and broker state is never below a writable directory (I5).
    let d = tempfile::tempdir_in("/tmp").unwrap();
    let root = d.path().canonicalize().unwrap();
    let dirs = crate::dirs::BrokerDirs::rooted(&root.join("broker"));
    dirs.ensure().unwrap();
    let ws = root.join("ws");
    std::fs::DirBuilder::new().mode(0o700).create(&ws).unwrap();
    let rec = Arc::new(audit::SqliteRecorder::open(&dirs.audit_db()).unwrap());
    let backend = Arc::new(RenewsInLaunch { fails, ..Default::default() });
    let resolver = Arc::new(netguard::resolver::SystemResolver::new());
    let daemon = Arc::new(Daemon::new(dirs, rec, backend.clone(), resolver, "/nonexistent/broker-sandbox-shim".into()));
    backend.daemon.set(Arc::downgrade(&daemon)).unwrap();
    Lab { _d: d, daemon, backend, ws: ws.display().to_string() }
}

fn params(l: &Lab) -> (StartParams, Vec<OwnedFd>) {
    let now = crate::clock::now();
    let p = json!({
        "argv": ["true"],
        "cwd": l.ws,
        "env": {"PATH": "/usr/bin:/bin"},
        "execution": {
            "version": execspec::VERSION, "workspace_id": "ws", "workload_id": "job", "attempt_id": "a7",
            "argv": ["true"], "workspace": l.ws, "isolation": "broker",
            "policy_digest": execspec::policy_digest(b""), "not_after": now + 600,
            "fence": FENCE, "lease_expires_at": now + 30,
        },
    });
    let null = || OwnedFd::from(std::fs::File::options().read(true).write(true).open("/dev/null").unwrap());
    (serde_json::from_value(p).unwrap(), vec![null(), null(), null()])
}

#[tokio::test]
async fn a_lease_is_renewable_before_the_workload_can_run() {
    let l = lab(false);
    let (p, fds) = params(&l);
    let mut running = l.daemon.start(p, fds).await.unwrap_or_else(|f| panic!("{f:?}"));
    let answers = std::mem::take(&mut *l.backend.answers.lock().unwrap());
    assert!(answers[0].is_ok(), "the attempt's own fence renews while it launches: {answers:?}");
    assert!(answers[1].is_err(), "an older fence does not: {answers:?}");
    let _ = running.take_child().unwrap().wait();
    running.teardown(&l.daemon, &Default::default());
    assert!(renew(&l.daemon, FENCE).is_err(), "an attempt that ended holds no lease");
}

#[tokio::test]
async fn a_failed_launch_leaves_no_lease() {
    let l = lab(true);
    let (p, fds) = params(&l);
    assert!(l.daemon.start(p, fds).await.is_err());
    assert_eq!(l.backend.answers.lock().unwrap().len(), 2, "the launch was reached");
    assert!(renew(&l.daemon, FENCE).is_err(), "nothing runs, so nothing holds the lease");
}
