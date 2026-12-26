//! The session's accept loop and the running session's lifecycle
//! (signals, teardown and `session.stop`).

use super::{Daemon, Running};
use crate::pipeline::{self, PipelineCtx};
use crate::proto::Exited;
use crate::session_util::signal_target;
use audit::{AuditEvent, EventKind, Recorder};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Repositories a session made that its row names; it may make very many, and
/// a row too large to write would leave its end off the record.
const NAMED: usize = 32;

pub(super) enum Listener {
    Unix(tokio::net::UnixListener),
    Tcp(tokio::net::TcpListener),
}

pub(super) async fn accept_loop(l: Listener, ctx: Arc<PipelineCtx>) {
    loop {
        match &l {
            Listener::Unix(u) => match u.accept().await {
                Ok((s, _)) => {
                    let c = ctx.clone();
                    tokio::spawn(async move {
                        pipeline::handle(&c, s).await;
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            },
            Listener::Tcp(t) => match t.accept().await {
                Ok((s, peer)) => {
                    // Loopback only; the sentinel authenticates the session.
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    let _ = s.set_nodelay(true);
                    let c = ctx.clone();
                    tokio::spawn(async move {
                        pipeline::handle(&c, s).await;
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            },
        }
    }
}

/// Counts a session as starting until dropped (also when its start is
/// cancelled), so the daemon does not exit under it.
pub(super) struct Starting<'a>(&'a AtomicUsize);

impl<'a> Starting<'a> {
    pub(super) fn new(n: &'a AtomicUsize) -> Self {
        n.fetch_add(1, Ordering::SeqCst);
        Starting(n)
    }
}

impl Drop for Starting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Counts a session as supervised until dropped: its end is waited for and
/// put on the record, and the daemon does not exit before (ADR-088).
pub(crate) struct Supervised(Arc<Daemon>);

impl Supervised {
    pub(crate) fn new(d: &Arc<Daemon>) -> Self {
        d.supervised.fetch_add(1, Ordering::SeqCst);
        Supervised(d.clone())
    }
}

impl Drop for Supervised {
    fn drop(&mut self) {
        self.0.supervised.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Keeps the thread that forked a session's sandbox alive until the session
/// is torn down. On Linux bwrap's `--die-with-parent` (`PR_SET_PDEATHSIG`)
/// fires when that *thread* exits, and tokio retires idle blocking threads
/// after 10 s; so the sandbox is forked from a thread of its own that waits
/// here, and dies with the daemon, not with a pool thread.
#[derive(Default)]
pub(super) struct LaunchThread {
    _hold: Option<std::sync::mpsc::Sender<()>>,
}

/// Run `launch` on a new thread that stays alive while the returned
/// [`LaunchThread`] is held.
pub(super) async fn launch_on_own_thread<T: Send + 'static>(
    launch: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> (anyhow::Result<T>, LaunchThread) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let (hold, held) = std::sync::mpsc::channel::<()>();
    let spawned = std::thread::Builder::new().name("brokerd-sandbox".into()).spawn(move || {
        let _ = tx.send(launch());
        // Returns when the session drops its LaunchThread.
        let _ = held.recv();
    });
    if let Err(e) = spawned {
        return (Err(e.into()), LaunchThread::default());
    }
    match rx.await {
        Ok(r) => (r, LaunchThread { _hold: Some(hold) }),
        Err(_) => (Err(anyhow::anyhow!("the launch thread died")), LaunchThread::default()),
    }
}

impl Daemon {
    /// Sessions starting or running. The daemon exits only when there are none.
    pub fn busy_sessions(&self) -> usize {
        self.active_sessions() + self.starting.load(Ordering::SeqCst)
    }

    /// Kill the processes of every running session; each session's own
    /// task then tears it down and writes `session.stop`. The table is held
    /// meanwhile: a session leaves it before its process is waited for, so
    /// every number in it is still that session's (ADR-081).
    pub fn kill_all_sessions(&self) {
        let running = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        for (pid, dir) in running.values() {
            launcher::reap::kill_session(*pid, Some(dir));
        }
    }

    /// The daemon ends: nothing more is read for anybody (ADR-082).
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
    }

    pub fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }
}

/// Kill every process of the session whose sandbox root is `pid`, which was
/// not waited for yet. Waits for nothing: the enforcing thread calls it.
pub(super) fn kill(pid: u32, session_dir: &std::path::Path, cgroup: Option<&launcher::cgroup::SessionCgroup>) {
    launcher::reap::kill_session(pid, Some(session_dir));
    // Everything in the session's cgroup, wherever it forked to.
    if let Some(c) = cgroup {
        c.kill();
    }
}

impl Running {
    /// The repository root or workspace the session was started for.
    pub fn root(&self) -> &std::path::Path {
        &self.nested_git.0
    }

    /// Forward a signal to the agent. Only a small set is accepted.
    pub fn signal(&self, name: &str) {
        let sig = match name {
            "INT" => libc::SIGINT,
            "TERM" => libc::SIGTERM,
            "HUP" => libc::SIGHUP,
            "WINCH" => libc::SIGWINCH,
            "QUIT" => libc::SIGQUIT,
            _ => return,
        };
        if launcher::signal_guest(&self.session_dir, sig) {
            return;
        }
        let target = signal_target(self.pid);
        // SAFETY: plain kill(2).
        unsafe { libc::kill(target as i32, sig) };
    }

    /// Kill every process of the session now (see [`launcher::reap`]).
    pub fn kill_all(&self) {
        kill(self.pid, &self.session_dir, self.cgroup.as_deref());
    }

    /// The same, and wait until none is left, as far as that can be known and
    /// for a few seconds at most (ADR-049).
    pub fn kill_and_wait(&self) {
        self.kill_all();
        launcher::reap::wait_session(&self.session_dir);
        if self.cgroup.as_ref().is_some_and(|c| !c.kill_and_wait()) {
            eprintln!("brokerd: session {}: a killed process is still there", self.id.as_str());
        }
    }

    /// What went into its workspace copy, and where its outputs are.
    pub fn copy(&self) -> Option<(execspec::workspace_copy::CopyReport, std::path::PathBuf)> {
        self.copied.map(|c| (c, self.session_dir.clone()))
    }

    /// How the workload ended and what it used. A microVM's process here is
    /// its supervisor, so there only what the guest reported says how the
    /// workload ended: without a report there is no exit status (ADR-075).
    pub fn ending(&self, exited: &Exited) -> (Option<i32>, Option<i32>, Option<launcher::cgroup::Usage>) {
        if self.copied.is_none() {
            return (exited.code, exited.signal, self.cgroup.as_ref().map(|c| c.usage()));
        }
        match launcher::guest::end(&self.session_dir) {
            Some(g) => (exited.code, exited.signal, Some(g.usage)),
            None => (None, None, None),
        }
    }

    pub fn take_child(&mut self) -> Option<std::process::Child> {
        self.child.take()
    }

    /// The number to wait for its process by, which stays here until the end
    /// of its teardown (ADR-081).
    pub fn child_pid(&self) -> u32 {
        self.child.as_ref().map_or(self.pid, |c| c.id())
    }

    /// End a session that is not a `broker exec` attempt.
    pub fn teardown(self, daemon: &Daemon, exited: &Exited) {
        self.end(daemon, exited, None);
    }

    /// The same, with `why` the broker ended it on its row.
    pub fn end(mut self, daemon: &Daemon, exited: &Exited, why: Option<&'static str>) {
        self.finish(daemon, exited, || ((), why.map(|w| ("ended", w.into()))));
        self.let_go();
    }

    /// Kill everything left in the session, remove its directories, and
    /// write `session.stop`. `how` gives the row what it says of the end,
    /// right before it is written, and what to hold meanwhile (ADR-076). Returns
    /// whether the row is on record, and that. [`let_go`](Self::let_go) has to
    /// follow, once nothing is held any more.
    pub fn finish<G>(
        &mut self,
        daemon: &Daemon,
        exited: &Exited,
        how: impl FnOnce() -> (G, Option<(&'static str, serde_json::Value)>),
    ) -> (bool, G) {
        self.accept.abort();
        // The group the sandbox leads, and on macOS every process that left
        // it (setsid) yet runs under this session's profile or descends
        // from a member: stopped first, then killed.
        self.kill_and_wait();
        for p in &self.placeholders {
            launcher::placeholders::release(p);
        }
        // A repository the session created below the root (Linux cannot
        // refuse it): renamed aside before anyone's git reads it (ADR-046).
        let id = self.id.as_str();
        let tag = &id[id.len().saturating_sub(8)..];
        let quarantined = launcher::fs_compile::quarantine_new_nested_git(&self.nested_git.0, &self.nested_git.1, tag);
        for g in quarantined.iter().take(NAMED) {
            eprintln!("brokerd: session {id} created a repository at {}: renamed aside (ADR-046)", g.display());
        }
        let _ = std::fs::remove_dir_all(&self.session_dir);
        let _ = std::fs::remove_dir_all(&self.session_tmp);
        if let Ok(mut s) = daemon.sessions.lock() {
            s.remove(self.id.as_str());
        }
        // Nobody sends it a signal after this (ADR-081).
        self.guard.disarm();
        daemon.approvals.unregister(self.id.as_str());
        if let Some(c) = self.collector.take() {
            c.stop();
        }
        let ev = AuditEvent::new(EventKind::SessionStop)
            .attributed_as(&self.attribution)
            .detail("exit_code", exited.code.map(i64::from))
            .detail("exit_signal", exited.signal.map(i64::from))
            .detail("stats", self.stats.snapshot());
        let ev = if quarantined.is_empty() {
            ev
        } else {
            let named: Vec<_> = quarantined.iter().take(NAMED).map(|p| p.display().to_string()).collect();
            ev.detail("quarantined_git", named).detail("quarantined_git_total", quarantined.len())
        };
        let (held, d) = how();
        let ev = match d {
            Some((k, v)) => ev.detail(k, v),
            None => ev,
        };
        let row = self.recorder.append(&ev);
        if let Err(e) = &row {
            eprintln!(
                "brokerd: session {} ended, and its session.stop row could not be written: {e:#}",
                self.id.as_str()
            );
        }
        (row.is_ok(), held)
    }

    /// The last of it, after [`finish`](Self::finish): only now may its
    /// process's number become another one's (ADR-081). This and its cgroup,
    /// which is dropped here, may wait for a killed process.
    pub fn let_go(mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review note (Linux `--die-with-parent` follows the forking thread):
    /// the thread that forked the sandbox outlives tokio's idle blocking
    /// threads and ends only when the session lets go of it.
    #[test]
    fn the_launch_thread_lives_until_the_session_lets_go() {
        struct OnExit(std::sync::mpsc::Sender<()>);
        impl Drop for OnExit {
            fn drop(&mut self) {
                let _ = self.0.send(());
            }
        }
        thread_local! {
            static GUARD: std::cell::RefCell<Option<OnExit>> = const { std::cell::RefCell::new(None) };
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .thread_keep_alive(Duration::from_millis(20))
            .enable_all()
            .build()
            .unwrap();
        let (tx, exited) = std::sync::mpsc::channel();
        let (r, keep) = rt.block_on(launch_on_own_thread(move || {
            GUARD.with(|g| *g.borrow_mut() = Some(OnExit(tx)));
            Ok(7)
        }));
        assert_eq!(r.unwrap(), 7);
        assert!(exited.recv_timeout(Duration::from_millis(300)).is_err(), "the launch thread ended mid-session");
        drop(keep);
        assert!(exited.recv_timeout(Duration::from_secs(5)).is_ok(), "the launch thread outlived its session");
    }
}

/// macOS only: on Linux the sandbox is a PID namespace whose init dies with
/// bwrap (`--unshare-pid --die-with-parent`), which this unit test does not
/// model; Seatbelt has no such container.
#[cfg(all(test, target_os = "macos"))]
mod review_tests {
    use super::*;
    use std::os::unix::process::CommandExt;

    struct NoBackend;
    impl launcher::SandboxBackend for NoBackend {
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
            anyhow::bail!("no backend in this test")
        }
    }

    /// Review (TB2, I9, Broker CLI and Daemon "Supervisor: on session.stop
    /// or agent exit it kills the tree"): teardown, and the CLI-gone path in
    /// `Server::session`, kill only the sandbox's process group
    /// (`kill(-pid)`). Nothing stops a sandboxed process from calling
    /// `setsid()` (Seatbelt does not mediate it; checked with
    /// `sandbox-exec` and a deny-default profile allowing only
    /// process-fork/exec, file-read, signal and process-info within the
    /// sandbox). Such a process outlives its session on macOS: still holding
    /// the user's terminal (fds 0-2, readable because it is not its
    /// controlling terminal) and write access to the repository and agent
    /// state, after `session.stop` is on record and the kernel-denial
    /// collector has stopped. Here the agent is started as
    /// `spawn_with_status` starts it (leader of its own session), forks a
    /// child that calls `setsid()`, and the session is torn down.
    #[tokio::test]
    async fn review_teardown_kills_sandboxed_processes_that_left_the_group() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        let dirs = crate::dirs::BrokerDirs::rooted(&root.join("broker"));
        dirs.ensure().unwrap();
        std::fs::create_dir_all(root.join("repo")).unwrap();
        let rec = Arc::new(audit::SqliteRecorder::open(&dirs.audit_db()).unwrap());
        let daemon = Daemon::new(
            dirs,
            rec.clone(),
            Arc::new(NoBackend),
            Arc::new(netguard::resolver::SystemResolver::new()),
            "/nonexistent/broker-sandbox-shim".into(),
        );
        let pidfile = root.join("escaped.pid");
        let script = format!(
            "use POSIX; if (fork() == 0) {{ POSIX::setsid(); open(my $f, '>', '{}.tmp'); print $f $$; close $f; \
             rename('{0}.tmp', '{0}'); sleep 30; exit 0 }} sleep 30;",
            pidfile.display()
        );
        let mut cmd = std::process::Command::new("/usr/bin/perl");
        cmd.arg("-e").arg(script);
        // SAFETY: setsid is async-signal-safe (as in launcher's spawn_with_status).
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let child = cmd.spawn().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !pidfile.exists() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let escaped: i32 = std::fs::read_to_string(&pidfile).unwrap().trim().parse().unwrap();
        let id = audit::SessionId::new();
        let mut running = Running {
            id: id.clone(),
            result: Default::default(),
            pid: child.id(),
            child: Some(child),
            accept: tokio::spawn(async {}),
            session_dir: root.join("session"),
            session_tmp: root.join("tmp"),
            placeholders: vec![],
            stats: Default::default(),
            recorder: rec.clone(),
            attribution: AuditEvent::new(EventKind::SessionStart).session(&id),
            collector: None,
            nested_git: (root.join("repo"), vec![]),
            _launch_thread: Default::default(),
            effective: None,
            executable: None,
            copied: None,
            cgroup: None,
            workload_slot: None,
            lease: None,
            guard: {
                let watch = crate::revocation::watch(&daemon.dirs);
                let terms = crate::enforcer::Terms::new(watch, id.as_str(), None, vec![], daemon.leases.clone());
                daemon.enforcer.guard(terms).unwrap()
            },
        };
        let mut child = running.take_child().unwrap();
        running.teardown(&daemon, &Exited::default());
        let _ = child.wait();
        tokio::time::sleep(Duration::from_millis(500)).await;
        // SAFETY: plain kill(2) probes and cleanup.
        let alive = unsafe { libc::kill(escaped, 0) } == 0;
        if alive {
            unsafe { libc::kill(escaped, libc::SIGKILL) };
        }
        assert!(
            !alive,
            "process {escaped} of session {id} called setsid() and is still running after teardown wrote session.stop"
        );
    }
}
