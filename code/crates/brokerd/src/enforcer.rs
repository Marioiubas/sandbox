//! Ends sessions on time (ADR-078): when a lease lapses, a deadline passes,
//! a newer attempt takes the fence or a revocation is on record. It does so
//! on a thread of its own and reads memory only, so the end does not depend
//! on the daemon's other work, on the size of anybody's outputs, or on the
//! audit log. How the session ended is still decided, recorded and answered
//! by its connection, which may take longer.
//!
//! What ends an attempt also ends the pinned MCP servers that work for it,
//! and an attempt that is over is granted nothing more (ADR-080).
//!
//! Nothing here may wait for what is held across a write: not the audit log,
//! not the gate of [`crate::revocation`], not a state file, not the
//! daemon's session table. Nor for a killed process to be gone: one that
//! waits for its disk is gone when that answers. Whoever tears the session
//! down waits for that, and holds nothing of what is here (ADR-081).

use crate::lease::Leases;
use crate::proto::Exited;
use crate::revocation::{Subject, Watch};
use execspec::{ExecutionRequest, State};
use policy::fleet::Target;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, TryLockError};
use std::time::{Duration, Instant};

/// How often every session is looked at (ADR-071's kill latency).
pub const TICK: Duration = Duration::from_millis(250);

/// How long what works for a session (a pinned MCP server) may finish after
/// the session's own process has ended by itself (ADR-038, ADR-080).
pub const AFTER_END: Duration = Duration::from_secs(20);

/// Why a session is over, unless its process just ended by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    Revoked,
    /// By a revocation that could not be recorded (ADR-077).
    Stopped,
    /// By the fleet's revocation list (ADR-086).
    Fleet,
    /// A newer attempt of its workload took the fence (ADR-068).
    Superseded,
    LeaseLapsed,
    /// `TimedOut` or `Expired`.
    Deadline(State),
    /// By its caller: cancelled, or gone.
    Caller,
    /// By the broker: its launch was refused after its process had started.
    Refused,
    /// It worked for a session that ended [`AFTER_END`] ago.
    Served,
}

impl Cause {
    /// For the record of what worked for the session, and for a person.
    pub fn why(self) -> &'static str {
        match self {
            Cause::Revoked => "revoked",
            Cause::Stopped => crate::revocation::STOPPED,
            Cause::Fleet => "revoked by the fleet's revocation list",
            Cause::Superseded => "superseded by a newer attempt",
            Cause::LeaseLapsed => "its lease lapsed",
            Cause::Deadline(_) => "its deadline passed",
            Cause::Caller => "cancelled by its caller, or its caller is gone",
            Cause::Refused => "its launch was refused",
            Cause::Served => "the session it worked for has ended",
        }
    }
}

/// What a session has to keep to.
pub struct Terms {
    /// Taken before the session was admitted, so no revocation is missed.
    watch: Watch,
    session_id: String,
    exec: Option<ExecutionRequest>,
    /// Its capability and that one's ancestors (ADR-057).
    held: Vec<String>,
    /// Its verified user, `(issuer, subject)`, and the digest of the
    /// governance it started under, which the fleet may revoke (ADR-086).
    principal: Option<(String, String)>,
    governance: Option<String>,
    leases: Arc<Leases>,
    /// When its lease lapses, as last seen: the attempt gives the lease back
    /// when it ends, and what still works for it ends by then all the same.
    lease_ends: AtomicI64,
    /// For the session of a pinned MCP server: the agent session it serves.
    serves: Option<Arc<Session>>,
}

impl Terms {
    pub fn new(
        watch: Watch,
        session_id: &str,
        exec: Option<ExecutionRequest>,
        held: Vec<String>,
        leases: Arc<Leases>,
    ) -> Terms {
        let lease_ends = AtomicI64::new(exec.as_ref().and_then(|r| r.lease_expires_at).unwrap_or(i64::MAX));
        let (principal, governance) = (None, None);
        Terms {
            watch,
            session_id: session_id.into(),
            exec,
            held,
            principal,
            governance,
            leases,
            lease_ends,
            serves: None,
        }
    }

    /// These terms, for a server that works for `session` alone: what ends
    /// that session ends the server too, also after the session's own
    /// process has ended (ADR-038).
    pub fn serving(self, session: Arc<Session>) -> Terms {
        Terms { serves: Some(session), ..self }
    }

    /// These terms, under a capability and that one's ancestors.
    pub fn under(self, held: Vec<String>) -> Terms {
        Terms { held, ..self }
    }

    /// These terms, for this user and under this governance.
    pub fn known_as(self, principal: Option<(String, String)>, governance: Option<String>) -> Terms {
        Terms { principal, governance, ..self }
    }

    fn target(&self) -> Target<'_> {
        let r = self.exec.as_ref();
        Target {
            exec: r.map(|r| (r.workspace_id.as_str(), r.workload_id.as_str(), r.attempt_id.as_str())),
            principal: self.principal.as_ref().map(|(i, s)| (i.as_str(), s.as_str())),
            governance: self.governance.as_deref(),
        }
    }

    /// Why nothing may go on under these terms, whether or not its process
    /// has ended.
    pub fn over(&self) -> Option<Cause> {
        let r = self.exec.as_ref();
        let target = self.target();
        let subject = Subject { session_id: &self.session_id, exec: target.exec };
        if self.watch.saw(&subject, &self.held) {
            return Some(Cause::Revoked);
        }
        if self.watch.fleet(&target) {
            return Some(Cause::Fleet);
        }
        if self.watch.stopped(&subject, &self.held) || self.watch.fleet_stopped(&target) {
            return Some(Cause::Stopped);
        }
        if let Some(c) = self.serves.as_ref().and_then(|s| s.over()) {
            return Some(c);
        }
        // Whatever its relay is waiting for.
        if self.serves.as_ref().and_then(|s| s.ended.get()).is_some_and(|t| t.elapsed() >= AFTER_END) {
            return Some(Cause::Served);
        }
        let (r, now) = (r?, crate::clock::now());
        let (ws, wl) = (&r.workspace_id, &r.workload_id);
        if self.watch.superseded(ws, wl, r.fence) {
            return Some(Cause::Superseded);
        }
        if now >= self.lease_end() {
            return Some(Cause::LeaseLapsed);
        }
        (now >= r.not_after).then_some(Cause::Deadline(State::Expired))
    }

    /// When its lease lapses; also after it was given back.
    fn lease_end(&self) -> i64 {
        if let Some(r) = &self.exec
            && let Some(fence) = r.fence
            && let Some(at) = self.leases.expires_at(&r.workspace_id, &r.workload_id, fence)
        {
            self.lease_ends.store(at, Ordering::Relaxed);
        }
        self.lease_ends.load(Ordering::Relaxed)
    }

    /// The same for a process that has run since `started`.
    fn broken(&self, started: Instant, started_at: i64) -> Option<Cause> {
        let r = self.exec.as_ref();
        let full = r.filter(|r| r.limits.wall_secs.is_some_and(|w| started.elapsed() >= Duration::from_secs(w)));
        match self.over() {
            // Whichever came first says which it was.
            None | Some(Cause::Deadline(_)) if full.is_some() => {
                full.map(|r| Cause::Deadline(crate::clock::deadline(r, started_at).1))
            }
            c => c,
        }
    }
}

type Kill = Box<dyn Fn() + Send>;

enum Process {
    None,
    /// Not waited for yet, so its pid is nobody else's.
    Running(Instant, u32, Kill),
}

/// A session as the enforcer knows it.
pub struct Session {
    terms: Terms,
    process: Mutex<Process>,
    /// When it started; also by the wall clock.
    began: OnceLock<(Instant, i64)>,
    /// When its process had ended.
    ended: OnceLock<Instant>,
    cause: OnceLock<Cause>,
}

impl Session {
    fn started_at(&self) -> i64 {
        self.began().1
    }

    fn began(&self) -> (Instant, i64) {
        self.began.get().copied().unwrap_or_else(|| (Instant::now(), crate::clock::now()))
    }

    /// The state its deadline ends it in, if that had passed `at` a moment.
    pub fn late(&self, at: Instant) -> Option<State> {
        crate::clock::past_deadline(self.exec()?, self.began(), at)
    }

    fn process(&self) -> MutexGuard<'_, Process> {
        self.process.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether the fleet's revocation list ends it, whatever else did.
    pub fn by_fleet(&self) -> bool {
        self.terms.watch.fleet(&self.terms.target())
    }

    /// The same for a list that could not be recorded.
    pub fn stopped_by_fleet(&self) -> bool {
        self.terms.watch.fleet_stopped(&self.terms.target())
    }

    /// Why nothing may go on for it, if that is so.
    pub fn over(&self) -> Option<Cause> {
        self.cause.get().copied().or_else(|| self.terms.over())
    }

    /// Why its result cannot be that it succeeded, if that is so: nothing
    /// may go on for it, or its deadline passed while its outputs were read.
    pub fn spent(&self) -> Option<Cause> {
        match self.over() {
            None | Some(Cause::Deadline(_)) => self.late(Instant::now()).map(Cause::Deadline),
            c => c,
        }
    }

    /// The workload and attempt it runs.
    pub fn exec(&self) -> Option<&ExecutionRequest> {
        self.terms.exec.as_ref()
    }

    /// Wait for its process, `pid`. Once that has ended, what is left of the
    /// session is killed. The process itself stays to be waited for: until
    /// teardown does that, its number is nobody else's (ADR-081).
    pub fn wait(&self, pid: u32) -> Exited {
        let how = ended(pid);
        self.let_go();
        how
    }

    /// Kill what is left of it and forget its pid.
    fn let_go(&self) {
        let _ = self.ended.set(Instant::now());
        let was = {
            let mut p = self.process();
            if let Process::Running(_, _, kill) = &*p {
                kill();
            }
            std::mem::replace(&mut *p, Process::None)
        };
        // What it held may have to be waited for: not under the lock.
        drop(was);
    }

    /// Its process, unless another thread has it: that one is starting it,
    /// and wakes the enforcer then, or is killing what is left of it.
    fn try_process(&self) -> Option<MutexGuard<'_, Process>> {
        match self.process.try_lock() {
            Ok(p) => Some(p),
            Err(TryLockError::Poisoned(p)) => Some(p.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    /// Halts it if it has to end, and says whether [`kill`](Self::kill) has
    /// to follow.
    fn look(&self) -> bool {
        if let Some(p) = self.try_process()
            && let Process::Running(started, pid, _) = &*p
            && let Some(c) = self.cause.get().copied().or_else(|| self.terms.broken(*started, self.started_at()))
        {
            let _ = self.cause.set(c);
            launcher::reap::halt(*pid);
            return true;
        }
        false
    }

    /// Again after every look until it is gone: a process forked while the
    /// first kill was under way is found then.
    fn kill(&self) {
        if let Some(p) = self.try_process()
            && let Process::Running(_, _, kill) = &*p
        {
            kill();
        }
    }
}

#[derive(Default)]
struct Watched {
    sessions: Vec<Arc<Session>>,
    running: bool,
    look: bool,
}

/// The thread, and the sessions it looks at. It runs while there are any.
#[derive(Default)]
pub struct Enforcer {
    watched: Mutex<Watched>,
    wake: Condvar,
}

impl Enforcer {
    fn watched(&self) -> MutexGuard<'_, Watched> {
        self.watched.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Before the session starts anything. Without the thread nothing would
    /// end it on time, so an error refuses the launch (I2).
    pub fn guard(self: &Arc<Self>, terms: Terms) -> std::io::Result<Guard> {
        let process = Mutex::new(Process::None);
        let (began, ended, cause) = Default::default();
        let s = Arc::new(Session { terms, process, began, ended, cause });
        let mut w = self.watched();
        if !w.running {
            let me = self.clone();
            std::thread::Builder::new().name("brokerd-enforcer".into()).spawn(move || me.run())?;
            w.running = true;
        }
        w.sessions.push(s.clone());
        Ok(Guard { enforcer: self.clone(), session: s })
    }

    /// Something was revoked: look now, not at the next tick.
    pub fn wake(&self) {
        self.watched().look = true;
        self.wake.notify_all();
    }

    /// Why nothing may go on for this session, if that is so.
    pub fn over(&self, session_id: &str) -> Option<Cause> {
        let s = self.watched().sessions.iter().find(|s| s.terms.session_id == session_id).cloned();
        s?.over()
    }

    fn run(&self) {
        let mut w = self.watched();
        loop {
            if w.sessions.is_empty() {
                w.running = false;
                return;
            }
            w.look = false;
            drop(w);
            let tried = |s: &Session, what: &dyn Fn() -> bool| {
                catch_unwind(AssertUnwindSafe(what)).unwrap_or_else(|_| {
                    eprintln!("brokerd: checking session {} panicked", s.terms.session_id);
                    false
                })
            };
            // Finding all of a session's processes may take a while, so all
            // that have to end are halted before the first is killed, and
            // again between two kills: more may have to end by then.
            let mut killed: Vec<Arc<Session>> = Vec::new();
            loop {
                let mut due = self.watched().sessions.clone();
                due.retain(|s| tried(s, &|| s.look()));
                let Some(s) = due.into_iter().find(|s| !killed.iter().any(|k| Arc::ptr_eq(k, s))) else { break };
                tried(&s, &|| {
                    s.kill();
                    true
                });
                killed.push(s);
            }
            w = self.watched();
            w = self.wake.wait_timeout_while(w, TICK, |w| !w.look).unwrap_or_else(|p| p.into_inner()).0;
        }
    }
}

/// One session's place there, for as long as it runs.
pub struct Guard {
    enforcer: Arc<Enforcer>,
    session: Arc<Session>,
}

impl Guard {
    /// Its process `pid`, which leads its group, runs from now on, and `kill`
    /// ends all of it. Called where it was launched, without waiting for
    /// anything first.
    pub fn arm(&self, pid: u32, kill: impl Fn() + Send + 'static) {
        let began = Instant::now();
        let _ = self.session.began.set((began, crate::clock::now()));
        *self.session.process() = Process::Running(began, pid, Box::new(kill));
        self.enforcer.wake();
    }

    /// Its process has ended or is about to be waited for: `kill` whatever
    /// is left of it a last time, while its pid is still its own. One that had
    /// not ended by itself is ended early by this, whoever calls it and why:
    /// only after a normal end may what works for it go on (ADR-080).
    pub fn disarm(&self) {
        if self.session.ended.get().is_none() {
            // Others have said why before they came here.
            self.end_by(Cause::Refused);
        }
        self.session.let_go();
    }

    pub fn started_at(&self) -> i64 {
        self.session.started_at()
    }

    /// Why it was ended here, if it was.
    pub fn cause(&self) -> Option<Cause> {
        self.session.cause.get().copied()
    }

    /// It did not end by itself: what works for it ends with it. By its
    /// caller, unless its terms say more.
    pub fn ended_early(&self) {
        self.end_by(Cause::Caller);
    }

    fn end_by(&self, cause: Cause) {
        let _ = self.session.cause.set(self.session.terms.over().unwrap_or(cause));
        self.enforcer.wake();
    }

    pub fn session(&self) -> Arc<Session> {
        self.session.clone()
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.disarm();
        // Its lease is given back after this; a renewal that no look has
        // seen yet still counts for what works for it.
        self.session.terms.lease_end();
        self.enforcer.watched().sessions.retain(|s| !Arc::ptr_eq(s, &self.session));
    }
}

/// How child `pid` ended, once it has. It is left to be waited for.
fn ended(pid: u32) -> Exited {
    loop {
        // SAFETY: waitid(2) writes one siginfo_t, for which zero is valid.
        let (r, code, status) = unsafe {
            let mut i: libc::siginfo_t = std::mem::zeroed();
            let r = libc::waitid(libc::P_PID, pid as libc::id_t, &mut i, libc::WEXITED | libc::WNOWAIT);
            (r, i.si_code, i.si_status())
        };
        match r {
            0 if code == libc::CLD_EXITED => return Exited { code: Some(status), signal: None },
            0 if [libc::CLD_KILLED, libc::CLD_DUMPED].contains(&code) => {
                return Exited { code: None, signal: Some(status) };
            }
            // Stopped, which macOS says too, though not asked (ADR-093): it
            // may go on, or is about to be killed.
            0 => std::thread::sleep(Duration::from_millis(5)),
            _ if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted => return Exited::default(),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests;
