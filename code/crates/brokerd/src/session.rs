//! Session start, supervision and teardown (Request and Session Lifecycle,
//! steps 1, 2 and 6). Any failure while starting refuses the launch, writes
//! a `launch_refused` event naming what was missing, and never runs the agent.

use crate::dirs::{BrokerDirs, passwd_user};
use crate::pipeline::{PipelineCtx, Stats};
use crate::proto::{StartParams, StartResult};
use crate::session_util::*;
use audit::{AuditEvent, EventKind, Reason, Recorder, SessionId, SqliteRecorder};
use launcher::{EgressEndpoint, FsInputs, LayerStatus, SandboxBackend, SandboxSpec};
use netguard::ingress::ChannelAuth;
use netguard::resolver::PolicyResolver;
use policy::{EgressPolicy, PolicyFile};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod assemble;
mod clients;
mod launch;
mod mcp_launch;
#[cfg(test)]
mod replaced_tests;
mod running;

pub use mcp_launch::{McpProcess, McpStartError, Serves};
pub(crate) use running::Supervised;

use assemble::{Assembled, SessionKind};
use clients::{Clients, Listener};

/// Every grant expires with its task (the `task-expiry` forbid).
pub const TASK_LIFETIME_SECS: i64 = 24 * 3600;

pub struct Daemon {
    pub dirs: BrokerDirs,
    pub recorder: Arc<SqliteRecorder>,
    pub backend: Arc<dyn SandboxBackend>,
    pub resolver: Arc<dyn PolicyResolver>,
    pub shim: PathBuf,
    /// Running sessions: the sandbox's pid and the session directory (by
    /// which teardown recognises its processes, ADR-049).
    pub sessions: Mutex<HashMap<String, (u32, PathBuf)>>,
    /// Sessions between `session.start` and registration: the daemon may
    /// not exit while one is starting (it would leave the sandbox behind).
    pub(crate) starting: std::sync::atomic::AtomicUsize,
    /// Sessions whose end somebody waits for, to put it on the record. The
    /// daemon ends after that, however long it takes (ADR-088).
    pub(crate) supervised: std::sync::atomic::AtomicUsize,
    /// The change time in it is one that nobody can set back.
    hash_cache: Mutex<HashMap<ThisFile, String>>,
    /// Identity token issuers' key sets (M3 CI identity).
    pub jwks: crate::identity::JwksCache,
    /// `broker login` state (identity and refresh token, memory only).
    pub logins: crate::login::Logins,
    /// Pending and granted step-up approvals of running sessions (ADR-037).
    pub approvals: Arc<crate::approvals::Registry>,
    /// Bumped on every revocation: sessions under a capability check
    /// whether theirs (or an ancestor) is now revoked (ADR-057).
    pub revocations: tokio::sync::watch::Sender<u64>,
    /// `broker exec` sessions by workload (ADR-068).
    pub workloads: Arc<crate::fence::slots::Slots>,
    /// Leases of running fenced attempts (ADR-071).
    pub leases: Arc<crate::lease::Leases>,
    stopping: std::sync::atomic::AtomicBool,
    /// Ends sessions on time, whatever else the daemon does (ADR-078).
    pub enforcer: Arc<crate::enforcer::Enforcer>,
    /// The fleet's revocation list, and the editions seen (ADR-086).
    pub fleet: crate::fleet::Fleet,
}

impl Daemon {
    pub fn new(
        dirs: BrokerDirs,
        recorder: Arc<SqliteRecorder>,
        backend: Arc<dyn SandboxBackend>,
        resolver: Arc<dyn PolicyResolver>,
        shim: PathBuf,
    ) -> Self {
        Daemon {
            dirs,
            recorder,
            backend,
            resolver,
            shim,
            sessions: Mutex::new(HashMap::new()),
            starting: Default::default(),
            supervised: Default::default(),
            stopping: Default::default(),
            hash_cache: Mutex::new(HashMap::new()),
            jwks: Default::default(),
            logins: Default::default(),
            approvals: Default::default(),
            revocations: tokio::sync::watch::Sender::new(0),
            workloads: Default::default(),
            leases: Default::default(),
            enforcer: Default::default(),
            fleet: Default::default(),
        }
    }

    pub fn active_sessions(&self) -> usize {
        self.sessions.lock().map(|s| s.len()).unwrap_or(0)
    }
}

#[derive(Debug)]
pub struct StartFailure {
    pub message: String,
    pub layers: Vec<LayerStatus>,
    /// `broker exec`: the contract's reason (ADR-050).
    pub exec_reason: Option<execspec::FailureReason>,
}

impl<E: std::fmt::Display> From<E> for StartFailure {
    fn from(e: E) -> Self {
        StartFailure { message: e.to_string(), layers: vec![], exec_reason: None }
    }
}

impl From<crate::refusal::Refusal> for StartFailure {
    fn from(r: crate::refusal::Refusal) -> Self {
        StartFailure { message: r.message, layers: vec![], exec_reason: Some(r.reason) }
    }
}

pub struct Running {
    pub id: SessionId,
    pub result: StartResult,
    pub pid: u32,
    child: Option<std::process::Child>,
    clients: clients::Clients,
    session_dir: PathBuf,
    session_tmp: PathBuf,
    placeholders: Vec<PathBuf>,
    stats: Arc<Stats>,
    recorder: Arc<SqliteRecorder>,
    /// The session's attribution, copied onto its stop row (I9).
    attribution: AuditEvent,
    /// The session's kernel-denial collector (ADR-041 on macOS; ADR-043,
    /// seccomp, on Linux).
    collector: Option<crate::kernel_denials::Collector>,
    /// The repository root and the repositories below it at launch: new
    /// ones are quarantined at teardown (ADR-046).
    repositories: launcher::fs_compile::Snapshot,
    /// What its user has to know of what it left there, once it has ended.
    notes: Vec<String>,
    /// Held until teardown has killed the session (dropped with `Running`).
    _launch_thread: running::LaunchThread,
    /// `broker exec`: the effective-policy identity admitted (ADR-055).
    pub effective: Option<execspec::EffectivePolicy>,
    /// `broker exec`: what `argv[0]` was right before the start (ADR-060).
    pub executable: Option<execspec::evidence::Executable>,
    /// `broker exec` in a microVM: the workspace copy it runs on (ADR-075).
    pub copied: Option<execspec::workspace_copy::CopyReport>,
    /// The session's cgroup when it has aggregate limits (ADR-056);
    /// dropping it kills what is left and removes it.
    pub cgroup: Option<Arc<launcher::cgroup::SessionCgroup>>,
    /// Ends it on time (ADR-078), and says if it did.
    pub guard: crate::enforcer::Guard,
    /// `broker exec`: its place among its workload's sessions, left when
    /// `Running` is dropped, after teardown (ADR-068).
    pub workload_slot: Option<crate::fence::slots::Slot>,
    /// A fenced `broker exec` attempt's lease, held since before its launch
    /// (ADR-071); the session loop takes it.
    pub lease: Option<crate::lease::Held>,
}

/// A path, and the file there: inode, size and when it last changed.
type ThisFile = (PathBuf, u64, u64, i64, i64);

fn this_file(p: &Path, m: &std::fs::Metadata) -> ThisFile {
    use std::os::unix::fs::MetadataExt;
    (p.to_path_buf(), m.ino(), m.size(), m.ctime(), m.ctime_nsec())
}

impl Daemon {
    fn hash_binary(&self, p: &Path) -> Option<String> {
        let mut f = std::fs::File::open(p).ok()?;
        let m = f.metadata().ok()?;
        let key = this_file(p, &m);
        if let Some(h) = self.hash_cache.lock().ok()?.get(&key) {
            return Some(h.clone());
        }
        if m.len() > 1 << 30 {
            return None;
        }
        let mut h = Sha256::new();
        std::io::copy(&mut f, &mut h).ok()?;
        let hex = hex::encode(h.finalize());
        self.hash_cache.lock().ok()?.insert(key, hex.clone());
        Some(hex)
    }
}

impl Daemon {
    pub(crate) fn refuse(&self, id: &SessionId, agent: &str, f: &StartFailure, exec: Option<serde_json::Value>) {
        let mut ev = AuditEvent::new(EventKind::LaunchRefused)
            .session(id)
            .deny(Reason::LaunchRefused, vec![])
            .detail("message", f.message.as_str())
            .detail("layers", serde_json::to_value(&f.layers).unwrap_or_default());
        // A refused `broker exec` names its workload and reason code, so a
        // console sees a revoked attempt's stale lease refused (ADR-061).
        if let Some(mut x) = exec {
            x["failure"] = serde_json::json!({ "reason": f.exec_reason });
            ev = ev.detail("execution", x);
        }
        ev.agent = Some(agent.to_string());
        ev.sandbox = Some(self.backend.name().to_string());
        let _ = self.recorder.append(&ev);
    }

    pub async fn start(self: &Arc<Self>, params: StartParams, fds: Vec<OwnedFd>) -> Result<Running, StartFailure> {
        let _starting = running::Starting::new(&self.starting);
        let id = SessionId::new();
        let argv0 = params.argv.first().cloned().unwrap_or_default();
        let exec = params.execution.as_ref().map(|r| {
            serde_json::json!({ "workspace_id": r.workspace_id, "workload_id": r.workload_id, "attempt_id": r.attempt_id })
        });
        let r = self.start_inner(&id, params, fds).await;
        if let Err(f) = &r {
            self.refuse(&id, &argv0, f, exec);
        }
        r
    }

    async fn start_inner(
        self: &Arc<Self>,
        id: &SessionId,
        params: StartParams,
        fds: Vec<OwnedFd>,
    ) -> Result<Running, StartFailure> {
        // Before admission looks: what is revoked from here on ends it.
        let watch = crate::revocation::watch(&self.dirs);
        if params.argv.is_empty() {
            return Err("no command given".into());
        }
        let (stdio, fourth) = crate::inbound::split(fds)?;
        let cwd = PathBuf::from(&params.cwd);
        if !cwd.is_absolute() {
            return Err("cwd must be absolute".into());
        }
        let cwd = cwd.canonicalize().map_err(|e| format!("cwd {}: {e}", params.cwd))?;
        let user = passwd_user()?;
        let home = user.dir.clone();

        // Identity: a verified token names the session; an unverifiable one
        // refuses it (never a silent fall-back to the local user).
        // Otherwise a `broker login` names it (refused when policy requires
        // a login and none is held).
        // `broker exec`: admitted against the policy's exact bytes; the
        // session then enforces the narrowed copy of those bytes (ADR-050).
        let mut executable = None;
        let mut workload_slot = None;
        // What ends the attempt also ends the reading that admits it.
        let claimed = params.execution.as_ref().and_then(|r| r.capability.as_deref());
        let chain = claimed.and_then(|c| crate::delegation::lookup(&self.dirs, c, crate::clock::now()).ok());
        let held = chain.map(|c| c.chain.into_iter().chain([c.id]).collect()).unwrap_or_default();
        let terms =
            crate::enforcer::Terms::new(watch, id.as_str(), params.execution.clone(), held, self.leases.clone());
        let ask = || match terms.over() {
            Some(c) => Err(crate::refusal::Refusal::of(c)),
            None if self.stopping() => {
                Err(crate::refusal::Refusal::new(execspec::FailureReason::BrokerUnavailable, "brokerd is stopping"))
            }
            None => Ok(()),
        };
        let (user_policy, narrowed) = match &params.execution {
            Some(req) => {
                if params.profile.as_deref().is_some_and(|p| p != "default") || params.mode.is_some() {
                    return Err("broker exec runs in the default profile, in enforce mode".into());
                }
                crate::exec::same::check(&params, req)?;
                let tier = crate::exec::tier_of(self.backend.as_ref());
                let a = crate::exec::admit_while(&self.dirs, req, &cwd, crate::clock::now(), tier, &ask)?;
                (a.full_policy, Some((a.narrowed, a.effective)))
            }
            None => (crate::tenants::local(load_user_policy(&self.dirs)?, &cwd)?, None),
        };
        let io = crate::inbound::Handed { stdio, inbound: crate::inbound::claim(params.execution.as_ref(), fourth)? };
        let roots = crate::identity::roots(&self.dirs, &user_policy)?;
        let identity = match params.identity_token.as_ref().filter(|t| !t.0.is_empty()) {
            None => crate::login::session_identity(self, &user_policy, &roots)
                .await
                .map_err(|e| format!("identity: {e}"))?,
            Some(t) => {
                let id = crate::identity::verify(&self.jwks, &self.dirs, &user_policy, &roots, &t.0)
                    .await
                    .map_err(|e| format!("identity token rejected: {e}"))?;
                Some(id)
            }
        };
        if let Some(req) = &params.execution {
            // Before it takes its workload's fence: one that governance or the
            // fleet's list refuses must not end the attempt that runs.
            let held_to = crate::fleet::start(self, Some(req), identity.as_ref())?;
            // Nor what changed since it was admitted: its user was asked for
            // in between, which may take a while.
            let admitted = narrowed.as_ref().and_then(|(_, e)| e.governance_digest.as_ref());
            if held_to.governance.as_ref().map(|g| &g.digest) != admitted {
                let m = "the managed governance changed between admission and launch";
                let reason = execspec::FailureReason::EffectivePolicyMismatch;
                return Err(crate::refusal::Refusal::new(reason, m).into());
            }
            ask()?;
            // Consumed now (ADR-068); attempts it supersedes end, and
            // this one launches only once they are torn down.
            let slot = self.workloads.enter(&req.workspace_id, &req.workload_id, id.as_str());
            if crate::fence::claim(&self.dirs, req, crate::clock::now())? {
                self.revocations.send_modify(|n| *n += 1);
                self.enforcer.wake();
                let superseded = || {
                    let (ws, wl) = (&req.workspace_id, &req.workload_id);
                    crate::fence::superseded(&self.dirs, ws, wl, req.fence, crate::clock::now())
                };
                self.workloads.wait_alone(&slot, superseded, crate::fence::slots::WAIT).await?;
            }
            workload_slot = Some(slot);
            // As the session will resolve it (ADR-060). A microVM has its
            // own files, so there the guest says (ADR-075).
            if crate::exec::copy_in(req).is_none() {
                let argv0 = req.argv.first().map(String::as_str).unwrap_or("");
                let path = params.env.get("PATH").map(String::as_str);
                let may = |p: &Path| crate::tenants::check_program(&user_policy, p, &cwd);
                executable = Some(crate::exec::identity::executable(argv0, path, &cwd, &may, &ask)?);
            }
        }
        let effective = narrowed.as_ref().map(|(_, e)| e.clone());
        let exec_not_after = params.execution.as_ref().map(|r| r.not_after);
        // What its approvals are bound to (ADR-057), set before anything of
        // the session runs, so no approval is ever asked for unbound.
        let enduser = identity.as_ref().map(|i| i.subject.clone());
        let cap = effective.as_ref().and_then(|e| e.capability.as_ref());
        self.approvals.bind(
            id.as_str(),
            crate::approvals::Binding {
                principal: cap
                    .map(|c| c.principal.clone())
                    .or(enduser.clone())
                    .unwrap_or_else(|| format!("local:{}", user.name)),
                capability: cap.map(|c| c.id.clone()),
                policy_digest: match &effective {
                    Some(e) => e.digest(),
                    None => execspec::policy_digest(&crate::host_policy::policy_bytes(&self.dirs).unwrap_or_default()),
                },
                not_after: exec_not_after,
                governance_digest: crate::fleet::governance(self).ok().flatten().map(|g| g.digest),
                exec: params
                    .execution
                    .as_ref()
                    .map(|r| (r.workspace_id.clone(), r.workload_id.clone(), r.attempt_id.clone())),
            },
        );
        let bound_governance = self.approvals.binding(id.as_str()).and_then(|b| b.governance_digest);
        // Its lease (ADR-071), held before anything of it runs: a renewal is
        // never refused for an attempt that is running. Released if this fails.
        let lease = crate::lease::Held::of(self.clone(), params.execution.as_ref(), id.as_str());
        // Under a capability (ADR-057): it and its ancestors.
        let held = cap.map(|c| c.chain.iter().cloned().chain([c.id.clone()]).collect()).unwrap_or_default();
        let terms = terms.under(held);
        let started = match self.assemble_policy(id, &params, &cwd, &user.name, identity, narrowed) {
            // Approvals are bound to the governance the session enforces.
            Ok(a) if a.governance_digest != bound_governance => {
                Err("the managed governance changed while the session was starting; start it again".to_string().into())
            }
            // What was asked at admission, once more: an attempt may have
            // waited for the one it supersedes (ADR-068, ADR-076).
            Ok(_) if lease.as_ref().is_some_and(|l| l.lapsed()) => Err(crate::refusal::Refusal::new(
                execspec::FailureReason::LeaseExpired,
                "the scheduler's lease lapsed before the launch",
            )
            .into()),
            Ok(a) => {
                match params.execution.as_ref().map(|r| crate::exec::not_revoked(&self.dirs, r, crate::clock::now())) {
                    Some(Err(e)) => Err(e.into()),
                    _ => {
                        let who = a.identity.as_ref().map(|i| (i.issuer.clone(), i.subject.clone()));
                        let terms = terms.known_as(who, a.governance_digest.clone());
                        self.start_assembled(id, params, cwd, &home, &user.name, a, io, terms).await
                    }
                }
            }
            Err(e) => Err(e),
        };
        let mut running = started.inspect_err(|_| self.approvals.unregister(id.as_str()))?;
        running.effective = effective;
        running.executable = executable.or(running.executable);
        running.workload_slot = workload_slot;
        running.lease = lease;
        Ok(running)
    }

    /// Launch a session whose policy layers are already assembled.
    #[allow(clippy::too_many_arguments)]
    async fn start_assembled(
        self: &Arc<Self>,
        id: &SessionId,
        params: StartParams,
        cwd: PathBuf,
        home: &Path,
        username: &str,
        assembled: Assembled,
        io: crate::inbound::Handed,
        terms: crate::enforcer::Terms,
    ) -> Result<Running, StartFailure> {
        let Assembled {
            profile,
            user_policy,
            egress,
            shadow,
            grants,
            warnings,
            identity,
            labels_session,
            labels_attribution,
            restrictions_digest,
            repository_policy,
            governance_digest,
        } = assembled;
        // What applies beside the user's policy, on record also when it is
        // nothing: a restriction that was never delivered is seen (ADR-093).
        let [restrictions, repository, governance] = [restrictions_digest, repository_policy, governance_digest]
            .map(|d| d.unwrap_or_else(|| execspec::NO_RESTRICTIONS.into()));
        let layers =
            serde_json::json!({"restrictions": restrictions, "repository": repository, "governance": governance});

        // Session directories.
        let session_dir = self.dirs.sessions_dir().join(id.as_str());
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&session_dir)?;
        }
        let platform_tmp = platform_tmp();
        let session_tmp = scratch_base().join(format!("broker-{}", id.as_str()));
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&session_tmp)?;
        }
        let cleanup_dirs = |_: &str| {
            let _ = std::fs::remove_dir_all(&session_dir);
            let _ = std::fs::remove_dir_all(&session_tmp);
        };

        let result = self
            .launch(
                id,
                &params,
                &profile,
                &user_policy,
                egress,
                &cwd,
                home,
                username,
                &session_dir,
                &session_tmp,
                platform_tmp,
                io,
                grants,
                warnings,
                shadow,
                identity,
                (labels_session, labels_attribution),
                layers,
                terms,
            )
            .await;
        if result.is_err() {
            cleanup_dirs("refused");
        }
        result
    }
}
