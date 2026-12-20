//! `broker exec` (ADR-050): admit a `broker.exec/v1` request against this
//! host's policy and capabilities, narrow the policy to what the request
//! names, and turn the session's end into an [`ExecutionResult`].
//!
//! Admission only ever removes authority: the request selects egress
//! entries, MCP servers and credentials the user's policy already holds
//! (unknown names refuse it), writes are confined to the workspace, and the
//! policy must be the exact one the request was authorised against
//! (`policy_digest`). Sandbox, proxy and credentials are every session's (I8).

use crate::dirs::BrokerDirs;
use execspec::{
    Capabilities, EffectivePolicy, ExecutionRequest, ExecutionResult, Failure, FailureReason, Isolation, LayerReport,
    Layers, LimitSupport, NO_RESTRICTIONS, OutputDigest, State, VERSION,
};
use launcher::shim::{Rlimit, RlimitResource};
use policy::PolicyFile;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Why a request was not run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub reason: FailureReason,
    pub message: String,
}

impl Refusal {
    pub fn new(reason: FailureReason, message: impl Into<String>) -> Self {
        Refusal { reason, message: message.into() }
    }
}

/// An admitted request: the policy as read (for identity) and as narrowed
/// (what the session enforces), from the same bytes the digest names, and
/// the effective-policy identity it was admitted under (ADR-055).
#[derive(Debug)]
pub struct Admitted {
    pub full_policy: PolicyFile,
    pub narrowed: PolicyFile,
    pub effective: EffectivePolicy,
}

/// The repository layer as the identity names it: the approved content's
/// digest, or none (absent, or present but unapproved and so ignored).
pub fn repository_layer(st: &crate::repo_policy::Status) -> Option<String> {
    match st {
        crate::repo_policy::Status::Approved { sha256, .. } => {
            Some(if sha256.starts_with("sha256:") { sha256.clone() } else { format!("sha256:{sha256}") })
        }
        _ => None,
    }
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// The user policy's exact bytes (empty when there is none).
pub fn policy_bytes(dirs: &BrokerDirs) -> std::io::Result<Vec<u8>> {
    match std::fs::read(dirs.config_file()) {
        Ok(b) => Ok(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// What this host can run, as `broker capabilities` reports it.
pub fn capabilities(dirs: &BrokerDirs, backend: &dyn launcher::SandboxBackend) -> Capabilities {
    let report = backend.probe().ok();
    let layers = report
        .as_ref()
        .map(|r| {
            r.layers.iter().map(|l| LayerReport { name: l.name.clone(), ok: l.ok, required: l.required }).collect()
        })
        .unwrap_or_default();
    let usable = report.as_ref().is_some_and(|r| r.missing_required().is_empty());
    let isolation: Vec<execspec::Isolation> = if usable { tier_of(backend).into_iter().collect() } else { vec![] };
    let tiers: Vec<&str> = isolation.iter().map(|i| i.as_str()).collect();
    Capabilities {
        version: VERSION.into(),
        contract_versions: vec![VERSION.into()],
        broker_version: env!("CARGO_PKG_VERSION").into(),
        backend: backend.name().into(),
        isolation: isolation.clone(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        layers,
        limits: limit_support(),
        aggregate_limits: Some(launcher::cgroup::support().detail),
        policy_digest: policy_bytes(dirs).map(|b| execspec::policy_digest(&b)).unwrap_or_default(),
        restrictions_digest: crate::restrictions::load(dirs).ok().flatten().map(|o| o.digest),
        features: execspec::features::ALL.iter().map(|f| f.to_string()).collect(),
        accelerators: Some(crate::accelerators::report(&tiers)),
        governance_digest: crate::governance::load().ok().flatten().map(|g| g.digest),
    }
}

fn sha256_file(p: &Path) -> std::io::Result<(String, u64)> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let n = std::io::copy(&mut f, &mut h)?;
    Ok((hex::encode(h.finalize()), n))
}

/// A regular file at `rel` below `ws`, reached without a symbolic link.
fn regular_file_in(ws: &Path, rel: &str) -> Result<PathBuf, String> {
    let p = ws.join(rel);
    let real = p.canonicalize().map_err(|e| format!("{rel}: {e}"))?;
    if !real.starts_with(ws) || real != p {
        return Err(format!("{rel}: reached through a symbolic link"));
    }
    let m = std::fs::symlink_metadata(&real).map_err(|e| format!("{rel}: {e}"))?;
    if !m.file_type().is_file() {
        return Err(format!("{rel}: not a regular file"));
    }
    Ok(real)
}

/// Admit `req` to run in `cwd` (already canonical) at time `now`.
/// The host policy's bytes and parsed form (an absent file is version 1
/// with nothing granted).
pub fn host_policy(dirs: &BrokerDirs) -> Result<(Vec<u8>, PolicyFile), Refusal> {
    let bytes = policy_bytes(dirs).map_err(|e| Refusal::new(FailureReason::BrokerUnavailable, e.to_string()))?;
    let policy = if bytes.is_empty() {
        PolicyFile { version: 1, ..Default::default() }
    } else {
        let text =
            std::str::from_utf8(&bytes).map_err(|e| Refusal::new(FailureReason::BrokerUnavailable, e.to_string()))?;
        policy::config::parse_policy_str(text)
            .map_err(|e| Refusal::new(FailureReason::BrokerUnavailable, format!("broker.toml: {e:#}")))?
    };
    Ok((bytes, policy))
}

/// The contract tier a backend provides (ADR-062); `native` never.
pub fn tier_of(backend: &dyn launcher::SandboxBackend) -> Option<Isolation> {
    backend.tier().map(|t| match t {
        launcher::Tier::Broker => Isolation::Broker,
        launcher::Tier::Container => Isolation::Container,
        launcher::Tier::Microvm => Isolation::Microvm,
    })
}

/// Admission on a host whose backend is the broker tier (tests, `plan`).
pub fn admit(dirs: &BrokerDirs, req: &ExecutionRequest, cwd: &Path, now: i64) -> Result<Admitted, Refusal> {
    admit_on(dirs, req, cwd, now, Some(Isolation::Broker))
}

/// Admission on a host whose backend provides `tier`. The request runs in
/// exactly the tier it names or not at all: a stronger tier is a required
/// capability, so it is never satisfied by a weaker one, and a weaker one is
/// never upgraded either (the evidence would name a tier that did not run).
pub fn admit_on(
    dirs: &BrokerDirs,
    req: &ExecutionRequest,
    cwd: &Path,
    now: i64,
    tier: Option<Isolation>,
) -> Result<Admitted, Refusal> {
    execspec::validate(req, now).map_err(|e| Refusal::new(e.reason, e.message))?;
    // A revoked workload or attempt does not start again (ADR-061): a
    // stale lease retrying it is refused.
    let subject = crate::revocation::Subject {
        session_id: "",
        exec: Some((req.workspace_id.as_str(), req.workload_id.as_str(), req.attempt_id.as_str())),
    };
    if crate::revocation::is_revoked(dirs, &subject, now) {
        return Err(Refusal::new(FailureReason::Revoked, "this workload or attempt was revoked"));
    }
    // Managed governance (ADR-066), read once; the session checks it enforces the same.
    let governance = crate::governance::admit(req.isolation.as_str()).map_err(|(r, m)| Refusal::new(r, m))?;
    if tier != Some(req.isolation) {
        let host = tier.map_or("no", |t| t.as_str());
        return Err(Refusal::new(
            FailureReason::IsolationUnavailable,
            format!("this host runs {host} isolation only, not {}; no other tier stands in", req.isolation.as_str()),
        ));
    }
    if let Some(l) = limit_support().first_unsupported(&req.limits) {
        let reason = if l == "gpus" { FailureReason::GpuIsolationUnsupported } else { FailureReason::LimitUnsupported };
        return Err(Refusal::new(reason, format!("limit {l} cannot be enforced on this host")));
    }
    let (bytes, full_policy) = host_policy(dirs)?;
    let digest = execspec::policy_digest(&bytes);
    if digest != req.policy_digest {
        return Err(Refusal::new(
            FailureReason::PolicyMismatch,
            format!("the request was authorised against {}, this host's policy is {digest}", req.policy_digest),
        ));
    }
    // Within a delegated capability, when the request names one (ADR-057).
    let capability = match &req.capability {
        Some(id) => {
            let c = crate::delegation::lookup(dirs, id, now)
                .map_err(|m| Refusal::new(FailureReason::CapabilityInvalid, m))?;
            c.covers(req, now).map_err(|(reason, m)| Refusal::new(reason, m))?;
            Some(c)
        }
        None => None,
    };

    // The workspace: the working directory, an existing directory of this
    // user, and not inside another repository (whose root would become the
    // writable root).
    let ws = Path::new(&req.workspace)
        .canonicalize()
        .map_err(|e| Refusal::new(FailureReason::WorkspaceInvalid, format!("workspace: {e}")))?;
    if ws != cwd {
        return Err(Refusal::new(FailureReason::WorkspaceInvalid, "the workspace is not the session's directory"));
    }
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(&ws).map_err(|e| Refusal::new(FailureReason::WorkspaceInvalid, e.to_string()))?;
        if !m.is_dir() || m.uid() != nix::unistd::getuid().as_raw() || m.mode() & 0o022 != 0 {
            return Err(Refusal::new(
                FailureReason::WorkspaceInvalid,
                "the workspace must be a directory of this user, not writable by group or others",
            ));
        }
    }
    if let Some(a) = ws.ancestors().skip(1).find(|a| std::fs::symlink_metadata(a.join(".git")).is_ok()) {
        return Err(Refusal::new(
            FailureReason::WorkspaceInRepository,
            format!("the workspace is inside the repository {}", a.display()),
        ));
    }
    if let Some(k) = req.env.keys().find(|k| policy::config::env_name_is_secretish(k)) {
        return Err(Refusal::new(FailureReason::SecretEnvironment, format!("{k} looks like a secret (I1)")));
    }
    for a in &req.inputs {
        let p = regular_file_in(&ws, &a.path).map_err(|e| Refusal::new(FailureReason::InputMissing, e))?;
        let (sha, _) = sha256_file(&p).map_err(|e| Refusal::new(FailureReason::InputMissing, e.to_string()))?;
        if sha != a.sha256 {
            return Err(Refusal::new(FailureReason::InputMismatch, format!("{}: digest {sha}", a.path)));
        }
    }

    // Narrow: only the named entries and servers; credentials only by name.
    let mut narrowed = full_policy.clone();
    narrowed.egress = Vec::new();
    for id in &req.network {
        let e = full_policy.egress.iter().find(|e| e.id.as_deref() == Some(id.as_str())).ok_or_else(|| {
            Refusal::new(FailureReason::UnknownNetworkGrant, format!("no egress entry with id {id:?} in broker.toml"))
        })?;
        if let Some(c) = &e.credential {
            let name = c.id.clone().unwrap_or_else(|| id.clone());
            if !req.credentials.contains(&name) {
                return Err(Refusal::new(
                    FailureReason::CredentialNotReferenced,
                    format!("egress entry {id:?} uses credential {name:?}, which the request does not name"),
                ));
            }
        }
        narrowed.egress.push(e.clone());
    }
    // Data-policy decisions (ADR-058): the route must be complete and
    // accepted, and nothing obligated runs.
    let rules = execspec::data_policy::HostRules {
        required: full_policy.data_policy.required || governance.as_ref().is_some_and(|g| g.file.require.data_policy),
        authorities: full_policy.data_policy.authorities.clone(),
        formats: full_policy.data_policy.formats.clone(),
        destinations: narrowed.egress.iter().map(|e| e.host.clone()).collect(),
    };
    execspec::data_policy::admit(req, &rules).map_err(|(reason, m)| Refusal::new(reason, m))?;
    for c in &req.credentials {
        let used = narrowed
            .egress
            .iter()
            .any(|e| e.credential.as_ref().is_some_and(|cr| cr.id.as_deref().or(e.id.as_deref()) == Some(c.as_str())));
        if !used {
            return Err(Refusal::new(
                FailureReason::UnknownCredential,
                format!("credential {c:?} is not used by any selected egress entry"),
            ));
        }
    }
    narrowed.mcp.retain(|name, _| req.mcp_servers.contains(name));
    if let Some(m) = req.mcp_servers.iter().find(|m| !full_policy.mcp.contains_key(*m)) {
        return Err(Refusal::new(FailureReason::UnknownMcpServer, format!("no pinned MCP server {m:?}")));
    }
    // Writes: the workspace (the session's root) and its own TMPDIR only.
    narrowed.filesystem.write.clear();

    // The layers beyond broker.toml, read once here; the session checks it
    // enforces these same ones (ADR-055).
    let overlay = crate::restrictions::load(dirs)
        .map_err(|e| Refusal::new(FailureReason::LaunchRefused, format!("restriction overlay: {e}")))?;
    let task = match &req.restrictions {
        None => None,
        Some(v) => Some(
            crate::restrictions::task(v)
                .map_err(|e| Refusal::new(FailureReason::InvalidRequest, format!("task restrictions: {e}")))?,
        ),
    };
    // Isolation floors are persistent: never a tier below them (ADR-058).
    crate::restrictions::check_tier(overlay.iter().chain(task.iter()), req.isolation.as_str())
        .map_err(|e| Refusal::new(FailureReason::IsolationUnavailable, e))?;
    let task_digest = task.map(|o| o.digest);
    let restrictions = overlay.map(|o| o.digest);
    if let Some(want) = &req.restrictions_digest {
        let have = restrictions.as_deref().unwrap_or(NO_RESTRICTIONS);
        if want != have {
            return Err(Refusal::new(
                FailureReason::RestrictionsMismatch,
                format!("the request was planned against restrictions {want}, this host enforces {have}"),
            ));
        }
    }
    let repo = crate::repo_policy::status(dirs, &crate::session_util::repo_root(&ws))
        .map_err(|e| Refusal::new(FailureReason::LaunchRefused, format!("repository policy: {e:#}")))?;
    let repository = repository_layer(&repo);
    let layers = Layers {
        policy_digest: &digest,
        restrictions_digest: restrictions.as_deref(),
        repository_policy: repository.as_deref(),
        capability: capability.as_ref(),
        task_restrictions_digest: task_digest.as_deref(),
        governance_digest: governance.as_ref().map(|g| g.digest.as_str()),
    };
    let effective = EffectivePolicy::of(req, &layers, &limit_support());
    if let Some(want) = &req.effective_policy_digest {
        let have = effective.digest();
        if *want != have {
            return Err(Refusal::new(
                FailureReason::EffectivePolicyMismatch,
                format!("the request was planned against effective policy {want}, this host's is {have}"),
            ));
        }
    }
    Ok(Admitted { full_policy, narrowed, effective })
}

/// `broker exec --plan` (ADR-055): admit `req` as a launch would, in its
/// own workspace, and report the identity; nothing runs.
pub fn plan(dirs: &BrokerDirs, req: &ExecutionRequest, now: i64, tier: Option<Isolation>) -> execspec::ExecutionPlan {
    let admitted = Path::new(&req.workspace)
        .canonicalize()
        .map_err(|e| Refusal::new(FailureReason::WorkspaceInvalid, format!("workspace: {e}")))
        .and_then(|cwd| admit_on(dirs, req, &cwd, now, tier));
    let (ok, failure, effective) = match admitted {
        Ok(a) => (true, None, Some(a.effective)),
        Err(r) => (false, Some(Failure { reason: r.reason, message: r.message }), None),
    };
    execspec::ExecutionPlan {
        version: execspec::PLAN_VERSION.into(),
        workspace_id: req.workspace_id.clone(),
        workload_id: req.workload_id.clone(),
        attempt_id: req.attempt_id.clone(),
        admitted: ok,
        failure,
        effective_policy_digest: effective.as_ref().map(EffectivePolicy::digest),
        effective_policy: effective,
        planned_at: now,
    }
}

/// What this daemon enforces: the OS's per-process limits, plus the
/// aggregate ones its delegated cgroup verified at start (ADR-056).
pub fn limit_support() -> LimitSupport {
    let c = launcher::cgroup::support();
    LimitSupport::this_host().with_aggregate(c.memory, c.pids, c.cpu)
}

/// The session-wide limits for the launcher's cgroup (ADR-056).
pub fn aggregate(req: &ExecutionRequest) -> launcher::cgroup::Aggregate {
    let l = &req.limits;
    launcher::cgroup::Aggregate {
        memory_bytes: l.session_memory_bytes,
        processes: l.processes,
        cpu_millicores: l.cpu_millicores,
    }
}

/// The per-process limits for the shim.
pub fn rlimits(req: &ExecutionRequest) -> Vec<Rlimit> {
    let l = &req.limits;
    [
        (RlimitResource::Cpu, l.cpu_secs),
        (RlimitResource::FileSize, l.file_size_bytes),
        (RlimitResource::OpenFiles, l.open_files),
        (RlimitResource::AddressSpace, l.memory_bytes),
    ]
    .into_iter()
    .filter_map(|(resource, v)| v.map(|value| Rlimit { resource, value }))
    .collect()
}

/// When the session must end: the wall-clock limit or `not_after`,
/// whichever comes first, as unix seconds, with the state it ends in.
pub fn deadline(req: &ExecutionRequest, started: i64) -> (i64, State) {
    match req.limits.wall_secs.map(|w| started.saturating_add(w as i64)) {
        Some(w) if w < req.not_after => (w, State::TimedOut),
        _ => (req.not_after, State::Expired),
    }
}

/// How a `broker exec` session ended, once its loop is done (ADR-063): a
/// revocation on record when the result is written decides it, even when the
/// workload exited first or its exit won the loop's unbiased `select!`. A
/// revoked attempt is never reported `succeeded` (the Chronos lifecycle
/// model's L2). `revoked_now` is asked only when the loop saw no revocation.
pub fn settle(ended_by: Option<State>, revoked: bool, revoked_now: impl FnOnce() -> bool) -> (Option<State>, bool) {
    if !revoked && revoked_now() { (Some(State::Cancelled), true) } else { (ended_by, revoked) }
}

/// How the session ended, as the daemon saw it.
pub struct Ending {
    pub session_id: String,
    pub started_at: i64,
    pub code: Option<i32>,
    pub signal: Option<i32>,
    /// Set when the broker ended it (deadline, expiry, cancellation).
    pub ended_by: Option<State>,
    /// Its capability (or an ancestor) was revoked while it ran (ADR-057).
    pub revoked: bool,
    /// What its cgroup recorded, when it had aggregate limits (ADR-056).
    pub usage: Option<launcher::cgroup::Usage>,
}

/// The result: state from how it ended, and the declared outputs' digests
/// (a missing, linked or non-regular output fails a run that exited 0).
pub fn result(
    req: &ExecutionRequest,
    end: &Ending,
    effective: Option<&EffectivePolicy>,
    executable: Option<&execspec::evidence::Executable>,
) -> ExecutionResult {
    let failure = |reason, message: String| Some(Failure { reason, message });
    let (mut state, mut fail) = match end.ended_by {
        Some(State::Cancelled) if end.revoked => (
            State::Cancelled,
            failure(FailureReason::Revoked, "revoked: its capability, session, workload or attempt".into()),
        ),
        Some(State::Cancelled) => (State::Cancelled, failure(FailureReason::Cancelled, "cancelled".into())),
        Some(s @ (State::TimedOut | State::Expired)) => {
            (s, failure(FailureReason::Deadline, "the deadline passed".into()))
        }
        _ => match (end.code, end.signal) {
            (Some(0), _) => (State::Succeeded, None),
            (Some(c), _) => (State::Failed, failure(FailureReason::NonzeroExit, format!("exited {c}"))),
            (None, Some(s)) => (State::Failed, failure(FailureReason::Signalled, format!("killed by signal {s}"))),
            (None, None) => (State::Error, failure(FailureReason::BrokerUnavailable, "no exit status".into())),
        },
    };
    // The kernel killed the session at its memory limit (memory.oom.group).
    if state == State::Failed && end.usage.as_ref().is_some_and(|u| u.oom_kills > 0) {
        fail = failure(FailureReason::MemoryLimit, "the session reached session_memory_bytes".into());
    }
    let mut outputs = Vec::new();
    if state == State::Succeeded {
        let ws = Path::new(&req.workspace).canonicalize().unwrap_or_else(|_| PathBuf::from(&req.workspace));
        for o in &req.outputs {
            match regular_file_in(&ws, &o.path).and_then(|p| sha256_file(&p).map_err(|e| e.to_string())) {
                Ok((sha256, size)) => outputs.push(OutputDigest { path: o.path.clone(), sha256, size }),
                Err(e) => {
                    state = State::Failed;
                    fail = failure(FailureReason::OutputInvalid, e);
                    outputs.clear();
                    break;
                }
            }
        }
    }
    let mut res = ExecutionResult {
        version: VERSION.into(),
        workspace_id: req.workspace_id.clone(),
        workload_id: req.workload_id.clone(),
        attempt_id: req.attempt_id.clone(),
        session_id: Some(end.session_id.clone()),
        state,
        failure: fail,
        exit_code: end.code,
        signal: end.signal,
        outputs,
        started_at: end.started_at,
        ended_at: now(),
        effective_policy_digest: effective.map(EffectivePolicy::digest),
        effective_policy: effective.cloned(),
        usage: end.usage.as_ref().map(|u| execspec::ResourceUsage {
            memory_peak_bytes: u.memory_peak_bytes,
            oom_kills: u.oom_kills,
            pids_max_hits: u.pids_max_hits,
            cpu_usec: u.cpu_usec,
            cpu_throttled_periods: u.cpu_throttled_periods,
        }),
        executable: executable.cloned(),
        evidence_digest: None,
    };
    // Bound to what ran (ADR-060); on the stop row too.
    res.evidence_digest = Some(execspec::evidence::digest(req, &res));
    res
}

pub mod identity;

#[cfg(test)]
mod tests;
