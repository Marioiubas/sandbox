//! `broker exec --request <file>` and `broker capabilities` (ADR-050): run
//! one `broker.exec/v1` request for a scheduler, and report what this host
//! can run.
//!
//! The workload's stdin, stdout and stderr are this process's (the
//! scheduler captures them); the result is written as JSON to `--result`
//! (or stderr). brokerd admits the request, runs it and builds the result;
//! this command only carries it. SIGINT/SIGTERM cancel the workload (SIGTERM
//! to it, then every process of the session after the grace period); if
//! this process is killed, brokerd ends the session as for any lost client.

use super::{EXIT_BROKER, ctl};
use brokerd::proto::{self, Incoming, Request, StartParams};
use execspec::{ExecutionRequest, ExecutionResult, FailureReason, RequestIds, State};
use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Exit codes: the workload's on success or failure, else these.
pub const EXIT_REFUSED: i32 = EXIT_BROKER;
pub const EXIT_DEADLINE: i32 = 124;
pub const EXIT_CANCELLED: i32 = 130;

fn exit_code(r: &ExecutionResult) -> i32 {
    match r.state {
        State::Succeeded => 0,
        State::Failed => r.exit_code.filter(|c| *c != 0).or(r.signal.map(|s| 128 + s)).unwrap_or(1),
        State::TimedOut | State::Expired => EXIT_DEADLINE,
        State::Cancelled => EXIT_CANCELLED,
        State::Refused | State::Error => EXIT_REFUSED,
    }
}

/// Write the result: to `path` atomically (mode 0600), else to stderr.
fn emit<T: serde::Serialize>(r: &T, path: Option<&Path>) -> anyhow::Result<()> {
    let mut json = serde_json::to_vec(r)?;
    json.push(b'\n');
    match path {
        Some(p) => {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let tmp = p.with_extension(format!("tmp.{}", std::process::id()));
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
            f.write_all(&json)?;
            f.sync_all()?;
            std::fs::rename(&tmp, p)?;
        }
        None => eprint!("{}", String::from_utf8_lossy(&json)),
    }
    Ok(())
}

/// The ids of a request that may not have parsed (for the refusal).
fn ids_of(bytes: &[u8]) -> RequestIds {
    let v: serde_json::Value = serde_json::from_slice(bytes).unwrap_or_default();
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").chars().take(128).collect();
    RequestIds { workspace_id: s("workspace_id"), workload_id: s("workload_id"), attempt_id: s("attempt_id") }
}

pub fn exec(request: PathBuf, result: Option<PathBuf>, receipt: Option<PathBuf>, inbound: Option<RawFd>) -> i32 {
    let now = brokerd::clock::now();
    // First of all: what this process opens or starts must not get near it.
    let inbound = match inbound.map(brokerd::inbound::inherited).transpose() {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("broker: --inbound-fd: {e}");
            return EXIT_REFUSED;
        }
    };
    let bytes = match std::fs::read(&request) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("broker: cannot read {}: {e}", request.display());
            return EXIT_REFUSED;
        }
    };
    let ids = ids_of(&bytes);
    let refused = |reason, msg: String| {
        let r = ExecutionResult::refused(&ids, reason, msg, now);
        (r, EXIT_REFUSED)
    };
    let mut challenge = None;
    let (res, code) = match ExecutionRequest::parse(&bytes).and_then(|r| execspec::validate(&r, now).map(|()| r)) {
        Err(e) => refused(e.reason, e.message),
        Ok(req) => {
            challenge = req.challenge.clone();
            settle(run(req, inbound), &ids, now)
        }
    };
    if let Err(e) = emit(&res, result.as_deref()) {
        eprintln!("broker: cannot write the result: {e:#}");
        return EXIT_REFUSED;
    }
    // ADR-064: only a result with a session has a row to anchor to.
    if let Some(path) = receipt {
        if res.session_id.is_none() {
            eprintln!("broker: no receipt: nothing ran");
        } else if let Err(e) = ctl::dirs()
            .and_then(|d| super::receipt::issue(&res, challenge.as_deref(), &d.audit_db()))
            .and_then(|r| emit(&r, Some(&path)))
        {
            eprintln!("broker: cannot write the receipt: {e:#}");
            return EXIT_REFUSED;
        }
    }
    code
}

fn run(req: ExecutionRequest, inbound: Option<OwnedFd>) -> anyhow::Result<ExecutionResult> {
    let ids = RequestIds::from(&req);
    let dirs = ctl::dirs()?;
    // The request's environment, plus this process's PATH to find the
    // command (never anything that looks like a secret).
    let mut env: BTreeMap<String, String> = req.env.clone();
    if let Ok(p) = std::env::var("PATH") {
        env.entry("PATH".into()).or_insert(p);
    }
    let params = StartParams {
        argv: req.argv.clone(),
        cwd: req.workspace.clone(),
        profile: None,
        env,
        mode: None,
        identity_token: None,
        execution: Some(req),
    };
    // Catch SIGINT/SIGTERM before anything can start: a scheduler may cancel
    // as soon as the workload is visible, and the default action would kill
    // this process before it writes the result. A signal that arrives early
    // is queued and handled once brokerd has answered.
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let (mut s_int, mut s_term) = {
        use tokio::signal::unix::{SignalKind, signal};
        let _g = rt.enter();
        (signal(SignalKind::interrupt())?, signal(SignalKind::terminate())?)
    };
    let sock = ctl::connect_or_start(&dirs)?;
    let line = proto::to_line(&Request::new(Some(1), "session.start", serde_json::to_value(&params)?));
    let fds: Vec<RawFd> = [0, 1, 2].into_iter().chain(inbound.as_ref().map(|i| i.as_raw_fd())).collect();
    proto::send_with_fds(&sock, &line, &fds)?;
    // The sandbox's from here on.
    drop(inbound);
    sock.set_nonblocking(true)?;
    rt.block_on(async move {
        let stream = tokio::net::UnixStream::from_std(sock)?;
        let (rd, mut wr) = stream.into_split();
        let mut lines = BufReader::new(rd).lines();
        let first = lines.next_line().await?.ok_or_else(|| anyhow::anyhow!("brokerd closed the connection"))?;
        let resp: Incoming = serde_json::from_str(&first)?;
        if let Some(err) = resp.error {
            let reason = err
                .data
                .as_ref()
                .and_then(|d| d.get("exec_reason"))
                .and_then(|r| serde_json::from_value::<FailureReason>(r.clone()).ok())
                .unwrap_or(FailureReason::LaunchRefused);
            return Ok(ExecutionResult::refused(&ids, reason, err.message, brokerd::clock::now()));
        }
        let session_id: Option<String> =
            resp.result.as_ref().and_then(|r| r.get("session_id")).and_then(|v| v.as_str()).map(str::to_string);
        let mut cancelled = false;
        let mut result: Option<ExecutionResult> = None;
        loop {
            let signalled = tokio::select! {
                // A connection that broke is lost like one that was closed.
                line = lines.next_line() => match line.unwrap_or(None) {
                    Some(l) => {
                        let msg: Incoming = serde_json::from_str(&l)?;
                        match msg.method.as_deref() {
                            Some("execution.result") => {
                                result = Some(serde_json::from_value(msg.params.unwrap_or_default())?);
                            }
                            Some("session.exited") => {
                                return result.ok_or_else(|| anyhow::anyhow!("brokerd sent no execution result"));
                            }
                            _ => {}
                        }
                        false
                    }
                    // Stop what is left of the session before reporting
                    // (ADR-063), and say only what the sweep found.
                    None => anyhow::bail!("{}", brokerd::leftovers::lost_connection(&dirs, session_id.as_deref())),
                },
                _ = s_int.recv(), if !cancelled => true,
                _ = s_term.recv(), if !cancelled => true,
            };
            if signalled {
                // Once: brokerd ends the session after the grace period.
                cancelled = true;
                let req = Request::new(None, "session.stop", serde_json::json!({}));
                // If brokerd is gone, or the attempt has just ended, this
                // fails: what it said before that is still there to read.
                let _ = wr.write_all(&proto::to_line(&req)).await;
            }
        }
    })
}

/// `broker exec --plan`: admission only (ADR-055). brokerd checks the
/// request exactly as for a launch and reports the effective-policy
/// identity it would run under; nothing starts. Exit 0 when admitted, else
/// the refusal code. The plan goes to `--result`, else stdout.
pub fn plan(request: PathBuf, result: Option<PathBuf>) -> i32 {
    let now = brokerd::clock::now();
    let bytes = match std::fs::read(&request) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("broker: cannot read {}: {e}", request.display());
            return EXIT_REFUSED;
        }
    };
    let ids = ids_of(&bytes);
    let mut plan = execspec::ExecutionPlan {
        version: execspec::PLAN_VERSION.into(),
        workspace_id: ids.workspace_id.clone(),
        workload_id: ids.workload_id.clone(),
        attempt_id: ids.attempt_id.clone(),
        admitted: false,
        failure: None,
        effective_policy: None,
        effective_policy_digest: None,
        planned_at: now,
    };
    let fail = |reason, message| Some(execspec::Failure { reason, message });
    match ExecutionRequest::parse(&bytes).and_then(|r| execspec::validate(&r, now).map(|()| r)) {
        Err(e) => plan.failure = fail(e.reason, e.message),
        Ok(req) => {
            let ask = || -> anyhow::Result<execspec::ExecutionPlan> {
                let dirs = ctl::dirs()?;
                ctl::connect_or_start(&dirs)?;
                let resp = ctl::call(&dirs, "exec.plan", serde_json::json!({ "request": req }))?;
                if let Some(e) = resp.error {
                    anyhow::bail!("{}", e.message);
                }
                Ok(serde_json::from_value(resp.result.unwrap_or_default())?)
            };
            match ask() {
                Ok(p) => plan = p,
                Err(e) => plan.failure = fail(FailureReason::BrokerUnavailable, format!("{e:#}")),
            }
        }
    }
    let out = match &result {
        Some(p) => emit(&plan, Some(p)),
        None => serde_json::to_string(&plan).map(|j| println!("{j}")).map_err(Into::into),
    };
    if let Err(e) = out {
        eprintln!("broker: cannot write the plan: {e:#}");
        return EXIT_REFUSED;
    }
    if plan.admitted { 0 } else { EXIT_REFUSED }
}

/// `broker capabilities [--json]`.
pub fn capabilities(json: bool) -> i32 {
    let run = || -> anyhow::Result<execspec::Capabilities> {
        let dirs = ctl::dirs()?;
        ctl::connect_or_start(&dirs)?;
        let resp = ctl::call(&dirs, "daemon.capabilities", serde_json::json!({}))?;
        if let Some(e) = resp.error {
            anyhow::bail!("{}", e.message);
        }
        Ok(serde_json::from_value(resp.result.unwrap_or_default())?)
    };
    match run() {
        Ok(c) if json => {
            println!("{}", serde_json::to_string(&c).unwrap_or_default());
            0
        }
        Ok(c) => {
            let tiers: Vec<_> = c.isolation.iter().map(|i| i.as_str()).collect();
            println!("contract     {}", c.contract_versions.join(", "));
            println!("backend      {} ({}/{})", c.backend, c.os, c.arch);
            println!(
                "isolation    {}",
                if tiers.is_empty() { "none (a required layer is missing)".into() } else { tiers.join(", ") }
            );
            println!("policy       {}", c.policy_digest);
            println!("limits       {}", serde_json::to_string(&c.limits).unwrap_or_default());
            if let Some(d) = &c.aggregate_limits {
                println!("aggregate    {d}");
            }
            match &c.accelerators {
                Some(a) => println!(
                    "accelerators {} on the host; exposed to sessions: none; requests with gpus are refused",
                    a.inventory.len()
                ),
                None => println!("accelerators exposed to sessions: none; requests with gpus are refused"),
            }
            0
        }
        Err(e) => {
            eprintln!("broker: {e:#}");
            EXIT_BROKER
        }
    }
}

/// The result and exit code for a request that reached the daemon.
fn settle(run: anyhow::Result<ExecutionResult>, ids: &RequestIds, now: i64) -> (ExecutionResult, i32) {
    match run {
        Ok(r) => {
            let c = exit_code(&r);
            (r, c)
        }
        Err(e) => {
            let mut r = ExecutionResult::refused(ids, FailureReason::BrokerUnavailable, format!("{e:#}"), now);
            r.state = State::Error;
            (r, EXIT_REFUSED)
        }
    }
}
