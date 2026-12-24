//! The `ctl.sock` server: accept, check the peer's UID, dispatch.

use crate::proto::{self, Request, StartParams, codes};
use crate::session::Daemon;
use crate::session_util::exited_from;
use serde_json::{Value, json};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Interest};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;

pub struct Server {
    pub daemon: Arc<Daemon>,
    pub idle_exit: Duration,
    shutdown: Notify,
    open_conns: AtomicUsize,
}

impl Server {
    pub fn new(daemon: Arc<Daemon>, idle_exit: Duration) -> Arc<Self> {
        Arc::new(Server { daemon, idle_exit, shutdown: Notify::new(), open_conns: AtomicUsize::new(0) })
    }

    pub fn bind(&self) -> anyhow::Result<UnixListener> {
        use std::os::unix::fs::PermissionsExt;
        let sock = self.daemon.dirs.ctl_sock();
        if sock.as_os_str().len() > 100 {
            anyhow::bail!("control socket path too long for a Unix socket: {}", sock.display());
        }
        if sock.exists() {
            if std::os::unix::net::UnixStream::connect(&sock).is_ok() {
                anyhow::bail!("another brokerd is already listening on {}", sock.display());
            }
            std::fs::remove_file(&sock)?;
        }
        let l = UnixListener::bind(&sock)?;
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))?;
        std::fs::write(self.daemon.dirs.run_dir.join("brokerd.pid"), std::process::id().to_string())?;
        // What the audit record says was revoked is in force before anything
        // is admitted, or this daemon does not serve (ADR-076).
        let (rec, now) = (&self.daemon.recorder, crate::exec::now());
        let restored = crate::revocation::recover(&self.daemon.dirs, rec, now)
            .and_then(|n| Ok(n + crate::delegation::recover(&self.daemon.dirs, rec, now)?))
            .map_err(|e| anyhow::anyhow!("the revocations on the audit record cannot be put in force: {e}"))?;
        if restored > 0 {
            eprintln!("brokerd: put {restored} revocation(s) from the audit record back in force");
        }
        // This daemon owns the socket now, so no other one supervises any
        // session left in the directory: stop what earlier ones left (ADR-063).
        let swept = crate::leftovers::sweep_all(&self.daemon.dirs);
        if swept.sessions > 0 {
            eprintln!(
                "brokerd: stopped {} process(es) left of {} session(s) of an earlier brokerd",
                swept.processes, swept.sessions
            );
        }
        if swept.placeholders > 0 {
            eprintln!("brokerd: removed {} placeholder(s) an earlier brokerd left in workspaces", swept.placeholders);
        }
        if swept.placeholders_kept > 0 {
            eprintln!(
                "brokerd: left {} placeholder(s) of an earlier brokerd in place: still mounted on, or mounts unreadable; \
                 retried at the next start",
                swept.placeholders_kept
            );
        }
        Ok(l)
    }

    pub async fn run(self: Arc<Self>, listener: UnixListener) -> anyhow::Result<()> {
        let my_uid = nix::unistd::getuid().as_raw();
        let mut last_busy = Instant::now();
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        let mut last_retry = Instant::now();
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        loop {
            tokio::select! {
                acc = listener.accept() => {
                    let Ok((stream, _)) = acc else { continue };
                    match stream.peer_cred() {
                        Ok(c) if c.uid() == my_uid => {}
                        other => {
                            eprintln!("brokerd: rejected ctl connection from peer {other:?}");
                            continue;
                        }
                    }
                    let me = self.clone();
                    me.open_conns.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        if let Err(e) = me.clone().handle(stream).await {
                            eprintln!("brokerd: ctl connection error: {e:#}");
                        }
                        me.open_conns.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                _ = tick.tick() => {
                    // Placeholders an earlier daemon left that recovery kept
                    // (ADR-070): tried again every 2 s, off the runtime.
                    if last_retry.elapsed() >= Duration::from_secs(2) {
                        last_retry = Instant::now();
                        tokio::task::spawn_blocking(launcher::placeholders::retry_kept);
                    }
                    // A held login keeps the daemon (and so the login) alive.
                    if self.daemon.busy_sessions() > 0
                        || self.open_conns.load(Ordering::SeqCst) > 0
                        || self.daemon.logins.held()
                    {
                        last_busy = Instant::now();
                    } else if last_busy.elapsed() >= self.idle_exit {
                        break;
                    }
                }
                _ = self.shutdown.notified() => break,
                _ = term.recv() => break,
            }
        }
        let _ = std::fs::remove_file(self.daemon.dirs.ctl_sock());
        let _ = std::fs::remove_file(self.daemon.dirs.run_dir.join("brokerd.pid"));
        // Sessions end with the daemon, on the record: never a sandbox left
        // running without its proxy and without `session.stop`.
        self.end_sessions(Duration::from_secs(10)).await;
        let _ = tokio::task::spawn_blocking(launcher::placeholders::retry_kept).await;
        Ok(())
    }

    /// Kill every running session (again as starting ones register) until
    /// none is left or `grace` has passed; each session's task writes its
    /// `session.stop` as it tears down.
    async fn end_sessions(&self, grace: Duration) {
        let deadline = Instant::now() + grace;
        while self.daemon.busy_sessions() > 0 && Instant::now() < deadline {
            self.daemon.kill_all_sessions();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn handle(self: Arc<Self>, stream: UnixStream) -> anyhow::Result<()> {
        let (line, fds, rest) = read_first(&stream).await?;
        let req: Request = match serde_json::from_slice(&line) {
            Ok(r) => r,
            Err(e) => {
                let resp = proto::err(Value::Null, codes::PARSE_ERROR, format!("bad request: {e}"), None);
                let mut s = stream;
                s.write_all(&proto::to_line(&resp)).await?;
                return Ok(());
            }
        };
        let id = req.id.clone().unwrap_or(Value::Null);
        if req.method == "session.start" {
            return self.session(stream, id, req.params, fds, rest).await;
        }
        drop(fds);
        let resp = self.one_shot(id, &req).await;
        let mut s = stream;
        s.write_all(&proto::to_line(&resp)).await?;
        Ok(())
    }

    async fn one_shot(&self, id: Value, req: &Request) -> proto::Response {
        let d = &self.daemon;
        match req.method.as_str() {
            "daemon.status" => proto::ok(
                id,
                json!({"pid": std::process::id(), "version": env!("CARGO_PKG_VERSION"), "sessions": d.active_sessions(),
                       "backend": d.backend.name(), "audit_db": d.dirs.audit_db()}),
            ),
            "daemon.shutdown" => {
                if d.busy_sessions() > 0 {
                    proto::err(id, codes::BUSY, "sessions are running", None)
                } else {
                    self.shutdown.notify_one();
                    proto::ok(id, json!({"stopping": true}))
                }
            }
            "daemon.capabilities" => proto::ok(id, crate::exec::capabilities(&d.dirs, d.backend.as_ref())),
            "exec.plan" => match req.params.get("request").cloned().map(serde_json::from_value) {
                Some(Ok(r)) => proto::ok(
                    id,
                    crate::exec::plan(&d.dirs, &r, crate::exec::now(), crate::exec::tier_of(d.backend.as_ref())),
                ),
                _ => proto::err(id, codes::INVALID_PARAMS, "exec.plan needs a broker.exec/v1 request", None),
            },
            "doctor" => match d.backend.probe() {
                Ok(r) => proto::ok(id, r),
                Err(e) => proto::err(id, codes::LAUNCH_REFUSED, format!("{e:#}"), None),
            },
            "audit.verify" => match d.recorder.verify() {
                Ok(n) => proto::ok(id, json!({"ok": true, "events": n})),
                Err(e) => proto::ok(id, json!({"ok": false, "error": e.to_string()})),
            },
            "decision.explain" => {
                let rid = req.params.get("request_id").and_then(Value::as_str).unwrap_or_default().to_string();
                match audit::RequestId::try_from(rid) {
                    Ok(r) => match d.recorder.by_request(&r) {
                        Ok(evs) if !evs.is_empty() => proto::ok(
                            id,
                            evs.into_iter()
                                .map(|e| json!({"seq": e.seq, "hash": e.hash.to_hex(), "event": e.event}))
                                .collect::<Vec<_>>(),
                        ),
                        Ok(_) => proto::err(id, codes::NOT_FOUND, "no decision with that request id", None),
                        Err(e) => proto::err(id, codes::NOT_FOUND, format!("{e:#}"), None),
                    },
                    Err(e) => proto::err(id, codes::INVALID_PARAMS, e, None),
                }
            }
            "audit.query" => match crate::audit_query::parse(&req.params) {
                Ok(q) => match d.recorder.query_filtered(&q) {
                    Ok(rows) => proto::ok(
                        id,
                        rows.into_iter()
                            .map(|e| json!({"seq": e.seq, "hash": e.hash.to_hex(), "event": e.event}))
                            .collect::<Vec<_>>(),
                    ),
                    Err(e) => proto::err(id, codes::NOT_FOUND, format!("{e:#}"), None),
                },
                Err(e) => proto::err(id, codes::INVALID_PARAMS, e, None),
            },
            "login.start" => match crate::login::start(d).await {
                Ok(v) => proto::ok(id, v),
                Err(e) => proto::err(id, codes::INVALID_PARAMS, e, None),
            },
            "login.wait" => {
                let lid = req.params.get("login_id").and_then(Value::as_str).unwrap_or_default();
                match crate::login::wait(d, lid).await {
                    Ok(v) => proto::ok(id, v),
                    Err(e) => proto::err(id, codes::INVALID_PARAMS, e, None),
                }
            }
            "login.status" => proto::ok(id, crate::login::status(d)),
            "approval.list"
            | "approval.deny"
            | "approval.grant"
            | "exec.renew"
            | "session.revoke"
            | "capability.issue"
            | "capability.delegate"
            | "capability.revoke"
            | "capability.list" => operator::rpc(d, id, req.method.as_str(), &req.params),
            "login.logout" => proto::ok(id, json!({ "signed_out": crate::login::logout(d) })),
            other => proto::err(id, codes::METHOD_NOT_FOUND, format!("unknown method {other}"), None),
        }
    }

    async fn session(
        self: Arc<Self>,
        stream: UnixStream,
        id: Value,
        params: Value,
        fds: Vec<OwnedFd>,
        rest: Vec<u8>,
    ) -> anyhow::Result<()> {
        let (rd, mut wr) = stream.into_split();
        let params: StartParams = match serde_json::from_value(params) {
            Ok(p) => p,
            Err(e) => {
                // A refused start is on record however it was refused (I9).
                let message = format!("invalid session.start parameters: {e}");
                self.daemon.refuse(&audit::SessionId::new(), "", &message.as_str().into(), None);
                wr.write_all(&proto::to_line(&proto::err(id, codes::INVALID_PARAMS, e.to_string(), None))).await?;
                return Ok(());
            }
        };
        let exec_req = params.execution.clone();
        // Before admission looks: what is revoked from here on ends it.
        let watch = crate::revocation::watch(&self.daemon.dirs);
        let mut running = match self.daemon.start(params, fds).await {
            Ok(r) => r,
            Err(f) => {
                let resp = proto::err(
                    id,
                    codes::LAUNCH_REFUSED,
                    f.message,
                    Some(json!({"reason": "launch_refused", "layers": f.layers, "exec_reason": f.exec_reason})),
                );
                wr.write_all(&proto::to_line(&resp)).await?;
                return Ok(());
            }
        };
        wr.write_all(&proto::to_line(&proto::ok(id, &running.result))).await?;

        let mut child = running.take_child().expect("child present after start");
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        tokio::task::spawn_blocking(move || {
            let st = child.wait();
            let _ = tx.send(exited_from(st));
        });
        let mut input = BufReader::new(tokio::io::AsyncReadExt::chain(std::io::Cursor::new(rest), rd));
        let mut partial = Vec::new();
        let mut client_gone = false;
        // `broker exec` (ADR-050): ended by the broker at its deadline, or
        // after the grace period that follows a cancellation.
        let started_at = crate::exec::now();
        let (deadline, deadline_state) = match &exec_req {
            Some(r) => {
                let (at, state) = crate::exec::deadline(r, started_at);
                (Some(at), Some(state))
            }
            None => (None, None),
        };
        let until = |at: i64| {
            tokio::time::Instant::now() + Duration::from_secs(at.saturating_sub(crate::exec::now()).max(0) as u64)
        };
        let deadline_sleep = tokio::time::sleep_until(until(deadline.unwrap_or(i64::MAX / 2)));
        tokio::pin!(deadline_sleep);
        let mut cancel_at: Option<tokio::time::Instant> = None;
        let mut ended_by: Option<execspec::State> = None;
        // Under a capability (ADR-057): it and its ancestors, checked on
        // every revocation; a revoked one ends the session at once.
        let held: Vec<String> = running
            .effective
            .as_ref()
            .and_then(|e| e.capability.as_ref())
            .map(|c| c.chain.iter().cloned().chain([c.id.clone()]).collect())
            .unwrap_or_default();
        let id = running.id.to_string();
        let subject = crate::revocation::Subject {
            session_id: &id,
            exec: exec_req.as_ref().map(|r| (r.workspace_id.as_str(), r.workload_id.as_str(), r.attempt_id.as_str())),
        };
        // Its capability (ADR-057), or the session, workload or attempt by
        // scope (ADR-061), or a newer attempt took the fence (ADR-068).
        let superseded_now = || {
            exec_req.as_ref().is_some_and(|r| {
                crate::fence::superseded(
                    &self.daemon.dirs,
                    &r.workspace_id,
                    &r.workload_id,
                    r.fence,
                    crate::exec::now(),
                )
            })
        };
        let revoked_now = || {
            watch.saw(&subject, &held)
                || (!held.is_empty() && crate::delegation::any_revoked(&self.daemon.dirs, &held))
                || crate::revocation::is_revoked(&self.daemon.dirs, &subject, crate::exec::now())
                || superseded_now()
        };
        // A fenced attempt's lease (ADR-071), checked on the wall clock.
        let lease = running.lease.take();
        let mut lease_tick = tokio::time::interval(Duration::from_millis(250));
        let mut revocations = self.daemon.revocations.subscribe();
        // Check once at the start too: a revocation recorded between
        // admission and this subscription is not missed.
        revocations.mark_changed();
        let (mut revoked, mut stopped, mut lapsed) = (false, false, false);
        let exited = loop {
            let grace = tokio::time::sleep_until(
                cancel_at.unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(1 << 30)),
            );
            tokio::select! {
                ex = &mut rx => break ex.unwrap_or_default(),
                _ = &mut deadline_sleep, if deadline.is_some() && ended_by.is_none() => {
                    ended_by = deadline_state;
                    running.kill_all();
                }
                _ = lease_tick.tick(), if lease.is_some() && ended_by.is_none() => {
                    if lease.as_ref().is_some_and(|l| l.lapsed()) {
                        (ended_by, lapsed) = (Some(execspec::State::Expired), true);
                        running.kill_all();
                    }
                }
                _ = revocations.changed(), if !revoked => {
                    if revoked_now() {
                        revoked = true;
                        ended_by = Some(execspec::State::Cancelled);
                        running.kill_all();
                    } else if ended_by.is_none() && watch.stopped(&subject) {
                        (ended_by, stopped) = (Some(execspec::State::Cancelled), true);
                        running.kill_all();
                    }
                }
                _ = grace, if cancel_at.is_some() => {
                    cancel_at = None;
                    running.kill_all();
                }
                line = next_message(&mut input, &mut partial), if !client_gone => match line {
                    Some(l) => {
                        if let Ok(r) = serde_json::from_slice::<Request>(&l) {
                            match r.method.as_str() {
                                "session.signal" => {
                                    if let Some(sig) = r.params.get("signal").and_then(Value::as_str) {
                                        running.signal(sig);
                                    }
                                }
                                "session.stop" => {
                                    running.signal("TERM");
                                    if let Some(r) = &exec_req && ended_by.is_none() {
                                        ended_by = Some(execspec::State::Cancelled);
                                        cancel_at = Some(tokio::time::Instant::now()
                                            + Duration::from_secs(r.cancellation.grace_secs.into()));
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    None => {
                        // The CLI went away (or broke the protocol): the
                        // session goes with it.
                        client_gone = true;
                        running.kill_all();
                    }
                },
            }
        };
        // A revocation on record before the result is decides it, even when
        // the workload exited first or its exit won the race above (`select!`
        // is unbiased): the attempt is reported revoked, never `succeeded`
        // (ADR-063, ADR-076; the Chronos lifecycle model's L2). `session.stop`
        // is on record before the client hears of it.
        let mut out = Vec::new();
        if let Some(r) = &exec_req {
            let mut end = crate::exec::Ending { session_id: id.clone(), started_at, ..Default::default() };
            (end.ended_by, end.revoked, end.stopped, end.lease_lapsed) = (ended_by, revoked, stopped, lapsed);
            let looks = crate::exec::Looks {
                revoked: &revoked_now,
                superseded: &superseded_now,
                stopped: &|| watch.stopped(&subject),
                lapsed: &|| lease.as_ref().is_some_and(|l| l.lapsed()),
            };
            crate::exec::conclude(r, end, &looks, running, &self.daemon, &exited, |res| {
                out = proto::to_line(&proto::notification("execution.result", res));
                // Into the socket now, unless it is full; the rest follows.
                let sent = if client_gone { 0 } else { wr.try_write(&out).unwrap_or(0) };
                out.drain(..sent);
            });
        } else {
            running.teardown(&self.daemon, &exited);
        }
        if !client_gone {
            out.extend(proto::to_line(&proto::notification("session.exited", &exited)));
            let _ = wr.write_all(&out).await;
        }
        Ok(())
    }
}

/// Most bytes in one control message after `session.start` (signals and
/// `session.stop` are tiny); the first is bounded by `read_first`.
const MAX_MESSAGE: u64 = 64 * 1024;

/// The next newline-terminated message from the session's client, or `None`
/// at end of input, on an error, or past [`MAX_MESSAGE`]. Cancel-safe: a
/// message read in part stays in `partial` for the next call.
async fn next_message<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R, partial: &mut Vec<u8>) -> Option<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    loop {
        let budget = (MAX_MESSAGE + 1).saturating_sub(partial.len() as u64);
        let n = (&mut *r).take(budget).read_until(b'\n', partial).await.ok()?;
        if partial.last() == Some(&b'\n') {
            return Some(std::mem::take(partial));
        }
        if n == 0 || partial.len() as u64 > MAX_MESSAGE {
            return None;
        }
    }
}

/// Read the first request line, collecting any `SCM_RIGHTS` descriptors.
async fn read_first(stream: &UnixStream) -> anyhow::Result<(Vec<u8>, Vec<OwnedFd>, Vec<u8>)> {
    let mut data = Vec::new();
    let mut fds = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(nl) = data.iter().position(|b| *b == b'\n') {
            let rest = data.split_off(nl + 1);
            data.pop();
            return Ok((data, fds, rest));
        }
        if data.len() > proto::MAX_LINE {
            anyhow::bail!("request line too long");
        }
        tokio::time::timeout_at(deadline, stream.readable()).await??;
        let mut buf = vec![0u8; 64 * 1024];
        match stream.try_io(Interest::READABLE, || proto::recv_with_fds(stream.as_raw_fd(), &mut buf)) {
            Ok((0, _)) => anyhow::bail!("client closed before sending a request"),
            Ok((n, mut f)) => {
                data.extend_from_slice(&buf[..n]);
                fds.append(&mut f);
                if fds.len() > 8 {
                    anyhow::bail!("too many file descriptors");
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e.into()),
        }
    }
}

#[cfg(test)]
mod agreement_tests;
mod operator;
#[cfg(test)]
mod review_tests;
