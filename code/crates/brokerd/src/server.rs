//! The `ctl.sock` server: accept, check the peer's UID, dispatch.

use crate::proto::{self, Request, StartParams, codes};
use crate::session::Daemon;
use serde_json::{Value, json};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, atomic::AtomicUsize, atomic::Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Interest};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;

#[cfg(test)]
use serving::Counted;

pub struct Server {
    pub daemon: Arc<Daemon>,
    pub idle_exit: Duration,
    shutdown: Notify,
    open_conns: AtomicUsize,
    /// Tests only: sessions being concluded: their outputs hashed, their rows
    /// written.
    #[cfg(test)]
    concluding: AtomicUsize,
    /// Tests only: how often a session has looked for revocations.
    #[cfg(test)]
    looks: AtomicUsize,
}

impl Server {
    pub fn new(daemon: Arc<Daemon>, idle_exit: Duration) -> Arc<Self> {
        Arc::new(Server {
            daemon,
            idle_exit,
            shutdown: Notify::new(),
            open_conns: AtomicUsize::new(0),
            #[cfg(test)]
            concluding: AtomicUsize::new(0),
            #[cfg(test)]
            looks: AtomicUsize::new(0),
        })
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
        if let Err(e) = self.take_over() {
            // Nobody will answer here.
            let _ = std::fs::remove_file(&sock);
            return Err(e);
        }
        Ok(l)
    }

    pub async fn run(self: Arc<Self>, listener: UnixListener) -> anyhow::Result<()> {
        let my_uid = nix::unistd::getuid().as_raw();
        let (mut last_busy, mut last_retry) = (Instant::now(), Instant::now());
        crate::fleet::follow(&self.daemon)?;
        tokio::spawn(crate::leftovers::stay_alive(self.daemon.dirs.clone()));
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        loop {
            tokio::select! {
                acc = listener.accept() => {
                    let Ok((stream, _)) = acc else {
                        // Out of descriptors, say: not at once again.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    };
                    match stream.peer_cred() {
                        Ok(c) if c.uid() == my_uid => {}
                        other => {
                            eprintln!("brokerd: rejected ctl connection from peer {other:?}");
                            continue;
                        }
                    }
                    self.clone().serve(stream);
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
        // Sessions end with the daemon, on the record: never a sandbox left
        // running without its proxy and without `session.stop`.
        self.end_sessions(Duration::from_secs(10)).await;
        let _ = tokio::task::spawn_blocking(launcher::placeholders::retry_kept).await;
        Ok(())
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
                       "backend": d.backend.name(), "audit_db": d.dirs.audit_db(),
                       // From its memory too; null: the file cannot be read.
                       "revocations": crate::revocation::status(&d.dirs, crate::clock::now()).ok(),
                       "fleet": crate::fleet::status_json(d)}),
            ),
            "daemon.shutdown" => {
                if d.busy_sessions() > 0 {
                    proto::err(id, codes::BUSY, "sessions are running", None)
                } else {
                    self.shutdown.notify_one();
                    proto::ok(id, json!({"stopping": true}))
                }
            }
            "daemon.capabilities" => proto::ok(id, crate::fleet::capabilities(d)),
            "exec.plan" => match req.params.get("request").cloned().map(serde_json::from_value) {
                Some(Ok(r)) => proto::ok(
                    id,
                    crate::exec::plan(
                        &d.dirs,
                        &r,
                        crate::clock::now(),
                        crate::exec::tier_of(d.backend.as_ref()),
                        crate::fleet::start(d, Some(&r), None).map(|_| ()),
                    ),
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
        let supervised = crate::session::Supervised::new(&self.daemon);
        // A client that went away meanwhile is seen below, and its session ends
        // there like any other: supervised, and on the record. One that does
        // not read its answer keeps no daemon from ending (ADR-088).
        let started = proto::to_line(&proto::ok(id, &running.result));
        let mut client_gone = tokio::select! {
            biased; // Whoever reads has it, also while the daemon ends.
            _ = wr.write_all(&started) => false,
            _ = self.stops() => true,
        };

        // Its process is waited for at the end of its teardown (ADR-081).
        let (waiter, pid) = (running.guard.session(), running.child_pid());
        let me = waiter.clone();
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        tokio::task::spawn_blocking(move || {
            let _ = tx.send(waiter.wait(pid));
        });
        let mut input = BufReader::new(tokio::io::AsyncReadExt::chain(std::io::Cursor::new(rest), rd));
        let mut partial = Vec::new();
        // `broker exec` (ADR-050): ended by the client's cancellation, after a
        // grace period. Its deadline, its lease (ADR-071) and revocations end
        // it from a thread that does nothing else (ADR-078).
        let started_at = running.guard.started_at();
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
                    crate::clock::now(),
                )
            })
        };
        let revoked_now = || {
            watch.saw(&subject, &held)
                || (!held.is_empty() && crate::delegation::any_revoked(&self.daemon.dirs, &held))
                || crate::revocation::is_revoked(&self.daemon.dirs, &subject, crate::clock::now())
                || superseded_now()
                || me.by_fleet()
        };
        let stopped_now = || watch.stopped(&subject, &held) || me.stopped_by_fleet();
        let lease = running.lease.take();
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
                _ = revocations.changed(), if !revoked => {
                    if revoked_now() {
                        revoked = true;
                        ended_by = Some(execspec::State::Cancelled);
                        running.kill_all();
                    } else if ended_by.is_none() && stopped_now() {
                        (ended_by, stopped) = (Some(execspec::State::Cancelled), true);
                        running.kill_all();
                    }
                    #[cfg(test)]
                    self.looks.fetch_add(1, Ordering::SeqCst);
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
        use crate::enforcer::Cause;
        if ended_by.is_some() || client_gone {
            running.guard.ended_early();
        }
        match running.guard.cause().filter(|_| ended_by.is_none()) {
            Some(Cause::Revoked | Cause::Fleet | Cause::Superseded) => {
                (ended_by, revoked) = (Some(execspec::State::Cancelled), true)
            }
            Some(Cause::Stopped) => (ended_by, stopped) = (Some(execspec::State::Cancelled), true),
            Some(Cause::LeaseLapsed) => (ended_by, lapsed) = (Some(execspec::State::Expired), true),
            Some(Cause::Deadline(state)) => ended_by = Some(state),
            Some(Cause::Caller | Cause::Refused | Cause::Served) | None => {}
        }
        // A revocation on record before the result is decides it, even when
        // the workload exited first or its exit won the race above (`select!`
        // is unbiased): the attempt is reported revoked, never `succeeded`
        // (ADR-063, ADR-076; the Chronos lifecycle model's L2). `session.stop`
        // is on record before the client hears of it.
        let (mut out, mut notes) = (Vec::new(), Vec::new());
        #[cfg(test)]
        let _concluding = Counted::new(self.clone(), |s| &s.concluding);
        if let Some(r) = &exec_req {
            let mut end = crate::exec::Ending { session_id: id.clone(), started_at, ..Default::default() };
            (end.ended_by, end.revoked, end.stopped, end.lease_lapsed) = (ended_by, revoked, stopped, lapsed);
            (end.stopping, end.deserted) = (self.daemon.stopping(), client_gone);
            let looks = crate::exec::Looks {
                revoked: &revoked_now,
                superseded: &superseded_now,
                fleet: &|| me.by_fleet(),
                stopped: &stopped_now,
                lapsed: &|| lease.as_ref().is_some_and(|l| l.lapsed()),
            };
            crate::exec::conclude(r, end, &looks, running, &self.daemon, &exited, |res| {
                out = proto::to_line(&proto::notification("execution.result", res));
                // Into the socket now, unless it is full; the rest follows.
                let sent = if client_gone { 0 } else { wr.try_write(&out).unwrap_or(0) };
                out.drain(..sent);
            });
        } else {
            let why =
                if me.by_fleet() { Some(Cause::Fleet.why()) } else { stopped.then_some(crate::revocation::STOPPED) };
            notes = running.end(&self.daemon, &exited, why);
        }
        drop(supervised);
        if !client_gone {
            out.extend(proto::to_line(&proto::notification("session.exited", &proto::Ended { exited, notes })));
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
pub(crate) mod operator;
#[cfg(test)]
mod review_tests;
mod serving;
mod take_over;
