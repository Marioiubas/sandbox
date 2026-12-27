//! MCP Guard in the daemon. The agent's MCP configuration names only the
//! stub `broker mcp connect <name>`, which reaches the daemon through the
//! session's own proxy as `<name>.mcp.broker.internal:1`. The daemon starts
//! the command pinned for that name in user or org policy, in its own
//! sandbox with its own egress grants, pins its manifest and relays
//! JSON-RPC with every `tools/call` authorized. The agent can name a
//! server; it cannot choose its command (I5), change what it runs (the
//! command is pinned by content and refused inside the agent's writable
//! mounts) or what it says at `initialize` (pinned too: ADR-047).

mod approval;
pub mod command;
mod from_server;
pub mod pin;
mod relay;

use crate::dirs::BrokerDirs;
use crate::labels::LabelOwner;
use crate::pipeline::{Outcome, PipelineCtx};
use crate::proto::Exited;
use crate::session::{Daemon, McpStartError, Serves, Supervised};
use audit::{Dest, Reason, RequestId};
use command::{Gate, Refusal};
use netguard::CanonicalHost;
use netguard::ingress::IngressKind;
use policy::PolicyFile;
use relay::{FrameReader, Pin, Relay, send};
use std::sync::{Arc, Weak};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};

/// Reserved names: `<server>.mcp.broker.internal`, port 1. They never reach
/// DNS or the network.
pub const RESERVED_SUFFIX: &str = ".mcp.broker.internal";
pub const PORT: u16 = 1;
/// No more is read from either side while the server has this much left to
/// read: two frames of the largest size.
const AHEAD: usize = 2 * mcpguard::frame::MAX_FRAME;

/// Per agent session: the daemon (to start servers) and the user policy
/// that defines them.
pub struct McpCtx {
    pub daemon: Weak<Daemon>,
    pub user: PolicyFile,
    pub dirs: BrokerDirs,
    /// The agent session's filesystem policy: a server whose command names
    /// a path writable in it is never started (ADR-047).
    pub agent_fs: Arc<launcher::fs_compile::CompiledFsPolicy>,
    /// The agent session: its servers do not outlive its authority.
    pub session: Arc<crate::enforcer::Session>,
}

/// The server a reserved host names, if it is one and it is defined.
pub fn server_for<'a>(ctx: &'a PipelineCtx, host: &CanonicalHost, port: u16) -> Option<&'a str> {
    let name = host.as_str().strip_suffix(RESERVED_SUFFIX)?;
    let m = ctx.mcp.as_ref()?;
    (port == PORT && policy::mcp::valid_name(name))
        .then(|| m.user.mcp.get_key_value(name).map(|(k, _)| k.as_str()))
        .flatten()
}

/// Serve an accepted connection (the CONNECT was answered) until either
/// side closes; returns the number of agent frames handled.
pub async fn serve<S>(ctx: Arc<PipelineCtx>, name: String, client: S, kind: IngressKind) -> Outcome
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let rid = RequestId::new();
    let dest = Dest {
        ingress: Some(kind.as_str().to_string()),
        host: Some(format!("{name}{RESERVED_SUFFIX}")),
        port: Some(PORT),
        ..Default::default()
    };
    let Some(m) = ctx.mcp.clone() else { return Outcome::Denied { request_id: rid, reason: Reason::McpServerUnknown } };
    let Some(cfg) = m.user.mcp.get(&name).cloned() else {
        return Outcome::Denied { request_id: rid, reason: Reason::McpServerUnknown };
    };
    let (agent_r, mut agent_w) = tokio::io::split(client);
    let mut agent_r = FrameReader::new(BufReader::new(agent_r));

    // Start and pin the server before anything from the agent is relayed.
    // The approved manifest's command pin gates the start (ADR-047).
    let approved = pin::approved(&m.dirs, &name)
        .and_then(|sha| pin::approved_manifest(&m.dirs, &name).filter(|a| a.sha256 == sha));
    let gate = Gate {
        agent_fs: m.agent_fs.clone(),
        approved: approved.as_ref().map(|a| a.command.clone()).filter(|c| !c.is_null()),
    };
    // A newer attempt of the workload starts only when its older ones have no
    // server left either (ADR-068): it waits for this, or this sees its fence.
    let _slot = m
        .daemon
        .upgrade()
        .zip(m.session.exec())
        .map(|(d, r)| d.workloads.enter(&r.workspace_id, &r.workload_id, &format!("mcp:{rid}")));
    let started = match m.daemon.upgrade().filter(|_| m.session.over().is_none()) {
        // The server's session carries this agent session's labels (ADR-038).
        Some(d) => crate::aside::slowly(|| {
            let serves = Serves { labels: LabelOwner::of(&ctx), session: m.session.clone() };
            let started = d.start_mcp_server(&name, &cfg, &m.user, serves, gate);
            tokio::runtime::Handle::current().block_on(started)
        })
        .map(|p| (d, p)),
        None => Err(McpStartError::Failed("the agent session or the daemon is ending".into())),
    };
    let mut server = None;
    let mut refused_early: Vec<String> = Vec::new();
    let (pin, init, server_session) = match started {
        Err(McpStartError::Failed(f)) => (Pin::Failed(f.message), serde_json::Value::Null, String::new()),
        Err(McpStartError::Refused(why)) => {
            (refused_pin(&m.dirs, &name, approved, why), serde_json::Value::Null, String::new())
        }
        Ok((d, mut p)) => {
            let supervised = Supervised::new(&d);
            let sid = p.running.id.to_string();
            let command = std::mem::take(&mut p.command);
            let io = (
                tokio::net::unix::pipe::Sender::from_owned_fd(p.stdin.into()),
                tokio::net::unix::pipe::Receiver::from_owned_fd(p.stdout.into()),
            );
            match io {
                (Ok(mut w), Ok(r)) => {
                    let mut r = FrameReader::new(BufReader::new(r));
                    let pinned = tokio::time::timeout(relay::pin_timeout(), relay::handshake(&mut r, &mut w)).await;
                    let (pin, init) = match pinned {
                        Ok(Ok((init, man, refused))) => {
                            refused_early = refused;
                            let man = man.with_command(command);
                            let _ = pin::record_seen(&m.dirs, &name, &man);
                            let pin = match pin::approved(&m.dirs, &name) {
                                None => Pin::Unapproved(man),
                                Some(sha) if sha == man.sha256 => Pin::Pinned(man),
                                Some(expected) => {
                                    let old = pin::approved_manifest(&m.dirs, &name).unwrap_or_else(pin::empty);
                                    Pin::Changed { diff: pin::changes(&old, &man), expected, got: man }
                                }
                            };
                            (pin, init)
                        }
                        Ok(Err(e)) => (Pin::Failed(e), serde_json::Value::Null),
                        Err(_) => (
                            Pin::Failed("the server did not answer initialize/tools/list in time".into()),
                            serde_json::Value::Null,
                        ),
                    };
                    server = Some((w, r, d, p.running, p.workdir, supervised));
                    (pin, init, sid)
                }
                _ => {
                    crate::aside::slowly(|| p.running.teardown(&d, &Exited { code: None, signal: None }));
                    let _ = std::fs::remove_dir_all(&p.workdir);
                    (Pin::Failed("the server's stdio could not be attached".into()), serde_json::Value::Null, sid)
                }
            }
        }
    };
    let mut relay = Relay::new(&ctx, &name, &cfg, dest, server_session, pin, init);
    relay.record_connect();
    for m in refused_early {
        let _ = relay.deny(None, Reason::McpMethodNotAllowed, format!("mcp.server.{m} {name}"), vec![]);
    }

    let mut frames = 0u64;
    let mut agent_open = true;
    let mut drain_until = None;
    // What the server has not read yet. A server that does not read keeps
    // nothing else waiting: not the end of the agent's side, nor the timer
    // that starts then (ADR-081).
    let mut unread: Vec<u8> = Vec::new();
    loop {
        if !agent_open && relay.pending.is_empty() && unread.is_empty() {
            break;
        }
        let room = unread.len() < AHEAD;
        // While it is not known what the server's tools are, no call is read.
        let relisting = relay.relist_until;
        let (to_server, mut from_server) = match server.as_mut() {
            Some((w, r, ..)) => (Some(w), Some(r)),
            None => (None, None),
        };
        let sleep =
            tokio::time::sleep_until(drain_until.unwrap_or_else(|| tokio::time::Instant::now() + relay::drain()));
        tokio::select! {
            line = agent_r.next(), if agent_open && room && relisting.is_none() => match line {
                Ok(Some(Some(b))) => {
                    frames += 1;
                    let (reply, fwd) = relay.on_agent(&b);
                    if let Some(r) = reply && send(&mut agent_w, &r).await.is_err() { break; }
                    if let Some(f) = fwd {
                        if server.is_none() {
                            break;
                        }
                        unread.extend(relay::line(&f));
                    }
                }
                Ok(Some(None)) => {
                    frames += 1;
                    let _ = relay.deny(None, Reason::McpMalformed, "mcp.frame".into(), vec![]);
                }
                Ok(None) | Err(_) => {
                    agent_open = false;
                    drain_until = Some(tokio::time::Instant::now() + relay::drain());
                }
            },
            n = async {
                match to_server {
                    Some(w) => tokio::io::AsyncWriteExt::write(w, &unread).await,
                    None => std::future::pending().await,
                }
            }, if !unread.is_empty() => match n {
                Ok(n) if n > 0 => { unread.drain(..n); }
                _ => break,
            },
            line = async {
                match from_server.as_mut() {
                    Some(r) => r.next().await,
                    None => std::future::pending().await,
                }
            }, if room => match line {
                Ok(Some(Some(b))) => {
                    let (to_agent, to_server) = relay.on_server(&b);
                    if let Some(a) = to_agent && send(&mut agent_w, &a).await.is_err() { break; }
                    unread.extend(to_server.iter().flat_map(relay::line));
                }
                Ok(Some(None)) => {
                    if let Some(a) = relay.on_too_large() && send(&mut agent_w, &a).await.is_err() { break; }
                }
                Ok(None) | Err(_) => break,
            },
            _ = sleep, if !agent_open => break,
            _ = tokio::time::sleep_until(relisting.unwrap_or_else(tokio::time::Instant::now)), if relisting.is_some() => {
                relay.relist_late();
            }
        }
    }
    use tokio::io::AsyncWriteExt;
    let _ = agent_w.shutdown().await;
    if let Some((w, r, d, running, workdir, _supervised)) = server {
        drop((w, r));
        // Its own terms or its agent session's ended it: it was killed, and
        // that ended the loop above.
        let why = running.guard.cause().map(|c| c.why());
        crate::aside::slowly(|| running.end(&d, &Exited { code: None, signal: Some(9) }, why));
        let _ = std::fs::remove_dir_all(workdir);
    }
    Outcome::Terminated { request_id: rid, requests: frames }
}

/// The pin of a server the command gate refused before it ran. A changed
/// command is recorded as seen with the server and tools approved before
/// (the new code did not run, so they are unknown): approving it lets the
/// new command start, and anything else it then serves is a change again.
fn refused_pin(dirs: &BrokerDirs, name: &str, approved: Option<pin::Manifest>, why: Refusal) -> Pin {
    match (why, approved) {
        (Refusal::Writable(e), _) => Pin::Writable(e),
        (Refusal::Unpinnable(e), _) => Pin::Failed(e),
        (Refusal::Changed(now), Some(a)) => {
            let got = a.with_command(now);
            let _ = pin::record_seen(dirs, name, &got);
            Pin::Changed { diff: pin::changes(&a, &got), expected: a.sha256, got }
        }
        (Refusal::Changed(_), None) => Pin::Failed("the server's command changed and no approval is on record".into()),
    }
}
