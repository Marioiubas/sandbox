//! Launch step: filesystem and network policy, the sandbox spec, the proxy
//! listener and the agent process. Split from `session.rs` to keep files
//! under 500 lines; any failure here refuses the launch.

use super::*;

impl Daemon {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn launch(
        self: &Arc<Self>,
        id: &SessionId,
        params: &StartParams,
        profile: &policy::ProfileFile,
        user_policy: &PolicyFile,
        egress: EgressPolicy,
        cwd: &Path,
        home: &Path,
        username: &str,
        session_dir: &Path,
        session_tmp: &Path,
        platform_tmp: Option<PathBuf>,
        io: crate::inbound::Handed,
        grants: Vec<String>,
        warnings: Vec<String>,
        shadow: Option<(String, Result<EgressPolicy, String>)>,
        identity: Option<grant::oidc::Identity>,
        (labels_session, labels_attribution): (SessionId, Option<AuditEvent>),
        policy_layers: serde_json::Value,
        terms: crate::enforcer::Terms,
    ) -> Result<Running, StartFailure> {
        // Filesystem policy.
        let mut extra_write = Vec::new();
        for s in &profile.agent.state_write {
            let p = expand_profile_path(s, home, cwd);
            if !p.exists() {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&p)?;
            }
            extra_write.push(p);
        }
        let mut create_only = Vec::new();
        for s in &profile.agent.state_private {
            let p = expand_profile_path(s, home, cwd);
            if !p.exists() {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&p)?;
            }
            extra_write.push(p.clone());
            create_only.push(p);
        }
        for w in profile.filesystem.write.iter().chain(&user_policy.filesystem.write) {
            extra_write.push(expand_home(w, home));
        }
        // What is a tenant's, and not this session's (ADR-085).
        let shared_tmp = session_tmp.parent().unwrap_or(session_tmp);
        let server = profile.name.strip_prefix("mcp:");
        let closed = crate::tenants::closed(user_policy, params.execution.is_some(), server);
        let hidden = crate::tenants::hidden(user_policy, closed, server, &extra_write, shared_tmp)?;
        let platform_tmp = platform_tmp.filter(|_| !closed);
        let path_var = params.env.get("PATH").cloned();
        let repositories = launcher::fs_compile::Snapshot::take(&repo_root(cwd));
        crate::workspace::remember(session_dir, &repositories).map_err(|e| format!("{e:#}"))?;
        let fs = launcher::fs_compile::compile(&FsInputs {
            home: home.to_path_buf(),
            repo: repo_root(cwd),
            session_tmp: session_tmp.to_path_buf(),
            platform_tmp,
            extra_write,
            extra_deny_read: profile
                .filesystem
                .deny_read
                .iter()
                .chain(&user_policy.filesystem.deny_read)
                .map(|p| expand_home(p, home))
                .collect(),
            agent_config_readonly: profile.agent.config_readonly.iter().map(|p| expand_home(p, home)).collect(),
            path_dirs: path_var.as_deref().unwrap_or("").split(':').map(PathBuf::from).collect(),
            broker_dirs: self.dirs.all(),
            install_dir: self.shim.parent().map(Path::to_path_buf),
            extra_homes: launcher::test_protected_homes(),
            create_only,
            hidden,
        })?;
        // The directory that was admitted, not one it was replaced with.
        if !launcher::fs_compile::is_itself(cwd) || !fs.writable.contains(&repositories.root) {
            return Err(format!("{} was replaced while the session started", cwd.display()).into());
        }

        let faults = launcher::injected_faults();
        if faults.iter().any(|f| f == "proxy") {
            return Err("egress proxy listener unavailable (fault injected)".into());
        }
        // Data channel: per-session UDS on Linux, loopback port + sentinel on macOS.
        let (egress_ep, listener, auth, proxy_url, socks_url) = if cfg!(target_os = "linux") {
            let sock = session_dir.join("data.sock");
            let l = tokio::net::UnixListener::bind(&sock)?;
            let port = launcher::backends::linux::BRIDGE_PORT;
            (
                EgressEndpoint::Uds { path: sock, bridge_port: port },
                Listener::Unix(l),
                ChannelAuth::Implicit,
                format!("http://127.0.0.1:{port}"),
                format!("socks5h://127.0.0.1:{port}"),
            )
        } else {
            let l = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
            let port = l.local_addr()?.port();
            let sentinel = new_sentinel();
            (
                EgressEndpoint::Loopback(port),
                Listener::Tcp(l),
                ChannelAuth::Sentinel(sentinel.clone().into_bytes()),
                format!("http://broker:{sentinel}@127.0.0.1:{port}"),
                format!("socks5h://broker:{sentinel}@127.0.0.1:{port}"),
            )
        };

        // Environment: allowlist + proxy variables + sentinel; never the host env (I1).
        let mut env = BTreeMap::new();
        for (k, v) in &params.env {
            // `broker exec`: the request's environment was admitted whole
            // (secret-looking names refuse it, ADR-050).
            let allowed = ENV_ALLOW.contains(&k.as_str())
                || profile.agent.env_passthrough.contains(k)
                || params.execution.as_ref().is_some_and(|r| r.env.contains_key(k));
            if allowed && !policy::config::env_name_is_secretish(k) {
                env.insert(k.clone(), v.clone());
            }
        }
        env.insert("HOME".into(), home.display().to_string());
        env.insert("USER".into(), username.to_string());
        env.insert("LOGNAME".into(), username.to_string());
        env.insert("TMPDIR".into(), session_tmp.display().to_string());
        for k in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
            env.insert(k.into(), proxy_url.clone());
        }
        for k in ["ALL_PROXY", "all_proxy"] {
            env.insert(k.into(), socks_url.clone());
        }
        env.insert("NODE_USE_ENV_PROXY".into(), "1".into());
        env.insert("BROKER_SESSION".into(), id.to_string());
        // SSH remotes become brokerable HTTPS (Git Smart-HTTP Adapter).
        env.insert("GIT_CONFIG_COUNT".into(), "2".into());
        env.insert("GIT_CONFIG_KEY_0".into(), "url.https://github.com/.insteadOf".into());
        env.insert("GIT_CONFIG_VALUE_0".into(), "git@github.com:".into());
        env.insert("GIT_CONFIG_KEY_1".into(), "url.https://github.com/.insteadof".into());
        env.insert("GIT_CONFIG_VALUE_1".into(), "ssh://git@github.com/".into());

        // M1: session CA, trust bundle and credential sentinels (never secrets).
        let channel_sentinel = match &auth {
            ChannelAuth::Sentinel(b) => Some(b.clone()),
            _ => None,
        };
        let enduser = identity.as_ref().map(|i| i.subject.clone()).unwrap_or_else(|| format!("local:{username}"));
        let l7 = crate::session_l7::setup(
            id,
            &egress,
            user_policy,
            &self.dirs,
            home,
            self.resolver.clone(),
            session_tmp,
            channel_sentinel,
            &enduser,
        )
        .map_err(|e| format!("L7 setup: {e:#}"))?;
        for (k, v) in &l7.env {
            env.insert(k.clone(), v.clone());
        }

        let tty = tty_path(&io.stdio);
        // A microVM runs its own image's file of that name, which the guest
        // names once it is up; the host's is another one (ADR-075).
        let copy = params.execution.as_ref().and_then(crate::exec::copy_in);
        let agent_path = copy.is_none().then(|| resolve_command(&params.argv[0], path_var.as_deref(), cwd)).flatten();
        let agent_sha = agent_path.as_deref().and_then(|p| self.hash_binary(p));
        let spec = SandboxSpec {
            session: id.to_string(),
            argv: params.argv.iter().map(Into::into).collect(),
            cwd: cwd.to_path_buf(),
            env,
            fs: fs.clone(),
            egress: egress_ep.clone(),
            ca_bundle: Some(l7.bundle.bundle_file.clone()),
            stdio: io.stdio,
            tty_path: tty,
            session_dir: session_dir.to_path_buf(),
            shim: self.shim.clone(),
            rlimits: params.execution.as_ref().map(crate::exec::rlimits).unwrap_or_default(),
            aggregate: params.execution.as_ref().map(crate::exec::aggregate).unwrap_or_default(),
            copy,
            inbound: io.inbound,
        };

        // Start the data plane before the agent, so its first request has a
        // listener (I2); then launch, which verifies the layers from inside.
        let groups = identity.as_ref().map(|i| i.groups.clone()).unwrap_or_default();
        // Who and what every row of this session is attributed to (I9).
        let mut attribution = AuditEvent::new(EventKind::SessionStart).session(id);
        attribution.enduser = Some(enduser.clone());
        attribution.enduser_groups = groups.clone();
        attribution.agent = Some(params.argv[0].clone());
        attribution.agent_sha256 = agent_sha.clone();
        // Every row of a `broker exec` session names the scheduler's workload
        // and attempt (ADR-050).
        attribution.task = Some(match &params.execution {
            Some(r) => format!("exec:{}/{}/{}", r.workspace_id, r.workload_id, r.attempt_id),
            None => format!("task-{id}"),
        });
        attribution.sandbox = Some(self.backend.name().to_string());
        let log: Arc<dyn Recorder> = Arc::new(crate::aside::Log(self.recorder.clone()));
        let guard = self.enforcer.guard(terms).map_err(|e| format!("no thread to end the session on time: {e}"))?;
        let stats = Arc::new(Stats::default());
        let egress_mode = egress.mode().as_str();
        let ctx = Arc::new(PipelineCtx {
            session: id.clone(),
            labels_session: labels_session.clone(),
            labels_attribution,
            enduser: enduser.clone(),
            groups: groups.clone(),
            agent: params.argv[0].clone(),
            agent_sha256: attribution.agent_sha256.clone(),
            task: attribution.task.clone(),
            sandbox: self.backend.name().to_string(),
            policy: Arc::new(egress),
            resolver: self.resolver.clone(),
            recorder: log.clone(),
            auth,
            stats: stats.clone(),
            connect_timeout: Duration::from_secs(10),
            sni_timeout: Duration::from_secs(15),
            l7: Some(l7.ctx.clone()),
            shadow: shadow.as_ref().and_then(|(_, r)| r.as_ref().ok()).map(|p| Arc::new(p.clone())),
            // Only agent sessions reach pinned servers; a server session never does.
            mcp: (!user_policy.mcp.is_empty() && !profile.name.starts_with("mcp:")).then(|| {
                Arc::new(crate::mcp::McpCtx {
                    daemon: Arc::downgrade(self),
                    user: user_policy.clone(),
                    dirs: self.dirs.clone(),
                    agent_fs: Arc::new(fs.clone()),
                    session: guard.session(),
                })
            }),
            approvals: self.approvals.clone(),
            live: crate::pipeline::Live::of(guard.session()),
        });
        // Write-ahead (I9): the session is on record before the agent can run;
        // if the log cannot take it, the agent never starts (I2).
        let egress_desc = match &egress_ep {
            EgressEndpoint::Uds { path, bridge_port } => format!("uds {} via 127.0.0.1:{bridge_port}", path.display()),
            EgressEndpoint::Loopback(p) => format!("loopback 127.0.0.1:{p} (sentinel-authenticated)"),
            EgressEndpoint::Vsock(c, p) => format!("vsock {c}:{p}"),
        };
        let probe_layers = self.backend.probe().map(|r| r.layers).unwrap_or_default();
        let mut ev = AuditEvent::new(EventKind::SessionStart)
            .attributed_as(&attribution)
            .detail("profile", profile.name.as_str())
            .detail(
                "identity",
                match &identity {
                    Some(i) => serde_json::json!({
                        "issuer": i.issuer, "subject": i.subject, "claims": crate::identity::on_record(&i.claims),
                    }),
                    None => serde_json::json!({ "issuer": "local", "subject": enduser }),
                },
            )
            .detail("mode", egress_mode)
            .detail("argv0", params.argv[0].as_str())
            .detail("cwd", cwd.display().to_string())
            .detail("egress", egress_desc.as_str())
            .detail("grants", grants.clone())
            .detail("policy_layers", policy_layers)
            .detail("writable", fs.writable.iter().map(|p| p.display().to_string()).collect::<Vec<_>>())
            .detail("layers", serde_json::to_value(&probe_layers).unwrap_or_default())
            .detail("credentials", l7.credentials.clone())
            .detail("trust_bundle", tls::trust_bundle::describe(&l7.bundle));
        if let Some((sha, r)) = &shadow {
            ev = ev.detail("shadow", serde_json::json!({ "candidate": sha, "error": r.as_ref().err() }));
        }
        if labels_session != *id {
            // A pinned MCP server's session: whose labels it carries (ADR-038).
            ev = ev.detail("labels_session", labels_session.as_str());
        }
        if let Some(r) = &params.execution {
            // The scheduler's ids, so its records and these correlate (ADR-050).
            ev = ev.detail(
                "execution",
                serde_json::json!({
                    "version": r.version, "workspace_id": r.workspace_id, "workload_id": r.workload_id,
                    "tenant": policy::tenants::of(user_policy, &r.workspace_id).map(|(n, _)| n),
                    "attempt_id": r.attempt_id, "policy_digest": r.policy_digest, "isolation": r.isolation,
                    "network": r.network, "mcp_servers": r.mcp_servers, "credentials": r.credentials,
                    "limits": r.limits, "not_after": r.not_after, "challenge": r.challenge, "fence": r.fence,
                    "inbound": r.inbound,
                    "inputs": r.inputs.len(), "outputs": r.outputs.len(),
                }),
            );
        }
        if faults.iter().any(|f| f == "audit") || self.recorder.append(&ev).is_err() {
            return Err(StartFailure {
                message: "audit log unavailable; the session was not started".into(),
                layers: probe_layers,
                exec_reason: None,
            });
        }

        // Anyone who connects can say something to it, and gets an answer.
        if params.execution.as_ref().is_some_and(|r| r.inbound.is_some()) {
            for l in [policy::github::Label::UntrustedInput, policy::github::Label::ExternalEffect] {
                ctx.raise_label(&audit::RequestId::new(), &audit::Dest::default(), l, "inbound".into());
            }
        }
        let policy = ctx.policy.clone();
        let clients = Clients::serve(listener, ctx);
        let backend = self.backend.clone();
        let dir = session_dir.to_path_buf();
        // Stream the kernel's denial reports before the agent can cause any.
        let mut collector = crate::kernel_denials::Collector::start(attribution.clone(), log).await;
        // Its row may have waited for the log: is there still somebody to work
        // for (ADR-088)?
        if let Some(c) = guard.session().over() {
            let r = crate::refusal::Refusal::of(c);
            return Err(StartFailure { message: r.message, layers: probe_layers, exec_reason: Some(r.reason) });
        }
        // Forked from a thread that lives as long as the session (Linux
        // `--die-with-parent` follows the forking thread).
        let (launched, launch_thread) = super::running::launch_on_own_thread(move || {
            let mut h = backend.launch(spec)?;
            let cgroup = h.cgroup.take().map(Arc::new);
            // From here on it ends on time, whatever happens next: this
            // thread waits for nobody, and not for the row below.
            let (pid, group) = (h.pid, cgroup.clone());
            guard.arm(pid, move || super::running::kill(pid, &dir, group.as_deref()));
            Ok((h, cgroup, guard))
        })
        .await;
        let (mut handle, cgroup, guard) = match launched {
            Ok(h) => h,
            Err(e) => {
                let refused = e.downcast_ref::<launcher::LaunchError>();
                let layers = match refused {
                    Some(le) if !le.layers.is_empty() => le.layers.clone(),
                    _ => self.backend.probe().map(|r| r.layers).unwrap_or_default(),
                };
                let exec_reason = refused.and_then(|le| le.refused).map(crate::exec::refused);
                return Err(StartFailure { message: format!("{e:#}"), layers, exec_reason });
            }
        };
        // Linux: the syscalls seccomp refused so far (the shim's own check
        // among them) are queued; record them and the rest (ADR-043).
        if let Some(feed) = handle.seccomp.take() {
            collector.attach_seccomp(feed, attribution.clone(), self.recorder.clone() as Arc<dyn Recorder>);
        }

        // The layers as verified from inside the sandbox by the shim.
        let mut ready = AuditEvent::new(EventKind::SessionReady)
            .attributed_as(&attribution)
            .detail("layers", serde_json::to_value(&handle.verified).unwrap_or_default());
        let copied = handle.copied.map(crate::exec::copy_report);
        let executable: Option<execspec::evidence::Executable> =
            launcher::guest::executable(session_dir).and_then(|e| serde_json::from_str(&e).ok());
        if let Some(c) = &copied {
            ready = ready
                .detail("workspace_copy", serde_json::to_value(c).unwrap_or_default())
                .detail("guest_executable", serde_json::to_value(&executable).unwrap_or_default());
        }
        if self.recorder.append(&ready).is_err() {
            // I9: no audit, no session.
            let mut child = handle.child;
            guard.disarm();
            let _ = child.kill();
            let _ = child.wait();
            // It ran until now, and may have written.
            launcher::reap::wait_session(session_dir);
            crate::workspace::restore(id.as_str(), &handle.placeholders, &repositories);
            return Err(StartFailure {
                message: "audit log unavailable".into(),
                layers: handle.verified,
                exec_reason: None,
            });
        }
        self.approvals.register(id.as_str(), policy, attribution.clone());
        if let Ok(mut s) = self.sessions.lock() {
            s.insert(id.to_string(), (handle.pid, session_dir.to_path_buf()));
        }
        let result = StartResult {
            session_id: id.to_string(),
            backend: self.backend.name().to_string(),
            profile: profile.name.clone(),
            egress: egress_desc,
            grants,
            layers: handle.verified.clone(),
            warnings,
        };
        Ok(Running {
            id: id.clone(),
            result,
            pid: handle.pid,
            child: Some(handle.child),
            clients,
            session_dir: session_dir.to_path_buf(),
            session_tmp: session_tmp.to_path_buf(),
            placeholders: handle.placeholders,
            stats,
            recorder: self.recorder.clone(),
            attribution,
            collector: Some(collector),
            repositories,
            notes: vec![],
            _launch_thread: launch_thread,
            effective: None,
            executable,
            copied,
            cgroup,
            guard,
            workload_slot: None,
            lease: None,
        })
    }
}
