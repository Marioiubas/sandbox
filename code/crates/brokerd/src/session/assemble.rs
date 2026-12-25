//! The session's policy layers: the built-in profile, the user's policy,
//! the approved repository policy (conjoined so it only narrows: I4, I5)
//! and, in shadow mode, the candidate evaluated beside them.

use super::{Daemon, StartFailure, TASK_LIFETIME_SECS};
use crate::labels::LabelOwner;
use crate::profiles;
use crate::proto::StartParams;
use crate::session_util::*;
use audit::SessionId;
use policy::{EgressPolicy, PolicyFile, ProfileFile};
use std::path::Path;

pub(super) struct Assembled {
    pub profile: ProfileFile,
    pub user_policy: PolicyFile,
    pub egress: EgressPolicy,
    /// Shadow mode: the candidate's digest and compiled policy (or why not).
    pub shadow: Option<(String, Result<EgressPolicy, String>)>,
    pub grants: Vec<String>,
    pub warnings: Vec<String>,
    /// A verified identity token's identity (CI), if one was given.
    pub identity: Option<grant::oidc::Identity>,
    /// The session whose labels `egress` carries (ADR-038).
    pub labels_session: SessionId,
    /// That session's attribution, when it is another session.
    pub labels_attribution: Option<audit::AuditEvent>,
    /// The overlay and repository layer this session enforces, as the
    /// effective-policy identity names them (ADR-055).
    pub restrictions_digest: Option<String>,
    pub repository_policy: Option<String>,
    /// The managed governance this session enforces (ADR-066).
    pub governance_digest: Option<String>,
}

/// Whose session is assembled.
#[derive(Clone, Copy)]
pub(super) enum SessionKind<'a> {
    /// An agent session: labels of its own, shadow candidates and its
    /// pinned MCP servers' call permits.
    Agent,
    /// A pinned MCP server's session, started for an agent session: it
    /// carries that session's labels, never fresh ones (ADR-038), and has
    /// no shadow candidate and no servers of its own.
    McpServer(&'a LabelOwner),
}

impl Daemon {
    pub(super) fn assemble_policy(
        &self,
        id: &SessionId,
        params: &StartParams,
        cwd: &Path,
        username: &str,
        identity: Option<grant::oidc::Identity>,
        narrowed: Option<(PolicyFile, execspec::EffectivePolicy)>,
    ) -> Result<Assembled, StartFailure> {
        // `broker exec` never takes an agent profile from its argv.
        let profile = match (&params.profile, &params.execution) {
            (_, Some(_)) => profiles::by_name("default")?,
            (Some(p), None) => profiles::by_name(p)?,
            (None, None) => profiles::detect(&params.argv[0])?,
        };
        let (user_policy, effective) = match narrowed {
            Some((p, e)) => (p, Some(e)),
            None => (crate::tenants::local(load_user_policy(&self.dirs)?, cwd)?, None),
        };
        let mut a = self.assemble_layers(
            id,
            params,
            cwd,
            username,
            profile,
            user_policy,
            SessionKind::Agent,
            identity.as_ref(),
        )?;
        a.identity = identity;
        // `broker exec`: the layers just read must be those admission read,
        // or the session would enforce an identity nobody admitted.
        if let Some(e) = &effective {
            if a.restrictions_digest != e.restrictions_digest {
                return Err(crate::exec::Refusal::new(
                    execspec::FailureReason::RestrictionsMismatch,
                    "the restriction overlay changed between admission and launch",
                )
                .into());
            }
            if a.governance_digest != e.governance_digest {
                return Err(crate::exec::Refusal::new(
                    execspec::FailureReason::EffectivePolicyMismatch,
                    "the managed governance changed between admission and launch",
                )
                .into());
            }
            if a.repository_policy != e.repository_policy {
                return Err(crate::exec::Refusal::new(
                    execspec::FailureReason::EffectivePolicyMismatch,
                    "the repository policy changed between admission and launch",
                )
                .into());
            }
            a.grants.push(format!("effective policy: {}", e.digest()));
        }
        Ok(a)
    }

    /// The layers for a given profile and user policy. Agent sessions get
    /// shadow candidates and their pinned MCP servers' call permits; an MCP
    /// server's own session gets neither, and carries its agent session's
    /// labels.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn assemble_layers(
        &self,
        id: &SessionId,
        params: &StartParams,
        cwd: &Path,
        username: &str,
        profile: ProfileFile,
        mut user_policy: PolicyFile,
        kind: SessionKind<'_>,
        identity: Option<&grant::oidc::Identity>,
    ) -> Result<Assembled, StartFailure> {
        let agent = matches!(kind, SessionKind::Agent);
        // Managed governance (ADR-066), read for every session: untrusted or
        // unparseable refuses it. Its floors switch protections on in the
        // user policy before anything is compiled from it.
        let governance = crate::governance::load().map_err(|e| format!("governance: {e}"))?;
        if let Some(g) = &governance {
            crate::fleet::governance(self, g).map_err(|e| format!("governance: {e}"))?;
            g.apply_floors(&mut user_policy);
        }
        // Nor anything the fleet has revoked (ADR-086); what is revoked from
        // here on, the session's watch sees.
        let r = params.execution.as_ref();
        let target = policy::fleet::Target {
            exec: r.map(|r| (r.workspace_id.as_str(), r.workload_id.as_str(), r.attempt_id.as_str())),
            principal: identity.map(|i| (i.issuer.as_str(), i.subject.as_str())),
            governance: governance.as_ref().map(|g| g.digest.as_str()),
        };
        let listed = governance.as_ref().is_some_and(|g| g.file.require.revocations);
        let fleet = crate::fleet::admit(self, listed, &target)?;
        let scope = format!("profile:{}", profile.name);
        // `${repo_remote}` comes from the checkout's own config file, read
        // without running git; unresolved, rules that use it grant nothing.
        let repo_remote = origin_remote(&repo_root(cwd));
        let mut mode = match params.mode.as_deref() {
            None | Some("enforce") => policy::cedar::Mode::Enforce,
            Some("record") => policy::cedar::Mode::Record,
            Some(m) => return Err(format!("unknown session mode {m:?}").into()),
        };
        // Shadow mode: an active candidate is evaluated beside the enforced
        // policy in enforce sessions (never in record mode).
        let candidate = match crate::shadow::load(&self.dirs) {
            Ok(c) => c.filter(|_| agent),
            Err(e) => return Err(format!("shadow candidate: {e:#}").into()),
        };
        if candidate.is_some() && mode == policy::cedar::Mode::Enforce {
            mode = policy::cedar::Mode::Shadow;
        }
        let agent_path = resolve_command(&params.argv[0], params.env.get("PATH").map(String::as_str), cwd);
        let agent_base = std::path::Path::new(&params.argv[0])
            .file_name()
            .map(|b| b.to_string_lossy().into_owned())
            .unwrap_or_else(|| params.argv[0].clone());
        // The principal of every decision: the Task, carrying user and agent.
        let session_info = policy::cedar::SessionInfo {
            session_id: id.to_string(),
            task_id: format!("task-{id}"),
            user: identity.map(|i| i.subject.clone()).unwrap_or_else(|| format!("local:{username}")),
            idp: identity.map(|i| i.issuer.clone()).unwrap_or_else(|| "local".into()),
            groups: identity.map(|i| i.groups.clone()).unwrap_or_default(),
            agent: agent_base,
            agent_sha256: agent_path.as_deref().and_then(|p| self.hash_binary(p)).unwrap_or_default(),
            repo: repo_remote.as_ref().map(|r| format!("{}/{}", r.owner(), r.name())).unwrap_or_default(),
            branch_prefix: "agent/".into(),
            expires_at: policy::cedar::entities::now_epoch() + TASK_LIFETIME_SECS,
            mode,
        };
        let compile_env = policy::CompileEnv {
            repo_remote,
            github_app_issuers: user_policy.issuers.github_app.keys().cloned().collect(),
            aws_sts_issuers: user_policy.issuers.aws_sts.keys().cloned().collect(),
            deny_public_sinks_after_untrusted_input: user_policy.trifecta.deny_public_sinks_after_untrusted_input,
            session: session_info,
        };
        let mut egress = EgressPolicy::compile_with(
            [(scope.as_str(), profile.egress.as_slice()), ("user", user_policy.egress.as_slice())],
            &compile_env,
        )?
        .with_mcp(&user_policy.mcp)?;
        // An external restriction overlay (AegisQ, ADR-052): forbids only.
        let overlay = crate::restrictions::load(&self.dirs).map_err(|e| format!("restriction overlay: {e}"))?;
        // Restrictions a `broker exec` request carries (ADR-058), conjoined
        // with the host's: both only narrow, in any order.
        let task = match params.execution.as_ref().and_then(|r| r.restrictions.as_ref()) {
            Some(v) => Some(crate::restrictions::task(v).map_err(|e| format!("task restrictions: {e}"))?),
            None => None,
        };
        let tier = params.execution.as_ref().map_or("broker", |r| r.isolation.as_str());
        crate::restrictions::check_tier(overlay.iter().chain(task.iter()), tier)?;
        crate::governance::check_tier(governance.as_ref(), tier)?;
        for o in overlay.iter().chain(task.iter()) {
            egress = egress.with_restrictions(o).map_err(|e| format!("restriction overlay: {e}"))?;
        }
        if let Some(g) = &governance {
            egress = egress.with_governance(g).map_err(|e| format!("governance: {e}"))?;
        }
        // Repository policy: read here on the host, used only if its exact
        // content was approved, and conjoined so it can only narrow (I4, I5).
        let repo_status =
            crate::repo_policy::status(&self.dirs, &repo_root(cwd)).map_err(|e| format!("repository policy: {e:#}"))?;
        if let crate::repo_policy::Status::Approved { toml, cedar, .. } = &repo_status {
            let entries = toml.as_ref().map(|t| t.egress.clone()).unwrap_or_default();
            egress = egress
                .with_repo_layer(&entries, cedar.as_deref(), &compile_env)
                .map_err(|e| format!("approved repository policy does not compile: {e}"))?;
        }
        // One agent session, one set of labels, whichever of its sessions
        // makes the request (ADR-038).
        let (labels_session, labels_attribution) = match kind {
            SessionKind::Agent => (id.clone(), None),
            SessionKind::McpServer(owner) => {
                egress = egress.with_labels(owner.labels.clone());
                (owner.session.clone(), Some(owner.attribution.clone()))
            }
        };
        let shadow = candidate.filter(|_| mode == policy::cedar::Mode::Shadow).map(|(sha, file)| {
            let compiled = EgressPolicy::compile_with(
                [(scope.as_str(), profile.egress.as_slice()), ("candidate", file.egress.as_slice())],
                &compile_env,
            )
            .map_err(|e| e.to_string())
            .and_then(|p| match &repo_status {
                crate::repo_policy::Status::Approved { toml, cedar, .. } => {
                    let entries = toml.as_ref().map(|t| t.egress.clone()).unwrap_or_default();
                    p.with_repo_layer(&entries, cedar.as_deref(), &compile_env).map_err(|e| e.to_string())
                }
                _ => Ok(p),
            })
            .and_then(|p| {
                overlay.iter().chain(task.iter()).try_fold(p, |p, o| p.with_restrictions(o).map_err(|e| e.to_string()))
            })
            .and_then(|p| match &governance {
                Some(g) => p.with_governance(g).map_err(|e| e.to_string()),
                None => Ok(p),
            })
            // One session, one set of labels: the candidate sees what the policy sees.
            .map(|p| p.with_labels(egress.labels().clone()));
            (sha, compiled)
        });
        let mut grants: Vec<String> =
            egress.grants().iter().map(|g| format!("{} {}:{:?}", g.id, g.pattern, g.ports)).collect();
        if let Some(o) = &overlay {
            let r = &o.restrictions;
            grants.push(format!(
                "restrictions: {}/{} ({} destinations, {}, source {})",
                r.issuer,
                r.id,
                r.allow.len(),
                o.digest,
                r.source_digest
            ));
        }
        if let Some(o) = &task {
            let r = &o.restrictions;
            grants.push(format!(
                "task restrictions: {}/{} ({} destinations, {})",
                r.issuer,
                r.id,
                r.allow.len(),
                o.digest
            ));
        }
        if let Some(g) = &governance {
            let a = &g.file.approvals;
            grants.push(format!(
                "governance: {}/{} ({} need approval, {} forbidden, {})",
                g.file.issuer,
                g.file.id,
                a.require.len(),
                a.forbid.len(),
                g.digest
            ));
        }
        if let Some(l) = &fleet {
            grants.push(format!("fleet revocations: {} ({} entries, {})", l.name(), l.file.revoked.len(), l.digest));
        }
        if repo_status != crate::repo_policy::Status::Absent {
            grants.push(format!("repo policy: {}", repo_status.describe()));
        }
        let mut warnings = Vec::new();
        match &shadow {
            Some((sha, Ok(_))) => warnings.push(format!(
                "shadow mode: candidate {sha} is evaluated and logged beside your policy; it decides nothing"
            )),
            Some((sha, Err(e))) => {
                warnings.push(format!("shadow mode: candidate {sha} does not compile ({e}); it is not evaluated"))
            }
            None => {}
        }
        if egress.is_empty() {
            warnings.push("no egress grants: every network request will be denied (empty lists deny)".into());
        }
        if let crate::repo_policy::Status::Unapproved { sha256 } = &repo_status {
            warnings.push(format!(
                "repository policy in .broker/ is not approved ({sha256}); it is ignored until you run `broker policy approve`"
            ));
        }
        if compile_env.repo_remote.is_none()
            && egress.credentials().iter().any(|c| matches!(c.kind, policy::CredKind::GitHubApp { .. }))
        {
            warnings.push("no origin remote found: rules using ${repo_remote} grant nothing in this session".into());
        }
        Ok(Assembled {
            profile,
            user_policy,
            egress,
            shadow,
            grants,
            warnings,
            identity: None,
            labels_session,
            labels_attribution,
            restrictions_digest: overlay.as_ref().map(|o| o.digest.clone()),
            repository_policy: crate::exec::repository_layer(&repo_status),
            governance_digest: governance.map(|g| g.digest),
        })
    }
}
