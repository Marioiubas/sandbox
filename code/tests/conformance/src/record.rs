//! What the audit log says after a test: rows, denials, refused launches.

use crate::Harness;
use audit::{AuditEvent, DecisionResult, EventKind, Reason, SqliteRecorder};

impl Harness {
    pub fn events(&self) -> Vec<AuditEvent> {
        let db = self.home.path().join("state/audit.db");
        match SqliteRecorder::open_read_only(&db) {
            Ok(r) => r.tail(1_000_000).map(|v| v.into_iter().map(|s| s.event).collect()).unwrap_or_default(),
            Err(_) => vec![],
        }
    }

    /// I9: every row of a session carries the attribution its
    /// `session.start` row does (end user, groups, agent and its hash,
    /// task, sandbox). Returns the number of session rows checked.
    pub fn assert_attributed(&self) -> usize {
        let evs = self.events();
        let mut n = 0;
        for start in evs.iter().filter(|e| e.kind == EventKind::SessionStart) {
            assert!(start.enduser.is_some() && start.agent.is_some() && start.task.is_some(), "{start:?}");
            assert!(start.sandbox.is_some() && start.agent_sha256.is_some(), "{start:?}");
            for e in evs.iter().filter(|e| e.session == start.session) {
                let who = |e: &AuditEvent| {
                    (e.enduser.clone(), e.enduser_groups.clone(), e.agent.clone(), e.agent_sha256.clone())
                };
                assert_eq!(who(e), who(start), "{:?} {:?}", e.kind, e.detail);
                assert_eq!((&e.task, &e.sandbox), (&start.task, &start.sandbox), "{:?}", e.kind);
                n += 1;
            }
        }
        n
    }

    pub fn deny_reasons(&self) -> Vec<Reason> {
        self.events()
            .into_iter()
            // The broker's decisions: kernel-enforced denials are recorded
            // after the fact (ADR-041), several per session including the
            // shim's launch checks, and are asserted by m4_kernel_denials.
            .filter(|e| e.kind != EventKind::KernelDenied)
            .filter(|e| matches!(&e.decision, Some(d) if d.result == DecisionResult::Deny))
            .filter_map(|e| e.reason)
            .collect()
    }

    pub fn verify_audit(&self) -> Result<u64, audit::VerifyError> {
        SqliteRecorder::verify_path(&self.home.path().join("state/audit.db"))
    }

    /// Every refused launch on record, in order, by why: the reason code of
    /// a `broker exec` request, else the message its caller saw. A refusal
    /// without a reason fails the test (probe rule 3).
    pub fn refusals(&self) -> Vec<String> {
        let refused = self.events().into_iter().filter(|e| e.kind == EventKind::LaunchRefused);
        refused
            .map(|e| {
                assert_eq!(e.reason, Some(Reason::LaunchRefused), "{e:?}");
                let code = e.detail.get("execution").and_then(|x| x["failure"]["reason"].as_str());
                let why = code.or_else(|| e.detail.get("message")?.as_str()).unwrap_or_default().to_string();
                assert!(!why.is_empty(), "refused without a reason: {e:?}");
                why
            })
            .collect()
    }

    /// How every `broker exec` attempt that ran ended, in order, as its
    /// `session.stop` row says: the reason code, or its state without one.
    pub fn ends(&self) -> Vec<String> {
        let stops = self.events().into_iter().filter(|e| e.kind == EventKind::SessionStop);
        stops
            .filter_map(|e| {
                let x = e.detail.get("execution")?;
                let why = x["failure"]["reason"].as_str().or_else(|| x["state"].as_str());
                Some(why.unwrap_or_else(|| panic!("an end without a word on it: {x}")).to_string())
            })
            .collect()
    }
}
