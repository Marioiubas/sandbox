//! The gate between what revokes and what decides (ADR-076).

use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

static GATE: RwLock<()> = RwLock::new(());

/// What revocations decide, as one step to them (ADR-076): held from an
/// attempt's last look for a revocation until its result is on record, and
/// from an approval's checks until it is granted. So no result or grant
/// falls inside or after a revocation that it did not see. Several may hold
/// it at once. Never twice by one thread. Whoever writes a state file takes
/// that file's lock first; nobody waits for a file's lock while holding this
/// (ADR-088). It comes before every other lock but the one that lists of the
/// fleet take turns with, which nobody asks for while holding this.
pub fn deciding() -> RwLockReadGuard<'static, ()> {
    GATE.read().unwrap_or_else(|p| p.into_inner())
}

/// The other side of [`deciding`]: held from a revocation's row until it is
/// in force (and while a claimed fence is made known, which supersedes an
/// attempt).
pub fn revoking() -> Revoking {
    Revoking {
        _gate: GATE.write().unwrap_or_else(|p| p.into_inner()),
        #[cfg(test)]
        _after: tests::After,
    }
}

/// Holds the gate alone until it is dropped.
#[must_use = "the gate is released at once"]
pub struct Revoking {
    _gate: RwLockWriteGuard<'static, ()>,
    /// Dropped after the gate, so its hook runs once that is released.
    #[cfg(test)]
    _after: tests::After,
}

#[cfg(test)]
pub(crate) use tests::AFTER_GATE;

#[cfg(test)]
mod tests {
    use crate::revocation::{Scope, Subject, is_revoked, revoke};

    thread_local! {
        /// Runs once, right after this thread released [`super::revoking`].
        pub(crate) static AFTER_GATE: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    }

    pub(super) struct After;

    impl Drop for After {
        fn drop(&mut self) {
            if let Some(hook) = AFTER_GATE.take() {
                hook();
            }
        }
    }

    /// Whoever was waiting for the gate looks at the record next. A revocation
    /// that is held only after it lets go is missed by them (ADR-088).
    #[test]
    fn a_revocation_is_in_force_when_the_gate_is_released() {
        let d = tempfile::tempdir().unwrap();
        let dirs = crate::dirs::BrokerDirs::rooted(&d.path().canonicalize().unwrap());
        dirs.ensure().unwrap();
        let rec = audit::SqliteRecorder::open(&dirs.audit_db()).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let (d2, now) = (dirs.clone(), crate::clock::now());
        AFTER_GATE.set(Some(Box::new(move || {
            let job = Subject { session_id: "01S", exec: Some(("ws", "job", "a1")) };
            tx.send(is_revoked(&d2, &job, now)).unwrap();
        })));
        let scope = Scope::Workload { workspace_id: "ws".into(), workload_id: "job".into(), attempt_id: None };
        revoke(&dirs, &rec, scope, None, "local:u", 60, now).unwrap();
        assert!(rx.try_recv().unwrap(), "the gate was released before it was in force");
    }
}
