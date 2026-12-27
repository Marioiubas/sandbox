//! What a daemon does with the state earlier ones left, once the socket is
//! its own and before it serves anyone.

use super::Server;

impl Server {
    /// An error means that this daemon must not serve.
    pub(super) fn take_over(&self) -> anyhow::Result<()> {
        // First, and whatever comes after: nothing supervises these.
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
        // What the audit record says was revoked is in force before anything
        // is admitted, or this daemon does not serve (ADR-076).
        let (rec, now) = (&self.daemon.recorder, crate::clock::now());
        let restored = crate::revocation::recover(&self.daemon.dirs, rec, now)
            .and_then(|n| Ok(n + crate::delegation::recover(&self.daemon.dirs, rec, now)?))
            .map_err(|e| anyhow::anyhow!("the revocations on the audit record cannot be put in force: {e}"))?;
        if restored > 0 {
            eprintln!("brokerd: put {restored} revocation(s) from the audit record back in force");
        }
        Ok(())
    }
}
