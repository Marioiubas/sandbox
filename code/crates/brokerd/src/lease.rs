//! Expiring leases on fenced `broker exec` attempts (ADR-071).
//!
//! Fencing (ADR-068) keeps one attempt per workload on one host. It cannot
//! stop an attempt on a host the scheduler can no longer reach. A lease can:
//! the request names when the scheduler's lease lapses
//! (`lease_expires_at`), the scheduler renews it while it can reach this
//! host (`broker renew`), and the broker ends the attempt when it lapses.
//! A scheduler that hands the workload to another host only after the old
//! lease has lapsed (plus its bound on clock skew) has at most one attempt
//! running across hosts. That is the scheduler's rule; this host's part is
//! to end the attempt on time.
//!
//! Leases live in the daemon's memory: a daemon that dies takes its
//! attempts with it, and the next one sweeps what is left (ADR-063).

use std::collections::HashMap;
use std::sync::Mutex;

use audit::{AuditEvent, EventKind, Recorder};
use execspec::bounds::MAX_LEASE_SECS;

#[derive(Clone, Debug)]
struct Lease {
    fence: u64,
    expires_at: i64,
    not_after: i64,
    session_id: String,
}

/// The leases of running attempts, by workload.
#[derive(Default)]
pub struct Leases(Mutex<HashMap<(String, String), Lease>>);

impl Leases {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(String, String), Lease>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// An attempt with `fence` is starting; it holds a lease until `expires_at`.
    pub fn hold(&self, ws: &str, wl: &str, fence: u64, expires_at: i64, not_after: i64, session_id: &str) {
        let l = Lease { fence, expires_at, not_after, session_id: session_id.into() };
        self.lock().insert((ws.into(), wl.into()), l);
    }

    /// The attempt with `fence` ended; a newer attempt's lease is kept.
    pub fn release(&self, ws: &str, wl: &str, fence: u64) {
        let mut m = self.lock();
        if m.get(&(ws.into(), wl.into())).is_some_and(|l| l.fence == fence) {
            m.remove(&(ws.into(), wl.into()));
        }
    }

    /// When the lease of the attempt with `fence` lapses, if it holds one.
    pub fn expires_at(&self, ws: &str, wl: &str, fence: u64) -> Option<i64> {
        self.lock().get(&(ws.into(), wl.into())).filter(|l| l.fence == fence).map(|l| l.expires_at)
    }

    /// Whether the attempt with `fence` must end: its lease lapsed, or it
    /// holds none any more (fail closed).
    pub fn lapsed(&self, ws: &str, wl: &str, fence: u64, now: i64) -> bool {
        self.lock().get(&(ws.into(), wl.into())).is_none_or(|l| l.fence != fence || now >= l.expires_at)
    }

    /// Extend the running attempt's lease to `now + ttl` (never shortens).
    /// Refused for another fence, a lapsed lease, or past `not_after`.
    ///
    /// `record` puts the renewal on the audit record; only then is the lease
    /// extended, so an error has extended nothing (ADR-076). The leases are
    /// not locked meanwhile: a slow record must not keep other attempts'
    /// leases from being checked. A lease that lapses while it waits is not
    /// revived; its row is then followed by the attempt's `lease_expired`.
    fn renew(
        &self,
        (ws, wl, fence): (&str, &str, u64),
        ttl: i64,
        now: impl Fn() -> i64,
        record: impl FnOnce(&Lease) -> Result<(), String>,
    ) -> Result<Lease, String> {
        let offered = self.offer(ws, wl, fence, ttl, now())?;
        record(&offered)?;
        let mut m = self.lock();
        match m.get_mut(&(ws.into(), wl.into())) {
            Some(l) if l.session_id == offered.session_id && l.fence == fence && now() < l.expires_at => {
                l.expires_at = l.expires_at.max(offered.expires_at);
                Ok(offered)
            }
            _ => Err("the lease lapsed while its renewal was being recorded; the attempt is ending".into()),
        }
    }

    /// The lease as a renewal would leave it; nothing changes.
    fn offer(&self, ws: &str, wl: &str, fence: u64, ttl: i64, now: i64) -> Result<Lease, String> {
        if !(1..=MAX_LEASE_SECS).contains(&ttl) {
            return Err(format!("ttl_secs is 1 to {MAX_LEASE_SECS}"));
        }
        let m = self.lock();
        let l = m.get(&(ws.into(), wl.into())).ok_or("no running attempt of that workload holds a lease")?;
        if l.fence != fence {
            return Err(format!("the running attempt holds fence {}, not {fence}", l.fence));
        }
        if now >= l.expires_at {
            return Err("the lease has lapsed; the attempt is ending".into());
        }
        let until = now.saturating_add(ttl);
        if until > l.not_after {
            return Err(format!("a lease may not run past the request's not_after ({})", l.not_after));
        }
        Ok(Lease { expires_at: l.expires_at.max(until), ..l.clone() })
    }
}

/// A running attempt's hold on its lease, for the session loop; released
/// when dropped.
pub struct Held {
    d: std::sync::Arc<crate::session::Daemon>,
    ws: String,
    wl: String,
    fence: u64,
}

impl Held {
    /// Registers the lease of a leased `broker exec` request.
    pub fn of(
        d: std::sync::Arc<crate::session::Daemon>,
        req: Option<&execspec::ExecutionRequest>,
        session_id: &str,
    ) -> Option<Held> {
        let r = req?;
        let (fence, at) = (r.fence?, r.lease_expires_at?);
        d.leases.hold(&r.workspace_id, &r.workload_id, fence, at, r.not_after, session_id);
        Some(Held { d, ws: r.workspace_id.clone(), wl: r.workload_id.clone(), fence })
    }

    pub fn lapsed(&self) -> bool {
        self.d.leases.lapsed(&self.ws, &self.wl, self.fence, crate::clock::now())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.d.leases.release(&self.ws, &self.wl, self.fence);
    }
}

/// `exec.renew`: `{workspace_id, workload_id, fence, ttl_secs}`. Every
/// renewal is on the audit record (I9).
pub fn rpc(d: &crate::session::Daemon, p: &serde_json::Value) -> Result<serde_json::Value, String> {
    let s = |k: &str| p.get(k).and_then(|v| v.as_str()).filter(|v| !v.is_empty()).ok_or(format!("{k} is required"));
    let (ws, wl) = (s("workspace_id")?, s("workload_id")?);
    let fence = p.get("fence").and_then(|v| v.as_u64()).ok_or("fence must be a positive integer")?;
    let ttl = p.get("ttl_secs").and_then(|v| v.as_i64()).ok_or("ttl_secs must be an integer")?;
    let by = crate::dirs::passwd_user().map(|u| format!("local:{}", u.name)).unwrap_or_else(|_| "local".into());
    let l = d.leases.renew((ws, wl, fence), ttl, crate::clock::now, |l| {
        let mut ev = AuditEvent::new(EventKind::LeaseRenewed)
            .detail("workspace_id", ws)
            .detail("workload_id", wl)
            .detail("fence", fence)
            .detail("expires_at", l.expires_at)
            .detail("by", by);
        if let Ok(id) = audit::SessionId::try_from(l.session_id.clone()) {
            ev = ev.session(&id);
        }
        d.recorder.append(&ev).map(|_| ()).map_err(|e| format!("audit: {e}"))
    })?;
    Ok(serde_json::json!({ "fence": fence, "expires_at": l.expires_at }))
}

#[cfg(test)]
mod start_tests;
#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_000_000;

    impl Leases {
        /// A renewal whose row is written at once.
        fn renew_now(&self, ws: &str, wl: &str, fence: u64, ttl: i64, now: i64) -> Result<Lease, String> {
            self.renew((ws, wl, fence), ttl, || now, |_| Ok(()))
        }
    }

    /// ADR-076: no row, no extension; a lease that lapses while its row is
    /// written is not revived; and other leases are checked meanwhile.
    #[test]
    fn only_a_recorded_renewal_of_a_lease_still_held_extends_it() {
        let l = Leases::default();
        l.hold("ws", "job", 7, NOW + 10, NOW + 3600, "s1");
        let renew = |now: &dyn Fn() -> i64, rec: &dyn Fn() -> Result<(), String>| {
            l.renew(("ws", "job", 7), 60, now, |_| rec()).map(|l| l.expires_at)
        };
        assert!(renew(&|| NOW, &|| Err("disk full".into())).is_err());
        assert!(l.lapsed("ws", "job", 7, NOW + 10), "not extended");
        let clock = std::cell::Cell::new(NOW);
        let slow = || {
            assert!(!l.lapsed("ws", "job", 7, NOW + 9), "leases can be read while a row is written");
            clock.set(NOW + 10);
            Ok(())
        };
        assert!(renew(&|| clock.get(), &slow).is_err(), "it lapsed meanwhile");
        assert!(l.lapsed("ws", "job", 7, NOW + 10));
        assert_eq!(renew(&|| NOW, &|| Ok(())), Ok(NOW + 60));
        // Another attempt took its place while the row was written.
        let replaced = || {
            l.hold("ws", "job", 8, NOW + 5, NOW + 3600, "s2");
            Ok(())
        };
        assert!(renew(&|| NOW, &replaced).is_err());
        assert!(l.lapsed("ws", "job", 8, NOW + 5), "the newer attempt's lease is as it was");
    }

    #[test]
    fn a_lease_lapses_at_its_expiry_unless_renewed() {
        let l = Leases::default();
        l.hold("ws", "job", 7, NOW + 10, NOW + 3600, "s1");
        assert!(!l.lapsed("ws", "job", 7, NOW + 9));
        assert!(l.lapsed("ws", "job", 7, NOW + 10), "lapses at expires_at");
        assert_eq!(l.renew_now("ws", "job", 7, 30, NOW + 5).unwrap().expires_at, NOW + 35);
        assert!(!l.lapsed("ws", "job", 7, NOW + 34) && l.lapsed("ws", "job", 7, NOW + 35));
        // Never shortened.
        assert_eq!(l.renew_now("ws", "job", 7, 1, NOW + 6).unwrap().expires_at, NOW + 35);
    }

    #[test]
    fn renewal_is_refused_for_a_stale_fence_a_lapsed_lease_or_past_not_after() {
        let l = Leases::default();
        l.hold("ws", "job", 7, NOW + 10, NOW + 60, "s1");
        assert!(l.renew_now("ws", "job", 6, 30, NOW).is_err(), "an older lease");
        assert!(l.renew_now("ws", "job", 8, 30, NOW).is_err(), "a lease not yet started here");
        assert!(l.renew_now("ws", "other", 7, 30, NOW).is_err(), "another workload");
        assert!(l.renew_now("ws", "job", 7, 61, NOW).is_err(), "past not_after");
        assert!(l.renew_now("ws", "job", 7, 0, NOW).is_err() && l.renew_now("ws", "job", 7, 301, NOW).is_err());
        assert!(l.renew_now("ws", "job", 7, 30, NOW + 10).is_err(), "a lapsed lease is not revived");
        assert!(l.lapsed("ws", "job", 7, NOW + 10));
    }

    #[test]
    fn an_attempt_without_its_lease_counts_as_lapsed() {
        let l = Leases::default();
        assert!(l.lapsed("ws", "job", 7, NOW), "never held");
        l.hold("ws", "job", 7, NOW + 10, NOW + 60, "s1");
        l.hold("ws", "job", 8, NOW + 10, NOW + 60, "s2");
        assert!(l.lapsed("ws", "job", 7, NOW), "a newer attempt holds the workload's lease");
        l.release("ws", "job", 7);
        assert!(!l.lapsed("ws", "job", 8, NOW), "releasing the older attempt keeps the newer lease");
        l.release("ws", "job", 8);
        assert!(l.lapsed("ws", "job", 8, NOW));
    }
}
