//! Revocations as a running attempt sees them (ADR-076). One made while the
//! attempt starts, runs or ends counts for it, however soon it expires and
//! whatever the clock does: a revocation's time to live limits which later
//! starts are refused, not which running attempts it ends. Later is what
//! begins after it was asked for; for that the clock decides, here as at
//! admission.

use super::{Scope, Subject};
use crate::dirs::BrokerDirs;
use policy::fleet::{Stop, Target};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

/// From when to when a revocation counts.
#[derive(Clone, Copy)]
pub(crate) struct Term {
    pub asked: Instant,
    pub not_after: i64,
}

pub(crate) enum Made {
    Scope(Scope, Term),
    Capabilities(Vec<String>),
    /// Not a revocation: one that could not be recorded. What runs in this
    /// scope, or under one of these capabilities, ends, and nothing later is
    /// refused (ADR-077).
    Stopped(Scope),
    StoppedCapabilities(Vec<String>),
    /// Not one either: an attempt took this fence of `(workspace, workload)`,
    /// so older ones are superseded (ADR-068).
    Fence(String, String, u64),
    /// What a new list of the fleet names and the one before did not
    /// (ADR-086), and the same of one that could not be recorded.
    Fleet(Vec<Stop>),
    FleetStopped(Vec<Stop>),
}

/// What was revoked while anything watched, oldest first. Entries no live
/// watch is entitled to any more are dropped.
struct Log {
    made: VecDeque<(PathBuf, Made)>,
    /// How many were dropped: the position of the first one kept.
    dropped: usize,
    /// Where the live watches start, and how many start there.
    from: BTreeMap<usize, usize>,
}

impl Log {
    const fn new() -> Self {
        Log { made: VecDeque::new(), dropped: 0, from: BTreeMap::new() }
    }

    fn add(&mut self, dir: &Path, made: Made) {
        if !self.from.is_empty() {
            self.made.push_back((dir.to_path_buf(), made));
        }
    }

    fn enter(&mut self) -> usize {
        let at = self.dropped + self.made.len();
        *self.from.entry(at).or_default() += 1;
        at
    }

    fn leave(&mut self, at: usize) {
        if let Some(n) = self.from.get_mut(&at) {
            *n -= 1;
            if *n == 0 {
                self.from.remove(&at);
            }
        }
        let keep = self.from.keys().next().copied().unwrap_or(self.dropped + self.made.len());
        self.made.drain(..keep - self.dropped);
        self.dropped = keep;
    }

    fn since(&self, at: usize) -> impl Iterator<Item = &(PathBuf, Made)> {
        self.made.iter().skip(at - self.dropped)
    }
}

static LOG: Mutex<Log> = Mutex::new(Log::new());

fn log() -> MutexGuard<'static, Log> {
    LOG.lock().unwrap_or_else(|p| p.into_inner())
}

/// A revocation is in force, or could not be recorded: called before
/// [`super::revoking`] is released, and perhaps once more later.
pub(crate) fn note(dirs: &BrokerDirs, made: Made) {
    log().add(&dirs.state_dir, made);
}

/// Everything revoked from its creation on.
pub struct Watch {
    from: usize,
    state_dir: PathBuf,
    /// When that was, also by the wall clock.
    began: (Instant, i64),
}

/// Taken before an attempt is admitted, so nothing falls between that check
/// and this.
pub fn watch(dirs: &BrokerDirs) -> Watch {
    // The time first, so that nothing seems to have been asked for before.
    let began = (Instant::now(), crate::exec::now());
    Watch { from: log().enter(), state_dir: dirs.state_dir.clone(), began }
}

impl Watch {
    fn any(&self, f: impl Fn(&Made) -> bool) -> bool {
        log().since(self.from).any(|(dir, m)| *dir == self.state_dir && f(m))
    }

    /// Whether a revocation counts for what began when this watch did. If that
    /// was before it was asked for, always. What began later counts by the
    /// clock, as at admission: its row or its file may have taken so long that
    /// it had run out by then (ADR-088).
    fn within(&self, t: &Term) -> bool {
        self.began.0 <= t.asked || self.began.1 < t.not_after
    }

    /// Whether `s`, or one of the capabilities it `held`, was revoked since.
    pub fn saw(&self, s: &Subject, held: &[String]) -> bool {
        self.any(|m| match m {
            Made::Scope(scope, term) => scope.matches(s) && self.within(term),
            Made::Capabilities(ids) => ids.iter().any(|id| held.contains(id)),
            _ => false,
        })
    }

    /// Whether a revocation that covers `s`, or one of the capabilities it
    /// `held`, was asked for since and could not be recorded.
    pub fn stopped(&self, s: &Subject, held: &[String]) -> bool {
        self.any(|m| match m {
            Made::Stopped(scope) => scope.matches(s),
            Made::StoppedCapabilities(ids) => ids.iter().any(|id| held.contains(id)),
            _ => false,
        })
    }

    /// Whether a newer attempt of `(ws, wl)` took the fence since from one
    /// that has `fence`.
    pub fn superseded(&self, ws: &str, wl: &str, fence: Option<u64>) -> bool {
        self.any(|m| matches!(m, Made::Fence(w, l, n) if w == ws && l == wl && fence.is_none_or(|f| *n > f)))
    }
}

impl Watch {
    /// Whether a list of the fleet that came into force since covers `t`.
    pub fn fleet(&self, t: &Target) -> bool {
        self.any(|m| matches!(m, Made::Fleet(l) if l.iter().any(|s| s.covers(t))))
    }

    /// The same for one that could not be recorded.
    pub fn fleet_stopped(&self, t: &Target) -> bool {
        self.any(|m| matches!(m, Made::FleetStopped(l) if l.iter().any(|s| s.covers(t))))
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        log().leave(self.from);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A host that is never idle keeps no more than its oldest watch needs.
    #[test]
    fn the_log_keeps_what_a_live_watch_may_ask_for() {
        let mut l = Log::new();
        let add = |l: &mut Log, id: &str| l.add(Path::new("/s"), Made::Capabilities(vec![id.into()]));
        add(&mut l, "nobody watches");
        let a = l.enter();
        add(&mut l, "1");
        let b = l.enter();
        add(&mut l, "2");
        let c = l.enter();
        assert_eq!([a, b, c].map(|w| l.since(w).count()), [2, 1, 0]);
        l.leave(b);
        assert_eq!((l.made.len(), l.since(a).count()), (2, 2), "the oldest still needs both");
        l.leave(a);
        assert_eq!((l.made.len(), l.since(c).count()), (0, 0));
        add(&mut l, "3");
        assert_eq!(l.since(c).count(), 1);
        l.leave(c);
        assert!(l.made.is_empty() && l.from.is_empty());
    }
}
