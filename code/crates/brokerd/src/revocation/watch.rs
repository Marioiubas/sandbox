//! Revocations as a running attempt sees them (ADR-076). One made while the
//! attempt starts, runs or ends counts for it, however soon it expires and
//! whatever the clock does: a revocation's time to live limits which later
//! starts are refused, not which running attempts it ends.

use super::{Scope, Subject};
use crate::dirs::BrokerDirs;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

pub(crate) enum Made {
    Scope(Scope),
    Capabilities(Vec<String>),
    /// Not a revocation: one that could not be recorded. What runs in this
    /// scope ends, and nothing later is refused (ADR-077).
    Stopped(Scope),
}

/// What was revoked while anything watched, oldest first.
struct Log {
    made: Vec<(PathBuf, Made)>,
    watching: usize,
}

static LOG: Mutex<Log> = Mutex::new(Log { made: Vec::new(), watching: 0 });

fn log() -> MutexGuard<'static, Log> {
    LOG.lock().unwrap_or_else(|p| p.into_inner())
}

/// A revocation is on the audit record, or could not be: called before [`super::revoking`]
/// is released.
pub(crate) fn note(dirs: &BrokerDirs, made: Made) {
    let mut l = log();
    if l.watching > 0 {
        l.made.push((dirs.state_dir.clone(), made));
    }
}

/// Everything revoked from its creation on.
pub struct Watch {
    from: usize,
    state_dir: PathBuf,
}

/// Taken before an attempt is admitted, so nothing falls between that check
/// and this.
pub fn watch(dirs: &BrokerDirs) -> Watch {
    let mut l = log();
    l.watching += 1;
    Watch { from: l.made.len(), state_dir: dirs.state_dir.clone() }
}

impl Watch {
    /// Whether `s`, or one of the capabilities it `held`, was revoked since.
    pub fn saw(&self, s: &Subject, held: &[String]) -> bool {
        log().made[self.from..].iter().any(|(dir, m)| {
            *dir == self.state_dir
                && match m {
                    Made::Scope(scope) => scope.matches(s),
                    Made::Capabilities(ids) => ids.iter().any(|id| held.contains(id)),
                    Made::Stopped(_) => false,
                }
        })
    }

    /// Whether a revocation that covers `s` was asked for since and could
    /// not be recorded.
    pub fn stopped(&self, s: &Subject) -> bool {
        (log().made[self.from..].iter())
            .any(|(dir, m)| *dir == self.state_dir && matches!(m, Made::Stopped(scope) if scope.matches(s)))
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let mut l = log();
        l.watching -= 1;
        // Indices into it are only held by watches.
        if l.watching == 0 {
            l.made.clear();
        }
    }
}
