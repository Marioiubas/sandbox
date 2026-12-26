//! One daemon per state directory (ADR-079). A daemon that is ending has
//! given up its socket and still tears sessions down and writes their
//! `session.stop`. The next one waits for it: two writers would break the
//! audit log's row numbers (I9), and the new daemon's sweep would take the
//! old one's sessions for leftovers.

use crate::dirs::BrokerDirs;
use std::fs::{File, OpenOptions, TryLockError};
use std::time::{Duration, Instant};

/// Longer than a daemon gives its sessions to end (10 s), shorter than the
/// CLI waits for a daemon to come up.
pub const WAIT: Duration = Duration::from_secs(15);

/// In the daemon's log while it waits.
pub const WAITING: &str = "waiting for another brokerd to end";

/// Held until the process ends; the kernel releases it however that happens.
#[must_use]
pub struct OnlyDaemon {
    _lock: File,
}

/// Become the only daemon for `dirs`, or fail: at once if another one is
/// serving, also one with another state directory or one so old that it takes
/// no lock; after `wait` if another one is still ending (or hangs).
pub fn take(dirs: &BrokerDirs, wait: Duration) -> anyhow::Result<OnlyDaemon> {
    use std::os::unix::fs::OpenOptionsExt;
    let p = dirs.state_dir.join("brokerd.lock");
    let lock = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&p)
        .map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?;
    let deadline = Instant::now() + wait;
    let mut said = false;
    loop {
        let locked = match lock.try_lock() {
            Ok(()) => true,
            Err(TryLockError::Error(e)) => anyhow::bail!("{}: {e}", p.display()),
            Err(TryLockError::WouldBlock) => false,
        };
        if std::os::unix::net::UnixStream::connect(dirs.ctl_sock()).is_ok() {
            anyhow::bail!("another brokerd is already listening on {}", dirs.ctl_sock().display());
        }
        if locked {
            return Ok(OnlyDaemon { _lock: lock });
        }
        if Instant::now() >= deadline {
            anyhow::bail!(
                "another brokerd still holds {} after {}s; not starting beside it",
                p.display(),
                wait.as_secs()
            );
        }
        if !said {
            said = true;
            eprintln!("brokerd: {WAITING}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fx() -> (tempfile::TempDir, BrokerDirs) {
        let d = tempfile::tempdir_in("/tmp").unwrap();
        let dirs = BrokerDirs::rooted(&d.path().canonicalize().unwrap());
        dirs.ensure().unwrap();
        (d, dirs)
    }

    #[test]
    fn the_next_daemon_waits_for_the_one_that_is_ending() {
        let (_d, dirs) = fx();
        let old = take(&dirs, Duration::ZERO).unwrap();
        std::thread::scope(|s| {
            let next = s.spawn(|| take(&dirs, Duration::from_secs(30)));
            std::thread::sleep(Duration::from_millis(200));
            assert!(!next.is_finished(), "it started beside the old one");
            drop(old);
            drop(next.join().unwrap().unwrap());
        });
    }

    /// Before it writes anything, `brokerd.pid` above all: that is the other's.
    #[test]
    fn a_daemon_does_not_start_where_another_one_serves_without_this_lock() {
        let (_d, dirs) = fx();
        let _serving = std::os::unix::net::UnixListener::bind(dirs.ctl_sock()).unwrap();
        let e = take(&dirs, Duration::from_secs(30)).err().unwrap();
        assert!(e.to_string().contains("already listening"), "{e}");
    }

    #[test]
    fn a_daemon_that_never_ends_is_not_joined() {
        let (_d, dirs) = fx();
        let _old = take(&dirs, Duration::ZERO).unwrap();
        let e = take(&dirs, Duration::from_millis(60)).err().unwrap().to_string();
        assert!(e.contains("still holds"), "{e}");
    }

    /// Two CLIs start a daemon at once: the loser does not linger.
    #[test]
    fn a_daemon_that_serves_is_not_waited_for() {
        let (_d, dirs) = fx();
        let _old = take(&dirs, Duration::ZERO).unwrap();
        let _serving = std::os::unix::net::UnixListener::bind(dirs.ctl_sock()).unwrap();
        let t = Instant::now();
        let e = take(&dirs, Duration::from_secs(30)).err().unwrap().to_string();
        assert!(e.contains("already listening") && t.elapsed() < Duration::from_secs(10), "{e}");
    }
}
