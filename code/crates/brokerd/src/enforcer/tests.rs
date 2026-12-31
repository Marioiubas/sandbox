use super::*;

/// As `wait` would say, and it still can.
#[test]
fn how_a_child_ended_is_known_before_it_is_waited_for() {
    for script in ["exit 0", "exit 7", "exit 255", "kill -KILL $$", "kill -TERM $$"] {
        let mut c = std::process::Command::new("sh").args(["-c", script]).spawn().unwrap();
        let how = ended(c.id());
        let waited = crate::session_util::exited_from(c.wait());
        assert_eq!((how.code, how.signal), (waited.code, waited.signal), "{script}");
        assert!(how.code.is_some() != how.signal.is_some(), "{script}: {how:?}");
    }
}

/// ADR-093: a stopped process has not ended. It may go on; and one that is
/// stopped and then killed, as sessions are on macOS, was killed.
#[test]
fn a_stopped_child_has_not_ended() {
    for (then, code, signal) in [("CONT", Some(7), None), ("KILL", None, Some(libc::SIGKILL))] {
        let script = format!("(sleep 0.5; kill -{then} $$) & kill -STOP $$; exit 7");
        let mut c = std::process::Command::new("sh").args(["-c", &script]).spawn().unwrap();
        let how = ended(c.id());
        c.wait().unwrap();
        assert_eq!((how.code, how.signal), (code, signal), "{then}");
    }
}

/// Neither finding all of a session's processes nor another thread that
/// does so for one that ended holds up the end of the others (ADR-081).
#[test]
fn slow_kills_hold_up_nobody_else() {
    use std::os::unix::process::CommandExt;
    let d = tempfile::tempdir().unwrap();
    let enforcer = Arc::new(Enforcer::default());
    let start = |n: usize, secs: u64| {
        let child = std::process::Command::new("sleep").arg("60").process_group(0).spawn().unwrap();
        let watch = crate::revocation::watch(&crate::dirs::BrokerDirs::rooted(d.path()));
        let guard = enforcer.guard(Terms::new(watch, &n.to_string(), None, vec![], Default::default())).unwrap();
        let pid = child.id();
        guard.arm(pid, move || {
            std::thread::sleep(Duration::from_secs(secs));
            // SAFETY: plain kill(2) on this test's own child.
            unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
        });
        (child, guard)
    };
    // Stopped or ended; it stays to be waited for.
    let halted = |pid: u32| {
        let how = libc::WEXITED | libc::WSTOPPED | libc::WNOHANG | libc::WNOWAIT;
        // SAFETY: waitid(2) writes one siginfo_t, for which zero is valid.
        unsafe {
            let mut i: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(libc::P_PID, pid as libc::id_t, &mut i, how) == 0 && i.si_pid() != 0
        }
    };
    let (ending, mut all) = (start(0, 3), (1..4).map(|n| start(n, 3)).collect::<Vec<_>>());
    std::thread::scope(|s| {
        s.spawn(|| ending.1.disarm());
        // All at once: one that has to end a moment later waits for one kill.
        // No look starts meanwhile, and one under way is over by then.
        let watched = enforcer.watched();
        std::thread::sleep(Duration::from_millis(200));
        for (_, g) in &all {
            g.session.cause.set(Cause::Caller).unwrap();
        }
        drop(watched);
        enforcer.wake();
        let told = Instant::now();
        while !all.iter().all(|(c, _)| halted(c.id())) && told.elapsed() < Duration::from_secs(12) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(told.elapsed() < Duration::from_secs(2), "{:?}", told.elapsed());
    });
    all.push(ending);
    for (mut child, guard) in all {
        drop(guard);
        child.wait().unwrap();
    }
}

fn session(terms: Terms) -> Arc<Session> {
    let (process, began) = (Mutex::new(Process::None), OnceLock::new());
    Arc::new(Session { terms, process, began, ended: OnceLock::new(), cause: OnceLock::new() })
}

/// A launch that is refused after its process has started lets go of it: that
/// is no normal end, so what works for it gets no time after it (ADR-080).
#[test]
fn only_a_session_that_ended_by_itself_leaves_time_to_what_works_for_it() {
    let d = tempfile::tempdir().unwrap();
    let enforcer = Arc::new(Enforcer::default());
    let terms = |id| {
        let watch = crate::revocation::watch(&crate::dirs::BrokerDirs::rooted(d.path()));
        Terms::new(watch, id, None, Vec::new(), Default::default())
    };
    for (by_itself, over) in [(true, None), (false, Some(Cause::Refused))] {
        let mut child = std::process::Command::new("sleep").arg(if by_itself { "0" } else { "60" }).spawn().unwrap();
        let pid = child.id();
        let guard = enforcer.guard(terms("agent")).unwrap();
        guard.arm(pid, move || {
            // SAFETY: plain kill(2) on this test's own child, not waited for yet.
            unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        });
        let agent = guard.session();
        if by_itself {
            agent.wait(pid);
        }
        guard.disarm();
        drop(guard);
        child.wait().unwrap();
        assert_eq!(session(terms("server").serving(agent)).over(), over, "by itself: {by_itself}");
    }
}

/// ADR-081: whatever its relay waits for, and not before.
#[test]
fn what_works_for_a_session_ends_20_s_after_it() {
    let d = tempfile::tempdir().unwrap();
    let terms = |id| {
        let watch = crate::revocation::watch(&crate::dirs::BrokerDirs::rooted(d.path()));
        Terms::new(watch, id, None, Vec::new(), Default::default())
    };
    for (secs, over) in [(None, None), (Some(17), None), (Some(20), Some(Cause::Served))] {
        let agent = session(terms("agent"));
        if let Some(s) = secs {
            agent.ended.set(Instant::now().checked_sub(Duration::from_secs(s)).unwrap()).unwrap();
        }
        let server = session(terms("server").serving(agent.clone()));
        assert_eq!(server.over(), over, "{secs:?}");
        assert_eq!(agent.over(), None);
    }
}
