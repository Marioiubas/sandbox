use super::*;

#[test]
fn own_path_takes_only_the_unified_hierarchy() {
    assert_eq!(own_path("0::/user.slice/app.slice/run-x.scope\n").unwrap(), "/user.slice/app.slice/run-x.scope");
    assert!(own_path("").is_err());
    assert!(own_path("12:pids:/x\n0::/y\n").is_err(), "hybrid hierarchy refused");
    assert!(own_path("1:name=systemd:/x\n").is_err());
    assert!(own_path("0::relative\n").is_err());
    assert!(own_path("0::/a/../b\n").is_err());
}

#[test]
fn flat_keyed_files_parse() {
    let ev = "low 0\nhigh 0\nmax 3\noom 1\noom_kill 2\n";
    assert_eq!(keyed(ev, "oom_kill"), Some(2));
    assert_eq!(keyed(ev, "max"), Some(3));
    assert_eq!(keyed(ev, "missing"), None);
    assert_eq!(keyed("populated 0\nfrozen 0\n", "populated"), Some(0));
}

#[test]
fn cpu_max_is_quota_per_100ms() {
    assert_eq!(cpu_max(1000), "100000 100000");
    assert_eq!(cpu_max(250), "25000 100000");
    assert_eq!(cpu_max(2500), "250000 100000");
}

#[test]
fn support_refuses_what_is_not_delegated() {
    let ubuntu_22 = Support { memory: true, pids: true, cpu: false, kill: true, detail: String::new() };
    let ask = |memory_bytes, processes, cpu_millicores| Aggregate { memory_bytes, processes, cpu_millicores };
    assert_eq!(ubuntu_22.covers(&ask(Some(1 << 30), Some(64), None)), Ok(()));
    assert_eq!(ubuntu_22.covers(&ask(None, None, Some(500))), Err("cpu_millicores"));
    assert_eq!(Support::default().covers(&ask(Some(1), None, None)), Err("session_memory_bytes"));
    assert_eq!(Support::default().covers(&ask(None, Some(8), None)), Err("processes"));
    assert_eq!(Support::default().covers(&Aggregate::default()), Ok(()));
    assert!(Aggregate::default().is_empty());
}

/// ADR-081: a killed process that waits for its disk keeps its cgroup
/// populated. Killing it does not wait for that; a teardown does, for as long
/// as it lasts and 2 s at most. A directory with a cgroup's files stands in.
#[test]
fn only_a_teardown_waits_for_what_was_killed() {
    use std::time::{Duration, Instant};
    let d = tempfile::tempdir().unwrap();
    let file = |n: &str| d.path().join(n);
    for (n, text) in [("cgroup.procs", ""), ("cgroup.kill", ""), ("cgroup.events", "populated 1\nfrozen 0\n")] {
        std::fs::write(file(n), text).unwrap();
    }
    let cg = std::mem::ManuallyDrop::new(SessionCgroup::at(d.path()).unwrap());
    let took = |f: &dyn Fn()| {
        let t = Instant::now();
        f();
        t.elapsed()
    };
    assert!(took(&|| cg.kill()) < Duration::from_millis(500));
    assert_eq!(std::fs::read_to_string(file("cgroup.kill")).unwrap(), "1");
    let t = took(&|| assert!(!cg.kill_and_wait(), "it is still there"));
    assert!(t >= Duration::from_secs(2) && t < Duration::from_secs(8), "{t:?}");
    std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            std::fs::write(file("e"), "populated 0\nfrozen 0\n").unwrap();
            std::fs::rename(file("e"), file("cgroup.events")).unwrap();
        });
        let t = took(&|| assert!(cg.kill_and_wait(), "it is gone"));
        assert!(t >= Duration::from_millis(250), "it did not wait: {t:?}");
    });
}
