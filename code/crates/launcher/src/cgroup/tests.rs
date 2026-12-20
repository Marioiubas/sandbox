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
