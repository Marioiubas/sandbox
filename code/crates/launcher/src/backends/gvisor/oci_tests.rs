use super::*;

const WS: &str = "/home/dev/ws";

fn policy() -> CompiledFsPolicy {
    CompiledFsPolicy {
        read_only_root: true,
        writable: vec![WS.into(), "/var/tmp/s1".into()],
        deny_read: vec![
            "/home/dev/.ssh".into(),
            "/home/dev/ws/.netrc".into(),
            "/home/dev/ws/keys".into(),
            "/etc/broker".into(),
            "/etc/missing".into(),
        ],
        deny_write: vec!["/home/dev/ws/.git/hooks".into(), "/home/dev/ws/.claude".into(), "/home/dev/.zshrc".into()],
        deny_entry: vec!["/home/dev/ws/.git".into()],
        missing_protected: vec!["/home/dev/ws/.claude".into()],
        ..Default::default()
    }
}

fn exists(p: &Path) -> Option<bool> {
    match p.to_str().unwrap() {
        "/usr"
        | "/bin"
        | "/lib"
        | "/etc"
        | "/home/dev/.ssh"
        | "/home/dev/ws/keys"
        | "/etc/broker"
        | "/home/dev/ws/.git"
        | "/home/dev/ws/.git/hooks" => Some(true),
        "/home/dev/ws/.netrc" | "/srv/tools/run" | "/home/dev/.ssh/evil" => Some(false),
        _ => None,
    }
}

fn build(argv0: &str) -> Value {
    let env = BTreeMap::from([("PATH".to_string(), "/usr/bin".to_string())]);
    config(&OciInputs {
        fs: &policy(),
        cwd: Path::new(WS),
        env: &env,
        data_sock: Path::new("/home/dev/.local/state/broker/run/s/X/data.sock"),
        shim: Path::new("/usr/lib/broker/broker-sandbox-shim"),
        shim_spec: "SPEC",
        argv: &[argv0.into(), "-c".into(), "true".into()],
        rootfs: Path::new("/s/rootfs"),
        mask: Path::new("/s/mask"),
        exists: &exists,
    })
    .unwrap()
}

/// (destination, source, mode) of every mount, in order.
fn table(v: &Value) -> Vec<(String, String, String)> {
    let s = |v: &Value| v.as_str().unwrap_or("").to_string();
    v["mounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            let mode = m["options"].as_array().map(|o| s(o.last().unwrap())).unwrap_or_default();
            (s(&m["destination"]), s(&m["source"]), mode)
        })
        .collect()
}

#[test]
fn the_guest_sees_an_allowlist_and_never_the_host_root() {
    let v = build("sh");
    let t = table(&v);
    assert_eq!(v["root"], json!({"path": "/s/rootfs", "readonly": true}));
    assert!(t.iter().all(|(d, s, _)| d != "/" && s != "/"), "{t:?}");
    // Everything writable is a tmpfs, a granted root, its `.git`, or the socket.
    for (d, s, mode) in &t {
        let writable = mode != "ro" && d != "/proc";
        let expected = s == "tmpfs" || d.starts_with(WS) || d == "/var/tmp/s1" || d.ends_with("/data.sock");
        assert!(!writable || expected, "{d} from {s} is {mode}");
    }
    // The home directory's secret is simply not there: nothing to mask.
    assert!(!t.iter().any(|(d, s, _)| d.contains(".ssh") || s.contains(".ssh")), "{t:?}");
    assert!(!v.to_string().contains("docker.sock"));
}

#[test]
fn denied_paths_beneath_a_shown_root_are_covered_after_it() {
    let t = table(&build("sh"));
    let at = |d: &str, s: &str, m: &str| {
        t.iter().position(|x| (x.0.as_str(), x.1.as_str(), x.2.as_str()) == (d, s, m)).unwrap_or_else(|| {
            panic!("no mount {d} from {s} {m} in {t:#?}");
        })
    };
    let ws = at(WS, WS, "rw");
    assert!(at("/home/dev/ws/.git", "/home/dev/ws/.git", "rw") > ws);
    assert!(
        at("/home/dev/ws/.git/hooks", "/home/dev/ws/.git/hooks", "ro")
            > at("/home/dev/ws/.git", "/home/dev/ws/.git", "rw")
    );
    assert!(at("/home/dev/ws/.claude", "/home/dev/ws/.claude", "ro") > ws, "a placeholder is read-only");
    assert!(at("/home/dev/ws/.netrc", "/s/mask", "ro") > ws);
    assert!(at("/home/dev/ws/keys", "tmpfs", "ro") > ws);
    assert!(at("/etc/broker", "tmpfs", "ro") > at("/etc", "/etc", "ro"));
    assert!(!t.iter().any(|x| x.0 == "/etc/missing"), "nothing to cover");
    assert!(t.last().unwrap().0.ends_with("/data.sock"));
}

#[test]
fn a_program_outside_the_system_is_shown_alone_and_a_denied_one_is_not() {
    let t = table(&build("/srv/tools/run"));
    assert!(t.contains(&("/srv/tools/run".into(), "/srv/tools/run".into(), "ro".into())));
    assert!(!t.iter().any(|x| x.0 == "/srv/tools"), "not its directory");
    let t = table(&build("/home/dev/.ssh/evil"));
    assert!(!t.iter().any(|x| x.0.contains(".ssh")), "{t:?}");
}

#[test]
fn no_privilege_is_granted_and_the_command_goes_through_the_shim() {
    let v = build("sh");
    let p = &v["process"];
    assert_eq!(p["noNewPrivileges"], true);
    for set in ["bounding", "effective", "inheritable", "permitted", "ambient"] {
        assert_eq!(p["capabilities"][set], json!([]), "{set}");
    }
    assert_eq!(p["args"], json!(["/usr/lib/broker/broker-sandbox-shim", "--spec", "SPEC", "--", "sh", "-c", "true"]));
    let ns: Vec<&str> =
        v["linux"]["namespaces"].as_array().unwrap().iter().map(|n| n["type"].as_str().unwrap()).collect();
    assert_eq!(ns, ["pid", "network", "ipc", "uts", "mount"]);
}

/// A device named here would be served by the host's driver without any flag
/// (runsc registers VFIO and TPU drivers for what the list names), and a
/// hook is how a GPU toolkit adds one (ADR-089).
#[test]
fn no_host_device_is_named_to_the_guest() {
    let v = build("/bin/sh");
    let keys = |v: &Value| {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort_unstable();
        k
    };
    assert_eq!(keys(&v), ["hostname", "linux", "mounts", "ociVersion", "process", "root"]);
    assert_eq!(keys(&v["linux"]), ["namespaces"]);
    for (dst, src, _) in table(&v) {
        assert!(!src.starts_with("/dev"), "{dst} shows the guest {src}");
    }
}

#[test]
fn the_boundary_flags_are_constant() {
    let a = runsc_args(Path::new("/s/runsc"), Path::new("/s/bundle"), "ID");
    let a: Vec<&str> = a.iter().map(|x| x.to_str().unwrap()).collect();
    assert_eq!(
        a,
        [
            "--rootless",
            "--root",
            "/s/runsc",
            "--network=none",
            "--platform=systrap",
            "--host-uds=open",
            "--directfs=false",
            "--overlay2=none",
            "--ignore-cgroups",
            "run",
            "--bundle",
            "/s/bundle",
            "--pass-fd",
            "3:3",
            "ID",
        ]
    );
}

#[cfg(unix)]
#[test]
fn a_path_or_argument_that_is_not_utf8_is_refused() {
    use std::os::unix::ffi::OsStringExt;
    let bad = OsString::from_vec(vec![b'/', 0xff]);
    let env = BTreeMap::new();
    let mk = |argv: &[OsString], cwd: &Path| {
        config(&OciInputs {
            fs: &policy(),
            cwd,
            env: &env,
            data_sock: Path::new("/d"),
            shim: Path::new("/usr/lib/broker/broker-sandbox-shim"),
            shim_spec: "SPEC",
            argv,
            rootfs: Path::new("/r"),
            mask: Path::new("/m"),
            exists: &exists,
        })
    };
    assert!(mk(&["sh".into()], Path::new(WS)).is_ok());
    assert!(mk(&["sh".into(), bad.clone()], Path::new(WS)).is_err());
    assert!(mk(&["sh".into()], Path::new(&bad)).is_err());
}

/// ADR-085: somebody else's directory below a shown one is covered, and the
/// workspace inside it is bound back in after that.
#[test]
fn a_hidden_directory_is_covered_before_the_workspace_in_it() {
    let fs = CompiledFsPolicy {
        writable: vec!["/usr/t/a/ws".into()],
        hidden: vec!["/usr/t/a".into(), "/usr/t/b".into(), "/srv/c".into()],
        ..Default::default()
    };
    let v = config(&OciInputs {
        fs: &fs,
        cwd: Path::new("/usr/t/a/ws"),
        env: &BTreeMap::new(),
        data_sock: Path::new("/s/data.sock"),
        shim: Path::new("/usr/lib/broker/broker-sandbox-shim"),
        shim_spec: "SPEC",
        argv: &["true".into()],
        rootfs: Path::new("/s/rootfs"),
        mask: Path::new("/s/mask"),
        exists: &|p| p.starts_with("/usr").then_some(true),
    })
    .unwrap();
    let t = table(&v);
    let at = |d: &str| t.iter().position(|m| m.0 == d);
    assert!(at("/usr") < at("/usr/t/a") && at("/usr/t/a") < at("/usr/t/a/ws") && at("/usr/t/b").is_some(), "{t:?}");
    assert_eq!(t[at("/usr/t/b").unwrap()].1, "tmpfs");
    assert_eq!(at("/srv/c"), None, "nothing shows it");
}
