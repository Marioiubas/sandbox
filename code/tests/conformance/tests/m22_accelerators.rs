//! Phase 22 (ADR-089): the ways to an accelerator that `m10_accelerators`
//! does not ask about. A session gets none of them:
//! - macOS: the drivers of the GPU, the Neural Engine, the video encoder and
//!   decoder and the image units; the services that do such work for a
//!   caller; OpenCL; a hardware video encoder. The drivers are not even
//!   asked: the refusal is the sandbox's, not theirs.
//! - Linux: no device node anywhere, not only in `/dev`: every other mount
//!   it can reach is `nodev`, so a node on a disk does not open a device.
//!   gVisor does not know `nodev`. There a node opens only what the Sentry
//!   itself implements, so the test asks which nodes there are.
//!
//! What this does not show, and ADR-089 does not claim: anything about how
//! an accelerator keeps its users apart. No session is given one.

use conformance::Harness;

#[cfg(target_os = "macos")]
#[test]
fn a_session_reaches_no_accelerator_driver_or_service() {
    use serde_json::Value;
    /// `kIOReturnNotPermitted`: what the sandbox answers.
    const NOT_PERMITTED: &str = "0xe00002e2";

    let h = Harness::new("version = 1\n");
    let probe = include_str!("../probes/accel_reach.py");
    std::fs::write(h.repo_path().join("accel_reach.py"), probe).unwrap();
    let out = std::process::Command::new("python3")
        .args(["-I", "accel_reach.py", "--host"])
        .current_dir(h.repo_path())
        .output()
        .unwrap();
    let host: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"));
    println!("host: {host}");
    // The control: a kind of connection that does not exist is refused by
    // the driver itself, so its answer can be told from the sandbox's.
    let asked = host["drivers"]["IOSurfaceRoot:0x4d"].as_str().unwrap();
    assert!(asked != "absent" && asked != NOT_PERMITTED, "the control shows nothing: {host}");

    let inside = h.sh("python3 -I accel_reach.py");
    let v: Value = serde_json::from_str(inside.stdout.trim()).unwrap_or_else(|e| panic!("{e}: {inside:?}"));
    println!("session: {v}");
    assert!(v.get("errors").is_none(), "the probe itself must work: {v}");
    let drivers = v["drivers"].as_object().unwrap();
    assert!(drivers.values().any(|r| r != "absent"), "no driver found: {v}");
    for (name, r) in drivers {
        assert!(r == "absent" || r == NOT_PERMITTED, "a session reached the driver {name}: {r}");
    }
    // 1100: refused by the sandbox. One that does not exist answers 1102.
    for (name, rc) in v["services"].as_object().unwrap() {
        assert_eq!(rc, 1100, "a session may ask for the service {name}");
    }
    assert_eq!(v["opencl_gpus"], 0, "{v}");
    // A virtual machine may have no encoder at all; then this shows nothing.
    if host["encoder"] == 0 {
        assert_ne!(v["encoder"], 0, "a session got a hardware video encoder: {v}");
    }
}

/// Per mount point, whether device nodes are dead on it. It asks the kernel
/// about the path as it is seen here: the table still lists the host's
/// mounts that the session's own `/dev` and `/proc` cover. Then every device
/// node in `/dev`, each by its own `lstat`: bubblewrap mounts a node over a
/// plain file, and a directory listing (so `find -type c`) shows that file.
#[cfg(target_os = "linux")]
const NODEV: &str = r#"
import os, stat
points = [l.split(" ")[4].encode().decode("unicode_escape") for l in open("/proc/self/mountinfo")]
for p in sorted(set(points + ["/", ".", "/tmp"])):
    try:
        f = os.statvfs(p).f_flag
    except OSError:
        continue  # covered, or not to be reached from here
    print(int(bool(f & os.ST_NODEV)), p)
print("---")
def fail(e):
    raise e
for d, dirs, files in os.walk("/dev", onerror=fail):
    for p in (os.path.join(d, n) for n in dirs + files):
        m = os.lstat(p).st_mode
        if stat.S_ISCHR(m) or stat.S_ISBLK(m):
            print(p)
"#;

#[cfg(target_os = "linux")]
#[test]
fn no_mount_of_a_session_opens_a_device_node() {
    let h = Harness::new("version = 1\n");
    std::fs::write(h.repo_path().join("nodev.py"), NODEV).unwrap();
    // The control: the host's own /dev is a mount where nodes work.
    let out = std::process::Command::new("python3").args(["-I", "nodev.py"]).current_dir(h.repo_path()).output();
    let host = String::from_utf8(out.unwrap().stdout).unwrap();
    // (A node of the host's may go away while it is listed: then only the
    // part after `---` is short, and that is not looked at.)
    assert!(host.lines().any(|l| l == "0 /dev"), "the control shows nothing: {host}");

    let r = h.sh("python3 -I nodev.py && echo --- && ls -A /dev");
    assert_eq!(r.code, 0, "{r:?}");
    let parts: Vec<&str> = r.stdout.split("---\n").collect();
    let [mounts, nodes, dev] = parts[..] else { panic!("{r:?}") };
    println!("session mounts:\n{mounts}session /dev: {}\nnodes: {}", dev.replace('\n', " "), nodes.replace('\n', " "));
    let gvisor = conformance::tier() == "container";
    if gvisor {
        // Asked for on /tmp, and not reported. Once it is, ask here as well.
        assert!(mounts.lines().any(|l| l == "0 /tmp"), "gVisor reports nodev now: {mounts}");
    } else {
        for point in ["/", ".", "/tmp"] {
            assert!(mounts.lines().any(|l| l == format!("1 {point}")), "device nodes work on {point}: {mounts}");
        }
        for l in mounts.lines().filter(|l| l.starts_with("0 ")) {
            // bubblewrap's own few nodes are mounts of their own.
            assert!(l.starts_with("0 /dev/"), "device nodes work on a mount of a session: {l}");
        }
    }
    let mut files = vec!["null", "zero", "full", "random", "urandom", "tty", "console", "ptmx"];
    let mut other = vec!["pts", "shm", "fd", "stdin", "stdout", "stderr", "core"];
    if gvisor {
        // Its own FUSE and TUN, not the host's; `char` holds links by number.
        files.extend(["fuse", "net/tun"]);
        other.extend(["char", "net"]);
    }
    for n in dev.split_whitespace() {
        assert!(files.contains(&n) || other.contains(&n), "not the sandbox's own: /dev/{n}");
    }
    for n in ["/dev/null", "/dev/zero", "/dev/urandom", "/dev/tty"] {
        assert!(nodes.lines().any(|l| l == n), "the listing misses {n}: {nodes}");
    }
    for n in nodes.split_whitespace().map(|n| n.trim_start_matches("/dev/")) {
        assert!(files.contains(&n) || n.starts_with("pts/"), "a device node that is not the sandbox's own: /dev/{n}");
    }
}
