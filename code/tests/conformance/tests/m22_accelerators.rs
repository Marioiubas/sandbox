//! Phase 22 (ADR-089): the ways to an accelerator that `m10_accelerators`
//! does not ask about. A session gets none of them:
//! - macOS: the drivers of the GPU, the Neural Engine, the video encoder and
//!   decoder and the image units; the services that do such work for a
//!   caller; OpenCL; a hardware video encoder. The drivers are not even
//!   asked: the refusal is the sandbox's, not theirs.
//! - Linux: no device node anywhere, not only in `/dev`: every other mount
//!   is `nodev`, so a node on a disk does not open a device.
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
    for (name, rc) in v["services"].as_object().unwrap() {
        assert_ne!(rc, 0, "a session reached the service {name}");
    }
    assert_eq!(v["opencl_gpus"], 0, "{v}");
    assert_ne!(v["encoder"], 0, "a session got a hardware video encoder: {v}");
}

#[cfg(target_os = "linux")]
#[test]
fn no_mount_of_a_session_opens_a_device_node() {
    let h = Harness::new("version = 1\n");
    let r = h.sh("cat /proc/self/mountinfo");
    assert_eq!(r.code, 0, "{r:?}");
    let mut seen = 0;
    for l in r.stdout.lines() {
        // id parent major:minor root mount-point options ...
        let f: Vec<&str> = l.split(' ').collect();
        if f[4].starts_with("/dev/") {
            // bubblewrap's own few: null, zero, full, random, urandom, tty,
            // the terminals and shared memory.
            let n = f[4].split('/').nth(2).unwrap();
            let own = ["null", "zero", "full", "random", "urandom", "tty", "pts", "shm", "console", "mqueue"];
            assert!(own.contains(&n), "a node of the host in a session: {l}");
        } else {
            assert!(f[5].split(',').any(|o| o == "nodev"), "device nodes work under {}: {l}", f[4]);
            seen += 1;
        }
    }
    assert!(seen > 0, "{r:?}");
}
