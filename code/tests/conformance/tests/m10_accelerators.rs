//! Phase 10 (ADR-065): what the standard tier gives a session of the host's
//! accelerators. The answer is nothing, and this measures it on each OS:
//! - macOS: Metal finds no device in a session. The Seatbelt profile
//!   denies by default and never allows `iokit-open`, so the GPU's IOKit
//!   user client is unreachable. The same probe on the host finds the GPU
//!   and allocates on it (recorded, not required: a CI VM may have none).
//!   Metal needs more than the driver, so this alone does not show that the
//!   driver is closed; `m22_accelerators` asks the drivers themselves.
//! - Linux: the session's `/dev` is bubblewrap's minimal one, so no
//!   accelerator device node (`nvidia*`, `dri`, `kfd`, `accel`) exists in it,
//!   whatever the host has.
//!
//! What this does not show, and ADR-065 does not claim: anything about
//! device isolation, sharing, memory separation or reset. No device is
//! given to a session, so there is nothing to isolate.

use conformance::Harness;
use serde_json::Value;

fn caps(h: &Harness) -> Value {
    let out = h.broker(&["capabilities", "--json"]);
    assert_eq!(out.code, 0, "{out:?}");
    serde_json::from_str(&out.stdout).unwrap()
}

/// Capabilities report the host inventory and, for every tier, `none`.
#[test]
fn capabilities_report_no_exposure_for_any_tier() {
    let h = Harness::new("version = 1\n");
    let c = caps(&h);
    assert!(c["features"].as_array().unwrap().iter().any(|f| f == "accelerators/v1"), "{c}");
    let a = &c["accelerators"];
    let report = execspec::accelerators::Report::parse(a.to_string().as_bytes()).unwrap();
    for t in c["isolation"].as_array().unwrap() {
        assert_eq!(a["exposure"][t.as_str().unwrap()], "none", "{a}");
    }
    assert!(report.exposure.values().all(|e| *e == execspec::accelerators::Exposure::None));
    println!("accelerator report: {a}");
}

#[cfg(target_os = "macos")]
#[test]
fn a_session_finds_no_gpu() {
    let h = Harness::new("version = 1\n");
    let probe = include_str!("../probes/metal_probe.py");
    std::fs::write(h.repo_path().join("metal_probe.py"), probe).unwrap();
    let host = std::process::Command::new("python3").args(["-I", "metal_probe.py"]).current_dir(h.repo_path()).output();
    let host = host.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    println!("host: {host}");
    let inside = h.sh("python3 -I metal_probe.py");
    let v: Value = serde_json::from_str(inside.stdout.trim()).unwrap_or_else(|e| panic!("{e}: {inside:?}"));
    assert!(v.get("error").is_none(), "the probe itself must work, so a false is Metal's answer: {inside:?}");
    assert_eq!(v["device"], false, "a session reached the GPU: {inside:?}");
}

#[cfg(target_os = "linux")]
#[test]
fn a_session_has_no_accelerator_device_nodes() {
    let h = Harness::new("version = 1\n");
    let r = h.sh("ls -A /dev; echo ---; ls -A /dev/dri /dev/accel 2>&1; true");
    assert_eq!(r.code, 0, "{r:?}");
    let (top, sub) = r.stdout.split_once("---").unwrap();
    for n in top.split_whitespace() {
        assert!(
            !(n.starts_with("nvidia") || n == "kfd" || n == "dri" || n == "accel"),
            "accelerator node /dev/{n} in a session: {r:?}"
        );
    }
    assert!(!sub.contains("card") && !sub.contains("render"), "{r:?}");
    println!("session /dev: {}", top.split_whitespace().collect::<Vec<_>>().join(" "));
}
