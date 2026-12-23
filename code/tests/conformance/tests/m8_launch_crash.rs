//! A brokerd that dies while it launches a sandbox leaves no workload and no
//! working sandbox behind (ADR-063), and the next brokerd ends the one thing
//! that can remain: an init that a killed bubblewrap never woke, which runs
//! nothing. `m8_lifecycle` kills it once the workload runs;
//! these kills land between the sandbox's first process and that moment,
//! where nothing yet tied the sandbox to brokerd. The windows are small:
//! a launcher without the fixes fails this in some runs only. The certain
//! tests are `launcher`'s `crash_tests` and `shim_status`.
#![cfg(target_os = "linux")]

use conformance::Harness;
use serde_json::json;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Several at a time: the windows are far narrower on an idle machine.
const LANES: u32 = 5;
const KILLS: u32 = 10;
const STEP: Duration = Duration::from_millis(22);

/// `(pid, parent, name, command line)` of every process.
fn processes() -> Vec<(i32, i32, String, String)> {
    let mut v = Vec::new();
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse().ok()) else { continue };
        let Ok(stat) = std::fs::read_to_string(e.path().join("stat")) else { continue };
        // The name is in parentheses and may hold any character.
        let (Some(a), Some(b)) = (stat.find('('), stat.rfind(')')) else { continue };
        let mut rest = stat[b + 1..].split_whitespace();
        let (state, parent) = (rest.next().unwrap_or("Z"), rest.next().and_then(|p| p.parse().ok()));
        if state == "Z" {
            continue;
        }
        let cmd = std::fs::read(e.path().join("cmdline")).unwrap_or_default();
        v.push((pid, parent.unwrap_or(0), stat[a + 1..b].to_string(), String::from_utf8_lossy(&cmd).into_owned()));
    }
    v
}

/// The sandbox's processes: bubblewrap and `runsc` name this harness's
/// directories on their command lines. Not the CLI, and not brokerd or its
/// forked child, which has brokerd's name until it executes the sandbox.
fn sandbox(h: &Harness, ws: &Path) -> Vec<i32> {
    let (home, ws) = (h.home.path().display().to_string(), ws.display().to_string());
    processes()
        .into_iter()
        .filter(|(_, _, name, cmd)| {
            name != "broker" && !name.starts_with("brokerd") && (cmd.contains(&home) || cmd.contains(&ws))
        })
        .map(|p| p.0)
        .collect()
}

fn start(h: &Harness, ws: &Path, n: u32) -> Child {
    let policy = std::fs::read(h.config_dir().join("broker.toml")).unwrap_or_default();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let req = json!({
        "version": "broker.exec/v1", "workspace_id": "ws", "workload_id": format!("w{n}"), "attempt_id": "a",
        "argv": ["sh", "-c", "echo x >> ran; exec sleep 600"],
        "workspace": ws.display().to_string(), "isolation": conformance::tier(),
        "policy_digest": execspec::policy_digest(&policy), "not_after": now + 600,
    });
    let dir = h.config_dir().parent().unwrap().join("exec");
    std::fs::create_dir_all(&dir).unwrap();
    let (rq, rs) = (dir.join(format!("{n}.request.json")), dir.join(format!("{n}.result.json")));
    std::fs::write(&rq, serde_json::to_vec(&req).unwrap()).unwrap();
    let mut c = Command::new(&h.bins.broker);
    c.args(["exec", "--request", &rq.display().to_string(), "--result", &rs.display().to_string()])
        .current_dir(h.repo.path())
        .env("BROKER_HOME", h.home.path())
        .envs(h.daemon_env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c.spawn().unwrap()
}

/// brokerd, once it is about to launch (`false`: a process of its launch
/// thread, which may be a probe of the sandbox), or once the sandbox itself
/// runs (`true`: a bubblewrap that names the workspace, or a `runsc` that
/// names a session directory; probes do not).
fn launching(cli: &Child, h: &Harness, ws: &Path, sandbox_runs: bool) -> i32 {
    let (home, ws) = (h.home.path().display().to_string(), ws.display().to_string());
    let end = Instant::now() + Duration::from_secs(30);
    while Instant::now() < end {
        let ps = processes();
        let boss = ps.iter().find(|p| p.2 == "brokerd" && p.1 == cli.id() as i32).map(|p| p.0);
        if let Some(b) = boss
            && ps.iter().any(|p| {
                p.1 == b
                    && match sandbox_runs {
                        true => (p.2 == "bwrap" && p.3.contains(&ws)) || (p.2 == "runsc" && p.3.contains(&home)),
                        false => ["brokerd-sandbox", "bwrap", "runsc"].contains(&p.2.as_str()),
                    }
            })
        {
            return b;
        }
    }
    panic!("no sandbox started");
}

fn kill(pid: i32) {
    // SAFETY: plain kill(2) of a process this test started.
    unsafe { libc::kill(pid, libc::SIGKILL) };
}

/// Kill brokerd during `KILLS` launches; what was left, and when. Every
/// second one is timed from the sandbox itself, the others from earlier.
fn lane() -> Vec<String> {
    let h = Harness::new("version = 1\n");
    let ws_dir = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
    let ws = ws_dir.path().canonicalize().unwrap();
    let ran = || std::fs::read_to_string(ws.join("ran")).unwrap_or_default().lines().count();
    let (mut leaks, mut asleep) = (Vec::new(), Vec::new());
    for n in 0..KILLS {
        let mut cli = start(&h, &ws, n);
        let timed = n % 2 == 1;
        let brokerd = launching(&cli, &h, &ws, timed);
        asleep.retain(|p| sandbox(&h, &ws).contains(p));
        assert!(asleep.is_empty(), "the next brokerd launched before it ended what was left: {asleep:?}");
        std::thread::sleep(STEP * (n / 2));
        kill(brokerd);
        cli.wait().unwrap();
        // A child not yet executing the sandbox is not seen, so look on for
        // a while even if there is nothing at first.
        let (mut quiet, end) = (0, Instant::now() + Duration::from_secs(15));
        while quiet < 10 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(30));
            quiet = if sandbox(&h, &ws).is_empty() { quiet + 1 } else { 0 };
        }
        let left = sandbox(&h, &ws);
        // One bubblewrap without a child is an init that never woke: the
        // next brokerd's to end. One that got further has the bridge or the
        // workload below it, which `sandbox` does not see: they name nothing.
        let ps = processes();
        let never_woke = |one: i32| ps.iter().any(|p| p.0 == one && p.2 == "bwrap") && !ps.iter().any(|p| p.1 == one);
        match left.as_slice() {
            [] => {}
            [one] if never_woke(*one) => asleep = left,
            _ => {
                leaks.push(format!("{} processes, killed at {:?} (timed: {timed})", left.len(), STEP * (n / 2)));
                left.into_iter().for_each(kill);
            }
        }
    }

    // Control: with no kill the same workload runs and is seen, so the
    // kills above could have left one.
    let before = ran();
    let mut cli = start(&h, &ws, KILLS);
    let brokerd = launching(&cli, &h, &ws, true);
    let end = Instant::now() + Duration::from_secs(30);
    while ran() == before && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(ran(), before + 1, "the control workload did not run");
    assert!(!sandbox(&h, &ws).is_empty(), "the control sandbox was not seen");
    kill(brokerd);
    cli.wait().unwrap();
    leaks
}

#[test]
fn a_daemon_killed_during_a_launch_leaves_no_working_sandbox() {
    let lanes: Vec<_> = (0..LANES).map(|_| std::thread::spawn(lane)).collect();
    let leaks: Vec<_> = lanes.into_iter().flat_map(|l| l.join().unwrap()).collect();
    assert!(leaks.is_empty(), "{leaks:?}");
}
