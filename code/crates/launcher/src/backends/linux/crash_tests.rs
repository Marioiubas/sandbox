//! What a launch leaves behind when a process it depends on dies at the
//! worst moment, one case per link of the chain brokerd → sandbox → shim →
//! bridge. The end-to-end race (`m8_launch_crash`) hits these windows only
//! now and then; these tests hold them open.
//!
//! The dying process is this test program run again, as [`role`].

use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const ROLE: &str = "LAUNCHER_CRASH_ROLE";
const ARG: &str = "LAUNCHER_CRASH_ARG";

fn run_as(role: &str, arg: &str) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "backends::linux::crash_tests::role", "--ignored"])
        .env(ROLE, role)
        .env(ARG, arg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

/// Not a test: the process that dies.
#[test]
#[ignore = "run by the tests below"]
fn role() {
    let Ok(role) = std::env::var(ROLE) else { return };
    let arg = std::env::var(ARG).unwrap();
    match role.as_str() {
        // brokerd, launching a sandbox that arms no signal of its own and
        // never reports: bubblewrap before its first instruction.
        "brokerd" => {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", "echo $$ > \"$0.t\"; mv \"$0.t\" \"$0\"; exec sleep 600", &arg]);
            let null = || std::fs::File::options().read(true).write(true).open("/dev/null").unwrap().into();
            let _ = crate::backends::spawn::spawn_with_status(
                c,
                [null(), null(), null()],
                None,
                None,
                Duration::from_secs(60),
            );
        }
        // The shim, ending without an agent, or handing over to one.
        "shim-gone" | "shim-agent" => {
            super::inner::bridge::start(arg.parse().unwrap(), Path::new("/nonexistent")).unwrap();
            if role == "shim-agent" {
                super::inner::bridge::agent_starts();
            }
            // SAFETY: ends at once, as a killed or panicking shim would.
            unsafe { libc::_exit(0) };
        }
        r => panic!("{r}"),
    }
}

fn within(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + limit;
    while Instant::now() < end {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    done()
}

/// Running, and not a zombie nobody has reaped.
fn alive(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|s| s.rsplit(')').next().is_some_and(|r| !r.trim_start().starts_with('Z')))
}

#[test]
fn a_sandbox_dies_with_brokerd_before_it_arms_its_own_signal() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("pid");
    let mut brokerd = run_as("brokerd", f.to_str().unwrap());
    assert!(within(Duration::from_secs(30), || f.exists()), "nothing was launched");
    let pid: i32 = std::fs::read_to_string(&f).unwrap().trim().parse().unwrap();
    assert!(alive(pid), "control: it runs while brokerd does");
    brokerd.kill().unwrap();
    brokerd.wait().unwrap();
    let gone = within(Duration::from_secs(5), || !alive(pid));
    if !gone {
        // SAFETY: plain kill(2) of the process this test started.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    assert!(gone, "it outlived brokerd");
}

#[test]
fn the_bridge_ends_with_a_shim_that_started_no_agent() {
    let port = || TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let listens = |p: u16| TcpStream::connect(("127.0.0.1", p)).is_ok();
    let p = port();
    assert!(run_as("shim-gone", &p.to_string()).wait().unwrap().success());
    assert!(within(Duration::from_secs(5), || !listens(p)), "the bridge outlived the shim");

    // Control: with an agent it stays, although the shim's process is gone.
    let p = port();
    assert!(run_as("shim-agent", &p.to_string()).wait().unwrap().success());
    std::thread::sleep(Duration::from_millis(500));
    assert!(listens(p), "the bridge left the agent without its proxy");
    let exe = std::env::current_exe().unwrap();
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        // The bridge is not dumpable, so its command line identifies it.
        let cmd = std::fs::read(e.path().join("cmdline")).unwrap_or_default();
        let ours = cmd.starts_with(exe.as_os_str().as_encoded_bytes()) && cmd.ends_with(b"role\0--ignored\0");
        if let (true, Some(pid)) = (ours, e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()))
            && std::fs::read_to_string(e.path().join("stat")).is_ok_and(|s| s.contains(") S 1 "))
        {
            // SAFETY: plain kill(2) of the bridge this test started.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
}
