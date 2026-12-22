//! What a launch leaves behind when a process it depends on dies at the
//! worst moment: a `bwrap` that had not woken its init, and a shim that
//! started no agent. The end-to-end race (`m8_launch_crash`) hits these windows only
//! now and then; these tests hold them open.
//!
//! The dying process is this test program run again, as [`role`].

use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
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
        // The shim, ending without an agent, or handing over to one.
        "shim-gone" | "shim-agent" => {
            // Ours to find, although it forks twice to leave us.
            // SAFETY: plain prctl(2).
            unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) };
            let (port, pid_file) = arg.split_once(' ').unwrap();
            super::inner::bridge::start(port.parse().unwrap(), Path::new("/nonexistent")).unwrap();
            let me = format!(" {} ", std::process::id());
            let bridge = std::fs::read_dir("/proc").unwrap().flatten().find_map(|e| {
                let stat = std::fs::read_to_string(e.path().join("stat")).ok()?;
                let parent = stat.rsplit(')').next()?.get(2..)?;
                parent.starts_with(&me).then(|| e.file_name().into_string().unwrap())
            });
            std::fs::write(pid_file, bridge.expect("the bridge")).unwrap();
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

fn end(pid: i32) {
    // SAFETY: plain kill(2) of a process this test started.
    unsafe { libc::kill(pid, libc::SIGKILL) };
}

/// bubblewrap clones its init, then wakes it. Killed in between, it leaves
/// the init asleep for good: the init's own copy of the wake-up descriptor
/// keeps the read from ever ending, and it has not armed a signal yet.
/// `--userns-block-fd` holds bubblewrap at exactly that point.
#[test]
fn the_sweep_ends_an_init_that_a_killed_bubblewrap_never_woke() {
    let session = tempfile::tempdir().unwrap();
    let sock = session.path().join("data.sock");
    std::fs::write(&sock, "").unwrap();
    let (mut info, info_w) = std::io::pipe().unwrap();
    let (block_r, _never_written) = std::io::pipe().unwrap();
    let mut cmd = Command::new("/usr/bin/bwrap");
    cmd.args(["--unshare-user", "--unshare-pid", "--die-with-parent", "--ro-bind", "/", "/", "--bind"])
        .args([&sock, &sock])
        .args(["--info-fd", "200", "--userns-block-fd", "201", "/bin/sleep", "600"])
        .stdin(Stdio::null());
    let fds = [(info_w.as_raw_fd(), 200), (block_r.as_raw_fd(), 201)];
    // SAFETY: dup2 is async-signal-safe; the copies are not close-on-exec.
    unsafe {
        cmd.pre_exec(move || {
            fds.iter().try_for_each(|(from, to)| {
                if libc::dup2(*from, *to) < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
            })
        })
    };
    let mut bwrap = cmd.spawn().unwrap();
    drop(info_w);
    let (mut said, mut b) = (String::new(), [0]);
    while !said.contains('}') && info.read(&mut b).unwrap() == 1 {
        said.push(b[0] as char);
    }
    let digits = |s: &str| s.chars().skip_while(|c| !c.is_ascii_digit()).take_while(char::is_ascii_digit).collect();
    let init: String = digits(&said);
    let init: i32 = init.parse().unwrap_or_else(|_| panic!("bubblewrap did not start: {said:?}"));

    // Named like the sandbox, or naming its directory, but not both.
    let named = |arg0: &str, dir: &Path| {
        let mut c = Command::new("/bin/sh");
        c.arg0(arg0).args(["-c", "sleep 600; :"]).arg(dir.join("data.sock"));
        c.process_group(0).spawn().unwrap()
    };
    let elsewhere = tempfile::tempdir().unwrap();
    let mut others = [named("bwrap", elsewhere.path()), named("sh", session.path())];

    bwrap.kill().unwrap();
    bwrap.wait().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let left = alive(init);
    let swept = crate::reap::sweep_session_dir(session.path());
    let gone = within(Duration::from_secs(5), || !alive(init));
    end(init);
    let spared = others.iter().all(|c| alive(c.id() as i32));
    for c in &mut others {
        end(-(c.id() as i32));
        c.wait().unwrap();
    }
    assert!(left, "control: bubblewrap left its init asleep");
    assert_eq!(swept, [init]);
    assert!(gone, "the sweep left it");
    assert!(spared, "the sweep killed a process that is not the sandbox");
    assert!(crate::reap::sweep_session_dir(session.path()).is_empty(), "nothing is left to sweep");
}

#[test]
fn the_bridge_ends_with_a_shim_that_started_no_agent() {
    let dir = tempfile::tempdir().unwrap();
    let port = || TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let listens = |p: u16| TcpStream::connect(("127.0.0.1", p)).is_ok();
    let shim = |role: &str| {
        let (p, f) = (port(), dir.path().join(role));
        assert!(run_as(role, &format!("{p} {}", f.display())).wait().unwrap().success());
        (p, std::fs::read_to_string(f).unwrap().parse::<i32>().unwrap())
    };
    let (p, bridge) = shim("shim-gone");
    let gone = within(Duration::from_secs(5), || !listens(p));
    end(bridge);
    assert!(gone, "the bridge outlived the shim");

    // Control: with an agent it stays, although the shim's process is gone.
    let (p, bridge) = shim("shim-agent");
    std::thread::sleep(Duration::from_millis(500));
    let stays = listens(p);
    end(bridge);
    assert!(stays, "the bridge left the agent without its proxy");
}
