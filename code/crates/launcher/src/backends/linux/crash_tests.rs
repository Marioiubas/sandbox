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
            // A way in as well: it must not hide from the bridge that the
            // shim is gone, nor stay itself.
            let to = Path::new(pid_file).with_extension("sock");
            let way_in = std::os::unix::net::UnixListener::bind(&to).unwrap();
            // SAFETY: a number this process does not use.
            unsafe { libc::dup2(way_in.as_raw_fd(), crate::shim::INBOUND_FD) };
            drop(way_in);
            super::inner::bridge::start(port.parse().unwrap(), Path::new("/nonexistent")).unwrap();
            super::inner::inbound::start(port.parse().unwrap()).unwrap();
            let me = format!(" {} ", std::process::id());
            let helpers = std::fs::read_dir("/proc").unwrap().flatten().filter_map(|e| {
                let stat = std::fs::read_to_string(e.path().join("stat")).ok()?;
                let parent = stat.rsplit(')').next()?.get(2..)?;
                parent.starts_with(&me).then(|| e.file_name().into_string().unwrap())
            });
            std::fs::write(pid_file, helpers.collect::<Vec<_>>().join(" ")).unwrap();
            if role == "shim-agent" {
                super::inner::helper::agent_starts();
            }
            // SAFETY: ends at once, as a killed or panicking shim would.
            unsafe { libc::_exit(0) };
        }
        // No room for a thread: the helper cannot do its work.
        "no-room" => {
            let pages = std::fs::read_to_string("/proc/self/statm").unwrap();
            let size: u64 = pages.split(' ').next().unwrap().parse::<u64>().unwrap() * 4096;
            let l = libc::rlimit { rlim_cur: size + (512 << 10), rlim_max: size + (512 << 10) };
            // SAFETY: one rlimit struct, for this process.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &l) }, 0);
            let r = super::inner::helper::start("helper", 2, || ());
            // SAFETY: ends at once.
            unsafe {
                libc::_exit(if r.is_err_and(|e| e.to_string().contains("before it was ready")) { 42 } else { 1 })
            };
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
fn the_helpers_end_with_a_shim_that_started_no_agent() {
    let dir = tempfile::tempdir().unwrap();
    let port = || TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let listens = |p: u16| TcpStream::connect(("127.0.0.1", p)).is_ok();
    let accepts = |s: &Path| std::os::unix::net::UnixStream::connect(s).is_ok();
    let shim = |role: &str| {
        let (p, f) = (port(), dir.path().join(role));
        assert!(run_as(role, &format!("{p} {}", f.display())).wait().unwrap().success());
        let pids: Vec<i32> = std::fs::read_to_string(&f).unwrap().split(' ').map(|p| p.parse().unwrap()).collect();
        assert_eq!(pids.len(), 2, "the bridge and the way in");
        (p, f.with_extension("sock"), pids)
    };
    let (p, way_in, pids) = shim("shim-gone");
    let gone = within(Duration::from_secs(5), || !listens(p) && !accepts(&way_in));
    pids.iter().for_each(|p| end(*p));
    assert!(gone, "a helper outlived the shim");

    // Control: with an agent they stay, although the shim's process is gone.
    let (p, way_in, pids) = shim("shim-agent");
    std::thread::sleep(Duration::from_millis(500));
    let stays = [listens(p), accepts(&way_in)];
    pids.iter().for_each(|p| end(*p));
    assert_eq!(stays, [true, true], "a helper left the agent without its proxy or its way in");
}

/// The launch is refused (I2), not started without it.
#[test]
fn a_helper_that_cannot_run_is_an_error_of_the_start() {
    assert_eq!(run_as("no-room", "").wait().unwrap().code(), Some(42));
}

/// Helpers count towards the session's limit on processes. However many
/// callers there are, the way in takes no more of it.
#[test]
fn callers_cost_the_session_no_processes() {
    let dir = tempfile::tempdir().unwrap();
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let f = dir.path().join("pids");
    assert!(run_as("shim-agent", &format!("{port} {}", f.display())).wait().unwrap().success());
    let pids: Vec<i32> = std::fs::read_to_string(&f).unwrap().split(' ').map(|p| p.parse().unwrap()).collect();
    // The bridge answers at the port, and closes: its callers stay.
    let callers: Vec<_> = (0..60)
        .map(|_| {
            let mut c = std::os::unix::net::UnixStream::connect(f.with_extension("sock")).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut b = [0];
            c.read_exact(&mut b).unwrap();
            (c, b[0])
        })
        .collect();
    let tasks = |p: &i32| std::fs::read_dir(format!("/proc/{p}/task")).map_or(0, |d| d.count());
    // The watch on the shim has ended by now.
    let few = within(Duration::from_secs(5), || pids.iter().all(|p| tasks(p) == 1));
    let now: Vec<usize> = pids.iter().map(tasks).collect();
    pids.iter().for_each(|p| end(*p));
    assert!(callers.iter().all(|(_, b)| *b == super::inner::inbound::TAKEN));
    assert!(few, "{now:?} threads for {} callers", callers.len());
}
