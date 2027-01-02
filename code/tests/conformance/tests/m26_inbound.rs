//! A workload that may be reached (ADR-095), end to end: whoever connects to
//! the scheduler's socket reaches one port inside the sandbox; nobody does
//! unless the host's policy says so; the workload gains no way out.

use audit::EventKind;
use conformance::Harness;
use execspec::{ExecutionResult, FailureReason, State};
use serde_json::{Value, json};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const ON: &str = "version = 1\n[inbound]\nallow = true\n";
const PORT: u16 = 8080;

struct Fx {
    h: Harness,
    d: tempfile::TempDir,
}

impl Fx {
    fn new(policy: &str) -> Fx {
        let d = tempfile::Builder::new().prefix("in.").tempdir_in("/tmp").unwrap();
        for s in ["ws", "x"] {
            std::fs::create_dir(d.path().join(s)).unwrap();
        }
        Fx { h: Harness::new(policy), d }
    }

    fn ws(&self) -> PathBuf {
        self.d.path().join("ws").canonicalize().unwrap()
    }

    fn x(&self, name: &str) -> PathBuf {
        self.d.path().join("x").join(name)
    }

    fn listen(&self, name: &str) -> (PathBuf, UnixListener) {
        let p = self.x(name);
        let l = UnixListener::bind(&p).unwrap();
        (p, l)
    }

    fn request(&self, script: &str) -> Value {
        let policy = std::fs::read(self.h.config_dir().join("broker.toml")).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        json!({
            "version": "broker.exec/v1", "workspace_id": "ws", "workload_id": "svc", "attempt_id": "t",
            "argv": ["sh", "-c", script], "workspace": self.ws().display().to_string(),
            "isolation": conformance::tier(), "policy_digest": execspec::policy_digest(&policy),
            "not_after": now + 600, "inbound": { "port": PORT },
        })
    }

    /// `broker exec`, holding `fd` as descriptor 9 when there is one.
    fn start(&self, tag: &str, req: &Value, fd: Option<&dyn AsRawFd>) -> Child {
        std::fs::write(self.x(&format!("{tag}.req")), req.to_string()).unwrap();
        let mut c = Command::new(&self.h.bins.broker);
        c.args(["exec", "--request"]).arg(self.x(&format!("{tag}.req"))).arg("--result").arg(self.x(tag));
        c.env("BROKER_HOME", self.h.home.path()).env("BROKER_DAEMON_IDLE_SECS", "3").stdin(Stdio::null());
        c.envs(self.h.daemon_env.iter().map(|(k, v)| (k, v)));
        if let Some(fd) = fd.map(|f| f.as_raw_fd()) {
            c.args(["--inbound-fd", "9"]);
            // SAFETY: dup2 is async-signal-safe; the copy is not close-on-exec.
            unsafe {
                c.pre_exec(move || if libc::dup2(fd, 9) < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) })
            };
        }
        c.spawn().unwrap()
    }

    fn result(&self, tag: &str) -> ExecutionResult {
        serde_json::from_slice(&std::fs::read(self.x(tag)).expect("a result")).unwrap()
    }

    fn refused(&self, tag: &str, req: &Value, fd: Option<&dyn AsRawFd>) -> FailureReason {
        self.start(tag, req, fd).wait().unwrap();
        let r = self.result(tag);
        assert_eq!(r.state, State::Refused, "{tag}: {r:?}");
        r.failure.unwrap().reason
    }

    fn probe(&self) -> String {
        self.h.bins.probe.display().to_string()
    }
}

/// What a caller gets: the first byte, and the answer to `say`.
fn call(sock: &Path, say: &[u8]) -> std::io::Result<(u8, Vec<u8>)> {
    use std::io::{Read, Write};
    let mut c = UnixStream::connect(sock)?;
    c.set_read_timeout(Some(Duration::from_secs(20)))?;
    let mut first = [0];
    c.read_exact(&mut first)?;
    let mut answer = Vec::new();
    if first[0] == execspec::inbound::TAKEN {
        c.write_all(say)?;
        c.shutdown(std::net::Shutdown::Write)?;
        c.read_to_end(&mut answer)?;
    }
    Ok((first[0], answer))
}

fn within(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < end, "never: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn possible() -> bool {
    cfg!(target_os = "linux") && conformance::tier() == "broker"
}

fn offered(f: &Fx) -> bool {
    let caps: Value = serde_json::from_str(f.h.broker(&["capabilities", "--json"]).stdout.trim()).unwrap();
    caps["features"].as_array().unwrap().contains(&json!(execspec::features::INBOUND))
}

/// Where it cannot be done it is not offered, and is refused rather than run
/// without.
#[test]
fn a_host_that_cannot_says_so() {
    if possible() {
        return;
    }
    let f = Fx::new(ON);
    assert!(!offered(&f));
    let (_, l) = f.listen("s");
    assert_eq!(f.refused("r", &f.request("touch ran"), Some(&l)), FailureReason::InboundUnsupported);
    assert!(!f.ws().join("ran").exists());
}

#[test]
fn a_way_in_is_off_unless_the_policy_says_so_and_needs_its_socket() {
    if !possible() {
        return;
    }
    let f = Fx::new("version = 1\n");
    let (_, l) = f.listen("s");
    assert!(!offered(&f));
    assert_eq!(f.refused("off", &f.request("touch ran"), Some(&l)), FailureReason::InboundDenied);
    assert!(format!("{:?}", f.h.refusals()).contains("inbound_denied"), "{:?}", f.h.refusals());

    let f2 = Fx::new(ON);
    assert!(offered(&f2));
    let req = f2.request("touch ran");
    let edit = |port: Value| {
        let mut r = req.clone();
        r["inbound"] = json!({ "port": port });
        r
    };
    let mut without = req.clone();
    without.as_object_mut().unwrap().remove("inbound");
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let cases: [(&str, &Value, Option<&dyn AsRawFd>); 6] = [
        ("no-socket", &req, None),
        ("no-inbound", &without, Some(&l)),
        ("tcp", &req, Some(&tcp)),
        ("low", &edit(json!(80)), Some(&l)),
        ("bridge", &edit(json!(3128)), Some(&l)),
        ("zero", &edit(json!(0)), Some(&l)),
    ];
    for (tag, r, fd) in cases {
        assert_eq!(f2.refused(tag, r, fd), FailureReason::InvalidRequest, "{tag}");
    }
    assert!(!f.ws().join("ran").exists() && !f2.ws().join("ran").exists());
}

/// Callers are told when nobody listens yet, then served, many at once; the
/// port and the labels are on record; the workload holds nothing of it, and
/// nobody can connect once it has ended.
#[test]
fn callers_reach_the_workload_and_only_while_it_runs() {
    if !possible() {
        return;
    }
    let f = Fx::new(ON);
    let (sock, l) = f.listen("s");
    let script = format!(
        "for d in /proc/self/fd/*; do readlink $d; done > fds; while [ ! -e go ]; do sleep 0.05; done; exec {} serve {PORT}",
        f.probe()
    );
    let mut cli = f.start("r", &f.request(&script), Some(&l));
    // From here on it is the sandbox's alone.
    drop(l);
    within("it starts", || f.ws().join("fds").exists() || cli.try_wait().unwrap().is_some());
    assert!(cli.try_wait().unwrap().is_none(), "{:?}", f.result("r"));
    assert_eq!(call(&sock, b"").unwrap(), (execspec::inbound::NOBODY, vec![]), "nothing listens yet");
    std::fs::write(f.ws().join("go"), "").unwrap();
    within("it listens", || call(&sock, b"hi").unwrap() == (execspec::inbound::TAKEN, b"echo:hi".to_vec()));
    std::thread::scope(|s| {
        for i in 0..100 {
            let sock = &sock;
            s.spawn(move || {
                let say = vec![i as u8; 100_000];
                let (first, answer) = call(sock, &say).unwrap();
                assert!(first == execspec::inbound::TAKEN && answer[5..] == say[..], "caller {i}");
            });
        }
    });
    let fds = std::fs::read_to_string(f.ws().join("fds")).unwrap();
    assert!(!fds.contains("socket:"), "the workload holds a socket: {fds}");

    let start = f.h.events().into_iter().find(|e| e.kind == EventKind::SessionStart).unwrap();
    assert_eq!(start.detail["execution"]["inbound"]["port"], PORT);
    let labels: Vec<Value> =
        f.h.events()
            .iter()
            .filter(|e| e.kind == EventKind::SessionLabel && e.detail["cause"] == "inbound")
            .map(|e| e.detail["label"].clone())
            .collect();
    assert_eq!(labels, ["untrusted_input", "external_effect"]);

    // Its scheduler is gone: so is the workload, and the way in with it.
    cli.kill().unwrap();
    cli.wait().unwrap();
    within("the way in closes", || UnixStream::connect(&sock).is_err());
    f.h.verify_audit().unwrap();
}

/// If it cannot be started the workload is not run without it (I2).
#[test]
fn a_way_in_that_fails_refuses_the_launch() {
    if !possible() {
        return;
    }
    let mut f = Fx::new(ON);
    f.h = Harness::with_daemon_env(ON, &[("BROKER_FAULT_INJECT", "inbound")]);
    let (sock, l) = f.listen("s");
    let mut cli = f.start("r", &f.request("touch ran"), Some(&l));
    drop(l);
    cli.wait().unwrap();
    assert_eq!(f.result("r").failure.unwrap().reason, FailureReason::LaunchRefused);
    assert!(!f.ws().join("ran").exists());
    within("nobody holds the socket", || UnixStream::connect(&sock).is_err());
}

/// With a way in there is still no way out, and what passes connections on
/// is out of the workload's reach.
#[test]
fn the_workload_gains_nothing_it_can_use() {
    if !possible() {
        return;
    }
    let f = Fx::new(ON);
    let (sock, l) = f.listen("s");
    let host = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let host = host.local_addr().unwrap().port();
    let p = f.probe();
    let script = format!(
        "{p} serve {PORT} & sleep 0.3; for a in 'tcp 1.1.1.1 443' 'tcp 127.0.0.1 {host}' 'tcp 169.254.169.254 80' \
         'unix {}' helpers; do {p} $a; echo \"rc $?\"; done > out 2>&1",
        sock.display()
    );
    let mut cli = f.start("r", &f.request(&script), Some(&l));
    cli.wait().unwrap();
    let out = std::fs::read_to_string(f.ws().join("out")).unwrap();
    let codes: Vec<&str> = out.lines().filter(|l| l.starts_with("rc ")).collect();
    assert_eq!(codes, ["rc 10"; 5], "{out}");
    assert_eq!(f.result("r").state, State::Succeeded, "{:?}", f.result("r"));
}
