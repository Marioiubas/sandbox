//! What is left of an attempt that is over (ADR-080), end to end with the
//! real binaries and sandbox: the pinned MCP servers that work for it, and
//! its lease while brokerd waits for its audit log or hashes inputs
//! (ADR-078).

use audit::EventKind;
use conformance::{Harness, ProbeResult};
use execspec::{ExecutionResult, FailureReason, State};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn secs(t: SystemTime) -> f64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs_f64()
}

fn now() -> f64 {
    secs(SystemTime::now())
}

fn wait_until(t: f64) {
    std::thread::sleep(Duration::from_secs_f64((t - now()).max(0.0)));
}

fn until(what: &str, ok: impl FnMut() -> bool) {
    within(60, what, ok);
}

fn within(secs: u64, what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !ok() {
        assert!(Instant::now() < deadline, "not in time: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

struct Lab {
    h: Harness,
    _ws_dir: tempfile::TempDir,
    ws: PathBuf,
    /// Writable to the MCP server only, which beats there while it works.
    work: PathBuf,
}

impl Lab {
    fn new(daemon_env: &[(&str, &str)]) -> Self {
        let h = Harness::with_daemon_env("version = 1\n", daemon_env);
        let ws_dir = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
        let ws = ws_dir.path().canonicalize().unwrap();
        // Not under /tmp: on Linux the server's sandbox has its own.
        let tag = h.home.path().file_name().unwrap().to_string_lossy().to_string();
        let work = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("mcp-work-{tag}"));
        std::fs::create_dir_all(&work).unwrap();
        let work = work.canonicalize().unwrap();
        Lab { h, _ws_dir: ws_dir, ws, work }
    }

    /// Pin the server `work`, and leave a call to it in the workspace.
    fn with_server(self) -> Self {
        let server = self.h.bins.broker.parent().unwrap().join("fake-mcp-server");
        let work = self.work.display();
        self.h.set_config(&format!(
            "version = 1\n[mcp.work]\ncommand = [\"{}\", \"--work-dir\", \"{work}\"]\nwritable = [\"{work}\"]\n",
            server.display()
        ));
        let init =
            json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}});
        let frames = [
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": init}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "work", "arguments": {}}}),
        ];
        let lines: Vec<String> = frames.iter().map(|f| format!("{f}\n")).collect();
        std::fs::write(self.h.repo.path().join("first.jsonl"), lines[..2].concat()).unwrap();
        std::fs::write(self.ws.join("call.jsonl"), lines.concat()).unwrap();
        let connect = format!("{} mcp connect work < first.jsonl > /dev/null", self.h.bins.broker.display());
        self.sh_in_time(&connect);
        let r = self.h.broker(&["mcp", "approve", "work"]);
        assert_eq!(r.code, 0, "{r:?}");
        self
    }

    /// `script` in a session, with a limit from outside of it: a process that
    /// waits for a pipe another one holds in the kernel gets no signal, so its
    /// own alarm does not end it (T17), and nobody here waits for it.
    fn sh_in_time(&self, script: &str) -> ProbeResult {
        let mut cli = self.h.spawn_sh(script);
        let deadline = Instant::now() + Duration::from_secs(90);
        while cli.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                // Without its caller the session is ended.
                cli.kill().unwrap();
                let out = [so_far(cli.stdout.take().unwrap()), so_far(cli.stderr.take().unwrap())];
                panic!("no end within 90 s: {script}\nstdout and stderr until then: {out:?}");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        ProbeResult::from(cli.wait_with_output().unwrap())
    }

    /// Calls `work`, then waits for `done` in the workspace.
    fn caller(&self) -> String {
        let stub = format!("{} mcp connect work", self.h.bins.broker.display());
        format!(
            "(cat call.jsonl; sleep 600) | {stub} > /dev/null 2> stub.err & while [ ! -e done ]; do sleep 0.05; done"
        )
    }

    fn start(&self, attempt: &str, script: &str, with: Value) -> (Child, PathBuf) {
        let policy = std::fs::read(self.h.config_dir().join("broker.toml")).unwrap();
        let mut req = json!({
            "version": "broker.exec/v1", "workspace_id": "ws", "workload_id": "wl", "attempt_id": attempt,
            "argv": ["sh", "-c", script], "workspace": self.ws, "isolation": conformance::tier(),
            "policy_digest": execspec::policy_digest(&policy), "not_after": now() as i64 + 600,
        });
        for (k, v) in with.as_object().unwrap() {
            req[k] = v.clone();
        }
        let dir = self.h.config_dir().parent().unwrap().join("exec");
        std::fs::create_dir_all(&dir).unwrap();
        let (rq, rs) = (dir.join(format!("{attempt}.request.json")), dir.join(format!("{attempt}.result.json")));
        std::fs::write(&rq, serde_json::to_vec(&req).unwrap()).unwrap();
        let mut c = Command::new(&self.h.bins.broker);
        c.args(["exec", "--request", &rq.display().to_string(), "--result", &rs.display().to_string()])
            .current_dir(self.h.repo.path())
            .env("BROKER_HOME", self.h.home.path())
            .envs(self.h.daemon_env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        (c.spawn().unwrap(), rs)
    }

    /// An attempt whose call to the server is under way.
    fn working(&self, attempt: &str, with: Value) -> (Child, PathBuf) {
        let mut all = json!({"mcp_servers": ["work"]});
        for (k, v) in with.as_object().unwrap() {
            all[k] = v.clone();
        }
        let run = self.start(attempt, &self.caller(), all);
        until("the server works", || self.beat() > 0.0);
        run
    }

    fn runs(&self, (cli, rs): &mut (Child, PathBuf), files: &[&str]) {
        until("it runs", || {
            let ended = cli.try_wait().unwrap().is_some();
            assert!(!ended, "it ended: {}", std::fs::read_to_string(&*rs).unwrap_or_default());
            files.iter().all(|f| self.ws.join(f).exists())
        });
    }

    /// When the server last wrote.
    fn beat(&self) -> f64 {
        std::fs::metadata(self.work.join("beat")).and_then(|m| m.modified()).map_or(0.0, secs)
    }

    /// The server wrote nothing any more a second after `t`.
    fn silent_after(&self, what: &str, t: f64) {
        wait_until(t + 3.0);
        let late = self.beat() - t;
        assert!(late < 1.0, "{what}: the MCP call worked on for {late:.1} s (or longer)");
    }

    fn revoke(&self, attempt: &str) {
        let r = self.h.broker(&["revoke", "--workspace", "ws", "--workload", "wl", "--attempt", attempt]);
        assert_eq!(r.code, 0, "{r:?}");
    }
}

/// What is in the pipe by now. Its end may never come: whoever is stuck may
/// hold the other side.
fn so_far(pipe: impl Into<std::os::fd::OwnedFd>) -> String {
    use std::os::fd::AsRawFd;
    let mut pipe = std::fs::File::from(pipe.into());
    // SAFETY: sets a flag of a descriptor that is ours.
    unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
    let mut out = Vec::new();
    // What it read before the pipe was empty stays in `out`.
    let _ = std::io::Read::read_to_end(&mut pipe, &mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn result((mut cli, rs): (Child, PathBuf)) -> ExecutionResult {
    within(120, "the attempt ends", || cli.try_wait().unwrap().is_some());
    serde_json::from_slice(&std::fs::read(rs).unwrap()).unwrap()
}

fn leased(fence: u64, secs: i64) -> Value {
    json!({"fence": fence, "lease_expires_at": now() as i64 + secs})
}

#[test]
fn a_revocation_ends_the_attempts_mcp_call() {
    let lab = Lab::new(&[]).with_server();
    let run = lab.working("a1", json!({}));
    lab.revoke("a1");
    lab.silent_after("a revocation", now());
    assert_eq!(result(run).failure.map(|f| f.reason), Some(FailureReason::Revoked));
    lab.h.verify_audit().unwrap();
}

#[test]
fn the_end_of_a_lease_ends_the_attempts_mcp_call() {
    let lab = Lab::new(&[]).with_server();
    let with = leased(1, 10);
    let end = with["lease_expires_at"].as_f64().unwrap();
    let run = lab.working("a1", with);
    lab.silent_after("the lease", end);
    assert_eq!(result(run).failure.map(|f| f.reason), Some(FailureReason::LeaseExpired));
}

/// The next attempt runs only when nothing of the older one is left, its
/// servers included; also when only a server is left.
#[test]
fn a_higher_fence_ends_the_attempts_mcp_call_before_the_next_one_runs() {
    let lab = Lab::new(&[]).with_server();
    for (fence, normal_end) in [(1, false), (3, true)] {
        let _ = std::fs::remove_file(lab.work.join("beat"));
        let _ = std::fs::remove_file(lab.ws.join("done"));
        let run = lab.working(&format!("a{fence}"), json!({"fence": fence}));
        let older = if normal_end {
            std::fs::write(lab.ws.join("done"), "").unwrap();
            assert_eq!(result(run).state, State::Succeeded);
            None
        } else {
            Some(run)
        };
        let next = lab.start(&format!("a{}", fence + 1), "echo > next", json!({"fence": fence + 1}));
        if let Some(run) = older {
            assert_eq!(result(run).failure.map(|f| f.reason), Some(FailureReason::Superseded));
        }
        assert_eq!(result(next).state, State::Succeeded);
        let ran = secs(std::fs::metadata(lab.ws.join("next")).unwrap().modified().unwrap());
        std::thread::sleep(Duration::from_secs(1));
        assert!(lab.beat() <= ran, "the older attempt's call worked on for {:.1} s", lab.beat() - ran);
        // On record too: every older session had ended when this one started.
        let rows = lab.h.events();
        let last = rows.iter().rposition(|e| e.kind == EventKind::SessionStart).unwrap();
        let ended = |s| rows[..last].iter().any(|e| e.kind == EventKind::SessionStop && e.session == s);
        let open = rows[..last].iter().filter(|e| e.kind == EventKind::SessionStart && !ended(e.session.clone()));
        assert_eq!(open.count(), 0, "a session of the older attempt had not ended");
    }
}

/// Only a normal end leaves the call its time: a caller that is gone ends it.
#[test]
fn a_caller_that_dies_ends_the_attempts_mcp_call() {
    let lab = Lab::new(&[]).with_server();
    let (mut cli, _) = lab.working("a1", json!({}));
    cli.kill().unwrap();
    cli.wait().unwrap();
    lab.silent_after("its caller's death", now());
}

/// Nor is it a normal end when the attempt is refused after all, because the
/// row that says it is ready could not be written. By then it runs, and what
/// it has asked for waits for the same log.
#[test]
fn an_attempt_refused_for_want_of_its_ready_row_leaves_no_server() {
    let lab = Lab::new(&[]).with_server();
    // Only the call: a caller that waits for an answer first never sends it.
    let all = std::fs::read_to_string(lab.ws.join("call.jsonl")).unwrap();
    std::fs::write(lab.ws.join("call.jsonl"), all.lines().last().unwrap().to_string() + "\n").unwrap();
    // How long a row waits for the log: 5 s, or as long as the last try saw.
    // SQLite adds up its short sleeps, and on a slow machine they take longer.
    let mut row_waits = 5.0;
    let mut missed = Vec::new();
    // When in that time to call. Early suits a slow machine. Late is for a ready
    // row behind another (Linux: a refused system call's): they share a commit.
    let shown = [0.4, 0.75].repeat(3).into_iter().enumerate().any(|(n, part)| {
        let r = refused_for_want_of_its_ready_row(&lab, &format!("a{n}"), &mut row_waits, part);
        r.map_err(|e| missed.push(e)).is_ok()
    });
    assert!(shown, "the log was never free between the two rows with a call waiting: this shows nothing: {missed:#?}");
    lab.h.verify_audit().unwrap();
}

/// The attempt's ready row has to give up on the log, and the later one for its
/// call must not have: an error if a busy machine made it otherwise.
fn refused_for_want_of_its_ready_row(lab: &Lab, attempt: &str, row_waits: &mut f64, part: f64) -> Result<(), String> {
    let log = rusqlite::Connection::open(lab.h.audit_db()).unwrap();
    log.busy_timeout(Duration::from_secs(5)).unwrap();
    let rows = |kind: EventKind| -> i64 {
        log.query_row("SELECT count(*) FROM events WHERE kind = ?1", [kind.as_str()], |r| r.get(0)).unwrap()
    };
    // Sessions that have started and have no last row.
    let left = || -> i64 {
        let [start, stop, refused] =
            [EventKind::SessionStart, EventKind::SessionStop, EventKind::LaunchRefused].map(|k| k.as_str());
        let q = "SELECT count(*) FROM events s WHERE kind = ?1 AND NOT EXISTS
                 (SELECT 1 FROM events e WHERE e.session = s.session AND e.kind IN (?2, ?3))";
        log.query_row(q, [start, stop, refused], |r| r.get(0)).unwrap()
    };
    until("nothing runs", || left() == 0);
    let starts = rows(EventKind::SessionStart);
    // The attempt's own row: a server that is left writes one too.
    let is_ready = || {
        let q = "SELECT count(*) FROM events WHERE kind = 'session.ready' AND session =
                 (SELECT session FROM events WHERE kind = 'session.start' ORDER BY seq LIMIT 1 OFFSET ?1)";
        log.query_row(q, [starts], |r| r.get::<_, i64>(0)).unwrap() > 0
    };
    let [alive, asks] = ["alive", "asks"].map(|f| lab.ws.join(format!("{attempt}.{f}")));
    let touched = |p: &PathBuf| std::fs::metadata(p).and_then(|m| m.modified()).map_or(0.0, secs);
    // The call has the rest of that time to arrive, and the log has to be free
    // again less than this after the first row gave up.
    let wait = *row_waits * part;
    let script = format!(
        "(while :; do echo > {attempt}.alive; sleep 0.05; done) & sleep {wait:.1}; echo > {attempt}.asks; {}",
        lab.caller()
    );
    let run = lab.start(attempt, &script, json!({"mcp_servers": ["work"]}));
    until("it is on record as started", || rows(EventKind::SessionStart) > starts);
    log.execute_batch("BEGIN IMMEDIATE").unwrap();
    let locked = now();
    let over = |mut run: (Child, PathBuf), why: String| {
        let _ = run.0.kill();
        let _ = run.0.wait();
        let why = format!("it was to call after {wait:.1} s: {why}");
        eprintln!("missed: {why}");
        Err(why)
    };
    if is_ready() {
        log.execute_batch("ROLLBACK").unwrap();
        return over(run, "it was ready before the log was locked".into());
    }
    // It is killed once its row has given up.
    until("it runs", || alive.exists());
    within(60, "it is killed", || now() - touched(&alive) > 0.5);
    let (freed, asked) = (now(), touched(&asks));
    *row_waits = (touched(&alive) - locked).clamp(5.0, 45.0);
    log.execute_batch("ROLLBACK").unwrap();
    wait_until(freed + 5.0);
    // The other row is that of the server its call was waiting for: so that one
    // had not given up when the log was free, however long either took.
    let waited = rows(EventKind::SessionStart) == starts + 2;
    let was_ready = is_ready();
    if asked == 0.0 || was_ready || !waited {
        let ago = format!("{:.1} s before the log was free", freed - asked);
        let asked = if asked == 0.0 { "never" } else { &ago };
        return over(run, format!("it called {asked}; that waited: {waited}; the attempt was ready: {was_ready}"));
    }
    assert_eq!(result(run).failure.map(|f| f.reason), Some(FailureReason::LaunchRefused));
    let worked = lab.beat();
    assert!(worked < freed, "its server worked until {:.1} s after the log was free (or longer)", worked - freed);
    // The server's own session, if it was started, was ended at once.
    assert_eq!(left(), 0, "a server is left");
    Ok(())
}

/// After a normal end a call may finish (ADR-038), but not past what would
/// have ended the attempt.
#[test]
fn after_a_normal_end_a_call_goes_on_until_the_attempt_loses_its_authority() {
    let lab = Lab::new(&[]).with_server();
    let run = lab.working("a1", json!({}));
    std::fs::write(lab.ws.join("done"), "").unwrap();
    assert_eq!(result(run).state, State::Succeeded);
    let ended = now();
    wait_until(ended + 2.0);
    assert!(lab.beat() > ended + 1.0, "the call was cut short");
    lab.revoke("a1");
    lab.silent_after("a revocation", now());

    std::fs::remove_file(lab.ws.join("done")).unwrap();
    std::fs::remove_file(lab.work.join("beat")).unwrap();
    let with = leased(1, 12);
    let first_end = with["lease_expires_at"].as_f64().unwrap();
    let run = lab.working("a2", with);
    // Until when it was renewed counts, also after it was given back.
    let renew = ["renew", "--workspace", "ws", "--workload", "wl", "--fence", "1", "--ttl"];
    let ttl = (first_end - now()) as i64 + 4;
    let r = lab.h.broker(&[&renew[..], &[&ttl.to_string()]].concat());
    assert_eq!(r.code, 0, "{r:?}");
    let end: f64 =
        r.stdout.split_whitespace().find_map(|w| w.parse().ok().filter(|t| *t > first_end)).expect("until when");
    std::fs::write(lab.ws.join("done"), "").unwrap();
    assert_eq!(result(run).state, State::Succeeded);
    wait_until(end - 0.5);
    assert!(lab.beat() > first_end + 0.5, "the renewal was forgotten");
    lab.silent_after("the lease", end);
}

/// The 20 s after a normal end are over when they are over, also when the
/// server does not read what was sent to it and so keeps the relay waiting.
#[test]
fn a_server_that_reads_nothing_gets_no_more_than_the_time_after_a_normal_end() {
    let lab = Lab::new(&[]).with_server();
    // While it works on the first call it reads nothing, and this one is more
    // than a pipe holds.
    let big = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "work", "arguments": {"x": "x".repeat(300_000)}}});
    let first = std::fs::read_to_string(lab.ws.join("call.jsonl")).unwrap();
    std::fs::write(lab.ws.join("call.jsonl"), format!("{first}{big}\n")).unwrap();
    let run = lab.working("a1", json!({}));
    std::thread::sleep(Duration::from_secs(1));
    std::fs::write(lab.ws.join("done"), "").unwrap();
    assert_eq!(result(run).state, State::Succeeded);
    let ended = now();
    wait_until(ended + 15.0);
    assert!(lab.beat() > ended + 14.0, "the call was cut short");
    lab.silent_after("the time after a normal end", ended + 20.0);
    // On record too, and nothing of the server is left.
    until("its row", || {
        let rows = lab.h.events();
        let of = |k| rows.iter().filter(|e| e.kind == k).count();
        of(EventKind::SessionStart) == of(EventKind::SessionStop)
    });
}

/// An agent that starts the stub with pipes and waits for each answer before
/// it sends the next call. The stub ends when the agent goes, and also when
/// the server does while the agent waits with its pipe open. On Linux
/// `std::io::copy` splices, and a splice from the socket into the agent's
/// pipe keeps the answers from it (T17).
#[test]
fn an_agent_that_waits_for_each_answer_gets_it_through_pipes() {
    const AGENT: &str = r#"
use IPC::Open2; use IO::Handle;
my $n = 0;
$SIG{ALRM} = sub { print "STUCK after $n\n"; exit 3 };
alarm 45;
my $stub = open2(my $from, my $to, $ARGV[0], "mcp", "connect", "work");
$to->autoflush(1);
open(my $first, "<", "first.jsonl"); my ($init, $ready) = <$first>;
sub answer { my $id = shift; while (my $l = <$from>) { return 1 if $l =~ /"id":$id\b/ } print "NO ANSWER to $id\n"; exit 4 }
print $to $init; answer(1); print $to $ready;
for my $id (2 .. 21) { print $to qq({"jsonrpc":"2.0","id":$id,"method":"tools/list","params":{}}\n); answer($id); $n++ }
if ($ARGV[1]) { open(my $f, ">", "waiting"); close $f } else { close $to }
1 while <$from>; waitpid($stub, 0);
print "ANSWERS $n EXIT ", $? >> 8, "\n";
"#;
    let lab = Lab::new(&[]).with_server();
    std::fs::write(lab.h.repo.path().join("agent.pl"), AGENT).unwrap();
    let agent = format!("perl agent.pl {}", lab.h.bins.broker.display());
    let r = lab.sh_in_time(&agent);
    assert!(r.stdout.contains("ANSWERS 20 EXIT 0"), "the agent goes: {r:?}");

    let (waiting, work) = (lab.h.repo.path().join("waiting"), lab.work.clone());
    let server_goes = std::thread::spawn(move || {
        until("the agent waits", || waiting.exists());
        std::fs::write(work.join("end"), "").unwrap();
    });
    let r = lab.sh_in_time(&format!("{agent} stay"));
    server_goes.join().unwrap();
    assert!(r.stdout.contains("ANSWERS 20 EXIT 0"), "the server goes: {r:?}");
}

const BEAT: &str = "while :; do echo > beat.t && mv beat.t beat; sleep 0.1; done";

/// An attempt's own refused connections, and the rows they need, do not
/// keep it alive while the audit log is locked.
#[test]
fn refused_connections_and_a_locked_log_extend_no_lease() {
    let lab = Lab::new(&[]);
    let tries = "(while :; do curl -s -m 2 https://refused.test/ > /dev/null; echo > tried; done) &";
    let with = leased(1, 12);
    let end = with["lease_expires_at"].as_f64().unwrap();
    let mut run = lab.start("a1", &format!("{tries} {BEAT}"), with);
    lab.runs(&mut run, &["beat", "tried"]);
    let log = rusqlite::Connection::open(lab.h.audit_db()).unwrap();
    log.busy_timeout(Duration::from_secs(5)).unwrap();
    wait_until(end - 1.5);
    log.execute_batch("BEGIN IMMEDIATE").unwrap();
    wait_until(end + 3.0);
    let late = secs(std::fs::metadata(lab.ws.join("beat")).unwrap().modified().unwrap()) - end;
    log.execute_batch("ROLLBACK").unwrap();
    assert!(late < 1.0, "it ran {late:.1} s past its lease (or longer)");
    result(run);
    lab.h.verify_audit().unwrap();
}

/// Nor does what brokerd reads to admit others.
#[test]
fn hashing_the_inputs_of_other_requests_extends_no_lease() {
    let lab = Lab::new(&[("TOKIO_WORKER_THREADS", "2")]);
    // More than any build hashes meanwhile. It takes no disk space, and it is
    // read only as long as the requests may still run (ADR-082).
    std::fs::File::create(lab.ws.join("in")).unwrap().set_len(1 << 40).unwrap();
    let with = leased(1, 12);
    let end = with["lease_expires_at"].as_f64().unwrap();
    let mut run = lab.start("a1", BEAT, with);
    lab.runs(&mut run, &["beat"]);
    wait_until(end - 1.0);
    let input = json!([{"path": "in", "sha256": "0".repeat(64)}]);
    let with = |i| json!({"workload_id": format!("o{i}"), "inputs": input, "not_after": end as i64 + 5});
    let mut others: Vec<_> = (0..3).map(|i| lab.start(&format!("o{i}"), "true", with(i))).collect();
    wait_until(end + 1.0);
    let hashing = others.iter_mut().all(|(c, _)| c.try_wait().unwrap().is_none());
    wait_until(end + 2.5);
    let late = secs(std::fs::metadata(lab.ws.join("beat")).unwrap().modified().unwrap()) - end;
    for o in others {
        assert_eq!(result(o).failure.map(|f| f.reason), Some(FailureReason::Expired));
    }
    assert!(late < 1.0, "it ran {late:.1} s past its lease (or longer)");
    assert!(hashing, "the inputs were not being hashed when the lease ended, so this showed nothing");
    result(run);
}
