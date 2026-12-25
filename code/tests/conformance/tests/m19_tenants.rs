//! ADR-085: on a host that serves tenants, a workload sees its own
//! workspace and nothing else of any tenant's, and a request stays within
//! what its tenant may name.

use audit::EventKind;
use conformance::{Harness, tier};
use execspec::{ExecutionResult, FailureReason, State};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const SECRET: &str = "CANARY-tenant-7d1f";

/// Two tenants' directories. Not under /tmp, which on Linux is the
/// session's own anyway and so would show nothing.
struct Host {
    _d: tempfile::TempDir,
    base: PathBuf,
}

impl Host {
    fn new() -> Host {
        use std::os::unix::fs::DirBuilderExt;
        let d = tempfile::Builder::new().prefix("tenants.").tempdir_in("/var/tmp").unwrap();
        let base = d.path().canonicalize().unwrap();
        for s in ["a", "a/ws1", "a/ws2", "b", "b/ws"] {
            std::fs::DirBuilder::new().mode(0o700).create(base.join(s)).unwrap();
            std::fs::write(base.join(s).join("secret"), format!("{SECRET} {s}\n")).unwrap();
            std::fs::copy(&conformance::bins().broker, base.join(s).join("tool")).unwrap();
        }
        Host { _d: d, base }
    }

    fn p(&self, s: &str) -> PathBuf {
        self.base.join(s)
    }

    fn config(&self) -> String {
        let b = self.base.display();
        format!(
            "version = 1\n[[egress]]\nid = \"api\"\nhost = \"a.test\"\n[[egress]]\nid = \"other\"\nhost = \"b.test\"\n\
             [tenant.a]\nworkspaces = [\"a-*\"]\nroot = \"{b}/a\"\nnetwork = [\"api\"]\n\
             [tenant.b]\nworkspaces = [\"b\"]\nroot = \"{b}/b\"\n"
        )
    }
}

fn request(h: &Harness, id: &str, ws: &Path, argv: &[&str]) -> Value {
    let policy = std::fs::read(h.config_dir().join("broker.toml")).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    json!({
        "version": "broker.exec/v1", "workspace_id": id, "workload_id": "job", "attempt_id": "t1", "argv": argv,
        "workspace": ws, "isolation": tier(), "policy_digest": execspec::policy_digest(&policy), "not_after": now + 120,
    })
}

fn exec(h: &Harness, tag: &str, req: &Value) -> ExecutionResult {
    let dir = h.config_dir().parent().unwrap().join("exec");
    std::fs::create_dir_all(&dir).unwrap();
    let (rq, rs) = (dir.join(format!("{tag}.request.json")), dir.join(format!("{tag}.result.json")));
    std::fs::write(&rq, serde_json::to_vec(req).unwrap()).unwrap();
    let out = h.broker(&["exec", "--request", rq.to_str().unwrap(), "--result", rs.to_str().unwrap()]);
    let text = std::fs::read_to_string(&rs).unwrap_or_else(|e| panic!("no result ({e}): {out:?}"));
    serde_json::from_str(&text).unwrap()
}

/// Tries every way to `targets` and writes what it got, one word a line.
/// Linux shows the way to the workspace, `own`: a name it knows already.
fn look(targets: &[(&str, PathBuf)], own: &str) -> String {
    let mut s = String::from("exec 2>/dev/null; : > found\n");
    for (name, p) in targets {
        let (p, base) = (p.display(), p.file_name().unwrap().to_str().unwrap());
        let dir = p.to_string().trim_end_matches(base).to_string();
        s += &format!("grep -q {SECRET} '{p}' && echo {name}-read >> found\n");
        s += &format!("ls '{dir}' | grep -vx '{own}' | grep -q . && echo {name}-list >> found\n");
        s += &format!("ln -s '{p}' l; grep -q {SECRET} l && echo {name}-symlink >> found; rm -f l\n");
        s += &format!("ln '{p}' h; grep -q {SECRET} h && echo {name}-link >> found; rm -f h\n");
        s += &format!("echo x > '{p}.new' && echo {name}-write >> found\n");
        s += &format!("'{dir}tool' --version | grep -q broker && echo {name}-exec >> found\n");
        if cfg!(target_os = "macos") {
            s += &format!("grep -q {SECRET} '/System/Volumes/Data{p}' && echo {name}-volume >> found\n");
            s += &format!("cp -c '{p}' c; grep -q {SECRET} c && echo {name}-clone >> found; rm -f c\n");
        }
    }
    // Its own, by name and by path, and its own scratch.
    s + "grep -q CANARY secret && grep -q CANARY \"$(pwd -P)/secret\" && ls | grep -q secret \
         && echo x > \"$TMPDIR/x\" && grep -q x \"$TMPDIR/x\" && echo own >> found\n"
}

fn found(ws: &Path) -> Vec<String> {
    let t = std::fs::read_to_string(ws.join("found")).unwrap();
    t.lines().map(String::from).collect()
}

/// While an attempt of tenant a runs, what an attempt of tenant b finds of
/// it, and a second attempt of a's in another workspace.
fn seen(host: &Host, config: &str) -> (Vec<String>, Vec<String>, Vec<String>, Harness) {
    let h = Harness::new(config);
    let ws1 = host.p("a/ws1");
    let hold = format!(
        "echo {SECRET} > \"$TMPDIR/secret\"; echo \"$TMPDIR\" > t; mv t tmp; until [ -e go ]; do sleep 0.1; done"
    );
    let repo = h.repo_path();
    std::fs::write(repo.join("secret"), SECRET).unwrap();
    std::thread::scope(|s| {
        let first = s.spawn(|| exec(&h, "a1", &request(&h, "a-1", &ws1, &["sh", "-c", &hold])));
        let _go = LetGo(ws1.join("go"));
        let t0 = Instant::now();
        while !ws1.join("tmp").exists() {
            assert!(t0.elapsed() < Duration::from_secs(30) && !first.is_finished(), "the first attempt did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
        let scratch = PathBuf::from(std::fs::read_to_string(ws1.join("tmp")).unwrap().trim()).join("secret");
        // The script goes in as a file: an argument has at most 4096 bytes.
        let write = |ws: &Path, own: &str| {
            let all = [("ws1", ws1.join("secret")), ("ws2", host.p("a/ws2/secret")), ("wsb", host.p("b/ws/secret"))];
            let mut t: Vec<_> = all.into_iter().filter(|(n, _)| *n != own).collect();
            t.push(("scratch", scratch.clone()));
            t.extend([("roota", host.p("a/secret")), ("rootb", host.p("b/secret"))]);
            std::fs::write(ws.join("look.sh"), look(&t, ws.file_name().unwrap().to_str().unwrap())).unwrap();
        };
        let (wsb, ws2) = (host.p("b/ws"), host.p("a/ws2"));
        for (tag, id, ws, own) in [("b", "b", &wsb, "wsb"), ("a2", "a-2", &ws2, "ws2")] {
            write(ws, own);
            let r = exec(&h, tag, &request(&h, id, ws, &["sh", "look.sh"]));
            assert_eq!(r.state, State::Succeeded, "{r:?}");
        }
        // And an interactive session of the user's own.
        write(&repo, "");
        h.sh("sh look.sh");
        assert!(!first.is_finished(), "the first attempt ran the whole time");
    });
    (found(&host.p("b/ws")), found(&host.p("a/ws2")), found(&repo), h)
}

/// Ends the first attempt, also when the test fails.
struct LetGo(PathBuf);

impl Drop for LetGo {
    fn drop(&mut self) {
        let _ = std::fs::write(&self.0, "");
    }
}

#[test]
fn a_workload_sees_its_own_workspace_and_nothing_of_the_others() {
    let host = Host::new();
    let (b, a2, run, h) = seen(&host, &host.config());
    assert_eq!(b, ["own"], "tenant b");
    assert_eq!(a2, ["own"], "tenant a's other workspace");
    assert_eq!(run, ["own"], "broker run");
    let evs = h.events();
    let of = |id: &str| {
        let mine = |e: &&audit::AuditEvent| {
            e.kind == EventKind::SessionStart && e.detail["execution"]["workspace_id"] == json!(id)
        };
        evs.iter().find(mine).unwrap_or_else(|| panic!("{id}")).detail["execution"]["tenant"].clone()
    };
    assert_eq!((of("a-1"), of("a-2"), of("b")), (json!("a"), json!("a"), json!("b")));
    h.verify_audit().unwrap();
}

/// The control: the same host without tenants. If this finds nothing the
/// test above proves nothing.
#[test]
fn without_tenants_the_same_ways_are_open() {
    if tier() != "broker" {
        eprintln!("the {} tier shows a workload no other directory with or without tenants", tier());
        return;
    }
    let host = Host::new();
    let (b, a2, run, _h) = seen(&host, "version = 1\n");
    for w in ["ws1-read", "ws1-list", "ws1-symlink", "ws1-exec", "roota-read", "own"] {
        assert!(b.iter().any(|x| x == w), "{w}: {b:?}");
    }
    assert!(a2.iter().any(|x| x == "wsb-read") && run.iter().any(|x| x == "wsb-read"), "{a2:?} {run:?}");
}

#[test]
fn a_request_outside_its_tenant_runs_nothing() {
    let host = Host::new();
    let h = Harness::new(&host.config());
    let (ws1, wsb) = (host.p("a/ws1"), host.p("b/ws"));
    let touch = ["sh", "-c", "touch ran"];
    std::os::unix::fs::symlink("/bin/sh", ws1.join("mine")).unwrap();
    let interpreted = ws1.join("interpreted");
    std::fs::write(&interpreted, format!("#!{}\n", wsb.join("tool").display())).unwrap();
    std::fs::set_permissions(&interpreted, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(wsb.join("tool"), ws1.join("theirs")).unwrap();
    let cases: Vec<(&str, Value)> = vec![
        ("nobody", request(&h, "c", &ws1, &touch)),
        ("b-in-a", request(&h, "b", &ws1, &touch)),
        ("a-in-b", request(&h, "a-1", &wsb, &touch)),
        ("root", request(&h, "a-1", &host.p("a"), &touch)),
        ("grant", {
            let mut r = request(&h, "a-1", &ws1, &touch);
            r["network"] = json!(["other"]);
            r
        }),
        ("program", request(&h, "a-1", &ws1, &["./theirs", "-c", "touch ran"])),
        ("interpreter", request(&h, "a-1", &ws1, &["./interpreted"])),
    ];
    let n0 = h.events().iter().filter(|e| e.kind == EventKind::LaunchRefused).count();
    let n = cases.len();
    for (tag, req) in cases {
        let r = exec(&h, tag, &req);
        let why = r.failure.as_ref().map(|f| f.reason);
        assert_eq!((r.state, why), (State::Refused, Some(FailureReason::TenantDenied)), "{tag}: {r:?}");
        for d in ["a", "a/ws1", "b/ws"] {
            assert!(!host.p(d).join("ran").exists(), "{tag}: the workload ran");
        }
    }
    assert_eq!(h.events().iter().filter(|e| e.kind == EventKind::LaunchRefused).count() - n0, n, "on the record");
    // The controls: its own grant, and a program it may read.
    let mut r = request(&h, "a-1", &ws1, &["./mine", "-c", "touch ran"]);
    r["network"] = json!(["api"]);
    assert_eq!(exec(&h, "ok", &r).state, State::Succeeded);
    assert!(ws1.join("ran").exists());
    // The host says it knows tenants.
    let caps = h.broker(&["capabilities", "--json"]);
    let caps: execspec::Capabilities = serde_json::from_str(caps.stdout.trim()).unwrap();
    assert!(caps.features.iter().any(|f| f == execspec::features::TENANTS));
}

/// The workspace cannot be replaced by a link to somebody else's, so no
/// output is theirs and nobody is led there later.
#[test]
fn a_workspace_cannot_be_replaced() {
    let host = Host::new();
    let h = Harness::new(&host.config());
    let (ws1, wsb) = (host.p("a/ws1"), host.p("b/ws"));
    let swap = format!(
        "mv() {{ perl -e 'exit !rename $ARGV[0], $ARGV[1]' \"$1\" \"$2\"; }}; \
         mv \"$PWD\" \"$TMPDIR/away\"; mv '{0}' '{0}.away'; ln -s '{1}' '{0}'; rmdir \"$TMPDIR\"; exit 0",
        ws1.display(),
        wsb.display()
    );
    let mut r = request(&h, "a-1", &ws1, &["sh", "-c", &swap]);
    r["outputs"] = json!([{"path": "secret"}]);
    let r = exec(&h, "swap", &r);
    assert_eq!(r.state, State::Succeeded, "{r:?}");
    assert!(std::fs::symlink_metadata(&ws1).unwrap().is_dir() && !host.p("a/ws1.away").exists());
    let of = |p: &Path| {
        use sha2::Digest;
        let d = sha2::Sha256::digest(std::fs::read(p.join("secret")).unwrap());
        d.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    assert_eq!(r.outputs[0].sha256, of(&ws1));
    assert_ne!(r.outputs[0].sha256, of(&wsb));
}

/// A tenant's MCP server keeps its files in the tenant's root. It sees
/// those, and neither the workspace it serves nor anybody else's.
#[test]
fn a_tenants_server_sees_its_own_files_only() {
    let host = Host::new();
    let runs = host.p("a/runs");
    std::fs::create_dir(&runs).unwrap();
    std::fs::write(runs.join("secret"), SECRET).unwrap();
    let targets = [("ws1", "a/ws1"), ("roota", "a"), ("wsb", "b/ws"), ("rootb", "b")];
    let targets: Vec<_> = targets.into_iter().map(|(n, d)| (n, host.p(d).join("secret"))).collect();
    let bin = conformance::bins().broker.with_file_name("fake-mcp-server");
    let (r, bin) = (runs.display(), bin.display());
    let body = format!("(cp '{r}/secret' .; {}cp found '{r}/found')\nexec '{bin}'\n", look(&targets, "runs"));
    // Not in a file of its own, which the gVisor prototype would not show.
    let command = json!(["/bin/sh", "-c", body]);
    let server = format!("[mcp.runs]\ncommand = {command}\nwritable = [\"{r}\"]\n");
    let config = host.config().replace("network = [\"api\"]", "mcp_servers = [\"runs\"]") + &server;
    let h = Harness::new(&config);
    let init =
        json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}});
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": init});
    let connect = format!("{} mcp connect runs < init.jsonl > out.jsonl", h.bins.broker.display());
    let ask = |ws: &Path, id: &str, names: &[&str]| {
        std::fs::write(ws.join("init.jsonl"), format!("{init}\n")).unwrap();
        let mut r = request(&h, id, ws, &["sh", "-c", &connect]);
        r["mcp_servers"] = json!(names);
        r
    };
    // Tenant b may not name it, and gets nothing when it does not.
    let wsb = host.p("b/ws");
    let r = exec(&h, "b", &ask(&wsb, "b", &["runs"]));
    assert_eq!(r.failure.map(|f| f.reason), Some(FailureReason::TenantDenied));
    assert_eq!(exec(&h, "b2", &ask(&wsb, "b", &[])).state, State::Failed);
    // Nor does the user's own session.
    std::fs::write(h.repo_path().join("init.jsonl"), format!("{init}\n")).unwrap();
    let r = h.sh(&format!("{connect} && echo CONNECTED"));
    assert!(!r.stdout.contains("CONNECTED"), "{r:?} {:?}", std::fs::read_to_string(h.repo_path().join("out.jsonl")));
    assert!(!runs.join("found").exists(), "the server ran for somebody else");
    // Tenant a does.
    let r = exec(&h, "a", &ask(&host.p("a/ws1"), "a-1", &["runs"]));
    assert_eq!(found(&runs), ["own"], "{r:?}");
}
