use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};

struct Fx {
    _d: tempfile::TempDir,
    root: PathBuf,
}

impl Fx {
    fn new() -> Fx {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        for s in ["a/ws1", "a/ws2", "a/notes", "b/ws", "out", "tmp"] {
            std::fs::create_dir_all(root.join(s)).unwrap();
        }
        for s in ["a", "b"] {
            std::fs::set_permissions(root.join(s), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Fx { _d: d, root }
    }

    fn p(&self, s: &str) -> PathBuf {
        self.root.join(s)
    }

    fn policy(&self) -> PolicyFile {
        let r = self.root.display();
        policy::config::parse_policy_str(&format!(
            "version = 1\n[[egress]]\nid = \"api\"\nhost = \"a.example\"\n\
             credential = {{ kind = \"static\", ref = \"env:X\", id = \"key\" }}\n\
             [[egress]]\nid = \"other\"\nhost = \"b.example\"\n\
             [mcp.notes]\ncommand = [\"/bin/n\"]\nwritable = [\"{r}/a/notes\"]\n[mcp.plain]\ncommand = [\"/bin/p\"]\n\
             [tenant.a]\nworkspaces = [\"a-*\"]\nroot = \"{r}/a\"\nnetwork = [\"api\"]\ncredentials = [\"key\"]\n\
             mcp_servers = [\"notes\"]\n[tenant.b]\nworkspaces = [\"b\"]\nroot = \"{r}/b\"\nmin_isolation = \"microvm\"\n"
        ))
        .unwrap()
    }
}

fn req(id: &str) -> ExecutionRequest {
    serde_json::from_value(serde_json::json!({
        "version": "broker.exec/v1", "workspace_id": id, "workload_id": "w", "attempt_id": "t",
        "argv": ["true"], "workspace": "/x", "isolation": "broker", "policy_digest": "sha256:0", "not_after": 1
    }))
    .unwrap()
}

fn why(r: Result<(), Refusal>) -> String {
    let e = r.expect_err("refused");
    assert_eq!(e.reason, FailureReason::TenantDenied);
    e.message
}

#[test]
fn a_request_stays_within_its_tenant() {
    let f = Fx::new();
    let p = f.policy();
    let mut r = req("a-1");
    (r.network, r.credentials, r.mcp_servers) = (vec!["api".into()], vec!["key".into()], vec!["notes".into()]);
    admit(&p, &r, &f.p("a/ws1")).unwrap();
    // The control: without tenants nothing here is asked.
    admit(&PolicyFile::default(), &req("c"), &f.p("out")).unwrap();

    assert!(why(admit(&p, &req("c"), &f.p("a/ws1"))).contains("no tenant"));
    for ws in ["a", "b/ws", "out", "tmp"] {
        assert!(why(admit(&p, &r, &f.p(ws))).contains("not a directory inside"), "{ws}");
    }
    assert!(why(admit(&p, &req("b"), &f.p("b/ws"))).contains("requires isolation microvm"));
    for (net, cred, mcp) in [(Some("other"), None, None), (None, Some("else"), None), (None, None, Some("plain"))] {
        let mut r = req("a-1");
        r.network.extend(net.map(String::from));
        r.credentials.extend(cred.map(String::from));
        r.mcp_servers.extend(mcp.map(String::from));
        assert!(why(admit(&p, &r, &f.p("a/ws1"))).contains("may not use"), "{net:?} {cred:?} {mcp:?}");
    }
    // A way in, only where this tenant has one (ADR-095).
    let mut r = req("a-1");
    r.inbound = Some(execspec::inbound::Inbound { port: 8080 });
    assert!(why(admit(&p, &r, &f.p("a/ws1"))).contains("reached from outside"));
    let mut p = p;
    p.tenant.get_mut("a").unwrap().inbound = true;
    admit(&p, &r, &f.p("a/ws1")).unwrap();
}

#[test]
fn a_root_others_can_write_or_that_is_two_tenants_is_refused() {
    let f = Fx::new();
    let p = f.policy();
    std::fs::set_permissions(f.p("a"), std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(why(admit(&p, &req("a-1"), &f.p("a/ws1"))).contains("not writable by group"));
    std::fs::set_permissions(f.p("a"), std::fs::Permissions::from_mode(0o700)).unwrap();
    // Two names of one directory, which the policy's text does not show.
    std::fs::remove_dir_all(f.p("b")).unwrap();
    symlink(f.p("a"), f.p("b")).unwrap();
    assert!(why(admit(&p, &req("a-1"), &f.p("a/ws1"))).contains("overlap"));
    assert!(hidden(&p, true, None, &[], &f.p("tmp")).is_err());
    assert!(local(p, &f.p("out")).is_err());
}

#[test]
fn a_program_in_somebody_elses_directory_is_refused() {
    let f = Fx::new();
    let (p, ws) = (f.policy(), f.p("a/ws1"));
    for s in ["a/ws1/run", "a/ws2/run", "b/ws/run", "out/run"] {
        std::fs::write(f.p(s), "x").unwrap();
    }
    symlink(f.p("b/ws/run"), f.p("a/ws1/link")).unwrap();
    check_program(&p, &f.p("a/ws1/run"), &ws).unwrap();
    check_program(&p, &f.p("out/run"), &ws).unwrap();
    for s in ["a/ws2/run", "b/ws/run", "a/ws1/link"] {
        assert!(why(check_program(&p, &f.p(s), &ws)).contains("outside this workspace"), "{s}");
    }
}

#[test]
fn a_local_session_is_kept_out_of_tenants_directories_and_servers() {
    let f = Fx::new();
    let p = local(f.policy(), &f.p("out")).unwrap();
    assert_eq!(p.mcp.keys().collect::<Vec<_>>(), ["plain"], "not the server that keeps tenant a's files");
    for ws in ["a/ws1", "a", "b/ws"] {
        assert!(local(f.policy(), &f.p(ws)).unwrap_err().contains("only `broker exec`"), "{ws}");
    }
    assert_eq!(local(PolicyFile::default(), &f.p("a/ws1")).unwrap(), PolicyFile::default());
}

#[test]
fn everybody_elses_directories_are_hidden() {
    let f = Fx::new();
    let p = f.policy();
    let tmp = f.p("tmp");
    let both = [f.p("a"), f.p("b")];
    let run = hidden(&p, false, None, &[], &tmp).unwrap();
    assert!(run.starts_with(&both));
    assert_eq!(run.contains(&tmp), cfg!(target_os = "linux") && !tmp.starts_with("/tmp"));
    assert!(closed(&p, true, None) && closed(&p, false, Some("plain")) && !closed(&p, false, None));
    assert!(!closed(&PolicyFile::default(), true, Some("plain")));
    let exec = hidden(&p, true, None, &[], &tmp).unwrap();
    assert!(exec.starts_with(&both));
    assert_eq!(exec.contains(&tmp), !(cfg!(target_os = "linux") && tmp.starts_with("/tmp")));
    assert_eq!(hidden(&PolicyFile::default(), true, None, &[], &tmp).unwrap(), Vec::<PathBuf>::new());
    // Only the tenant's own server may write in its root, by any name of it.
    symlink(f.p("a/notes"), f.p("out/n")).unwrap();
    for w in [f.p("a/notes"), f.p("out/n")] {
        assert!(hidden(&p, false, Some("notes"), std::slice::from_ref(&w), &tmp).unwrap().starts_with(&both));
        for s in [None, Some("plain")] {
            assert!(hidden(&p, false, s, std::slice::from_ref(&w), &tmp).is_err(), "{s:?} {w:?}");
        }
    }
}

#[test]
fn a_missing_root_stops_everybody_and_a_misplaced_server_only_itself() {
    let f = Fx::new();
    let (p, tmp, ws) = (f.policy(), f.p("tmp"), f.p("a/ws1"));
    let mut names = req("a-1");
    names.mcp_servers = vec!["notes".into()];
    let dir = [f.p("a/notes")];
    admit(&p, &names, &ws).unwrap();
    // The text says the server's files are in tenant a's root. A link that a
    // workload could have left there does not.
    std::fs::remove_dir(&dir[0]).unwrap();
    for to in ["b/ws", "out"] {
        symlink(f.p(to), &dir[0]).unwrap();
        assert!(why(admit(&p, &names, &ws)).contains("keeps files outside"), "{to}");
        assert!(hidden(&p, true, Some("notes"), &dir, &tmp).is_err(), "{to}");
        admit(&p, &req("a-1"), &ws).unwrap();
        assert!(!local(p.clone(), &f.p("out")).unwrap().mcp.contains_key("notes"));
        std::fs::remove_file(&dir[0]).unwrap();
    }
    std::fs::remove_dir_all(f.p("b")).unwrap();
    let all = [
        admit(&p, &req("a-1"), &ws).unwrap_err().message,
        hidden(&p, false, None, &[], &tmp).unwrap_err(),
        local(p, &f.p("out")).unwrap_err(),
    ];
    assert!(all.iter().all(|e| e.contains("not a directory")), "{all:?}");
}
