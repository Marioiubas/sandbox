//! A workspace that is replaced between its admission and its launch
//! (ADR-085).

use super::*;

/// Says that the launch got as far as the sandbox.
struct Reached;

impl SandboxBackend for Reached {
    fn name(&self) -> &'static str {
        "test"
    }
    fn tier(&self) -> Option<launcher::Tier> {
        Some(launcher::Tier::Broker)
    }
    fn probe(&self) -> anyhow::Result<launcher::BackendReport> {
        Ok(Default::default())
    }
    fn launch(&self, _: SandboxSpec) -> anyhow::Result<launcher::SandboxHandle> {
        anyhow::bail!("reached the sandbox")
    }
}

#[tokio::test]
async fn a_workspace_replaced_during_the_start_is_refused() {
    // Not the user's temporary directory, which a macOS session may write.
    let d = tempfile::tempdir_in("/tmp").unwrap();
    let root = d.path().canonicalize().unwrap();
    let dirs = BrokerDirs::rooted(&root.join("broker"));
    dirs.ensure().unwrap();
    let (ws, other) = (root.join("ws"), root.join("other"));
    for p in [&ws, &other] {
        std::fs::create_dir(p).unwrap();
    }
    let rec = Arc::new(SqliteRecorder::open(&dirs.audit_db()).unwrap());
    let resolver = Arc::new(netguard::resolver::SystemResolver::new());
    let daemon = Arc::new(Daemon::new(dirs, rec, Arc::new(Reached), resolver, "/nonexistent/shim".into()));
    let user = passwd_user().unwrap();
    let start = async || {
        let id = SessionId::new();
        let params = serde_json::json!({"argv": ["true"], "cwd": ws, "env": {"PATH": "/usr/bin:/bin"}});
        let params: StartParams = serde_json::from_value(params).unwrap();
        let a = daemon.assemble_policy(&id, &params, &ws, &user.name, None, None).map_err(|e| e.message).unwrap();
        let null = || OwnedFd::from(std::fs::File::options().read(true).write(true).open("/dev/null").unwrap());
        let watch = crate::revocation::watch(&daemon.dirs);
        let terms = crate::enforcer::Terms::new(watch, id.as_str(), None, vec![], daemon.leases.clone());
        let stdio = [null(), null(), null()];
        let r = daemon.start_assembled(&id, params, ws.clone(), &user.dir, &user.name, a, stdio, terms).await;
        r.err().expect("nothing is launched here").message
    };
    assert!(start().await.contains("reached the sandbox"), "the control");
    std::fs::rename(&ws, root.join("away")).unwrap();
    std::os::unix::fs::symlink(&other, &ws).unwrap();
    let e = start().await;
    assert!(e.contains("was replaced while the session started"), "{e}");
    assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0, "nothing was made there");
}
