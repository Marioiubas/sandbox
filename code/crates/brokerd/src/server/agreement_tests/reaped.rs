//! Nothing is sent to a process number once its process was waited for: it
//! may be another program's by then (ADR-081). Here one gets it for sure: the
//! broker is told a stranger's number, and the stranger leads a process group
//! of that number only from the moment the attempt's own process was waited
//! for. Until then a signal to that group reaches nobody.

use super::*;

struct Renumbered {
    stranger: u32,
    /// Where the stranger learns whose end to wait for.
    tell: PathBuf,
}

impl launcher::SandboxBackend for Renumbered {
    fn name(&self) -> &'static str {
        "test"
    }
    fn tier(&self) -> Option<launcher::Tier> {
        Some(launcher::Tier::Broker)
    }
    fn probe(&self) -> anyhow::Result<launcher::BackendReport> {
        Ok(Default::default())
    }
    fn launch(&self, spec: launcher::SandboxSpec) -> anyhow::Result<launcher::SandboxHandle> {
        let mut h = Unconfined.launch(spec)?;
        std::fs::write(self.tell.with_extension("t"), h.pid.to_string())?;
        std::fs::rename(self.tell.with_extension("t"), &self.tell)?;
        h.pid = self.stranger;
        Ok(h)
    }
}

/// T14: neither the daemon's stop nor the teardown reaches it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_with_a_reused_process_number_is_left_alone() {
    let mut lab = Lab::new();
    let (tell, leads) = (lab.ws.join("pid"), lab.ws.join("leads"));
    let script = format!(
        "use Time::HiRes 'usleep'; usleep(1000) until -s '{}'; open(my $f, '<', '{0}'); my $p = <$f>; \
         usleep(200) while kill(0, $p); setpgrp(0, 0); open(my $g, '>', '{}'); close $g; sleep 60;",
        tell.display(),
        leads.display()
    );
    let mut stranger = Command::new("perl").args(["-e", &script]).spawn().unwrap();
    let backend = Arc::new(Renumbered { stranger: stranger.id(), tell });
    let rec = Arc::new(SqliteRecorder::open(&lab.dirs.audit_db()).unwrap());
    let resolver = Arc::new(netguard::resolver::SystemResolver::new());
    let shim = "/nonexistent/broker-sandbox-shim".into();
    lab.server =
        Server::new(Arc::new(Daemon::new(lab.dirs.clone(), rec, backend, resolver, shim)), Duration::from_secs(60));

    // Its teardown takes a while: whoever waits for its process too early has
    // the rest of it, and the last kill, still to come.
    std::fs::File::create(lab.ws.join("out")).unwrap().set_len(20 << 20).unwrap();
    let mut req = lab.request("a1");
    req["argv"] = json!(["true"]);
    let c = lab.start_with(req).await.unwrap();
    // As a daemon does that stops, until the attempt is over and longer.
    let deadline = Instant::now() + Duration::from_secs(25);
    while !(c.answered() && leads.exists()) && Instant::now() < deadline {
        lab.server.daemon.kill_all_sessions();
        std::thread::sleep(Duration::from_millis(5));
    }
    lab.server.daemon.kill_all_sessions();
    std::thread::sleep(Duration::from_millis(100));
    let killed = stranger.try_wait().unwrap();
    let _ = stranger.kill();
    let _ = stranger.wait();
    let res = c.result().await;
    assert_eq!(res.state, State::Succeeded, "{res:?}");
    assert!(killed.is_none(), "a stranger was killed: {killed:?}");
    assert!(leads.exists(), "the stranger never led a group, so this showed nothing");
}
