//! The daemon's process, from its start to its end.

use crate::dirs::BrokerDirs;
use crate::server::Server;
use crate::session::Daemon;
use std::sync::Arc;
use std::time::Duration;

/// Run `brokerd` in this process until it stops. It is over when this
/// returns: nothing but the exit may follow.
pub fn run(idle: Duration, backend: fn() -> Box<dyn launcher::SandboxBackend>) -> anyhow::Result<()> {
    // Before any secret is loaded: no core dumps, not dumpable (Linux).
    crate::harden::process().map_err(|e| anyhow::anyhow!("cannot harden the daemon process: {e}"))?;
    // Before any thread or child exists: take over a delegated cgroup, if
    // brokerd has one, for aggregate session limits (ADR-056).
    launcher::cgroup::init();
    let dirs = BrokerDirs::from_env()?;
    dirs.ensure()?;
    // One writer of the audit log at a time (ADR-079), so before it is opened.
    // Until this process is gone, with any thread of it that still writes.
    std::mem::forget(crate::single::take(&dirs, crate::single::WAIT)?);
    // From now on it may keep the next one from starting, whatever it is
    // doing, so from now on it can be found.
    let pid_file = dirs.pid_file();
    std::fs::write(&pid_file, std::process::id().to_string())?;
    let ended = serve(dirs, idle, backend());
    // Last. The next daemon has not written its own yet: it waits for the
    // lock this process still holds.
    if std::fs::read_to_string(&pid_file).is_ok_and(|p| p == std::process::id().to_string()) {
        let _ = std::fs::remove_file(&pid_file);
    }
    ended
}

/// Returns once the daemon has ended and its runtime's threads have.
fn serve(dirs: BrokerDirs, idle: Duration, backend: Box<dyn launcher::SandboxBackend>) -> anyhow::Result<()> {
    // I9: without a verifiable audit chain the daemon does not start.
    let recorder = Arc::new(audit::SqliteRecorder::open(&dirs.audit_db())?);
    let shim = launcher::default_shim_path()?;
    let backend: Arc<dyn launcher::SandboxBackend> = Arc::from(backend);
    let resolver = Arc::new(netguard::resolver::SystemResolver::new());
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let ended = rt.block_on(async move {
        let daemon = Arc::new(Daemon::new(dirs, recorder, backend, resolver, shim));
        let server = Server::new(daemon, idle);
        let listener = server.bind()?;
        server.run(listener).await
    });
    // This waits for its threads, and so for what still keeps this process: a
    // process of a session or of an MCP server that does not go, or a file
    // being read. Whoever has to find the daemon meanwhile needs the pid file.
    drop(rt);
    ended
}
