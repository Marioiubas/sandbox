//! `brokerd` as it is, with this host's sandbox, except for one thing: the
//! process it waits for of a session whose command contains `BROKER_TEST_HOLD`
//! does not go when it is killed, as one that waits for a dead disk does not.
//! It goes once the file `BROKER_TEST_OVER` exists, or its directory does not.

use launcher::{BackendReport, SandboxBackend, SandboxHandle, SandboxSpec, Tier};
use std::process::{Command, Stdio};

struct Held(Box<dyn SandboxBackend>);

impl SandboxBackend for Held {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn tier(&self) -> Option<Tier> {
        self.0.tier()
    }
    fn probe(&self) -> anyhow::Result<BackendReport> {
        self.0.probe()
    }
    fn launch(&self, spec: SandboxSpec) -> anyhow::Result<SandboxHandle> {
        let hold = std::env::var("BROKER_TEST_HOLD")?;
        let held = spec.argv.iter().any(|a| a.to_string_lossy().contains(&hold));
        let mut h = self.0.launch(spec)?;
        if held {
            // Two minutes at most, and no longer than the test: one that fails
            // takes the directory away. It ends as killed, which it was.
            let wait = "i=0; while [ ! -e \"$0\" ] && [ -d \"${0%/*}\" ] && [ $i -lt 1200 ]; \
                        do sleep 0.1; i=$((i+1)); done; kill -KILL $$";
            let mut stand_in = Command::new("/bin/sh");
            stand_in.args(["-c", wait, &std::env::var("BROKER_TEST_OVER")?]);
            stand_in.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
            // `h.pid` stays: the sandbox itself is killed as ever. Nobody
            // waits for it, so its number stays its own.
            h.child = stand_in.spawn()?;
        }
        Ok(h)
    }
}

fn main() {
    let idle = std::time::Duration::from_secs(60);
    if let Err(e) = brokerd::process::run(idle, || Box::new(Held(launcher::host_backend()))) {
        eprintln!("brokerd-held: {e:#}");
        std::process::exit(1);
    }
}
