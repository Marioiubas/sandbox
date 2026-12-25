//! `brokerd`: normally started by `broker run`; runs in the foreground.

use std::time::Duration;

fn usage() -> ! {
    eprintln!(
        "usage: brokerd [--idle-exit-secs N]\n\nThe per-user broker daemon. It is started on demand by `broker run`."
    );
    std::process::exit(2)
}

fn main() {
    let mut idle = std::env::var("BROKER_DAEMON_IDLE_SECS").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(900);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--idle-exit-secs" => idle = args.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| usage()),
            "--version" => {
                println!("brokerd {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            _ => usage(),
        }
    }
    if let Err(e) = brokerd::process::run(Duration::from_secs(idle), launcher::host_backend) {
        eprintln!("brokerd: {e:#}");
        std::process::exit(1);
    }
}
