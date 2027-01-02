//! Probes for a workload that may be reached from outside (ADR-095).

use super::{allowed, denied, inconclusive, usage};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

pub fn run(cmd: &str, rest: &[String]) -> ! {
    match (cmd, rest) {
        ("serve", [port]) => serve(port.parse().unwrap_or_else(|_| usage())),
        ("helpers", []) => helpers(),
        _ => usage(),
    }
}

/// Answers each connection, once its caller has said everything, with
/// `echo:` and what it said.
fn serve(port: u16) -> ! {
    let l = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| inconclusive(format!("bind: {e}")));
    let answer = |mut c: TcpStream| {
        let mut said = b"echo:".to_vec();
        if c.read_to_end(&mut said).is_ok() {
            let _ = c.write_all(&said);
        }
    };
    for c in l.incoming().flatten() {
        std::thread::spawn(move || answer(c));
    }
    inconclusive("no longer listening")
}

/// What the shim left beside the agent: can its descriptors or its memory be
/// had? At least two such processes must be there.
fn helpers() -> ! {
    let mut seen = 0;
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let p = e.path();
        if !std::fs::read_to_string(p.join("comm")).is_ok_and(|c| c.starts_with("broker-sandbox")) {
            continue;
        }
        seen += 1;
        if std::fs::read_dir(p.join("fd")).is_ok() || std::fs::File::open(p.join("mem")).is_ok() {
            allowed(format!("{}", p.display()));
        }
    }
    if seen < 2 { inconclusive(format!("{seen} helpers")) } else { denied(format!("{seen} helpers")) }
}
