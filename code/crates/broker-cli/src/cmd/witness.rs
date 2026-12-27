//! `broker witness`: follow the audit logs of other hosts (ADR-087).
//!
//! It runs on a machine none of those hosts can write to. For each host it
//! keeps one file ([`execspec::witness`]). It asks a host with the command it
//! is given, such as `ssh build-1 broker`, so who answers is decided by that
//! channel and not here. What comes back is data from that host: it is
//! bounded, parsed strictly and never run.

use super::term::one_line;
use execspec::proofs::{Consistency, MAX_BYTES, TreeHead};
use execspec::witness::{Contradiction, Look, MAX_FILE, Witnessed, check_host};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const EXT: &str = "witness";
/// Growth stops this short of [`MAX_FILE`]: a contradiction always fits.
const RESERVE: usize = 4096;

#[derive(clap::Subcommand, Debug)]
pub enum WitnessCmd {
    /// Start to follow a host: take its log's tree head as it is now.
    Enrol {
        /// Where this machine keeps what it witnessed (created if missing).
        #[arg(long)]
        dir: PathBuf,
        /// Your name for the host.
        #[arg(long)]
        host: String,
        /// Give up on a question after this many seconds.
        #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u64).range(1..=86400))]
        timeout: u64,
        /// How to run `broker` on the host, for example `ssh build-1 broker`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Look at a host's log again. It must extend what was witnessed. Exits
    /// with 1 if it does not (that is remembered for good) and with 2 if the
    /// host gave no usable answer (nothing is recorded).
    Update {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u64).range(1..=86400))]
        timeout: u64,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Show every host. Exits with 1 if one contradicted itself, was not seen
    /// for `--max-age` seconds or has an unusable file.
    Status {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        max_age: Option<u64>,
        #[arg(long)]
        json: bool,
    },
}

pub fn run(cmd: WitnessCmd) -> i32 {
    match cmd {
        WitnessCmd::Enrol { dir, host, timeout, command } => match enrol(&dir, &host, timeout, &command) {
            Ok(w) => {
                let k = w.known();
                println!("{host}: enrolled with {} rows, log {}", k.size, k.genesis);
                println!("check on the host itself that `broker audit tree-head` names the same genesis");
                0
            }
            Err(e) => {
                eprintln!("broker: {}", one_line(&format!("{host} is not enrolled: {e:#}")));
                2
            }
        },
        WitnessCmd::Update { dir, host, timeout, command } => match update(&dir, &host, timeout, &command) {
            Ok(w) => match w.contradiction() {
                None => {
                    println!("{host}: {} rows; the log it showed extends what was witnessed", w.known().size);
                    0
                }
                Some((c, at)) => {
                    eprintln!("broker: {host} CONTRADICTS what was witnessed: {} (seen {})", c.says(), when(at));
                    1
                }
            },
            Err(e) => {
                eprintln!("broker: {}", one_line(&format!("{host}: nothing recorded: {e:#}")));
                2
            }
        },
        WitnessCmd::Status { dir, max_age, json } => status(&dir, max_age, json),
    }
}

pub fn when(at: i64) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp(at).ok();
    t.and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok()).unwrap_or_else(|| at.to_string())
}

fn invalid(e: execspec::Invalid) -> anyhow::Error {
    anyhow::anyhow!("{}", e.message)
}

/// Whoever else could write here could make it say anything.
fn only_mine(m: &std::fs::Metadata, p: &Path) -> anyhow::Result<()> {
    // SAFETY: no arguments, cannot fail.
    if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
        anyhow::bail!("{} must belong to you, and nobody else may write it", p.display());
    }
    Ok(())
}

fn check_dir(dir: &Path) -> anyhow::Result<()> {
    let m = std::fs::metadata(dir).map_err(|e| anyhow::anyhow!("{}: {e}", dir.display()))?;
    if !m.is_dir() {
        anyhow::bail!("{} is not a directory", dir.display());
    }
    only_mine(&m, dir)
}

fn file_of(dir: &Path, host: &str) -> PathBuf {
    dir.join(format!("{host}.{EXT}"))
}

/// What is known of `host`. The name in the file must be the file's name.
pub fn load(dir: &Path, host: &str) -> anyhow::Result<Witnessed> {
    check_host(host).map_err(invalid)?;
    check_dir(dir)?;
    let p = file_of(dir, host);
    let open = std::fs::File::options().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&p);
    let f = match open {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => anyhow::bail!("{host} is not enrolled here"),
        Err(e) => anyhow::bail!("{}: {e}", p.display()),
    };
    let m = f.metadata()?;
    if !m.is_file() {
        anyhow::bail!("{} is not a file", p.display());
    }
    only_mine(&m, &p)?;
    let mut b = Vec::new();
    f.take(MAX_FILE as u64 + 1).read_to_end(&mut b)?;
    let w = Witnessed::parse(&b).map_err(|e| anyhow::anyhow!("{}: {}", p.display(), e.message))?;
    if w.host() != host {
        anyhow::bail!("{} is about {}", p.display(), w.host());
    }
    Ok(w)
}

/// Replaced as a whole, and on disk before this returns.
fn store(dir: &Path, w: &Witnessed) -> anyhow::Result<()> {
    let b = w.to_bytes();
    if b.len() > MAX_FILE - if w.contradiction().is_some() { 0 } else { RESERVE } {
        anyhow::bail!("the witness file is full (64 MiB)");
    }
    let p = file_of(dir, w.host());
    let tmp = dir.join(format!(".{}.tmp", w.host()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::File::options().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(&b)?;
    f.sync_all()?;
    std::fs::rename(&tmp, &p)?;
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// One look at a host at a time. Held until the file is closed.
fn lock(dir: &Path, host: &str) -> anyhow::Result<std::fs::File> {
    let p = dir.join(format!(".{host}.lock"));
    let mut open = std::fs::File::options();
    let f = open.write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&p)?;
    f.lock()?;
    Ok(f)
}

fn enrol(dir: &Path, host: &str, timeout: u64, command: &[String]) -> anyhow::Result<Witnessed> {
    check_host(host).map_err(invalid)?;
    if !dir.exists() {
        std::fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    check_dir(dir)?;
    let _one = lock(dir, host)?;
    if file_of(dir, host).symlink_metadata().is_ok() {
        anyhow::bail!("it is already; to start afresh, use another name");
    }
    let asked = brokerd::clock::now();
    let head = tree_head(command, Duration::from_secs(timeout))?;
    let w = Witnessed::enrol(host, &head, asked, brokerd::clock::now()).map_err(invalid)?;
    store(dir, &w)?;
    Ok(w)
}

fn update(dir: &Path, host: &str, timeout: u64, command: &[String]) -> anyhow::Result<Witnessed> {
    load(dir, host)?;
    let _one = lock(dir, host)?;
    // Again: another one may have looked while this waited.
    let mut w = load(dir, host)?;
    if w.contradiction().is_some() {
        return Ok(w);
    }
    let (limit, asked) = (Duration::from_secs(timeout), brokerd::clock::now());
    let head = tree_head(command, limit)?;
    let mut look = w.look(&head);
    if let Look::Longer { from, to } = look {
        let (from, to) = (from.to_string(), to.to_string());
        let answer = ask(command, &["audit", "consistency", "--from", &from, "--to", &to], limit)?;
        look = w.extends(&head, &Consistency::parse(&answer).map_err(invalid)?).map_err(invalid)?;
    }
    let at = brokerd::clock::now();
    if let Look::Contradicts(c) = look {
        w.contradicted(c, &head, asked, at).map_err(invalid)?;
        // Said in any case, also when it cannot be kept.
        if let Err(e) = store(dir, &w) {
            eprintln!("broker: {}", one_line(&format!("{host}: THE NEXT LINE COULD NOT BE RECORDED: {e:#}")));
        }
        return Ok(w);
    }
    w.saw(&head, asked, at).map_err(invalid)?;
    store(dir, &w)?;
    Ok(w)
}

fn tree_head(command: &[String], limit: Duration) -> anyhow::Result<TreeHead> {
    TreeHead::parse(&ask(command, &["audit", "tree-head"], limit)?).map_err(invalid)
}

/// Everything `r` gives, up to one byte more than `most`; the rest is read
/// and dropped, so that who writes it is not held up.
fn up_to(mut r: impl Read + Send + 'static, most: usize) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = r.by_ref().take(most as u64 + 1).read_to_end(&mut b);
        let _ = std::io::copy(&mut r, &mut std::io::sink());
        let _ = tx.send(b);
    });
    rx
}

/// Run `command` with `args` after it, and take what it prints.
fn ask(command: &[String], args: &[&str], limit: Duration) -> anyhow::Result<Vec<u8>> {
    let deadline = Instant::now() + limit;
    let left = || deadline.saturating_duration_since(Instant::now());
    let mut c = Command::new(&command[0])
        .args(&command[1..])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| anyhow::anyhow!("{}: {e}", command[0]))?;
    let out = up_to(c.stdout.take().expect("piped"), MAX_BYTES);
    let err = up_to(c.stderr.take().expect("piped"), 2000);
    let status = loop {
        match c.try_wait()? {
            Some(s) => break s,
            None if left().is_zero() => {
                let _ = c.kill();
                let _ = c.wait();
                anyhow::bail!("no answer within {} s", limit.as_secs());
            }
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    };
    if !status.success() {
        let e = err.recv_timeout(left().min(Duration::from_secs(1))).unwrap_or_default();
        anyhow::bail!("asking for `{}` failed ({status}): {}", args.join(" "), String::from_utf8_lossy(&e).trim());
    }
    let b = out.recv_timeout(left()).map_err(|_| anyhow::anyhow!("no answer within {} s", limit.as_secs()))?;
    if b.len() > MAX_BYTES {
        anyhow::bail!("the answer is larger than 1 MiB");
    }
    Ok(b)
}

/// Why a host needs someone's attention, if it does.
fn wrong(w: &Witnessed, now: i64, max_age: Option<u64>) -> Option<String> {
    if let Some((c, at)) = w.contradiction() {
        return Some(format!("{} (seen {})", c.says(), when(at)));
    }
    let age = now.saturating_sub(w.known().asked);
    match max_age {
        // A look from the future says that the clock went back.
        Some(m) if age < 0 || age as u64 > m => Some(format!("not seen for {age} s")),
        _ => None,
    }
}

fn status(dir: &Path, max_age: Option<u64>, json: bool) -> i32 {
    let names = || -> anyhow::Result<Vec<String>> {
        check_dir(dir)?;
        let mut names = Vec::new();
        for e in std::fs::read_dir(dir)? {
            let p = PathBuf::from(e?.file_name());
            if p.extension().is_some_and(|x| x == EXT) {
                names.push(p.file_stem().unwrap_or_default().to_string_lossy().into_owned());
            }
        }
        names.sort();
        if names.is_empty() {
            anyhow::bail!("no host is enrolled in {}", dir.display());
        }
        Ok(names)
    };
    let names = match names() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("broker: {e:#}");
            return 1;
        }
    };
    let (mut code, mut all) = (0, Vec::new());
    for name in names {
        let w = load(dir, &name);
        let trouble = match &w {
            Ok(w) => wrong(w, brokerd::clock::now(), max_age),
            Err(e) => Some(format!("unusable: {e:#}")),
        };
        code = code.max(trouble.is_some() as i32);
        let known = w.as_ref().ok().map(|w| w.known().clone());
        let contradiction: Option<Contradiction> = w.as_ref().ok().and_then(|w| w.contradiction()).map(|c| c.0);
        if json {
            all.push(serde_json::json!({
                "host": name, "ok": trouble.is_none(), "problem": trouble, "contradiction": contradiction,
                "genesis": known.as_ref().map(|k| &k.genesis), "size": known.as_ref().map(|k| k.size),
                "root": known.as_ref().map(|k| &k.root), "at": known.as_ref().map(|k| k.at), "asked": known.as_ref().map(|k| k.asked),
            }));
            continue;
        }
        let known = known.map(|k| format!("{} rows at {}", k.size, when(k.at)));
        let says = match trouble {
            None => format!("{name}: {}", known.unwrap_or_default()),
            Some(t) => format!("{name}: PROBLEM: {t}{}", known.map(|k| format!("; before: {k}")).unwrap_or_default()),
        };
        println!("{}", one_line(&says));
    }
    if json {
        println!("{}", serde_json::Value::Array(all));
    }
    code
}

#[cfg(test)]
mod tests;
