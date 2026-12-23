//! `broker-vm-run`: one microVM's supervisor, as the user (ADR-075).
//!
//! It joins the guest to the session: stdout and stderr to the caller's,
//! the egress port to brokerd's socket, and nothing else. It is the
//! session's process as brokerd sees it: it ends with the workload's code,
//! and its end, however it comes, closes the jail helper's stdin, which
//! kills and removes the machine. It dies with brokerd.

use super::{DIR, layer};
use crate::LayerStatus;
use crate::shim::{SHIM_EXIT_REFUSED, STATUS_FD, ShimStatus};
use anyhow::{Context, bail, ensure};
use microvm::jail::{Ended, Ready, Request};
use microvm::wire::{self, Report, Started};
use microvm::{copy::write_new, helper};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Write;
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// From the start of the jailer to the guest's first word.
const BOOT: Duration = Duration::from_secs(30);
/// Connections out of the guest at a time.
const MAX_EGRESS: usize = 256;

#[derive(Debug, Serialize, Deserialize)]
pub struct Plan {
    pub machine: Request,
    pub data_sock: PathBuf,
    /// brokerd's process id.
    pub parent: u32,
    pub host_kernel: String,
    pub outputs: usize,
    pub max_output: u64,
    pub faults: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Finish {
    pub report: Report,
    pub machine: Ended,
}

pub fn main() -> i32 {
    let mut layers = vec![];
    match session(&mut layers) {
        Ok(code) => code,
        Err(e) => {
            let error = format!("{e:#}");
            eprintln!("microvm prototype: {error}");
            // Only the first status counts: after a start brokerd has
            // stopped reading, and the missing end says the rest.
            let _ = status(&ShimStatus { ok: false, layers, error: Some(error) });
            SHIM_EXIT_REFUSED
        }
    }
}

/// Once: afterwards the descriptor's number may be another file's.
fn status(s: &ShimStatus) -> std::io::Result<()> {
    static SENT: AtomicBool = AtomicBool::new(false);
    if SENT.swap(true, Ordering::SeqCst) {
        return Ok(());
    }
    // SAFETY: the descriptor brokerd placed there; closed by this, once.
    let mut f = unsafe { File::from_raw_fd(STATUS_FD) };
    let mut b = serde_json::to_vec(s)?;
    b.push(b'\n');
    f.write_all(&b)
}

fn session(layers: &mut Vec<LayerStatus>) -> anyhow::Result<i32> {
    let vm = PathBuf::from(std::env::args_os().nth(1).context("which session?")?);
    ensure!(vm.file_name().is_some_and(|n| n == DIR), "which session?");
    let plan: Plan = serde_json::from_slice(&std::fs::read(vm.join("plan.json"))?)?;
    // SAFETY: about this process only. brokerd's end is this one's; one that
    // was gone before the signal was armed shows as another parent.
    unsafe {
        ensure!(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == 0, "parent-death signal");
        ensure!(libc::getppid() as u32 == plan.parent, "brokerd is gone");
        // The helper has no part in the report.
        ensure!(libc::fcntl(STATUS_FD, libc::F_SETFD, libc::FD_CLOEXEC) == 0, "status descriptor");
    }
    let fault = |f: &str| plan.faults.iter().any(|x| x == f);
    ensure!(!fault("vm-supervisor"), "fault injected (vm-supervisor)");
    let signals = UnixDatagram::bind(vm.join("signal"))?;

    let (helper, [control, out, err, egress]) = start(&vm, &plan, layers)?;
    let mut control = accept(&control, &helper, Instant::now() + BOOT)?;
    control.set_read_timeout(Some(BOOT))?;
    let started: Started = wire::read_json(&control).context("the guest did not report")?;
    write_new(&vm.join("started.json"), &serde_json::to_vec(&started)?)?;
    if let Some(e) = &started.error {
        bail!("the guest could not be set up: {e}");
    }
    let other = !started.kernel.is_empty() && started.kernel != plan.host_kernel;
    layers.push(layer(
        "guest-kernel",
        other && !fault("guest-kernel"),
        format!("{} (host {})", started.kernel, plan.host_kernel),
    ));
    layers.extend(started.checks.iter().map(|c| layer(&c.name, c.ok && !fault(&c.name), c.detail.clone())));
    if let Some(l) = layers.iter().find(|l| l.required && !l.ok) {
        bail!("{} failed inside the guest ({})", l.name, l.detail);
    }
    ensure!(started.checks.len() >= 4, "the guest did not check itself");
    ensure!(started.executable.is_some(), "the command is not an executable file in the guest");

    let relays = [relay(out, std::io::stdout())?, relay(err, std::io::stderr())?];
    bridge(egress, plan.data_sock.clone());
    status(&ShimStatus { ok: true, layers: std::mem::take(layers), error: None })?;
    control.set_read_timeout(None)?;
    control.write_all(&[wire::GO])?;
    let mut to_guest = control.try_clone()?;
    std::thread::spawn(move || {
        let mut b = [0u8; 1];
        while signals.recv(&mut b).is_ok() {
            if (1..64).contains(&b[0]) && to_guest.write_all(&b).is_err() {
                break;
            }
        }
    });

    // No bound here: brokerd holds the deadline and kills this process.
    let report: Result<Report, _> = wire::read_json(&control);
    let mut whole = report.as_ref().is_ok_and(|r| r.error.is_none());
    if whole {
        std::fs::create_dir(vm.join("out"))?;
        for i in 0..plan.outputs {
            whole = whole && output(&control, &vm.join("out").join(i.to_string()), plan.max_output).is_ok();
        }
        // Everything the workload wrote, before the machine may stop: they end
        // when the last of its processes has.
        for r in relays {
            let _ = r.join();
        }
        let _ = control.write_all(&[wire::DONE]);
    }
    let machine = helper.finish()?;
    match report {
        Ok(report) if whole => {
            let oom = report.oom_kills > 0 || machine.host_oom;
            let code = match (report.exit_code, report.signal) {
                // As the broker tier: over its memory, a session has failed.
                _ if oom => 128 + libc::SIGKILL,
                (Some(c), _) => c,
                (_, s) => 128 + s.unwrap_or(0),
            };
            write_new(&vm.join("end.json"), &serde_json::to_vec(&Finish { report, machine })?)?;
            Ok(code)
        }
        r => {
            let why = r.map_or_else(|e| e.to_string(), |r| r.error.unwrap_or_else(|| "its outputs broke off".into()));
            bail!("the guest ended without an account of its workload ({why}); its console ends: {:?}", machine.console)
        }
    }
}

/// The helper's process and this end of its stdin.
struct Helper {
    child: std::process::Child,
    link: OwnedFd,
}

impl Helper {
    /// Close the machine down and hear that it is gone.
    fn finish(mut self) -> anyhow::Result<Ended> {
        // SAFETY: a socket this process owns. The other side sees the end
        // and can still answer.
        unsafe { libc::shutdown(self.link.as_raw_fd(), libc::SHUT_WR) };
        let e = helper::receive(&self.link).ok().and_then(|(b, _)| serde_json::from_slice(&b).ok());
        let _ = self.child.wait();
        e.context("the jail helper ended without having removed the machine")
    }
}

fn start(vm: &Path, plan: &Plan, layers: &mut Vec<LayerStatus>) -> anyhow::Result<(Helper, [UnixListener; 4])> {
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};
    let (link, theirs) = socketpair(AddressFamily::Unix, SockType::SeqPacket, None, SockFlag::SOCK_CLOEXEC)?;
    // Held by the helper until the machine is gone, also when this process
    // is not there to see it.
    let lock = File::create_new(vm.join("lock"))?;
    lock.lock()?;
    let (disk, job) = (File::open(vm.join("disk.img"))?, File::open(vm.join("job"))?);
    let log = File::create_new(vm.join("helper.log"))?;
    let mut c = super::launch::helper("run");
    let child = c.stdin(Stdio::from(theirs)).stdout(Stdio::null()).stderr(log).spawn().context("sudo")?;
    drop(c);
    let h = Helper { child, link };
    helper::send(&h.link, &plan.machine, &[disk.as_raw_fd(), job.as_raw_fd(), lock.as_raw_fd()])?;
    drop(lock);
    let (b, fds) = helper::receive(&h.link)?;
    ensure!(
        !b.is_empty(),
        "the jail helper ended: {}",
        std::fs::read_to_string(vm.join("helper.log")).unwrap_or_default().trim()
    );
    // The images are in the jail now.
    let _ = std::fs::remove_file(vm.join("disk.img"));
    let r: Ready = serde_json::from_slice(&b)?;
    let (Some(slot), Some(uid)) = (r.slot, r.uid) else {
        bail!("the jail helper refused: {}", r.error.unwrap_or_default());
    };
    let m = &plan.machine;
    layers.push(layer(
        "vm-jail",
        true,
        format!("jailer, slot {slot}, user {uid}; own PID, network, IPC and mount namespaces"),
    ));
    let cpu = m.cpu_millicores.map_or("unbounded".into(), |c| format!("{c} millicores"));
    layers.push(layer("vm-size", true, format!("{} MiB, {} vCPUs, host CPU {cpu}", m.mem_mib, m.vcpus)));
    let ls: Vec<UnixListener> = fds.into_iter().map(UnixListener::from).collect();
    Ok((h, ls.try_into().map_err(|_| anyhow::anyhow!("the jail helper sent no listeners"))?))
}

/// The guest's connection, or why there is none.
fn accept(l: &UnixListener, h: &Helper, until: Instant) -> anyhow::Result<UnixStream> {
    let mut p = [l.as_raw_fd(), h.link.as_raw_fd()].map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
    loop {
        let left = until.saturating_duration_since(Instant::now());
        ensure!(!left.is_zero(), "the guest did not start within {} s", BOOT.as_secs());
        // SAFETY: two pollfds.
        unsafe { libc::poll(p.as_mut_ptr(), 2, left.as_millis() as i32) };
        if p[0].revents != 0 {
            return Ok(l.accept()?.0);
        }
        if p[1].revents != 0 {
            let e = helper::receive(&h.link).ok().and_then(|(b, _)| serde_json::from_slice::<Ended>(&b).ok());
            bail!("the machine ended before the guest spoke: {:?}", e.unwrap_or_default().console);
        }
    }
}

/// One stream of the guest's to one of the caller's. The listener is closed
/// once it connected: a second connection is refused.
fn relay(l: UnixListener, mut to: impl Write + Send + 'static) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new().spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            drop(l);
            // A caller that stopped reading does not stop the workload.
            if std::io::copy(&mut s, &mut to).is_err() {
                let _ = std::io::copy(&mut s, &mut std::io::sink());
            }
            let _ = to.flush();
        }
    })
}

/// The egress port to brokerd, which decides what may pass.
fn bridge(l: UnixListener, to: PathBuf) {
    let open = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        for g in l.incoming() {
            let Ok(g) = g else {
                std::thread::sleep(Duration::from_millis(20));
                continue;
            };
            if open.fetch_add(1, Ordering::SeqCst) >= MAX_EGRESS {
                open.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let (to, count) = (to.clone(), open.clone());
            let joined = std::thread::Builder::new().spawn(move || {
                let _ = join(g, &to);
                count.fetch_sub(1, Ordering::SeqCst);
            });
            if joined.is_err() {
                open.fetch_sub(1, Ordering::SeqCst);
            }
        }
    });
}

fn join(g: UnixStream, to: &Path) -> std::io::Result<()> {
    let h = UnixStream::connect(to)?;
    let (g2, h2) = (g.try_clone()?, h.try_clone()?);
    let up = std::thread::Builder::new().spawn(move || {
        let _ = std::io::copy(&mut &g2, &mut &h2);
        let _ = h2.shutdown(Shutdown::Write);
    })?;
    let _ = std::io::copy(&mut &h, &mut &g);
    // brokerd is done with it, so nothing more can be sent either.
    let _ = g.shutdown(Shutdown::Both);
    let _ = up.join();
    Ok(())
}

/// One output into a private file, or nothing where the guest had none.
fn output(s: &UnixStream, to: &Path, max: u64) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let part = to.with_extension("part");
    let mut f = File::create_new(&part)?;
    if let Some((_, executable)) = wire::read_output(s, &mut f, max)? {
        f.set_permissions(std::fs::Permissions::from_mode(if executable { 0o755 } else { 0o644 }))?;
        std::fs::rename(&part, to)?;
    }
    Ok(())
}
