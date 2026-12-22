//! A Firecracker research prototype for the `microvm` tier (ADR-074).
//!
//! An example, not a backend: no release builds it, brokerd does not know
//! it, and no broker host offers `microvm`. It exists to measure what the
//! tier costs and to find what `broker.exec/v1` would need from it. It
//! reads the same request and writes the same result as `broker exec`,
//! with the `execspec` types and checks.
//!
//! One static program with two parts:
//! - [`host`]: starts one microVM for one request. It refuses whatever it
//!   does not enforce, brokered egress and credentials included.
//! - [`guest`]: the same program as the guest's init (PID 1), from an
//!   initramfs.
//!
//! What it does not do, and a backend would have to: run under the jailer
//! with a uid per session, write audit rows, honour revocation, fences and
//! leases, and broker egress.

mod wire;

#[cfg(target_os = "linux")]
mod guest;
#[cfg(target_os = "linux")]
mod host;

#[cfg(target_os = "linux")]
fn main() {
    if std::process::id() == 1 {
        guest::init();
    }
    std::process::exit(match host::main() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("microvm prototype: {e:#}");
            125
        }
    });
}

#[cfg(not(target_os = "linux"))]
fn main() {
    let _ = (wire::CONTROL, wire::Job::default().to_block(), wire::Report::default());
    eprintln!("microvm prototype: Firecracker needs Linux and /dev/kvm");
    std::process::exit(125);
}
