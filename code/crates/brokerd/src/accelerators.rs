//! The host's accelerator inventory for `broker capabilities` (ADR-065).
//!
//! The daemon reads this on the host, never in a session. It only lists
//! devices: no tier gives a session an accelerator, so `exposure` is
//! `none` for every tier. The inventory decides nothing; a request with
//! `limits.gpus > 0` is refused whatever is listed here.

use execspec::accelerators::{Device, Report};
#[cfg(target_os = "linux")]
use execspec::accelerators::{is_pci_address, kind_of_class, parse_pci_class, parse_pci_id};

pub fn report(tiers: &[&str]) -> Report {
    Report::new(inventory(), host_nodes(), tiers)
}

#[cfg(target_os = "linux")]
fn inventory() -> Vec<Device> {
    let read = |p: &std::path::Path| std::fs::read_to_string(p).ok();
    let Ok(dir) = std::fs::read_dir("/sys/bus/pci/devices") else { return vec![] };
    let mut out: Vec<Device> = dir
        .flatten()
        .filter_map(|e| {
            let pci = e.file_name().into_string().ok().filter(|n| is_pci_address(n))?;
            let kind = kind_of_class(parse_pci_class(&read(&e.path().join("class"))?)?)?;
            Some(Device {
                kind,
                vendor_id: read(&e.path().join("vendor")).and_then(|v| parse_pci_id(&v)),
                device_id: read(&e.path().join("device")).and_then(|v| parse_pci_id(&v)),
                pci: Some(pci),
                name: None,
                unified_memory: false,
            })
        })
        .collect();
    out.sort_by(|a, b| a.pci.cmp(&b.pci));
    out
}

/// On Apple silicon the GPU is part of the SoC and shares its memory.
#[cfg(target_os = "macos")]
fn inventory() -> Vec<Device> {
    if sysctl_u32("hw.optional.arm64") != Some(1) {
        // An Intel Mac's GPUs are not enumerated (ADR-065 open question).
        return vec![];
    }
    let name = sysctl_string("machdep.cpu.brand_string")
        .filter(|n| !n.is_empty() && n.len() <= 120 && !n.chars().any(char::is_control))
        .map(|n| format!("{n} GPU"));
    vec![Device {
        kind: execspec::accelerators::Kind::Gpu,
        vendor_id: Some("106b".into()),
        device_id: None,
        pci: None,
        name,
        unified_memory: true,
    }]
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn inventory() -> Vec<Device> {
    vec![]
}

/// Host device nodes that give access to an accelerator. On macOS a GPU is
/// reached through IOKit, not a device node, so this is empty there.
fn host_nodes() -> Vec<String> {
    let mut out = vec![];
    let mut scan = |dir: &str, keep: &dyn Fn(&str) -> bool| {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                if let Ok(n) = e.file_name().into_string()
                    && keep(&n)
                {
                    out.push(format!("{dir}/{n}"));
                }
            }
        }
    };
    if cfg!(target_os = "linux") {
        scan("/dev", &|n| n.starts_with("nvidia") || n == "kfd");
        scan("/dev/dri", &|_| true);
        scan("/dev/accel", &|_| true);
    }
    out
}

#[cfg(target_os = "macos")]
fn sysctl_u32(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    let mut v: u32 = 0;
    let mut len = std::mem::size_of::<u32>();
    // SAFETY: `v` and `len` are valid for the size passed; `c` is NUL-terminated.
    let rc = unsafe { libc::sysctlbyname(c.as_ptr(), (&raw mut v).cast(), &raw mut len, std::ptr::null_mut(), 0) };
    (rc == 0 && len == std::mem::size_of::<u32>()).then_some(v)
}

#[cfg(target_os = "macos")]
fn sysctl_string(name: &str) -> Option<String> {
    let c = std::ffi::CString::new(name).ok()?;
    let mut buf = [0u8; 256];
    let mut len = buf.len();
    // SAFETY: `buf` and `len` describe a writable buffer; `c` is NUL-terminated.
    let rc = unsafe { libc::sysctlbyname(c.as_ptr(), buf.as_mut_ptr().cast(), &raw mut len, std::ptr::null_mut(), 0) };
    if rc != 0 || len == 0 || len > buf.len() {
        return None;
    }
    let s = buf[..len].split(|b| *b == 0).next()?;
    String::from_utf8(s.to_vec()).ok()
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_host_report_is_well_formed_and_exposes_nothing() {
        let r = super::report(&["broker"]);
        r.check().unwrap();
        assert!(r.exposure.values().all(|e| *e == execspec::accelerators::Exposure::None));
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        assert!(r.inventory.iter().any(|d| d.unified_memory), "Apple silicon has an integrated GPU: {r:?}");
    }
}
