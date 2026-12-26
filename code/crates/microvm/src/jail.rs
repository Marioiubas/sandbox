//! What the root helper is asked and what it gives Firecracker (ADR-075).
//!
//! The caller is an ordinary user and the helper is root, so the request is
//! three numbers and nothing else: no path, no name, no argument. The disk
//! and the job arrive as open descriptors, which the caller could only have
//! if it may read them.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Everything the tier needs on a host, root's and writable by no one else.
pub const ROOT: &str = "/opt/broker-vm";
pub const HELPER: &str = "/opt/broker-vm/bin/broker-vm-jail";
/// Files the setup script installs, relative to [`ROOT`].
pub const FILES: [&str; 6] = [
    "bin/broker-vm-jail",
    "bin/firecracker",
    "bin/jailer",
    "images/vmlinux",
    "images/initrd.cpio",
    "images/rootfs.ext4",
];
/// `sha256sum` output over [`FILES`], checked when they were installed.
pub const MANIFEST: &str = "SHA256SUMS";

/// Machines at a time on one host, over all users.
pub const SLOTS: u32 = 16;
/// Slot n runs as user and group `UID_BASE + n`: above every range that
/// systemd documents for users, containers and dynamic services.
pub const UID_BASE: u32 = 0x7000_0000;
/// The guest kernel and init need this much before a workload does.
pub const MIN_MIB: u32 = 128;
pub const DEFAULT_MIB: u32 = 512;
pub const DEFAULT_VCPUS: u32 = 2;
/// Firecracker's own bound.
pub const MAX_VCPUS: u32 = 32;
/// Host memory beside the guest's: Firecracker itself.
const VMM_MIB: u64 = 96;
/// The largest disk image: a workspace and scratch space at their bounds.
pub const MAX_DISK: u64 = 170 << 30;
/// One packet each way.
pub const MAX_MESSAGE: usize = 8 << 10;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub v: u32,
    pub mem_mib: u32,
    pub vcpus: u32,
    /// Host CPU time, over all of the machine's threads.
    pub cpu_millicores: Option<u32>,
}

impl Request {
    pub fn parse(b: &[u8]) -> Result<Request, String> {
        if b.len() > MAX_MESSAGE {
            return Err("request too long".into());
        }
        let r: Request = serde_json::from_slice(b).map_err(|e| e.to_string())?;
        if r.v != 1 {
            return Err(format!("unsupported version {}", r.v));
        }
        if !(MIN_MIB..=1 << 20).contains(&r.mem_mib) {
            return Err(format!("mem_mib is {MIN_MIB} to {}", 1 << 20));
        }
        if !(1..=MAX_VCPUS).contains(&r.vcpus) {
            return Err(format!("vcpus is 1 to {MAX_VCPUS}"));
        }
        if r.cpu_millicores.is_some_and(|m| !(1..=MAX_VCPUS * 1000).contains(&m)) {
            return Err(format!("cpu_millicores is 1 to {}", MAX_VCPUS * 1000));
        }
        Ok(r)
    }

    /// The machine's cgroup files. No swap: a guest over its memory would
    /// otherwise be the host's problem.
    pub fn cgroup(&self) -> Vec<(&'static str, String)> {
        let mut v = vec![
            ("memory.max", ((u64::from(self.mem_mib) + VMM_MIB) << 20).to_string()),
            ("memory.swap.max", "0".into()),
            ("pids.max", (self.vcpus + 16).to_string()),
        ];
        if let Some(m) = self.cpu_millicores {
            v.push(("cpu.max", format!("{} 100000", u64::from(m) * 100)));
        }
        v
    }
}

/// The helper's first answer; with `slot`, the listeners of [`crate::wire::PORTS`]
/// come with it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    pub slot: Option<u32>,
    pub uid: Option<u32>,
    pub error: Option<String>,
}

/// The helper's last: the machine and everything of it is gone.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ended {
    /// The end of the serial console and the VMM's output; the guest
    /// controls it. For a message, never a decision.
    pub console: String,
    pub memory_peak_bytes: Option<u64>,
    pub cpu_usec: u64,
    /// The host killed the machine at its own bound.
    pub host_oom: bool,
}

pub fn jail_dir(root: &Path, slot: u32) -> PathBuf {
    root.join("jails/firecracker").join(slot.to_string())
}

/// Firecracker's own configuration, by paths inside its jail.
pub fn vm_config(r: &Request) -> serde_json::Value {
    let drive = |id: &str, path: &str, ro: bool| serde_json::json!({"drive_id": id, "path_on_host": path, "is_root_device": false, "is_read_only": ro});
    serde_json::json!({
        "boot-source": {
            "kernel_image_path": "/vmlinux",
            "initrd_path": "/initrd.cpio",
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off quiet loglevel=1 rdinit=/init",
        },
        "drives": [drive("base", "/rootfs.ext4", true), drive("disk", "/disk", false), drive("job", "/job", true)],
        "machine-config": {"vcpu_count": r.vcpus, "mem_size_mib": r.mem_mib},
        "vsock": {"guest_cid": 3, "uds_path": "/v"},
        "entropy": {},
    })
}

/// The jailer's arguments. It drops to the slot's user and closes every
/// other descriptor; the namespaces and the cgroup are the helper's.
pub fn jailer_args(root: &Path, slot: u32, disk: u64) -> Vec<String> {
    let uid = (UID_BASE + slot).to_string();
    let p = |s: &str| root.join(s).display().to_string();
    [
        "--id",
        &slot.to_string(),
        "--exec-file",
        &p("bin/firecracker"),
        "--uid",
        &uid,
        "--gid",
        &uid,
        "--chroot-base-dir",
        &p("jails"),
        "--resource-limit",
        &format!("fsize={disk}"),
        "--resource-limit",
        "no-file=1024",
        "--",
        "--no-api",
        "--config-file",
        "/vm.json",
    ]
    .map(String::from)
    .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok() -> serde_json::Value {
        serde_json::json!({"v": 1, "mem_mib": 256, "vcpus": 2, "cpu_millicores": 1500})
    }

    /// The caller is not trusted: nothing but bounded numbers gets through.
    #[test]
    fn a_request_is_bounded_numbers_and_nothing_else() {
        let parse = |v: &serde_json::Value| Request::parse(v.to_string().as_bytes());
        let r = parse(&ok()).unwrap();
        let g = r.cgroup();
        assert!(
            g.contains(&("memory.max", (352u64 << 20).to_string())) && g.contains(&("cpu.max", "150000 100000".into()))
        );
        assert!(g.contains(&("memory.swap.max", "0".into())) && g.contains(&("pids.max", "18".into())));
        for (k, bad) in [
            ("v", 2.into()),
            ("mem_mib", 127.into()),
            ("mem_mib", ((1u64 << 20) + 1).into()),
            ("mem_mib", (-1).into()),
            ("vcpus", 0.into()),
            ("vcpus", 33.into()),
            ("cpu_millicores", 0.into()),
            ("cpu_millicores", 32_001.into()),
            ("path", "/etc/shadow".into()),
            ("uid", 0.into()),
        ] as [(&str, serde_json::Value); 10]
        {
            let mut v = ok();
            v[k] = bad;
            assert!(parse(&v).is_err(), "{k}: {}", v[k]);
        }
        assert!(Request::parse(&vec![b' '; MAX_MESSAGE + 1]).is_err());
    }

    #[test]
    fn every_slot_has_its_own_user_and_directory() {
        let (a, b) = (jailer_args(Path::new(ROOT), 0, 1), jailer_args(Path::new(ROOT), SLOTS - 1, 1));
        let after = |v: &[String], k: &str| v[v.iter().position(|x| x == k).unwrap() + 1].clone();
        for k in ["--uid", "--gid", "--id"] {
            assert_ne!(after(&a, k), after(&b, k));
        }
        assert!(after(&a, "--uid").parse::<u32>().unwrap() >= UID_BASE);
        // Neither seccomp nor the jail is ever turned off.
        assert!(!a.iter().any(|x| x.contains("seccomp") || x == "--daemonize"));
        // A listener's path fits in a socket address (108 bytes).
        assert!(jail_dir(Path::new(ROOT), SLOTS).join("root/v_5000").as_os_str().len() < 100);
        let c = vm_config(&Request { v: 1, mem_mib: 128, vcpus: 1, cpu_millicores: None });
        assert!(c.get("network-interfaces").is_none());
        assert_eq!(c["drives"][0]["is_read_only"], true);
    }

    /// Firecracker can hand a host device to its guest since 1.19 (VFIO, a
    /// developer preview). That takes `--enable-pci` and a section of its
    /// own; this machine has neither, and no section but these (ADR-089).
    #[test]
    fn no_host_device_is_passed_to_the_guest() {
        let c = vm_config(&Request { v: 1, mem_mib: 128, vcpus: 1, cpu_millicores: None });
        // In no order: another crate of the workspace decides about that.
        let mut keys: Vec<&str> = c.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["boot-source", "drives", "entropy", "machine-config", "vsock"]);
        assert!(c["boot-source"]["boot_args"].as_str().unwrap().split(' ').any(|a| a == "pci=off"));
        let a = jailer_args(Path::new(ROOT), 0, 1);
        let vmm: Vec<&str> = a.iter().map(String::as_str).skip_while(|x| *x != "--").collect();
        assert_eq!(vmm, ["--", "--no-api", "--config-file", "/vm.json"]);
    }
}
