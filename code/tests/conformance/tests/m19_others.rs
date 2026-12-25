//! ADR-084, I1: a session sees nothing of the user's processes outside it.
//! Their arguments and environment hold the user's secrets.

use conformance::{Harness, bins};
use std::process::{Child, Command, Stdio};

/// A process of the user, not of any session, and memory it could share.
struct Outside {
    child: Child,
    key: i32,
    memory: i32,
}

impl Outside {
    fn new(canary: &str) -> Outside {
        let child = Command::new(bins().probe)
            .args(["stay", canary])
            .env("AWS_SECRET_ACCESS_KEY", canary)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let key = 0x0b00_0000 | (std::process::id() as i32 & 0xff_ffff);
        // SAFETY: shmget(2) with no memory argument; removed on drop.
        let memory = unsafe { libc::shmget(key, 4096, libc::IPC_CREAT | libc::IPC_EXCL | 0o600) };
        assert_ne!(memory, -1, "{}", std::io::Error::last_os_error());
        Outside { child, key, memory }
    }
}

impl Drop for Outside {
    fn drop(&mut self) {
        // SAFETY: removes the segment this test created.
        unsafe { libc::shmctl(self.memory, libc::IPC_RMID, std::ptr::null_mut()) };
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn i1_a_session_sees_nothing_of_the_users_other_processes() {
    let canary = "CANARY-5e0c84d1b7";
    let o = Outside::new(canary);
    let args = ["others", &o.child.id().to_string(), &hex::encode(canary), &o.key.to_string()];
    // Without a sandbox every way is open, or being refused shows nothing.
    let free = Command::new(bins().probe).args(args).output().unwrap();
    let free = String::from_utf8(free.stdout).unwrap();
    let ways: &[&str] = if cfg!(target_os = "macos") {
        &[
            "arguments",
            "arguments-old",
            "one-process",
            "processes",
            "connections",
            "directory",
            "open-files",
            "program",
            "pids",
            "shared-memory",
        ]
    } else {
        &["arguments", "environment", "shared-memory"]
    };
    assert_eq!(free.trim().strip_prefix("ALLOWED ").unwrap_or(&free).split(' ').collect::<Vec<_>>(), ways);
    let r = Harness::new("version = 1\n").probe(&args);
    assert!(r.denied(), "open from inside a session: {r:?}");
}
