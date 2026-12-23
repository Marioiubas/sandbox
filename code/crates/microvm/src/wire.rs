//! What crosses between host and guest (ADR-075). The guest is hostile from
//! the moment the workload runs. Before that its init sends one [`Started`];
//! after it the host reads a bounded [`Report`] and then the bytes of the
//! outputs *it* asked for, in the order it asked. The guest names no path,
//! and the host mounts and parses no guest filesystem.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};

/// vsock ports the guest connects to on the host (CID 2).
pub const CONTROL: u32 = 5000;
pub const STDOUT: u32 = 5001;
pub const STDERR: u32 = 5002;
/// The egress bridge: guest loopback TCP to this port, as in every tier.
pub const EGRESS: u32 = 3128;
/// In the order the jail helper hands their listeners over.
pub const PORTS: [u32; 4] = [CONTROL, STDOUT, STDERR, EGRESS];

/// Host to guest on [`CONTROL`], one byte each: start the workload, the host
/// has everything; any other value is a signal number for the workload.
pub const GO: u8 = 0x80;
pub const DONE: u8 = 0x81;

const MAX_JSON: usize = 2 << 20;
const SECTOR: usize = 512;

/// What the guest runs, on a small raw drive.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub argv: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// Absolute paths, the same as on the host: the workspace copy, the
    /// session's temporary directory (trust bundle), and an empty home.
    pub workspace: String,
    pub tmp: String,
    pub home: String,
    pub outputs: Vec<String>,
    pub uid: u32,
    pub gid: u32,
    /// (`RLIMIT_*`, value), applied to the workload in the guest.
    pub rlimits: Vec<(i32, u64)>,
}

impl Job {
    /// Length-prefixed JSON, padded to whole sectors.
    pub fn to_block(&self) -> io::Result<Vec<u8>> {
        let mut b = vec![];
        write_json(&mut b, self)?;
        b.resize(b.len().next_multiple_of(SECTOR), 0);
        Ok(b)
    }
}

/// One thing the guest's init checked as the workload's user, before the
/// workload ran.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

/// Same shape as the contract's `executable` (ADR-060).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Executable {
    pub path: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interpreter: Option<HashedFile>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashedFile {
    pub path: String,
    pub sha256: String,
}

/// Sent before anything of the workload runs.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Started {
    pub kernel: String,
    pub checks: Vec<Check>,
    /// `None`: `argv[0]` is no executable file in the guest.
    pub executable: Option<Executable>,
    /// The guest could not be set up.
    pub error: Option<String>,
}

/// How the workload ended, by the guest's account.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    /// Processes the guest kernel killed because its memory ran out.
    pub oom_kills: u64,
    pub error: Option<String>,
}

pub fn write_json(mut w: impl Write, v: &impl Serialize) -> io::Result<()> {
    let j = serde_json::to_vec(v)?;
    if j.len() > MAX_JSON {
        return Err(io::Error::other("message too long"));
    }
    w.write_all(&(j.len() as u32).to_le_bytes())?;
    w.write_all(&j)
}

pub fn read_json<T: for<'de> Deserialize<'de>>(mut r: impl Read) -> io::Result<T> {
    let mut n = [0u8; 4];
    r.read_exact(&mut n)?;
    let n = u32::from_le_bytes(n) as usize;
    if n > MAX_JSON {
        return Err(io::Error::other("message too long"));
    }
    let mut b = vec![0; n];
    r.read_exact(&mut b)?;
    serde_json::from_slice(&b).map_err(io::Error::other)
}

const NONE: u64 = u64::MAX;
const EXECUTABLE: u64 = 1 << 63;

/// One output: its length and whether it is executable, or [`NONE`] if it is
/// not a regular file.
pub fn write_output(mut w: impl Write, file: Option<(u64, bool, &mut dyn Read)>) -> io::Result<()> {
    let Some((len, exec, r)) = file else { return w.write_all(&NONE.to_le_bytes()) };
    if len >= EXECUTABLE {
        return Err(io::Error::other("output too long"));
    }
    w.write_all(&(len | if exec { EXECUTABLE } else { 0 }).to_le_bytes())?;
    let n = io::copy(&mut r.take(len), &mut w)?;
    if n == len { Ok(()) } else { Err(io::Error::other("output shrank while it was read")) }
}

/// Read one output into `to`; more than `max` bytes is an error.
pub fn read_output(mut r: impl Read, mut to: impl Write, max: u64) -> io::Result<Option<(u64, bool)>> {
    let mut n = [0u8; 8];
    r.read_exact(&mut n)?;
    let n = u64::from_le_bytes(n);
    if n == NONE {
        return Ok(None);
    }
    let (len, exec) = (n & !EXECUTABLE, n & EXECUTABLE != 0);
    if len > max {
        return Err(io::Error::other("output larger than its bound"));
    }
    let got = io::copy(&mut r.take(len), &mut to)?;
    if got == len { Ok(Some((len, exec))) } else { Err(io::ErrorKind::UnexpectedEof.into()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn a_job_survives_the_drive(argv in prop::collection::vec(".*", 1..5), uid: u32) {
            let j = Job { argv, uid, ..Default::default() };
            let b = j.to_block().unwrap();
            prop_assert_eq!(b.len() % SECTOR, 0);
            prop_assert_eq!(read_json::<Job>(&b[..]).unwrap(), j);
        }

        #[test]
        fn an_output_arrives_whole_or_not_at_all(data in prop::collection::vec(any::<u8>(), 0..2000), exec: bool, cut in 0usize..2008) {
            let mut b = vec![];
            write_output(&mut b, Some((data.len() as u64, exec, &mut &data[..]))).unwrap();
            let mut got = vec![];
            prop_assert_eq!(read_output(&b[..], &mut got, 4096).unwrap(), Some((data.len() as u64, exec)));
            prop_assert_eq!(&got, &data);
            if cut < b.len() {
                prop_assert!(read_output(&b[..cut], io::sink(), 4096).is_err());
            }
        }

        #[test]
        fn hostile_bytes_never_panic(b in prop::collection::vec(any::<u8>(), 0..600)) {
            let _ = read_json::<Report>(&b[..]);
            let _ = read_json::<Started>(&b[..]);
            let _ = read_output(&b[..], io::sink(), 64);
        }
    }

    #[test]
    fn bounds_hold() {
        assert!(read_json::<Report>(&(MAX_JSON as u32 + 1).to_le_bytes()[..]).is_err());
        assert!(read_output(&65u64.to_le_bytes()[..], io::sink(), 64).is_err());
        let mut b = vec![];
        write_output(&mut b, None).unwrap();
        assert_eq!(read_output(&b[..], io::sink(), 0).unwrap(), None);
    }
}
