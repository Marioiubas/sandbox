//! What crosses between host and guest. The guest is hostile from the
//! moment the workload runs, so the host reads only this: a bounded report,
//! then the bytes of the outputs *it* asked for, in the order it asked. The
//! guest names no path and the host mounts and parses no guest filesystem.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};

/// vsock ports the guest connects to on the host (CID 2).
pub const CONTROL: u32 = 5000;
pub const STDOUT: u32 = 5001;
pub const STDERR: u32 = 5002;
/// The egress bridge: guest loopback TCP to this port, as in every tier.
pub const EGRESS: u32 = 3128;

const MAX_JSON: usize = 2 << 20;
const SECTOR: usize = 512;

/// What the guest runs, on a small raw drive.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Job {
    pub argv: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub workspace: String,
    pub outputs: Vec<String>,
    pub uid: u32,
    pub gid: u32,
    /// (`RLIMIT_*`, value), applied to the workload in the guest.
    pub rlimits: Vec<(i32, u64)>,
    pub egress: bool,
}

impl Job {
    /// Length-prefixed JSON, padded to whole sectors.
    pub fn to_block(&self) -> Vec<u8> {
        let j = serde_json::to_vec(self).expect("plain data");
        let mut b = (j.len() as u32).to_le_bytes().to_vec();
        b.extend(j);
        b.resize(b.len().next_multiple_of(SECTOR), 0);
        b
    }

    pub fn read(r: impl Read) -> io::Result<Job> {
        read_json(r)
    }
}

/// How the workload ended, by the guest's account.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub kernel: String,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    /// The guest could not run the workload.
    pub error: Option<String>,
}

pub fn write_json(mut w: impl Write, v: &impl Serialize) -> io::Result<()> {
    let j = serde_json::to_vec(v)?;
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

/// One output: its length, or `None` if it is not a regular file.
pub fn write_output(mut w: impl Write, file: Option<(u64, &mut dyn Read)>) -> io::Result<()> {
    let Some((len, r)) = file else { return w.write_all(&u64::MAX.to_le_bytes()) };
    w.write_all(&len.to_le_bytes())?;
    let n = io::copy(&mut r.take(len), &mut w)?;
    if n == len { Ok(()) } else { Err(io::Error::other("output shrank while it was read")) }
}

/// Read one output into `to`; more than `max` bytes is an error.
pub fn read_output(mut r: impl Read, mut to: impl Write, max: u64) -> io::Result<Option<u64>> {
    let mut n = [0u8; 8];
    r.read_exact(&mut n)?;
    let len = u64::from_le_bytes(n);
    if len == u64::MAX {
        return Ok(None);
    }
    if len > max {
        return Err(io::Error::other("output larger than its bound"));
    }
    let got = io::copy(&mut r.take(len), &mut to)?;
    if got == len { Ok(Some(len)) } else { Err(io::ErrorKind::UnexpectedEof.into()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn a_job_survives_the_drive(argv in prop::collection::vec(".*", 1..5), uid: u32, egress: bool) {
            let j = Job { argv, uid, egress, ..Default::default() };
            let b = j.to_block();
            prop_assert_eq!(b.len() % SECTOR, 0);
            prop_assert_eq!(Job::read(&b[..]).unwrap(), j);
        }

        #[test]
        fn an_output_arrives_whole_or_not_at_all(data in prop::collection::vec(any::<u8>(), 0..2000), cut in 0usize..2008) {
            let mut b = vec![];
            write_output(&mut b, Some((data.len() as u64, &mut &data[..]))).unwrap();
            let mut got = vec![];
            prop_assert_eq!(read_output(&b[..], &mut got, 4096).unwrap(), Some(data.len() as u64));
            prop_assert_eq!(&got, &data);
            if cut < b.len() {
                prop_assert!(read_output(&b[..cut], io::sink(), 4096).is_err());
            }
        }

        #[test]
        fn hostile_bytes_never_panic(b in prop::collection::vec(any::<u8>(), 0..600)) {
            let _ = read_json::<Report>(&b[..]);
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
