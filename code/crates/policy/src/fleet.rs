//! A fleet's revocation list (`broker.revocations/v1`, ADR-086): what an
//! organisation has stopped on every host that has the list, and the edition
//! numbers that keep an older file from coming back.
//!
//! It only narrows (I3): an entry ends sessions and refuses new ones, and
//! there is none that allows anything. A list that does not parse is not "no
//! list": the broker refuses every session (fail closed).
//!
//! As with governance, what the file is trusted for comes from where it lives
//! (checked by `brokerd`), not from a signature: that waits for G-CRYPTO.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub const VERSION: &str = "broker.revocations/v1";
/// The largest list accepted, and the most entries in one.
pub const MAX_BYTES: usize = 1024 * 1024;
pub const MAX_ENTRIES: usize = 10_000;
/// The highest serial: every JSON reader keeps an integer up to here exact.
pub const MAX_SERIAL: u64 = (1 << 53) - 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub version: String,
    /// Who issued it. Serials are counted for each issuer.
    pub issuer: String,
    /// Higher in every new edition: a host refuses an older one, and another
    /// file with the same number.
    pub serial: u64,
    /// Unix seconds. From then on the host starts nothing until it has a
    /// newer list: it may have missed one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<i64>,
    pub revoked: Vec<Stop>,
}

/// What an entry stops, on every host that has the list, for as long as it is
/// listed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "kind")]
pub enum Stop {
    /// Every session. (With braces: serde lets a unit variant carry unknown
    /// fields.)
    Everything {},
    /// Every workload of a scheduler workspace.
    Workspace { workspace_id: String },
    /// One workload, or one attempt of it.
    Workload {
        workspace_id: String,
        workload_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attempt_id: Option<String>,
    },
    /// The sessions of one user of an identity provider, as `brokerd`
    /// verified them (`broker login`, a CI identity token).
    Principal { issuer: String, subject: String },
    /// Sessions that started under this governance file (its `sha256:`), so
    /// that a stricter one need not wait for them to end.
    Governance { digest: String },
}

/// What a session is, for matching. What is not known of it matches nothing
/// that asks for it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Target<'a> {
    /// `(workspace_id, workload_id, attempt_id)` of a `broker exec`.
    pub exec: Option<(&'a str, &'a str, &'a str)>,
    /// `(issuer, subject)` of a verified identity.
    pub principal: Option<(&'a str, &'a str)>,
    pub governance: Option<&'a str>,
}

impl Stop {
    pub fn covers(&self, t: &Target) -> bool {
        match self {
            Stop::Everything {} => true,
            Stop::Workspace { workspace_id } => t.exec.is_some_and(|(ws, ..)| ws == workspace_id),
            Stop::Workload { workspace_id, workload_id, attempt_id } => t.exec.is_some_and(|(ws, wl, at)| {
                ws == workspace_id && wl == workload_id && attempt_id.as_deref().is_none_or(|a| a == at)
            }),
            Stop::Principal { issuer, subject } => t.principal == Some((issuer, subject)),
            Stop::Governance { digest } => t.governance == Some(digest),
        }
    }

    fn check(&self) -> Result<(), String> {
        let id = |what: &str, v: &str| match execution_id(v) {
            true => Ok(()),
            false => Err(format!("{what} must be 1 to 128 characters of [A-Za-z0-9._:-]")),
        };
        match self {
            Stop::Everything {} => Ok(()),
            Stop::Workspace { workspace_id } => id("workspace_id", workspace_id),
            Stop::Workload { workspace_id, workload_id, attempt_id } => {
                id("workspace_id", workspace_id)?;
                id("workload_id", workload_id)?;
                attempt_id.as_deref().map_or(Ok(()), |a| id("attempt_id", a))
            }
            Stop::Principal { issuer, subject } => {
                let ok = |v: &str| !v.is_empty() && v.len() <= 512 && !v.chars().any(char::is_control);
                match ok(issuer) && ok(subject) {
                    true => Ok(()),
                    false => Err("a principal needs an issuer and a subject of 1 to 512 printable bytes".into()),
                }
            }
            Stop::Governance { digest } => match digest.strip_prefix("sha256:") {
                Some(h) if h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) => Ok(()),
                _ => Err("a governance digest is sha256: and 64 lowercase hex digits".into()),
            },
        }
    }
}

fn execution_id(v: &str) -> bool {
    !v.is_empty() && v.len() <= 128 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

/// A parsed list and the `sha256:` of its exact bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    pub file: File,
    pub digest: String,
}

impl List {
    pub fn parse(bytes: &[u8]) -> Result<List, String> {
        if bytes.len() > MAX_BYTES {
            return Err(format!("larger than {MAX_BYTES} bytes"));
        }
        let file: File = serde_json::from_slice(bytes).map_err(|e| format!("not a {VERSION} file: {e}"))?;
        if file.version != VERSION {
            return Err(format!("version {:?} is not {VERSION}", file.version));
        }
        if !crate::governance::text_ok(&file.issuer) {
            return Err("issuer must be 1-128 printable ASCII characters".into());
        }
        check_edition(Some(file.serial), file.valid_until)?;
        if file.revoked.len() > MAX_ENTRIES {
            return Err(format!("more than {MAX_ENTRIES} entries"));
        }
        for (i, s) in file.revoked.iter().enumerate() {
            s.check().map_err(|e| format!("revoked[{i}]: {e}"))?;
        }
        Ok(List { file, digest: format!("sha256:{}", hex::encode(Sha256::digest(bytes))) })
    }

    pub fn covers(&self, t: &Target) -> bool {
        self.file.revoked.iter().any(|s| s.covers(t))
    }

    /// What this list names and `before` did not. Whoever `before` let start
    /// is covered by this list exactly if one of these covers it.
    pub fn added(&self, before: Option<&List>) -> Vec<Stop> {
        let had: HashSet<&Stop> = before.iter().flat_map(|l| &l.file.revoked).collect();
        self.file.revoked.iter().filter(|s| !had.contains(s)).cloned().collect()
    }

    /// `issuer #serial`, for people.
    pub fn name(&self) -> String {
        format!("{} #{}", self.file.issuer, self.file.serial)
    }
}

/// The numbers of an edition, of a list or of governance, are in range.
pub(crate) fn check_edition(serial: Option<u64>, valid_until: Option<i64>) -> Result<(), String> {
    if serial.is_some_and(|s| !(1..=MAX_SERIAL).contains(&s)) {
        return Err(format!("serial is 1 to {MAX_SERIAL}"));
    }
    if valid_until.is_some_and(|t| t <= 0) {
        return Err("valid_until is a time in Unix seconds".into());
    }
    Ok(())
}

/// Whether an edition with `valid_until` may still be used at `now`.
pub fn current(valid_until: Option<i64>, now: i64) -> Result<(), String> {
    match valid_until {
        Some(t) if now >= t => Err(format!("it was valid until {t} (Unix time) and no newer one has arrived")),
        _ => Ok(()),
    }
}

/// Whether `(serial, digest)` may follow `seen`, the newest edition a host
/// has had of one file of one issuer. `true` if it is a new one.
pub fn follows(seen: Option<(u64, &str)>, serial: u64, digest: &str) -> Result<bool, String> {
    match seen {
        Some((s, _)) if serial < s => {
            Err(format!("serial {serial} is older than {s}, which this host has already had"))
        }
        Some((s, d)) if serial == s && digest != d => {
            Err(format!("it differs from the file this host has already had with the same serial {s}"))
        }
        Some((s, _)) if serial == s => Ok(false),
        _ => Ok(true),
    }
}

#[cfg(test)]
mod tests;
