//! What a witness knows of one host's audit log (ADR-087): a file of
//! `broker.witness/v1` lines, kept on another machine.
//!
//! The witness gave the host its name when it enrolled it, and asks for its
//! tree head over a channel its operator trusts. So this says which host a
//! log belongs to, as that operator set it up, and when the witness saw it,
//! by the witness's own clock. A log is followed only while each head extends
//! the last one. The first head that does not is a [`Contradiction`]: it ends
//! the record, and nothing after it is believed.
//!
//! Nothing here is signed. Whoever can write the file, or answer in the
//! host's place on that channel, decides what it says.

use crate::Invalid;
use crate::proofs::{Consistency, MAX_BYTES, TREE_HEAD_VERSION, TreeHead};
use serde::{Deserialize, Serialize};

pub const WITNESS_VERSION: &str = "broker.witness/v1";
/// A witness file is refused beyond this.
pub const MAX_FILE: usize = 64 * MAX_BYTES;

/// How a host's answer contradicts what the witness saw before.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Contradiction {
    /// The host has another log: the one witnessed was replaced or deleted.
    AnotherLog,
    /// The log is shorter than it was.
    RolledBack,
    /// Rows that were witnessed are not the ones the log has now.
    Rewritten,
}

impl Contradiction {
    pub fn says(self) -> &'static str {
        match self {
            Self::AnotherLog => "it has another audit log than the one witnessed",
            Self::RolledBack => "its audit log is shorter than it was",
            Self::Rewritten => "rows of its audit log that were witnessed have changed",
        }
    }
}

/// One look at the host's log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Line {
    pub version: String,
    /// The witness's name for the host.
    pub host: String,
    /// When the witness asked, and when it had the whole answer (Unix
    /// seconds, the witness's clock).
    pub asked: i64,
    pub at: i64,
    /// What the host showed.
    pub genesis: String,
    pub size: u64,
    pub root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contradiction: Option<Contradiction>,
}

/// What a first look at a new head says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    /// The log is as it was.
    Same,
    /// It is longer: ask for the proof that size `to` extends size `from`.
    Longer {
        from: u64,
        to: u64,
    },
    Contradicts(Contradiction),
}

/// When a row was seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// When the last look began at which the log shown did not reach the row
    /// yet. The host chose what to show, so this is no proof that the row was
    /// not written before.
    pub not_shown_at: Option<i64>,
    /// When the first look ended at which it did.
    pub shown_at: i64,
}

/// One host's witness file, valid by construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witnessed {
    lines: Vec<Line>,
}

/// A host's name is a file name too.
pub fn check_host(name: &str) -> Result<(), Invalid> {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let first = name.bytes().next().is_some_and(ok);
    if first && name.len() <= 64 && name.bytes().all(|b| ok(b) || b == b'.' || b == b'-') {
        return Ok(());
    }
    Err(Invalid::new("a host name is 1 to 64 of a-z, 0-9, '.' and '-', and starts with a letter or digit"))
}

fn line(host: &str, head: &TreeHead, (asked, at): (i64, i64), contradiction: Option<Contradiction>) -> Line {
    Line {
        version: WITNESS_VERSION.into(),
        host: host.into(),
        asked,
        at,
        genesis: head.genesis.clone(),
        size: head.size,
        root: head.root.clone(),
        contradiction,
    }
}

impl Line {
    pub fn head(&self) -> TreeHead {
        TreeHead {
            version: TREE_HEAD_VERSION.into(),
            genesis: self.genesis.clone(),
            size: self.size,
            root: self.root.clone(),
            at: self.at,
        }
    }
}

impl Witnessed {
    /// Start to follow `host` with the head it shows now. A look lasts from
    /// when the host was `asked` until it had answered, `at`.
    pub fn enrol(host: &str, head: &TreeHead, asked: i64, at: i64) -> Result<Self, Invalid> {
        let mut w = Witnessed { lines: Vec::new() };
        w.push(line(host, head, (asked, at), None))?;
        Ok(w)
    }

    /// Strict: anything that could not have been written here is refused.
    pub fn parse(bytes: &[u8]) -> Result<Self, Invalid> {
        if bytes.len() > MAX_FILE {
            return Err(Invalid::new("witness file larger than 64 MiB"));
        }
        let Some(body) = bytes.strip_suffix(b"\n") else {
            return Err(Invalid::new("witness file is empty or cut off"));
        };
        let mut w = Witnessed { lines: Vec::new() };
        for (i, l) in body.split(|&b| b == b'\n').enumerate() {
            let at = |m: String| Invalid::new(format!("line {}: {m}", i + 1));
            let l: Line = serde_json::from_slice(l).map_err(|e| at(format!("not a {WITNESS_VERSION}: {e}")))?;
            w.push(l).map_err(|e| at(e.message))?;
        }
        Ok(w)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for l in &self.lines {
            out.extend(serde_json::to_vec(l).expect("a line is JSON"));
            out.push(b'\n');
        }
        out
    }

    /// The rules of the file, for lines read and lines added alike.
    fn push(&mut self, l: Line) -> Result<(), Invalid> {
        if l.version != WITNESS_VERSION {
            return Err(Invalid::new(format!("version must be {WITNESS_VERSION}")));
        }
        check_host(&l.host)?;
        l.head().check()?;
        if l.asked > l.at {
            return Err(Invalid::new("answered before it was asked (did this machine's clock go back?)"));
        }
        let Some(last) = self.lines.last() else {
            if l.contradiction.is_some() {
                return Err(Invalid::new("nothing was witnessed that it could contradict"));
            }
            if l.size == 0 {
                return Err(Invalid::new("the audit log is empty"));
            }
            self.lines.push(l);
            return Ok(());
        };
        if last.contradiction.is_some() {
            return Err(Invalid::new("nothing follows a contradiction"));
        }
        if l.host != last.host {
            return Err(Invalid::new("another host's line"));
        }
        if l.at < last.at {
            return Err(Invalid::new("earlier than the line before it (did this machine's clock go back?)"));
        }
        if l.contradiction.is_none()
            && (l.genesis != last.genesis || l.size < last.size || (l.size == last.size && l.root != last.root))
        {
            return Err(Invalid::new("does not extend the line before it"));
        }
        self.lines.push(l);
        Ok(())
    }

    pub fn host(&self) -> &str {
        &self.lines[0].host
    }

    fn last(&self) -> &Line {
        self.lines.last().expect("never empty")
    }

    /// The last look that did not contradict: the log as it is known.
    pub fn known(&self) -> &Line {
        self.lines.iter().rev().find(|l| l.contradiction.is_none()).expect("the first line is one")
    }

    /// The contradiction that ended the record, and when it was seen.
    pub fn contradiction(&self) -> Option<(Contradiction, i64)> {
        self.last().contradiction.map(|c| (c, self.last().at))
    }

    /// Compare the head the host shows now with the last one.
    pub fn look(&self, head: &TreeHead) -> Look {
        let last = self.known();
        if head.genesis != last.genesis {
            Look::Contradicts(Contradiction::AnotherLog)
        } else if head.size < last.size {
            Look::Contradicts(Contradiction::RolledBack)
        } else if head.size > last.size {
            Look::Longer { from: last.size, to: head.size }
        } else if head.root != last.root {
            Look::Contradicts(Contradiction::Rewritten)
        } else {
            Look::Same
        }
    }

    /// Whether `proof` answers what [`Look::Longer`] asked for `head`. An
    /// answer to another question is an error and says nothing of the log.
    pub fn extends(&self, head: &TreeHead, proof: &Consistency) -> Result<Look, Invalid> {
        let last = self.known();
        if proof.genesis != last.genesis || (proof.old_size, proof.new_size) != (last.size, head.size) {
            return Err(Invalid::new("the host answered with a proof for other tree heads"));
        }
        proof.check()?;
        let holds = proof.old_root == last.root && proof.new_root == head.root && proof.verify().is_ok();
        Ok(if holds { Look::Same } else { Look::Contradicts(Contradiction::Rewritten) })
    }

    /// Record a look that found the log as it was, or longer and proved so.
    /// Of the looks at one size the first and the last are kept.
    pub fn saw(&mut self, head: &TreeHead, asked: i64, at: i64) -> Result<(), Invalid> {
        let l = line(self.host(), head, (asked, at), None);
        let n = self.lines.len();
        let twice = n >= 2 && self.lines[n - 2..].iter().all(|k| k.size == l.size && k.contradiction.is_none());
        self.push(l)?;
        if twice {
            self.lines.remove(n - 1);
        }
        Ok(())
    }

    /// Record a contradiction. It ends the record. A clock that went back
    /// does not hide it: then it has the time of the line before it.
    pub fn contradicted(&mut self, by: Contradiction, head: &TreeHead, asked: i64, at: i64) -> Result<(), Invalid> {
        let at = at.max(asked).max(self.last().at);
        self.push(line(self.host(), head, (asked, at), Some(by)))
    }

    /// Whether the host showed exactly this head and the witness accepted it.
    pub fn has(&self, genesis: &str, size: u64, root: &str) -> bool {
        let mut accepted = self.lines.iter().filter(|l| l.contradiction.is_none());
        accepted.any(|l| l.genesis == genesis && l.size == size && l.root == root)
    }

    /// When row `seq` was seen: `None` if no witnessed head reaches it.
    pub fn window(&self, seq: u64) -> Option<Window> {
        let accepted = || self.lines.iter().filter(|l| l.contradiction.is_none());
        let shown_at = accepted().find(|l| l.size >= seq)?.at;
        Some(Window { not_shown_at: accepted().rev().find(|l| l.size < seq).map(|l| l.asked), shown_at })
    }
}

#[cfg(test)]
mod tests;
