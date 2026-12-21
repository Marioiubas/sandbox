//! External restriction overlays (`broker.restrictions/v1`, ADR-052): the
//! destinations another authority allows, conjoined with the broker's own
//! policy. The intended issuer is AegisQ, which owns data classification and
//! provider policy; the broker owns enforcement. An overlay can only narrow:
//! it compiles to Cedar `forbid` policies on `net.resolve`/`net.connect`
//! (every flow starts with them) for any host no entry permits, and a forbid
//! always overrides a permit. It never grants a host, a credential or a
//! port the policy does not.
//!
//! Strict: unknown fields, duplicates beyond the bounds, patterns the
//! canonicaliser refuses (I6) and port 0 are errors; an overlay that is
//! present but does not parse refuses every session (fail closed).

use crate::cedar::Compiled;
use crate::cedar::compile::lit;
use netguard::HostPattern;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const VERSION: &str = "broker.restrictions/v1";
pub use v2::{Composition, VERSION_V2};
const MAX_ENTRIES: usize = 1024;
const MAX_TEXT: usize = 256;

pub(crate) mod v2;

/// One permitted destination: a host pattern as in `[[egress]]` and,
/// optionally, its ports (absent: any port the policy grants).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestrictionEntry {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<u16>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Restrictions {
    pub version: String,
    /// Who issued it, e.g. `aegisq`.
    pub issuer: String,
    /// The issuer's id for this overlay, recorded on every session.
    pub id: String,
    /// The issuer's source policy digest (`sha256:<hex>`), for evidence
    /// correlation; the broker does not interpret it.
    pub source_digest: String,
    /// The only destinations any session may reach (empty: none).
    pub allow: Vec<RestrictionEntry>,
}

/// A parsed overlay with its exact digest and compiled forbids. For a v2
/// overlay, `restrictions` is its persistent part in v1 shape (version
/// `broker.restrictions/v2`) and `composition` the rest (ADR-058).
#[derive(Clone, Debug)]
pub struct Overlay {
    pub restrictions: Restrictions,
    /// `sha256:<hex>` of the file's exact bytes.
    pub digest: String,
    pub composition: Option<Composition>,
    pub(crate) policies: Vec<Compiled>,
}

fn text_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_TEXT && !s.chars().any(char::is_control)
}

impl Overlay {
    /// Parse and compile an overlay file's bytes (v1 or v2, by `version`).
    pub fn parse(bytes: &[u8]) -> Result<Overlay, String> {
        if bytes.len() > 1 << 20 {
            return Err("restriction overlay larger than 1 MiB".into());
        }
        #[derive(Deserialize)]
        struct Peek {
            version: Option<String>,
        }
        if serde_json::from_slice::<Peek>(bytes).ok().and_then(|p| p.version).as_deref() == Some(VERSION_V2) {
            return v2::parse(bytes);
        }
        let r: Restrictions = serde_json::from_slice(bytes).map_err(|e| format!("not a {VERSION} overlay: {e}"))?;
        if r.version != VERSION {
            return Err(format!("overlay version {:?} is not {VERSION}", r.version));
        }
        check_header(&r)?;
        let policy = allow_forbid(&r)?;
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
        Ok(Overlay { restrictions: r, digest, composition: None, policies: vec![policy] })
    }
}

impl Overlay {
    /// The same overlay as another layer (`task` for restrictions carried
    /// by a request), so its policy ids cannot collide with the host's
    /// overlay of the same issuer id (ADR-058).
    pub fn in_layer(mut self, layer: &str) -> Overlay {
        for p in &mut self.policies {
            let id = p.id.replacen("restriction:", &format!("restriction:{layer}:"), 1);
            p.src = p.src.replacen(&format!("@id({})", lit(&p.id)), &format!("@id({})", lit(&id)), 1);
            p.id = id;
        }
        self
    }
}

impl Overlay {
    /// Whether this overlay lets any request reach `host`, an `[[egress]]`
    /// host pattern: some allow entry covers every name `host` covers.
    /// Ports are not considered. Anything that does not parse is not
    /// allowed (fail closed). Used to keep a data-policy route's final
    /// destination within every layer (ADR-072).
    pub fn allows_host(&self, host: &str) -> bool {
        let Ok(want) = HostPattern::parse(host) else { return false };
        self.restrictions.allow.iter().filter_map(|e| HostPattern::parse(&e.host).ok()).any(|p| match &want {
            HostPattern::Exact(h) => p.matches(h),
            HostPattern::Subdomains(b) => p == want || matches!(&p, HostPattern::Subdomains(_)) && p.matches(b),
        })
    }
}

/// Issuer, id and source digest are well-formed; the allow list is bounded.
fn check_header(r: &Restrictions) -> Result<(), String> {
    for (name, v) in [("issuer", &r.issuer), ("id", &r.id)] {
        if !text_ok(v) {
            return Err(format!("overlay {name} must be 1-256 printable characters"));
        }
    }
    let hex = r.source_digest.strip_prefix("sha256:").unwrap_or("");
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("overlay source_digest must be sha256:<64 lowercase hex>".into());
    }
    if r.allow.len() > MAX_ENTRIES {
        return Err(format!("overlay allows at most {MAX_ENTRIES} destinations"));
    }
    Ok(())
}

/// Cedar conditions matching any of `entries` (host pattern and ports).
fn alternatives(entries: &[RestrictionEntry]) -> Result<Vec<String>, String> {
    let mut alts = Vec::new();
    for e in entries {
        let pattern = HostPattern::parse(&e.host).map_err(|err| format!("overlay host {:?}: {err}", e.host))?;
        let host = crate::cedar::compile::host_cond_pub(&pattern);
        let ports = match &e.ports {
            None => "true".to_string(),
            Some(p) if p.is_empty() || p.contains(&0) => {
                return Err(format!("overlay host {:?}: ports must be non-empty and not 0", e.host));
            }
            Some(p) => {
                format!("[{}].contains(context.port)", p.iter().map(u16::to_string).collect::<Vec<_>>().join(", "))
            }
        };
        alts.push(format!("({host} && {ports})"));
    }
    Ok(alts)
}

/// The persistent part: forbid every destination no `allow` entry matches.
fn allow_forbid(r: &Restrictions) -> Result<Compiled, String> {
    let alts = alternatives(&r.allow)?;
    let unless = if alts.is_empty() { "false".to_string() } else { alts.join("\n       || ") };
    let id = format!("restriction:{}", r.id);
    Ok(Compiled {
        id: id.clone(),
        grant: None,
        src: format!(
            "@id({})\n@reason(\"external_restriction\")\nforbid (principal, action in [Broker::Action::\"net.resolve\", Broker::Action::\"net.connect\"], resource)\nunless {{ {unless} }};",
            lit(&id)
        ),
    })
}

#[cfg(test)]
mod tests;
