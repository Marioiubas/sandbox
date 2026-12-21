//! The external restriction overlay (`restrictions.json` in the broker's
//! config directory, `broker.restrictions/v1` and `/v2`, ADR-052, ADR-058).
//! Outside every writable mount (I5). Absent: no overlay. Present but not
//! valid: every session is refused (fail closed), since a restriction was
//! intended. A v2 overlay is used only once the host user has approved its
//! exact digest (`broker restrictions approve`): until then it refuses
//! every session rather than being ignored.

use crate::dirs::BrokerDirs;
use policy::restrictions::Overlay;

pub const FILE: &str = "restrictions.json";
const APPROVED: &str = "restrictions.approved";

/// The overlay as it is on disk, whether or not it is approved.
pub fn read(dirs: &BrokerDirs) -> Result<Option<Overlay>, String> {
    match std::fs::read(dirs.config_dir.join(FILE)) {
        Ok(b) => Overlay::parse(&b).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// Whether `broker.toml` requires an overlay (`[restrictions] required`).
/// A policy that cannot be read or parsed counts as requiring one: the
/// session fails on it anyway, and never for want of this check.
pub fn required(dirs: &BrokerDirs) -> bool {
    // Managed governance may require one too (ADR-066); governance that
    // cannot be trusted counts as requiring one.
    let managed = crate::governance::load().map_or(true, |g| g.is_some_and(|g| g.file.require.restrictions));
    managed
        || match std::fs::read_to_string(dirs.config_file()) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => true,
            Ok(t) => policy::config::parse_policy_str(&t).map_or(true, |p| p.restrictions.required),
        }
}

/// The overlay to enforce: a v2 overlay must be approved by digest, and a
/// required overlay must be present.
pub fn load(dirs: &BrokerDirs) -> Result<Option<Overlay>, String> {
    let Some(o) = read(dirs)? else {
        return match required(dirs) {
            true => Err(format!("broker.toml requires a restriction overlay and {FILE} is missing")),
            false => Ok(None),
        };
    };
    if o.composition.is_some() && approved(dirs).as_deref() != Some(o.digest.as_str()) {
        return Err(format!(
            "{} is not approved: review it with `broker restrictions show`, then `broker restrictions approve`",
            o.digest
        ));
    }
    Ok(Some(o))
}

fn approved(dirs: &BrokerDirs) -> Option<String> {
    std::fs::read_to_string(dirs.state_dir.join(APPROVED)).ok().map(|s| s.trim().to_string())
}

/// Approve the overlay on disk, if its digest is `expect` (when given).
pub fn approve(dirs: &BrokerDirs, expect: Option<&str>) -> Result<String, String> {
    let o = read(dirs)?.ok_or("no restriction overlay to approve")?;
    if expect.is_some_and(|e| e != o.digest) {
        return Err(format!("the overlay is {}, not the digest given", o.digest));
    }
    dirs.ensure().map_err(|e| format!("{e:#}"))?;
    let tmp = dirs.state_dir.join(format!("{APPROVED}.tmp"));
    std::fs::write(&tmp, format!("{}\n", o.digest)).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, dirs.state_dir.join(APPROVED)).map_err(|e| e.to_string())?;
    Ok(o.digest)
}

/// A request's own restrictions (`broker.exec/v1` `restrictions`): a v2
/// overlay carried with the workload, so its protections reach whichever
/// host runs it (ADR-058). It only narrows, so it needs no approval.
pub fn task(v: &serde_json::Value) -> Result<Overlay, String> {
    let o = Overlay::parse(&serde_json::to_vec(v).map_err(|e| e.to_string())?)?;
    if o.composition.is_none() {
        return Err(format!("task restrictions must be {}", policy::restrictions::VERSION_V2));
    }
    Ok(o.in_layer("task"))
}

/// Whether every overlay's isolation floor admits `tier` (never a fallback
/// below it).
pub fn check_tier<'a>(overlays: impl IntoIterator<Item = &'a Overlay>, tier: &str) -> Result<(), String> {
    for o in overlays {
        if let Some(c) = o.composition.as_ref().filter(|c| !c.admits_tier(tier)) {
            return Err(format!(
                "restrictions {}/{} require isolation {} or stronger; {tier} does not qualify",
                o.restrictions.issuer,
                o.restrictions.id,
                c.min_isolation.as_deref().unwrap_or("?")
            ));
        }
    }
    Ok(())
}
