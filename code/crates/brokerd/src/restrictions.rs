//! The external restriction overlay (`restrictions.json` in the broker's
//! config directory, `broker.restrictions/v1`, ADR-052). Outside every
//! writable mount (I5). Absent: no overlay. Present but not valid: every
//! session is refused (fail closed), since a restriction was intended.

use crate::dirs::BrokerDirs;
use policy::restrictions::Overlay;

pub const FILE: &str = "restrictions.json";

pub fn load(dirs: &BrokerDirs) -> Result<Option<Overlay>, String> {
    match std::fs::read(dirs.config_dir.join(FILE)) {
        Ok(b) => Overlay::parse(&b).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}
