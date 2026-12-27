//! The host user's policy file, as it stands.

use crate::dirs::BrokerDirs;
use crate::refusal::Refusal;
use execspec::FailureReason;
use policy::PolicyFile;

/// The user policy's exact bytes (empty when there is none).
pub fn policy_bytes(dirs: &BrokerDirs) -> std::io::Result<Vec<u8>> {
    match std::fs::read(dirs.config_file()) {
        Ok(b) => Ok(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// The host policy's bytes and parsed form (an absent file is version 1
/// with nothing granted).
pub fn host_policy(dirs: &BrokerDirs) -> Result<(Vec<u8>, PolicyFile), Refusal> {
    let bytes = policy_bytes(dirs).map_err(|e| Refusal::new(FailureReason::BrokerUnavailable, e.to_string()))?;
    let policy = if bytes.is_empty() {
        PolicyFile { version: 1, ..Default::default() }
    } else {
        let text =
            std::str::from_utf8(&bytes).map_err(|e| Refusal::new(FailureReason::BrokerUnavailable, e.to_string()))?;
        policy::config::parse_policy_str(text)
            .map_err(|e| Refusal::new(FailureReason::BrokerUnavailable, format!("broker.toml: {e:#}")))?
    };
    Ok((bytes, policy))
}
