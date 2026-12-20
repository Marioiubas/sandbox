//! Accelerator reporting (`broker.accelerators/v1`, ADR-065).
//!
//! A host reports two things:
//! - which accelerators it has (an inventory, read outside every sandbox);
//! - what each isolation tier exposes of them.
//!
//! Every tier today exposes **none**, and a request with `limits.gpus > 0`
//! is refused as before. This module reports; it grants nothing. It does
//! not claim that any device is isolated, shared safely or cleaned between
//! users: no tier gives a session a device at all.
//!
//! Identity fields follow the PCI vocabulary that Constellation's
//! observed manifests use: vendor and device IDs as 4 lowercase hex digits,
//! and a PCI address `dddd:bb:dd.f`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const VERSION: &str = "broker.accelerators/v1";
/// At most this many devices are reported (a host with more is truncated).
pub const MAX_DEVICES: usize = 64;
const MAX_NAME: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// PCI class 0x03 (display controller), or an integrated SoC GPU.
    Gpu,
    /// PCI class 0x12 (processing accelerator).
    Accelerator,
}

/// What a tier gives a session of the host's accelerators.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    /// No device node, no driver connection: the session cannot use it.
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Shares memory with the CPU (an SoC GPU such as Apple silicon).
    pub unified_memory: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub version: String,
    /// Host devices, as the host reports them. Informational: nothing is
    /// admitted or refused because of what is listed here.
    pub inventory: Vec<Device>,
    /// Host device nodes that would give access to an accelerator
    /// (`/dev/nvidia*`, `/dev/dri/*`, `/dev/kfd`, `/dev/accel/*`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_nodes: Vec<String>,
    /// Per isolation tier this host runs.
    pub exposure: BTreeMap<String, Exposure>,
}

/// A PCI vendor or device ID file from sysfs (`0x10de\n`), as 4 lowercase
/// hex digits. Anything else is `None`.
pub fn parse_pci_id(s: &str) -> Option<String> {
    let h = s.strip_suffix('\n').unwrap_or(s).strip_prefix("0x")?;
    (h.len() == 4 && h.bytes().all(|b| b.is_ascii_hexdigit())).then(|| h.to_ascii_lowercase())
}

/// A sysfs PCI `class` file (`0x030000\n`), as its 24-bit value.
pub fn parse_pci_class(s: &str) -> Option<u32> {
    let h = s.strip_suffix('\n').unwrap_or(s).strip_prefix("0x")?;
    if h.len() != 6 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(h, 16).ok()
}

/// The kind of accelerator a PCI class names, if any.
pub fn kind_of_class(class: u32) -> Option<Kind> {
    match class >> 16 {
        0x03 => Some(Kind::Gpu),
        0x12 => Some(Kind::Accelerator),
        _ => None,
    }
}

/// Whether `s` is a canonical PCI address `dddd:bb:dd.f` (lowercase hex,
/// device < 0x20, function < 8).
pub fn is_pci_address(s: &str) -> bool {
    let b = s.as_bytes();
    let hex = |r: std::ops::Range<usize>| b[r].iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c));
    b.len() == 12
        && b[4] == b':'
        && b[7] == b':'
        && b[10] == b'.'
        && hex(0..4)
        && hex(5..7)
        && hex(8..10)
        && u8::from_str_radix(&s[8..10], 16).is_ok_and(|d| d < 0x20)
        && (b'0'..=b'7').contains(&b[11])
}

fn hex4(s: &Option<String>) -> bool {
    s.as_ref().is_none_or(|v| v.len() == 4 && v.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
}

impl Report {
    /// The report for a host with `inventory` and `host_nodes`, whose tiers
    /// expose nothing.
    pub fn new(mut inventory: Vec<Device>, mut host_nodes: Vec<String>, tiers: &[&str]) -> Self {
        inventory.truncate(MAX_DEVICES);
        host_nodes.sort();
        host_nodes.dedup();
        host_nodes.truncate(MAX_DEVICES);
        Report {
            version: VERSION.into(),
            inventory,
            host_nodes,
            exposure: tiers.iter().map(|t| (t.to_string(), Exposure::None)).collect(),
        }
    }

    /// Parse and check a report (for consumers). Fails closed on anything
    /// malformed.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > 64 * 1024 {
            return Err("accelerator report too large".into());
        }
        let r: Report = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        r.check()?;
        Ok(r)
    }

    pub fn check(&self) -> Result<(), String> {
        if self.version != VERSION {
            return Err(format!("unsupported version {:?}", self.version));
        }
        if self.inventory.len() > MAX_DEVICES || self.host_nodes.len() > MAX_DEVICES {
            return Err("too many entries".into());
        }
        for d in &self.inventory {
            if !hex4(&d.vendor_id) || !hex4(&d.device_id) {
                return Err("vendor_id and device_id are 4 lowercase hex digits".into());
            }
            if d.pci.as_deref().is_some_and(|p| !is_pci_address(p)) {
                return Err("pci is dddd:bb:dd.f".into());
            }
            if d.name.as_deref().is_some_and(|n| n.is_empty() || n.len() > MAX_NAME || n.chars().any(char::is_control))
            {
                return Err("name is 1 to 128 printable characters".into());
            }
        }
        if self.host_nodes.iter().any(|n| !n.starts_with("/dev/") || n.len() > 256 || n.contains("..")) {
            return Err("host_nodes are paths under /dev".into());
        }
        if self.exposure.keys().any(|t| t.is_empty() || t.len() > 32) {
            return Err("tier names are 1 to 32 characters".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
