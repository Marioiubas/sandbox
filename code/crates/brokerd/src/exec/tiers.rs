//! Which tiers this host runs, why not the others, and whether hardware
//! virtualisation is there (ADR-075, feature `tiers/v1`). For a scheduler's
//! placement and for people: admission asks the backend, never this.

use execspec::Isolation;
use execspec::tiers::{Kvm, TierReport, Virtualization, report};
use launcher::BackendReport;

/// `runs` is what the backend provides when all its layers are there.
pub fn tiers(isolation: &[Isolation], runs: Option<Isolation>, probe: Option<&BackendReport>) -> Vec<TierReport> {
    report(isolation, |tier| match (runs, probe) {
        (Some(r), _) if r != tier => format!("this broker is built to run {} isolation only", r.as_str()),
        (None, _) => "no isolation backend for this system".into(),
        (_, None) => "the backend could not be checked".into(),
        (_, Some(p)) => {
            let missing: Vec<String> =
                p.missing_required().iter().map(|l| format!("{} ({})", l.name, l.detail)).collect();
            format!("missing: {}", missing.join(", "))
        }
    })
}

pub fn virtualization() -> Virtualization {
    Virtualization { kvm: kvm() }
}

#[cfg(not(target_os = "linux"))]
fn kvm() -> Kvm {
    Kvm::UnsupportedOs
}

/// Opens `/dev/kvm` and asks its API version, which has been 12 since 2007:
/// a device node alone does not show that virtualisation works.
#[cfg(target_os = "linux")]
fn kvm() -> Kvm {
    use std::os::fd::AsRawFd;
    const KVM_GET_API_VERSION: libc::c_ulong = 0xAE00;
    match std::fs::OpenOptions::new().read(true).write(true).open("/dev/kvm") {
        // SAFETY: an ioctl without an argument on a descriptor held open.
        Ok(f) if unsafe { libc::ioctl(f.as_raw_fd(), KVM_GET_API_VERSION as _, 0) } == 12 => Kvm::Usable,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Kvm::NoAccess,
        _ => Kvm::Absent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use launcher::LayerStatus;

    fn probe(ok: bool) -> BackendReport {
        let l = |name: &str, ok| LayerStatus { name: name.into(), required: true, ok, detail: "d".into() };
        BackendReport { layers: vec![l("seccomp", true), l("landlock", ok)], ..Default::default() }
    }

    /// A tier is available exactly when `isolation` lists it, and every
    /// other one says why: never silence, never a stand-in.
    #[test]
    fn every_unavailable_tier_says_why() {
        let t = tiers(&[Isolation::Broker], Some(Isolation::Broker), Some(&probe(true)));
        let by = |t: &[TierReport], i| t.iter().find(|r| r.tier == i).unwrap().clone();
        assert!(by(&t, Isolation::Broker).available && by(&t, Isolation::Broker).reason.is_none());
        for i in [Isolation::Container, Isolation::Microvm] {
            let r = by(&t, i);
            assert!(!r.available && r.reason.unwrap().contains("broker isolation only"));
        }
        // The backend's own tier with a layer missing: nothing is available.
        let t = tiers(&[], Some(Isolation::Broker), Some(&probe(false)));
        assert!(t.iter().all(|r| !r.available && r.reason.is_some()));
        assert_eq!(by(&t, Isolation::Broker).reason.unwrap(), "missing: landlock (d)");
        assert!(tiers(&[], None, None).iter().all(|r| r.reason.is_some()));
    }
}
