//! Accelerator reports (`broker.accelerators/v1`, ADR-065) and the sysfs
//! values the inventory reads: parsing never panics; an accepted report
//! exposes nothing in any tier and round-trips; a parsed PCI ID is 4
//! lowercase hex digits; a parsed class has a kind only for 0x03 and 0x12.
#![no_main]
use execspec::accelerators::{Exposure, Report, is_pci_address, kind_of_class, parse_pci_class, parse_pci_id};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = Report::parse(data) {
        assert!(r.exposure.values().all(|e| *e == Exposure::None));
        assert_eq!(Report::parse(&serde_json::to_vec(&r).unwrap()).unwrap(), r);
    }
    if let Ok(s) = std::str::from_utf8(data) {
        if let Some(id) = parse_pci_id(s) {
            assert!(id.len() == 4 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        }
        if let Some(c) = parse_pci_class(s) {
            assert!(c <= 0xff_ffff);
            assert_eq!(kind_of_class(c).is_some(), matches!(c >> 16, 0x03 | 0x12));
        }
        if is_pci_address(s) {
            assert_eq!(s.len(), 12);
        }
    }
});
