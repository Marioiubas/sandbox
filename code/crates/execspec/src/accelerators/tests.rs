use super::*;

#[test]
fn sysfs_values_parse_strictly() {
    assert_eq!(parse_pci_id("0x10DE\n").as_deref(), Some("10de"));
    assert_eq!(parse_pci_id("0x10de").as_deref(), Some("10de"));
    for bad in ["10de", "0x10d", "0x10dee", "0x10dg", "0x10de\n\n", " 0x10de", ""] {
        assert_eq!(parse_pci_id(bad), None, "{bad:?}");
    }
    assert_eq!(parse_pci_class("0x030000\n"), Some(0x030000));
    assert_eq!(kind_of_class(0x030200), Some(Kind::Gpu));
    assert_eq!(kind_of_class(0x120000), Some(Kind::Accelerator));
    assert_eq!(kind_of_class(0x020000), None, "a network controller is not an accelerator");
    for bad in ["0x0300", "030000", "0x03000g", "0x0300000"] {
        assert_eq!(parse_pci_class(bad), None, "{bad:?}");
    }
}

#[test]
fn pci_addresses_are_canonical() {
    assert!(is_pci_address("0000:01:00.0"));
    assert!(is_pci_address("0000:af:1f.7"));
    for bad in ["0000:01:00.8", "0000:01:20.0", "0000:AF:00.0", "000:01:00.0", "0000-01:00.0", "0000:01:00.0 "] {
        assert!(!is_pci_address(bad), "{bad:?}");
    }
}

fn gpu() -> Device {
    Device {
        kind: Kind::Gpu,
        vendor_id: Some("10de".into()),
        device_id: Some("2684".into()),
        pci: Some("0000:01:00.0".into()),
        name: None,
        unified_memory: false,
    }
}

/// Every tier exposes nothing, and a report says so for each tier it runs.
#[test]
fn every_tier_exposes_nothing() {
    let r = Report::new(vec![gpu()], vec!["/dev/nvidia0".into(), "/dev/nvidia0".into()], &["broker"]);
    assert_eq!(r.exposure.get("broker"), Some(&Exposure::None));
    assert_eq!(r.host_nodes, vec!["/dev/nvidia0"]);
    let back = Report::parse(&serde_json::to_vec(&r).unwrap()).unwrap();
    assert_eq!(back, r);
    // There is no other exposure value to claim.
    let claimed = serde_json::to_string(&r).unwrap().replace("\"none\"", "\"shared\"");
    assert!(Report::parse(claimed.as_bytes()).is_err());
}

type Edit = Box<dyn Fn(&mut Report)>;

#[test]
fn malformed_reports_are_refused() {
    let ok = Report::new(vec![gpu()], vec![], &["broker"]);
    let cases: Vec<(&str, Edit)> = vec![
        ("version", Box::new(|r| r.version = "broker.accelerators/v2".into())),
        ("vendor", Box::new(|r| r.inventory[0].vendor_id = Some("10DE".into()))),
        ("pci", Box::new(|r| r.inventory[0].pci = Some("1:0:0.0".into()))),
        ("name", Box::new(|r| r.inventory[0].name = Some("a\u{7}".into()))),
        ("node", Box::new(|r| r.host_nodes = vec!["/etc/passwd".into()])),
        ("traversal", Box::new(|r| r.host_nodes = vec!["/dev/../etc".into()])),
        ("many", Box::new(|r| r.inventory = vec![gpu(); MAX_DEVICES + 1])),
    ];
    for (what, edit) in cases {
        let mut r = ok.clone();
        edit(&mut r);
        assert!(r.check().is_err(), "{what} accepted");
    }
    assert!(Report::parse(br#"{"version":"broker.accelerators/v1","inventory":[],"exposure":{},"extra":1}"#).is_err());
}

proptest::proptest! {
    #[test]
    fn parsers_never_panic(s in ".{0,40}", bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
        let _ = parse_pci_id(&s);
        let _ = parse_pci_class(&s);
        let _ = is_pci_address(&s);
        if let Ok(r) = Report::parse(&bytes) {
            proptest::prop_assert!(r.exposure.values().all(|e| *e == Exposure::None));
        }
    }

    #[test]
    fn a_canonical_id_round_trips(v in "[0-9a-f]{4}") {
        proptest::prop_assert_eq!(parse_pci_id(&format!("0x{v}\n")), Some(v));
    }
}
