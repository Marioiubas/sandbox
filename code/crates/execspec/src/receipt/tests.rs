use super::*;

const OK: &str = include_str!("../../../../docs/contracts/execution-v1/result-succeeded.json");
const H: &str = "ab";

fn receipt() -> Receipt {
    let mut result: ExecutionResult = serde_json::from_str(OK).unwrap();
    result.evidence_digest = Some(format!("sha256:{}", "e".repeat(64)));
    let mut r = Receipt {
        version: RECEIPT_VERSION.into(),
        result,
        challenge: Some("c0".repeat(16)),
        anchor: Anchor { genesis: "1".repeat(64), seq: 42, hash: H.repeat(32) },
        broker_version: "0.9.0".into(),
        receipt_digest: String::new(),
        authentication: Authentication::none(),
    };
    r.receipt_digest = digest(&r);
    r
}

type Edit = Box<dyn Fn(&mut Receipt)>;

#[test]
fn a_consistent_receipt_round_trips() {
    let r = receipt();
    let back = Receipt::parse(&serde_json::to_vec(&r).unwrap()).unwrap();
    assert_eq!(back, r);
}

/// Every bound field changes the digest: a receipt cannot be moved to
/// another challenge, position, log, outcome or attempt.
#[test]
fn every_bound_field_is_covered_by_the_digest() {
    let base = receipt();
    let edits: Vec<Edit> = vec![
        Box::new(|r| r.challenge = Some("d1".repeat(16))),
        Box::new(|r| r.challenge = None),
        Box::new(|r| r.anchor.seq += 1),
        Box::new(|r| r.anchor.hash = "cd".repeat(32)),
        Box::new(|r| r.anchor.genesis = "2".repeat(64)),
        Box::new(|r| r.result.attempt_id = "lease-43".into()),
        Box::new(|r| r.result.state = crate::State::Failed),
        Box::new(|r| r.result.evidence_digest = Some(format!("sha256:{}", "f".repeat(64)))),
        Box::new(|r| r.broker_version = "0.9.1".into()),
    ];
    for (i, e) in edits.iter().enumerate() {
        let mut r = base.clone();
        e(&mut r);
        assert_ne!(digest(&r), base.receipt_digest, "edit {i} is not bound");
        assert!(r.check().is_err(), "edit {i} passed the check");
    }
}

/// A receipt that claims a signature is refused: nothing can check one
/// before G-CRYPTO, so it must not read as verified.
#[test]
fn a_claimed_signature_is_refused() {
    let mut r = receipt();
    r.authentication.status = "signed".into();
    assert!(r.check().unwrap_err().message.contains("G-CRYPTO"));
    let mut v = serde_json::to_value(receipt()).unwrap();
    v["authentication"]["signature"] = "AAAA".into();
    assert!(Receipt::parse(&serde_json::to_vec(&v).unwrap()).is_err(), "unknown fields are refused");
}

#[test]
fn a_receipt_needs_a_session_and_evidence() {
    let mut r = receipt();
    r.result.evidence_digest = None;
    r.receipt_digest = digest(&r);
    assert!(r.check().is_err());
}

#[test]
fn checkpoint_files_parse_strictly_and_fail_closed() {
    let c =
        Checkpoint { version: CHECKPOINT_VERSION.into(), genesis: "1".repeat(64), seq: 7, hash: H.repeat(32), at: 1 };
    let line = serde_json::to_string(&c).unwrap();
    let two = format!("{line}\n\n{line}\n");
    assert_eq!(Checkpoint::parse_lines(two.as_bytes()).unwrap(), vec![c.clone(), c]);
    assert!(Checkpoint::parse_lines(b"\n \n").is_err(), "an empty witness file verifies nothing");
    assert!(Checkpoint::parse_lines(format!("{line}\nnot json").as_bytes()).unwrap_err().message.contains("line 2"));
    let bad = line.replace(&H.repeat(32), &"AB".repeat(32));
    assert!(Checkpoint::parse(bad.as_bytes()).is_err(), "uppercase hex is not canonical");
}

/// The digests the reference implementation computes for the
/// `exec-receipt-*` vectors (docs/contracts/restrictions-v2/reference).
#[test]
fn the_digest_matches_the_reference_vectors() {
    let file: serde_json::Value =
        serde_json::from_str(include_str!("../../../../docs/contracts/restrictions-v2/reference/digest-vectors.json"))
            .unwrap();
    let mut n = 0;
    for v in file["vectors"].as_array().unwrap().iter().filter(|v| v["kind"] == "exec-receipt") {
        let r = Receipt::parse(&serde_json::to_vec(&v["input"]).unwrap()).unwrap();
        assert_eq!(digest(&r), v["digest"].as_str().unwrap(), "{}", v["name"]);
        n += 1;
    }
    assert_eq!(n, 2);
}

proptest::proptest! {
    /// Arbitrary bytes never panic either parser, and anything accepted is
    /// canonical: it re-serialises to something that parses to itself.
    #[test]
    fn parsers_never_panic_and_accept_only_canonical_input(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..2048)) {
        if let Ok(r) = Receipt::parse(&bytes) {
            proptest::prop_assert_eq!(Receipt::parse(&serde_json::to_vec(&r).unwrap()).unwrap(), r);
        }
        if let Ok(cs) = Checkpoint::parse_lines(&bytes) {
            for c in cs {
                proptest::prop_assert_eq!(Checkpoint::parse(&serde_json::to_vec(&c).unwrap()).unwrap(), c);
            }
        }
    }

    /// Any seq, challenge or version moves the digest: a receipt is never
    /// valid for a row, verifier or broker other than its own.
    #[test]
    fn the_digest_moves_with_every_anchor_and_challenge(seq in 1i64..i64::MAX, c in "[0-9a-f]{32,64}", ver in "[0-9.]{1,12}") {
        let base = receipt();
        let mut r = base.clone();
        r.anchor.seq = seq;
        r.challenge = Some(if c.len() % 2 == 0 { c } else { format!("{c}0") });
        r.broker_version = ver;
        let changed = r.anchor.seq != base.anchor.seq || r.challenge != base.challenge || r.broker_version != base.broker_version;
        proptest::prop_assert_eq!(digest(&r) != base.receipt_digest, changed);
    }
}
