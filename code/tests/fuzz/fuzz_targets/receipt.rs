//! Receipts and checkpoints (`broker.receipt/v1`, `broker.checkpoint/v1`,
//! ADR-064):
//! - parsing never panics;
//! - an accepted receipt's digest is its own and is deterministic;
//! - any change to a bound field of an accepted receipt is refused;
//! - a receipt that claims a signature is never accepted (nothing can check
//!   one before G-CRYPTO);
//! - every accepted checkpoint line is canonical.
#![no_main]
use execspec::receipt::{Checkpoint, Receipt, UNAUTHENTICATED, digest};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = Receipt::parse(data) {
        assert_eq!(digest(&r), r.receipt_digest);
        assert_eq!(digest(&r.clone()), digest(&r));
        assert_eq!(r.authentication.status, UNAUTHENTICATED);
        let mut moved = r.clone();
        moved.anchor.seq = moved.anchor.seq.wrapping_add(1).max(1);
        if moved.anchor.seq != r.anchor.seq {
            assert!(moved.check().is_err(), "a receipt moved to another row was accepted");
        }
        let mut other = r.clone();
        other.result.attempt_id.push('x');
        assert!(other.check().is_err(), "a receipt moved to another attempt was accepted");
        let back = serde_json::to_vec(&r).unwrap();
        assert_eq!(Receipt::parse(&back).unwrap(), r);
    }
    if let Ok(cps) = Checkpoint::parse_lines(data) {
        assert!(!cps.is_empty());
        for c in cps {
            assert!(c.seq >= 0 && c.genesis.len() == 64 && c.hash.len() == 64);
            let line = serde_json::to_vec(&c).unwrap();
            assert_eq!(Checkpoint::parse(&line).unwrap(), c);
        }
    }
});
