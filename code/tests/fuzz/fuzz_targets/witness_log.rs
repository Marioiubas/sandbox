//! A witness file (ADR-087): parsing never panics; what is accepted reads
//! back as it was written, never shrinks, never changes at one size, and ends
//! at its first contradiction; and a head the host shows is either accepted
//! by these same rules or named as what it contradicts.
#![no_main]
use execspec::proofs::TreeHead;
use execspec::witness::{Look, Witnessed};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // A file, then a tree head the host shows next.
    let cut = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    let (file, head) = (&data[..cut], data.get(cut + 1..).unwrap_or_default());
    let Ok(w) = Witnessed::parse(file) else { return };
    assert_eq!(Witnessed::parse(&w.to_bytes()).as_ref(), Ok(&w));
    let known = w.known().clone();
    assert!(known.size >= 1 && known.contradiction.is_none());
    assert!(w.has(&known.genesis, known.size, &known.root));
    let seen = w.window(known.size).expect("the known head reaches its own size");
    assert!(seen.shown_at <= known.at && seen.not_shown_at.is_none_or(|t| t <= seen.shown_at));
    assert!(known.asked <= known.at);
    assert!(w.window(known.size + 1).is_none());
    let Ok(h) = TreeHead::parse(head) else { return };
    let mut next = w.clone();
    let ended = w.contradiction().is_some();
    match w.look(&h) {
        Look::Same => assert_eq!(next.saw(&h, i64::MAX, i64::MAX).is_ok(), !ended),
        Look::Longer { from, to } => assert!(from == known.size && to == h.size && from < to),
        Look::Contradicts(c) => {
            assert!(next.clone().saw(&h, i64::MAX, i64::MAX).is_err());
            assert_eq!(next.contradicted(c, &h, 0, 0).is_ok(), !ended);
            assert_eq!(next.known(), &known);
        }
    }
    assert_eq!(Witnessed::parse(&next.to_bytes()).as_ref(), Ok(&next));
});
