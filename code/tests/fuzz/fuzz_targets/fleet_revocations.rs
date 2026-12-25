//! Fleet revocation lists (`broker.revocations/v1`, ADR-086): parsing never
//! panics; an accepted list is within its limits, reads back as it was, and
//! an entry for everything covers a session of which nothing is known.
#![no_main]
use libfuzzer_sys::fuzz_target;
use policy::fleet::{List, MAX_ENTRIES, MAX_SERIAL, Stop, Target, follows};

fuzz_target!(|data: &[u8]| {
    let Ok(l) = List::parse(data) else { return };
    assert!((1..=MAX_SERIAL).contains(&l.file.serial) && l.file.revoked.len() <= MAX_ENTRIES);
    assert!(l.file.valid_until.is_none_or(|t| t > 0));
    let again = List::parse(&serde_json::to_vec(&l.file).unwrap()).unwrap();
    assert_eq!(again.file, l.file);
    let everything = l.file.revoked.iter().any(|s| matches!(s, Stop::Everything {}));
    assert_eq!(l.covers(&Target::default()), everything);
    assert_eq!(follows(Some((l.file.serial, &l.digest)), l.file.serial, &l.digest), Ok(false));
});
