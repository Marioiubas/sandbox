//! Tree heads, inclusion and consistency proofs (ADR-067): parsing and
//! verification never panic; an accepted inclusion proof's rows really
//! hash into the root it names; an accepted consistency proof never runs
//! backwards; and a tree built from the input proves every one of its own
//! leaves and prefixes.
#![no_main]
use execspec::merkle;
use execspec::proofs::{Consistency, Inclusion, TreeHead, chain_hash, from_hex};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(t) = TreeHead::parse(data) {
        assert!(from_hex(&t.root).is_some() && from_hex(&t.genesis).is_some());
    }
    if let Ok(p) = Inclusion::parse(data)
        && let Ok(rows) = p.verify()
    {
        let root = from_hex(&p.root).unwrap();
        for (r, e) in rows.iter().zip(&p.entries) {
            assert!(r.seq >= 1 && r.seq <= p.size);
            assert_eq!(r.hash, chain_hash(&from_hex(&e.prev).unwrap(), e.body.as_bytes()));
            let path: Vec<_> = e.path.iter().map(|x| from_hex(x).unwrap()).collect();
            assert!(merkle::verify_inclusion(&merkle::leaf_hash(&r.hash), r.seq - 1, p.size, &path, &root));
        }
    }
    if let Ok(c) = Consistency::parse(data)
        && c.verify().is_ok()
    {
        assert!(c.old_size >= 1 && c.old_size <= c.new_size);
    }
    // A tree over the input's 32-byte chunks proves all of its own leaves
    // and prefixes.
    let leaves: Vec<merkle::Hash> = data.chunks(32).take(64).map(merkle::leaf_hash).collect();
    if leaves.is_empty() {
        return;
    }
    let root = merkle::root(&leaves);
    let n = leaves.len();
    let m = data[0] as usize % n;
    let path = merkle::inclusion_path(&leaves, m).unwrap();
    assert!(merkle::verify_inclusion(&leaves[m], m as u64, n as u64, &path, &root));
    let k = m + 1;
    let proof = merkle::consistency_path(&leaves, k).unwrap();
    assert!(merkle::verify_consistency(k as u64, n as u64, &merkle::root(&leaves[..k]), &root, &proof));
});
