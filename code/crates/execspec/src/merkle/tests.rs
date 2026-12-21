use super::*;
use proptest::prelude::*;

fn h(x: &str) -> Hash {
    hex::decode(x).unwrap().try_into().unwrap()
}

/// The eight leaves of Certificate Transparency's reference test vectors.
fn ct_leaves() -> Vec<Hash> {
    let data: [&[u8]; 8] = [
        b"",
        b"\x00",
        b"\x10",
        b"\x20\x21",
        b"\x30\x31",
        b"\x40\x41\x42\x43",
        &[0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57],
        &[0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f],
    ];
    data.iter().map(|d| leaf_hash(d)).collect()
}

#[test]
fn roots_match_the_reference_vectors() {
    let want = [
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];
    let l = ct_leaves();
    for (n, w) in want.iter().enumerate() {
        assert_eq!(root(&l[..=n]), h(w), "size {}", n + 1);
    }
    assert_eq!(hex::encode(empty_root()), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

#[test]
fn paths_match_the_reference_vectors() {
    let l = ct_leaves();
    let p = inclusion_path(&l, 0).unwrap();
    let want = [
        "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
        "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
        "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
    ];
    assert_eq!(p, want.map(h).to_vec());
    let c = consistency_path(&l, 6).unwrap();
    let want = [
        "0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a",
        "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    ];
    assert_eq!(c, want.map(h).to_vec());
    let c = consistency_path(&l[..5], 2).unwrap();
    let want = [
        "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
        "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
    ];
    assert_eq!(c, want.map(h).to_vec());
}

#[test]
fn out_of_range_requests_get_nothing() {
    let l = ct_leaves();
    assert!(inclusion_path(&l, 8).is_none());
    assert!(inclusion_path(&[], 0).is_none());
    assert!(consistency_path(&l, 0).is_none());
    assert!(consistency_path(&l, 9).is_none());
    let r = root(&l);
    assert!(!verify_inclusion(&l[0], 8, 8, &[], &r));
    assert!(!verify_inclusion(&l[0], 0, 0, &[], &r));
    assert!(!verify_consistency(0, 8, &r, &r, &[]));
    assert!(!verify_consistency(8, 7, &r, &r, &[]));
    // Equal sizes: equal roots and an empty proof, nothing else.
    assert!(verify_consistency(8, 8, &r, &r, &[]));
    assert!(!verify_consistency(8, 8, &r, &r, &[r]));
    assert!(!verify_consistency(8, 8, &r, &l[0], &[]));
}

fn leaves(n: usize, salt: u8) -> Vec<Hash> {
    (0..n).map(|i| leaf_hash(&[salt, (i & 0xff) as u8, (i >> 8) as u8])).collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Every leaf proves against the root, and only at its own index.
    #[test]
    fn every_leaf_is_included(n in 1usize..300, salt in any::<u8>(), pick in any::<prop::sample::Index>()) {
        let l = leaves(n, salt);
        let r = root(&l);
        let m = pick.index(n);
        let p = inclusion_path(&l, m).unwrap();
        prop_assert!(verify_inclusion(&l[m], m as u64, n as u64, &p, &r));
        if n > 1 {
            let other = (m + 1) % n;
            prop_assert!(!verify_inclusion(&l[m], other as u64, n as u64, &p, &r));
            prop_assert!(!verify_inclusion(&l[other], m as u64, n as u64, &p, &r));
        }
        // Size and root are trusted only together (a witnessed tree head),
        // so the root of a different size is what must fail.
        if n > 1 {
            prop_assert!(!verify_inclusion(&l[m], m as u64, n as u64, &p, &root(&l[..n - 1])));
        }
    }

    /// Every prefix is consistent with the whole, and a changed prefix is not.
    #[test]
    fn every_prefix_is_consistent(n in 1usize..300, salt in any::<u8>(), pick in any::<prop::sample::Index>()) {
        let l = leaves(n, salt);
        let m = pick.index(n) + 1;
        let (r1, r2) = (root(&l[..m]), root(&l));
        let p = consistency_path(&l, m).unwrap();
        prop_assert!(verify_consistency(m as u64, n as u64, &r1, &r2, &p));
        // A rewritten history: same sizes, one old leaf changed.
        let mut forged = l.clone();
        forged[m - 1] = leaf_hash(b"rewritten");
        prop_assert!(!verify_consistency(m as u64, n as u64, &root(&forged[..m]), &r2, &p));
        prop_assert!(!verify_consistency(m as u64, n as u64, &r1, &root(&forged), &p));
        if m < n {
            prop_assert!(!verify_consistency(m as u64 + 1, n as u64, &r1, &r2, &p));
        }
    }

    /// Flipping any byte of any proof hash makes it fail.
    #[test]
    fn a_damaged_proof_fails(n in 2usize..200, pick in any::<prop::sample::Index>(), at in any::<prop::sample::Index>(), bit in 0u8..8) {
        let l = leaves(n, 7);
        let m = pick.index(n);
        let mut p = inclusion_path(&l, m).unwrap();
        prop_assume!(!p.is_empty());
        let i = at.index(p.len());
        p[i][(i * 7) % 32] ^= 1 << bit;
        prop_assert!(!verify_inclusion(&l[m], m as u64, n as u64, &p, &root(&l)));
    }

    /// Arbitrary inputs never panic.
    #[test]
    fn verification_is_total(f in any::<u64>(), s in any::<u64>(), k in 0usize..140, seed in any::<u8>()) {
        let p: Vec<Hash> = (0..k).map(|i| leaf_hash(&[seed, i as u8])).collect();
        let x = leaf_hash(&[seed]);
        let _ = verify_inclusion(&x, f, s, &p, &x);
        let _ = verify_consistency(f, s, &x, &x, &p);
    }
}
