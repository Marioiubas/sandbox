use super::*;
use crate::merkle::{consistency_path, inclusion_path, leaf_hash, root};

/// A toy chain: rows 1..=n with bodies `{"seq":i}`, linked from `genesis`.
fn chain(n: u64) -> (Hash, Vec<(Hash, String, Hash)>) {
    let genesis = [9u8; 32];
    let mut prev = genesis;
    let mut rows = Vec::new();
    for i in 1..=n {
        let body = format!("{{\"seq\":{i}}}");
        let h = chain_hash(&prev, body.as_bytes());
        rows.push((prev, body, h));
        prev = h;
    }
    (genesis, rows)
}

fn leaves(rows: &[(Hash, String, Hash)]) -> Vec<Hash> {
    rows.iter().map(|r| leaf_hash(&r.2)).collect()
}

fn inclusion(n: u64, seqs: &[u64]) -> Inclusion {
    let (genesis, rows) = chain(n);
    let l = leaves(&rows);
    Inclusion {
        version: INCLUSION_VERSION.into(),
        genesis: to_hex(&genesis),
        size: n,
        root: to_hex(&root(&l)),
        entries: seqs
            .iter()
            .map(|&s| {
                let (prev, body, _) = &rows[(s - 1) as usize];
                Entry {
                    seq: s,
                    prev: to_hex(prev),
                    body: body.clone(),
                    path: inclusion_path(&l, (s - 1) as usize).unwrap().iter().map(to_hex).collect(),
                }
            })
            .collect(),
    }
}

#[test]
fn an_inclusion_proof_returns_the_rows_it_proves() {
    let p = inclusion(13, &[1, 7, 13]);
    let got = p.verify().unwrap();
    assert_eq!(got.iter().map(|r| r.seq).collect::<Vec<_>>(), vec![1, 7, 13]);
    assert_eq!(got[1].body, "{\"seq\":7}");
    let back = Inclusion::parse(serde_json::to_string(&p).unwrap().as_bytes()).unwrap();
    assert_eq!(back, p);
}

#[test]
fn a_changed_row_or_head_is_refused() {
    let good = inclusion(10, &[4]);
    let mut p = good.clone();
    p.entries[0].body = "{\"seq\":4,\"x\":1}".into();
    assert!(p.verify().is_err(), "edited body");
    let mut p = good.clone();
    p.entries[0].prev = to_hex(&[0u8; 32]);
    assert!(p.verify().is_err(), "other prev");
    let mut p = good.clone();
    p.entries[0].seq = 5;
    assert!(p.verify().is_err(), "other position");
    let mut p = good.clone();
    p.root = to_hex(&[1u8; 32]);
    assert!(p.verify().is_err(), "other root");
    let mut p = good.clone();
    p.entries[0].seq = 11;
    assert!(p.verify().is_err(), "beyond the tree");
    let mut p = good.clone();
    p.entries.clear();
    assert!(p.verify().is_err(), "no rows");
    let mut p = inclusion(10, &[1]);
    p.genesis = to_hex(&[8u8; 32]);
    assert!(p.verify().is_err(), "row 1 must follow the genesis");
    let mut p = good;
    p.entries[0].path[0] = p.entries[0].path[0].to_uppercase();
    assert!(p.verify().is_err(), "hex must be lowercase");
}

#[test]
fn documents_are_parsed_strictly() {
    let p = serde_json::to_value(inclusion(3, &[2])).unwrap();
    let mut extra = p.clone();
    extra["signature"] = "x".into();
    assert!(Inclusion::parse(extra.to_string().as_bytes()).is_err());
    assert!(Inclusion::parse(&vec![b' '; MAX_BYTES + 1]).is_err());
    let head =
        TreeHead { version: TREE_HEAD_VERSION.into(), genesis: "a".repeat(64), size: 3, root: "b".repeat(64), at: 1 };
    let line = serde_json::to_string(&head).unwrap();
    assert_eq!(TreeHead::parse_lines(format!("{line}\n\n{line}\n").as_bytes()).unwrap().len(), 2);
    assert!(TreeHead::parse_lines(b"\n \n").is_err(), "an empty witness file verifies nothing");
    assert!(TreeHead::parse_lines(format!("{line}\nnot json\n").as_bytes()).is_err());
    let mut bad = head.clone();
    bad.root = "B".repeat(64);
    assert!(TreeHead::parse(serde_json::to_string(&bad).unwrap().as_bytes()).is_err());
    let mut bad = head;
    bad.version = "broker.tree-head/v2".into();
    assert!(bad.check().is_err());
}

#[test]
fn consistency_proves_an_append_and_refuses_a_rewrite() {
    let (genesis, rows) = chain(20);
    let l = leaves(&rows);
    let doc = |old: usize, l: &[Hash], new_root: Hash| Consistency {
        version: CONSISTENCY_VERSION.into(),
        genesis: to_hex(&genesis),
        old_size: old as u64,
        old_root: to_hex(&root(&l[..old])),
        new_size: l.len() as u64,
        new_root: to_hex(&new_root),
        path: consistency_path(l, old).unwrap().iter().map(to_hex).collect(),
    };
    for old in 1..=20 {
        let c = doc(old, &l, root(&l));
        c.verify().unwrap();
        assert_eq!(c.new_head(5).size, 20);
    }
    // The host rewrote row 3 and re-chained everything after it: the new
    // tree no longer extends what the witness holds for size 8.
    let witnessed = root(&l[..8]);
    let mut forged = l.clone();
    forged[2] = leaf_hash(b"rewritten");
    let mut c = doc(8, &forged, root(&forged));
    c.old_root = to_hex(&witnessed);
    assert!(c.verify().is_err());
}
