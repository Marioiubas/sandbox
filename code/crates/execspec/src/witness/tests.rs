use super::*;
use crate::merkle::{self, Hash};
use crate::proofs::{CONSISTENCY_VERSION, to_hex};
use proptest::prelude::*;

/// A log of `n` rows; from row `forked` on, its rows are other ones.
fn log(n: usize, forked: usize) -> Vec<Hash> {
    (0..n).map(|i| merkle::leaf_hash(&[i as u8, (i >= forked) as u8])).collect()
}

fn head(l: &[Hash]) -> TreeHead {
    let (genesis, root) = ("ab".repeat(32), to_hex(&merkle::root(l)));
    TreeHead { version: TREE_HEAD_VERSION.into(), genesis, size: l.len() as u64, root, at: 0 }
}

/// What a host answers from its log, whatever that log is.
fn proof(l: &[Hash], from: u64) -> Consistency {
    let old = &l[..from as usize];
    Consistency {
        version: CONSISTENCY_VERSION.into(),
        genesis: head(l).genesis,
        old_size: from,
        old_root: to_hex(&merkle::root(old)),
        new_size: l.len() as u64,
        new_root: to_hex(&merkle::root(l)),
        path: merkle::consistency_path(l, old.len()).unwrap_or_default().iter().map(to_hex).collect(),
    }
}

/// One look, as `broker witness update` takes it.
fn follow(w: &mut Witnessed, l: &[Hash], at: i64) -> Look {
    let h = head(l);
    let mut look = w.look(&h);
    if let Look::Longer { from, .. } = look {
        look = w.extends(&h, &proof(l, from)).unwrap();
    }
    match look {
        Look::Contradicts(c) => w.contradicted(c, &h, at - 5, at).unwrap(),
        _ => w.saw(&h, at - 5, at).unwrap(),
    }
    look
}

#[test]
fn a_log_is_followed_until_it_contradicts_itself() {
    let whole = log(9, 99);
    let start = || Witnessed::enrol("build-1", &head(&whole[..3]), 10, 10).unwrap();
    let mut w = start();
    assert_eq!(follow(&mut w, &whole[..5], 20), Look::Same);
    assert_eq!(w.known().size, 5);

    let mut other = head(&whole);
    other.genesis = "cd".repeat(32);
    assert_eq!(w.look(&other), Look::Contradicts(Contradiction::AnotherLog));
    assert_eq!(follow(&mut w.clone(), &whole[..4], 30), Look::Contradicts(Contradiction::RolledBack));
    // As long as it was, and longer, with a row changed that was witnessed.
    assert_eq!(follow(&mut w.clone(), &log(5, 2), 30), Look::Contradicts(Contradiction::Rewritten));
    assert_eq!(follow(&mut w, &log(9, 2), 30), Look::Contradicts(Contradiction::Rewritten));

    assert_eq!(w.contradiction(), Some((Contradiction::Rewritten, 30)));
    assert_eq!(w.known().size, 5, "what it contradicts is still what is known");
    assert!(w.saw(&head(&whole), 40, 40).is_err(), "nothing follows it");
    assert!(!w.has(&head(&whole).genesis, 9, &head(&log(9, 2)).root), "nor is what it showed accepted");
    assert_eq!(Witnessed::parse(&w.to_bytes()).unwrap(), w, "and it is remembered");
}

/// The host lies about the root it starts from: the witness has its own.
#[test]
fn the_witness_compares_with_its_own_head() {
    let w = Witnessed::enrol("h", &head(&log(3, 99)), 1, 1).unwrap();
    let forged = log(6, 1);
    let mut p = proof(&forged, 3);
    p.old_root = w.known().root.clone();
    assert_eq!(w.extends(&head(&forged), &p).unwrap(), Look::Contradicts(Contradiction::Rewritten));
    // The other lie: an honest proof beside a head that is not its own.
    let honest = proof(&log(6, 99), 3);
    assert_eq!(w.extends(&head(&log(6, 99)), &honest).unwrap(), Look::Same);
    assert_eq!(w.extends(&head(&forged), &honest).unwrap(), Look::Contradicts(Contradiction::Rewritten));
    // What is no proof at all says nothing.
    for spoil in [
        |p: &mut Consistency| p.version = "broker.consistency/v2".into(),
        |p: &mut Consistency| p.path.push("x".into()),
    ] {
        let mut p = honest.clone();
        spoil(&mut p);
        assert!(w.extends(&head(&log(6, 99)), &p).is_err());
    }
    // A proof for something else says nothing either.
    assert!(w.extends(&head(&forged), &proof(&forged, 2)).is_err());
    assert!(w.extends(&head(&log(7, 99)), &proof(&log(6, 99), 3)).is_err());
}

#[test]
fn a_row_has_the_times_at_which_it_was_seen() {
    let whole = log(9, 99);
    let mut w = Witnessed::enrol("h", &head(&whole[..3]), 10, 10).unwrap();
    for (n, at) in [(3, 20), (3, 30), (3, 40), (6, 50)] {
        follow(&mut w, &whole[..n], at);
    }
    assert_eq!(w.lines.iter().map(|l| (l.size, l.at)).collect::<Vec<_>>(), [(3, 10), (3, 40), (6, 50)]);
    assert_eq!(w.window(2), Some(Window { not_shown_at: None, shown_at: 10 }));
    assert_eq!(w.window(4), Some(Window { not_shown_at: Some(35), shown_at: 50 }));
    assert_eq!(w.window(7), None, "nobody saw it");
}

/// Then it has the time of the look before it.
#[test]
fn a_clock_that_went_back_hides_no_contradiction() {
    let mut w = Witnessed::enrol("h", &head(&log(3, 99)), 500, 500).unwrap();
    assert!(w.saw(&head(&log(3, 99)), 90, 91).is_err());
    w.contradicted(Contradiction::Rewritten, &head(&log(3, 1)), 90, 91).unwrap();
    assert_eq!(w.contradiction(), Some((Contradiction::Rewritten, 500)));
    assert_eq!(Witnessed::parse(&w.to_bytes()).unwrap(), w);
}

#[test]
fn a_file_nobody_could_have_written_is_refused() {
    let whole = log(5, 99);
    let mut w = Witnessed::enrol("h", &head(&whole[..3]), 10, 10).unwrap();
    follow(&mut w, &whole, 20);
    let good = String::from_utf8(w.to_bytes()).unwrap();
    let [a, b] = good.lines().collect::<Vec<_>>()[..] else { panic!("{good}") };
    let mut bad = vec![
        String::new(),
        "\n".into(),
        good.trim_end().into(),
        format!("{a}\n\n{b}\n"),
        format!("{b}\n{a}\n"),
        format!("{a}\n{}\n", b.replace("\"h\"", "\"g\"")),
        format!("{a}\n{}\n", b.replace("\"asked\":15,\"at\":20", "\"asked\":8,\"at\":9")),
        format!("{a}\n{}\n", b.replace("\"asked\":15", "\"asked\":21")),
        format!("{a}\n{}\n", b.replace(&"ab".repeat(32), &"cd".repeat(32))),
        a.replace("\"at\":10", "\"at\":10,\"signature\":\"x\"") + "\n",
        a.replace("\"at\":10", "\"at\":10,\"contradiction\":\"rewritten\"") + "\n",
        a.replace("witness/v1", "witness/v2") + "\n",
        a.replace("\"size\":3", "\"size\":0") + "\n",
    ];
    // The end, and then a line that would extend it.
    let end = b.replace(
        &format!("{}\"}}", w.known().root),
        &format!("{}\",\"contradiction\":\"rewritten\"}}", w.known().root),
    );
    Witnessed::parse(format!("{a}\n{end}\n").as_bytes()).unwrap();
    bad.push(format!("{a}\n{end}\n{b}\n"));
    for x in bad {
        assert!(Witnessed::parse(x.as_bytes()).is_err(), "{x}");
    }
    assert_eq!(Witnessed::parse(good.as_bytes()).unwrap(), w);
}

#[test]
fn the_documented_example_is_a_witness_file() {
    let doc = include_bytes!("../../../../docs/contracts/witness-v1/build-1.witness");
    let w = Witnessed::parse(doc).unwrap();
    assert_eq!((w.host(), w.known().size), ("build-1", 164));
    assert_eq!(w.contradiction().unwrap().0, Contradiction::RolledBack);
    assert_eq!(w.to_bytes(), doc);
}

#[test]
fn a_host_name_is_a_plain_file_name() {
    for good in ["a", "build-1", "10.0.0.1", "h.example.test"] {
        check_host(good).unwrap();
    }
    for bad in ["", ".", "..", "-h", "../h", "a/b", "A", "a b", "a\n", "é", &"a".repeat(65)] {
        assert!(check_host(bad).is_err(), "{bad:?}");
    }
}

proptest! {
    /// An honest log is followed however it grows, and any rewrite of a row
    /// that was witnessed is noticed, whenever it is looked at.
    #[test]
    fn only_a_log_that_was_appended_to_is_followed(
        first in 1usize..20, steps in proptest::collection::vec(0usize..6, 0..8),
        changed in 0usize..60, more in 0usize..6,
    ) {
        let whole = log(80, 99);
        let mut w = Witnessed::enrol("h", &head(&whole[..first]), 0, 0).unwrap();
        let mut n = first;
        for (i, s) in steps.iter().enumerate() {
            n += s;
            prop_assert_eq!(follow(&mut w, &whole[..n], i as i64), Look::Same);
            prop_assert_eq!(&Witnessed::parse(&w.to_bytes()).unwrap(), &w);
        }
        let look = follow(&mut w, &log(n + more, changed), 100);
        prop_assert_eq!(look == Look::Same, changed >= n, "{:?}", look);
        prop_assert_eq!(w.contradiction().is_some(), changed < n);
    }

    #[test]
    fn parsing_is_total(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let _ = Witnessed::parse(&bytes);
    }
}
