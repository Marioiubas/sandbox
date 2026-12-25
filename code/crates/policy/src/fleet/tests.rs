use super::*;
use proptest::prelude::*;
use serde_json::{Value, json};

fn parse(v: &Value) -> Result<List, String> {
    List::parse(&serde_json::to_vec(v).unwrap())
}

fn with(revoked: Value) -> Value {
    json!({ "version": VERSION, "issuer": "acme-it", "serial": 4, "revoked": revoked })
}

fn digest(c: char) -> String {
    format!("sha256:{}", c.to_string().repeat(64))
}

#[test]
fn an_entry_covers_what_it_names_and_nothing_else() {
    let gov = digest('a');
    let job =
        Target { exec: Some(("ws", "job", "a1")), principal: Some(("https://idp", "alice")), governance: Some(&gov) };
    let nobody = Target::default();
    for (entry, covers_job, covers_nobody) in [
        (json!({"kind": "everything"}), true, true),
        (json!({"kind": "workspace", "workspace_id": "ws"}), true, false),
        (json!({"kind": "workspace", "workspace_id": "w"}), false, false),
        (json!({"kind": "workload", "workspace_id": "ws", "workload_id": "job"}), true, false),
        (json!({"kind": "workload", "workspace_id": "ws", "workload_id": "job", "attempt_id": "a1"}), true, false),
        (json!({"kind": "workload", "workspace_id": "ws", "workload_id": "job", "attempt_id": "a2"}), false, false),
        (json!({"kind": "workload", "workspace_id": "other", "workload_id": "job"}), false, false),
        (json!({"kind": "principal", "issuer": "https://idp", "subject": "alice"}), true, false),
        (json!({"kind": "principal", "issuer": "https://other", "subject": "alice"}), false, false),
        (json!({"kind": "principal", "issuer": "https://idp", "subject": "Alice"}), false, false),
        (json!({"kind": "governance", "digest": digest('a')}), true, false),
        (json!({"kind": "governance", "digest": digest('b')}), false, false),
    ] {
        let l = parse(&with(json!([entry]))).unwrap();
        assert_eq!((l.covers(&job), l.covers(&nobody)), (covers_job, covers_nobody), "{entry}");
    }
    let none = parse(&with(json!([]))).unwrap();
    assert!(!none.covers(&job) && !none.covers(&nobody), "an empty list stops nothing");
}

#[test]
fn a_list_is_parsed_strictly() {
    let ok = with(json!([{"kind": "everything"}]));
    assert_eq!(parse(&ok).unwrap().name(), "acme-it #4");
    let change = |k: &str, v: Value| {
        let mut f = ok.clone();
        f[k] = v;
        f
    };
    for (bad, what) in [
        (change("version", json!("broker.revocations/v2")), "another version"),
        (change("issuer", json!("")), "no issuer"),
        (change("issuer", json!("a\nb")), "an issuer on two lines"),
        (change("serial", json!(0)), "serial 0"),
        (change("serial", json!(-1)), "a negative serial"),
        (change("serial", json!(1u64 << 53)), "a serial JSON readers round"),
        (change("serial", json!("4")), "a serial that is a string"),
        (change("valid_until", json!(0)), "valid until 1970"),
        (change("valid_untill", json!(5)), "an unknown field"),
        (with(json!([{"kind": "everything", "except": "ws"}])), "an exception it would ignore"),
        (with(json!([{"kind": "workspace", "workspace_id": "ws", "workload_id": "j"}])), "a workload as a workspace"),
        (with(json!([{"kind": "workload", "workspace_id": "ws"}])), "a workload without its id"),
        (with(json!([{"kind": "workspace", "workspace_id": "a b"}])), "an id no request can have"),
        (with(json!([{"kind": "workspace", "workspace_id": "*"}])), "a wildcard"),
        (with(json!([{"kind": "principal", "subject": "alice"}])), "a subject of no issuer"),
        (with(json!([{"kind": "principal", "issuer": "https://idp", "subject": ""}])), "an empty subject"),
        (with(json!([{"kind": "governance", "digest": "sha256:AB"}])), "not a digest"),
        (with(json!([{"kind": "session", "session_id": "x"}])), "an unknown kind"),
        (with(json!("everything")), "not a list"),
    ] {
        assert!(parse(&bad).is_err(), "{what} was accepted: {bad}");
    }
    let mut missing = ok.clone();
    missing.as_object_mut().unwrap().remove("revoked");
    assert!(parse(&missing).is_err(), "a list without its entries");
    assert!(
        List::parse(br#"{"version":"broker.revocations/v1","issuer":"i","serial":1,"serial":2,"revoked":[]}"#).is_err()
    );
    assert!(List::parse(&vec![b' '; MAX_BYTES + 1]).is_err());
    let many = vec![json!({"kind": "everything"}); MAX_ENTRIES + 1];
    assert!(parse(&with(json!(many))).unwrap_err().contains("entries"));
}

#[test]
fn an_edition_lasts_until_its_time() {
    assert!(current(None, i64::MAX).is_ok());
    assert!(current(Some(100), 99).is_ok());
    assert!(current(Some(100), 100).is_err());
}

#[test]
fn an_older_edition_and_a_second_one_of_a_serial_do_not_follow() {
    assert_eq!(follows(None, 1, "a"), Ok(true));
    assert_eq!(follows(Some((4, "a")), 5, "b"), Ok(true));
    assert_eq!(follows(Some((4, "a")), 4, "a"), Ok(false));
    assert!(follows(Some((4, "a")), 4, "b").is_err());
    assert!(follows(Some((4, "a")), 3, "a").is_err());
}

fn stop() -> impl Strategy<Value = Stop> {
    let id = "[a-c]{1,2}";
    prop_oneof![
        1 => Just(Stop::Everything {}),
        4 => id.prop_map(|workspace_id| Stop::Workspace { workspace_id }),
        4 => (id, id, proptest::option::of(id)).prop_map(|(workspace_id, workload_id, attempt_id)| Stop::Workload {
            workspace_id, workload_id, attempt_id
        }),
        4 => (id, id).prop_map(|(issuer, subject)| Stop::Principal { issuer, subject }),
    ]
}

proptest! {
    /// Whatever is added to a list, what it stopped stays stopped.
    #[test]
    fn a_longer_list_stops_no_less(
        list in proptest::collection::vec(stop(), 0..6), more in stop(),
        ws in "[a-c]{1,2}", wl in "[a-c]{1,2}", at in "[a-c]{1,2}", iss in "[a-c]{1,2}", sub in "[a-c]{1,2}",
    ) {
        let t = Target { exec: Some((&ws, &wl, &at)), principal: Some((&iss, &sub)), governance: None };
        let file = |revoked| File { version: VERSION.into(), issuer: "i".into(), serial: 1, valid_until: None, revoked };
        let read = |f: &File| List::parse(&serde_json::to_vec(f).unwrap()).unwrap();
        let (short, mut long) = (file(list.clone()), file(list));
        long.revoked.push(more.clone());
        prop_assert_eq!(&read(&long).file, &long);
        prop_assert_eq!(read(&long).covers(&t), read(&short).covers(&t) || more.covers(&t));
    }

    /// Whom one list lets go on, the next one stops exactly if something it
    /// adds does. So what is added is all that need be told to who runs.
    #[test]
    fn what_is_added_decides_for_who_went_on(
        before in proptest::collection::vec(stop(), 0..6), after in proptest::collection::vec(stop(), 0..6),
        ws in "[a-c]{1,2}", wl in "[a-c]{1,2}", at in "[a-c]{1,2}", iss in "[a-c]{1,2}", sub in "[a-c]{1,2}",
    ) {
        let t = Target { exec: Some((&ws, &wl, &at)), principal: Some((&iss, &sub)), governance: None };
        let list = |revoked| {
            let file = File { version: VERSION.into(), issuer: "i".into(), serial: 1, valid_until: None, revoked };
            List { file, digest: String::new() }
        };
        let (before, after) = (list(before), list(after));
        let added = |b| after.added(b).iter().any(|s| s.covers(&t));
        prop_assert_eq!(added(None), after.covers(&t));
        prop_assert!(!added(Some(&before)) || after.covers(&t));
        prop_assume!(!before.covers(&t));
        prop_assert_eq!(added(Some(&before)), after.covers(&t));
    }

    /// In whatever order a host is given editions, the serial it has only grows.
    #[test]
    fn a_host_never_goes_back(serials in proptest::collection::vec(1u64..8, 1..20)) {
        let mut seen: Option<(u64, String)> = None;
        for s in serials {
            let d = format!("d{s}");
            let was = seen.as_ref().map_or(0, |(s, _)| *s);
            if follows(seen.as_ref().map(|(s, d)| (*s, d.as_str())), s, &d) == Ok(true) {
                seen = Some((s, d));
            }
            prop_assert_eq!(seen.as_ref().unwrap().0, was.max(s));
        }
    }

    #[test]
    fn parsing_never_panics(b in proptest::collection::vec(any::<u8>(), 0..200)) {
        let _ = List::parse(&b);
    }
}

/// The published example is the contract.
#[test]
fn the_documented_example_is_a_list() {
    let l = List::parse(include_bytes!("../../../../docs/contracts/revocations-v1/revocations.json")).unwrap();
    assert_eq!((l.file.issuer.as_str(), l.file.serial, l.file.revoked.len()), ("acme-it", 42, 5));
    let eval = |attempt| Target { exec: Some(("acme-ml", "eval-3", attempt)), ..Default::default() };
    assert!(l.covers(&eval("2")) && !l.covers(&eval("3")));
}
