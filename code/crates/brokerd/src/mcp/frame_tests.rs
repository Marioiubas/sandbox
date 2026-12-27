//! What is sent on is what was decided on, and a server whose tools are not
//! known is not trusted meanwhile (ADR-092).

use super::*;

fn changed(r: &mut Relay<'_>) -> Value {
    let (_, ask) = r.on_server(&frame(json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})));
    ask.expect("the broker lists the tools again")
}

#[test]
fn a_call_is_sent_with_nothing_that_was_not_decided_on() {
    let f = fx();
    let mut r = relay(&f, Pin::Pinned(manifest()));
    let (_, sent) = r.on_agent(&frame(json!({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call", "note": "x",
        "params": {"name": "read", "arguments": {"a": 1}, "task": {"ttl": 9}, "tool": "merge",
                   "_meta": {"progressToken": "p", "other": "y"}}
    })));
    let want = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                      "params": {"name": "read", "arguments": {"a": 1}, "_meta": {"progressToken": "p"}}});
    assert_eq!(sent, Some(want));
    // A cancellation names a running call, and nothing else gets through.
    let cancel = |id: i64| {
        frame(json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
                     "params": {"requestId": id, "reason": "text"}}))
    };
    let want = json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7}});
    assert_eq!(r.on_agent(&cancel(7)), (None, Some(want)));
    assert_eq!(r.on_agent(&cancel(8)), (None, None));
}

#[test]
fn a_server_that_does_not_say_what_changed_is_unpinned() {
    let late: fn(&mut Relay<'_>) = |r| r.relist_late();
    let large: fn(&mut Relay<'_>) = |r| assert_eq!(r.on_too_large(), None);
    for how in [late, large] {
        let f = fx();
        let mut r = relay(&f, Pin::Pinned(manifest()));
        changed(&mut r);
        assert!(r.relist_until.is_some());
        how(&mut r);
        assert!(r.relist_until.is_none());
        let (reply, sent) = r.on_agent(&call(1, "read"));
        assert_eq!((reason(&reply).as_deref(), sent), (Some("mcp_manifest_changed"), None));
        let rows = f.rec.0.lock().unwrap().iter().filter(|e| e.reason == Some(Reason::McpManifestChanged)).count();
        assert_eq!(rows, 2, "the change and the refused call are on record");
    }
    // Control: the same tools again, and calls go on.
    let f = fx();
    let mut r = relay(&f, Pin::Pinned(manifest()));
    let ask = changed(&mut r);
    r.on_server(&frame(json!({"jsonrpc": "2.0", "id": ask["id"], "result": {"tools": manifest().tools}})));
    assert!(r.relist_until.is_none());
    assert!(r.on_agent(&call(1, "read")).1.is_some());
}

/// Two changes in a row: the answer to the first question is out of date,
/// and does not stop the broker from hearing the second.
#[test]
fn a_server_that_changes_twice_and_says_to_what_stays_pinned() {
    let f = fx();
    let mut r = relay(&f, Pin::Pinned(manifest()));
    let (first, second) = (changed(&mut r), changed(&mut r));
    assert_ne!(first["id"], second["id"]);
    let answer =
        |ask: &Value, tools: Value| frame(json!({"jsonrpc": "2.0", "id": ask["id"], "result": {"tools": tools}}));
    r.on_server(&answer(&first, json!([])));
    assert!(r.relist_until.is_some(), "still asked");
    r.on_server(&answer(&second, json!(manifest().tools)));
    assert!(r.relist_until.is_none());
    assert!(r.on_agent(&call(1, "read")).1.is_some());
}

#[test]
fn an_answer_too_large_to_read_is_on_record_and_told() {
    let f = fx();
    let mut r = relay(&f, Pin::Pinned(manifest()));
    r.on_agent(&call(7, "read"));
    let told = r.on_too_large();
    assert_eq!((reason(&told).as_deref(), &told.as_ref().unwrap()["id"]), (Some("mcp_malformed"), &json!(7)));
    let rows = f.rec.0.lock().unwrap().iter().filter(|e| e.detail.contains_key("oversized")).count();
    assert_eq!(rows, 1);
    // With two calls open nobody can say whose answer it was.
    r.on_agent(&call(8, "read"));
    r.on_agent(&call(9, "read"));
    assert!(r.on_too_large().is_none_or(|v| v["id"].is_null()));
    let done = frame(json!({"jsonrpc": "2.0", "id": 9, "result": {}}));
    assert!(r.on_server(&done).0.is_some(), "both still wait");
}
