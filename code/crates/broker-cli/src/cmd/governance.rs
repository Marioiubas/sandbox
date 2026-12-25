//! `broker governance show` (ADR-066, ADR-086): the machine's managed
//! governance and the fleet's revocation list, where they are read from,
//! whether they can be used, and what they say. Read-only: both are written by
//! the organisation's device management, never by `broker`. Exit 0 when absent
//! or in force, 1 when one is present and cannot be used (every session is
//! then refused).

pub fn show(json_out: bool) -> i32 {
    let mut v = brokerd::governance::show_json();
    // A running brokerd knows which editions this host has had.
    let asked = brokerd::dirs::BrokerDirs::from_env().ok();
    let asked = asked.and_then(|d| super::ctl::call(&d, "daemon.status", serde_json::Value::Null).ok());
    let known = asked.and_then(|r| r.result?.get("fleet").cloned());
    let list = known.unwrap_or_else(brokerd::fleet::show_json);
    let unusable = v["trusted"] == false || list["trusted"] == false;
    if json_out {
        v["revocations"] = list;
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
    } else {
        governance(&v);
        println!("{}", list_line(&list));
    }
    i32::from(unusable)
}

/// The fleet's revocation list, in one line.
pub fn list_line(v: &serde_json::Value) -> String {
    let path = v["path"].as_str().unwrap_or("?");
    if v["present"] == false {
        return format!("fleet revocations: none ({path})");
    }
    if v["trusted"] == false {
        let e = v["error"].as_str().unwrap_or("?");
        return format!("fleet revocations: UNUSABLE, every session is refused: {e} ({path})");
    }
    let until = v["valid_until"].as_i64().map(|t| format!(", valid until {t} (Unix time)")).unwrap_or_default();
    format!(
        "fleet revocations: {} #{}, {} entries{until} ({path})",
        v["issuer"].as_str().unwrap_or("?"),
        v["serial"],
        v["entries"]
    )
}

fn governance(v: &serde_json::Value) {
    let path = v["path"].as_str().unwrap_or("?");
    if v["present"] == false {
        println!("no managed governance ({path})");
        return;
    }
    if v["trusted"] == false {
        println!("governance at {path} is NOT in force: {}", v["error"].as_str().unwrap_or("?"));
        println!("  every session is refused and no approval is granted until it is fixed");
        return;
    }
    let g = &v["governance"];
    let list = |k: &str| {
        let a: Vec<&str> = g["approvals"][k].as_array().into_iter().flatten().filter_map(|x| x.as_str()).collect();
        if a.is_empty() { "none".to_string() } else { a.join(", ") }
    };
    println!(
        "{} {}/{}  {}  (in force)",
        g["version"].as_str().unwrap_or("?"),
        g["issuer"].as_str().unwrap_or("?"),
        g["id"].as_str().unwrap_or("?"),
        v["digest"].as_str().unwrap_or("?")
    );
    println!("  read from {path} (root-owned; changes need the machine's administrator)");
    println!("  always need approval: {}", list("require"));
    println!("  never approvable:     {}", list("forbid"));
    let a = &g["approvals"];
    println!(
        "  approvals: at most {} s, {}, {}",
        a["max_ttl_secs"].as_i64().unwrap_or(policy::governance::MAX_GRANT_SECS),
        if a["allow_session_scope"] == false { "single-use only" } else { "single-use or for the session" },
        if a["require_reason"] == true { "a reason is required" } else { "a reason is optional" }
    );
    let floors: Vec<&str> = ["restrictions", "data_policy", "deny_public_sinks_after_untrusted_input", "revocations"]
        .into_iter()
        .filter(|k| g["require"][*k] == true)
        .collect();
    if !floors.is_empty() {
        println!("  switched on regardless of broker.toml: {}", floors.join(", "));
    }
    if let Some(n) = g["serial"].as_u64() {
        println!("  edition {n}; an older one of this issuer is refused");
    }
    if let Some(t) = g["valid_until"].as_i64() {
        println!("  valid until {t} (Unix time); every session is refused after that");
    }
    if let Some(t) = g["min_isolation"].as_str() {
        println!("  isolation at least {t} for every broker exec workload (no fallback below it)");
    }
    println!("  governance narrows what sessions may do; it does not stop misuse of authority they hold");
}
