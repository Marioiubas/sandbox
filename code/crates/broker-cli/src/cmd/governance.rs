//! `broker governance show` (ADR-066): the machine's managed governance,
//! where it is read from, whether it can be trusted, and what it requires.
//! Read-only: governance is written by the organisation's device
//! management, never by `broker`. Exit 0 when absent or in force, 1 when
//! present but not trusted (every session is then refused).

pub fn show(json_out: bool) -> i32 {
    let v = brokerd::governance::show_json();
    if json_out {
        println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        return i32::from(v["trusted"] == false);
    }
    let path = v["path"].as_str().unwrap_or("?");
    if v["present"] == false {
        println!("no managed governance ({path})");
        return 0;
    }
    if v["trusted"] == false {
        println!("governance at {path} is NOT in force: {}", v["error"].as_str().unwrap_or("?"));
        println!("  every session is refused and no approval is granted until it is fixed");
        return 1;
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
    let floors: Vec<&str> = ["restrictions", "data_policy", "deny_public_sinks_after_untrusted_input"]
        .into_iter()
        .filter(|k| g["require"][*k] == true)
        .collect();
    if !floors.is_empty() {
        println!("  switched on regardless of broker.toml: {}", floors.join(", "));
    }
    if let Some(t) = g["min_isolation"].as_str() {
        println!("  isolation at least {t} for every broker exec workload (no fallback below it)");
    }
    println!("  governance narrows what sessions may do; it does not stop misuse of authority they hold");
    0
}
