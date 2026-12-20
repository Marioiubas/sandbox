//! `broker capability` (ADR-057): issue a capability to a principal, hand
//! on a narrower one, revoke one (and everything delegated from it), list
//! them. The authority asked for is read from a JSON file (an attenuation:
//! principal, grants by name, limit ceilings, ttl_secs, delegable) and
//! printed before anything is issued. Runs on the host only: the control
//! socket is unreachable from every sandbox.

use super::ctl;
use serde_json::{Value, json};

const EXIT_BROKER: i32 = 3;

fn call(method: &str, params: Value) -> anyhow::Result<Value> {
    let dirs = ctl::dirs()?;
    drop(ctl::connect_or_start(&dirs)?);
    let r = ctl::call(&dirs, method, params)?;
    match (r.result, r.error) {
        (Some(v), _) => Ok(v),
        (None, e) => anyhow::bail!("{}", e.map(|e| e.message).unwrap_or_default()),
    }
}

fn attenuation(file: &std::path::Path) -> anyhow::Result<execspec::Attenuation> {
    let b = std::fs::read(file)?;
    if b.len() > 64 << 10 {
        anyhow::bail!("{}: at most 64 KiB", file.display());
    }
    Ok(serde_json::from_slice(&b)?)
}

fn show(c: &Value) {
    let list = |k: &str| {
        c[k].as_array().map(|v| v.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default()
    };
    println!("{}  held by {}  (issued by {})", c["id"].as_str().unwrap_or("?"), c["principal"], c["issuer"]);
    println!("  network      {}", list("network"));
    println!("  mcp_servers  {}", list("mcp_servers"));
    println!("  credentials  {}", list("credentials"));
    println!("  isolation    {}", list("isolation"));
    println!("  ceilings     {}", c["limits"]);
    println!("  delegable    {} more step(s)", c["delegable"]);
    println!("  valid until  {} (unix)", c["not_after"]);
    if !list("chain").is_empty() {
        println!("  delegated    from {}", list("chain"));
    }
    if c["revoked"] == true {
        println!("  REVOKED");
    }
}

pub fn issue(file: &std::path::Path, parent: Option<&str>, json_out: bool) -> i32 {
    let run = || -> anyhow::Result<i32> {
        let a = attenuation(file)?;
        let c = match parent {
            None => call("capability.issue", json!({ "attenuation": a }))?,
            Some(p) => call("capability.delegate", json!({ "parent": p, "attenuation": a }))?,
        };
        if json_out {
            println!("{}", serde_json::to_string_pretty(&c)?);
        } else {
            show(&c);
        }
        Ok(0)
    };
    run().unwrap_or_else(|e| {
        eprintln!("broker: {e:#}");
        EXIT_BROKER
    })
}

pub fn revoke(id: &str) -> i32 {
    match call("capability.revoke", json!({ "capability": id })) {
        Ok(v) => {
            for r in v["revoked"].as_array().into_iter().flatten() {
                println!("revoked {}", r.as_str().unwrap_or("?"));
            }
            0
        }
        Err(e) => {
            eprintln!("broker: {e:#}");
            EXIT_BROKER
        }
    }
}

pub fn list(json_out: bool) -> i32 {
    match call("capability.list", json!({})) {
        Ok(v) if json_out => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            0
        }
        Ok(v) => {
            let items = v.as_array().cloned().unwrap_or_default();
            if items.is_empty() {
                println!("no capabilities");
            }
            items.iter().for_each(show);
            0
        }
        Err(e) => {
            eprintln!("broker: {e:#}");
            EXIT_BROKER
        }
    }
}
