//! `broker restrictions` (ADR-052, ADR-058): show the external restriction
//! overlay and approve a v2 overlay's exact digest. Until it is approved, a
//! v2 overlay refuses every session (fail closed); approving it can only
//! narrow what sessions may reach, never widen it. Runs on the host only.

use super::ctl;

pub fn show(json_out: bool) -> i32 {
    let run = || -> anyhow::Result<i32> {
        let dirs = ctl::dirs()?;
        let Some(o) = brokerd::restrictions::read(&dirs).map_err(anyhow::Error::msg)? else {
            println!("no restriction overlay ({})", dirs.config_dir.join(brokerd::restrictions::FILE).display());
            return Ok(0);
        };
        let state = match brokerd::restrictions::load(&dirs) {
            Ok(_) => "in force",
            Err(_) => "NOT APPROVED: every session is refused until you approve it",
        };
        if json_out {
            let v = serde_json::json!({
                "digest": o.digest, "state": state, "restrictions": o.restrictions, "composition": o.composition,
            });
            println!("{}", serde_json::to_string_pretty(&v)?);
            return Ok(0);
        }
        let r = &o.restrictions;
        println!("{} {}/{}  {}  ({state})", r.version, r.issuer, r.id, o.digest);
        println!("  source {}", r.source_digest);
        println!("  every session may reach only:");
        for e in &r.allow {
            println!("    {}{}", e.host, e.ports.as_ref().map(|p| format!(" ports {p:?}")).unwrap_or_default());
        }
        if r.allow.is_empty() {
            println!("    nothing");
        }
        if let Some(c) = &o.composition {
            println!("  stage {}, data {}", c.stage, c.data);
            if let Some(t) = &c.min_isolation {
                println!("  isolation at least {t} for every workload (no fallback below it)");
            }
            for d in &c.destinations {
                let kinds: Vec<&str> = d.obligations.iter().map(|o| o.kind.as_str()).collect();
                println!(
                    "  closed: {} (needs {}{}; the broker applies no transforms)",
                    d.host,
                    kinds.join(", "),
                    if d.evidence.is_empty() {
                        String::new()
                    } else {
                        format!(" and {} evidence", d.evidence.join(", "))
                    }
                );
            }
        }
        Ok(0)
    };
    run().unwrap_or_else(|e| {
        eprintln!("broker: {e:#}");
        3
    })
}

pub fn approve(sha: Option<&str>) -> i32 {
    match ctl::dirs().map_err(|e| e.to_string()).and_then(|d| brokerd::restrictions::approve(&d, sha)) {
        Ok(d) => {
            println!("approved {d}; sessions now enforce it");
            0
        }
        Err(e) => {
            eprintln!("broker: {e}");
            1
        }
    }
}
