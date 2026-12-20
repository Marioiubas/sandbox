//! MCP servers (MCP Guard): pinned stdio servers, defined only in user or
//! org policy (never a repository, I5), their `mcp.call_tool` permits, and
//! the call decision. A call also needs the server's approved manifest:
//! the `pinned-mcp-only` forbid denies an unpinned server.

use crate::cedar::Compiled;
use crate::cedar::compile::lit;
use crate::config::EgressEntry;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct McpServerConfig {
    /// The pinned command: an absolute executable path and its arguments.
    pub command: Vec<String>,
    /// The server's own egress grants: its sandbox reaches nothing else.
    #[serde(default)]
    pub egress: Vec<EgressEntry>,
    #[serde(default)]
    pub tools: McpTools,
    /// Directories the server's own sandbox may write besides its fresh
    /// working directory, such as NeuralSurgeon's runs directory (its
    /// journal and a live run's control inbox). Absolute; part of the
    /// approved manifest; refused when one overlaps a writable mount of the
    /// agent session or a file the command names (ADR-059).
    #[serde(default)]
    pub writable: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct McpTools {
    /// Tools with external effects: `external_effect`, and the Rule of Two.
    #[serde(default)]
    pub write: Vec<String>,
    /// Tools whose results are content anyone can write: `untrusted_input`.
    #[serde(default)]
    pub untrusted: Vec<String>,
    /// Tools that are never allowed.
    #[serde(default)]
    pub deny: Vec<String>,
    /// When set, the only tools that may be called (an absent list allows
    /// every pinned tool): for example a research agent's read-only
    /// diagnostics (ADR-051).
    #[serde(default)]
    pub allow: Option<Vec<String>>,
    /// Tools each of whose calls needs a human approval of that exact call
    /// (server, tool, arguments), whatever the session's labels (ADR-037,
    /// ADR-051): for example an intervention on a training run.
    #[serde(default)]
    pub approve: Vec<String>,
}

/// A server name: 1-32 of `a-z`, `0-9`, `-`, starting with a letter or digit.
pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 32
        && !n.starts_with('-')
        && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Fail closed on anything a pinned definition must not be.
pub fn validate(servers: &BTreeMap<String, McpServerConfig>) -> Result<(), String> {
    for (name, s) in servers {
        if !valid_name(name) {
            return Err(format!("mcp server name {name:?} must be 1-32 of a-z, 0-9 and -"));
        }
        match s.command.first() {
            Some(c) if c.starts_with('/') => {}
            _ => return Err(format!("mcp.{name}: command must start with an absolute executable path")),
        }
        if s.command.iter().any(|a| a.contains('\0')) {
            return Err(format!("mcp.{name}: command contains a NUL byte"));
        }
        for w in &s.writable {
            let p = std::path::Path::new(w);
            let normal =
                p.components().all(|c| matches!(c, std::path::Component::RootDir | std::path::Component::Normal(_)));
            if !p.is_absolute() || !normal || p.parent().is_none() || w.contains('\0') {
                return Err(format!("mcp.{name}: writable {w:?} must be an absolute path below / without . or .."));
            }
        }
        let allow = s.tools.allow.iter().flatten();
        for t in
            s.tools.write.iter().chain(&s.tools.untrusted).chain(&s.tools.deny).chain(&s.tools.approve).chain(allow)
        {
            if t.is_empty() || t.len() > 128 {
                return Err(format!("mcp.{name}: tool name {t:?} must be 1-128 bytes"));
            }
        }
        for t in &s.tools.approve {
            if s.tools.deny.contains(t) {
                return Err(format!("mcp.{name}: tool {t:?} is both denied and approvable"));
            }
            if s.tools.allow.as_ref().is_some_and(|a| !a.contains(t)) {
                return Err(format!("mcp.{name}: tool {t:?} needs approval but is not in tools.allow"));
            }
        }
    }
    Ok(())
}

fn set(tools: &[String]) -> String {
    format!("[{}]", tools.iter().map(|t| lit(t)).collect::<Vec<_>>().join(", "))
}

/// One permit per server for calls to it: only its allowed tools (when it
/// has an allow list), minus its denied tools; and for tools that need an
/// approval, a forbid that only a human approval of the exact call lifts.
pub(crate) fn policies(servers: &BTreeMap<String, McpServerConfig>) -> Vec<Compiled> {
    let mut out = Vec::new();
    for (name, s) in servers {
        let id = format!("mcp:{name}#call");
        let when = match &s.tools.allow {
            None => String::new(),
            Some(a) => format!("\nwhen {{ {}.contains(context.tool) }}", set(a)),
        };
        let unless = if s.tools.deny.is_empty() {
            String::new()
        } else {
            format!("\nunless {{ {}.contains(context.tool) }}", set(&s.tools.deny))
        };
        let head = format!(
            "(principal, action == Broker::Action::\"mcp.call_tool\", resource == Broker::McpServer::{})",
            lit(name)
        );
        out.push(Compiled {
            id: id.clone(),
            grant: None,
            src: format!("@id({})\npermit {head}{when}{unless};", lit(&id)),
        });
        if !s.tools.approve.is_empty() {
            let id = format!("mcp:{name}#approve");
            out.push(Compiled {
                id: id.clone(),
                grant: None,
                src: format!(
                    "@id({})\n@reason(\"needs_approval\")\nforbid {head}\nwhen {{ {}.contains(context.tool) }}\nunless {{ context.session.approved }};",
                    lit(&id),
                    set(&s.tools.approve)
                ),
            });
        }
    }
    out
}
