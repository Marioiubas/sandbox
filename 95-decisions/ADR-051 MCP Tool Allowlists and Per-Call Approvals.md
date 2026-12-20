---
title: "ADR-051 MCP Tool Allowlists and Per-Call Approvals"
aliases: ["ADR-051", "tools.allow", "tools.approve"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/mcp, invariant/i3, milestone/m4]
status: built
confidence: medium
created: 2026-12-14
updated: 2026-12-20
summary: "A pinned MCP server can expose only the tools in `tools.allow`, and every call to a tool in `tools.approve` is held until a human approves that exact call (server, tool, argument digest), whatever the session's labels. Built for constrained research agents, such as a NeuralSurgeon session with read-only diagnostics and approved interventions."
related: ["[[MCP Guard]]", "[[ADR-037 Step-Up Approvals as Built]]", "[[ADR-047 MCP Pin Covers What Reaches the Agent]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[I3 Probabilistic Components Only Narrow]]", "[[MOC Decisions]]"]
sources: []
superseded_by: 
---

# ADR-051 MCP Tool Allowlists and Per-Call Approvals

> An MCP server's tools are read-only by default where policy says so, and an intervention runs only with a human's approval of that exact call.

## Status

built (2026-12-14). IntelligenceOS integration, phase C (Sandbox side).

## Context

A research agent that observes a training run (NeuralSurgeon's diagnostic MCP server) should see the diagnostics and nothing else. Each intervention it proposes, such as a learning-rate change, should run only once a human has approved it. Until now a pinned server exposed every tool except those listed in `tools.deny`. Approvals (ADR-037) held MCP calls only under the Rule of Two.

## Decision

- **`[mcp.<name>] tools.allow = [...]`:** when present, the server's permit covers only these tools. Other pinned tools are denied (`mcp_tool_not_allowed`). An absent list keeps the earlier behaviour.
- **`tools.approve = [...]`:** a Cedar forbid annotated `needs_approval`, lifted only by `context.session.approved` for that exact call. The relay holds the call as a pending approval naming server, tool and argument digest. After `broker approve` the identical call runs once (`once` scope). Different arguments need another approval.
- **Validation:** a tool may not be both denied and approvable. An approvable tool must be in `allow` when `allow` is set.
- **Shared ownership:** the server's own controller (NeuralSurgeon's) still validates numerical and step limits. Broker approval and controller policy are both required; neither replaces the other.

## Consequences

- An allowlist is fail closed for new tools a server adds, as long as the manifest pin (ADR-047) is re-approved.
- Approvals stay per call. This gives no ambient authority, at the cost of a human step per intervention.

## Invariants affected

Upholds I3 (the agent cannot widen its own authority) and I9 (held and approved calls are rows). Weakens none.

## Tests

`brokerd::mcp::relay::tests::{allow_lists_and_per_call_approvals, contradictory_tool_lists_are_refused}`.

## Build log

- 2026-12-14: built (`code/crates/policy/src/mcp.rs`).
- 2026-12-20: exercised against the real NeuralSurgeon server ([[ADR-059 Writable MCP Server Directories and the NeuralSurgeon Integration]]): an exact per-call approval runs once, a session approval expires at its `--ttl`, and NeuralSurgeon's own surgery policy still rejects an approved out-of-range call. `tools/list` now hides tools the allowlist refuses.
