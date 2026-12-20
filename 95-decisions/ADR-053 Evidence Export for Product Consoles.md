---
title: "ADR-053 Evidence Export for Product Consoles"
aliases: ["ADR-053", "broker evidence", "broker.evidence/v1"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/integration, invariant/i1, invariant/i9, milestone/m4]
status: built
confidence: medium
created: 2026-12-14
updated: 2026-12-20
summary: "`broker evidence` emits `broker.evidence/v1` for a console such as IntelligenceOS Studio. It lists per-session identifiers, policy and overlay digests, execution state, decision counts by reason, hosts, MCP tool names, approvals and credential ids, with audit-chain verification. Fields are copied one by one from an allowlist, so no credential value, body, argument or file content can pass through."
related: ["[[Audit Recorder and Event Schema]]", "[[I1 No Secrets in the Sandbox]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[MOC Decisions]]"]
sources: []
superseded_by: 
---

# ADR-053 Evidence Export for Product Consoles

> A console shows what the broker did without being given anything it must not show.

## Status

built (2026-12-14). IntelligenceOS integration, phase E (Sandbox side).

## Decision

`broker evidence [--limit N]` prints `{version: "broker.evidence/v1", audit: {verified, events | error}, sessions: [...]}`, newest first. Each session has:
- `session_id` and `kind` (`exec`, `agent`, `mcp_server` or `refused`);
- `task`, `agent`, `agent_sha256`, `enduser`, `sandbox` and `profile`;
- `started`, `ended`, `exit`;
- `refused` (reason);
- `execution` (workspace, workload and attempt ids; policy digest; isolation; named grants; limits; state; failure reason; output digests);
- `grants`, `credentials` (ids and kinds) and `restrictions`;
- `decisions` (allowed and denied, by reason);
- `hosts` and `mcp_tools` (allowed and denied counts);
- `credential_uses` (id → count), `approvals`, `kernel_denials` and `labels`.

Values are copied field by field. Free-form details (argv, env, bodies, tool arguments) are never read into the export. The chain is verified when the export is made; Studio shows `verified: false` as such.

## Not done

- A signed export, or a push to IntelligenceOS: Studio reads it through its own adapter.
- Correlating broker evidence with other engines beyond the shared workload and attempt ids.

## Tests

- `broker-cli::cmd::evidence::tests::{nothing_but_listed_fields_leaves, the_latest_sessions_come_first_within_the_limit}`: a canary planted in every free-form detail does not appear.
- End to end, `m5_exec::credentials_reach_only_named_entries_and_only_as_sentinels`: the export names the credential id, never its value; the chain is verified.

## Build log

- 2026-12-14: built (`code/crates/broker-cli/src/cmd/evidence.rs`).
- 2026-12-20: extended by [[ADR-061 Console Interfaces for IntelligenceOS]]: a resumable, chain-verified event stream (`broker events`, broker.events/v1) with the same allowlist discipline, operator deny and scoped session revocation. `broker evidence` is unchanged.
