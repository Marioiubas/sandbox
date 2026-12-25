---
title: "ADR-059 Writable MCP Server Directories and the NeuralSurgeon Integration"
aliases: ["ADR-059", "mcp writable", "NeuralSurgeon integration"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/mcp, topic/integration, invariant/i3, invariant/i5, invariant/i9, milestone/m4]
status: built
confidence: medium
created: 2026-12-20
updated: 2026-12-25
summary: "An [mcp.NAME] server may name `writable` directories. Each is resolved when the command is pinned, recorded in the approved manifest (a change revokes it), and refused if the agent can write to it, if it holds an agent-writable mount, or if it holds a file of the pinned command. tools/list shows only the tools the policy allows. Per-call approvals of calls with float arguments are recorded as exact JSON text. The real NeuralSurgeon MCP server runs end to end in CI: read-only diagnostics, exact surgery approvals that expire, and NeuralSurgeon's own surgery policy still applied."
related: ["[[ADR-047 MCP Pin Covers What Reaches the Agent]]", "[[ADR-051 MCP Tool Allowlists and Per-Call Approvals]]", "[[ADR-057 Delegated Capabilities and Bound Approvals]]", "[[ADR-060 Execution Evidence and Training Workloads]]", "[[MCP Guard]]", "[[I3 Probabilistic Components Only Narrow]]", "[[I5 Config Outside Writable Mounts]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
---

# ADR-059 Writable MCP Server Directories and the NeuralSurgeon Integration

> An MCP server may write where its manifest says, and nowhere the agent, or the server's own code, can be reached through it.

## Status

Built (2026-12-20): CI passed on Linux (ubuntu-22.04, 24.04) and macOS (15, 26), the `neuralsurgeon` job included, at bc6b832 (https://github.com/Marioiubas/sandbox/pull/6, run https://github.com/Marioiubas/sandbox/actions/runs/50605618357). Was proposal. Phase 5 of the Noetform Boundary roadmap ("Execute the real NeuralSurgeon MCP integration end to end").

## Context

NeuralSurgeon (Marioiubas/NeuralSurgeon) ships `neuralsurgeon mcp ROOT`, a stdio JSON-RPC server that diagnoses training runs. It also writes: each call is journalled to `<run>/agent_journal.jsonl`, and an approved surgery drops a control file into `<run>/control/inbox/` that the live trainer applies. Under [[ADR-047 MCP Pin Covers What Reaches the Agent]] a wrapped server ran with a read-only filesystem apart from a fresh working directory. So the first end-to-end run failed with `PermissionError` on the journal.

Three smaller gaps showed up in the same run:

- `tools/list` returned every tool in the pinned manifest, including those `tools.allow` and `tools.deny` refuse, so an agent was shown tools it could never call.
- `broker approve` of a held call whose arguments contained a float (`{"value": 0.05}`) failed, because audit canonical JSON rejects floats ([[I9 Hash-Chained Audit Outside the Sandbox]]).
- Nothing tested the guard against a real server, real surgery approvals and a server-side policy together.

## Decision

1. **`writable` directories.** `[mcp.NAME] writable = ["/abs/dir", ...]` names directories the server's sandbox may write. Each entry must be absolute and contain only normal components (no `..`, no NUL). When the command is pinned ([[ADR-047 MCP Pin Covers What Reaches the Agent]]), each is resolved to its real path, and it must exist and be a directory. It is refused (`Refusal::Writable`) when:
   - the path is reached through a location the agent can write;
   - it contains any of the agent's writable mounts; or
   - it contains any file named in the command pin, such as the interpreter, the script or the package.

   The resolved set is part of the approved manifest (`command.writable`). Changing it shows `+ writable directory /path` in the diff and revokes the approval until `broker mcp approve` runs again. `fs_compile` still refuses `/`, a home directory and anything that overlaps the broker's own directories or its install directory ([[I5 Config Outside Writable Mounts]]).
2. **`tools/list` shows what is allowed.** The relay filters the pinned tool list by `tools.allow` (when set) and `tools.deny`. A call to a hidden tool is still refused (`mcp_tool_not_allowed`).
3. **Float arguments.** If a held call's `tool_arguments` contain a float, its approval subject is recorded as `{"tool_arguments_json": "<the exact JSON text>"}`. The approval key (`args=sha256:` of the canonical bytes) is unchanged, so an approval still matches only the exact call.
4. **End-to-end test** (`tests/conformance/tests/m5_neuralsurgeon.rs`, CI job `neuralsurgeon`). It uses NeuralSurgeon pinned to a full commit SHA and CPU-only torch, and records a synthetic run.
   - **Read-only diagnostics work**, and `tools/list` equals the allowed set. Tools outside it are refused. The agent cannot plant a control file in the run directory.
   - **Surgery needs an exact approval.** A held surgery runs once after `broker approve` and is held again the next time. A session approval with `--ttl 1` expires. A call never approved stays held.
   - **NeuralSurgeon's own policy still applies.** An approved surgery outside its `SurgeryPolicy` range is still rejected by the server (`rejected_by_policy`). The broker's approval only narrows; it never widens what the server allows ([[I3 Probabilistic Components Only Narrow]]).
   - The journal records `applied` and `rejected_by_policy`. The audit has one `approval.granted` per approval and is verified at the end.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Mount the whole runs root writable without pinning | A later edit of the config could point it at the agent's workspace or the server's own code; the pin makes that a visible, revoking change. |
| Let the agent's session write the journal and inbox | Gives the agent the control channel the approval is meant to gate. |
| Patch NeuralSurgeon to journal elsewhere | Not ours to change, and other servers will need writable state too. |
| Drop floats from approval subjects | The person approving would not see the exact value being approved. |

## Consequences

- A server with `writable` can change what is in those directories, including the files another tool reads back. The guard decides which calls reach the server; it does not check what the server writes.
- A held surgery that a person approves is still applied by the trainer the server controls. The broker shows the exact arguments and records the approval. It does not judge whether the intervention is wise.
- Process isolation does not stop a model from memorising data, or data leaking through its weights. Nothing here claims it does.

## Invariants affected

- Upholds [[I5 Config Outside Writable Mounts]]: writable directories may not hold the server's pinned files, the agent's writable mounts or broker paths, and they are pinned in the approved manifest.
- Upholds [[I3 Probabilistic Components Only Narrow]]: approvals and the server's own policy both have to admit a surgery.
- Upholds [[I9 Hash-Chained Audit Outside the Sandbox]]: approvals of calls with floats are now recorded rather than failing.

## Relationships

- motivated-by:: [[ADR-051 MCP Tool Allowlists and Per-Call Approvals]]
- extends:: [[ADR-047 MCP Pin Covers What Reaches the Agent]]

## Build log

- 2026-12-20: created and built locally:
  - code: `McpServerConfig.writable` (`crates/policy/src/mcp.rs`), `writable_dirs` and `Gate::check` (`crates/brokerd/src/mcp/command.rs`), the manifest diff (`crates/mcpguard/src/manifest.rs`), the `tools/list` filter (`crates/brokerd/src/mcp/relay.rs`) and `audit_subject` (`crates/brokerd/src/approvals.rs`);
  - tests: `writable_directories_are_pinned_and_never_overlap_the_agent_or_the_command`, `allow_lists_and_per_call_approvals`, `a_call_with_float_arguments_can_be_approved_and_is_recorded`, and `m5_neuralsurgeon`'s two tests (`read_only_diagnostics_work_and_only_allowed_tools_are_listed`, `surgery_needs_an_exact_approval_that_expires_and_the_server_policy_still_applies`), which pass on macOS 26.
- 2026-12-20: built; CI green on Linux and macOS at bc6b832 (https://github.com/Marioiubas/sandbox/actions/runs/50605618357).
- 2026-12-25: [[ADR-085 Tenants on One Host]]: a server with its own directories serves one tenant only, with those directories inside that tenant's root.
