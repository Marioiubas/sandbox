---
title: "ADR-085 Tenants on One Host"
aliases: ["ADR-085", "tenant isolation", "tenants", "tenant_denied"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/isolation, topic/policy, boundary/tb1]
status: built
confidence: high
created: 2026-12-25
updated: 2026-12-25
summary: "A host's `broker.toml` can list tenants: whose workspaces it runs, the one directory they live in, and which grants, credentials and MCP servers each may name. A `broker exec` request outside its tenant is refused `tenant_denied`. No session reads or lists a tenant's directory except its own workspace in it. Tenants still share one user and one kernel, so this is not a boundary for hostile code."
related: ["[[I1 No Secrets in the Sandbox]]", "[[bubblewrap]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-059 Writable MCP Server Directories and the NeuralSurgeon Integration]]", "[[ADR-075 Jailed Firecracker on a Copied Workspace]]", "[[ADR-084 What the Default Denial Does Not Cover on macOS]]", "[[I2 Fail-Closed Launch]]", "[[I3 Probabilistic Components Only Narrow]]", "[[I4 Repo Policy Only Narrows]]", "[[I5 Config Outside Writable Mounts]]", "[[Seatbelt]]", "[[Sandbox Launcher]]", "[[Threat Model Non-Goals]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/policy/src/tenants.rs", "code/crates/brokerd/src/tenants.rs", "code/crates/launcher/src/fs_compile/hidden.rs", "code/crates/launcher/src/fs_compile/pinned.rs", "code/crates/brokerd/src/exec/reading.rs", "code/tests/conformance/tests/m19_tenants.rs"]
---

# ADR-085 Tenants on One Host

> A workload sees its own workspace. It does not see that there are others.

## Status

Built (roadmap Phase 19). An AI agent reviewed it twice. No person has.

## Context

A scheduler can send a host workloads that belong to different customers or projects. The contract has carried a `workspace_id` since [[ADR-050 Execution Contract for Schedulers]], but the broker only wrote it down. Measured on macOS 26.5.2 with canary values, two attempts running side by side:

- one could read and list the other's workspace, and read its temporary directory;
- both could write the user's shared temporary directory;
- a request could name any grant, credential or MCP server of the host's policy, whatever its `workspace_id`.

They could not write each other's workspace or signal each other's processes. On Linux the root filesystem is readable in the same way, but each session has its own `/tmp`.

## Decision

1. **The host's policy lists tenants.** `[tenant.<name>]` in `broker.toml` has `workspaces` (ids, or the start of one and a final `*`), one `root` directory, and the `network`, `credentials` and `mcp_servers` its requests may name. An empty list allows nothing. `min_isolation` is optional. `policy_digest` covers it like every other line of the file, and its meaning does not change.
2. **Without a tenant nothing changes.** With one, every `broker exec` request must belong to a tenant.
3. **What is ambiguous is an error.** Two tenants whose ids or roots overlap make the file invalid, and so does a name of a grant, credential or server that does not exist. Roots are compared again after links are resolved.
4. **A request outside its tenant is refused** with `tenant_denied`, before anything in the workspace is read: an id nobody has, a workspace that is not strictly inside the tenant's root, a name the tenant does not list, a tier below its minimum, or a program (or the interpreter its first line names) that lies in a tenant's directory outside this workspace. The feature is `tenants/v1`.
5. **Tenants' roots are hidden from every session.** No attempt, no `broker run` session and no MCP server reads, lists or runs anything in any tenant's root, except in its own workspace. While a root is missing no session starts, because what is not there cannot be hidden. That holds for two workspaces of one tenant as well. The launch checks it from inside and is refused if a hidden directory shows anything (`verify_hidden`, [[I2 Fail-Closed Launch]]).
6. **The shared temporary directory** of macOS is closed to a tenant's attempts and to MCP servers. Each has its own `TMPDIR`.
7. **`broker run` does not start in a tenant's root**, and is not offered an MCP server that keeps files there.
8. **An MCP server with its own directories serves one tenant**, and they lie in that tenant's root. The file is invalid otherwise. If a link makes such a directory lie elsewhere, that server is refused to everybody; the rest of the host goes on, because a workload that may write there could have left the link. A server without directories is started fresh for each session and can be shared.
9. **A repository cannot define a tenant** ([[I4 Repo Policy Only Narrows]]).
10. **The workspace stays the one that was admitted.** If its path leads elsewhere when the session starts, the launch is refused. If it does at the end, the attempt fails (`output_invalid`), and nothing is read or renamed there. Inputs, outputs and programs are opened without following any link, so one that is put there after the check leads nowhere.
11. **For every session, tenants or not:**
    - It cannot move a directory that holds something protected. The policy names paths. On macOS, before this, a session could move its repository into its temporary directory, change `.git/hooks` there and move it back ([[I5 Config Outside Writable Mounts]]), or rename a directory of its repository that `deny_read` names and read what is in it ([[I1 No Secrets in the Sandbox]]). On Linux it could rename the directory above, and the next session's mask would cover the old name only.
    - On macOS, what `deny_read` names inside a writable directory cannot be written, renamed or removed either, and a session cannot move or replace its own workspace. Another session's scratch directory can no longer be read. Writing to it was already denied.

The audit row `session.start` names the tenant.

## NeuralSurgeon

Its MCP server keeps a runs directory ([[ADR-059 Writable MCP Server Directories and the NeuralSurgeon Integration]]). With tenants, each one gets its own server entry with a runs directory inside its own root, and lists that entry only. The contract's README has the example. Nothing was changed in NeuralSurgeon, and its own tests were not run against this.

## Alternatives

| Alternative | Why not |
|---|---|
| A tenant field on the request | The one who sends it would choose whose rights it has. |
| One user id per tenant | Stronger, but needs a privileged helper on every host. It can come later under the same configuration. |
| One `brokerd` per tenant | Each would need its own user, or they could read each other's directories all the same. |
| Require the microVM tier | It runs on Linux with KVM only. An owner can require it with `min_isolation`. |

## Limits

- **Not a boundary for hostile code.** All tenants run as one user on one kernel. A kernel fault reaches everybody. Hostile tenants need `min_isolation = "microvm"`, and that tier has had no external review.
- **Signals.** On macOS two sessions can still signal each other with Darwin notifications and POSIX semaphores ([[ADR-084 What the Default Denial Does Not Cover on macOS]]). Timing and load show that others are there.
- **What is outside the roots is shared**: the home directory apart from its secrets, installed programs, caches. A tenant's data must be in its root.
- **Names above a root** can be seen. Do not put a customer's name there.
- **The scheduler is trusted** to give each request the right `workspace_id`. The broker holds it to the rights of that id. It does not know who sent it.
- **Upstream.** Two tenants that may use one credential meet at that service.
- **Apple's tools on macOS** (`git`, `clang`, `swiftc`) print that they cannot write a cache in the shared temporary directory, and then work.
- **A guessed path** in a hidden directory: on macOS the error tells whether it exists.
- **A workspace inside another workload's workspace** can be replaced by that workload in the moment between the last check and the start. Keep workspaces beside each other.
- **Directories that hold something protected stay where they are**, which costs some ordinary work: a session cannot rename a directory with a nested repository or submodule in it, or `node_modules` or `.venv` when a directory in it is on `PATH`. On Linux such a directory is a mount of its own: a rename or hard link across its border fails with `EXDEV`, and most tools then copy.
- **A nested repository the launch did not find** is not pinned: one made while the session runs, or beyond the 200,000 entries that are searched.
- **`broker policy check`** does not compare tenants. A change of `[tenant]` is reviewed as text.

## Invariants affected

None is weakened. [[I1 No Secrets in the Sandbox]] and [[I5 Config Outside Writable Mounts]] are repaired (point 11). Tenants narrow only: they name entries the file already holds ([[I3 Probabilistic Components Only Narrow]]).

## Tests

- `m19_tenants::a_workload_sees_its_own_workspace_and_nothing_of_the_others`: while an attempt of one tenant runs, another tenant's attempt, a second workspace of the same tenant and a `broker run` session look for its files by reading, listing, links, hard links, clones and the volume's second path. They find their own only.
- `m19_tenants::without_tenants_the_same_ways_are_open`: the control. The same attempts on a host without tenants find them.
- `m19_tenants::a_request_outside_its_tenant_runs_nothing`: seven requests, each refused and on the record.
- `m19_tenants::a_workspace_cannot_be_replaced`, and `i5_moved::moving_a_directory_does_not_open_what_is_protected_in_it`. Both fail when the new Seatbelt rules are taken out, the second one for each kind of rule.
- `m19_tenants::a_tenants_server_sees_its_own_files_only`.
- `exec::reading::a_path_that_became_a_link_is_not_followed`, `session::replaced_tests` (the launch is refused).
- `policy::tenants`, `brokerd::tenants`, `fs_compile::hidden`, and the rule generators of Seatbelt, bubblewrap and gVisor. Overlap of two patterns is checked against every short id.

## Relationships

- extends:: [[ADR-050 Execution Contract for Schedulers]]
- extends:: [[ADR-059 Writable MCP Server Directories and the NeuralSurgeon Integration]]

## Build log

- 2026-12-25: measured, decided and built. An AI review of the first version found four serious holes on macOS (the moved workspace, the moved hooks, running another tenant's program, a tenant's server offered to `broker run`) and several smaller ones. They were repaired the same day, each with a test.
- 2026-12-25: a second AI review, of the repairs, found that a file `deny_read` names inside the repository could still be read after one rename on macOS, that Linux had the same fault across two sessions, that a checked file was opened again by its path, that one link left by a workload could stop every tenant, and two tests that would have failed on Linux. Repaired. The Linux part was read and type-checked, not run on this machine.
- 2026-12-25: merged with [PR 29](https://github.com/Marioiubas/sandbox/pull/29) as `adea5f8`, on the owner's word and with CI green at `1a846e6`.
