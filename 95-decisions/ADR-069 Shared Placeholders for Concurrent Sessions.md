---
title: "ADR-069 Shared Placeholders for Concurrent Sessions"
aliases: ["ADR-069", "shared placeholders", "placeholder reference counting"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/filesystem, topic/linux, milestone/m4]
status: built
confidence: high
created: 2026-12-21
updated: 2026-12-21
summary: "On Linux, a missing protected name in the workspace (.mcp.json, .envrc, .git, ...) is covered by an empty read-only placeholder. Placeholders are now reference-counted across the daemon's sessions and removed only by the last session holding them. Before, a session's teardown removed placeholders another session in the same workspace relied on: a session launching at that moment failed, one still running could lose the read-only mount over the name and create it, and a second session bound the first session's .git placeholder writable."
related: ["[[ADR-046 Git Redirection and Shared Agent State Are Not Writable]]", "[[ADR-068 Attempt Fencing for Scheduled Workloads]]", "[[I5 Config Outside Writable Mounts]]", "[[Filesystem Control and Rollback]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/launcher/src/placeholders.rs", "code/crates/launcher/src/fs_compile.rs", "code/crates/launcher/src/backends/linux/inner.rs", "code/crates/brokerd/src/session/running.rs", "code/crates/brokerd/src/leftovers.rs", "code/tests/conformance/tests/m13_fencing.rs"]
---

# ADR-069 Shared Placeholders for Concurrent Sessions

> On Linux, the sessions in one workspace share the placeholders for missing protected names, and only the last one to end removes them.

## Status

Built (2026-12-21; merged in PR 16, `f489c66`). The crash sweep followed on branch `phase13c-placeholder-sweep`.

## Context

Linux path rules bind only paths that exist. So for each protected name missing from the workspace (`.mcp.json`, `.envrc`, `.claude`, `.git` in a directory that is not a repository, ...), the launcher creates an empty placeholder before launch and binds it read-only ([[ADR-046 Git Redirection and Shared Agent State Are Not Writable]]). Each session removed its own placeholders at teardown.

Two sessions in one workspace broke this. CI found it while building [[ADR-068 Attempt Fencing for Scheduled Workloads]]:
- **A launch failed.** The second session saw the first session's placeholders as existing paths and bound them. When the first session tore down and removed them, a second session that was launching at that moment failed (`launch_refused`, "sandbox did not report readiness").
- **A running session could lose the protection.** Removing a directory detaches the mounts on it in other mount namespaces. A session still running could then create the protected name, for example a `.mcp.json` that the user's next agent loads. This breaks [[I5 Config Outside Writable Mounts]]. It is inferred from kernel behaviour; it was not observed on CI.
- **A `.git` placeholder was writable.** The second session treated the first session's empty `.git` placeholder as a real repository and bound it with writable contents, as it does for a real `.git`. It could fill it with config and hooks that the user's git would then run in that directory.

## Decision

- **Reference-counted placeholders.** `launcher::placeholders` keeps, for this process (the daemon, which launches every session), a count of the sessions holding each placeholder:
  - `acquire` creates the placeholder if no session holds it, or takes another reference if one does;
  - `release` drops a reference, and the last one removes the placeholder;
  - removal happens under the lock, so no session can take a reference to a placeholder while it is being removed.
- **Held placeholders count as missing.** `fs_compile` lists a placeholder another live session holds as missing, as if it did not exist. Every session therefore takes its own reference and binds it read-only, `.git` included.
- **Every exit path releases.** Teardown releases the session's references. So do the launch's error paths, including the early returns that used to leave placeholders behind. File placeholders (`.git/commondir`, `.git/config.worktree`) are now removed on those paths too; before, those paths removed only directories.

## Honest limits

- **Per daemon.** The count lives in the daemon's memory. It is also journaled in the state directory (`placeholders.json`, outside every mount). A daemon that starts after a crash first stops the sessions the crashed one left (ADR-063), then removes the placeholders the journal lists. It removes only paths that name a protected entry and are still exactly a placeholder: an empty directory, or a git file holding exactly the placeholder content. Anything a user has put there since is left alone. Writing the journal is best effort: if a write fails, the placeholder still protects, but a crash then leaves it behind as before.
- **Different users.** Sessions of different users in one directory are not coordinated. Each user has their own daemon. A shared workspace written by two users is outside the model.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Per-session placeholder names | The protected name itself must be covered. A placeholder elsewhere protects nothing. |
| Never remove placeholders | It leaves empty `.mcp.json/` or `.git/` directories in the user's repository after every session. An empty `.git` also changes what git thinks the repository is. |
| Serialize sessions per workspace | It removes concurrency users rely on (two agents in one repository), only to work around a bookkeeping bug. |

## Consequences

- Concurrent sessions in one workspace launch and end in any order on Linux.
- A placeholder exists as long as any session of the daemon needs it, and no longer.
- A crash no longer leaves empty `.mcp.json/` or `.git/` directories behind once the next daemon starts.
- macOS is unchanged: Seatbelt denies creating a missing path without a placeholder.

## Invariants affected

[[I5 Config Outside Writable Mounts]] is strengthened. A session can no longer lose the read-only cover over a missing protected name, or receive a writable `.git` placeholder, because of another session. No invariant is weakened.

## Tests

- `launcher::placeholders::tests::the_last_session_removes_a_shared_placeholder`: the reference counting, for directory and file placeholders. It checks that a path no session holds is never removed and never acquired.
- `m13_fencing::concurrent_sessions_in_one_workspace_share_placeholders` (Linux):
  - two unfenced sessions run in one workspace, and the first ends;
  - the placeholder stays;
  - a third session launches meanwhile;
  - the second session's attempt to replace `.mcp.json` from inside is denied;
  - the last session to end removes the placeholder.
- `launcher::placeholders::tests::a_crashed_daemons_placeholders_are_swept`. It checks that only journaled paths that name a protected entry and are still exactly a placeholder are removed, and that a missing or corrupt journal removes nothing.
- `m8_lifecycle::chronos_daemon_crash_restart_next_attempt` and `chronos_daemon_and_cli_crash_then_next_attempt` (Linux): once the next attempt ends after the restart, no placeholder is left in the workspace.

## Relationships

- Refines [[ADR-046 Git Redirection and Shared Agent State Are Not Writable]] (placeholders).
- Found while building [[ADR-068 Attempt Fencing for Scheduled Workloads]], whose wait for the older attempt's teardown avoided the bug only for fenced workloads.

## Build log

- 2026-12-21: built on branch `phase13b-placeholders`, stacked on PR 15. The launcher's lib tests pass on macOS, and the launcher passes clippy for `x86_64-unknown-linux-gnu`. The Linux conformance test runs on CI.
- 2026-12-21: merged (PR 16, `f489c66`) after CI passed on Ubuntu 22.04/24.04 and macOS 15/26. `concurrent_sessions_in_one_workspace_share_placeholders` ran and passed on Ubuntu 24.04. Status `built`.
- 2026-12-21: the crash limit was closed. Held placeholders are journaled in `state/placeholders.json`. `leftovers::sweep_all` removes a crashed daemon's placeholders after it stops that daemon's sessions; then the new daemon starts journaling.
