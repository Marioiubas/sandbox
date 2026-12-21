---
title: "ADR-070 Crash-Safe Placeholder Recovery"
aliases: ["ADR-070", "Phase 14", "crash-safe recovery", "placeholder recovery"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/filesystem, topic/lifecycle, topic/linux, milestone/m4]
status: proposal
confidence: medium
created: 2026-12-21
updated: 2026-12-21
summary: "Roadmap Phase 14. A daemon starting after a crash removes the Linux placeholders the crashed daemon journaled only if each is still the very object created (device, inode and change time, under a parent of the same device and inode), reached without following any symlink. It also skips any placeholder a process still has a mount on, and removes nothing if mounts cannot be read. Kept entries stay journaled and are retried while the daemon runs and at the next start. The same identity check applies at normal teardown. Residual windows are listed."
related: ["[[ADR-069 Shared Placeholders for Concurrent Sessions]]", "[[ADR-063 Lifecycle Races Found by the Chronos Model]]", "[[ADR-046 Git Redirection and Shared Agent State Are Not Writable]]", "[[I5 Config Outside Writable Mounts]]", "[[Filesystem Control and Rollback]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/launcher/src/placeholders.rs", "code/crates/launcher/src/placeholders/recovery.rs", "code/crates/launcher/src/placeholders/tests.rs", "code/crates/brokerd/src/leftovers.rs", "code/crates/brokerd/src/server.rs", "code/tests/conformance/tests/m13_fencing.rs", "code/tests/conformance/tests/m8_lifecycle.rs"]
---

# ADR-070 Crash-Safe Placeholder Recovery

> Crash recovery must never destroy legitimate user data, weaken isolation, or let an old workload continue alongside its replacement.

## Status

Proposal (2026-12-21). This is Phase 14 of the roadmap. It is delivered on the branch of PR 17, which stays a draft until it has been reviewed.

## Context

PR 17's first version journaled placeholder paths. A starting daemon then removed any journaled path that was still an empty directory, or a git file with the placeholder content. A source review of that version found three problems, and the code confirmed each:
- **Path, not object.** An empty directory a user created at the same path after the crash was indistinguishable from the placeholder, and would have been removed.
- **Symlinks followed.** Removal went through the path, so if the workspace or one of its ancestors had been replaced by a symlink, it would act on a directory in another tree.
- **No check for old sandboxes.** On Linux, `sweep_session_dir` does nothing: it relies on `--die-with-parent`. Recovery therefore never checked whether a sandbox of the crashed daemon still had a mount on the placeholder. Removing it would then detach that sandbox's read-only cover, which is the hazard ADR-069 exists to prevent.

## Decision

- **Identity, recorded at creation.** Each journal entry records:
  - the path and the kind (directory or file);
  - the placeholder's device, inode and change time;
  - its parent directory's device and inode. The parent's change time is not recorded, because it moves whenever a sibling is added or removed.
- **Removal reaches the object without following symlinks.**
  - Every ancestor is opened from `/` with `O_NOFOLLOW`.
  - The parent's identity is checked, then the entry's, with `fstatat(AT_SYMLINK_NOFOLLOW)`.
  - A file's content is checked through a descriptor whose identity is checked again.
  - The name is removed relative to the opened parent with `unlinkat`. A directory is removed only if it is empty.
- **The same check at teardown.** A live session's release removes the placeholder only if it is still the object that was created.
- **Mounted placeholders are kept.** Recovery scans `/proc/*/mountinfo` once per mount namespace of this user's processes.
  - A placeholder that any of them has a mount on is kept.
  - If a process of this user cannot be inspected, nothing is removed.
  - Kept entries stay journaled. They are retried every 2 s while the daemon runs, again when it exits, and at the next start.
- **Only protected names.** Only a journaled path that names a protected entry, has no `.` or `..` components and is absolute is ever considered.
- **The journal.** It is versioned (`v: 1`) and lives in the state directory, outside every mount. It is written to a 0600 temporary file that is renamed into place, and it is removed when empty. A missing, corrupt or unknown journal removes nothing.

## Residual windows

These remain, and are stated here so that no one claims more:
1. **Same inode, same clock tick.** An object recreated at the same path, on the same reused inode, within one tick of the kernel's coarse clock, cannot be told from the placeholder. Only an empty directory or a file holding exactly `.\n` (or nothing, for `config.worktree`) could be removed this way.
2. **Check, then unlink.** A process that renames a different object into place between the identity check and `unlinkat` could have that object removed. A directory is still removed only if empty. At recovery, the crashed daemon's sessions have already been stopped.
3. **Processes the scan cannot see.** A process listed as another user's (for example one that is not dumpable) is not inspected. The first line of defence is that on Linux a sandbox dies with its daemon (`--die-with-parent`); the scan is a second line. CI checks that the scan sees a running sandbox's mount (`m13_fencing`).
4. **Unjournaled placeholders.** A crash between creating a placeholder and journaling it, or a failed journal write, leaves that placeholder behind. That is the safe direction: it is never someone else's data, and it stays read-only to later sessions.
5. **Exclusion is per host.** Old and new workloads are kept apart on one host by ADR-063's sweeps and ADR-068's fences. Cluster-wide exclusion is Phase 15's subject and is not claimed here.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Never remove placeholders after a crash | It leaves `.mcp.json/` or `.git/` stubs in users' repositories. A stub `.git` changes what git sees. |
| Mark placeholders with an extended attribute | xattrs are not available on every filesystem (tmpfs for users, some overlays). An attribute also travels with a renamed object, so it does not identify the path's current object. |
| Remove at the next start without the mount check | This was PR 17's first version. It can uncover a sandbox that is still running. |

## Invariants affected

[[I5 Config Outside Writable Mounts]] is strengthened: recovery can no longer remove the cover of a running sandbox. No invariant is weakened.

## Tests

Unit tests are in `launcher::placeholders::tests`. Each uses its own registry, and a "crash" is a registry dropped without releasing.
- `a_crashed_daemons_placeholders_are_removed`. It also checks that recovery is idempotent.
- `what_a_user_made_at_the_same_path_after_a_crash_is_kept`: a new empty directory, a new file with the placeholder content, and a placeholder the user filled.
- `teardown_leaves_an_object_that_replaced_the_placeholder`.
- `symlinks_are_never_followed`: the placeholder itself replaced by a symlink, and the workspace replaced by a symlink to its own moved tree.
- `a_symlinked_ancestor_to_another_tree_is_never_followed`.
- `a_placeholder_still_mounted_on_is_kept_and_retried`: still mounted, mounts unreadable, retried while running, removed once unmounted.
- `a_kept_entry_stays_journaled_with_the_new_daemons_placeholders`.
- `a_failed_or_damaged_journal_never_removes_anything`: a journal that cannot be written, a truncated journal and temporary file, and an unknown version.
- `a_journaled_path_that_names_no_protected_entry_is_never_removed`.
- `mountinfo_mount_points_are_decoded`.
- `the_mount_scan_sees_this_processs_mounts` (Linux): `/proc` is seen and a temporary directory is not.

End to end, on Linux:
- `m13_fencing::concurrent_sessions_in_one_workspace_share_placeholders` checks that the mount scan sees a running sandbox's mount on the placeholder, and sees none once all sessions end.
- `m8_lifecycle`'s two crash-then-next-attempt scenarios check that no placeholder is left after the next attempt ends.

### Negative controls

Each defence was broken on purpose and the tests rerun on macOS (2026-12-21):

| Defence removed | Tests that fail |
|---|---|
| Object identity check | `teardown_leaves_an_object_that_replaced_the_placeholder`, `what_a_user_made_at_the_same_path_after_a_crash_is_kept` |
| `O_NOFOLLOW` on ancestors | `symlinks_are_never_followed` (the other-tree case is also caught by the parent-identity check) |
| Mount check | `a_placeholder_still_mounted_on_is_kept_and_retried`, `a_kept_entry_stays_journaled_with_the_new_daemons_placeholders` |
| Protected-name check | `a_journaled_path_that_names_no_protected_entry_is_never_removed` |

## Relationships

- Refines [[ADR-069 Shared Placeholders for Concurrent Sessions]].
- Runs inside [[ADR-063 Lifecycle Races Found by the Chronos Model]]'s daemon-start sweep, after the sessions it stops.

## Build log

- 2026-12-21: built on `phase13c-placeholder-sweep` (PR 17, draft).
  - On macOS: `cargo test -p launcher --lib` (44 passed); clippy `-D warnings` clean for macOS and for `x86_64-unknown-linux-gnu`.
  - The Linux end-to-end tests run on CI.
