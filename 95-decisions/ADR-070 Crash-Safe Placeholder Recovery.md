---
title: "ADR-070 Crash-Safe Placeholder Recovery"
aliases: ["ADR-070", "Phase 14", "crash-safe recovery", "placeholder recovery"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/filesystem, topic/lifecycle, topic/linux, milestone/m4]
status: built
confidence: medium
created: 2026-12-21
updated: 2026-12-23
summary: "Roadmap Phase 14. A daemon starting after a crash removes the Linux placeholders the crashed daemon journaled only if each is still the very object created (device, inode and change time, under a parent of the same device and inode), reached without following any symlink. It removes nothing while any sandbox of this broker may still run (seen by its arguments), and skips any placeholder a process visibly has a mount on. Kept entries stay journaled and are retried while the daemon runs and at the next start. The same identity check applies at normal teardown. Residual windows are listed."
related: ["[[ADR-069 Shared Placeholders for Concurrent Sessions]]", "[[ADR-063 Lifecycle Races Found by the Chronos Model]]", "[[ADR-046 Git Redirection and Shared Agent State Are Not Writable]]", "[[I5 Config Outside Writable Mounts]]", "[[Filesystem Control and Rollback]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/launcher/src/placeholders.rs", "code/crates/launcher/src/placeholders/recovery.rs", "code/crates/launcher/src/placeholders/tests.rs", "code/crates/brokerd/src/leftovers.rs", "code/crates/brokerd/src/server.rs", "code/tests/conformance/tests/m13_fencing.rs", "code/tests/conformance/tests/m8_lifecycle.rs"]
---

# ADR-070 Crash-Safe Placeholder Recovery

> Crash recovery must never destroy legitimate user data, weaken isolation, or let an old workload continue alongside its replacement.

## Status

Built (2026-12-23; merged in PR 17, `f84cfe2`, at the owner's request). Proposed 2026-12-21. This is Phase 14 of the roadmap. No separate review of the reworked version is recorded on the PR.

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
- **Nothing is removed while a sandbox may still run.** Every Linux sandbox's `bwrap` (the outer process and the namespace's init) has its session's socket path, under this broker's sessions directory, in its arguments. When both are gone, the kernel has ended everything in the sandbox.
  - Recovery reads `/proc/*/cmdline` of this user's processes. If any has an argument under the sessions directory, or if one cannot be read, nothing is removed.
  - Otherwise, `/proc/*/mountinfo` is also read where readable, once per mount namespace, and a placeholder that any process has a mount on is kept. This is supplementary.
  - Kept entries stay journaled. They are retried every 2 s while the daemon runs, again when it exits, and at the next start.
  - Why arguments and not mounts: the first CI run on Ubuntu 24.04 showed that this user cannot read a running sandbox's `mountinfo`, so mounts alone cannot show that no sandbox is left (`m13_fencing`'s positive control, 2026-12-21).
- **Only protected names.** Only a journaled path that names a protected entry, has no `.` or `..` components and is absolute is ever considered.
- **The journal.** It is versioned (`v: 1`) and lives in the state directory, outside every mount. It is written to a 0600 temporary file that is renamed into place, and it is removed when empty. A missing, corrupt or unknown journal removes nothing.

## Residual windows

These remain, and are stated here so that no one claims more:
1. **Same inode, same clock tick.** An object recreated at the same path, on the same reused inode, within one tick of the kernel's coarse clock, cannot be told from the placeholder. Only an empty directory or a file holding exactly `.\n` (or nothing, for `config.worktree`) could be removed this way.
2. **Check, then unlink.** A process that renames a different object into place between the identity check and `unlinkat` could have that object removed. A directory is still removed only if empty. At recovery, the crashed daemon's sessions have already been stopped.
3. **Processes the scan cannot see.** A sandbox process listed as another user's (for example one that is not dumpable) is not inspected. The first line of defence is that on Linux a sandbox dies with its daemon (`--die-with-parent`, and since 2026-12-22 a parent-death signal from the launcher itself, because `bwrap`'s own came too late for a daemon killed during a launch: [[ADR-063 Lifecycle Races Found by the Chronos Model]]); the argument scan is the second. CI checks that the scan sees running sandboxes, and stops seeing them once they end (`m13_fencing`).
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
- `a_process_with_an_argument_under_the_sessions_directory_counts_as_a_sandbox` (Linux): a process is seen while it runs and not once it is gone.

End to end, on Linux:
- `m13_fencing::concurrent_sessions_in_one_workspace_share_placeholders` checks that running sandboxes are seen by their arguments, and are no longer seen once every session ends.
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
- 2026-12-21: the first CI run of the rework failed on Ubuntu 24.04. `m13_fencing`'s positive control found that the mount scan could not read a running sandbox's `mountinfo` (it returned `None`). Recovery failed safe (it removed nothing), but it could not have cleaned up while any process of the user was unreadable. The evidence recovery relies on is now the sandboxes' arguments (`sandboxes_alive`), and mounts are supplementary.
- 2026-12-23: merged (PR 17, `f84cfe2`) after CI passed on Ubuntu 22.04/24.04 and macOS 15/26. Status `built`. The residual windows above are unchanged.
