---
title: "ADR-093 What the Second Debugging Round Found"
aliases: ["ADR-093", "second debugging round", "policy_layers"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, invariant/i3, invariant/i5, invariant/i6, invariant/i7, invariant/i9]
status: proposal
confidence: medium
created: 2026-12-30
updated: 2026-12-30
summary: "Three AI reviewers read the code again before a release candidate is chosen, and CI's unsteady tests were traced to their causes. Seventeen findings were real, and a fourth reviewer of the repairs found fourteen more, two of them ways around the most important one. The worst was the first round's own doing: on macOS a session could move a repository into the project, and the user's next git command ran its program outside the sandbox. Others: a push could ask for push options without the broker seeing it; one session's requests could take the memory of the daemon; headers and query parameters had spellings that a check did not know; an approval did not cover the headers; what an MCP server asks for could never be approved; `broker policy check` could miss a removed restriction. All are repaired, each with a test. The limits that stay are named."
related: ["[[ADR-092 What the Debugging Review Found]]", "[[ADR-046 Git Redirection and Shared Agent State Are Not Writable]]", "[[ADR-048 No Repositories in the Shared Temp Dir]]", "[[ADR-057 Delegated Capabilities and Bound Approvals]]", "[[ADR-037 Step-Up Approvals as Built]]", "[[ADR-024 Formal Gates as Built]]", "[[ADR-021 L7 Path Choices for M1]]", "[[ADR-031 CI Identity as Built]]", "[[ADR-073 Fuzzing Hours Attributed to the Code They Exercised]]", "[[ADR-088 In Force from the Row On]]", "[[I3 Probabilistic Components Only Narrow]]", "[[I5 Config Outside Writable Mounts]]", "[[I6 Single Canonicaliser]]", "[[I7 Reject Foreign Credentials]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[Open Questions and Unverified Claims]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/brokerd/src/workspace.rs", "code/crates/launcher/src/fs_compile/nested.rs", "code/crates/netguard/src/names.rs", "code/crates/brokerd/src/l7_pipeline/held.rs", "code/crates/brokerd/src/l7_pipeline/approval.rs", "code/crates/l7/src/git/receive_pack.rs", "code/integrations/github-action/clean.sh", "code/tests/conformance/tests/m25_repairs.rs"]
---

# ADR-093 What the Second Debugging Round Found

> A repair is new code. This round's worst finding was in the last round's repair.

## Status

Built, not merged yet. AI agents wrote and reviewed it. No person has reviewed it.

## Context

The owner asked for another round of debugging before a candidate is frozen ([[ADR-090 One Commit for a Release Candidate]]). Three AI agents read the code without changing it: leases and the life of a session; the path of a request; the sandbox, the command line and the scripts. When the repairs were written, a fourth that had written none of them read those. Each claim was read against the code by the agent that wrote the repairs, and the worst one was tried with the product.

## Decision

### The user's git could run what a session planted (macOS, I5)

[[ADR-092 What the Debugging Review Found]] ended the renaming of new repositories on macOS, because "the sandbox refuses every nested `.git`". It refuses to make one. It does not see one that comes inside a directory that is moved or cloned: Seatbelt checks the two paths of a rename and not what the directory holds. A session could make a repository in its temp directory, where it may, and move it into the project. Tried with the product: the user's `git status` in the project then ran a program that the session had chosen, outside the sandbox.

- **A new repository is renamed aside on macOS as on Linux.** Nothing is deleted. The message says how to put it back.
- **`.GIT` is one too,** where the file system does not tell the two apart.
- **A lock does not keep it in place.** The owner of a directory can make it immutable, or give it an access list that forbids to rename or even to list what is in it. A session is that owner. The daemon takes both off, renames, and puts them back.
- **A repository need have no `.git`** (macOS and Linux, since M0). git takes a directory with `HEAD`, `objects` and `refs` for one, or with `HEAD` and `commondir`. A session could write one anywhere in the project; the user's git ran its program as soon as they were in that directory. Its `HEAD` is now renamed aside. One that was there before the session keeps its `config` and `hooks` from being written.
- **A date does not make it the user's.** After a crash, what is younger than the session stays. On macOS a session can set the date of birth, so the date of the last change, which only the kernel sets, has to agree.
- **The user is told** by `broker run`, not only the daemon's log, with the names made harmless for a terminal.

### Requests of a session (I6, I7)

- **Push options could be asked for unseen.** git reads the capabilities of a push as far as the next NUL. `push-options` with a NUL and more behind it was one unknown word to the broker and push options to git. Now a control character in them refuses the push.
- **A push that names no repository is refused.** On a host with a grant for git and one for plain HTTP, `POST /group/sub/repo.git/git-receive-pack` was taken for some POST, and nothing asked which branch it updates.
- **What one session's requests hold in memory has a limit,** 512 MiB together, a body with the credential put in included. Each body had one, but nothing counted them together, and 256 connections with 256 MiB each are more than any computer has. A request over it is refused. It does not wait: two could wait for each other.
- **Names are read in one place** (`netguard::names`). `x_http_method_override`, `.method` for `_method` `api_key%00%zz` and `[api_key]` for `api_key` are what some servers take for the name behind them. Two checks each knew some of the spellings.

### Approvals

- **An approval covers the headers too,** and shows them. A header can say for which account a write is done. Left out are those that carry a credential, a short list that only describes the client or the attempt, and for S3 the time of the client's signature, which the broker replaces.
- **What a pinned MCP server's own session asks for can be approved.** The request was listed, and `broker approve` always answered that the policy had changed.

### Policy

- **`broker policy check --baseline` reads the old policy with its own settings.** It took the new policy's. If the new one dropped `deny_public_sinks_after_untrusted_input`, the old one was read as if it had never had it, and the check said that nothing was widened. An issuer that was removed made the old policy unreadable.
- **Two approvals of repository policy at the same moment** are both kept. The same for MCP servers.

### On record (I9)

- **Every `session.start` says which layers applied:** `policy_layers` has the digest of the restriction overlay, of the repository's policy and of managed governance, or `none`. A restriction that was never delivered can now be seen in the log.
- **What the broker killed did not fail by itself.** An attempt that ran while `brokerd` stopped is `error`/`broker_unavailable`, no longer `failed`. One whose caller was gone is `cancelled`.
- **A stopped process has not ended** (macOS). `waitid` returns there for a stopped process too, though it is asked for exited ones only. `brokerd` took a session whose first process paused for one that had ended, and killed it. What the broker stops and then kills was recorded as killed by signal 17 instead of 9, so the rule above did not hold on macOS. It now waits for the end itself.
- **A login with a claim like `0.5` can start sessions.** No row holds such a number, so it is kept as text.
- **`broker events --after 0 --expect HASH`** compares the hash. It was passed over.
- **`broker logout`** no longer says "not signed in" when the daemon gave an error.

### Where it runs

- **A project may be in a directory with a space, a `+` or an `é` in its path.** On macOS the launch was refused.
- **A linked `~/.aws` or `~/.config` no longer stops the launch on Linux.** bubblewrap cannot mount on a link; what it leads to is masked. Only for what is to be hidden: a protected name in the project that is such a link still stops it.
- **The GitHub action failed on every checkout without a stored token,** and left the token of submodules and nested checkouts, and of newer `actions/checkout` versions, and an SSH key, where the agent can read it. It now looks at every git configuration in the workspace, removes the key an SSH checkout leaves, and starts no agent if a token is left, also one written into an address.

### Evidence

- **A crash in a fuzzing slice that was set aside is a finding,** until somebody writes into its record why the code is not at fault. It was not counted, and nothing said so. Looked through: there is one such slice, the time-out of 2026-12-22 when the Mac had no memory left, which was explained then. An explanation counts only for a slice whose hours do not.
- **Files that are compiled into the code count for the hours,** such as the default policies, the built-in profiles and what a fuzz target itself includes.

### Unsteady tests in CI

- **The lease test** started an attempt a random part of a second before a lease ended. It now starts at a fixed one.
- **The test against the real GitHub MCP server** ran on machines that reach GitHub through a forwarder on their own loopback address, which the broker refuses. The job now allows that address for that host, on those machines only.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| On macOS, forbid moving directories into the project | Editors, package managers and git itself do it all the time. |
| Look into the temp directory before each move | There is nothing to hook in; Seatbelt has no such rule. |
| Let requests wait for memory | Two that each hold half would wait for ever. |
| Bind every header to an approval | The client's request number changes on each try, so nothing could be approved. |
| Leave nested groups (`group/sub/repo`) to the HTTP grant | It would let a push through that no rule for branches has seen. |

## Consequences

- **A bare repository made in the project during a session loses its `HEAD` to another name,** also if a tool made it: a `CARGO_HOME` or a Go module cache inside the project has such ones. The tool makes it again.
- **A repository that the user makes below the project while a session runs is renamed on macOS too,** as on Linux since [[ADR-046 Git Redirection and Shared Agent State Are Not Writable]].
- **Repositories in nested groups cannot be fetched or pushed** through a host that has a git grant, even if an HTTP grant covers the path. That fits what the git adapter has always known: `owner/name`.
- **Approval keys have one more part.** Those given before are gone with their sessions.
- **Callers of `broker exec` that knew `failed` with signal 9** for a stopped broker now get `error`. The table in the contract's README said "could not run or finish it" before as well.
- **Hours of fuzzing** restart for every target that reaches a changed crate. No candidate is chosen, so no long run is lost.

## Limits

- **While the session runs** the planted repository is live. An editor that runs git in the project by itself could still run its program before the session ends. It is the same on Linux.
- **Other tools than git** may run what a directory says, `hg` and `make` among them. The user who runs them there runs what the session wrote.
- **Where the walk before the session did not get** (more than 200,000 entries, or a directory it could not read), what looks older than the session is left and named, not renamed: it may be the user's. On macOS a session can make its own look old.
- **Shared temp directories have the same hole** ([[ADR-048 No Repositories in the Shared Temp Dir]]): a repository can be moved into the user's temp directory on macOS. Nothing is renamed there.
- **Extra writable directories** stay without protection, by the owner's decision ([[ADR-092 What the Debugging Review Found]]).
- **The memory limit is for a session, not for the daemon.** Many sessions at once can still take much.
- **Names are read as PHP, Rack, WSGI and CGI read them.** A server with other rules may know other spellings.
- **A multipart upload** still asks again on each try: its boundary is in a header and in the body.
- **The Linux repair for links, the action and the job for the real MCP server** ran only as far as their own tests go: this was written on a Mac. The last one runs on `main` only.

## Invariants affected

- [[I5 Config Outside Writable Mounts]]: stronger; what ADR-092 had weakened on macOS is back.
- [[I6 Single Canonicaliser]], [[I7 Reject Foreign Credentials]]: stronger, by one reader of names.
- [[I3 Probabilistic Components Only Narrow]]: stronger; the check that proves a narrowing compares what is compared.
- [[I9 Hash-Chained Audit Outside the Sandbox]]: stronger; the layers are on record.
- None is weakened.

## Relationships

- corrects:: [[ADR-092 What the Debugging Review Found]]
- extends:: [[ADR-046 Git Redirection and Shared Agent State Are Not Writable]]
- extends:: [[ADR-057 Delegated Capabilities and Bound Approvals]]
- extends:: [[ADR-073 Fuzzing Hours Attributed to the Code They Exercised]]

## Build log

- 2026-12-30: CI on GitHub failed at the first commit of this (`43181dc`), on all four systems. The Linux jobs said `cancelled` where an older test expected `failed`. That was right by this ADR, and showed that macOS said otherwise: the stopped process above. Two new tests were at fault themselves: one used a `perl` without system calls, the other a credential that does not parse, which nobody saw here because it needs `cvc5`. One job could not install Rust.
- 2026-12-30: created. End to end in `code/tests/conformance/tests/m25_repairs.rs`, `m24_repairs.rs`, `m2_gates.rs`, `m3_label_gaps_mcp.rs`, `m5_composition.rs` and `m17_ending.rs`; units beside the code; `test_clean.py`, `test_soak.py`, `test_hours.py`.
- 2026-12-30: a fourth AI agent reviewed the repairs. High: the lock and the repository without a `.git`. Medium: S3 writes that could not be approved, the uncounted copy of a body, `[api_key]`, the SSH key. The rest: dates, a closed pipe in `clean.sh` that passed for "nothing found", an include of the user's that it removed, the rule for links, a denied push without its path on record, and three in the fuzzing scripts. All repaired, each with a test but the path on record.
- 2026-12-30: the first reproduction of the planted repository was wrong. Its mark had been left by the session itself, in the temp directory. The test now looks where only the user's git can write; without the repair the program runs in all three cases, with it in none.
