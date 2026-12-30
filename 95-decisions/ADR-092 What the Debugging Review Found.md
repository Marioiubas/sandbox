---
title: "ADR-092 What the Debugging Review Found"
aliases: ["ADR-092", "debugging review", "session_over"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, invariant/i5, invariant/i7, invariant/i9]
status: built
confidence: medium
created: 2026-12-27
updated: 2026-12-30
summary: "Four AI reviewers looked for faults in the whole code; every finding was checked against the code before anything changed. About twenty were real. The main ones: a session could keep a repository it made from being renamed aside; a connection could be granted something after its session was over; an upload went on although the session might no longer write; an approval of a GitHub write did not say which pull request; publishing a package never asked for approval; a pinned MCP server could change its tools without telling. All are repaired, each with a test. The first version of these repairs had faults of its own, which a second review found. The limits that stay are named."
related: ["[[ADR-091 Modules Keep to Their Layers]]", "[[ADR-037 Step-Up Approvals as Built]]", "[[ADR-057 Delegated Capabilities and Bound Approvals]]", "[[ADR-046 Git Redirection and Shared Agent State Are Not Writable]]", "[[ADR-030 MCP Guard as Built]]", "[[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]]", "[[ADR-018 seccomp Filter Shape for M0]]", "[[ADR-034 Device Login as Built]]", "[[ADR-080 What Is Left of an Attempt That Is Over]]", "[[I5 Config Outside Writable Mounts]]", "[[I7 Reject Foreign Credentials]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[Open Questions and Unverified Claims]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/launcher/src/fs_compile/nested.rs", "code/crates/brokerd/src/workspace.rs", "code/crates/brokerd/src/session/clients.rs", "code/crates/brokerd/src/l7_pipeline/forward.rs", "code/crates/brokerd/src/l7_pipeline/approval.rs", "code/tests/conformance/tests/m24_repairs.rs"]
---

# ADR-092 What the Debugging Review Found

> Every one of these was in code that had tests. The tests asked what the author had thought of.

## Status

Built (PR 40, merged 2026-12-27 as `9f9b32b`). AI agents wrote and reviewed it. No person has.

## Context

The owner asked for a round of debugging after Phase 23. Four AI agents read the code without changing it: credentials, audit and command line; the life of a session; isolation; network and policy. Each claim was then read against the code by the agent that wrote the repairs. Two claims were wrong and are not here (a second spelling of `.git` on macOS, which Seatbelt refuses too, and the lifetime of static credentials).

## Decision

### What a session leaves behind (I5)

On Linux a session can make a repository below its root, and teardown renames it aside so that the user's next git command does not run its hooks ([[ADR-046 Git Redirection and Shared Agent State Are Not Writable]]).

- **It could be kept from that** in four ways: by taking the new name first, by making the directory read-only or unreadable, or by filling the tree past 200,000 entries. Now another name is taken, the directory is opened for the moment and closed again, and up to 5 million entries, 256 levels and 60 s are spent on it.
- **What is left anyway is said:** `unquarantined_git` on the `session.stop` row and a line on stderr.
- **It was skipped** when the start failed after the agent had run, and when the daemon died. What was there at launch is now kept in the session's directory, and the next daemon finishes the work.
- **It could hit the user's own repository.** On macOS, where the sandbox refuses every nested `.git`, a new one can only be the user's, so nothing is renamed there any more. Where the look before the launch had not got to, only what is younger than the session is renamed. After a daemon died, what is more than a minute younger than its last sign of life is the user's and stays; the daemon leaves one every 5 s.
- **It never leaves the tree.** Another session may be writing the same workspace. Each step is taken from an open directory and follows no link, so a directory swapped for a link to `~/.ssh` changes nothing there.

### Requests of a session (I7, I9)

- **A session has 256 connections at once** and the next one waits. Before, one session could use up the daemon's descriptors, and with them every other session's. The daemon raises its own soft limit too.
- **Nothing is granted once a session is over** (`session_over`). A request that waited for a credential could still be sent. Connections, those to servers too, are over before `session.stop` is written, and the bytes that went through one that was cut off are on record. MCP calls keep their 20 s after a normal end ([[ADR-080 What Is Left of an Attempt That Is Over]]).
- **A streamed body is decided on again when the labels change.** A request was allowed on its head. If the agent then read something untrusted and something sensitive, it could still send the body. Now the rest is cut off, with a row.
- **What pack deltas expand to is limited** like the pack itself, and each delta is resolved once. A small push could take the daemon's memory.
- **`;` separates query parameters too,** when foreign credentials are looked for and when they are stripped.

### Approvals

- **An approval names the whole request.** For a GitHub write the key was the verb and the repository, so an approved merge of pull request 1 also let through a merge of pull request 2. For a plain write the query was not in the key and not shown. Now the method, the path, the query and the digest of the body are in it, also when the request is held late, once the broker has asked how visible the repository is. This corrects [[ADR-057 Delegated Capabilities and Bound Approvals]], which said other actions carry their content already.
- **A write to a package registry is a publish.** The rule `publish-needs-approval` was there from the start and no request ever had that action. A registry grant that names a write method now leads to an approval. Without one, writes are refused as before.

### MCP servers

- **A call is sent with only what was decided on:** name, arguments and progress token. Other fields of the frame went to the server unseen and unrecorded.
- **A server that says its tools changed has 20 s to say to what.** If it does not answer, or answers with a frame too large to read, its pin is revoked. Before, the old pin stayed. No call is read meanwhile.
- **`broker mcp approve` shows the directories the server may write to** when it asks, not only when they change.

### Isolation

- **Only IP and netlink sockets can be made on Linux.** The filter listed what is forbidden, and `AF_VSOCK`, which no network namespace confines, was not on it. A raw Unix socket pair is refused like a datagram one.
- **A linked `~/.aws` protects where it leads.** The rules act on resolved paths, and the lists of secret and start files were not resolved.

### On record

- **`broker receipt verify` compares everything the row has:** also signal, usage, workspace copy, start and end, and the digest of the effective policy. Those could be changed in a receipt that still verified.
- **Two sessions that start at once refresh the login once.** The second used a token that the first had already used up, and the user was signed out. A session no longer starts under a login that was signed out meanwhile.
- **The hash of the agent's binary** is taken again when the file was replaced by one of the same size and date.
- **Learning** no longer turns a path with a literal `*` into a pattern, and a path no pattern can say no longer stops the whole report.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Buffer every request body before deciding | Large uploads would need the memory, and the labels can change after that too. |
| Refuse a merge approval for the session | The owner of the machine may want it. Now it covers the same request only. |
| Delete a repository the session made | It may hold work. Renaming it is enough. |
| Take the change date of a `.git` instead of its birth date | Every git command changes it, so the user's own would be renamed. |
| Leave the boundary of a multipart body out of its digest | A body could then be built that has the same digest and means something else. |
| Say nothing about a frame that is too large | The agent would wait for an answer that never comes. |

## Consequences

- **Approval keys are longer** and approvals given for a session cover less. An agent that comments five times asks five times.
- **A package over 64 KiB, or a binary one, is approved without being shown.** The review says so and gives its size and digest.
- **`npm audit` and the like** send a write to the registry. With a grant for `POST` they now ask as well.
- **Hours of fuzzing:** every target that reaches `audit`, `policy`, `l7`, `creds`, `learn`, `launcher` or `brokerd` restarts; 23 of them had hours that counted. Of the 78 h that counted, 32 are left. No candidate is chosen yet ([[ADR-090 One Commit for a Release Candidate]]).

## Limits

- **A directory in `[filesystem] write` has no protection for repositories in it,** on either system: the agent can change the hooks of one that is there, and make a new one. Protecting them would break `~/.cargo/git` and plugin folders. The owner decided on 2026-12-27 to leave it so.
- **On Linux a repository the user makes below the root while a session runs** is renamed like the session's own. The message says how to put it back.
- **An upload that looks different on each try cannot be approved.** Some clients choose a new multipart boundary each time (`twine` and `curl -F` do, by what is known of them; not tried here). Every try then asks again.
- **An old directory turned into a repository** stays where the look before the launch had not got to, or where the file system keeps no birth dates. It is reported.
- **A tree deeper than 256 levels or larger than the limits** is not looked at to its end. That is reported too.
- **A frame from an MCP server that is too large to read** is taken for the answer if one call waits. Were it something else, the real answer is dropped.
- **Part of a cut-off body has been sent.** What the server does with it is its own business.
- **After a daemon died,** the renaming is on stderr of the next one and not on the audit record.
- **The check after a credential was minted has no test of its own.** The same check at the start of a connection has one.

## Invariants affected

- [[I5 Config Outside Writable Mounts]]: stronger, by the first section.
- [[I7 Reject Foreign Credentials]]: stronger, by `;`.
- [[I9 Hash-Chained Audit Outside the Sandbox]]: stronger; connections end before the row that says the session did.
- None is weakened.

## Relationships

- corrects:: [[ADR-057 Delegated Capabilities and Bound Approvals]]
- extends:: [[ADR-037 Step-Up Approvals as Built]]
- extends:: [[ADR-046 Git Redirection and Shared Agent State Are Not Writable]]
- extends:: [[ADR-030 MCP Guard as Built]]

## Build log

- 2026-12-27: created. End to end in `code/tests/conformance/tests/m24_repairs.rs`; units beside the code: `nested_tests.rs`, `frame_tests.rs`, `session/clients.rs`, `pack/tests.rs`, `github_tests.rs`, `foreign.rs`.
- 2026-12-27: an AI agent that had not written it reviewed the whole change and found 14 things. All were checked against the code. Repaired:
  - **An approval could still cover other writes.** If the request was held only after the broker had asked for the repository's visibility, its approval named the verb and the repository and nothing else. Now an approval that does not name its content is never offered.
  - **The renaming could change permissions outside the workspace,** through a link put in a directory's place by a second session; and after a crash it took repositories that the user had made since.
  - **It could take the daemon's memory,** and at the next start again. It now keeps one descriptor for each level and nothing else, and is tried once.
  - **A path that is not UTF-8** would have kept every later session in that workspace from starting.
  - **Two changes in a row** cost an honest MCP server its approval.
  - A binary package could not be approved once both labels were set; bytes of a cut-off connection were not on record; a row could be written after `session.stop`; signing in during a refresh gave a session no identity.
  - Two claims in the notes went further than the code. Two are limits now: multipart uploads, and frames that are too large.
- 2026-12-27: checked on macOS 26.5.2: 881 tests in 82 test binaries, 0 failed, 2 ignored, and one test added after that run, with its file run again; the library tests with the microVM feature; three clippy builds and fmt clean. 26 repairs taken back one at a time in a copy: each time the test for it failed. One new test had passed without its repair and was replaced. The Linux code was linted here and runs in CI: the socket rules can only be tried there.
- 2026-12-27: merged as PR 40 (`9f9b32b`).
- 2026-12-30: **corrected.** "A new one can only be the user's" on macOS was wrong: a session can move one in, and the user's git then ran its program. Renaming is back on macOS ([[ADR-093 What the Second Debugging Round Found]]).
