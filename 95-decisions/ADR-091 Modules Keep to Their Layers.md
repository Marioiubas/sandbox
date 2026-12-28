---
title: "ADR-091 Modules Keep to Their Layers"
aliases: ["ADR-091", "module layers", "layers.toml"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/build]
status: built
confidence: medium
created: 2026-12-27
updated: 2026-12-27
summary: "Which crate and which module of brokerd may use which is written in one file and checked in CI. The crates had no circle and still have none. In brokerd 18 of the modules used each other in one circle, so none could be read or tested alone. Three small moves cut it to 12, and those 12 are listed. CI fails when the list and the code differ, so a longer one shows in the change that makes it. The notes said the crates meet at four traits; two of these do not exist, and the notes now name the five that do."
related: ["[[Core Trait Contracts]]", "[[Repository Layout]]", "[[Architecture Overview]]", "[[Request and Session Lifecycle]]", "[[ADR-092 What the Debugging Review Found]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/eval/architecture/layers.toml", "code/eval/architecture/layers.py", "code/eval/architecture/test_layers.py", ".github/workflows/ci.yml"]
---

# ADR-091 Modules Keep to Their Layers

> A structure that nobody checks is a picture of how it once was.

## Status

Built (PR 40, merged 2026-12-27 as `9f9b32b`). AI agents wrote and reviewed it. No person has.

## Context

[[Repository Layout]] and [[Core Trait Contracts]] were written before there was code. Eleven weeks of building later, three things were no longer as the notes said.

1. **The crates were in order,** but nothing would have said so if they were not.
2. **Inside `brokerd` 18 modules used each other in one circle.** The causes were small. The clock and the type of a refusal stood in `exec`, so whatever needed the time needed the whole of `broker exec`. The handlers of two operator calls stood in the modules that keep revocations and capabilities, so the lowest layer knew the daemon.
3. **Two of the four traits were never built.** `ProtocolAdapter` and `CredentialIssuer` became plain functions and types. The notes did say so, in a build log at the end.

## Decision

- **`eval/architecture/layers.toml` says who may use whom.** Every crate has its list. Every module of `brokerd` stands in one of four layers and may use its own and those below:

| Layer | What it holds |
|---|---|
| base | no knowledge of sessions: clock, refusal, host policy, files, profiles, wire types |
| rules | says whether something may run; never starts, ends or knows a running session |
| run | running sessions: launch, traffic, end |
| serve | the control socket and the process |

- **`layers.py --check` compares that with the code, in CI.** It fails for a use that is not allowed, for a crate or module without a place, for an entry nobody needs any more and for a circle that is not written down.
- **Moved, with no change in behaviour:** the clock (`clock.rs`), `Refusal` (`refusal.rs`), reading the host's policy file (`host_policy.rs`), and the operator calls for revocations and capabilities (`server/operator.rs`).
- **The circle that is left has 12 modules,** all in "run". They hold each other through `session::Daemon` and `pipeline::PipelineCtx`. It is listed. The check compares the list with the code; whether it may grow is for who reviews the change.
- **The traits that exist are the contract:** `SandboxBackend`, `Recorder`, `PolicyResolver`, `SecretReader` and `Transport` ([[Core Trait Contracts]]).

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Break up `Daemon` and `PipelineCtx` now | It touches every path that ends a session on time, in the weeks before a candidate is chosen. The gain is easier reading, not safety. |
| A crate for each layer | The compiler would check it. It would also change the fingerprint of every fuzz target of `brokerd`, and the circle has to go first. |
| Build the two missing traits | Each would have one implementation. |
| A checker that asks the compiler | It needs a nightly toolchain or a new dependency. The text is enough for plain `use` lines and paths. |

## Consequences

- **A new module needs a place** before CI passes.
- **The check found its first fault on the day it was written:** the cleanup after a dead daemon used a module of a running session. That was in the change of [[ADR-092 What the Debugging Review Found]], and the module moved down.
- **Hours of fuzzing:** `fetch_url`, `jsonrpc` and `kernel_report` restart, as with every change in `brokerd`.

## Limits

- **It reads text.** A path made by a macro is not seen; the workspace has none today. Tests are left out on purpose.
- **It says nothing about what a module does,** only whom it uses.
- **Locks are not checked.** One reviewer followed the order in which they are taken by hand and found no circle: the revocation gate first, then the files of fences, capabilities and revocations, then the daemon's own tables, each held for a short time.

## Invariants affected

None. No behaviour changed.

## Relationships

- changes:: [[Repository Layout]]
- changes:: [[Core Trait Contracts]]
- extends:: [[ADR-092 What the Debugging Review Found]]

## Build log

- 2026-12-27: created. `layers.py` with 7 tests of its own, a CI step, four moves in `code/crates/brokerd/src`.
- 2026-12-27: merged as PR 40 (`9f9b32b`).
