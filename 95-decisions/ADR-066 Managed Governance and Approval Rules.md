---
title: "ADR-066 Managed Governance and Approval Rules"
aliases: ["ADR-066", "Phase 11 governance", "enterprise governance", "broker.governance/v1", "governance/v1", "managed governance"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/policy, topic/approval, topic/identity, invariant/i2, invariant/i3, invariant/i5, invariant/i9, milestone/m4]
status: built
confidence: medium
created: 2026-12-20
updated: 2026-12-25
summary: "Roadmap Phase 11 (enterprise governance, use case 3 of the independent review). The organisation installs broker.governance/v1 through device management in a root-owned system path (/Library/Application Support/Broker or /etc/broker). It names actions that always need a human approval, actions no approval can allow (reason governance_forbidden), how approvals may be granted (TTL cap, single use only, a recorded reason), an isolation floor for broker exec, and protections broker.toml may not leave off. It compiles to Cedar forbids and floors that only narrow (I3). Governance that is untrusted or unparseable refuses every session and grants no approval. Approvals are bound to the governance digest; capabilities and the effective-policy identity name it (feature governance/v1). Trust comes from file ownership, not signatures (G-CRYPTO); the approver is still the host user; multi-party approval waits for a remote mode."
related: ["[[ADR-057 Delegated Capabilities and Bound Approvals]]", "[[ADR-058 Restrictive Policy Composition]]", "[[ADR-037 Step-Up Approvals as Built]]", "[[ADR-014 Apache-2.0 Endpoint with Commercial ee]]", "[[ADR-055 Effective-Policy Identity in the Execution Contract]]", "[[Control Plane and Policy Bundles]]", "[[Fatigue-Resistant Approval Interfaces]]", "[[I2 Fail-Closed Launch]]", "[[I3 Probabilistic Components Only Narrow]]", "[[I5 Config Outside Writable Mounts]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[Threat Model Non-Goals]]", "[[MOC Decisions]]", "[[ADR-086 Fleet Revocation and Editions of Managed Files]]"]
sources: []
superseded_by:
code: ["code/crates/policy/src/governance.rs", "code/crates/brokerd/src/governance.rs", "code/crates/brokerd/src/approvals.rs", "code/crates/broker-cli/src/cmd/governance.rs", "code/tests/conformance/tests/m11_governance.rs", "code/tests/fuzz/fuzz_targets/governance.rs"]
---

# ADR-066 Managed Governance and Approval Rules

> An organisation can tighten what every session on a machine may do, and how approvals are given, without being able to loosen anything, and without anything inside a session being able to change it.

## Status

Built (2026-12-21: merged as PR #13 with CI green on macOS 15/26 and Ubuntu 22.04/24.04). Proposed 2026-12-20. This is Phase 11 of the Noetform Boundary roadmap, which the owner chose as "Enterprise governance", the third use case in section 12 of the independent review. It moves to `built` when CI passes on Linux and macOS and the PR merges, like ADR-063 to ADR-065.

## Context

Before this ADR, everything that governs a session was the host user's:
- `broker.toml`, written by the user;
- the restriction overlay, which the user approves by digest (ADR-052, ADR-058);
- the repository layer, also approved by the user (I4);
- step-up approvals, granted by the user with whatever scope and TTL they choose (ADR-037, ADR-057).

An organisation had no way to say "on our machines, merges always need approval", "nobody publishes packages from an agent session", or "approvals last at most five minutes and say why". It also had no way to stop a user from turning off a protection such as `[trifecta] deny_public_sinks_after_untrusted_input`.

[[Control Plane and Policy Bundles]] plans signed fleet bundles for this. Signed bundles need a signature scheme, key custody and trust anchors, which is the G-CRYPTO decision, and that decision is not made. They also need a server, which [[ADR-014 Apache-2.0 Endpoint with Commercial ee]] places in phase 2.

The mechanism managed agents already use is files installed by device management (MDM) in paths users cannot write. Examples are Claude Code's managed settings and Codex's managed `requirements.toml`, as listed in [[Native Config Exporters]]. That needs no new cryptography.

## Decision

### The file: `broker.governance/v1`

The file is `governance.json` in a managed directory:
- `/Library/Application Support/Broker/` on macOS;
- `/etc/broker/` on Linux.

It is trusted only when both the file and its directory are owned by root and not writable by group or others, and the file is a regular file, not a symlink. Debug builds (the test suites) may point to another directory, owned by the test user, with `BROKER_GOVERNANCE_DIR`. Release builds ignore that variable.

| Field | Meaning |
|---|---|
| `version`, `issuer`, `id` | `broker.governance/v1`. The issuer and id are for the audit trail. |
| `approvals.require` | Actions held for a human approval even when policy grants them. |
| `approvals.forbid` | Actions denied outright, with reason `governance_forbidden`. No approval can lift them. |
| `approvals.max_ttl_secs` | The longest any approval may last (1 s to 24 h). The default grant (10 minutes) is cut to it, and asking for more is refused. |
| `approvals.allow_session_scope` | `false` allows single-use approvals only. |
| `approvals.require_reason` | Every grant must carry `--reason`: one printable line of up to 500 characters, recorded on the row. |
| `require.restrictions`, `require.data_policy`, `require.deny_public_sinks_after_untrusted_input` | Protections that are switched on whatever `broker.toml` says. `false` means "as `broker.toml` says". |
| `min_isolation` | The weakest tier a `broker exec` workload may use. A request below it is refused with `isolation_unavailable` and never falls back. |

Only the actions that change something upstream can be governed: `http.write` and its members, `git.push`, `pr.create`, `pr.merge`, `issue.comment`, `contents.write`, `gist.create`, `pkg.publish`, `s3.put`, `s3.delete` and `mcp.call_tool`.

The file is parsed strictly. It is refused if it:
- has unknown fields;
- names an unknown action;
- lists an action twice, or both requires and forbids it;
- has an out-of-range TTL or an unknown tier;
- is larger than 64 KiB.

There is no `quorum` field (see "Honest limits").

### Composition: it only narrows (I3)

- `approvals.require` compiles to one Cedar forbid with `@reason("needs_approval")` and `unless { context.session.approved }`. This is the same form as the built-in publish and merge rules.
- `approvals.forbid` compiles to one forbid with `@reason("governance_forbidden")` and no condition.
- Both are added through `Engine::with_forbids`, which refuses anything that is not a forbid.
- When several forbids decide a denial, one that no approval can lift now names it. This means a forbidden action never offers a pending approval that could not help. The rule also applies to restriction overlays.
- The floors use `|=`: a protection can be switched on and never off. The tier floor works like the overlay's.

Governance is read for every session: agent sessions, pinned MCP servers' sessions and `broker exec`. It also applies to shadow candidates.

The session-start row lists `governance: issuer/id (N need approval, M forbidden, digest)` among its grants.

### Fail closed (I2)

These states refuse every session (exit 125) and grant no approval, because a policy was intended:
- the file is present but untrusted (wrong owner, writable by others, a symlink);
- the file does not parse;
- the file is unreadable.

An absent file means no governance. `broker governance show` exits 1 in the refusing states.

### Approvals under governance

Each session's approval binding ([[ADR-057 Delegated Capabilities and Bound Approvals]]) now holds the governance digest it was started under.

`approval.grant` re-reads governance. It refuses in any of these cases:
- governance is untrusted;
- the governance digest changed since the session started;
- the grant breaks a rule (TTL above the cap, session scope when only single use is allowed, or a missing reason).

The `approval.granted` row records `governance` (the digest) and `approval_reason`, alongside the principal, policy digest and `not_after` that ADR-057 already records.

### Contract and identity (feature `governance/v1`)

- `broker capabilities` reports `governance_digest`.
- The effective-policy identity ([[ADR-055 Effective-Policy Identity in the Execution Contract]]) gains an optional `governance_digest`. It is absent without governance, so every existing identity and its digest are unchanged, and the meaning of `policy_digest` is unchanged.
- A session refuses to launch if governance changed between admission and launch.

### CLI

- `broker governance show [--json]`: the path, whether it is trusted, the digest and the rules.
- `broker approve --reason <text>`.

## Honest limits

- **Administrators.** Anyone with administrator rights on the machine can replace or remove the file. Governance binds agents and the user's own configuration, not the machine's administrators. This is the MDM-grade guarantee managed settings give elsewhere, nothing stronger.
- **No signatures.** Trust comes from file ownership. Signed governance and fleet bundles wait for G-CRYPTO. When that decision is made, the bundle format in [[Control Plane and Policy Bundles]] can carry this file unchanged.
- **One approver identity.** The only party the control socket authenticates is the host's Unix user. An approval rule can therefore constrain how that user approves, but it cannot require two different people. Multi-party (N-of-M) approval, and approvals from Slack or Teams, need authenticated remote principals: the remote mode of ADR-044 and the control plane. No `quorum` field is accepted, rather than accepting one that could not be honoured.
- **A reason is the approver's statement.** The broker records it and does not check it against a ticketing system.
- **Misuse of authority held.** Governance narrows what sessions may do. It does not stop an agent misusing what it is still allowed to do ([[Threat Model Non-Goals]]).

## Alternatives considered

| Alternative | Why not now |
|---|---|
| Signed bundles from a control plane | They need G-CRYPTO and a server. This file is the content such a bundle would carry. |
| A governance section in `broker.toml` | The user writes that file, so the user could remove the section. |
| Treating an untrusted file as absent | That would let one `chmod` turn governance off silently. |
| A `quorum` field enforced as "the host user approves N times" | That is approval theatre. It is refused until distinct principals can be authenticated. |
| Separate `ee/` code under a commercial licence | Enforcement must stay in the Apache-2.0 tree (ADR-014, point 3). No licence change is made here. |

## Consequences

- Organisations can mandate approvals, forbid verbs, bound approvals and lock protections on endpoints without any server.
- One more fail-closed input: a broken governance file stops every session on the machine until it is fixed. This is deliberate.
- Unit tests that run on a machine with a real governance file would see it. CI machines have none.

## Invariants affected

- **I2:** untrusted or unparseable governance refuses the launch. Tested: `m11_governance::governance_that_cannot_be_trusted_refuses_every_session`.
- **I3:** forbids and floors only narrow. Tested: the property tests `policy::governance::tests::{governance_only_narrows, floors_only_raise}`; `Engine::with_forbids` refuses anything else.
- **I5:** the file lives outside every writable mount, in a root-owned path, and is checked for ownership and mode. Tested: `brokerd::governance::tests::*`.
- **I9:** every grant records the governance digest and the reason before it takes effect.
- None is weakened.

## Tests

- `policy::governance::tests::*`: strict parsing, the digest, held and forbidden actions, groups, grant rules, the tier floor, and two property tests.
- `brokerd::governance::tests::*`: ownership, mode, symlinks, absence and unparseable files.
- `m11_governance::{governance_holds_forbids_and_rules_every_approval, governance_that_cannot_be_trusted_refuses_every_session, the_isolation_floor_and_the_identity_name_governance}`.
- The fuzz target `governance`.

## Relationships

- Extends [[ADR-057 Delegated Capabilities and Bound Approvals]] (the approval binding) and [[ADR-055 Effective-Policy Identity in the Execution Contract]] (the identity).
- Delivers the endpoint half of "approvals" and "central policy" in [[Control Plane and Policy Bundles]] without the server.
- Uses the prompt rules of [[Fatigue-Resistant Approval Interfaces]]: the approve view still shows the authority diff, never model prose.

## Build log

- 2026-12-20: built on branch `phase11-governance`. Code: `code/crates/policy/src/governance.rs`, `code/crates/brokerd/src/governance.rs`, the approval binding and grant in `code/crates/brokerd/src/approvals.rs`, session assembly and `broker exec` admission, `code/crates/broker-cli/src/cmd/governance.rs`, `broker approve --reason`. New reason `governance_forbidden`. Local (macOS 26, Apple M4):
  - clippy clean;
  - rustdoc clean for the changed crates;
  - the full workspace suite passes (78 test binaries);
  - `m11_governance` 3/3;
  - fuzz smoke of `governance` clean: 968,309 runs in 61 s.
- 2026-12-20: fixed a doc comment in `config.rs` that was already breaking rustdoc (unescaped `[A]`).
- 2026-12-21: merged into main as PR #13 (`990fb79`); CI green on macOS 15/26 and Ubuntu 22.04/24.04, including fuzz-smoke. Status set to built.
- 2026-12-25: `serial`, `valid_until` and `require.revocations` are new and optional ([[ADR-086 Fleet Revocation and Editions of Managed Files]]). An older edition is refused, and a revocation list lies beside this file.
