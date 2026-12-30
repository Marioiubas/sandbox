---
title: "ADR-057 Delegated Capabilities and Bound Approvals"
aliases: ["ADR-057", "delegated capabilities", "broker.capability/v1", "bound approvals"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/identity, topic/policy, topic/integration, invariant/i1, invariant/i3, invariant/i9, milestone/m4]
status: built
confidence: medium
created: 2026-12-20
updated: 2026-12-30
summary: "broker.capability/v1: the host user issues short-lived capabilities (grants by name, limit ceilings, tiers, delegation depth) to named principals; a holder delegates only narrower ones; revocation cascades to descendants and ends their running sessions; broker exec requests may name a capability and are admitted only within it. Step-up approvals are bound to principal, session, exact operation, policy identity and an expiry. Capabilities live in brokerd behind the control socket, never in a sandbox."
related: ["[[ADR-037 Step-Up Approvals as Built]]", "[[ADR-044 Grant JWT Deferred Until a Remote Mode Exists]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-051 MCP Tool Allowlists and Per-Call Approvals]]", "[[ADR-055 Effective-Policy Identity in the Execution Contract]]", "[[ADR-056 Aggregate Session Limits via Delegated cgroup v2]]", "[[I1 No Secrets in the Sandbox]]", "[[I3 Probabilistic Components Only Narrow]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[Object Capabilities]]", "[[MOC Decisions]]", "[[ADR-063 Lifecycle Races Found by the Chronos Model]]", "[[ADR-076 The Audit Record Decides What Is Revoked]]"]
sources: []
superseded_by:
---

# ADR-057 Delegated Capabilities and Bound Approvals

> A child agent never holds more than its parent, for no longer than its parent, and nothing an agent says about its authority is authority.

## Status

Built (2026-12-20): CI passed on Linux (ubuntu-22.04, 24.04) and macOS (15, 26), fuzz-smoke included, at 3b71780 (https://github.com/Marioiubas/sandbox/pull/4). Was proposal (2026-12-20). This is Phase 3 of the Noetform Boundary roadmap. It moves to `built` when CI passes on Linux and macOS.

## Context

The broker already has three pieces of authority machinery:
- each session's policy is narrowed from the host user's policy;
- `broker.exec/v1` requests narrow the policy further, by naming grants ([[ADR-050 Execution Contract for Schedulers]]);
- human step-up approvals cover single actions ([[ADR-037 Step-Up Approvals as Built]], [[ADR-051 MCP Tool Allowlists and Per-Call Approvals]]).

What is missing is a durable, versioned object that a scheduler can hand to an agent and that the agent can pass on to a sub-agent. That object must satisfy four requirements:
- it can be narrowed;
- it expires;
- it can be revoked;
- revoking it stops sessions already running under it.

Approvals were bound to a session and an action key, but not to the principal or the policy identity, and they had no expiry short of the session's end.

## Decision

### Capabilities (`broker.capability/v1`, `execspec::capability`)

A capability has these fields:
- `id`;
- `principal`, a name chosen by the issuer, such as `agent:planner`;
- `issuer`;
- `chain`, its ancestors with the root first;
- `delegable`, the number of delegation steps left;
- the grants it may use, by name: `network`, `mcp_servers` and `credentials`;
- the `isolation` tiers it may use;
- `limits`, which are ceilings (see below);
- `policy_digest`, the host policy it was issued under;
- `not_before` and `not_after`.

**Root.** Only the host user can issue a root. A root:
- may name only grants that exist in `broker.toml`;
- lasts at most 24 hours;
- allows at most 4 further delegation steps below it.

**Delegation.** `Capability::delegate` only narrows. Every grant and tier of the child must be held by the parent. Every ceiling the parent sets, the child must also set, at a value no higher. The child's validity is cut to end no later than the parent's, and its `delegable` must be strictly lower than the parent's. An expired parent cannot delegate, and neither can a revoked one. A property test and the `capability` fuzz target check two properties on arbitrary input:
- a child never exceeds its parent;
- any request a child covers, its parent also covers.

**Admission.** A `broker.exec/v1` request may carry the new optional field `capability` (feature `capability/v1`). It is admitted only if all of the following hold:
- the capability is known and valid now;
- neither it nor any ancestor has been revoked;
- it was issued under the policy the request names;
- the request ends no later than the capability (`not_after`);
- the request's grants and tier are held by the capability;
- every ceiling is set by the request, within its bound.

The refusal reasons are `capability_invalid` and `capability_exceeded`. The effective-policy identity ([[ADR-055 Effective-Policy Identity in the Execution Contract]]) names the capability, its principal and its chain, so it is bound into planning and evidence. Requests without a capability behave exactly as before.

**Revocation.** Revoking a capability also revokes everything delegated from it. A session running under any of them ends at once, with failure reason `revoked`. When the capability record is unreadable, or writable by anyone other than its owner, it vouches for nothing: lookups fail and running sessions count as revoked.

**Where capabilities live.** The record is `capabilities.json` in the broker state directory (mode 0600, outside every mount, I5). It changes only through the control-socket methods:
- `capability.issue`;
- `capability.delegate`;
- `capability.revoke`;
- `capability.list`.

Each change is logged as `capability.issued`, `capability.delegated` or `capability.revoked` before it takes effect (I9). A capability is never a bearer token inside a sandbox. No workload can issue, delegate, approve or revoke one. Credential values stay in the broker, which mints them at forwarding time (I1).

**CLI.** The commands are:
- `broker capability issue <attenuation.json>`;
- `broker capability delegate <parent> <attenuation.json>`;
- `broker capability revoke <id>`;
- `broker capability list`.

### Bound approvals

Each session has a binding, set before anything of the session runs. It holds:
- the principal: the capability's principal, else the session's end user;
- the capability, if any;
- the policy digest: the effective-policy digest for `broker exec`, else the host policy's digest;
- the session's end.

A pending approval records the binding in force when it was asked for. `broker approve` grants only if all of the following hold:
- the session's binding is unchanged since the approval was asked for;
- the session's capability is not revoked.

The approve view shows the principal, the policy identity and the capability.

Approvals now expire:
- `--ttl` sets the validity, by default 10 minutes and at most 24 hours;
- an approval never outlasts its session;
- an expired approval is no approval.

The `approval.granted` row records the principal, capability, policy digest, subject (the MCP arguments) and `not_after`. An approval is unchanged in one respect: it names one exact operation and destination (ADR-037 keys).

### Stated intent is not authorization

The contract has no field through which an agent can claim an approval or an issuer, and unknown fields are refused. Approvals and capabilities change only over the control socket, which no sandbox can reach. Tested: `m5_delegation::stated_intent_is_not_authorization`.

## Content binding (added 2026-12-20)

- **HTTP bodies.** A request held only for want of an approval, with HTTP actions, has its body read (up to the adapter's body limit; larger is denied) and is decided again with `body=sha256:…` bound into each HTTP action's key. The approval names that exact body. A different body to the same path, or a request whose body was not read, is not covered. The approve view shows the body. A body over 64 KiB, binary, or not decodable is denied without an approval, since the user would approve bytes they cannot see (the ADR-037 rule for MCP arguments).
- **Git pushes.** `git.push` keys name the object each ref is set to (`to=<oid>`), so approving one commit never approves another.
- **MCP calls** already named an argument digest.

Tests: `policy::cedar::github_tests::an_approval_names_the_exact_body_and_commit`; existing ADR-037 approval tests still pass.

## Honest limits

- **Authenticated principals beyond the host user.** The only party the broker authenticates on the control socket is its own Unix user, checked by peer credentials. OIDC and `broker login` identities name a session's end user. Capability principals are names the host user assigns, not identities the broker verified. Remote principals, and tokens that cross hosts, wait for the remote mode of [[ADR-044 Grant JWT Deferred Until a Remote Mode Exists]].
- **Misuse of authority held.** A capability bounds what a holder can do, not whether it does the right thing with it (Threat Model Non-Goals).

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Signed bearer tokens (macaroons or biscuits) handed to agents | A token inside a sandbox is a secret there (I1). With one host, a record behind the control socket gives the same attenuation without anything to steal. Tokens return with the remote mode. |
| Delegation by copying the parent's request | It has no ceiling, no depth bound, and no revocation of descendants. |
| Approvals without expiry (as before) | An approval asked for under one policy or principal could be used under another later in a long session. |

## Invariants

- **I1:** no capability value or credential enters a sandbox.
- **I3:** only the host user widens (issues). Delegation only narrows, and agents cannot reach the control socket.
- **I9:** every issue, delegation, revocation and grant is a row, written before it takes effect.
- None is weakened.

## Tests

- `execspec::capability::tests::*`, including the property tests `delegation_only_narrows` and `what_a_child_covers_its_parent_covers`.
- `brokerd::delegation::tests::*`.
- `brokerd::approvals::tests::approvals_are_bound_and_expire`.
- `policy::approvals::tests::an_expired_approval_is_no_approval`.
- `policy::cedar::github_tests::an_approval_names_the_exact_body_and_commit`.
- `m5_delegation::{a_child_runs_only_within_what_its_parent_delegated, stated_intent_is_not_authorization}`.
- The fuzz target `capability`.

## Build log

- 2026-12-20: content binding added: HTTP body digests and git push target commits in approval keys; the approve view shows the body.
- 2026-12-20: built on branch `phase3-delegated-authority`. Code: `code/crates/execspec/src/capability.rs`, `code/crates/brokerd/src/delegation.rs`, `code/crates/brokerd/src/approvals.rs`, `code/crates/policy/src/approvals.rs`, `code/crates/broker-cli/src/cmd/capability.rs`.
- 2026-12-20: CI green on Linux and macOS at 3b71780 (https://github.com/Marioiubas/sandbox/pull/4); status set to built.
- 2026-12-20: ADR-063: a grant also checks session, workload and attempt revocation (ADR-061), and a session ending cannot fall between an `approval.granted` row and its grant.
- 2026-12-24: [[ADR-076 The Audit Record Decides What Is Revoked]]: a capability revocation on the audit record is in force though its file could not be written or brokerd died there; one issued but never stored is recorded as revoked (`delegation::recover`).
- 2026-12-27: corrected: actions other than plain HTTP did not carry their content. An approved merge covered every pull request of that repository. GitHub, S3 and publish keys now bind method, path, query and body; a push still names its commit ([[ADR-092 What the Debugging Review Found]]).
- 2026-12-30: an approval binds and shows the forwarded headers as well, but for credentials and a short neutral list ([[ADR-093 What the Second Debugging Round Found]]).
