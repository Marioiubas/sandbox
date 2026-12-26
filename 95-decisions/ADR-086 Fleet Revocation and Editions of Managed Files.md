---
title: "ADR-086 Fleet Revocation and Editions of Managed Files"
aliases: ["ADR-086", "Phase 20 fleet governance", "fleet revocation", "broker.revocations/v1", "fleet_revocations/v1", "revocations.json"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/policy, topic/audit, topic/identity, invariant/i2, invariant/i3, invariant/i5, invariant/i9]
status: built
confidence: medium
created: 2026-12-25
updated: 2026-12-25
summary: "An organisation installs a revocation list, revocations.json, beside governance.json on every host. It names everything, a workspace, a workload or attempt, a user its identity provider knows, or the sessions started under one governance file. A host ends the running sessions it names about a second later and refuses them from then on. A list that cannot be used refuses every start and ends nothing. A host remembers in its audit log which editions it has had, and refuses an older one, also after a restart. Governance gets the same serial and an expiry. Trust comes from file ownership, not from signatures; approval by several people is not part of this."
related: ["[[ADR-066 Managed Governance and Approval Rules]]", "[[ADR-061 Console Interfaces for IntelligenceOS]]", "[[ADR-076 The Audit Record Decides What Is Revoked]]", "[[ADR-077 Revoking Stops Work the Log Cannot Record]]", "[[ADR-078 Ends Do Not Wait for Other Work]]", "[[Control Plane and Policy Bundles]]", "[[I2 Fail-Closed Launch]]", "[[I3 Probabilistic Components Only Narrow]]", "[[I5 Config Outside Writable Mounts]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[Threat Model Non-Goals]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/policy/src/fleet.rs", "code/crates/brokerd/src/fleet.rs", "code/crates/brokerd/src/revocation/watch.rs", "code/tests/conformance/tests/m20_fleet.rs", "code/tests/fuzz/fuzz_targets/fleet_revocations.rs"]
---

# ADR-086 Fleet Revocation and Editions of Managed Files

> One list, on every host: what it names ends, and does not start again.

## Status

Built (roadmap Phase 20); merged with PR 30 (`b986a7a`, 2026-12-25) on the owner's word. AI agents wrote and reviewed it. No person has reviewed it.

## Context

`broker revoke` ([[ADR-061 Console Interfaces for IntelligenceOS]]) works on one host, for the user logged in there. An organisation that wants a workload, a user or everything stopped had to reach each host. [[ADR-066 Managed Governance and Approval Rules]] already puts a file on every host that only root can write, but that file says nothing about what is revoked, and an older copy of it was accepted like a new one.

The roadmap says that this phase depends on authenticated remote principals. Revoking does not: whoever can already install governance on every host can install this as well. Signatures wait for G-CRYPTO, and nothing here does new cryptography.

## Decision

1. **The list.** `revocations.json` (`broker.revocations/v1`) lies beside `governance.json` and is trusted for the same reason: only root can write it and its directory. It has an `issuer`, a `serial`, an optional `valid_until` and at most 10,000 entries in at most 1 MiB. An unknown field makes it invalid.
2. **An entry** names `everything`; a `workspace`; a `workload`, or one attempt of it; a `principal`, which is an issuer and a subject that identity provider vouched for; or a `governance` digest, which means every session started under that file. It only takes away ([[I3 Probabilistic Components Only Narrow]]).
3. **Starts.** `broker run`, `broker exec` and pinned MCP servers read the list each time. What it names is refused, `broker exec` with `revoked`. That is asked before the attempt takes its workload's fence, so a refused one does not end the attempt that runs. The same goes for governance.
4. **Running sessions.** The daemon reads the list once a second. What a new one names ends as it does after `broker revoke`: `cancelled` with `revoked`, no outputs. The result and the row `session.stop` say that the fleet's list ended it. Running sessions are told only what an edition names that the one before did not, so reissuing a list costs them nothing.
5. **A list that cannot be used** (wrong owner, unreadable, an older edition, past its time) refuses every start with `launch_refused` and every approval ([[I2 Fail-Closed Launch]]). It ends nothing that runs: a half-written file must not stop every host of an organisation at once. Whatever was in force before stays in force for the sessions that were running.
6. **Editions.** A host refuses a lower serial than the highest it has had from that issuer, and a different file with the same serial. It remembers them in rows of its audit log, `fleet.edition`, and reads them again after a restart. A row also says when the list is gone, before what it named may start again. There is no second state file that could disagree.
7. **The row comes first** ([[I9 Hash-Chained Audit Outside the Sandbox]]). If the log cannot take it, what the list names is stopped all the same, without saying that it was revoked, which is the rule of [[ADR-077 Revoking Stops Work the Log Cannot Record]]. Starts are refused until it is recorded.
8. **Governance** may carry `serial` and `valid_until`, with the same meaning, and `require.revocations`: then a host without a list starts nothing. Governance without them behaves as before, unless its issuer has used serials on this host: then it is an older file and is refused. Approvals ask the same as starts, and so do plans, except that a plan does not know the user.
9. **Seeing it arrive.** `broker capabilities` names the list's issuer, serial and digest (feature `fleet_revocations/v1`), so a scheduler or a console can tell which hosts have it. `broker governance show` and `broker doctor` print it. The list is not part of the effective-policy identity, because it changes often and a plan must not become stale with it.

## Alternatives

| Alternative | Why not |
|---|---|
| Each host asks a server | It needs a server, authenticated hosts and an answer to "what if it is down". The file works without a network. A server can deliver this same file later. |
| Put the entries in `governance.json` | Every revocation would change the governance digest, and with it every plan and every bound approval. |
| End everything when the list is unusable | One bad copy would stop all work everywhere. New work does stop. |
| Keep the highest serial in a file | It could be lost or disagree with the log. The log is already protected and checked. |
| Accept entries for groups or claims | Their meaning differs between identity providers. A subject is exact. |

## Limits

- **Administrators of the machine** can replace the list, remove it, or remove the audit log. Governance with `require.revocations` turns a missing list into a refusal, but governance itself can be removed by the same people.
- **Not signed.** A host cannot tell who wrote the file, only that root installed it (G-CRYPTO).
- **The memory of editions is the user's audit log.** The user who owns it can delete it. Then an older list is accepted again, if someone with root installs one. A witness notices the deletion ([[ADR-087 A Witness Knows Whose Log It Is]]).
- **A new issuer** starts its serials afresh.
- **Not at the same moment everywhere.** Device management decides when a host gets the file. After that it takes about a second, and the time to end the processes.
- **The clock of the host** decides about `valid_until`. When that time passes, nothing new starts; what runs is not ended.
- **An entry works while it is listed.** Take it out in the next edition, and that workload may start again. A session that ran while it was listed ends in any case.
- **A misspelt id or subject matches nothing**, and nothing warns about it.
- **`principal` needs a verified identity.** A session of a user who is only logged in to the machine has none, so it is not matched. Require a login if that matters.
- **Approval by several people is not part of this**, and neither is approval from another machine. The control socket knows one party, the host's user. One way would be that `brokerd` itself asks each approver to sign in at the identity provider, for that one approval. The owner decided on 2026-12-25 not to build it now.
- **Misuse of authority held** is not prevented, only ended when someone lists it ([[Threat Model Non-Goals]]).

## Invariants

- **I2** stronger: one more thing that must be in order before a launch. `m20_fleet::a_list_that_cannot_be_used_starts_nothing_and_ends_nothing`, `fleet::tests::a_start_needs_a_list_that_can_be_used`.
- **I3** kept: a longer list never allows more (property test `policy::fleet::tests::a_longer_list_stops_no_less`).
- **I5** kept: the file is outside every writable mount and its owner and mode are checked (`fleet::tests::only_a_list_its_owner_alone_can_write_is_read`).
- **I9** kept: an edition is on record before it is in force, and its removal before it is lifted. The one exception is that of ADR-077 (`agreement_tests::fleet::a_list_that_cannot_be_recorded_stops_what_runs`, `a_list_that_cannot_be_recorded_stops_again_when_it_is_back`).

## Tests

- `m20_fleet` (5, end to end), `server::agreement_tests::fleet` (7), `brokerd::fleet::tests`, `policy::fleet::tests`, and in `m11_governance` that no approval is granted while the list cannot be used.
- The fuzz target `fleet_revocations`.

## Build log

- 2026-12-25: built on branch `phase20-fleet`. On macOS 26.5.2 a running session ended 0.5 s and 1.0 s after the file changed (two measurements, a debug build).
- 2026-12-25: an AI agent reviewed the first version and found ten faults, all repaired. The two that mattered most: a start that governance or a missing list refuses had already taken its workload's fence and so ended the running attempt; and a new list past its `valid_until` ended what it named. Each has a test now. A second round found the repairs good and six small points. Five are repaired; the sixth concerned audit rows of an earlier, unpublished version of this branch.
- 2026-12-25: merged (PR 30, `b986a7a`) on the owner's word, with CI green on macOS and Linux at `00c5bc8`.
