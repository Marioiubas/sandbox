# Console interfaces (`console/v1`)

What a product console such as IntelligenceOS uses to watch the broker and act through it: an event stream, operator decisions on approvals, and scoped session revocation (ADR-061). A host that supports them lists the feature `console/v1` in `broker capabilities --json`.

The console decides who may see and do what. The broker enforces what was decided. It does not judge whether an operator was entitled to the decision, and it does not stop an agent from misusing authority it legitimately holds. It reduces authority and records how authority was used.

## Who can call

Every interface below runs as the host user. It goes through the daemon's per-user control socket (the daemon checks the peer's uid) or reads the audit database read-only. Nothing inside a sandbox can reach either. A console running as another user, or on another machine, needs its own authenticated transport to this user's account, such as an agent process it supervises. That transport is the console's responsibility.

## Event stream: `broker events` (`broker.events/v1`)

```
broker events [--after SEQ [--expect HASH]] [--follow] [--lifecycle]
```

The output is one JSON object per line, oldest first:

- **A row:** `{"version":"broker.events/v1","seq":N,"hash":"<64 hex>","ts":…,"kind":…, …}`. `hash` is the row's audit chain hash, computed as `sha256(prev_hash || canonical body)`.
- **A checkpoint:** `{"version":"broker.events/v1","checkpoint":{"seq":N,"hash":"…"}}`. It names the last row verified, including rows that `--lifecycle` hides. It comes after each batch, and every 10 s while `--follow` is idle.

To resume, the console stores the last checkpoint and passes it back as `--after SEQ --expect HASH`. Before it prints anything, the broker checks two things:

- **The row at SEQ is still the one the console saw.** If the row was rewritten, the stream stops with an error. If the log was rolled back below SEQ, it stops with `past the end of the chain`. A plain `broker audit verify` cannot see a truncated tail; a stored cursor can.
- **Every later row links to the one before it.** A row that fails this check stops the stream at that row. Nothing after it is printed.

A gap in `seq` is therefore an error, never a silent loss.

`--lifecycle` keeps only these kinds:

- `session.start`, `session.ready`, `session.stop` and `session_aborted`;
- `launch_refused`;
- `approval.requested`, `approval.granted` and `approval.denied`;
- `session.revoked`;
- `capability.issued`, `capability.delegated` and `capability.revoked`.

### What a row may carry

Each field is copied from a fixed list per kind, as `broker evidence` does. Nothing passes through.

- **Every row:** `session`, `request_id`, `enduser`, `agent`, `agent_sha256`, `task`, `sandbox`, `decision`, `reason`, `host` and `port`.
- **`detail`, per kind:**
  - `session.start`: `profile` and `mode`.
  - `session.stop`: `exit_code` and `exit_signal`.
  - `launch_refused`: layer `name`, `ok` and `required`, but not the layer's free-text detail.
  - Approvals: the approval id, `authority_diff`, the scope, the principal, the capability, the policy digest, expiry, and `operator` with `operator_asserted`.
  - `session.revoked`: `scope`, `not_after`, `by`, `operator` and `operator_asserted`.
  - Capabilities: ids, principal, parent, revoked ids and expiry.
  - `request.decision`: `verb` and `credential_id`.
  - `session.label`: `label` and `cause`.
- **`detail.execution`, for `broker exec`:**
  - At start: workspace, workload and attempt ids, the policy digest and the isolation tier.
  - At stop: state, failure reason, outputs (path, digest and size), effective policy, the executable's path and digest, and `evidence_digest`.
  - On a refusal: the ids and the failure reason.

A row never carries a credential value, a request or response body, tool arguments, argv, environment, stdout, a file's contents, or a refusal's free-text message.

Rows are chain-linked, not signed. Signing an export waits for G-CRYPTO. The stream is also only as available as the host it runs on.

## Operator decisions on approvals

```
broker approvals --json
broker approve apr-… [--for-session] [--ttl SECS] [--operator NAME] --yes
broker deny apr-… [--operator NAME]
```

- **Pending approvals.** `broker approvals --json` lists them, each with its authority diff.
- **Approve.** `broker approve` grants what the diff names, bound to the principal, session and policy it was asked under (ADR-057). It is refused for an attempt that was revoked (also if that revocation has expired since), superseded, or is past its lease or deadline (ADR-080).
- **Deny.** `broker deny` grants nothing and drops the pending approval, and the decision is recorded as `approval.denied`. The held request stays denied; if the agent retries, it asks again.
- **`--operator`.** This is the console's name for the person who decided. Both decisions record it as `operator` with `operator_asserted: true`. The broker does not verify it; the console authenticates its users. The broker records it so the console's record and the broker's agree.

## Scoped session revocation

```
broker revoke --session ID [--operator NAME] [--ttl SECS]
broker revoke --workspace WS --workload WL [--attempt AT] [--operator NAME] [--ttl SECS]
```

- **Running sessions.** Sessions in scope end at once. A `broker exec` session ends `cancelled` with reason `revoked`.
- **Later starts.** Until the revocation expires (default a day, at most 30), a `broker exec` request in scope is refused `revoked` and runs nothing. That includes a stale scheduler lease retrying the attempt. A workload scope covers every attempt unless `--attempt` narrows it, and it always names the workspace, so two tenants' workload ids never collide.
- **The record.** Each revocation is written to the audit chain (`session.revoked`) before it takes effect. If that row cannot be written, `broker revoke` fails and nothing is revoked: later starts are not refused. What runs in the scope is stopped all the same and ends `cancelled` with reason `cancelled` (ADR-077). The same goes for `broker capability revoke`. Once it is written the revocation is in force, even if the broker's own file cannot be updated or brokerd crashes there: a starting brokerd reads the revocations from the audit chain (ADR-076). The revocation record is a private file in the broker's state directory. If it cannot be read, everything it could have named is treated as revoked (fail closed).
- **No confirmation.** Revoking only removes authority, so it asks for none. Lifting a revocation early is not offered; it expires.

## Capability reporting

`broker capabilities --json` reports what this host can run (`broker.exec/v1` capabilities) and the contract features it supports, `console/v1` included. `broker capability list` reports delegated capabilities: ids, principals, attenuations, expiry and whether each is revoked. Neither report includes a secret.
