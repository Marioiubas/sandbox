# `broker.exec/v1`: the execution contract

How another system (a scheduler such as ComputeMesh, or IntelligenceOS)
runs a workload under the broker. The JSON files here are the canonical
examples. Consumers check their encoders and parsers against them; the
`execspec` crate and its tests are the reference implementation.

```sh
broker capabilities --json              # what this host runs, and its policy digest
broker exec --request req.json --plan --result plan.json   # admit only; run nothing
broker exec --request req.json --result res.json
```

The workload's stdin, stdout and stderr are those of `broker exec`. The
result goes to `--result` (or stderr).

## Request

| Field | Meaning |
|---|---|
| `version` | `"broker.exec/v1"` |
| `workspace_id`, `workload_id`, `attempt_id` | Your ids (1-128 of `[A-Za-z0-9._:-]`). They appear on every audit row of the session as `exec:<workspace>/<workload>/<attempt>`. |
| `argv` | The command. `argv[0]` is found on the sandbox's `PATH`. A client that speaks to `brokerd` itself must start exactly this command, or it is refused `invalid_request` (ADR-083). |
| `env` | Non-secret variables. A secret-looking name refuses the request. A client may add only `PATH` to them (ADR-083). |
| `workspace` | Absolute path: the working directory and the only writable root (with the session's own `TMPDIR`). It must be yours, not group- or world-writable, and not inside a repository. |
| `inputs` | `{path, sha256}` relative to the workspace, checked before launch. |
| `outputs` | `{path}` relative to the workspace, digested after the session ends. They are read only while the attempt can still succeed: a revocation, the end of a lease, `not_after`, `wall_secs` or a stopping broker ends that, and the result has no outputs (ADR-082). |
| `network` | Ids of `[[egress]]` entries in the host's `broker.toml`. Only these apply. |
| `credentials` | Names of the credentials those entries use. Each one used must be named, and each one named must be used. |
| `mcp_servers` | Names of pinned MCP servers in the host's policy. |
| `limits` | `wall_secs` (whole session); `cpu_secs`, `file_size_bytes`, `open_files`, `memory_bytes` (per process; `memory_bytes` on Linux only); `processes`, `gpus` (never enforced, so refused). |
| `isolation` | A tier listed in `capabilities.isolation` (today only `"broker"`). The request runs in exactly that tier or is refused `isolation_unavailable`: a tier is never downgraded, never upgraded, and `"native"` is never run. A host without a supported backend lists no tier. |
| `policy_digest` | `sha256:<hex>` of the host's `broker.toml` bytes, as `broker capabilities` reports it. |
| `not_after` | Unix seconds. The request is not started after it, and a running workload ends at it. An attempt whose outputs are still being read then has not succeeded (`expired`). |
| `cancellation.grace_secs` | After SIGTERM to `broker exec`: how long the workload gets before every process of the session is killed (default 5, at most 300). |

| `restrictions_digest` | Optional. The restriction overlay you planned against: `sha256:<hex>` of its bytes (`broker capabilities` reports it), or `"none"`. Any other overlay refuses the request (`restrictions_mismatch`). |
| `effective_policy_digest` | Optional. The effective-policy identity from `broker exec --plan`. A different identity at launch refuses the request (`effective_policy_mismatch`). |
| `restrictions` | Optional. A `broker.restrictions/v2` overlay the workload carries (below). |
| `data_policy` | Optional. Data-policy decisions on the request's route, its payload manifest and any fulfilment evidence (below). Any effective obligation refuses the request (`obligation_unverified`). |
| `challenge` | Optional (feature `exec_receipt/v1`). A verifier's fresh nonce, 32 to 128 lowercase hex digits (an even count). It is recorded on the session's `session.start` row and bound by the receipt. A malformed one refuses the request (`invalid_request`). |
| `fence` | Optional (feature `fencing/v1`). The scheduler's fencing token for this workload, an integer from 1 to 2^53, higher for each newer lease. A fenced request's `not_after` is at most 7 days ahead. See "Attempt fencing" below. |
| `workspace_copy` | Required for `isolation: "microvm"`, refused for every other tier (feature `workspace_copy/v1`). The workload runs on a copy of the workspace and only declared outputs come back. See "Running on a copy" below. |
| `inbound` | Optional (feature `inbound/v1`). `{"port": N}`, 1024 to 65535 and not 3128: the one port the workload may be reached at. Needs `--inbound-fd`. See "A workload that may be reached" below. |
| `lease_expires_at` | Optional (feature `leases/v1`), only with `fence`. When the scheduler's lease on this attempt lapses, as unix seconds: after now, at most 300 s ahead, and not after `not_after`. See "Leases across hosts" below. |

A request **only narrows** the host's policy. It never carries a secret:
credentials stay in the broker and reach the workload as sentinels.

## Result

`state` is one of:

| `state` | Meaning |
|---|---|
| `refused` | Nothing ran. |
| `succeeded` | Exited 0. |
| `failed` | Non-zero exit or a signal. |
| `cancelled` | Ended on your request, or killed because its caller was gone. |
| `timed_out` | Ended at `wall_secs`. |
| `expired` | Ended at `not_after`, or when its lease lapsed (reason `lease_expired`). |
| `error` | The broker could not run or finish it. That includes, with reason `broker_unavailable`, a broker that stopped while the command ran and killed it (`signal` 9; before ADR-093 this was `failed`), and one that stopped before it had read the outputs: the command ended, and its outputs are unknown. |

`failure.reason` is a stable code: `unsupported_version`, `invalid_request`,
`expired`, `policy_mismatch`, `isolation_unavailable`,
`gpu_isolation_unsupported`, `limit_unsupported`, `unknown_network_grant`,
`unknown_mcp_server`, `unknown_credential`, `credential_not_referenced`,
`secret_environment`, `workspace_invalid`, `workspace_in_repository`,
`input_missing`, `input_mismatch`, `output_invalid`, `launch_refused`,
`restrictions_mismatch`, `effective_policy_mismatch`, `capability_invalid`,
`capability_exceeded`, `obligation_unverified`, `data_policy_missing`,
`data_policy_rejected`, `executable_missing`, `nonzero_exit`,
`signalled`, `deadline`, `cancelled`, `revoked`, `superseded`,
`lease_expired`, `memory_limit`, `workspace_copy_required`,
`workspace_copy_unsupported`, `workspace_too_large`, `tenant_denied`,
`inbound_unsupported`, `inbound_denied`, `broker_unavailable`.

`broker exec` exits with the workload's code on success or failure, 124 at
a deadline or a lapsed lease, 130 when cancelled, and 125 when refused or on error.

### Revocation and a lost daemon (ADR-063)

- A revocation that covers the attempt and is on record when the result is
  written decides the result. The attempt is `cancelled`/`revoked`, with
  no outputs, even if the workload had already exited 0. The last look for
  a revocation, the `session.stop` row and the broker's answer are one step
  (ADR-076): once `broker revoke` has exited 0, the broker gives no
  `succeeded` for an attempt it covers. An attempt whose result was already
  on record keeps it, and that answer may still be on its way to a reader
  when the revocation is made. On the audit record its `session.stop`
  then comes before the `session.revoked` row.
- A revocation made while an attempt starts, runs or ends counts for that
  attempt, even if its TTL expires before the result is written. The TTL
  limits which later starts are refused.
- `broker revoke` exits 0 when the revocation is on the audit record. It is
  then in force, also after brokerd crashed before it had stored it.
- When it exits 1, brokerd refused it and nothing was revoked. If the reason
  is that the audit record could not be written, the attempts it covers on
  this host are stopped all the same (ADR-077): `cancelled`/`cancelled`,
  with no outputs, and a later start is not refused.
- When it exits 125, no answer came. The revocation may be on record, and is
  then in force from brokerd's next start: revoke again. In rare cases a
  write that SQLite reported as failed (exit 1) is found on record later,
  with the same effect.
- `broker capability revoke` behaves the same way for what runs under the
  capability or under one delegated from it.
- `broker_unavailable` on a result with a `session_id` and no
  `evidence_digest` means that the attempt ran and its end could not be
  written to the audit record. It exited 0, or its exit status is not known,
  and no record says so: do not commit its outputs. An attempt that ended
  otherwise keeps its state and reason, and its message says that its end is
  not on record. There is no receipt for either.
- State `error` with `broker_unavailable` and no `session_id` means the CLI
  lost brokerd. (With state `refused` nothing ran: brokerd could not read
  what admission needs, or the fence wait ran out.)
  Before it writes that result, the CLI stops whatever the session left running (on macOS; on
  Linux the sandbox ends with the daemon). The message states only what
  that stop found. If the CLI died too, the next brokerd to start stops
  what was left before it launches anything.
- Without `fence`, Sandbox does not fence attempts. Two attempts of one
  workload sent at once both run; a scheduler must not send a retry while
  it may still hold the earlier lease. A revocation lasts its TTL; after
  that, a stale retry of the same attempt runs. With `fence`, see below.

### Attempt fencing (ADR-068, feature `fencing/v1`)

A scheduler that leases workloads sends each lease's fencing token as
`fence`. For each `(workspace_id, workload_id)` the broker keeps the
highest fence a start has consumed:

- A start consumes its fence. Another start must carry a higher fence; an
  equal or lower one is refused `superseded` (state `refused`). This is a
  stale lease's retry, or the older of two attempts sent at once.
- Once a workload is fenced, a start without `fence` is refused
  `superseded` too.
- A running attempt with a lower fence is ended. Its result is
  `cancelled`/`superseded`, with no outputs. The newer attempt launches
  only after the older one has been torn down, so the two never run at
  once. The wait is at most 30 s, else `broker_unavailable`.
- A fence is consumed whether or not the launch then succeeds. Retry with a
  higher one.
- A fence is held for 7 days after the start that consumed it. A fenced
  request may not have `not_after` more than 7 days ahead. Issue each fenced
  request at most 7 days before its `not_after`; then every stale request has
  expired before its workload's fence is dropped.
- Fences are per host. A scheduler that may send one workload to two
  hosts must fence across hosts itself; leases (below) are how.
- The record is in the broker's state directory. If it is unreadable, every
  `broker exec` is refused and running ones end (`broker doctor` says so).

`superseded` is in the `cancelled` failure class: the attempt did not
finish, and it is not the workload's fault.

### Leases across hosts (ADR-071, feature `leases/v1`)

Fences keep one attempt per workload on one host. They cannot stop an
attempt on a host the scheduler can no longer reach. Two things are kept
apart:

- **Per-host exclusion** is the broker's: fences, above.
- **Cluster-wide authority** is the scheduler's: it decides which host holds
  the workload. The broker enforces the scheduler's decision only as a
  deadline on this host.

A fenced request may carry `lease_expires_at`. The scheduler renews the
lease while it can reach the host:

```
broker renew --workspace W --workload L --fence F --ttl SECS
```

(RPC `exec.renew {workspace_id, workload_id, fence, ttl_secs}`.) A renewal
sets the lease to now + `ttl_secs` (1 to 300) and never shortens it. It is
refused unless the attempt holding fence `F` is running here and its lease
has not lapsed, and it may not run past `not_after`. Every renewal is
audited (`lease.renewed`) before it takes effect: a renewal that is refused
(exit 1) extended nothing (ADR-076). Exit 125 means that no answer came, so
the lease may have been extended: count it as running until the later time. If the lease lapses while the row is being
written, the row is there, the caller gets an error and the attempt ends.

When the lease lapses the broker ends the attempt: `expired`/`lease_expired`,
no outputs, `cancelled` failure class. The check runs against the wall
clock four times a second and does not wait for the daemon's other work or
its audit log (ADR-078; the result itself may), so a host that slept past
the lease ends the attempt when it wakes. The pinned MCP servers that work
for the attempt end with it, and so they do on a revocation, a higher fence,
a deadline or a cancellation. Only when the attempt's process ends by itself
may a tool call that is under way finish, for up to 20 s and never past the
time the lease would have lapsed (ADR-080). The next attempt starts when
none of them is left. A lapsed lease is never revived, and an attempt
whose lease lapsed before its result was written is not reported
`succeeded`. One whose lease lapsed while it waited to start does not start:
`refused`/`lease_expired`.

**The scheduler's rule.** Hand the workload to another host only after the
old lease's `lease_expires_at`, plus your bound on clock skew between the
scheduler and the host, plus teardown time (a few seconds), has passed.
Under that rule at most one attempt runs across hosts. The broker cannot
check the rule; it only ends its own attempt on time.

**External effects.** A lease limits when an attempt runs, not what reaches
the outside. An attempt may have sent a request just before its lease
lapsed. Systems that accept an attempt's effects (artifact stores, commit
endpoints, databases) must check the fence themselves and refuse a stale
one, as ComputeMesh does with its lease-fenced commit.

## Binding the effective policy (ADR-055)

`policy_digest` names only the bytes of the host's `broker.toml`. What a
session enforces also depends on the restriction overlay, an approved
repository layer, the grants you select, the tier, and each limit with how
the host enforces it. The **effective-policy identity**
(`broker.effective-policy/v1`, see `effective-policy.json`) covers all of
them. Its digest is `sha256:` of its compact JSON in field order (sets
sorted, absent layers `null`). The workload itself (argv, env, workspace,
inputs) is not part of it.

1. Check that `broker capabilities --json` lists `effective_policy/v1` in
   `features`. A broker without it refuses the new fields (unknown field),
   so binding fails closed on an older broker.
2. Plan: `broker exec --request R --plan --result P` runs admission only.
   It writes `broker.exec-plan/v1` (`plan.json`) with `admitted`, any
   `failure`, the identity and its digest. It exits 0 when admitted, 125
   when not. Nothing runs.
3. Launch with `effective_policy_digest` set to the plan's digest (and
   `restrictions_digest`, to tell an overlay change from any other).
   `request-bound.json` is the example. If anything in the identity
   changed, the launch is refused and nothing runs.
4. The result's `effective_policy` and `effective_policy_digest` name the
   identity the session enforced. The same digest is on the session's
   `session.start` grants (`effective policy: sha256:…`) and its
   `session.stop` row, and `broker evidence` exports it.

The broker reads the overlay and repository layer once at admission and
refuses the launch if the ones the session then assembles differ, so the
identity reported is the one enforced.

The fields are optional, and a request without them behaves exactly as
before. `policy_digest` keeps its meaning.

## Aggregate limits (ADR-056)

`limits.processes`, `limits.session_memory_bytes` and `limits.cpu_millicores` bind the whole session together. On Linux they are enforced by a delegated cgroup v2. Elsewhere they are reported `unsupported` and refused. The per-process limits (`cpu_secs`, `file_size_bytes`, `open_files`, `memory_bytes`) are unchanged. `capabilities.limits` says how each limit is enforced (`session`, `per_process`, `aggregate` or `unsupported`), and `capabilities.aggregate_limits` says why one is missing. A session killed at its memory limit ends with `memory_limit`, and the result carries `usage`.

## Delegated capabilities (ADR-057, feature `capability/v1`)

A request may name a capability: `"capability": "cap-…"`. The host user issues capabilities with `broker capability issue`, and holders hand on narrower ones with `broker capability delegate`. A request that names one is admitted only if all of the following hold:
- the capability is valid;
- it is not revoked, and no ancestor is;
- it was issued under the policy named by `policy_digest`;
- it ends no earlier than the request (`not_after`);
- it holds every grant and tier the request names;
- the request sets every limit the capability caps, within the cap.

The refusal reasons are `capability_invalid` and `capability_exceeded`. Revoking a capability, or any ancestor, ends the sessions running under it with `revoked`. The effective-policy identity names the capability, its principal and its chain.

A capability is a record in `brokerd`, not a token: give a workload its ID, never anything it could present itself.

## Restrictions carried by a request (ADR-058, feature `restrictions/v2`)

A request may carry `"restrictions": { … }`: a `broker.restrictions/v2` overlay. The broker conjoins it with its own policy and with the host's overlay, so each layer only removes destinations. Because the overlay travels with the workload, its protections hold on whichever host runs a retry or a relocated attempt, including a host with no overlay of its own.

What a v2 overlay contains (workload-persistent restrictions only):
- `persistent.allow`: the only destinations any request may reach, a reroute or fallback target included.
- `persistent.min_isolation`: the weakest tier the workload may run at. A request below it is refused with `isolation_unavailable`; it never falls back to a weaker tier.

Only `stage: "static"` and `data: "synthetic"` are accepted for now. A v1 overlay in a request, or one with any other field (such as destination-bound obligations), is refused with `invalid_request`. The effective-policy identity names the carried overlay's digest (`task_restrictions_digest`).

## Data-policy decisions carried by a request (ADR-058, feature `data_policy/v1`)

A data-policy authority (AegisQ) decides per request which transforms each data part needs. IntelligenceOS assembles the route and puts it on the request as `"data_policy": {"version": "broker.data-policy/v1", "parts": [...], "decisions": [...], "evidence": [...]}`:
- `parts` is the ordered payload manifest. Each part has an immutable request-scoped `id` and the `digest` of its bytes. The authority's part index `i` means `parts[i]`.
- `decisions` holds one entry per authoritative decision on the route. Each entry has an `id`, `authority`, `decision_format`, `policy_digest`, `destination` and `route` (`direct`, `reroute` or `kill-switch-fallback`). A reroute or fallback also has `from`, naming the id of the decision it reroutes. Its `obligations` use the authority's per-part shape; an empty list is an authoritative "no obligation".
- `evidence` is claimed fulfilment of the obligations.

The broker checks, in order:
1. **Presence.** `data_policy_missing` if the host requires a decision (`[data_policy] required = true`) and the request carries none. An empty `decisions` list is an omission.
2. **The route.** `data_policy_rejected` unless all of these hold:
   - the decisions form one chain from exactly one direct decision to exactly one final destination;
   - every origin is present;
   - there are no cycles, branches, disconnected decisions, duplicate ids or repeated destinations;
   - every decision is from an authority and in a format the host accepts (`[data_policy] authorities`, `formats`; both empty by default, so nothing is accepted);
   - a reroute is decided by the same authority under the same policy digest as its origin;
   - the final destination is one the request may reach;
   - every obligated part index has a manifest entry.
3. **Obligations.** The original destination's obligations survive a reroute or fallback: the broker merges every decision's obligations by union. **Any effective obligation refuses the request** with `obligation_unverified`, since the broker applies no transforms and nothing can yet authenticate fulfilment. The message names the first gap:
   - no evidence;
   - evidence for another workload or attempt (evidence is reissued for a retry or relocation);
   - an issuer that is not an accepted authority;
   - a different payload manifest (a part reordered, replaced or changed);
   - a missing part identity or a wrong input digest;
   - a different decision history, final destination or effective obligations;
   - otherwise, evidence that binds all of these but is not authenticated.

Digests use the `noetform.digest/v1` encoding in [`../restrictions-v2/`](../restrictions-v2/README.md), which also holds the shared interface, schemas, test vectors and fixtures.

## Choosing a tier (ADR-075, feature `tiers/v1`)

`capabilities.isolation` alone says what a host runs. Place a request only on
a host whose `isolation` lists the tier it names. `tiers` explains it for
people and for messages, one entry per tier:

- `available`: exactly whether `isolation` lists it;
- `workspace`: `live` (writes land in the workspace at once) or `copied`;
- `reason`: why it is not available.

`virtualization.kvm` is `usable`, `no_access`, `absent` or `unsupported_os`.
It says whether this user can start a virtual machine, **not** that the
broker runs `microvm`: `usable` beside an unavailable `microvm` is normal,
and so is `no_access` beside an available one, whose root helper opens KVM.
If no host lists the tier, the request waits or fails. Do not resend it with
another tier unless its owner asked for that tier: a retry with a weaker one
is a downgrade the broker cannot see.

The result names the tier that ran: `effective_policy.isolation`, which
`effective_policy_digest` binds. Check that it is the tier you asked for
before you count a run as done, and treat a missing one as a failure.

No released broker runs `container` or `microvm` (ADR-074, ADR-075). They
exist as prototype builds.

## Running on a copy (ADR-075, feature `workspace_copy/v1`)

A microVM shares no directory with the host. So a `microvm` request must say
it knows that: `"workspace_copy": {}`, or with `scratch_bytes` (room for what
the workload adds; 16 MiB to 64 GiB, default 512 MiB) and `max_bytes` (the
largest workspace to copy; at most 64 GiB, default 1 GiB).
`request-microvm.json` is the example. Without the field the request is
refused (`workspace_copy_required`); with it on another tier it is refused
too (`workspace_copy_unsupported`).

- The copy is taken at launch. `inputs` are checked **on the copy**, so what
  was verified is what runs. A change in the workspace after that is not seen.
- A workspace over `max_bytes` refuses the request (`workspace_too_large`).
  Nothing is copied in part.
- Files the policy denies reading, and sockets, devices and pipes, are left
  out. The result's `workspace_copy` counts them as `withheld`, beside the
  `files` and `bytes` copied.
- Only declared `outputs` come back, and only from a run that `succeeded`
  with its fence, lease and capability still in force. Everything else the
  workload wrote is gone, also after a failure: declare what you need.
- An output replaces the file in the workspace as a whole. One that is
  missing or not a regular file fails the run (`output_invalid`), and then
  none of them comes back. One at a path the policy denies writing refuses
  the request before anything runs (`launch_refused`).
- `argv[0]` is looked up in the guest's own system directories, and
  `executable` in the result is the guest's file.
- A host that lists `microvm` always has the feature `workspace_copy/v1`.
  A `microvm` request that names `mcp_servers` is refused (`launch_refused`).

## Execution evidence (ADR-060, feature `exec_evidence/v1`)

A verification backend (such as CodeProof) must not count a run that never
happened as a failing test. Each `failure.reason` belongs to one class:

| Class | Reasons | Is it a verdict about the workload? |
|---|---|---|
| `workload` | `nonzero_exit`, `signalled`, `output_invalid` | Yes: it ran and failed. |
| `limit` | `memory_limit`, `deadline` | No: it did not finish. |
| `cancelled` | `cancelled`, `revoked`, `superseded`, `lease_expired` | No: it did not finish. |
| `host` | `isolation_unavailable`, `gpu_isolation_unsupported`, `limit_unsupported`, `launch_refused`, `broker_unavailable` | No: this host cannot run it as asked. |
| `request` | every other reason, including `executable_missing` | No: nothing ran. |

`succeeded` and the `workload` class are verdicts; nothing else is.

A result of a request that ran also carries:

- `executable`: the file `argv[0]` resolved to on the session's `PATH`
  (symbolic links followed), its SHA-256 in bare hex as for inputs and
  outputs, and the interpreter its `#!` line names, if any. The broker
  hashes them just before the start. A command that does not resolve is
  refused with `executable_missing`.
- `evidence_digest`: one `noetform.digest/v1` digest, domain
  `exec-evidence`, over the request's ids and `argv`, the session id, the
  executable, the verified `inputs`, the effective-policy digest (which
  names the restrictions in force), the end state, the exit code or
  signal, and the declared outputs. The same digest is on the session's
  hash-chained `session.stop` row; a result whose row could not be written
  has none. The reference is `exec_evidence` in
  [`../restrictions-v2/reference/digest.py`](../restrictions-v2/reference/digest.py);
  vectors `exec-evidence-*` are in `digest-vectors.json`.

The digest binds what ran. It is not signed (that waits for G-CRYPTO), and
a file the workload may write can change after it was hashed.

## Receipts and witnessed checkpoints (ADR-064, feature `exec_receipt/v1`)

`broker exec --receipt PATH` also writes a `broker.receipt/v1`. It binds
the result, the request's `challenge` and the session's chained
`session.stop` row. `broker receipt verify` checks it against the audit log
and, with `--witness`, against checkpoints kept off the host
(`broker audit checkpoint`). A refused request gets no receipt. Receipts
are **unauthenticated** until G-CRYPTO. Formats, verification and limits
are in [`../receipt-v1/README.md`](../receipt-v1/README.md).

## Accelerators (ADR-065, feature `accelerators/v1`)

`broker capabilities --json` carries `accelerators` (`broker.accelerators/v1`):
- `inventory`: the host's GPUs and accelerators, read on the host. It gives
  vendor and device IDs, the PCI address and, for an SoC GPU,
  `unified_memory`.
- `host_nodes`: the device nodes that would reach them.
- `exposure`: one entry per tier this host runs. Today it is always `"none"`.

The inventory is informational. Nothing is admitted or refused because of
it, and a request with `limits.gpus > 0` is still refused. No tier gives
a session a device. On macOS Metal finds no GPU in a session; on Linux the
session's `/dev` has no accelerator node (`m10_accelerators`).

## Managed governance (ADR-066, feature `governance/v1`)

When the machine has managed governance (`broker.governance/v1`):
- `broker capabilities` reports its `governance_digest`;
- the effective-policy identity carries the same `governance_digest`.

Without governance, both are absent, so identities planned on a host
without governance keep their digests. Its `min_isolation` refuses a
request below it with `isolation_unavailable`, with no fallback. A request
is refused with `launch_refused` when governance is present but untrusted or
unparseable. A session that would launch under different governance than
admission read is refused with `effective_policy_mismatch`.

## Fleet revocation (ADR-086, feature `fleet_revocations/v1`)

An organisation can install a list on its hosts that names workspaces,
workloads, users or everything as revoked
([`broker.revocations/v1`](../revocations-v1/README.md)). A request it names is
refused with `revoked`, and an attempt it names while running ends as
`cancelled` with `revoked`, without outputs. If the list cannot be used, every
request is refused with `launch_refused`.

`broker capabilities` reports the list in force as `fleet_revocations`, with its
`issuer`, `serial`, `digest` and `valid_until`. It is absent when there is none
or it cannot be used. The effective-policy identity does not name it.

## Tenants (ADR-085, feature `tenants/v1`)

A host's `broker.toml` can list tenants. Then every request must belong to
one, by its `workspace_id`:

```toml
[tenant.acme]
workspaces = ["acme-*"]          # ids, or the start of one and a final *
root = "/srv/tenants/acme"       # every workspace of acme lies inside it
network = ["pypi", "acme-api"]   # ids of [[egress]] entries
credentials = ["acme-token"]
mcp_servers = ["runs-acme"]
min_isolation = "microvm"        # optional

[mcp.runs-acme]                  # one per tenant: it keeps files
command = ["/opt/neuralsurgeon/bin/neuralsurgeon", "mcp", "/srv/tenants/acme/runs"]
writable = ["/srv/tenants/acme/runs"]
```

A request is refused `tenant_denied`, and nothing runs, when:
- its `workspace_id` is no tenant's;
- its `workspace` is not a directory inside the tenant's `root`;
- it names a grant, credential or MCP server the tenant does not list (an
  absent list allows none), or a server whose files a link has led out of
  the tenant's `root`;
- its `isolation` is weaker than `min_isolation`;
- it has `inbound`, and the tenant does not have `inbound = true`;
- its program, or that program's interpreter, lies in a tenant's directory
  outside this workspace.

A workload can neither read, list nor run anything in any tenant's `root`,
its own tenant's included, except in its workspace. Every `root` must exist,
or no session starts on the host. Keep workspaces beside each other, not one
inside another. The host does not know who sent a
request: give each one the right `workspace_id`. A host without tenants
behaves as before.

Tenants share one user and one kernel. For code you do not trust, set
`min_isolation = "microvm"`, and read the limits below.

## A workload that may be reached (ADR-095, feature `inbound/v1`)

A service listens on a port. With `"inbound": {"port": 8080}` you hand the
broker a **listening Unix stream socket**, and whoever connects to it reaches
`127.0.0.1:8080` inside the sandbox:

```sh
broker exec --request req.json --result res.json --inbound-fd 9
```

- **The first byte is the broker's.** `1`: something listens at the port, and
  everything after it is the workload's. `0`, then the end: nothing listens
  (yet). Read it before you pass anything on. A program that hangs still
  gives `1`: to know that it answers, ask it something.
- **You decide who may connect.** The broker opens no port on the host. Keep
  the socket outside the workspace, where the workload cannot replace it. Close
  your own copy of the socket after the start: then a connection is refused
  once the workload has ended. Otherwise it waits for nobody.
- At most 512 connections are passed on at once, fewer where the limit on open
  files is low. Further ones wait.
- `broker capabilities` lists the feature only where a request can use it:
  Linux, the `broker` tier, `[inbound] allow = true` in `broker.toml`, and no
  restriction overlay.

| Refused with | When |
|---|---|
| `inbound_unsupported` | This host cannot do it: macOS, or another tier. |
| `inbound_denied` | The host's policy does not allow it, or a restriction overlay or data-policy decisions apply. |
| `tenant_denied` | The tenant has no `inbound = true`. |
| `capability_exceeded` | The request names a delegated capability. None holds a way in. |
| `invalid_request` | No socket came with it, a socket came without `inbound`, it is not a listening Unix stream socket, or the port is out of range. |

**Every answer is a way out.** It passes no `[[egress]]` rule and is not
recorded: `session.start` names the port, and nothing names the callers. To
the workload every caller is `127.0.0.2`. The workload itself can open no
connection it could not open without it, and never holds the socket.

## Limits of what this gives you

- The process sandbox shares the host kernel. It is not a boundary for
  hostile multi-tenant code, and it does not isolate GPUs.
- CPU, file and memory limits apply to each process, not the session
  as a whole.
- A workload can misuse whatever the request grants it. The broker records
  that use; it does not prevent it.
- For training and evaluation workloads: process isolation limits what a
  workload can read, write and reach while it runs. It does not prevent a
  model from memorising its training data, or that data leaking later
  through the weights it exports.
