# Fleet revocation list, `broker.revocations/v1` (ADR-086)

One file on every host that names what an organisation has revoked. Running
sessions it names end about a second after the file changes, and they are
refused from then on. [`revocations.json`](revocations.json) is a synthetic
example.

## Where it goes

`revocations.json` in `/Library/Application Support/Broker/` on macOS or
`/etc/broker/` on Linux, beside `governance.json`. The file and its directory
must belong to root and not be writable by anyone else, and the file must not
be a link. `broker` never writes it. Replace it in one step: write a new file
beside it, then rename it.

## Fields

| Field | Meaning |
|---|---|
| `version` | `broker.revocations/v1` |
| `issuer` | Who writes the list. Serials are counted per issuer. |
| `serial` | 1 to 2^53−1. Raise it with every change. |
| `valid_until` | Optional, Unix seconds. After that the list cannot be used. |
| `revoked` | Up to 10,000 entries. It may be empty. |

An unknown field makes the whole file invalid. The file may have up to 1 MiB.

| Entry | What it stops |
|---|---|
| `{"kind": "everything"}` | Every session on the host |
| `{"kind": "workspace", "workspace_id": …}` | `broker exec` workloads of that workspace |
| `{"kind": "workload", "workspace_id": …, "workload_id": …}` | That workload; with `attempt_id`, only that attempt |
| `{"kind": "principal", "issuer": …, "subject": …}` | Sessions of that user, as the identity provider names them |
| `{"kind": "governance", "digest": …}` | Sessions started under that `governance.json` (its `sha256:` digest) |

## What a host does

- **At each start** of `broker run`, `broker exec` or an MCP server it reads
  the list. `broker exec` refuses what is named with `revoked`; `--plan` says so
  as well, except for a `principal`: a plan does not know the user.
- **Every second** the daemon reads the list. An attempt that is
  named ends as `cancelled` with `revoked` and without outputs.
- **If the list cannot be used**, every start is refused (`launch_refused`), and
  so is every approval. Nothing that runs is ended by that.
- **An older serial** from the same issuer is refused, and so is another file
  with the same serial. The host remembers this in its audit log.
- **A refused start** does not end a running attempt of the same workload, whatever
  its fence.
- **A missing list** means that nothing is revoked, unless governance has
  `"require": {"revocations": true}`. Then nothing starts.

An entry works for as long as it is listed. Keep it in later editions until the
workload can no longer be sent.

## Seeing that it has arrived

`broker capabilities --json` has `fleet_revocations` with `issuer`, `serial`,
`digest` and `valid_until` (feature `fleet_revocations/v1`). Compare the serial
with the one you published. The field is absent on a host without a list, and on
one whose list cannot be used. `broker governance show` prints the reason and
exits with 1. It knows of an older edition only while `brokerd` runs. The audit log has a
`fleet.edition` row for each edition, and one when the list is removed.

## Limits

- The file is not signed. It is trusted because only root can write it, so the
  machine's administrators can change or remove it.
- Hosts do not get it at the same moment. That is up to your device management.
- An id or subject that is misspelt matches nothing, and nothing warns you.
- `principal` matches identities that a provider has verified, not local users.
- The memory of serials is as durable as the user's audit log.
