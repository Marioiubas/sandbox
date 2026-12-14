# `broker.exec/v1`: the execution contract

How another system (a scheduler such as ComputeMesh, or IntelligenceOS)
runs a workload under the broker. The JSON files here are the canonical
examples. Consumers check their encoders and parsers against them; the
`execspec` crate and its tests are the reference implementation.

```sh
broker capabilities --json              # what this host runs, and its policy digest
broker exec --request req.json --result res.json
```

The workload's stdin, stdout and stderr are those of `broker exec`. The
result goes to `--result` (or stderr).

## Request

| Field | Meaning |
|---|---|
| `version` | `"broker.exec/v1"` |
| `workspace_id`, `workload_id`, `attempt_id` | Your ids (1-128 of `[A-Za-z0-9._:-]`). They appear on every audit row of the session as `exec:<workspace>/<workload>/<attempt>`. |
| `argv` | The command. `argv[0]` is found on the sandbox's `PATH`. |
| `env` | Non-secret variables. A secret-looking name refuses the request. |
| `workspace` | Absolute path: the working directory and the only writable root (with the session's own `TMPDIR`). It must be yours, not group- or world-writable, and not inside a repository. |
| `inputs` | `{path, sha256}` relative to the workspace, checked before launch. |
| `outputs` | `{path}` relative to the workspace, digested after the session ends. |
| `network` | Ids of `[[egress]]` entries in the host's `broker.toml`. Only these apply. |
| `credentials` | Names of the credentials those entries use. Each one used must be named, and each one named must be used. |
| `mcp_servers` | Names of pinned MCP servers in the host's policy. |
| `limits` | `wall_secs` (whole session); `cpu_secs`, `file_size_bytes`, `open_files`, `memory_bytes` (per process; `memory_bytes` on Linux only); `processes`, `gpus` (never enforced, so refused). |
| `isolation` | `"broker"`. Other tiers are refused, never downgraded. |
| `policy_digest` | `sha256:<hex>` of the host's `broker.toml` bytes, as `broker capabilities` reports it. |
| `not_after` | Unix seconds. The request is not started after it, and a running workload ends at it. |
| `cancellation.grace_secs` | After SIGTERM to `broker exec`: how long the workload gets before every process of the session is killed (default 5, at most 300). |

A request **only narrows** the host's policy. It never carries a secret:
credentials stay in the broker and reach the workload as sentinels.

## Result

`state` is one of:

| `state` | Meaning |
|---|---|
| `refused` | Nothing ran. |
| `succeeded` | Exited 0. |
| `failed` | Non-zero exit or a signal. |
| `cancelled` | Ended on your request. |
| `timed_out` | Ended at `wall_secs`. |
| `expired` | Ended at `not_after`. |
| `error` | The broker could not run or finish it. |

`failure.reason` is a stable code: `unsupported_version`, `invalid_request`,
`expired`, `policy_mismatch`, `isolation_unavailable`,
`gpu_isolation_unsupported`, `limit_unsupported`, `unknown_network_grant`,
`unknown_mcp_server`, `unknown_credential`, `credential_not_referenced`,
`secret_environment`, `workspace_invalid`, `workspace_in_repository`,
`input_missing`, `input_mismatch`, `output_invalid`, `launch_refused`,
`nonzero_exit`, `signalled`, `deadline`, `cancelled`, `broker_unavailable`.

`broker exec` exits with the workload's code on success or failure, 124 at
a deadline, 130 when cancelled, and 125 when refused or on error.

## Limits of what this gives you

- The process sandbox shares the host kernel. It is not a boundary for
  hostile multi-tenant code, and it does not isolate GPUs.
- CPU, file and memory limits apply to each process, not the session
  as a whole.
- A workload can misuse whatever the request grants it. The broker records
  that use; it does not prevent it.
