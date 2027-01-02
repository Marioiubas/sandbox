# Threat model

`broker` runs a coding agent (Claude Code, Codex, Gemini CLI, Cursor agent)
or any other command inside the operating system's sandbox, and makes the
broker's own egress proxy the only way out. It limits what a hijacked agent
can reach to the task's grants, keeps secrets out of the agent (from
milestone M1), and records every decision outside the sandbox.

It does **not** make an agent trustworthy. Assume the agent's intent can be
hijacked by anything it reads: issues, READMEs, dependencies, web pages, tool
output.

## Non-goals

These are limits of the design, not gaps to be closed later:

1. **Misuse inside granted scope.** An agent holding a legitimate
   `contents:write` grant can still push bad code. A proxy prevents theft,
   not misuse.
2. **Text-only manipulation with no side effect**, such as misrepresenting
   the content of an email to the user.
3. **Host-kernel zero-days in the standard (process-sandbox) tier.** Seatbelt
   and bubblewrap share the host kernel; those threats need the VM hard tier.
4. **Operator abuse** is only partly addressed, through hosted-mode egress
   limits and audit. A broker run by an attacker on the attacker's own
   machine constrains nothing.

Two further residuals follow from the design:

- **Allowed destinations remain exfiltration channels.** A gist or an issue
  on an allowed github.com, a package registry, timing or request counts can
  all carry data. Covert-channel bandwidth is measured and reported, not
  claimed to be zero: on one allowed host, one laptop measurement moved about
  80 KB/s in query strings, about 90 bytes/s by choice of path and about
  1 byte/s by request timing (`tests/conformance/tests/m4_covert.rs`).
- **The broker is itself custom code** on a hostile boundary. Its parsers are
  property-tested and fuzzed, and the bypass corpus in
  `tests/bypass-corpus/` is public, but its own bugs are in scope as a risk.

## What the broker never claims

It never claims to prevent prompt injection, to make agents safe, to allow
zero exfiltration, or to be escape-proof in the standard tier.

Agent flags such as `--dangerously-skip-permissions`, `--yolo` or
`--full-auto` change only how often the agent asks its user for approval
inside the sandbox. They never change the sandbox, the proxy or the audit.

## What is enforced today (milestones M0 to M3)

| Control | macOS (Seatbelt) | Linux (bubblewrap) |
|---|---|---|
| Only route out is the broker | loopback port allowed by the profile, sentinel-authenticated | network namespace with no interface; TCP-to-Unix-socket bridge |
| DNS | no resolver reachable; the broker resolves admitted names only | same |
| Egress policy | allowlist of canonical hosts and ports; IP literals, metadata, private and loopback addresses denied unless granted; DoH endpoints always denied | same |
| TLS | the tunnel must start with a ClientHello whose SNI is the admitted host | same |
| Filesystem | secret stores unreadable; writes only in the repository and session temp; git hooks, git config, the `.git` entry, agent settings, `.mcp.json`, `.envrc` read-only | same, plus Landlock allowlist |
| Kernel attack surface | Apple Events, Launch Services, trustd, DNS service unreachable | seccomp: no new Unix sockets, raw or packet sockets, ptrace, bpf, keyctl, mount, namespaces, io_uring |
| Fail closed | launch refused if any layer, the proxy or the audit log is unavailable; the in-sandbox shim verifies every layer before the agent starts | same |
| Audit | hash-chained SQLite log outside every sandbox; `broker why`, `broker audit verify`; operations the sandbox refuses (files, connections, system services) are recorded after the fact from the kernel's own reports (`kernel.denied`, reason `sandbox_denied`) | same; system calls seccomp refuses are recorded as brokerd answers them (`kernel.denied`, layer `seccomp`, ADR-043), while file and connection refusals by Landlock and mounts are not recorded |
| Credentials (M1) | the sandbox holds only per-session sentinels; the broker attaches real credentials after authorization, only on the credential's hosts; foreign credentials and cookies are rejected; injected secrets are cut from responses; agents' own login stores (keychain, token files) are unreadable | same |
| L7 rules (M1) | terminated hosts: Host = SNI = CONNECT, method/path rules deny by default, git pushes authorized per repository, ref and force | same |
| Policy engine (M2) | every decision is a Cedar authorization; repository policy is approved by content hash and can only narrow; `broker policy check` runs formal gates on a change (narrowing, org ceiling, credential confinement), as CI does | same |
| Learning (M2) | record mode and `broker suggest` propose least-privilege policy from observed runs; nothing is applied without a human; shadow mode logs what a candidate would decide | same |
| GitHub API (M3) | each request is a verb (read, PR, merge, comment, contents) on a repository, or denied; GraphQL maps to the same verbs (five mutations; others denied); host-wide reads count as sensitive; merges need approval | same |
| Session labels (M3) | reading untrusted input and a sensitive source in one session blocks further writes unless approved (Rule of Two); an optional rule blocks public writes after untrusted input alone | same |
| MCP servers (M3) | servers are pinned in user or org policy, run in their own sandbox with their own grants, and are revoked when their tool list changes; each tool call is authorized and logged | same |
| Identity (M3) | a CI runner's identity token or a `broker login` names the session and every audit row (with IdP groups); no identity token reaches the agent or an upstream | same |
| Cloud credentials (M3) | S3 through STS: 15-minute sessions narrowed by a session policy built from the grant; the agent's signature is replaced by the broker's | same |

## Known residual risks

- **Brokered authority is still authority.** An injected agent can use a
  credential for every request its rules allow; the broker narrows that
  authority and logs it, it does not judge intent.
- **Session labels are coarse.** Once a session has read untrusted input,
  every later write is treated as possibly driven by it; a session that never
  reads anything marked untrusted gets no such protection. Arbitrary web
  pages are not yet counted as untrusted input.
- **A login lives in the daemon.** `broker login` keeps the identity and
  refresh token in the daemon's memory; after a restart, sign in again.
- **Pinned MCP servers are trusted code within their grants.** Pinning
  detects changes to their tool list, not what the server does with its own
  grants.
- **Brokered agent tokens are read once per session.** If Claude Code's
  OAuth token expires mid-session, requests fail until the agent is run once
  outside the broker to refresh it (ADR-020). Codex and Gemini account-login
  modes are not brokered and fail closed.
- **Some legitimate pushes are denied as force** when the pushed commits do
  not reach the old tip inside the pushed pack (ADR-021); `broker why` says so.
- **macOS per-user temp directory is writable** (`DARWIN_USER_TEMP_DIR`),
  because Apple's toolchain shims reset `TMPDIR` to it (ADR-016). A
  sandboxed agent could tamper with other programs' temporary files there,
  though not with another broker session's scratch directory in it.
- **The record of sandbox refusals is incomplete.** On macOS the kernel's
  reports are recorded after the fact; the kernel rate-limits them and a
  session records at most 500, so a missing row proves nothing. On Linux
  the system calls seccomp refuses are recorded (brokerd answers each one,
  always with a refusal), but Landlock's file and connection refusals are
  not, and an agent can keep its own refused calls off the record by adding
  a seccomp filter of its own (it cannot make them succeed). The kernel
  enforces every refusal either way.
- **Tools that ignore proxy variables fail** on macOS: nothing else is
  reachable, which fails closed.
- **Go programs cannot use HTTPS in a macOS session**: they verify only
  through the system trust service, which is unreachable in the sandbox, and
  ignore `SSL_CERT_FILE`. They fail closed; run them on Linux.
- **Local servers**: the agent cannot open listening sockets that other
  processes connect to (but see "A workload that may be reached"), and on
  Linux with Landlock ABI 4 or newer it can only connect to the bridge port,
  so test suites that start local servers may fail inside the sandbox.
- **A workload that may be reached** (Linux, `broker exec` only, off unless
  `[inbound] allow = true`): what it answers goes to whoever connects, past
  every `[[egress]]` rule. The broker neither judges nor records it; the
  record names only the port. Turn it on only for workloads whose data every
  caller may have (ADR-095).
- **Processes that leave the agent's process group** are killed at teardown.
  On Linux the PID namespace ends them. On macOS the broker finds them by
  their session's Seatbelt profile, which a process cannot leave (after
  `setsid()`, a double fork or reparenting), stops them and kills them
  (ADR-049; tested by `m4_teardown` and `launcher::reap`). The macOS check
  uses `sandbox_check`, which is not in Apple's public SDK; if its behaviour
  changed, teardown would fall back to the process group and its
  descendants, and the macOS tests would fail.
- **Placeholders** (Linux): protected names missing from the repository get
  empty read-only placeholder directories during a session. They are removed
  at teardown; a crash can leave them behind.

## Evidence and its limits

What the broker's records can and cannot show a third party (ADR-060,
ADR-064):

- **The audit log is tamper-evident only against a witness.** Each row is
  hash-chained, so `broker audit verify` detects an edited row. But anyone
  who can write the log file (the host user, root, a backup restore) can
  rewrite a row and recompute every later hash, or cut off the tail, and
  `audit verify` still passes. Only a checkpoint kept off the host
  (`broker audit checkpoint`, checked with `audit verify --witness`) exposes
  that. A rewrite after the last checkpoint goes unseen until the next one.
  `broker witness` on another machine keeps such a record for each host (ADR-087).
- **Nothing is signed yet.** Execution evidence digests, receipts and
  checkpoints carry no signature until the signature scheme, key custody and
  trust anchors (G-CRYPTO) are decided. A receipt shows that an outcome is
  consistent with a log and answers a verifier's challenge. It does not show
  which host or broker produced it, and anyone can write a self-consistent
  receipt. A receipt that claims a signature is refused.
- **Verifying a receipt needs the log.** There is no compact inclusion
  proof. A verifier without the host's log, or a copy of it, can check only
  the receipt's internal consistency.
- **Outputs are bound by hash at session end.** A file the workload may
  write can change later. The receipt binds the hashes, not the files.
- **A record is not a verdict.** Only `succeeded` and the `workload` failure
  class say anything about the workload itself (ADR-060).
- **No external security review has been done yet.** M4 requires one
  before release. Fuzzing hours and conformance runs are evidence records
  for that review and for the release-gate owners; they are not a
  substitute for either.

See `docs/policy-reference.md` for the policy file format.
