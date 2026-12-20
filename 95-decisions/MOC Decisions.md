---
title: "MOC Decisions"
aliases: []
type: moc
section: decisions
tags: [sandbox/decisions, moc]
status: verified
confidence: high
created: 2026-09-24
updated: 2026-12-14
summary: "The architecture decision records (ADR-001 to ADR-058) with the alternatives each rejected, and how to add a new one."
related: ["[[ADR-001 Value Lives in the Broker]]", "[[ADR-002 OS Process Sandbox by Default with VM Hard Tier]]", "[[ADR-003 Topology-Enforced Egress]]", "[[ADR-004 Selective TLS Termination with Per-Session CA]]", "[[ADR-005 Mint Credentials Per Task]]", "[[ADR-006 Deny Unmatched L7 Requests]]", "[[ADR-007 Cedar with a TOML Front-End]]", "[[ADR-008 Grant Representation as Entities and Txn-Token JWT]]", "[[ADR-009 Broker-Only DNS Resolution]]", "[[ADR-010 Session-Level Trifecta Labels in the MVP]]", "[[ADR-011 Verified Policy Learning Loop]]", "[[ADR-012 MCP Servers as Pinned Sandboxed Principals]]", "[[ADR-013 Seatbelt for macOS MVP with VZ Hedge]]", "[[ADR-014 Apache-2.0 Endpoint with Commercial ee]]", "[[ADR-015 Rust for the Endpoint and Custom Proxy]]", "[[ADR-016 macOS M0 Compatibility Exceptions]]", "[[ADR-017 Landlock Filesystem Layer Required]]", "[[ADR-018 seccomp Filter Shape for M0]]", "[[ADR-019 Mandatory Deny-Write List Additions]]", "[[ADR-020 Brokered Agent Credentials End the Keychain Exception]]", "[[ADR-021 L7 Path Choices for M1]]", "[[ADR-022 Cedar Schema and Engine as Built]]", "[[ADR-023 OCSF and OTLP Export as Built]]", "[[ADR-024 Formal Gates as Built]]", "[[ADR-025 Native Config Exporters as Built]]", "[[ADR-026 Shadow Mode as Built]]", "[[ADR-027 Plain Host Grants Carry No L7 Authority]]", "[[ADR-028 M2 Plan Items Built Differently or Deferred]]", "[[ADR-029 GitHub API Adapter and Session Labels as Built]]", "[[ADR-030 MCP Guard as Built]]", "[[ADR-031 CI Identity as Built]]", "[[ADR-032 AWS STS and S3 Adapter as Built]]", "[[ADR-033 Public-Sink Rule as Built]]", "[[ADR-034 Device Login as Built]]", "[[ADR-035 GitHub GraphQL and Host-Wide Read Labels as Built]]", "[[ADR-036 Git Fetch Visibility by Anonymous Probe]]", "[[ADR-037 Step-Up Approvals as Built]]", "[[ADR-038 MCP Server Sessions Share Agent Labels]]", "[[ADR-039 Model API Is Not a Rule-of-Two Sink]]", "[[ADR-040 Label Sources Beyond the Adapters]]", "[[ADR-041 Kernel Denials on the Audit Record]]", "[[MOC Architecture]]", "[[Risk Register]]", "[[CLAUDE]]", "[[ADR-042 Release Packaging as Built]]", "[[ADR-043 Seccomp Denials Recorded via User Notification]]", "[[ADR-044 Grant JWT Deferred Until a Remote Mode Exists]]", "[[ADR-045 No Seccomp Listeners or Datagram Socket Pairs in the Sandbox]]", "[[ADR-046 Git Redirection and Shared Agent State Are Not Writable]]", "[[ADR-047 MCP Pin Covers What Reaches the Agent]]", "[[ADR-048 No Repositories in the Shared Temp Dir]]", "[[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-051 MCP Tool Allowlists and Per-Call Approvals]]", "[[ADR-052 External Restriction Overlay]]", "[[ADR-053 Evidence Export for Product Consoles]]", "[[ADR-054 TLS Provider aws-lc-rs]]", "[[ADR-055 Effective-Policy Identity in the Execution Contract]]", "[[ADR-056 Aggregate Session Limits via Delegated cgroup v2]]", "[[ADR-057 Delegated Capabilities and Bound Approvals]]", "[[ADR-058 Restrictive Policy Composition]]"]
sources: []
---

# MOC Decisions

> The architecture decision records (ADR-001 to ADR-058) with the alternatives each rejected, and how to add a new one.

Architecture decision records for the fourteen decisions in the report's decision table plus the endpoint-language and proxy choice from its tech-stack table. Every ADR states the chosen option, the alternatives rejected and why, and links the evidence. ADRs are `status: proposal` until the build confirms them; mark `status: built` when code implements them, and `superseded` relationships in the body when a newer ADR replaces one.

**Adding a decision:** copy `templates/Template ADR.md`, number it with the next free `ADR-NNN`, add it to this MOC and to [[Build Log]]. Never weaken an invariant from [[MOC Architecture]] without an ADR that says so explicitly.

## Decision table

| ADR | Decision |
|---|---|
| [[ADR-001 Value Lives in the Broker]] | Put the product's value in the broker (policy, minting, semantics, audit, learning), not in a new isolation primitive, because isolation is mature and shipped by incumbents. |
| [[ADR-002 OS Process Sandbox by Default with VM Hard Tier]] | Default to the OS process sandbox (Seatbelt; bwrap+seccomp+Landlock) with a microVM as opt-in hard tier, rejecting microVM-by-default and containers. |
| [[ADR-003 Topology-Enforced Egress]] | Enforce egress by topology (no NIC or loopback-only plus UDS or vsock), rejecting HTTP_PROXY-only and eBPF-redirect-only designs. |
| [[ADR-004 Selective TLS Termination with Per-Session CA]] | Terminate TLS only for hosts with credentials or L7 rules using a per-session CA; splice everything else at L4; rejecting MITM-everything and SNI-only. |
| [[ADR-005 Mint Credentials Per Task]] | Mint per-task credentials wherever providers allow and fall back to static sentinel swap; reject static-swap-only and env-var secrets. |
| [[ADR-006 Deny Unmatched L7 Requests]] | Within an allowed domain, method and path rules are authorization: unmatched L7 requests are denied, rejecting Vercel's pass-without-credential semantics. |
| [[ADR-007 Cedar with a TOML Front-End]] | Use Cedar (Lean-verified, SymCC-analyzable, µs latency, agent-gateway precedent) behind a small TOML layer; reject OPA/Rego, Progent JSON-Schema, Invariant rules and a custom DSL. |
| [[ADR-008 Grant Representation as Entities and Txn-Token JWT]] | Represent grants as Cedar entities inside the broker and as a Txn-Token-shaped DPoP-bound JWT across hosts, with Biscuit later for sub-agents; reject Macaroons or Biscuit from day one and opaque handles only. |
| [[ADR-009 Broker-Only DNS Resolution]] | Resolve all names in the broker; the sandbox has no UDP/53 or ICMP; reject filtered UDP/53 passthrough. |
| [[ADR-010 Session-Level Trifecta Labels in the MVP]] | Ship session-level trifecta labels sourced from systems of record in the MVP; defer CaMeL-style interpreters and FIDES planners. |
| [[ADR-011 Verified Policy Learning Loop]] | Learn policy via record, mine, SymCC, human PR, shadow, enforce; reject auto-applied LLM-synthesized policy and no learning. |
| [[ADR-012 MCP Servers as Pinned Sandboxed Principals]] | Run MCP servers as pinned, separately sandboxed principals reached by name; reject container gateways (Docker, ToolHive) and Wasm-only (Wassette). |
| [[ADR-013 Seatbelt for macOS MVP with VZ Hedge]] | Use generated Seatbelt profiles on macOS for the MVP with a Virtualization.framework backend as hedge; reject a Network Extension and VM-only. |
| [[ADR-014 Apache-2.0 Endpoint with Commercial ee]] | License everything on the endpoint Apache-2.0 and keep the fleet control plane in a commercial ee/ directory; reject AGPL and closed source. |
| [[ADR-015 Rust for the Endpoint and Custom Proxy]] | Write the whole endpoint in Rust as one static binary and build a custom tokio/hyper/rustls/rcgen proxy (hudsucker as reference); reject Go and Envoy/mitmproxy for the product path. |
| [[ADR-016 macOS M0 Compatibility Exceptions]] | On macOS in M0, keep the per-user temp dir writable and let only profiles that declare it read the login keychain until M1; both announced, audited and time-boxed. |
| [[ADR-017 Landlock Filesystem Layer Required]] | The Landlock filesystem layer is a required Linux layer; only its TCP rules degrade below ABI 4, where the empty netns remains the boundary. |
| [[ADR-018 seccomp Filter Shape for M0]] | Keep the proposed seccomp denials, add io_uring, clone3, x32 and TIOCSTI, and allow socketpair(AF_UNIX) and AF_NETLINK. |
| [[ADR-019 Mandatory Deny-Write List Additions]] | Protect the .git entry itself (rename-and-replant escape), .mcp.json, .envrc, .gemini, .broker and PATH dirs; placeholders for missing names on Linux. |
| [[ADR-020 Brokered Agent Credentials End the Keychain Exception]] | Agents' own credentials are held by brokerd behind sentinels; agent token files are deny-read; the macOS keychain switch of ADR-016 is removed. |
| [[ADR-021 L7 Path Choices for M1]] | Per-session CA only, HTTP/1.1 only, no broker-followed redirects, no cookies on terminated hosts, rule-driven attachment, buffered push inspection, fail-closed force detection. |
| [[ADR-022 Cedar Schema and Engine as Built]] | Compiled schema (Domain/HostCategory, Repo in Host, segmented Path record, net.* admission), Cedar like for ref globs, bounded record mode, conjunctive repo layer; M1 tables only explain denies. |
| [[ADR-023 OCSF and OTLP Export as Built]] | OCSF 1.9.0 classes verified (4001/4002/6003); pull export from the verified chain as NDJSON, HEC or OTLP/HTTP JSON without the OTel SDK; chain hash in every event. |
| [[ADR-024 Formal Gates as Built]] | Gates on cedar-policy-symcc 0.7.0 + cvc5 1.3.1: credential confinement in the policy text, deny-live as fire/approval/force-opt-in proofs, no forced pushes in record mode, I4 proved on a single-set encoding of the conjunction. |
| [[ADR-025 Native Config Exporters as Built]] | `broker policy export` writes Claude Code managed-settings.json and Codex requirements.toml from the enforced policy (verified vendor schemas); no proxy chaining or MCP allowlist yet. |
| [[ADR-026 Shadow Mode as Built]] | `broker policy shadow <file>` evaluates a candidate broker.toml beside the enforced policy in every enforce session (mode `shadow`), logs its verdict per decision and reports what it would change; it never decides. |
| [[ADR-027 Plain Host Grants Carry No L7 Authority]] | A plain `[[egress]]` entry is L4 admission only (no `#any` permit); on a host another rule terminates it allows nothing. Fixes a same-host over-grant. |
| [[ADR-028 M2 Plan Items Built Differently or Deferred]] | M2 task list reconciled: grants compile to policy text so gates can prove them; differential test instead of round-trip; per-file-op decisions, process ancestry, G1, P4, extra ceiling categories, profile tables, broker init, LLM explanations deferred. |
| [[ADR-029 GitHub API Adapter and Session Labels as Built]] | GitHub REST requests map to verbs (verified routes; GraphQL denied); `protocol = "github"` grants verbs on repos; the broker looks up visibility with the bound credential and re-decides; raise-only session labels from API facts stop the toxic flow at the public write. |
| [[ADR-030 MCP Guard as Built]] | Pinned stdio MCP servers: named in user/org policy, reached by an in-sandbox stub via the session proxy, started as their own sandboxed session with sentinel credentials, pinned by a digest of their whole tools list, approved on the host, every tools/call authorized; any change revokes. |
| [[ADR-031 CI Identity as Built]] | A CI runner's OIDC token, verified by brokerd against `[[identity.oidc]]` issuers (RS256, exact issuer and audience), names the session and every audit row; it never reaches the agent or an upstream; unverifiable tokens refuse the launch. |
| [[ADR-032 AWS STS and S3 Adapter as Built]] | S3 grants map each request to s3.get/list/put/delete on a bucket and key prefix or deny it; an `aws_sts` credential mints an AssumeRole session narrowed by a session policy compiled from the same prefixes, and the broker re-signs with SigV4. |
| [[ADR-033 Public-Sink Rule as Built]] | An opt-in `[trifecta]` switch denies writes to repositories not known to be private, pushes, gists and package publishes once a session has read untrusted input (Willison's [A]+[C]). |
| [[ADR-034 Device Login as Built]] | `broker login` runs the OIDC device flow through brokerd; the verified ID token's subject and groups name every new session and audit row; identity and refresh token stay in daemon memory. |
| [[ADR-035 GitHub GraphQL and Host-Wide Read Labels as Built]] | GitHub GraphQL is parsed strictly and mapped to the REST verbs (mutation node IDs resolved by the broker; reads confined to one repository or counted as host-wide); host-wide `github.read` raises `sensitive_read` unless known public. |
| [[ADR-036 Git Fetch Visibility by Anonymous Probe]] | A git fetch of a repository not known to be public raises `sensitive_read`; visibility comes from one anonymous `info/refs` probe per repository per session on the same host. |
| [[ADR-037 Step-Up Approvals as Built]] | A request denied only for want of approval leaves a pending approval naming the exact actions; `broker approvals` shows its authority diff and label provenance, `broker approve` grants it once or for the session from the host; all logged. |
| [[ADR-038 MCP Server Sessions Share Agent Labels]] | A pinned MCP server's session carries the labels of the agent session it was started for: its reads raise the agent's labels, its writes are judged with them, and label rows go on the agent session naming the server's session and request. |
| [[ADR-039 Model API Is Not a Rule-of-Two Sink]] | The agent's model provider API (`model_api = true` on a profile, user or org grant) is not a write destination for the Rule of Two, so the agent keeps its model once both labels are live; repository policy cannot set it. |
| [[ADR-040 Label Sources Beyond the Adapters]] | Maintainer-only GitHub routes are private even on public repositories; more attacker-writable routes; credentialed reads without an adapter and intranet hosts (or `sensitive = true` grants) are sensitive reads; push advertisements and exact-path git probes; pull-request refs fetched over git are untrusted input. |
| [[ADR-041 Kernel Denials on the Audit Record]] | On macOS, Seatbelt denials tagged per session are read from the kernel's own unified-log reports and written as attributed `kernel.denied` rows; Linux kernel denials remain unrecorded. |
| [[ADR-042 Release Packaging as Built]] | `release.yml` builds static musl binaries (cargo-zigbuild), .deb and .rpm (nfpm; AppArmor profile loaded only where the userns gate exists, unloaded with the package, never the sysctl) and an unsigned universal2 macOS build, with SBOMs, checksums, SLSA provenance and keyless cosign on every asset; tags make draft releases only. |
| [[ADR-043 Seccomp Denials Recorded via User Notification]] | On Linux the seccomp deny filter returns `USER_NOTIF`; brokerd always answers EPERM through the listener the shim hands over (never CONTINUE) and writes an attributed `kernel.denied` row per refused syscall; with the listener closed the kernel answers ENOSYS and the launch is refused. |
| [[ADR-044 Grant JWT Deferred Until a Remote Mode Exists]] | The Txn-Token grant JWT and DPoP binding wait for the first mode that runs sandbox and broker on different hosts; every shipped mode (CI included) is one host, where the grant stays policy inside the broker. |
| [[ADR-045 No Seccomp Listeners or Datagram Socket Pairs in the Sandbox]] | An ERRNO filter installed after the shim's listener refuses new seccomp listeners and AF_UNIX datagram socket pairs inside the sandbox: no agent filter can take over the deny filter's notifications, and no datagram can reach host sockets under the read-only root. |
| [[ADR-046 Git Redirection and Shared Agent State Are Not Writable]] | `.git/commondir`, `config.worktree`, `modules/`, `worktrees/` and nested `.git` below the repository are protected (Linux: harmless placeholders; nested repositories quarantined at teardown); symlinked protected names protect their targets; Claude Code's shell snapshots are add-only (macOS) or private (Linux) and its project state is scoped to the session's project. |
| [[ADR-047 MCP Pin Covers What Reaches the Agent]] | A pinned MCP server's digest covers its command by content, the fixed projection of its `initialize` result the relay forwards (instructions included) and every tool; a changed command never starts, a command the agent can write is refused, nothing reaches the agent from an unpinned server, and `broker mcp approve` shows everything in full, escaped. |
| [[ADR-048 No Repositories in the Shared Temp Dir]] | On macOS no session may create a `.git` anywhere in the per-user temp dir outside its own roots there, so no later session started in a scratch directory takes its task repository from an agent-written file; `repo_root` ignores a `.git` another user owns. |
| [[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]] | On macOS teardown finds the session's processes by its own Seatbelt profile (a per-session marker checked with `sandbox_check`) and by ancestry, stops them all, then kills them, so a process that called `setsid()` does not outlive `session.stop`. |
| [[ADR-050 Execution Contract for Schedulers]] | Schedulers run work through `broker exec` and the versioned, strictly parsed `broker.exec/v1` contract: a request names a policy digest and selects egress entries, credentials and MCP servers the user policy already holds (it can only narrow); deadline, cancellation and per-process limits are enforced or refused; `broker capabilities` reports what a host runs. |
| [[ADR-051 MCP Tool Allowlists and Per-Call Approvals]] | An MCP server can expose only `tools.allow`, and every call to a `tools.approve` tool waits for a human's approval of that exact call: read-only research agents with approved interventions. |
| [[ADR-052 External Restriction Overlay]] | `restrictions.json` (`broker.restrictions/v1`), for AegisQ to issue, compiles to Cedar forbids on resolve and connect: it only narrows, never grants, refuses every session when broken, and is on every session's record. |
| [[ADR-053 Evidence Export for Product Consoles]] | `broker evidence` (`broker.evidence/v1`) lists per-session ids, digests, states, decision counts, hosts, MCP tools, approvals and credential ids for IntelligenceOS Studio, copied field by field: no credential value, body or argument passes through. |
| [[ADR-054 TLS Provider aws-lc-rs]] | The TLS provider moves from ring to aws-lc-rs with rustls's default groups; each terminated leg records its own negotiated group; no quantum-safe, FIPS or compliance claim; no AegisQ dependency; the build needs a C compiler. |
| [[ADR-055 Effective-Policy Identity in the Execution Contract]] | broker.exec/v1 gains optional restrictions_digest and effective_policy_digest and broker exec --plan; one identity covers host policy, overlay, repository layer, grants, tier and limits; a launch whose identity changed after planning is refused; result, audit and evidence name the identity enforced; policy_digest keeps its meaning. |
| [[ADR-056 Aggregate Session Limits via Delegated cgroup v2]] | On Linux, broker exec sessions get kernel-enforced whole-session limits (session_memory_bytes, processes, cpu_millicores) from a cgroup v2 subtree delegated to brokerd's user via systemd-run --user --scope -p Delegate=yes; each written and read back; undelegated controls are reported unsupported and refused; per-process rlimits unchanged; macOS refuses aggregate limits; I/O, storage quotas and network budgets are not provided. |
| [[ADR-057 Delegated Capabilities and Bound Approvals]] | broker.capability/v1: host-issued, short-lived capabilities held by named principals; delegation only narrows (grants, ceilings, tiers, validity, depth); revocation cascades and ends running sessions; broker exec admits within a named capability; step-up approvals bound to principal, session, operation, policy identity and an expiry. |
| [[ADR-058 Restrictive Policy Composition]] | broker.restrictions/v2: workload-persistent restrictions bind every request, reroute, fallback and relocation; request-specific data-policy decisions (broker.data-policy/v1: payload manifest, a route checked as one chain, AegisQ Option B obligations) travel with the request and survive reroute and kill-switch fallback by union (AegisQ I-24); every obligated request is refused until enforcement and evidence authentication are approved; omission denies where required; static synthetic only; pending joint review. |

## Where the value is

- [[ADR-001 Value Lives in the Broker]] — Put the product's value in the broker (policy, minting, semantics, audit, learning), not in a new isolation primitive, because isolation is mature and shipped by incumbents.
- [[ADR-014 Apache-2.0 Endpoint with Commercial ee]] — License everything on the endpoint Apache-2.0 and keep the fleet control plane in a commercial ee/ directory; reject AGPL and closed source.

## Isolation and platform

- [[ADR-002 OS Process Sandbox by Default with VM Hard Tier]] — Default to the OS process sandbox (Seatbelt; bwrap+seccomp+Landlock) with a microVM as opt-in hard tier, rejecting microVM-by-default and containers.
- [[ADR-013 Seatbelt for macOS MVP with VZ Hedge]] — Use generated Seatbelt profiles on macOS for the MVP with a Virtualization.framework backend as hedge; reject a Network Extension and VM-only.

## Network path

- [[ADR-003 Topology-Enforced Egress]] — Enforce egress by topology (no NIC or loopback-only plus UDS or vsock), rejecting HTTP_PROXY-only and eBPF-redirect-only designs.
- [[ADR-004 Selective TLS Termination with Per-Session CA]] — Terminate TLS only for hosts with credentials or L7 rules using a per-session CA; splice everything else at L4; rejecting MITM-everything and SNI-only.
- [[ADR-006 Deny Unmatched L7 Requests]] — Within an allowed domain, method and path rules are authorization: unmatched L7 requests are denied, rejecting Vercel's pass-without-credential semantics.
- [[ADR-009 Broker-Only DNS Resolution]] — Resolve all names in the broker; the sandbox has no UDP/53 or ICMP; reject filtered UDP/53 passthrough.

## Credentials and grants

- [[ADR-005 Mint Credentials Per Task]] — Mint per-task credentials wherever providers allow and fall back to static sentinel swap; reject static-swap-only and env-var secrets.
- [[ADR-008 Grant Representation as Entities and Txn-Token JWT]] — Represent grants as Cedar entities inside the broker and as a Txn-Token-shaped DPoP-bound JWT across hosts, with Biscuit later for sub-agents; reject Macaroons or Biscuit from day one and opaque handles only.

## Policy

- [[ADR-007 Cedar with a TOML Front-End]] — Use Cedar (Lean-verified, SymCC-analyzable, µs latency, agent-gateway precedent) behind a small TOML layer; reject OPA/Rego, Progent JSON-Schema, Invariant rules and a custom DSL.
- [[ADR-010 Session-Level Trifecta Labels in the MVP]] — Ship session-level trifecta labels sourced from systems of record in the MVP; defer CaMeL-style interpreters and FIDES planners.
- [[ADR-011 Verified Policy Learning Loop]] — Learn policy via record, mine, SymCC, human PR, shadow, enforce; reject auto-applied LLM-synthesized policy and no learning.

## MCP

- [[ADR-012 MCP Servers as Pinned Sandboxed Principals]] — Run MCP servers as pinned, separately sandboxed principals reached by name; reject container gateways (Docker, ToolHive) and Wasm-only (Wassette).

## Implementation

- [[ADR-015 Rust for the Endpoint and Custom Proxy]] — Write the whole endpoint in Rust as one static binary and build a custom tokio/hyper/rustls/rcgen proxy (hudsucker as reference); reject Go and Envoy/mitmproxy for the product path.

## Built during M0

- [[ADR-016 macOS M0 Compatibility Exceptions]] — On macOS in M0, keep the per-user temp dir writable and let only profiles that declare it read the login keychain until M1; both announced, audited and time-boxed.
- [[ADR-017 Landlock Filesystem Layer Required]] — The Landlock filesystem layer is a required Linux layer; only its TCP rules degrade below ABI 4, where the empty netns remains the boundary.
- [[ADR-018 seccomp Filter Shape for M0]] — Keep the proposed seccomp denials, add io_uring, clone3, x32 and TIOCSTI, and allow socketpair(AF_UNIX) and AF_NETLINK.
- [[ADR-019 Mandatory Deny-Write List Additions]] — Protect the .git entry itself (rename-and-replant escape), .mcp.json, .envrc, .gemini, .broker and PATH dirs; placeholders for missing names on Linux.

## Built during M1

- [[ADR-020 Brokered Agent Credentials End the Keychain Exception]] — Agents' own credentials are held by brokerd behind sentinels; agent token files are deny-read; the macOS keychain switch of ADR-016 is removed.
- [[ADR-021 L7 Path Choices for M1]] — Per-session CA only, HTTP/1.1 only, no broker-followed redirects, no cookies on terminated hosts, rule-driven attachment, buffered push inspection, fail-closed force detection.

## Built during M2

- [[ADR-022 Cedar Schema and Engine as Built]] — Compiled schema (Domain/HostCategory, Repo in Host, segmented Path record, net.* admission), Cedar like for ref globs, bounded record mode, conjunctive repo layer; M1 tables only explain denies.
- [[ADR-023 OCSF and OTLP Export as Built]] — OCSF 1.9.0 classes verified (4001/4002/6003); pull export from the verified chain as NDJSON, HEC or OTLP/HTTP JSON without the OTel SDK; chain hash in every event.
- [[ADR-024 Formal Gates as Built]] — Gates on cedar-policy-symcc 0.7.0 + cvc5 1.3.1: credential confinement in the policy text, deny-live as fire/approval/force-opt-in proofs, no forced pushes in record mode, I4 proved on a single-set encoding of the conjunction.
- [[ADR-025 Native Config Exporters as Built]] — `broker policy export` writes Claude Code managed-settings.json and Codex requirements.toml from the enforced policy (verified vendor schemas); no proxy chaining or MCP allowlist yet.
- [[ADR-026 Shadow Mode as Built]] — `broker policy shadow <file>` evaluates a candidate broker.toml beside the enforced policy in every enforce session (mode `shadow`), logs its verdict per decision and reports what it would change; it never decides.
- [[ADR-027 Plain Host Grants Carry No L7 Authority]] — A plain `[[egress]]` entry is L4 admission only (no `#any` permit); on a host another rule terminates it allows nothing. Fixes a same-host over-grant.
- [[ADR-028 M2 Plan Items Built Differently or Deferred]] — M2 task list reconciled: grants compile to policy text so gates can prove them; differential test instead of round-trip; per-file-op decisions, process ancestry, G1, P4, extra ceiling categories, profile tables, broker init, LLM explanations deferred.

## Built during M3

- [[ADR-029 GitHub API Adapter and Session Labels as Built]] — GitHub REST requests map to verbs (verified routes; GraphQL denied); `protocol = "github"` grants verbs on repos; the broker looks up visibility with the bound credential and re-decides; raise-only session labels from API facts stop the toxic flow at the public write.
- [[ADR-030 MCP Guard as Built]] — Pinned stdio MCP servers: named in user/org policy, reached by an in-sandbox stub via the session proxy, started as their own sandboxed session with sentinel credentials, pinned by a digest of their whole tools list, approved on the host, every tools/call authorized; any change revokes.
- [[ADR-031 CI Identity as Built]] — A CI runner's OIDC token, verified by brokerd against `[[identity.oidc]]` issuers (RS256, exact issuer and audience), names the session and every audit row; it never reaches the agent or an upstream; unverifiable tokens refuse the launch.
- [[ADR-032 AWS STS and S3 Adapter as Built]] — S3 grants map each request to s3.get/list/put/delete on a bucket and key prefix or deny it; an `aws_sts` credential mints an AssumeRole session narrowed by a session policy compiled from the same prefixes, and the broker re-signs with SigV4.
- [[ADR-033 Public-Sink Rule as Built]] — An opt-in `[trifecta]` switch denies writes to repositories not known to be private, pushes, gists and package publishes once a session has read untrusted input (Willison's [A]+[C]).
- [[ADR-034 Device Login as Built]] — `broker login` runs the OIDC device flow through brokerd; the verified ID token's subject and groups name every new session and audit row; identity and refresh token stay in daemon memory.
- [[ADR-035 GitHub GraphQL and Host-Wide Read Labels as Built]] — GitHub GraphQL is parsed strictly and mapped to the REST verbs (mutation node IDs resolved by the broker; reads confined to one repository or counted as host-wide); host-wide `github.read` raises `sensitive_read` unless known public.
- [[ADR-036 Git Fetch Visibility by Anonymous Probe]] — A git fetch of a repository not known to be public raises `sensitive_read`; visibility comes from one anonymous `info/refs` probe per repository per session on the same host.
- [[ADR-037 Step-Up Approvals as Built]] — A request denied only for want of approval leaves a pending approval naming the exact actions; `broker approvals` shows its authority diff and label provenance, `broker approve` grants it once or for the session from the host; all logged.
- [[ADR-038 MCP Server Sessions Share Agent Labels]] — A pinned MCP server's session carries the labels of the agent session it was started for: its reads raise the agent's labels, its writes are judged with them, and label rows go on the agent session naming the server's session and request.
- [[ADR-039 Model API Is Not a Rule-of-Two Sink]] — The agent's model provider API (`model_api = true` on a profile, user or org grant) is not a write destination for the Rule of Two, so the agent keeps its model once both labels are live; repository policy cannot set it.
- [[ADR-040 Label Sources Beyond the Adapters]] — Maintainer-only GitHub routes are private even on public repositories; more attacker-writable routes; credentialed reads without an adapter and intranet hosts (or `sensitive = true` grants) are sensitive reads; push advertisements and exact-path git probes; pull-request refs fetched over git are untrusted input.
- [[ADR-041 Kernel Denials on the Audit Record]] — On macOS, Seatbelt denials tagged per session are read from the kernel's own unified-log reports and written as attributed `kernel.denied` rows; Linux kernel denials remain unrecorded.
- [[ADR-043 Seccomp Denials Recorded via User Notification]] — On Linux the seccomp deny filter returns `USER_NOTIF`; brokerd always answers EPERM through the listener the shim hands over (never CONTINUE) and writes an attributed `kernel.denied` row per refused syscall; with the listener closed the kernel answers ENOSYS and the launch is refused.
- [[ADR-044 Grant JWT Deferred Until a Remote Mode Exists]] — The Txn-Token grant JWT and DPoP binding wait for the first mode that runs sandbox and broker on different hosts; every shipped mode (CI included) is one host, where the grant stays policy inside the broker.
- [[ADR-045 No Seccomp Listeners or Datagram Socket Pairs in the Sandbox]] — An ERRNO filter installed after the shim's listener refuses new seccomp listeners and AF_UNIX datagram socket pairs inside the sandbox: no agent filter can take over the deny filter's notifications, and no datagram can reach host sockets under the read-only root.
- [[ADR-046 Git Redirection and Shared Agent State Are Not Writable]] — `.git/commondir`, `config.worktree`, `modules/`, `worktrees/` and nested `.git` below the repository are protected (Linux: harmless placeholders; nested repositories quarantined at teardown); symlinked protected names protect their targets; Claude Code's shell snapshots are add-only (macOS) or private (Linux) and its project state is scoped to the session's project.
- [[ADR-047 MCP Pin Covers What Reaches the Agent]] — A pinned MCP server's digest covers its command by content, the fixed projection of its `initialize` result the relay forwards (instructions included) and every tool; a changed command never starts, a command the agent can write is refused, nothing reaches the agent from an unpinned server, and `broker mcp approve` shows everything in full, escaped.
- [[ADR-048 No Repositories in the Shared Temp Dir]] — On macOS no session may create a `.git` anywhere in the per-user temp dir outside its own roots there, so no later session started in a scratch directory takes its task repository from an agent-written file; `repo_root` ignores a `.git` another user owns.
- [[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]] — On macOS teardown finds the session's processes by its own Seatbelt profile (a per-session marker checked with `sandbox_check`) and by ancestry, stops them all, then kills them, so a process that called `setsid()` does not outlive `session.stop`.
- [[ADR-050 Execution Contract for Schedulers]] — Schedulers run work through `broker exec` and the versioned, strictly parsed `broker.exec/v1` contract: a request names a policy digest and selects egress entries, credentials and MCP servers the user policy already holds (it can only narrow); deadline, cancellation and per-process limits are enforced or refused; `broker capabilities` reports what a host runs.
- [[ADR-051 MCP Tool Allowlists and Per-Call Approvals]] — An MCP server can expose only `tools.allow`, and every call to a `tools.approve` tool waits for a human's approval of that exact call: read-only research agents with approved interventions.
- [[ADR-052 External Restriction Overlay]] — `restrictions.json` (`broker.restrictions/v1`), for AegisQ to issue, compiles to Cedar forbids on resolve and connect: it only narrows, never grants, refuses every session when broken, and is on every session's record.
- [[ADR-053 Evidence Export for Product Consoles]] — `broker evidence` (`broker.evidence/v1`) lists per-session ids, digests, states, decision counts, hosts, MCP tools, approvals and credential ids for IntelligenceOS Studio, copied field by field: no credential value, body or argument passes through.
- [[ADR-054 TLS Provider aws-lc-rs]] — The TLS provider moves from ring to aws-lc-rs with rustls's default groups; each terminated leg records its own negotiated group; no quantum-safe, FIPS or compliance claim; no AegisQ dependency; the build needs a C compiler.
- [[ADR-055 Effective-Policy Identity in the Execution Contract]] — broker.exec/v1 gains optional restrictions_digest and effective_policy_digest and broker exec --plan; one identity covers host policy, overlay, repository layer, grants, tier and limits; a launch whose identity changed after planning is refused; result, audit and evidence name the identity enforced; policy_digest keeps its meaning.
- [[ADR-056 Aggregate Session Limits via Delegated cgroup v2]] — On Linux, broker exec sessions get kernel-enforced whole-session limits (session_memory_bytes, processes, cpu_millicores) from a cgroup v2 subtree delegated to brokerd's user via systemd-run --user --scope -p Delegate=yes; each written and read back; undelegated controls are reported unsupported and refused; per-process rlimits unchanged; macOS refuses aggregate limits; I/O, storage quotas and network budgets are not provided.
- [[ADR-057 Delegated Capabilities and Bound Approvals]] — broker.capability/v1: host-issued, short-lived capabilities held by named principals; delegation only narrows (grants, ceilings, tiers, validity, depth); revocation cascades and ends running sessions; broker exec admits within a named capability; step-up approvals bound to principal, session, operation, policy identity and an expiry.
- [[ADR-058 Restrictive Policy Composition]] — broker.restrictions/v2: workload-persistent restrictions bind every request, reroute, fallback and relocation; request-specific data-policy decisions (broker.data-policy/v1: payload manifest, a route checked as one chain, AegisQ Option B obligations) travel with the request and survive reroute and kill-switch fallback by union (AegisQ I-24); every obligated request is refused until enforcement and evidence authentication are approved; omission denies where required; static synthetic only; pending joint review.

## Built during M4

- [[ADR-042 Release Packaging as Built]] — `release.yml` builds static musl binaries (cargo-zigbuild), .deb and .rpm (nfpm; AppArmor profile loaded only where the userns gate exists, unloaded with the package, never the sysctl) and an unsigned universal2 macOS build, with SBOMs, checksums, SLSA provenance and keyless cosign on every asset; tags make draft releases only.

## How this section connects

- Decisions implement the architecture in [[MOC Architecture]] and are justified by [[MOC Landscape]], [[MOC Research]] and [[MOC Threat Model]].
- Residual risk each decision accepts is tracked in [[Risk Register]].
