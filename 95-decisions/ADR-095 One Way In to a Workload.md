---
title: "ADR-095 One Way In to a Workload"
aliases: ["ADR-095", "inbound", "inbound/v1", "--inbound-fd"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, platform/linux, invariant/i2]
status: built
confidence: medium
created: 2027-01-02
updated: 2027-01-02
summary: "A `broker exec` request may name one port its workload is reached at. The scheduler hands over a listening Unix socket; a process of the sandbox passes its connections to that port on the sandbox's own loopback. Linux, broker tier only, and off unless `[inbound] allow = true` in `broker.toml`. The workload can open no connection it could not open before, but what it answers leaves past the egress rules. So a request under a restriction overlay, data-policy decisions or a delegated capability has no way in."
related: ["[[ADR-003 Topology-Enforced Egress]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-058 Restrictive Policy Composition]]", "[[ADR-085 Tenants on One Host]]", "[[I2 Fail-Closed Launch]]", "[[I4 Repo Policy Only Narrows]]", "[[I8 No Flag Disables Isolation]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[Sandbox Launcher]]", "[[Trifecta Session Labels]]", "[[Threat Model Non-Goals]]", "[[Risk Register]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/execspec/src/inbound.rs", "code/crates/brokerd/src/inbound.rs", "code/crates/launcher/src/backends/linux/inner/inbound.rs", "code/crates/launcher/src/backends/linux/inner/helper.rs", "code/tests/conformance/tests/m26_inbound.rs"]
---

# ADR-095 One Way In to a Workload

> Where the host's policy says so, whoever connects to the scheduler's socket reaches one port inside the sandbox.

## Status

Built. An AI agent wrote it, and a second one read it for faults (see the build log). No person has reviewed it.

## Context

ComputeMesh runs services: programs that listen on a port and answer. Until now it could not run one in the sandbox. On Linux a session has a network of its own with nothing but loopback, so nobody outside can connect to it ([[ADR-003 Topology-Enforced Egress]]).

An answer is also a way out. A service that answers a stranger sends data past every `[[egress]]` rule, and the broker sees none of it. This is therefore an exception to "the broker's proxy is the only way out", and not a small one.

On macOS there is no network per session. Tried on macOS 26.5.2: a Seatbelt rule that lets a program listen on one loopback port also lets it listen on every address of the Mac, and another machine on the same network could connect. Two stricter spellings of the rule refused every listen.

## Decision

1. **The request names a port:** `"inbound": {"port": N}`, 1024 to 65535 and not the bridge's (3128). One port.
2. **The scheduler hands over a listening Unix socket:** `broker exec --inbound-fd N`. Who can connect to it is the scheduler's to decide. The broker opens no port on the host.
3. **A process of the sandbox passes connections on** to `127.0.0.1:N` of the sandbox's own network. It is started before Landlock and seccomp, as the bridge is; it is not dumpable, so the workload cannot take its descriptors; the workload never holds the socket. It ends with the sandbox, and with a shim that started no workload. At most 512 connections at once; further ones wait. One thread serves them all: helpers count towards the session's limit on processes, and callers must not be able to use that up.
4. **The first byte tells** whether something listens at the port (`1`) or nothing does (`0`, then the end). It does not say that the workload answers: the kernel takes a connection for a program that hangs. Connecting to the socket succeeds either way, so without it a health check would pass for a workload that never listened.
5. **Off by default.** It needs `[inbound] allow = true` in the user's or the organisation's `broker.toml`, and `inbound = true` for a tenant where there are tenants. A repository's policy that has the section is refused.
6. **Not together with rules that name the only places data may go.** With a restriction overlay, of the host or of the request, or with data-policy decisions, the request is refused. None of these can express "and whoever connects". A delegated capability cannot hold a way in either.
7. **The session starts with the labels `untrusted_input` and `external_effect`** ([[Trifecta Session Labels]]): anyone who connects can say something to it, and gets an answer.
8. **Linux in the broker tier only.** Every other backend refuses the launch. `broker capabilities` lists `inbound/v1` only where a request could use it: the host can, its policy allows it and no overlay applies.
9. **The port is part of the effective-policy identity** and of the `session.start` row. A request without one keeps its identity.

The refusals are `inbound_unsupported` (this host cannot) and `inbound_denied` (its policy does not allow it). A request without a socket, a socket without a request, and anything but a listening Unix stream socket are `invalid_request`.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Give the sandbox a network interface | It would be a way out as well as in, and the topology would no longer enforce egress. |
| The broker listens on a TCP port itself | It would decide who may connect, which the scheduler knows and the broker does not. |
| The workload gets the listening socket itself (socket activation) | It would hold a socket of the host, and most programs cannot take one. |
| Brokerd passes the traffic on and reads it | It would need to parse whatever the service speaks. It is possible later for HTTP; nothing here stands in the way. |
| Allow it on macOS with the loopback rule | The workload could listen on every address of the Mac. |

## Consequences

- **What the workload answers is not judged and not recorded.** The record says that a way in was open, on which port, and not who used it or for what. A service that reads secrets it was granted can hand them to whoever asks.
- Every caller looks local to the workload: it sees `127.0.0.2`. A program that trusts all of 127.0.0.0/8 trusts all of them. Not `127.0.0.1`, because from there the kernel can give a connection the very port it goes to: where nothing listens, it then reaches itself, and the caller hears `1`.
- The workload's own processes still cannot connect to each other over TCP where Landlock has ABI 4 or newer.
- The process that passes connections on counts towards the session's limits on processes (one, whatever the number of callers) and memory.
- A repository's policy that narrows `[[egress]]` does not close the way in: whether there is one is the host's decision alone.
- A socket inside the workspace could be replaced by the workload, and callers would then reach another socket of the host. The contract says to keep it outside.
- Callers that stay connected and say nothing use up the 512. The scheduler's side has to limit them.
- Managed governance has no rule for it yet. An organisation that wants it off must manage `broker.toml`.

## Invariants affected

- [[I2 Fail-Closed Launch]]: upheld. A way in that cannot be started refuses the launch: the shim waits until each helper says that it runs.
- [[I4 Repo Policy Only Narrows]]: upheld; the section is refused in repository policy.
- [[I8 No Flag Disables Isolation]]: `--inbound-fd` opens nothing by itself: policy and request must both allow it. No layer is skipped. The test that lists the options of `broker exec` now lists it.
- [[I9 Hash-Chained Audit Outside the Sandbox]]: what is decided, the launch, is on record. Single connections are not.
- [[ADR-003 Topology-Enforced Egress]] is no invariant of its own, but this is an exception to it where the host's policy asks for one.

## Tests

- `m26_inbound`: a caller is told that nothing listens yet, then 100 callers at once are served; the workload holds no socket; port and labels are on record; once the scheduler is gone nobody can connect. It is off without the policy, and a way in that fails refuses the launch. Seven requests that do not fit are refused and run nothing. From inside, the internet, the host's loopback, the metadata address, the scheduler's socket and the helpers' descriptors and memory stay out of reach. On macOS it is refused and not offered.
- `launcher`: a connection with each side ending first, 3 MB there and back; a caller that leaves, and one that has only said everything; a caller beyond the limit waits; 40,000 callers where nothing listens all hear so; 60 callers cost no process; a helper that cannot run is an error of the start; both helpers end with a shim that started no agent.
- `brokerd::inbound`, `tenants`, `repo_policy`, `execspec`: who may have one, what is handed over, the identity, the bounds.

## Relationships

- decided-by:: M4 build
- motivated-by:: [[ADR-050 Execution Contract for Schedulers]]
- depends-on:: [[ADR-003 Topology-Enforced Egress]]

## Build log

- 2027-01-02: created and built.
- 2027-01-02: **read by a second AI agent.** It found no way out and no way in without the policy. Repaired: each caller took two threads of the session's limit on processes, and at the limit the bridge ended for good, so callers could take the workload's egress away; a helper that failed after its second fork went unnoticed; the false `1` described above; a caller that had closed could keep its place; a descriptor that another process could inherit for a moment. What the first byte means was overstated.
- 2027-01-02: **measured** on a Mac mini of 2012 (Ubuntu 26.04, unoptimised build), through the sandbox, without a scheduler: a new connection with its answer 0.28 ms (median of 300), one stream 1.2 GB/s; beside 400 idle callers 1.4 ms and 156 MB/s.
