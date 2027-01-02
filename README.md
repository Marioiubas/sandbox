# sandbox

A vendor-neutral egress and credential broker plus sandbox for AI coding
agents: capability-based sandboxing for autonomous agents.

`broker run -- claude` (or `codex`, `gemini`, any command) starts the agent
inside the operating system's own sandbox (Seatbelt on macOS; bubblewrap with
no network interface, Landlock and seccomp on Linux) and makes the broker's
egress proxy the only way out. The proxy canonicalises every destination
once, resolves DNS itself, enforces a host allowlist and writes every
decision to a hash-chained audit log outside the sandbox.

It limits what a hijacked agent can reach to the task's grants and records
every decision. It does **not** stop an injected agent from misusing
authority the task legitimately holds. See
[`code/docs/threat-model.md`](code/docs/threat-model.md).

## Repository layout

- The top level is an Obsidian vault: the design record (threat model,
  architecture, invariants I1-I9, milestones, decisions). Start at
  [`00 Home.md`](00%20Home.md); the build contract is [`CLAUDE.md`](CLAUDE.md).
- [`code/`](code/) is the product: an Apache-2.0 Rust workspace.

## Status

**There is no release yet, and none of this has had an outside security
review.** AI agents wrote most of the code and reviewed it.

- The milestones M0 to M3 (contained run, secrets outside, policy and
  learning, CI identity and MCP) are implemented and tested on macOS 15 and
  26 and on Ubuntu 22.04 and 24.04. M0, M2 and M3 still wait for checks that
  need outside accounts.
- M4 (harden and ship) is open. What each release gate has as evidence and
  what is missing is in the
  [evidence matrix](90-build/evaluation/M4%20Release-Gate%20Evidence%20Matrix.md).
- What holds on which platform, and what is never claimed:
  [platform guarantees](code/docs/PLATFORM_GUARANTEES.md).
- What each later phase added: [roadmap](code/docs/SANDBOX_MASTER_ROADMAP.md).

## Quick start

```sh
cd code
cargo build --release --workspace --bins
./target/release/broker doctor          # every isolation layer, per host
./target/release/broker run -- claude   # built-in claude-code profile
./target/release/broker why <request-id>
./target/release/broker audit verify
./target/release/broker learn -- claude        # record mode, bounded by the ceiling
./target/release/broker suggest --out learned.toml
./target/release/broker policy status          # repository policy approval
./target/release/broker policy check --baseline old.toml   # formal gates (needs cvc5 1.3.1)
./target/release/broker audit export --format ocsf
```

On Ubuntu 23.10 to 25.10, copy the three programs to `/usr/local/bin` and
install `code/packaging/apparmor/broker`, so the broker may create user
namespaces ([laptop guide](code/docs/deployment/laptop.md)). Grants live in
`~/.config/broker/broker.toml` ([policy reference](code/docs/policy-reference.md)).

## Tests

```sh
cd code
cargo build --workspace --bins
cargo test --workspace
```

The conformance suite runs deterministic probes inside real sessions
(name resolution, IP literals, alternate protocols, proxy bypass,
filesystem, credential exposure, planted keys, redirects, Host/SNI
mismatch, HTTP framing, git push scoping against a fake GitHub) plus
invariant tests, and replays the public bypass corpus in
`code/tests/bypass-corpus/` through every ingress mode. The end-to-end
check `code/tests/e2e/fix_failing_test.sh claude` needs a logged-in Claude
Code.
