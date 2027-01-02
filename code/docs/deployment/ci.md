# Running the broker in CI (GitHub Actions)

In CI the broker runs the agent the same way as on a laptop, and the
session is attributed to the workflow run: the runner's OIDC identity token
names it. The agent never sees the job's secrets, the runner's tokens or the
token `actions/checkout` stores in `.git/config`.

Before it starts the agent, the action takes that token out of every git
configuration in the workspace, submodules and nested checkouts included, and
removes the credential file that newer versions of `actions/checkout` keep in
`$RUNNER_TEMP`, or the private key if you gave it `ssh-key`. Later steps of the job that use git's stored login have to log
in again. If a token is still there, or git would still send one from the
user's or the system's configuration, the step fails and no agent starts.

## Job setup

```yaml
permissions:
  contents: read
  id-token: write            # the runner's identity token
steps:
  - uses: actions/checkout@v4
  # 1. Install broker, brokerd and broker-sandbox-shim on PATH, outside the
  #    workspace (the broker refuses binaries the agent could overwrite).
  # 2. On Ubuntu 24.04 runners, allow bubblewrap's user namespace:
  #    install packaging/apparmor/broker (see the laptop guide). Ubuntu
  #    26.04 runners need nothing here.
  # 3. Write broker.toml into BROKER_HOME, outside the workspace (below).
  - uses: <owner>/<repo>/code/integrations/github-action@<ref>
    with:
      command: claude -p "fix the failing test"
      audience: broker
```

`BROKER_HOME/config/broker.toml` must trust the runner's issuer, and holds
the job's grants and credential sources like any policy:

```toml
version = 1

[[identity.oidc]]
issuer = "https://token.actions.githubusercontent.com"
audience = "broker"
```

Credentials the agent needs come from the broker, not from the job's
environment: reference CI secrets in `brokerd`'s environment with
`env:NAME` (they reach the broker, not the agent), or mint them with
`github_app` or `aws_sts` issuers.

## Runners that reach GitHub through a local forwarder

Since December 2026 some GitHub-hosted Linux runners resolve
`api.github.com` to `127.0.0.2`, where a forwarder of the runner listens
(actions/runner-images#15583). The broker refuses it there: an address that
is not public has to be granted, and `broker why` shows `loopback_addr` and
the address. Which runner a job gets is chance, so such a job fails now and
then. Grant the class for that host, and only on such a runner:

```toml
[[egress]]
host = "api.github.com"
allow_addr_classes = ["loopback"]   # only where it resolves to 127.0.0.2
```

(`getent ahosts api.github.com` before the job's `broker run` tells; this
repository's `real-mcp` job does so.) The upstream's certificate is still
checked for `api.github.com`, by the broker where it terminates TLS and
otherwise by the client, so another service of the runner cannot answer in
its place.

## What the action does

It removes the persisted checkout token from `.git/config`, asks the
runner for an OIDC token for `audience`, and passes it to `broker run`
outside the agent's environment. The daemon verifies it (RS256 signature
with GitHub's published keys, exact issuer and audience, not expired). The
session and every audit row are then attributed to its subject, and
`session.start` records the claims (repository, ref, workflow, run ID). A
token that does not verify stops the job.

Attribution checks should use the `repository` and `run_id` claims: the
subject's format varies (some repositories' subjects embed owner and
repository IDs).

## After the run

`broker audit query --kind session.start --json` lists the session with
its identity; `broker audit export` sends rows to a SIEM (OCSF). The audit
database is in `BROKER_HOME/state/` if you want to keep it as an artifact.

This repository's own `ci-mode` job runs a scripted agent against an
attacker-written issue (`code/tests/e2e/ci_untrusted_issue/`) and checks
that no runner token, job secret or checkout token is visible to it.
