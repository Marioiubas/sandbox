---
title: "ADR-094 The Broker's Profile Claims Only the Broker"
aliases: ["ADR-094", "broker AppArmor profile"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/supply-chain, platform/linux, invariant/i2]
status: built
confidence: medium
created: 2027-01-01
updated: 2027-01-01
summary: "Ubuntu 26.04 ships its own AppArmor profile for /usr/bin/bwrap. The package's `broker-bwrap` claimed the same path, and the kernel uses neither of two profiles that claim one program: every sandbox was refused, and bwrap failed for every other program on the host. The package now ships a profile for `broker` and `brokerd` only. A bwrap they start keeps it where no profile claims bwrap, and gets the distribution's where one does. `broker doctor` names a conflict and the file to remove. CI runs on Ubuntu 26.04 too."
related: ["[[ADR-042 Release Packaging as Built]]", "[[bubblewrap]]", "[[I2 Fail-Closed Launch]]", "[[Sandbox Launcher]]", "[[Risk Register]]", "[[MOC Decisions]]"]
sources: ["https://github.com/torvalds/linux/blob/v7.0/security/apparmor/domain.c"]
superseded_by:
code: ["code/packaging/apparmor/broker", "code/packaging/apparmor/broker-bwrap", "code/packaging/nfpm.yaml", "code/packaging/scripts/postinstall.sh", "code/packaging/scripts/preremove.sh", "code/crates/launcher/src/backends/linux/apparmor.rs", ".github/workflows/ci.yml", ".github/workflows/release.yml"]
---

# ADR-094 The Broker's Profile Claims Only the Broker

> The package grants a user namespace to its own programs, and leaves `/usr/bin/bwrap` to the distribution.

## Status

Built. An AI agent wrote it. CI and the release workflow's package test passed on Ubuntu 24.04 and 26.04 ([run 53286959027](https://github.com/Marioiubas/sandbox/actions/runs/53286959027)). No person has reviewed it.

## Context

Ubuntu refuses unprivileged user namespaces unless an AppArmor profile allows them ([[bubblewrap]]). [[ADR-042 Release Packaging as Built]] shipped `broker-bwrap`, a profile for `/usr/bin/bwrap`. Ubuntu 24.04 has none of its own.

Ubuntu 26.04 has one: `/etc/apparmor.d/bwrap-userns-restrict`, in the package `apparmor`. When two profiles match a program equally well, the kernel reports "conflicting profile attachments" and attaches neither ([`find_attach`, Linux 7.0](https://github.com/torvalds/linux/blob/v7.0/security/apparmor/domain.c)). Measured on GitHub's ubuntu-26.04 on 2027-01-01, with Sandbox `1893840` and `60b4208`:

| Profiles for `/usr/bin/bwrap` | Sandbox |
|---|---|
| Ubuntu's | works |
| Ubuntu's and `broker-bwrap` | refused: `bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted` |
| Ubuntu's, after `broker-bwrap` was removed | works |

The broker failed closed ([[I2 Fail-Closed Launch]]). But bwrap failed for every program on the host, and `broker doctor` advised installing the profile that was the cause. An upgrade from 24.04 to 26.04 with the package installed led to the same.

## Decision

1. **The package's profile is for `broker` and `brokerd`**, in `/usr/bin` or `/usr/local/bin`: `/etc/apparmor.d/broker`, `userns` and otherwise unconfined. It claims nothing that another package owns.
2. **bwrap needs no rule of ours.** When an unconfined profile starts a program that no profile claims, the program keeps that profile (`profile_transition`, Linux 6.8 and 7.0): so on 24.04 bwrap gets `userns` from the broker. Where a profile claims bwrap, it applies, as for any other program.
3. **`broker doctor` names a conflict:** both files, and the command that removes the old one. It also warns when the broker itself works, because other programs then do not. It reads `/etc/apparmor.d`, which needs no root. What it reads changes the message only; whether the sandbox works is still measured.
4. **`broker-bwrap` stays in the repository** for a broker that runs from a build directory on Ubuntu 23.10 to 25.10, as in CI. No package or archive contains it. CI installs it only where bwrap fails without it.
5. **CI runs the tests on Ubuntu 26.04,** and the release workflow's package test runs on 24.04 and 26.04, both architectures.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Keep `broker-bwrap`, and install it only where bwrap fails without it | The check is made once. The file stays when the host is upgraded to 26.04, and breaks bwrap there until somebody removes it. |
| Load the profile conditionally and keep the file in `/etc/apparmor.d` | AppArmor loads every file there at boot. |
| Ship no profile and document the steps | On 24.04 the package would not work after the install. |

## Consequences

- On 24.04 only the broker can use bwrap this way. Before, every program could.
- Everything the broker starts outside the sandbox may create user namespaces too. Before, it could do so through bwrap.
- Programs installed elsewhere need their path in the profile. The guides say so.
- The file is still in `/etc/apparmor.d` where AppArmor is older than 4.0 (Ubuntu 22.04). That parser does not know `userns`; the old file had the same limit. What the boot service does with it there is not tested.

## Invariants affected

Upholds [[I2 Fail-Closed Launch]]: no layer is skipped, and the sysctl is never changed. Weakens none.

## Tests

- `launcher`, `backends::linux::apparmor::tests`: which files claim bwrap; the installed profile does not; a conflict is named with the file to remove, and no command is given for a file that is not ours.
- `.github/workflows/release.yml`, job `smoke`: bwrap by itself does the same before the install, after it and after removal; without the profile `broker doctor` fails on 24.04; with it `broker doctor` and a session succeed; on 26.04 the old profile is added, both brokers say what to do, and doing it repairs the host.

## Relationships

- decided-by:: M4 build
- motivated-by:: [[bubblewrap]]
- depends-on:: [[ADR-042 Release Packaging as Built]]

## Build log

- 2027-01-01: created.
- 2027-01-02: release workflow run 53286959027 at `9e0abb2`: every job passed. On 24.04 (x86_64 and arm64) `broker doctor` failed without the profile, and `broker doctor` and a session succeeded with it, while bwrap by itself stayed refused. On 26.04 the old profile broke bwrap, and the command from `broker doctor` repaired it.
