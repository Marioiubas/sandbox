# Fuzzing and conformance campaigns on ComputeMesh (ADR-064)

Long fuzz runs and repeated conformance runs need more machine time than CI gives. These scripts run them on [ComputeMesh](https://github.com/Marioiubas/computemesh), on computers the owner already has. They need no cloud and no paid resources.

## Who owns what

- **These scripts produce evidence records, not verdicts.** Whether a campaign's hours count toward an M4 gate is decided by the rules in the vault's *M4 Release-Gate Evidence Matrix* and by the people who own that gate. The scripts never decide it.
- **The campaign is run by the owner,** on the owner's machines. A record says which bundle and which commit produced it, so anyone can check it.
- **Independent evaluation stays independent.** SandboxEscapeBench, the external pentest and the release decision are not run or judged here.

## Fuzzing

```bash
python3 eval/campaigns/campaign.py bundle --out /tmp/fz          # build every target once
python3 eval/campaigns/campaign.py local /tmp/fz --seconds 10    # smoke test, no ComputeMesh
python3 eval/campaigns/campaign.py submit /tmp/fz --hours 24 --require linux --dry-run
cmesh fetch JOB --out /tmp/fz-out
python3 eval/campaigns/campaign.py collect /tmp/fz-out --bundle /tmp/fz --out report.json
```

- **A bundle is built once.** It holds every target binary and a manifest naming the following:
  - the commit, and whether the tree was dirty;
  - the nightly toolchain;
  - the cargo-fuzz version;
  - `Cargo.lock`;
  - each binary's SHA-256.

  The bundle digest is the SHA-256 of the canonical manifest. Workers run these binaries; they do not rebuild them. So every task fuzzes exactly the same code.
- **Each task fuzzes one target** for the requested time. It writes `out/<target>.<task>.json` (`broker.fuzz-task/v1`) and the tail of the log. It ships any crash input back with the record.
- **`collect` counts clean hours** only for records whose bundle digest and binary hash match the bundle, and which found no crash. It lists every crash. It exits non-zero if any target crashed or ended abnormally.
- **The binaries are native.** Workers must match the bundle's platform. ComputeMesh routes by the tags workers were started with (`cmesh worker --tag linux`), so `submit` takes the tag explicitly.

**Carrying hours over.** Hours stop counting for any parser whose code changes after the bundle's commit, unless someone gives a coverage rationale for that change (M4 E1). The report repeats this rule.

## On one computer (Phase 17)

```bash
python3 eval/campaigns/campaign.py bundle --targets a,b --out tests/fuzz/soak.noindex/bundle
caffeinate -i -s python3 eval/campaigns/soak.py run tests/fuzz/soak.noindex/bundle --dir tests/fuzz/soak.noindex/run --hours 24
python3 eval/campaigns/campaign.py collect tests/fuzz/soak.noindex/run/out --bundle tests/fuzz/soak.noindex/bundle
```

`soak.py` fuzzes each target in one-hour slices until its clean slices add up to `--hours`. Running the same command again resumes it. It stops when disk or memory runs low; for low memory it exits with 75, and the same command can be run again once there is room.
- Slices the computer slept through do not count.
- A crash stops that target.
- Low disk stops everything.
- `soak.jsonl` logs each slice's CPU seconds.

## Which hours count (ADR-073)

The nightly workflow's per-target total never resets, so it cannot say which hours ran on today's code. `hours.py` ties each run to its commit:

```bash
python3 eval/campaigns/hours.py fetch --repo Marioiubas/sandbox --ledger eval/campaigns/ledger/fuzz-nightly.jsonl
python3 eval/campaigns/hours.py report --ledger eval/campaigns/ledger/fuzz-nightly.jsonl --at origin/main
```

- `fetch` reads each nightly run's per-target line and commit from the run logs and merges them into the ledger. **Logs expire after 90 days**, so fetch and commit the ledger at least that often; hours whose logs have expired cannot be attributed and do not count.
- A job that failed and left no result (a lost runner, a crash of the machine) is recorded with exit `unknown` and no hours. On current code it keeps the target from meeting 24 h until an entry `{target, run, rationale, by}` in the carry-over file explains it. A person writes that entry too (ADR-090).
- `import DIR --bundle BUNDLE` adds a campaign run by `soak.py` or fetched from ComputeMesh, under the commit the bundle was built from. Local runs are kept in `ledger/local-soak.jsonl`; give `report` both files with two `--ledger` flags.
- `report` counts, per target, only runs whose commit has the same **fingerprint** as the commit asked about. The fingerprint covers the target's source, the fuzz crate's dependency lines, and every package the target reaches in `tests/fuzz/Cargo.lock`. Workspace crates count by their `src/` and `Cargo.toml`; other packages by version and checksum. For stale hours it names the components that changed: that is what a coverage rationale must address.
- The fingerprint works at crate level, which is coarse on purpose. It may discard hours a reviewer would keep, never the reverse.
- Hours carry across fingerprints only through an entry a person writes in a carry-over file (`--carry`, entries `{target, from, to, rationale, by}`). The script never writes one.

## Conformance

```bash
python3 eval/campaigns/campaign.py source --out /tmp/cs           # git archive of HEAD, nothing uncommitted
python3 eval/campaigns/campaign.py csubmit /tmp/cs --tags mac-15,mac-26,ubuntu-24 --dry-run
cmesh fetch JOB --out /tmp/cs-out    # once per job
python3 eval/campaigns/campaign.py compare /tmp/cs-out
```

- `csubmit` submits one job per worker tag. Each job builds the same archived commit and runs the conformance suite there.
- `compare` lists:
  - every failed test;
  - every test whose outcome differs between hosts;
  - any host that could not build.

  A host-dependent outcome is a finding to triage, whatever the majority says.

## What the scripts do not do

- They do not install ComputeMesh, start workers, or choose machines.
- They do not upload results anywhere.
- They do not sign the records: signing waits for G-CRYPTO, like every other Sandbox artifact.
- `hours.py` decides nothing either: its report is an evidence record for the M4 matrix.
