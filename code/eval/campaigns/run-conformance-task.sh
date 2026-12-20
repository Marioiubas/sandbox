#!/bin/sh
# One ComputeMesh task of a conformance campaign (ADR-064): build the
# pinned source tree it was shipped and run the conformance suite, writing
# out/conformance.<task>.json with each test's outcome. Comparing the
# records of a campaign shows which outcomes depend on the host.
#   run-conformance-task.sh TASK_INDEX [TAG]
# The task runs in the worker's checkout of the source archive
# (`cmesh submit --input source.tar.gz`), not on a shared tree.
set -eu
i=$1
tag=${2:-}
mkdir -p out src
tar -xzf source.tar.gz -C src
cd src
commit=$(cat COMMIT)
set +e
cargo build --workspace --bins --locked >../out/conformance.$i.$tag.build.txt 2>&1
built=$?
cargo test -p conformance --locked --no-fail-fast -- --test-threads=4 >../out/conformance.$i.$tag.test.txt 2>&1
code=$?
set -e
cd ..
python3 - "$i" "$commit" "$built" "$code" "$tag" <<'PY'
import json, platform, re, sys
i, commit, built, code, tag = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
tests, binary = {}, None
for line in open(f"out/conformance.{i}.{tag}.test.txt", errors="replace"):
    m = re.match(r"\s*Running tests/(\S+)\.rs", line)
    if m:
        binary = m.group(1)
    m = re.match(r"test (\S+) \.\.\. (ok|FAILED|ignored)", line)
    if m and binary:
        tests[f"{binary}::{m.group(1)}"] = m.group(2)
rec = {"schema": "broker.conformance-task/v1", "task": int(i), "tag": tag, "commit": commit, "build_exit": built,
       "test_exit": code, "os": platform.system(), "release": platform.release(), "arch": platform.machine(),
       "tests": tests}
json.dump(rec, open(f"out/conformance.{i}.{tag}.json", "w"), indent=1, sort_keys=True)
PY
exit 0
