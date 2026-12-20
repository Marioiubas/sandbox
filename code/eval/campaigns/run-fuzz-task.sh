#!/bin/sh
# One ComputeMesh task of a fuzz campaign (ADR-064): fuzz one target of the
# bundle for SECONDS and write out/<target>.<task>.json. Runs on a worker,
# from the bundle directory that `cmesh submit --input bundle` shipped.
#   run-fuzz-task.sh TASK_INDEX SECONDS
# The target is the TASK_INDEX-th line of targets.txt, modulo its length,
# so `-r 0:N-1` with N a multiple of the target count spreads evenly.
set -eu
i=$1
secs=$2
here=$(cd "$(dirname "$0")" && pwd)
n=$(grep -c . "$here/targets.txt")
t=$(sed -n "$(( i % n + 1 ))p" "$here/targets.txt")
bin="$here/bin/$t"
mkdir -p out "work/$t.$i/corpus" "work/$t.$i/artifacts"
if [ -d "$here/seeds/$t" ]; then cp -R "$here/seeds/$t/." "work/$t.$i/corpus/" 2>/dev/null || true; fi
start=$(date +%s)
set +e
"$bin" "work/$t.$i/corpus" -max_total_time="$secs" -rss_limit_mb=2048 -timeout=30 \
  -artifact_prefix="work/$t.$i/artifacts/" >"work/$t.$i/log.txt" 2>&1
code=$?
set -e
end=$(date +%s)
crashes=$(ls "work/$t.$i/artifacts" 2>/dev/null | wc -l | tr -d ' ')
# Ship crash inputs back with the record; never anything else from the worker.
if [ "$crashes" -gt 0 ]; then
  mkdir -p "out/$t.$i.artifacts" && cp "work/$t.$i/artifacts/"* "out/$t.$i.artifacts/"
fi
bin_sha=$( (sha256sum "$bin" 2>/dev/null || shasum -a 256 "$bin") | cut -d' ' -f1)
tail -c 4000 "work/$t.$i/log.txt" >"out/$t.$i.log-tail.txt"
cat >"out/$t.$i.json" <<JSON
{"schema": "broker.fuzz-task/v1", "target": "$t", "task": $i, "bundle": "$(cat "$here/bundle-digest.txt")",
 "binary_sha256": "$bin_sha", "requested_seconds": $secs, "seconds": $(( end - start )),
 "exit": $code, "crashes": $crashes, "os": "$(uname -s)", "arch": "$(uname -m)"}
JSON
# A crash is a finding, not a task failure: the record carries it.
exit 0
