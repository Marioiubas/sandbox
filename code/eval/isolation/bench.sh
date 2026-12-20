#!/usr/bin/env bash
# Isolation tier comparison (ADR-062): the same CPU workloads under each tier.
#
#   eval/isolation/bench.sh OUT_DIR TIER...
#
# TIER is one of: native, broker, gvisor, firecracker.
# - broker needs `broker` and `brokerd` on PATH (release build).
# - gvisor needs `runsc` and sudo.
# - firecracker needs `firecracker`, /dev/kvm, and FC_KERNEL and FC_ROOTFS
#   (see firecracker-setup.sh).
#
# Writes OUT_DIR/results.jsonl, one object per (tier, metric). These are
# measurements on one machine at one time, not requirements: the thresholds
# live in the Evaluation Harness note.
set -euo pipefail

OUT=${1:?usage: bench.sh OUT_DIR TIER...}
shift
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
RES="$OUT/results.jsonl"
: > "$RES"
HERE=$(cd "$(dirname "$0")" && pwd)
STARTS=${STARTS:-20}
CPU_MB=${CPU_MB:-1024}
CPU_RUNS=${CPU_RUNS:-3}
OS=$(uname -s)

now_ns() { python3 -c 'import time; print(time.monotonic_ns())'; }
emit() { python3 - "$@" >> "$RES" <<'EOF'
import json, sys
tier, metric, value, unit = sys.argv[1:5]
note = sys.argv[5] if len(sys.argv) > 5 else ""
try:
    value = float(value)
except ValueError:
    pass
print(json.dumps({"tier": tier, "metric": metric, "value": value, "unit": unit, "note": note}))
EOF
}
stats() { python3 -c '
import statistics, sys
v = sorted(float(x) for x in sys.stdin.read().split())
q = lambda p: v[min(len(v) - 1, int(round(p * (len(v) - 1))))]
print(f"{statistics.median(v):.1f} {q(0.9):.1f}")'; }

# The workloads, as shell. CPU: SHA-256 over CPU_MB MiB of zeros, in-memory.
CPU_SCRIPT="head -c $((CPU_MB * 1048576)) /dev/zero | sha256sum > /dev/null"
# Compatibility probes: name @@ script @@ whether it should succeed. The
# network probes succeed when the network is absent; native has a network.
PROBES=(
  "fork_exec@@for i in 1 2 3 4 5 6 7 8 9 10; do env true; done@@ok"
  "threads_python@@python3 -c 'import threading; t=[threading.Thread(target=sum, args=([1],)) for _ in range(8)]; [x.start() for x in t]; [x.join() for x in t]'@@ok"
  "tmp_write@@echo x > \"\${TMPDIR:-/tmp}/bench.\$\$\" && rm -f \"\${TMPDIR:-/tmp}/bench.\$\$\"@@ok"
  "memory_256m@@python3 -c 'b = bytearray(256 << 20); b[::4096] = b\"x\" * (len(b) // 4096)'@@ok"
  "no_dns@@command -v python3 >/dev/null && ! python3 -c 'import socket; socket.getaddrinfo(\"example.com\", 443)' 2>/dev/null@@ok"
  "no_tcp@@command -v python3 >/dev/null && ! python3 -c 'import socket; socket.create_connection((\"1.1.1.1\", 443), timeout=5)' 2>/dev/null@@ok"
)
[ "$OS" = Linux ] && PROBES+=("proc_self@@grep -q '^Pid:' /proc/self/status@@ok")

# --- tier runners: run_<tier> SCRIPT -> exit status of SCRIPT -------------

run_native() { bash -c "$1"; }

BROKER_WS=""
broker_setup() {
  export BROKER_HOME="$OUT/broker-home"
  rm -rf "$BROKER_HOME"
  mkdir -p "$BROKER_HOME/config"
  printf 'version = 1\n' > "$BROKER_HOME/config/broker.toml"
  BROKER_WS=$(mktemp -d "${TMPDIR:-/tmp}/bench-ws.XXXXXX")
  BROKER_WS=$(cd "$BROKER_WS" && pwd -P)
  POLICY_DIGEST=$(broker capabilities --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["policy_digest"])')
}
run_broker() {
  local req="$OUT/req.json" res="$OUT/res.json"
  python3 - "$1" "$BROKER_WS" "$POLICY_DIGEST" > "$req" <<'EOF'
import json, sys, time
script, ws, digest = sys.argv[1:4]
print(json.dumps({
    "version": "broker.exec/v1", "workspace_id": "bench", "workload_id": "cpu", "attempt_id": "a",
    "argv": ["bash", "-c", script], "workspace": ws, "isolation": "broker", "network": [],
    "limits": {"wall_secs": 600}, "policy_digest": digest, "not_after": int(time.time()) + 900,
}))
EOF
  broker exec --request "$req" --result "$res" > /dev/null 2>&1 || true
  python3 -c '
import json, sys
r = json.load(open(sys.argv[1]))
if r["state"] == "succeeded": sys.exit(0)
reason = (r.get("failure") or {}).get("reason")
sys.exit(1 if reason in ("nonzero_exit", "signalled") else 2)' "$res"
}

run_gvisor() { sudo runsc --network=none --platform=systrap --ignore-cgroups do bash -c "$1" 2>> "$GVISOR_ERR"; }

FC_N=0
run_firecracker() {
  # A fresh microVM per run: boot, run SCRIPT as the guest's init, power off.
  FC_N=$((FC_N + 1))
  local d="$OUT/fc/$FC_N"
  fc_prepare "$d" "$1"
  timeout 300 firecracker --no-api --config-file "$d/vm.json" > "$d/console.log" 2>&1 || true
  local rc
  rc=$(grep -ao 'BENCH_RC=[0-9]*' "$d/console.log" | tail -1 | cut -d= -f2)
  rm -f "$d/job.ext4"
  [ "${rc:-99}" = 0 ] && return 0
  { echo "run $FC_N: BENCH_RC=${rc:-none}"; tail -c 3000 "$d/console.log"; } >> "$OUT/firecracker.err"
  return 1
}
fc_prepare() {
  local d=$1
  mkdir -p "$d/job"
  printf '%s\n' "$2" > "$d/job/script"
  truncate -s 4M "$d/job.ext4"
  mkfs.ext4 -q -O ^has_journal -d "$d/job" -F "$d/job.ext4" 2> /dev/null
  cat > "$d/vm.json" <<EOF
{"boot-source": {"kernel_image_path": "$FC_KERNEL",
  "boot_args": "console=ttyS0 reboot=k panic=1 pci=off quiet init=/bench-init"},
 "drives": [{"drive_id": "rootfs", "path_on_host": "$FC_ROOTFS", "is_root_device": true, "is_read_only": true},
            {"drive_id": "job", "path_on_host": "$d/job.ext4", "is_root_device": false, "is_read_only": true}],
 "machine-config": {"vcpu_count": 2, "mem_size_mib": 1024}}
EOF
}

# --- measurements ---------------------------------------------------------

measure() {
  local tier=$1 runner="run_$1"
  echo "== $tier" >&2
  # Startup: wall time of a trivial workload, end to end.
  local samples=""
  for _ in $(seq "$STARTS"); do
    local t0 t1
    t0=$(now_ns)
    "$runner" "true" || {
      emit "$tier" error 1 flag "trivial workload failed"
      [ -s "$OUT/$tier.err" ] && { echo "--- $tier stderr"; head -c 4000 "$OUT/$tier.err"; } >&2
      return 0
    }
    t1=$(now_ns)
    samples+="$(( (t1 - t0) / 1000000 )) "
  done
  read -r p50 p90 <<< "$(echo "$samples" | stats)"
  emit "$tier" startup_p50 "$p50" ms "true, $STARTS runs"
  emit "$tier" startup_p90 "$p90" ms "true, $STARTS runs"
  # CPU: median wall time of the hash workload, as throughput.
  samples=""
  for _ in $(seq "$CPU_RUNS"); do
    local t0 t1
    t0=$(now_ns)
    "$runner" "$CPU_SCRIPT"
    t1=$(now_ns)
    samples+="$(( (t1 - t0) / 1000000 )) "
  done
  read -r cpu_ms _ <<< "$(echo "$samples" | stats)"
  emit "$tier" cpu_wall "$cpu_ms" ms "sha256 of ${CPU_MB} MiB, median of $CPU_RUNS, includes startup"
  emit "$tier" cpu_throughput "$(python3 -c "print(round($CPU_MB / max($cpu_ms - $p50, 1) * 1000, 1))")" MiB/s "startup p50 subtracted"
  # Compatibility.
  for p in "${PROBES[@]}"; do
    name=${p%%@@*}; rest=${p#*@@}; script=${rest%@@*}; want=${rest##*@@}
    if [ "$tier" = native ] && [[ $name == no_* ]]; then want=fail; fi
    if "$runner" "$script"; then got=ok; else got=fail; fi
    emit "$tier" "probe_$name" "$([ "$got" = "$want" ] && echo 1 || echo 0)" pass "got $got, want $want"
  done
}

# Memory: peak resident set of what the tier adds while a 2 s workload runs.
measure_memory() {
  local tier=$1
  case "$tier" in
    native)
      emit native mem_peak "$( { /usr/bin/time -f %M sleep 2 2>&1 >/dev/null || /usr/bin/time -l sleep 2 2>&1 | awk '/maximum resident/ {print int($1/1024)}'; } | tail -1)" KiB "sleep 2" ;;
    broker)
      # brokerd is shared by every session; the sandbox processes are per session.
      run_broker "sleep 3" & local pid=$!
      sleep 1.5
      local per=0 d
      per=$(for p in $(pgrep -x bwrap; pgrep -f "^[^ ]*broker-sandbox-shim( |$)"); do ps -o rss= -p "$p"; done | awk '{s+=$1} END {print s+0}')
      d=$(ps -o rss= -p "$(pgrep -n brokerd)" | awk '{print $1+0}')
      wait "$pid" || true
      emit broker mem_daemon "$d" KiB "brokerd resident, shared by all sessions"
      emit broker mem_per_session "$per" KiB "sandbox processes besides the workload (bwrap, shim), during sleep" ;;
    gvisor)
      emit gvisor mem_peak "$( (sudo /usr/bin/time -f %M runsc --network=none --platform=systrap --ignore-cgroups do sleep 2) 2>&1 >/dev/null | tail -1)" KiB "largest runsc process (Sentry), sleep 2" ;;
    firecracker)
      local d="$OUT/fc/mem"
      fc_prepare "$d" "sleep 2"
      emit firecracker mem_peak "$( (/usr/bin/time -f %M timeout 120 firecracker --no-api --config-file "$d/vm.json" > "$d/console.log") 2>&1 | tail -1)" KiB "VMM process incl. touched guest memory (1024 MiB configured), sleep 2" ;;
  esac
}

for tier in "$@"; do
  case "$tier" in
    native) ;;
    broker) broker_setup ;;
    gvisor) command -v runsc > /dev/null || { emit gvisor error 1 flag "runsc not installed"; continue; }
      GVISOR_ERR="$OUT/gvisor.err"; : > "$GVISOR_ERR"; chmod 666 "$GVISOR_ERR" ;;
    firecracker)
      [ -r /dev/kvm ] && [ -w /dev/kvm ] || { emit firecracker error 1 flag "/dev/kvm not usable"; continue; }
      command -v firecracker > /dev/null && [ -f "${FC_KERNEL:-}" ] && [ -f "${FC_ROOTFS:-}" ] ||
        { emit firecracker error 1 flag "firecracker, kernel or rootfs missing"; continue; } ;;
    *) echo "unknown tier $tier" >&2; exit 2 ;;
  esac
  measure "$tier"
  measure_memory "$tier"
done

python3 "$HERE/report.py" "$RES" > "$OUT/report.md"
cat "$OUT/report.md"
