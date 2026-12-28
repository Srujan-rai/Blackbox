#!/usr/bin/env bash
#
# Measure blackbox's overhead on a scheduler-heavy workload.
#
# The workload is `blackbox-bench switch`: two threads ping-ponging over
# rendezvous channels, which is the worst case for a `sched_switch` tracer.
# We run it N times with no daemon (baseline) and N times with blackboxd
# collecting (traced), then report the change in elapsed time and how much CPU
# the daemon itself burned.
#
# Needs root (or CAP_BPF+CAP_PERFMON) because it starts blackboxd for the
# traced half. It refuses to run if a daemon is already up, so the baseline is
# genuinely untraced.
#
# Usage:
#   sudo scripts/bench.sh                 # 200k rounds, 5 reps
#   sudo ROUNDS=500000 REPS=7 scripts/bench.sh
#
# Env overrides:
#   BIN_DIR   directory holding the built binaries (default: target/release)
#   BENCH / BLACKBOX / BLACKBOXD   explicit binary paths
#   SCENARIO  workload: `switch` (default) or `cpu` (the control)
#   ROUNDS    workload rounds per rep      (default: 200000)
#   REPS      repetitions per phase        (default: 5)
#   PIN_BENCH / PIN_DAEMON   CPU sets for the workload / daemon (needs taskset)
#   FILTER_PIDS  comma-separated pids; exercises the [bpf] filter_pids knob
#                (e.g. FILTER_PIDS=999999 to prove a filtered daemon is idle)
#   CGROUPS=1    record cgroups ([bpf] cgroups = true); not with FILTER_PIDS
#   STACKS=1     record kernel stacks of blocking tasks ([bpf] stacks = true);
#                not with FILTER_PIDS; combines with CGROUPS=1
#   BLOCK_IO=1   record block I/O latency ([bpf] block_io = true)
#   IRQ=1        sample interrupt time ([bpf] irq = true)
#   CMDLINES=1   record exec arguments ([bpf] cmdlines = true)
#                The opt-in sources combine; each is checked in `status`.
#   KEEP      where to copy the traced dump (default: ./blackbox-bench-traced.json)
#   ALTERNATE=1  alternate baseline and traced reps, starting a fresh daemon
#                for each traced rep; steadier on a shared or virtual host
#   RESULT_JSON  also write every rep's time, daemon CPU and kernel drops
#                there as JSON (scripts/ci/measurements.py reads it)
set -euo pipefail

BIN_DIR=${BIN_DIR:-target/release}
BENCH=${BENCH:-$BIN_DIR/blackbox-bench}
BLACKBOX=${BLACKBOX:-$BIN_DIR/blackbox}
BLACKBOXD=${BLACKBOXD:-$BIN_DIR/blackboxd}
ROUNDS=${ROUNDS:-200000}
REPS=${REPS:-5}
SCENARIO=${SCENARIO:-switch}

die() { echo "bench: $*" >&2; exit 1; }

[ -x "$BENCH" ] || die "bench binary not found at $BENCH (run: cargo build --release)"
[ -x "$BLACKBOXD" ] || die "daemon binary not found at $BLACKBOXD"
[ -x "$BLACKBOX" ] || die "cli binary not found at $BLACKBOX"
[ "$(id -u)" -eq 0 ] || die "must run as root (blackbox needs CAP_BPF/CAP_PERFMON)"

# A daemon already running would contaminate the baseline.
if "$BLACKBOX" status >/dev/null 2>&1; then
  die "a blackboxd is already running; stop it first so the baseline is untraced"
fi

WORK=$(mktemp -d)
DAEMON_PID=""
cleanup() {
  if [ -n "$DAEMON_PID" ] && kill -0 "$DAEMON_PID" 2>/dev/null; then
    kill -TERM "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

CLK_TCK=$(getconf CLK_TCK)

# Optional CPU isolation: pin the benchmark and the daemon to disjoint core
# sets so they do not contend with each other (host tasks still roam, so this
# reduces noise rather than removing it). Only when taskset exists (util-linux).
PIN_BENCH=${PIN_BENCH:-0-1}
PIN_DAEMON=${PIN_DAEMON:-2-3}
BENCH_CMD=("$BENCH")
DAEMON_CMD=("$BLACKBOXD")
if command -v taskset >/dev/null 2>&1 && [ "$(nproc)" -ge 4 ]; then
  BENCH_CMD=(taskset -c "$PIN_BENCH" "$BENCH")
  DAEMON_CMD=(taskset -c "$PIN_DAEMON" "$BLACKBOXD")
fi

# utime+stime in clock ticks, robust to spaces in comm (which shifts awk fields).
read_ticks() {
  sed -E 's/^[0-9]+ \(.*\) //' "/proc/$1/stat" | awk '{print $12 + $13}'
}

# Median of the numbers on stdin.
median() {
  sort -n | awk '{a[NR]=$1} END{
    if (NR==0) { print "NA"; exit }
    m=int((NR+1)/2)
    if (NR%2) { print a[m] } else { printf "%.0f\n", (a[NR/2]+a[NR/2+1])/2 }
  }'
}

elapsed_ns() { sed -n 's/.*elapsed_ns=\([0-9]*\).*/\1/p'; }

echo "blackbox overhead benchmark"
echo "  workload      $SCENARIO, rounds=$ROUNDS"
echo "  reps          $REPS per phase"
echo "  cpus          $(nproc)"
echo "  filter_pids   ${FILTER_PIDS:-all}"
echo

# ---------------------------------------------------------------------------
# Daemon configuration.
# ---------------------------------------------------------------------------
mkdir -p "$WORK/dumps"
cat > "$WORK/config.toml" <<EOF
# Keep automatic dumps and their I/O out of the timed phase.
[pressure]
cpu = { enabled = false }
memory = { enabled = false }
io = { enabled = false }
oom = { enabled = false }

[dump]
dir = "$WORK/dumps"
keep_last = 3
EOF

# Optional pid filter, appended when FILTER_PIDS is set — turns the traced
# phase into a measurement of the filter's mitigation (see docs/overhead.md).
# The opt-in sources each add one key.
BPF_KEYS=()
if [ -n "${FILTER_PIDS:-}" ]; then
  filter_array=$(echo "$FILTER_PIDS" | tr -d '[:space:]' | sed 's/,/, /g')
  BPF_KEYS+=("filter_pids = [$filter_array]")
fi
SOURCES=()
for source in CGROUPS STACKS BLOCK_IO IRQ CMDLINES; do
  if [ "${!source:-0}" = 1 ]; then
    key=$(tr '[:upper:]' '[:lower:]' <<<"$source")
    SOURCES+=("$key")
    BPF_KEYS+=("$key = true")
  fi
done
if [ "${#BPF_KEYS[@]}" -gt 0 ]; then
  printf '[bpf]\n' >> "$WORK/config.toml"
  printf '%s\n' "${BPF_KEYS[@]}" >> "$WORK/config.toml"
fi
echo "  sources       ${SOURCES[*]:-none}"
if [ "${ALTERNATE:-0}" = 1 ]; then
  echo "  order         alternating, a fresh daemon per traced rep"
else
  echo "  order         every baseline rep, then every traced rep"
fi
echo

# Start the daemon and wait until the BPF program is attached with every
# requested source.
start_daemon() {
  "${DAEMON_CMD[@]}" --config "$WORK/config.toml" >"$WORK/daemon.log" 2>&1 &
  DAEMON_PID=$!
  local attached=0
  for _ in $(seq 1 50); do
    if status=$("$BLACKBOX" status 2>/dev/null) && grep -qE '^bpf collection +attached$' <<<"$status"; then
      attached=1
      break
    fi
    sleep 0.2
  done
  [ "$attached" -eq 1 ] || {
    echo "--- daemon log ---" >&2
    cat "$WORK/daemon.log" >&2
    die "daemon did not attach its BPF program"
  }
  grep -qE "^  pid +$DAEMON_PID$" <<<"$status" || die "connected to a different daemon"
  if [ -n "${FILTER_PIDS:-}" ]; then
    grep -Fq "pid(s): [$filter_array]" <<<"$status" || die "PID filter was not applied"
  fi
  if [ "${CGROUPS:-0}" = 1 ]; then
    grep -q "cgroups         recorded" <<<"$status" || die "cgroup recording was not applied"
  fi
  if [ "${STACKS:-0}" = 1 ]; then
    grep -q "kernel stacks   recorded" <<<"$status" || die "stack recording was not applied"
  fi
  if [ "${BLOCK_IO:-0}" = 1 ]; then
    grep -q "block i/o       latency recorded" <<<"$status" || die "block I/O recording was not applied"
  fi
  if [ "${IRQ:-0}" = 1 ]; then
    grep -q "interrupts      time per cpu" <<<"$status" || die "interrupt time was not applied"
  fi
  if [ "${CMDLINES:-0}" = 1 ]; then
    grep -q "exec arguments  recorded" <<<"$status" || die "exec arguments were not applied"
  fi
}

stop_daemon() {
  kill -TERM "$DAEMON_PID" 2>/dev/null || true
  wait "$DAEMON_PID" 2>/dev/null || true
  DAEMON_PID=""
}

# Kernel drops so far: drops during the timed phase make the traced numbers
# optimistic.
kernel_drops() {
  "$BLACKBOX" status | sed -n 's/^  kernel drops *\([0-9]*\).*/\1/p'
}

BASE_FILE=$WORK/baseline
TRACED_FILE=$WORK/traced
DAEMON_TICKS=0
TRACED_WALL=0
KERNEL_DROPS=0

baseline_rep() {
  local ns
  ns=$("${BENCH_CMD[@]}" "$SCENARIO" "$ROUNDS" | elapsed_ns)
  echo "  baseline rep $1: $ns ns"
  echo "$ns" >> "$BASE_FILE"
}

# One traced rep on the running daemon, adding up its CPU and wall time.
traced_rep() {
  local before after start end ns
  before=$(read_ticks "$DAEMON_PID")
  start=$(date +%s.%N)
  ns=$("${BENCH_CMD[@]}" "$SCENARIO" "$ROUNDS" | elapsed_ns)
  end=$(date +%s.%N)
  after=$(read_ticks "$DAEMON_PID")
  echo "  traced rep $1: $ns ns"
  echo "$ns" >> "$TRACED_FILE"
  DAEMON_TICKS=$((DAEMON_TICKS + after - before))
  TRACED_WALL=$(awk -v a="$TRACED_WALL" -v s="$start" -v e="$end" 'BEGIN { printf "%.6f", a + e - s }')
}

if [ "${ALTERNATE:-0}" = 1 ]; then
  # Baseline and traced reps take turns, so drift on a shared host lands on
  # both sides instead of on whichever phase it happened to hit.
  echo "alternating baseline (no daemon) and traced (blackboxd collecting)…"
  "${BENCH_CMD[@]}" "$SCENARIO" "$((ROUNDS / 4))" >/dev/null   # warm up, not measured
  for i in $(seq 1 "$REPS"); do
    baseline_rep "$i"
    start_daemon
    "${BENCH_CMD[@]}" "$SCENARIO" "$((ROUNDS / 10))" >/dev/null   # warm up, not measured
    traced_rep "$i"
    KERNEL_DROPS=$((KERNEL_DROPS + $(kernel_drops)))
    # The last daemon stays up for the perf count and the dump below.
    if [ "$i" -lt "$REPS" ]; then stop_daemon; fi
  done
else
  # -------------------------------------------------------------------------
  # Baseline: no daemon.
  # -------------------------------------------------------------------------
  echo "baseline (no daemon)…"
  "${BENCH_CMD[@]}" "$SCENARIO" "$((ROUNDS / 4))" >/dev/null   # same warmup as traced
  for i in $(seq 1 "$REPS"); do
    baseline_rep "$i"
  done

  # -------------------------------------------------------------------------
  # Traced: start the daemon, wait until the BPF program is attached.
  # -------------------------------------------------------------------------
  start_daemon
  echo "daemon attached (pid $DAEMON_PID)"
  echo "traced (blackboxd collecting)…"
  "${BENCH_CMD[@]}" "$SCENARIO" "$((ROUNDS / 4))" >/dev/null   # warm up, not measured
  for i in $(seq 1 "$REPS"); do
    traced_rep "$i"
  done
  KERNEL_DROPS=$(kernel_drops)
fi
BASE_MED=$(median < "$BASE_FILE")
BASE_MIN=$(sort -n "$BASE_FILE" | head -1)
TRACED_MED=$(median < "$TRACED_FILE")
TRACED_MIN=$(sort -n "$TRACED_FILE" | head -1)

# Optional best-effort perf counter; not all environments allow it.
PERF_LINE=""
if command -v perf >/dev/null 2>&1; then
  if perf stat -e context-switches -x, "${BENCH_CMD[@]}" "$SCENARIO" "$((ROUNDS / 2))" >/dev/null 2>"$WORK/perf.err"; then
    n=$(grep -E '^[0-9,]+' "$WORK/perf.err" | head -1 | cut -d, -f1 | tr -d ' ')
    PERF_LINE="  perf context-switches (~$((ROUNDS / 2)) rounds): ${n:-?}"
  fi
fi

# A dump while still tracing, so the self-overhead report is available too.
DUMP="$WORK/dumps/traced.json"
"$BLACKBOX" dump -o "$DUMP" >/dev/null

# ---------------------------------------------------------------------------
# Report.
# ---------------------------------------------------------------------------
export SCENARIO ROUNDS REPS FILTER_PIDS KERNEL_DROPS BASE_FILE TRACED_FILE RESULT_JSON ALTERNATE
export BENCH_SOURCES="${SOURCES[*]}"
python3 - "$BASE_MED" "$TRACED_MED" "$BASE_MIN" "$TRACED_MIN" "$DAEMON_TICKS" "$TRACED_WALL" "$CLK_TCK" <<'PY'
import json, os, sys
base, traced, bmin, tmin, ticks, wall, tick = (float(x) for x in sys.argv[1:8])
overhead = (traced - base) / base * 100.0 if base else 0.0
ohead_min = (tmin - bmin) / bmin * 100.0 if bmin else 0.0
cpu = ticks / tick
pct = (cpu / wall * 100.0) if wall > 0 else 0.0
print()
print("results")
print(f"  baseline         min {bmin/1e6:8.2f} ms   median {base/1e6:8.2f} ms")
print(f"  traced           min {tmin/1e6:8.2f} ms   median {traced/1e6:8.2f} ms")
print(f"  overhead         min {ohead_min:+8.2f} %   median {overhead:+8.2f} %")
print(f"  daemon CPU        {cpu*1000:8.1f} ms over {wall:.2f} s of traced reps = {pct:.2f}% of one core")
if os.environ.get("RESULT_JSON"):
    def reps(path):
        with open(path) as f:
            return [int(line) for line in f if line.strip()]
    filter_pids = os.environ.get("FILTER_PIDS") or ""
    result = {
        "scenario": os.environ["SCENARIO"],
        "rounds": int(os.environ["ROUNDS"]),
        "filter_pids": [int(p) for p in filter_pids.replace(" ", "").split(",") if p],
        "sources": os.environ.get("BENCH_SOURCES", "").split(),
        "baseline_ns": reps(os.environ["BASE_FILE"]),
        "traced_ns": reps(os.environ["TRACED_FILE"]),
        "daemon_cpu_s": cpu,
        "traced_wall_s": wall,
        "kernel_drops": int(os.environ.get("KERNEL_DROPS") or 0),
        "alternate": os.environ.get("ALTERNATE") == "1",
    }
    with open(os.environ["RESULT_JSON"], "w") as f:
        json.dump(result, f)
PY
[ -n "$PERF_LINE" ] && echo "$PERF_LINE"
echo

if [ -s "$DUMP" ]; then
  echo "daemon self-overhead as seen by its own report (trace window):"
  "$BLACKBOX" report "$DUMP" --top 6 | awk '/^(run-queue latency|longest scheduler delays)/ { show=0 } /^top cpu consumers/ { show=1 } show {print "  " $0}'
fi

# Preserve the trace before cleanup removes the working directory.
KEEP=${KEEP:-$(pwd -P)/blackbox-bench-traced.json}
mv "$DUMP" "$KEEP"
echo "traced dump kept at $KEEP"
