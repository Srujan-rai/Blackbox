# Overhead

Blackbox is a tracer, so the fair question is not "is it free" — nothing that
reads every context switch is free — but **what does it cost, and does that cost
scale with the thing being traced?**

The live workload measurements below use
[`scripts/bench.sh`](../scripts/bench.sh) with lifecycle and wakeup
tracepoints attached. The following figures come from the December 18
workstation run. The [December 21 VM run](#pid-filter-in-a-vm) measures
the current PID filter separately.

- **Cost scales with the context-switch rate, not with CPU load.** A
  compute-bound workload is essentially untouched (+0.2 % median). A workload
  that does nothing *but* switch ran about 20 % slower.
- **The daemon used 2.2 % of one core** while recording roughly 800k switches/s,
  and 0.5 % in ordinary light desktop use.
- The benchmark exposed two real bugs, both fixed (see
  [Bugs this benchmark found](#bugs-this-benchmark-found)). Figures published
  for v0.2 (daemon at 0.6 of a core, +26 to +63 %) include the second one.

These are numbers from a **shared, busy developer workstation**, not a quiet
lab box. Treat the percentage deltas as indicative and the method as the
deliverable. Reproduce it on hardware you control for numbers you can quote.

Each release also measures itself: the release pipeline benchmarks every
supported kernel in a VM and attaches the tables to the release. Those
numbers answer a different question; see
[Release measurements](#release-measurements).

## Offline reporting and dump memory

The following local replay isolates userspace work. It used release builds
of `3228d83` and the streaming implementation, with five alternating runs
of each. The table shows median wall time and median peak resident memory
from GNU `time`.

| Operation | Earlier time | Streaming time | Earlier peak | Streaming peak |
|---|---:|---:|---:|---:|
| Perfetto export | 1.36 s | 0.25 s | 1,531 MiB | 86 MiB |
| Text report | 0.25 s | 0.17 s | 168 MiB | 86 MiB |
| Populate history and write a dump to tmpfs | 0.11 s | 0.10 s | 109 MiB | 67 MiB |

The synthetic dump contained 250,000 switches across eight CPUs. Each CPU
alternated between two tasks. Switches arrived every 10 µs across the
machine, with measured waits cycling from 1 to 40,000 ns. The native JSON
was 48.8 MiB. Both exports retained 200,000 CPU intervals with identical
start times, PIDs and durations. The streaming export also retained the
wait ending at the final switch-in.

To measure reporting on a local incident, use the same file on each build
and redirect output so terminal speed does not dominate.

```sh
cargo build --release --locked
/usr/bin/time -f '%e s, %M KiB peak' target/release/blackbox report incident.json > /dev/null
/usr/bin/time -f '%e s, %M KiB peak' target/release/blackbox report incident.json --perfetto > /dev/null
```

Live collection overhead and storage latency need separate measurements.
The remaining sections cover the live collection benchmark.

## What we measured

Two scenarios from [`crates/bench`](../crates/bench), a tiny dependency-free
workload binary:

| Scenario | What it does | Why |
|---|---|---|
| `switch` | Two threads ping-pong over *rendezvous* channels, so every round trip forces the scheduler to run the peer (about 4 recorded switches per round, since each hand-off usually passes through the idle task). | Worst case for a `sched_switch` tracer; isolates per-switch cost. |
| `cpu` | A pure userspace integer hot loop. | Control. Blackbox does not run on compute, so this should look untraced. |

For each scenario we run the workload `REPS` times **before** starting the
daemon (baseline) and `REPS` times **while it collects** (traced), on the same
machine, back to back. `scripts/bench.sh` reports the minimum and median, plus
how much CPU the daemon process itself consumed (from `/proc/<pid>/stat`
`utime+stime`), which is the one number here that is fairly stable run to run.

The daemon and the workload are pinned to disjoint core sets (`taskset`) to
reduce, though not remove, self-contention. Host processes still roam.

## Environment

| | |
|---|---|
| CPU | 11th Gen Intel Core i5-1135G7 @ 2.40 GHz, 8 logical CPUs |
| Kernel | 7.0.0-48-generic |
| Build | `cargo build --release`; BPF via `crates/bpf/build.sh release` |
| Run | directly on the host, `sudo scripts/bench.sh`, 2026-12-18 |

## Results

`REPS=7`, `ROUNDS=200000`.

### `switch` — context-switch heavy (the case that matters)

| | baseline | traced | change |
|---|---|---|---|
| best (min) | 786.39 ms | 949.80 ms | **+20.8 %** |
| median | 799.17 ms | 962.02 ms | **+20.4 %** |

Daemon CPU: **150 ms over 6.80 s wall = 2.2 % of one core.**

That is `(949.80 − 786.39) ms / 200 000 ≈ **0.8 µs per round trip**`. The daemon
recorded about 5.8M switches across the traced phase, roughly 4 per round, so
about **0.2 µs per switch**, with no kernel drops.

### `cpu` — compute-bound (control)

| | baseline | traced | change |
|---|---|---|---|
| best (min) | 560.15 ms | 562.22 ms | +0.4 % |
| median | 565.28 ms | 566.37 ms | +0.2 % |

Daemon CPU: **20 ms over 3.99 s wall = 0.5 % of one core** (two 10 ms clock
ticks, so treat it as approximate).

## PID filter in a VM

On December 21, 2026, the release build ran on Linux 7.0.0-14-generic
in a four-vCPU KVM guest on the same i5-1135G7 host. Both ping-pong
threads shared vCPU 0 to avoid variable inter-vCPU wakeup costs. The
daemon ran on vCPUs 2–3. Each configuration used its own untraced
baseline, a 50,000-round warmup per phase and seven measured runs of
200,000 rounds per phase. Automatic pressure dumps were disabled during
timing. The separate perf check saw about 600,000 context switches per
100,000 rounds in both configurations.

| Scope | Baseline median | Traced median | Median change | Daemon CPU, one core |
|---|---:|---:|---:|---:|
| Machine-wide | 3,411.25 ms | 4,033.30 ms | +18.24% | 1.88% |
| `filter_pids = [999999]`, no matches | 3,027.82 ms | 3,013.79 ms | −0.46% | 0.09% |

The filtered recording contained no switches. Its small negative median
change is within ordinary variation. For example, untraced times in that
phase ranged from 2,803 to 4,108 ms. The daemon used only two 10 ms CPU
ticks in 21.53 seconds, so the CPU percentage is approximate. These
figures describe the cost of rejecting unrelated switches. A selected
task that switches frequently still generates records. Virtualization
and CPU affinity differ from the workstation run above.

The release pipeline now re-measures the filter on every supported kernel
for each release; see [Release measurements](#release-measurements).
`scripts/ci/kernel-vm.sh 7.0 bench` runs that measurement locally after
the [VM setup](validation.md#live-kernel-matrix), alternating untraced
and traced runs rather than running them in two blocks as above. The guest
verifies the configured scope and the absence of switches in the filtered
dump.

## Release measurements

The [release workflow](../.github/workflows/release.yml) measures the
packaged build on every supported kernel (5.15, 6.1, 6.8 and 7.0) and
attaches `measurements.md` and the raw `measurements.json` to the GitHub
release. The release notes carry a short summary. It runs on every `v*`
tag and on any ref through `workflow_dispatch`, never on pull requests.

Each kernel boots in its own four-vCPU QEMU guest on a GitHub-hosted
runner, with KVM when the runner exposes it
(`scripts/ci/kernel-vm.sh <kernel> bench`). The guest runs `bench.sh` for
the `switch` and `cpu` scenarios in seven configurations: default
(machine-wide), `filter_pids = [999999]` (matching nothing), and each
opt-in source on its own: `cgroups`, `stacks`, `block_io`, `irq`,
`cmdlines`. Every configuration gets its own untraced baseline: seven
untraced and seven traced runs of 100,000 `switch` rounds or 200,000
`cpu` rounds, taking turns (`ALTERNATE=1`, a fresh daemon for each traced
run) so that drift on the shared runner lands on both sides. Both
workload threads run on vCPU 0 and the daemon on vCPUs 2 and 3.

A table cell is the change in median elapsed time, traced against
untraced, followed by the interquartile range of all 49 traced/untraced
pairs as the spread. A cell marked † had kernel drops during the timed
runs. A second table gives the daemon's CPU, and the supported-kernel
table records, for each kernel, the package booted, how many programs the
default configuration attached, which opt-in sources attached in the
smoke test, and whether the smoke test passed. A failed smoke test on
any supported kernel stops the release.

Read these numbers differently from the workstation figures above:

- **They include virtualisation.** Every switch in a guest costs more
  than on bare metal, and the guest's vCPUs are themselves scheduled by a
  host shared with other tenants. Absolute times are slower and the
  relative overhead can differ from a bare-metal host in either direction.
- **They are noisier.** The runner is shared and its hardware is not
  fixed. The spread column says how much; a change smaller than the
  spread is not a result.
- **Compare them release to release, not with bare metal.** The method,
  workload, VM shape and kernels stay fixed, so a jump between releases
  points at the code. For a number to quote for your own machines, run
  `scripts/bench.sh` on them.
- **TCG fallback.** If a runner has no usable `/dev/kvm`, the guest runs
  under QEMU software emulation with fewer rounds and five runs per side,
  and the kernel's column is labelled TCG. Those cells say whether a
  configuration works, not what it costs.
- **Idle sources cost little here by design.** The guest has no disk
  traffic and runs no commands during the timed runs, so `block_io` and
  `cmdlines` show the cost of having their hooks attached, not of a busy
  disk or a fork-heavy build.

[`scripts/ci/measurements.py`](../scripts/ci/measurements.py) builds the
tables from the VM result lines. To produce them locally after the
[VM setup](validation.md#live-kernel-matrix):

```sh
for kernel in 5.15 6.1 6.8 7.0; do
    RESULTS=results.jsonl scripts/ci/kernel-vm.sh "$kernel"
    RESULTS=results.jsonl scripts/ci/kernel-vm.sh "$kernel" bench
done
python3 scripts/ci/measurements.py results.jsonl --markdown measurements.md
```

## Bugs this benchmark found

### The trigger poller never slept

The baseline/traced comparison is only interesting if the traced half is doing
something it shouldn't. It was: in the PSI polling loop, the common case
(no trigger fired) did a `continue`, which **skipped the sleep at the bottom of
the loop**:

```rust
let fired = lock_runtime(&runtime).observe_psi(&snapshot);
if fired.is_empty() {
    continue;            // <-- skipped sleep_until_stop(poll_interval)
}
```

So instead of sampling `/proc/pressure` every 250 ms, the poller spun as fast as
it could — re-reading pressure files and taking the shared runtime lock in a
tight loop, contending with the collector. The fix is to let an empty `fired`
fall through to the sleep (an empty `for` is a no-op). That single change cut
daemon CPU from **1.6 cores to 0.6 cores** and the measured overhead on
`switch` from **+102 %** to a +26 to +63 % band.

### The collector recorded its own sleep

0.6 of a core was still wrong, and the `cpu` control had been saying so: it
showed the same 64 % on a workload that barely switches. The collector blocked
in `poll` after every drain. Blocking is a `sched_switch`, that event made the
ring buffer readable, and the collector woke to read the record of its own
sleep. It now lets events accumulate for 10 ms between drains.

Same laptop, light desktop use:

| | before | after |
|---|---|---|
| Machine-wide switches | ~509k/s | ~10k/s |
| Daemon CPU | 64 % of one core | 0.5 % of one core |
| History held by 250k events | ~0.5 s | ~25 s |

This is exactly what an overhead benchmark is for, and it is why the harness
ships in the repo rather than a one-off number in a blog post.

## How to read these numbers

- **Tracing a busy machine is proportional to *machine-wide* switch rate**, not
  to your workload. `sched_switch` is global; a container cannot scope it
  (namespaces do not apply to tracepoints). On a 64-core box at millions of
  switches per second, expect several cores of daemon CPU.
- **Relative overhead depends on switch density.** A workload switching 400k
  times per second is slowed a lot; a workload switching 1k times per second
  while burning CPU is slowed ~not at all.
- **Tune the window, not the tracepoint.** The ingest cost is dominated by
  decoding and retaining events. Lower `[history].max_events` to shrink memory
  and the eviction churn; it does not reduce the per-event decode cost.
- **The PID filter (`[bpf].filter_pids`) is for high-switch hosts.** It removes
  the ring-buffer write, the userspace decode and the history entry for every
  task you did not list, which also makes the window last longer. The
  tracepoint still fires on every switch. A miss now skips reading both
  command names and the previous task state. See the
  [VM measurement](#pid-filter-in-a-vm) for the cost of a filter with no matches.
  It is a **pid** filter: coarse, fixed at startup, and only useful when you
  know which tasks you care about (see [Limitations](../README.md#limitations)).

## Reproduce it

```sh
cargo build --release
sudo scripts/bench.sh                       # 200k rounds, 5 reps per phase
sudo ROUNDS=500000 REPS=7 scripts/bench.sh  # tighter
sudo SCENARIO=cpu scripts/bench.sh          # the control
sudo FILTER_PIDS=999999 scripts/bench.sh    # the filter mitigation
sudo STACKS=1 scripts/bench.sh              # one opt-in source (also CGROUPS,
                                            # BLOCK_IO, IRQ, CMDLINES)
```

`bench.sh` refuses to run if a `blackboxd` is already up, so the baseline is
genuinely untraced. See the header of the script for every environment override
(`BIN_DIR`, `REPS`, `ROUNDS`, `SCENARIO`, `PIN_BENCH`, `PIN_DAEMON`,
`FILTER_PIDS`, `RESULT_JSON`, …).
