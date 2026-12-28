# Checking Blackbox measurements

The [0.4 milestone](roadmap-1.0.md#04-trust-the-numbers) covers the
collector, the daemon control socket and compatibility with older traces.
The default CI checks need no BPF privileges on the host.

## CLI and compatibility

```sh
cargo test --locked --workspace
cargo build --release --locked --workspace
python3 scripts/ci/ipc.py
```

Run these as a regular user. The IPC test uses a private temporary socket
and starts `blackboxd --no-bpf`. It checks the daemon PID, rejects a
duplicate start, requests both default and explicit dumps, checks retention
and renders an empty window in text and Perfetto. A clean stop must remove
the socket and exit successfully.

The [golden test](../crates/cli/tests/golden.rs) runs the CLI against
[historical captures](../crates/cli/tests/fixtures/README.md). It checks
the CPU, lifecycle and runnable slices as each schema added support.
Schema v1 predates the first published release. The v2 and v3 fixtures
came from published binaries.

## Fuzzing

The parsers that read files and socket input have
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets in `fuzz/`.
That directory is its own workspace and needs nightly Rust, so the stable
build above never compiles it.

| Target | Input |
|---|---|
| `dump_json` | A dump file as `blackbox report` loads it: parse, `validate`, both text layouts, Perfetto, diff against itself, write and reload |
| `dump_render` | A dump built from structured input and shaped to pass `validate`, so most runs reach the renderers |
| `dump_diff` | Two such dumps through `blackbox diff`, both ways |
| `ipc` | A request line as the daemon frames it (first line, under 8 KiB, UTF-8) and a reply as the CLI reads it; both must round-trip |
| `journal_segment` | A journal segment, raw or assembled from frames with correct CRCs, decoded and rebuilt into a dump as `blackbox recover` does |
| `wire_records` | Ring buffer records of every size the collector accepts (switch 64, 72, 88 and 288 bytes, lifecycle 64 and 320, block I/O 48) and `/proc/kallsyms` text |

```sh
cargo install cargo-fuzz --locked
cd fuzz
cargo +nightly fuzz list
mkdir -p corpus/dump_json
cargo +nightly fuzz run dump_json corpus/dump_json seeds/dump_json -- -max_total_time=120
```

The first directory collects new inputs and stays untracked. `seeds/` holds
small starting inputs: the historical fixtures and a segment and dump that
use every optional source. A failure leaves the input in
`artifacts/<target>/`. Replay it with `cargo +nightly fuzz run <target>
<file>`, fix the decoder, and add the case as a unit test in the crate.
A panic on hostile input is a bug. The CI `fuzz` job builds every target
and runs each for 30 seconds.

## Live kernel matrix

On a Debian or Ubuntu x86_64 host, install `qemu-system-x86`,
`busybox-static`, `cpio`, `curl`, `python3` and the
[BPF build prerequisites](../crates/bpf/BUILD_NOTES.md). Build the
release binaries as above, then run from the repository root.

```sh
./crates/bpf/build.sh release
for kernel in 5.15 6.1 6.8 7.0; do
    scripts/ci/kernel-vm.sh "$kernel" || exit 1
done
```

| Kernel | Pinned x86_64 image |
|---|---|
| 5.15 | Ubuntu 5.15.0-25-generic |
| 6.1 | Debian 6.1.0-47-cloud-amd64 |
| 6.8 | Ubuntu 6.8.0-31-generic |
| 7.0 | Ubuntu 7.0.0-14-generic |

The [VM script](../scripts/ci/kernel-vm.sh) checks each package against
its SHA-256 digest before unpacking it. Set `KERNEL_DEB` to reuse the
same package locally. The guest has four vCPUs, 1 GiB of memory, an
in-memory filesystem, no host disk and no network interface. KVM is
preferred. Set `TCG=1` to exercise QEMU software emulation.

The guest checks the running kernel and BTF, then requires a live
collector with run-queue measurements. A known child must appear in the
switch history with a measured wait and matching fork, exec and exit
events. Independent perf counters must see all six hooks while Blackbox
runs. The guest renders the dump in both formats before stopping the
daemon. A guest crash, timeout or absent success marker fails the job.

The guest then restarts the daemon with `filter_tgids` selecting the test
process. One worker starts before attachment and one after. Both exit
before the dump. The test checks their wait times, exit events, CPU report
and Perfetto grouping. A second process running the same executable must
stay outside the recorded group.

Last, the guest mounts cgroup2 and restarts the daemon with `cgroups =
true`. The same busybox loop runs in two cgroups, then in a third that is
removed before the dump. Each task's switches must carry its own cgroup ID,
the dump must name the two live cgroups and the root, keep the removed one
as an ID without a path, and stay schema 3 with no thread groups. The
report and Perfetto must show the paths.

The interrupt-time test enables `irq` on an idle guest for 1.5 s and
requires at least four samples of 0.2 to 1 s, some softirq time (timer, RCU
and scheduler softirqs run even when idle), no CPU above 100% of an
interval, and the table in the report.

The block I/O test attaches a loop device to a tmpfs file (loading Debian
6.1's `loop.ko`, which the VM script copies from the kernel package),
enables `block_io`, and writes then reads 64 blocks with `O_DIRECT`. Every
byte must appear as `loop0` reads and writes with a latency between 0 and
1 s, the `fsync` must show as a flush, and the report must have the
table.

The kernel stack test enables `stacks`, runs `sleep` and a `cat` blocked on
an empty pipe, and requires `nanosleep` in the sleeper's stacks,
`pipe_read` in the reader's, the stack table in the report, and no raw
kernel address anywhere in the dump.

The command-line test enables `cmdlines`, runs a short and a 300-byte
command with a secret in the child's environment, and requires the exact
argument list, a truncation flag on the long one, the arguments in the
report, and no trace of the environment variable anywhere in the dump.

The cgroup filter test selects `/svc-a` and a `/later` path that does not
exist yet. A child cgroup created after attachment, `/svc-a` recreated with
a new ID, and `/later` once created must all be recorded with their exit
events; the same loop in `/svc-b` must only appear as the cgroup-0
neighbour of a kept switch. `status` must list `/later` as not present
until it exists, and the dump must be schema 5.

## Release tables

Every release attaches `measurements.md` and `measurements.json`, built by
[`scripts/ci/measurements.py`](../scripts/ci/measurements.py) from the
release workflow's own VM boots of the packaged build:

- **Supported kernels.** The smoke test above, booted once per kernel. The
  guest prints one `BLACKBOX_RESULT` JSON line with the kernel release, the
  hooks perf saw, the BPF programs the default configuration attached
  (counted from the daemon's link and perf event descriptors) and each
  opt-in source that `status` reported recording. `kernel-vm.sh` adds a
  host line with the package booted and the verdict when `RESULTS` names a
  file, also when the guest fails. A kernel without a passing smoke boot
  fails the release.
- **Overhead.** `kernel-vm.sh <kernel> bench` on each kernel; see
  [Release measurements](overhead.md#release-measurements) for the method
  and how to read it.

Pull request CI uploads the same smoke result lines from its kernel matrix
and checks the script against recorded results in
`scripts/ci/testdata/` (`scripts/ci/test_measurements.py`).

## Kernel scheduler accounting

The guests have neither `runqlat` nor `perf`, so the smoke test checks
Blackbox against the kernel's own per-task accounting instead:
`/proc/<pid>/task/<tid>/schedstat` gives on-CPU time
(`sum_exec_runtime`), run-queue wait (`run_delay`) and times run, all
in nanoseconds. It needs `CONFIG_SCHED_INFO`, which all four kernels have;
the test fails if the file is missing.

Three busy processes and two that run about 0.3 ms then sleep 1 ms share
CPU 3, so both preemption and wakeup waits occur. The test process stays on
CPU 0. It stops all five tasks with `SIGSTOP`, reads their schedstat,
resumes them with `SIGCONT` for 2 seconds, then stops and reads them
again. Because the tasks are neither running nor queued at either read, no
slice or wait is cut in two at the edges. Every slice and wait in the
interval is complete in both views. `SIGCONT` is a wakeup, so the first
wait of each task is measured like the others.

The test takes a dump, renders it with `--perfetto` (the same
reconstruction as `blackbox report`), and compares each task:

- **On-CPU time.** The sum of its `on-cpu` slices, against the change in
  `sum_exec_runtime`.
- **Run-queue wait.** The sum of its `runnable` slices (waits after a
  preemption or a wakeup), against the change in `run_delay`.
- **Run-queue wait from `runq_ns`.** The sum of the `runq_ns` values on
  its switch-ins, which the BPF program measured directly, against the
  same change in `run_delay`. Every switch-in in the interval must carry a
  measured wait. This checks the kernel-side stamps on their own, apart
  from how the report splits gaps.
- **Switch-ins.** Switches to the task, against the change in the third
  field.

The tools place a switch slightly differently. Blackbox uses the time of
the `sched_switch` tracepoint. The kernel charges both tasks at its cached
run-queue clock, which is read earlier in `__schedule()`. After a wakeup
preemption, that clock is the wakeup time (`rq_clock_skip_update`). The
difference moves time between neighbouring tasks, or between a task's CPU
time and its wait, but does not create or lose time. The direction differs
by scheduler: on the CFS kernels the sleepers read low on CPU and high on
waits, and on 7.0 (EEVDF) they read high on CPU.

Measured under TCG on December 28, 2026. Each column shows the largest
difference across all tasks and runs:

| Linux | Runs | On-CPU per task | Wait per task | Per switch | Total on-CPU | Busy on-CPU + wait | Switch-ins |
|---|---:|---:|---:|---:|---:|---:|---:|
| 5.15 | 7 | 11.0 ms (2.7%) | 13.2 ms (2.3%) | 10.8 µs | 0.005% | 0.19 ms | exact |
| 6.1 | 7 | 11.4 ms (2.8%) | 13.2 ms (2.2%) | 11.4 µs | 0.008% | 0.08 ms | exact |
| 6.8 | 7 | 2.7 ms (1.0%) | 7.6 ms (0.7%) | 5.9 µs | 0.005% | 0.08 ms | exact |
| 7.0 | 10 | 6.0 ms (2.2%) | 4.8 ms (0.5%) | 6.0 µs | 0.008% | 0.73 ms | ±1 |

"Per switch" divides a task's larger difference by the number of switches
it took part in, which is two per run. The total covers all five tasks.
Busy tasks never block between the stops, so their on-CPU time plus wait
must match the kernel's sum however it is split.

The test allows:

- 3 ms plus 40 µs per switch for each task's on-CPU time and each of its
  two wait sums, about
  3.5 times the worst measured per-switch value
- 2 ms plus 0.2% for the five tasks' total on-CPU time
- 2 ms plus 0.1% for each busy task's on-CPU time plus wait
- a difference of 2 switch-ins per task

Per-task differences up to a few percent come from the switch placement
above. A classification error is much larger. If a woken task's wait were
counted as blocked time, or a preempted task's wait were missed, the test
would be off by hundreds of milliseconds. The fixed 2 or 3 ms in each
allowance leaves room for a virtual CPU that a loaded host stalls in the
middle of one switch, which can delay that switch by milliseconds.

### A task preempted while going to sleep

A task that has set a sleep state but not yet called `schedule()` can be
preempted. `sched_switch` then reports it as `R+` (`TASK_REPORT_MAX`), so
the BPF program stamps its run-queue entry at the preemption. If its waker
then wakes it while it is still queued, `ttwu_runnable()` fires
`sched_wakeup` and the stamp is replaced by the wakeup time. `runq_ns`
then counts from the wakeup, not the preemption.

This is intended. Without the preemption the task would have reached
`schedule()`, slept, and become runnable at the wakeup, so only the time
after the wakeup is delay the scheduler added. The other tools agree:

- The kernel's `run_delay` counts none of this wait. `sched_info_depart()`
  starts the wait clock only for a task whose state is `TASK_RUNNING`, and
  `ttwu_runnable()` does not enqueue the task again, so
  `sched_info_arrive()` adds nothing (checked in 5.15, 6.8 and current
  mainline `kernel/sched/stats.h` and `core.c`).
- BCC's `runqlat` stamps a switched-out task only when `prev->__state` is
  `TASK_RUNNING`, so it too measures from the wakeup.

A wakeup cannot replace any other preemption stamp: a task preempted in
`TASK_RUNNING` fails `ttwu_state_match()`, so no `sched_wakeup` fires for
it. The report's gap view still counts the whole gap after an `R+`
switch-out as runnable, so in this case the gap is longer than `runq_ns`.

The case needs kernel preemption inside a few instructions. On December
28, 2026 two 7.0 guests (TCG, `preempt=lazy` and `preempt=full`) ran three
and six pairs of pipe ping-pong processes with two busy processes on one
CPU, four runs in all. Of about 1,250 runnable switch-outs of ping-pong
tasks (and 1,350 of the busy ones), no stamp was replaced: every switch-in
after one carried exactly the gap.

### Run-queue map capacity

`RUNQ` holds one stamp per task waiting for a CPU. It is a common-LRU
hash, and CPUs keep free nodes in private batches (up to 128 each, from
`kernel/bpf/bpf_lru_list.c`), so it evicts before it is full, and what it
evicts is the oldest stamp: the task that has waited longest. The daemon
therefore sizes it at load time to 32,768 entries plus 256 per possible
CPU.

Measured on December 28, 2026 on a 7.0 guest (TCG, 4 vCPUs) with an
object whose map was cut to 2,048 entries, so the effect shows at a size
the guest can fill. Busy threads ran for 6 seconds; a wait counts as lost
when a switch-in after a runnable switch-out carries no `runq_ns`:

| Busy threads | `RUNQ` entries | Runnable waits | Lost |
|---:|---:|---:|---:|
| 1,500 | 2,048 | 40,015 | 0 |
| 1,900 | 2,048 | 40,054 | 25,192 (63%) |
| 1,900 | 2,048 + 4 × 256 | 40,206 | 0 |

With the full-size map, 1,500 busy threads and 1,500 threads woken
together by one broadcast lost no waits either.

## Independent measurements

Timing checks run separately on KVM. Use a native `perf` binary with
`perf sched` support and BCC's compiled `runqlat-libbpf` from
`libbpf-tools`. Set `PERF` to the binary if the default command is a
distribution wrapper. Set `RUNQLAT` if the executable is outside
`/usr/sbin`.

```sh
scripts/ci/kernel-vm.sh 7.0 compare
scripts/ci/kernel-vm.sh 7.0 bench
```

The [comparison](../scripts/ci/compare.py) records the same single-threaded
worker in all three tools. Two processes share one virtual CPU and yield
between busy periods for 2.5 seconds. The competing process cycles through
350, 700, 1,400 and 2,800 µs turns. The worker stops briefly before
contention so `runqlat -p` can attach to its PID. Blackbox and perf
also observe the worker's creation, so a one-sample difference is expected.

- **Run-queue latency.** Convert the worker's positive `runq_ns` values
  to whole microseconds, then use the same buckets as runqlat (0–1, 2–3,
  4–7, and so on). Both tools must see at least 300 waits. Counts must
  agree within 5% of runqlat. At every bucket boundary the cumulative
  percentages must differ by at most 10 percentage points.
- **On-CPU time.** Compare the worker's total in the text report to the
  runtime for the same PID in `perf sched latency -p` from a system-wide
  `perf sched record`. Require at least 300 switches and at most 5%
  relative error. Missing data, kernel drops or a truncated Blackbox
  recording fail the comparison.

The tolerances allow for different hook timestamps, process startup and
rounding in the CLI. This workload checks scheduler contention. It does
not establish accuracy for every workload. See the
[PID filter benchmark](overhead.md#pid-filter-in-a-vm) for timing costs.

### Local results on December 21, 2026

One run per kernel used the same release build, BCC libbpf-tools 0.35.0
and perf 7.0.14. Each row compares simultaneous recordings of one PID.
The largest gap is measured in percentage points at a runqlat bucket
boundary. Blackbox rounds CPU times between one and ten seconds to hundredths
of a second.

| Linux | Waits, runqlat / Blackbox | Largest gap | perf sched | Blackbox CPU | Relative error |
|---|---:|---:|---:|---:|---:|
| 5.15 | 958 / 959 | 0.10 | 1,248.528 ms | 1,250.0 ms | 0.12% |
| 6.1 | 953 / 954 | 0.10 | 1,248.955 ms | 1,250.0 ms | 0.08% |
| 6.8 | 950 / 951 | 0.11 | 1,250.644 ms | 1,250.0 ms | 0.05% |
| 7.0 | 1,796 / 1,797 | 0.17 | 484.479 ms | 482.8 ms | 0.35% |

All four guests passed the attachment, dump, perf visibility and timing
checks. These results compare tools within a run. The scheduler chooses
how often each process runs, so the sample counts and CPU times can differ
between runs.
