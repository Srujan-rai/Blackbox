# Roadmap to 1.0

1.0 is a promise, not a feature count: the dump schema, config keys and CLI
stay compatible, the numbers are checked against independent tools, and the
daemon is safe to leave running on a production machine.

Each milestone below ends in a release. Effort is S (days), M (a week or two)
or L (several weeks).

## Where 0.3.0 stands

Done: run-queue latency measured in BPF, the latency trigger, Perfetto
`runnable` slices, the collector no longer tracing its own sleep, bounded
control-socket requests, escaped task names in text output, overhead
re-measured on kernel 7.0.

Open:

- CI builds the BPF object but never loads it into a kernel.
- No daemon-to-CLI integration test in CI.
- Old-schema coverage is one literal v1 test, not fixtures from real releases.
- The control socket serves one client at a time; a bad client can delay
  others by up to 2 s.
- PID-filter overhead was last measured on v0.2.

## 0.4: trust the numbers

The [validation guide](validation.md) covers the kernel tests, historical
captures and local comparisons with `runqlat` and `perf sched`. The
[PID filter results](overhead.md#pid-filter-in-a-vm) include the workload
and reproduction steps. The release gate still requires a passing CI matrix.

| Item | Effort |
|---|---|
| CI job that boots kernels 5.15, 6.1, 6.8 and 7.0 in a VM, loads the object, attaches every program and checks a short dump | M |
| Unprivileged daemon-to-CLI test (`blackboxd --no-bpf`) in CI | S |
| Golden v1, v2 and v3 dumps from real releases; assert `report` and `--perfetto` render them. Done: `crates/cli/tests/fixtures/v{1,2,3}.json` from real captures (provenance in the fixtures README), rendered in both formats by `crates/cli/tests/golden.rs` | S |
| Cross-check run-queue latency against `runqlat` and on-CPU time against `perf sched` on the same workload. Done: the smoke VM test compares on-CPU time, run-queue waits and runs per task against the kernel's own `schedstat` on a contended workload (preemption and wakeups), because the guests have no `runqlat` or `perf`; it is tested on all four kernels under TCG, the tolerances come from measured runs, and the method is in [validation.md](validation.md#kernel-scheduler-accounting). The `runqlat` and `perf sched` comparison stays a manual KVM step (`kernel-vm.sh 7.0 compare`) | M |
| Re-measure PID-filter overhead with `scripts/bench.sh`. Done: `filter_pids = [999999]` is one of the configurations the release pipeline benchmarks on all four kernels, each against its own untraced baseline, and the result is attached to every release; see [Release measurements](overhead.md#release-measurements) | S |

Done when: every supported kernel loads the object in CI, and the latency
distribution agrees with `runqlat` within a stated tolerance.

## 0.5: the right scope

| Item | Effort |
|---|---|
| Process (tgid) filter, so all threads of a service are kept | M |
| Per-cgroup attribution in the report (which container or systemd unit). Done: `[bpf].cgroups`, tested on all four kernels | M |
| cgroup filter: record only selected cgroups and their descendants. Done: `[bpf].filter_cgroups`, follows restarts, tested on all four kernels | M |
| Full command lines for exec events. Done: opt-in `[bpf].cmdlines`, 248 bytes, environment never read, tested on all four kernels | S/M |

Done when: two services running the same binary are told apart in a dump,
and worker restarts keep their history.

## 0.6: answer "why"

| Item | Effort |
|---|---|
| Off-CPU kernel stacks on blocking switch-out, symbolised at dump time. Done: opt-in `[bpf].stacks`, 24 frames, deduplicated, no raw addresses in dumps, tested on all four kernels | M |
| Block I/O latency by device and operation, alongside the `psi_io` trigger. Done: opt-in `[bpf].block_io`, issue to completion, p50/p99/max per device and operation, tested on all four kernels | L |
| IRQ and softirq time per CPU. Done: opt-in `[bpf].irq`, per-CPU counters sampled every 250 ms, per-vector softirq time, Perfetto counters, tested on all four kernels | S/M |

Each source is opt-in, counted in `completeness`, and degrades to plain
scheduler recording when the kernel lacks the hook. Overhead is measured with
each one on and off.

## 0.7: survive the incident

| Item | Effort |
|---|---|
| Optional on-disk rolling journal with a fixed disk budget, written outside the runtime lock, so history survives a daemon crash or restart. Done: opt-in `[journal]`, CRC-framed segments with a byte budget, its own thread, `blackbox recover` rebuilds a dump from the files alone; torn writes, corrupt frames, a full disk, symlinks and boot changes unit-tested, `kill -9` plus recovery and a full tmpfs tested in the kernel VMs | L |
| Control socket that serves clients concurrently. Done: a thread per connection, 32 in all and 4 per unprivileged user, dumps serialised, bounded wait on shutdown | S/M |
| Run under systemd with `CAP_BPF` and `CAP_PERFMON` instead of root. Done: `contrib/blackboxd.service` runs as the `blackbox` user with `CAP_BPF`, `CAP_PERFMON`, `CAP_DAC_READ_SEARCH` (tracefs) and `CAP_SYSLOG` (stack symbols); missing capabilities are named in `blackbox status`; tested on all four kernels as an unprivileged uid. Debian 6.1 and Ubuntu 5.15/6.8 also need `kernel.perf_event_paranoid = 2` (`contrib/blackbox.sysctl.conf`) | M |

Done when: a killed daemon's last window can be recovered, and an interrupted
write, a full disk and a reboot are all tested.

## 0.8 and 0.9: freeze

| Item | Effort |
|---|---|
| Final dump schema and config keys, documented as stable. Done: "Stability" sections in `docs/dump-format.md` (fields keep name, type and meaning in 1.x; additions optional; a changed meaning needs a new schema version) and `docs/configuration.md` (keys and defaults keep their meaning; additions optional); `crates/cli/tests/frozen.rs` pins every dump field path and config key and fails when one disappears | S |
| Metrics as a node_exporter textfile (run-queue percentiles, drops). Done: opt-in `[metrics].textfile`, rewritten atomically every `interval_ms` outside the runtime lock, fixed low-cardinality series (drops, evictions, triggers, dumps, run-queue p50/p90/p99/max, journal and IRQ totals when enabled), failures shown in `blackbox status`, checked in the kernel VM smoke test | S |
| Post-dump hook: run a local command with the dump path. Done: opt-in `[hook]`, an argv array with no shell, the dump path appended and a four-variable environment, program file checked at startup and before each run, one at a time with overlapping dumps counted as skipped, process group killed at `timeout_ms`, no ambient capabilities passed on, output capped and escaped in the log, shown in `blackbox status`; tested unprivileged and in the kernel VMs as root and as the service user | S |
| `blackbox diff` between a normal and an incident dump. Done: `blackbox diff BASELINE INCIDENT`, every rate per second of its own window, tasks matched by name, new and gone rows ranked by change, CPU, scheduler delay, run-queue latency per CPU, blocked time by stack, block I/O and interrupt time; warns about different hosts, scope, missing sources, short windows and drops; checked by the kernel VM smoke test | S/M |
| deb and rpm packages. Done: one `blackbox` .deb and .rpm (cargo-deb, cargo-generate-rpm, `scripts/package.sh`) with both binaries in `/usr/bin`, the BPF object in `/usr/lib/blackbox`, the hardened unit, the sysusers.d user and `/etc/blackbox/config.toml` as a conffile; installing creates the user but enables nothing, removing stops the service; the sysctl snippet and root drop-in ship only as examples. Built and attached with `.sha256` by the release workflow, contents and modes checked in CI | M |
| Fuzz the dump reader and the socket request parser. Done: cargo-fuzz targets in `fuzz/` for the dump file (parse, validate, text, Perfetto), structured dumps through the renderers and `blackbox diff`, socket requests and replies, journal segments through recovery, and every ring buffer record size; a CI job runs each for 30 s. Found and fixed: wall-clock conversion and the recovered clock offset overflowed on extreme timestamps, and report and diff totals (CPU, waits, blocked time, interrupt time, I/O bytes) overflowed when a file's durations summed past `u64::MAX`; they now clamp or saturate, with unit tests | M |

## 1.0

- A written compatibility policy: which schema versions are read, how
  config changes are deprecated, how long each kernel is supported. Done:
  [compatibility.md](compatibility.md); a newer CLI now parses any older
  daemon's `status`, and an unknown request gets an error reply.
- Published overhead and supported-kernel tables, measured by the release
  pipeline. Done: the release workflow boots the packaged build on 5.15,
  6.1, 6.8 and 7.0 (KVM, TCG labelled as such), runs the smoke test and the
  `switch` and `cpu` benchmarks untraced, by default, with a PID filter
  matching nothing and with each opt-in source alone, and attaches
  `measurements.md` and `measurements.json` to the release with a summary
  in its notes (`scripts/ci/measurements.py`, checked in PR CI against
  recorded results). A kernel that fails its smoke test stops the release.
  Measurement jobs read only; the publish job alone writes.
- No open correctness bugs.

## Out of scope

- A network API or fleet server: breaks "no network".
- A web UI: Perfetto already does this better.
- User-space stack profiling: high cost, and `perf` already does it.
