<div align="center">

# Blackbox

**A flight recorder for the Linux scheduler.**

Always on. Low overhead. When your machine stalls, the trace of what happened
is already on disk.

[![CI](https://github.com/Srujan-rai/Blackbox/actions/workflows/ci.yml/badge.svg)](https://github.com/Srujan-rai/Blackbox/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Srujan-rai/Blackbox?sort=semver)](https://github.com/Srujan-rai/Blackbox/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Linux 5.15+](https://img.shields.io/badge/linux-5.15%2B-informational)
![Rust 1.87+](https://img.shields.io/badge/rust-1.87%2B-orange)

[Website](https://srujan-rai.github.io/Blackbox/) ·
[Quick start](#quick-start) ·
[How it works](#how-it-works) ·
[Docs](#documentation) ·
[Releases](https://github.com/Srujan-rai/Blackbox/releases)

</div>

---

When a box freezes, the interesting part is the half-second *before* anyone
noticed: which tasks were runnable but could not get a CPU, who was holding
it, what was stuck on I/O. By the time you attach `perf`, that moment is gone.

Blackbox keeps a rolling window of every context switch using eBPF and writes
a self-describing trace the instant CPU, memory or I/O pressure crosses a
threshold, the OOM killer fires, or you ask for one. Read it as a plain-text
report, or open it in [Perfetto](https://ui.perfetto.dev/).

```console
$ sudo blackbox start
$ blackbox dump -o incident.json && blackbox report incident.json

top cpu consumers
-----------------
  cpu busy 1.3%, idle 98.7% of observed cpu time

    0.15%     363.2ms  pid 7049     gnome-shell
    0.12%     293.8ms  pid 9194     brave
    0.10%     248.6ms  pid 722381   gnome-terminal-

run-queue latency
-----------------
  time from wakeup or preemption until running, 44051 switch-ins measured

  p50      3us   p90     24us   p99     54us   max 3.0ms

longest scheduler delays
------------------------
  time a runnable task spent waiting for a cpu, after a wakeup or preemption

       3.0ms  pid 2702309  kworker/6:2
       3.0ms  pid 2536026  kworker/1:1
```

<sub>Real output from a lightly used 8-thread laptop on kernel 7.0, trimmed.</sub>

## Highlights

- **Always recording.** A bounded window of the last *N* seconds of
  `sched_switch` and fork/exec/exit events.
- **Follow an entire process.** Set [`filter_tgids`](docs/configuration.md#process-filter)
  to capture existing and future threads of a process. Reports show CPU
  totals by process and Perfetto groups worker tracks by process ID.
- **Which service or container.** Set [`cgroups = true`](docs/configuration.md#cgroup-attribution)
  and the report ranks CPU time and run-queue waits by cgroup v2 path, or
  record only some services with `filter_cgroups`, restarts included.
- **Interrupts too.** `irq = true` samples device interrupt and softirq
  time per CPU, so a CPU drowning in `NET_RX` shows up as such.
- **Which disk, how slow.** `block_io = true` records every block request's
  latency; the report shows p50, p99 and max per device for reads, writes
  and flushes.
- **Blocked on what.** `stacks = true` records the kernel stack of every
  task that blocks, and the report ranks blocked time by stack
  (`io_schedule` under `filemap_fault`, `pipe_read`, `futex_wait`).
- **Command lines, if you want them.** `cmdlines = true` keeps each exec's
  arguments (opt-in, since arguments can hold secrets).
- **Survives its own crash.** With [`[journal]`](docs/configuration.md#journal)
  enabled the window is also appended to disk within a fixed budget, and
  `blackbox recover` rebuilds the last window after a `kill -9` or a reboot,
  with no daemon running.
- **Graphs and alerts.** [`[metrics]`](docs/configuration.md#metrics) writes
  kernel drops, triggers and run-queue p50/p90/p99 for node_exporter's
  textfile collector.
- **Dumps itself when it matters.** PSI triggers for CPU, memory and I/O with
  hysteresis (no dump storms), an OOM-kill trigger, an optional run-queue
  latency trigger, or `blackbox dump` on demand.
- **Answers the real question.** Separates *scheduler latency* (runnable but
  waiting for a CPU) from *blocked time* (sleeping or waiting on I/O), and
  ranks who was eating the CPU. The blocked-time table breaks out waits
  that began in uninterruptible sleep (D state).
- **True run-queue latency.** Measures wakeup and preemption to switch-in in
  the kernel, `runqlat` style, and reports p50/p90/p99/max plus the tasks
  that waited longest.
- **Shows what changed.** `blackbox diff` compares a dump from a normal day
  with the incident dump: CPU and scheduler delay per task, run-queue
  latency per CPU, blocked time by kernel stack, block I/O and interrupt
  time, each per second of its own window, and warns when the two dumps
  cannot be compared.
- **Opens in Perfetto.** `blackbox report --perfetto` emits Chrome JSON that
  loads directly in [ui.perfetto.dev](https://ui.perfetto.dev/), with
  per-task tracks, `runnable` slices where a task waited for a CPU, and
  lifecycle markers.
- **Honest about gaps.** Every dump records its own evictions and kernel-side
  ring-buffer drops, so a lossy trace says so instead of looking complete.
- **Degrades, never dies.** No BTF, no privileges, no object? The daemon keeps
  serving status and trigger dumps, and `blackbox status` tells you why
  collection is off.
- **Small and safe by design.** One tracepoint on the hot path, no kprobes, no
  network, CO-RE so one object runs across kernels.

## Quick start

**Requirements:** Linux 5.15+ with BTF (`/sys/kernel/btf/vmlinux`), and root
or `CAP_BPF` + `CAP_PERFMON` (plus read access to tracefs) to load the BPF
program; the systemd unit runs it as an unprivileged user with exactly those.

### Install a release

On Debian/Ubuntu or Fedora/RHEL, install the `.deb` or `.rpm` from
[Releases](https://github.com/Srujan-rai/Blackbox/releases) (x86_64, each
with a `.sha256`). It sets up the binaries, BPF object, systemd unit,
`blackbox` user and `/etc/blackbox/config.toml`, but does not start anything:

```sh
sudo apt install ./blackbox_<version>-1_amd64.deb   # or: sudo dnf install ./blackbox-<version>-1.x86_64.rpm
sudo systemctl enable --now blackboxd
```

Debian/Ubuntu kernels may also need the sysctl snippet the package ships
under `/usr/share/doc/blackbox/examples/`
([details](docs/operations.md#install-from-a-package)).

Otherwise download the tarball for your architecture from
[Releases](https://github.com/Srujan-rai/Blackbox/releases) and check it
against the attached `.sha256`:

```sh
tar -xzf blackbox-<version>-x86_64-unknown-linux-gnu.tar.gz
cd blackbox-<version>-x86_64-unknown-linux-gnu
sudo install -m755 blackbox blackboxd /usr/local/bin/
sudo install -d /usr/local/lib/blackbox /etc/blackbox
sudo install -m644 blackbox-bpf.o /usr/local/lib/blackbox/
sudo install -m644 examples/config.toml /etc/blackbox/config.toml
```

<details>
<summary><b>Build from source</b></summary>

You need stable Rust 1.87 or newer for the daemon, plus nightly with `rust-src` and a static
[`bpf-linker`](https://github.com/aya-rs/bpf-linker) for the BPF crate.

```sh
./crates/bpf/build.sh release   # BPF object -> ./blackbox-bpf.o
cargo build --release           # CLI and daemon -> target/release/
```

The non-obvious BPF build flags are explained in
[`crates/bpf/BUILD_NOTES.md`](crates/bpf/BUILD_NOTES.md).

</details>

### Use it

```sh
sudo blackbox start                 # start the daemon (--foreground to stay attached)
blackbox status                     # is it collecting? drops? last trigger?

sudo blackbox dump -o incident.json # take a trace right now
blackbox report incident.json       # read it as text
blackbox report incident.json --perfetto > incident.perfetto.json
                                    # ...or drag this onto ui.perfetto.dev
blackbox diff baseline.json incident.json
                                    # what changed since a healthy dump

sudo blackbox stop                  # clean shutdown
```

Triggered dumps land in `/var/lib/blackbox/dumps/` on their own. They are
owner-only (`0600`), so read them with `sudo blackbox report ...`.

### Run it as a service

```sh
sudo install -m644 contrib/blackbox.sysusers.conf /usr/lib/sysusers.d/blackbox.conf
sudo systemd-sysusers               # creates the blackbox system user
sudo install -m644 contrib/blackbox.sysctl.conf /etc/sysctl.d/60-blackbox.conf
sudo sysctl --system                # Debian/Ubuntu: let CAP_PERFMON attach tracepoints
sudo install -m644 contrib/blackboxd.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now blackboxd
```

The unit runs the daemon as the unprivileged `blackbox` user with only
`CAP_BPF`, `CAP_PERFMON`, `CAP_DAC_READ_SEARCH` (tracefs) and `CAP_SYSLOG`
(kernel stack symbols), `NoNewPrivileges` and a strict sandbox
(`ProtectSystem=strict`, `ProtectHome`, no network). Socket and PID file live
in `/run/blackbox`, dumps in `/var/lib/blackbox/dumps`. `blackbox dump` and
`stop` work for root and the `blackbox` user. A missing capability is named
in `blackbox status`. Details, and a root drop-in for kernels before 5.8, in
[docs/operations.md](docs/operations.md#run-under-systemd).

## Commands

| Command | What it does |
|---|---|
| `blackbox start [--config PATH] [--foreground]` | Start the daemon (detached by default) |
| `blackbox status` | Health, collection state, switch history in seconds, kernel drops, last trigger |
| `blackbox dump [-o FILE]` | Write a trace now, to the dump directory or `FILE` |
| `blackbox report FILE [--perfetto] [--top N] [--per-cpu]` | Text report, or Perfetto JSON |
| `blackbox diff BASELINE INCIDENT [--top N]` | Compare a healthy dump with an incident dump: rates per second of each window, tasks matched by name, no daemon needed |
| `blackbox stop` | Shut down cleanly: workers joined, socket and PID file removed |
| `blackbox recover [--dir DIR] [-o FILE] [--all] [--list]` | Rebuild a dump from the on-disk journal, no daemon needed |

`blackboxd` itself takes `--config PATH` and `--no-bpf` (status and triggers
only, handy for development).

## Configuration

Defaults work out of the box. The settings you are most likely to touch:

```toml
[history]
max_events  = 250000    # window size; ~18 MB for switches. Raise it on busy hosts
max_seconds = 30

[pressure]
memory = { enabled = true, threshold_pct = 20.0, consecutive = 4 }

[dump]
keep_last = 10          # retention

[bpf]
# filter_pids = [1234]   # individual thread IDs
# filter_tgids = [1234]  # alternatively, all threads in this process
# cgroups = true          # rank CPU and waits by service or container
```

See [docs/configuration.md](docs/configuration.md) for every option.

## How it works

```mermaid
flowchart LR
    subgraph kernel["Kernel (eBPF)"]
        WK["sched_wakeup"] --> RQ[("RUNQ<br/>pid to enqueue time")]
        RQ --> SW
        SW["sched_switch"] --> RB1[("events ringbuf<br/>8 MiB")]
        LC["fork / exec / exit"] --> RB2[("lifecycle ringbuf<br/>512 KiB")]
    end
    subgraph daemon["blackboxd"]
        COL["collector"] --> HR["bounded history<br/>last N s / max events"]
        TRG["trigger poller<br/>PSI + OOM"] --> DUMP["dump writer"]
        IPC["control socket"] --> DUMP
        HR --> DUMP
    end
    RB1 --> COL
    RB2 --> COL
    PSI["/proc/pressure<br/>/proc/vmstat"] --> TRG
    CLI["blackbox CLI"] --> IPC
    DUMP --> FILE["dump.json"] --> REP["report / Perfetto"]
```

Two decisions shape everything else:

1. **The ring buffer is transport, not storage.** A BPF ring buffer cannot
   hold history, so the "last *N* seconds" lives in userspace and is refilled
   continuously. The honest consequence: history exists only while
   `blackboxd` is running.
2. **All the hard logic is plain, testable Rust.** The BPF side only stamps a
   CPU id, times run-queue waits and copies fixed-size records. Interval reconstruction, latency
   classification, PSI hysteresis and reporting live in `blackbox-core`,
   which runs without privileges.

On-CPU time is rebuilt per CPU from consecutive switches. The outgoing task's
`prev_state` says why it left: preempted or yielded means it was still
runnable (**scheduler latency**); anything else means it **blocked**. Wakeups
are timestamped in BPF, so the wait between a blocked task's wakeup and its
next turn on a CPU counts as latency too. The idle task is counted as idle,
not as a consumer.

More in [docs/architecture.md](docs/architecture.md).

## Overhead

Blackbox reads every context switch, so its cost follows the machine-wide
switch rate, not CPU load.

| Scenario (8-core host) | Cost |
|---|---|
| Compute-bound workload | +0.2% (noise) |
| Nothing but context switches (worst case) | +20%, about 0.2 µs per switch; daemon 2.2% of one core |
| Light desktop use (~10k switches/s) | daemon 0.5% of one core |
| Memory | Switch history holds up to `max_events x 88 B` of records plus queue overhead |

Method, raw numbers and reproduction steps: [docs/overhead.md](docs/overhead.md).
Every release also attaches per-kernel overhead and supported-kernel tables
measured in VMs by the release pipeline; see
[Release measurements](docs/overhead.md#release-measurements) for how to read
them.

## Limitations

- **History only while running**, unless `[journal]` is enabled: then a
  stall that kills `blackboxd` loses at most the last flush interval.
- **Busy hosts shorten the window.** The default 250k events cover 5 s at
  50k switches/s, but only 0.5 s on a host doing 500k/s. `blackbox status`
  shows what yours covers; raise `max_events` or use a PID filter.
- **15-character names.** You get the kernel `comm` and a truncated exec path,
  not full command lines.
- **Needs BTF** (`CONFIG_DEBUG_INFO_BTF`).
- **Not yet:** a journal that outlives a full disk at its configured size
  (it shrinks to what fits).

## Documentation

| Doc | Covers |
|---|---|
| [Configuration](docs/configuration.md) | Every option, triggers, window sizing, PID filter, dump files |
| [Architecture](docs/architecture.md) | Threads, failure posture, interval reconstruction, wire formats |
| [Dump format](docs/dump-format.md) | Schema fields, `prev_state` meanings, completeness counters |
| [Compatibility](docs/compatibility.md) | What 1.x keeps stable: dumps, config keys, journal, CLI/daemon/object mixing, supported kernels |
| [Operations](docs/operations.md) | Running it for real, troubleshooting |
| [Security](docs/security.md) | Privileges, what is recorded, socket access, dumps at rest |
| [Overhead](docs/overhead.md) | Benchmark method and results |
| [Validation](docs/validation.md) | Kernel matrix, historical traces and comparisons with runqlat and perf |
| [Roadmap to 1.0](docs/roadmap-1.0.md) | Milestones, validation goals and compatibility commitments |
| [BPF build notes](crates/bpf/BUILD_NOTES.md) | Why the BPF build flags are what they are |

## Development

```sh
cargo test --workspace                                 # no privileges needed
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check

sudo scripts/demo.sh    # end to end on a real kernel: start, load, dump, report
sudo scripts/bench.sh   # overhead benchmark
```

```text
crates/core     pure analysis: history, reconstruction, PSI/OOM, dumps, reports
crates/daemon   blackboxd: BPF loader, collector, trigger poller, control socket
crates/cli      blackbox: start / status / dump / stop / report
crates/bpf      the tracepoint programs (own toolchain, outside the workspace)
crates/bench    dependency-free workload for the benchmark
```

CI runs formatting, Clippy, the test suite and an unprivileged daemon
test on pull requests and pushes to `main`. It also boots four Linux
kernels and checks live BPF collection. See [validation](docs/validation.md)
to reproduce the checks locally.
Tagged releases publish binaries, the BPF object and checksums.

## License

The userspace crates are [MIT](LICENSE).

The BPF object is dual **MIT/GPL**: reading the tracepoint context needs
`bpf_probe_read`, a GPL-only kernel helper, so the kernel requires a
GPL-compatible licence declaration. The source stays available under MIT, and
the userspace daemon is not affected because the BPF object is a separate
program, not linked into it.
