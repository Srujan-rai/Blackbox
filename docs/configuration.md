# Configuration

`blackboxd` reads `/etc/blackbox/config.toml` (override with `--config PATH`).
An annotated copy lives in [`examples/config.toml`](../examples/config.toml).

- A **missing** file at the default path means defaults.
- A missing custom `--config` path is a startup error.
- A **malformed** file is a startup error.
- **Unknown keys are rejected**, so a typo never becomes a silent default.

## Full reference

```toml
[history]
max_events  = 250000      # hard cap on retained events (~22 MB at 88 B per switch)
max_seconds = 30          # cap on the window's width

[pressure]
poll_interval_ms = 250
cpu    = { enabled = true, threshold_pct = 80.0, consecutive = 4 }
memory = { enabled = true, threshold_pct = 20.0, consecutive = 4 }
io     = { enabled = true, threshold_pct = 20.0, consecutive = 4 }
oom    = { enabled = true }

[latency]
enabled     = false       # dump on high run-queue latency
p99_ms      = 50          # 1..=4294
consecutive = 4
min_samples = 100

[dump]
dir               = "/var/lib/blackbox/dumps"
keep_last         = 10    # keep the newest N dumps; omit for unlimited
timestamped_names = true

[bpf]
# object_path = "/usr/local/lib/blackbox/blackbox-bpf.o"
# filter_pids = [1234, 5678]   # individual thread IDs
# filter_tgids = [1234]        # alternatively, whole processes
# cgroups      = false         # record each task's cgroup v2 at every switch
# filter_cgroups = ["/system.slice/nginx.service"]  # or only these cgroups
# cmdlines     = false         # keep exec arguments (may contain secrets)
# stacks       = false         # kernel stack of every task that blocks
# block_io     = false         # latency of every block I/O request
# irq          = false         # interrupt time per cpu, sampled every 250 ms

[ipc]
# restrict_mutations = true    # (default) dump/stop need the daemon owner or root;
#                              # status is always open. false = any local user.

[journal]
# enabled           = false    # keep the window on disk too, for crash recovery
# dir               = "/var/lib/blackbox/journal"
# max_bytes         = 268435456  # 256 MiB disk budget for all segments
# segment_bytes     = 16777216   # 16 MiB per segment file
# flush_interval_ms = 1000       # 100..=60000; a crash loses at most this much

[hook]
# command    = ["/usr/local/bin/ship-dump", "--to", "backup"]  # dump path appended
# timeout_ms = 30000           # 100..=600000; the process group is killed after it

[metrics]
# textfile    = "/var/lib/node_exporter/textfile_collector/blackbox.prom"
# interval_ms = 15000          # 1000..=300000
```

## Stability

From 1.0 every key documented here is stable for all 1.x releases: none is
removed or renamed, and its default and meaning stay the same. New keys may
be added, always optional with a default that keeps earlier behaviour, so a
1.x config keeps working on every later 1.x daemon.

Unknown keys are still rejected, so a config that uses a key added in a later
release fails on an older daemon with an error naming the key, rather than
being silently ignored. The full list of keys is held by
`crates/cli/tests/frozen.rs` (`crates/cli/tests/fixtures/config-keys.txt`).
## Triggers

`consecutive` must be at least 1. A trigger needs N samples at or above its threshold
before it fires, and after firing it re-arms only once the reading drops back
below the threshold. A sustained stall produces one dump, not one per sample.

Use `enabled = false` to disable a trigger. Omitted fields keep their
resource defaults. For example, `cpu = { consecutive = 2 }` keeps the 80%
CPU pressure threshold.

`oom` has no threshold or window: any advance of the kernel's `oom_kill`
counter in `/proc/vmstat` fires it. The first reading after startup only sets
the baseline, so a kill that happened before the daemon started never fires.

Each PSI trigger also takes `window = "avg10" | "avg60" | "avg300"` (default
`avg10`), the kernel average it compares against.

`[latency]` fires when the p99 run-queue wait (time a runnable task spent
waiting for a CPU) is at least `p99_ms`. It is off by default because the right
limit depends on the workload; take a manual dump and read your normal p99 from
the report first.

- One sample covers one `pressure.poll_interval_ms`, or longer if fewer than
  `min_samples` waits were seen in that time.
- It needs `consecutive` samples over the limit to fire, and the same number
  under it to re-arm. These samples are not smoothed like PSI, so a single
  quiet one does not re-arm it.
- It needs run-queue measurements. Without BPF, or with an object that does not
  measure them, it never fires; the daemon logs that at startup.
- A wait is counted when the task finally runs, so a task still stuck in the
  queue does not count yet.
- With either filter set, only selected threads contribute waits.

## History window

The retained trace is `min(max_events / event_rate, max_seconds)` wide. The
default 250k events hold 5 s at 50k switches/s but only 0.5 s at 500k/s, and
the rate climbs exactly when you need the trace most. `switch history` in
`blackbox status` shows the span you actually get. Raise `max_events` (memory grows at 88 B per switch) or
cut ingest with `filter_pids`; `max_seconds` only widens already-quiet
windows.

`blackbox status` shows the approximate span of retained switches in seconds.
Both streams use the same time limit, so a quiet stream cannot extend a
dump with stale events. If both streams go quiet, the window can become empty.

## Finding the BPF object

The object is located by, in order:

1. `[bpf].object_path` (a missing file here is a startup error)
2. the `BLACKBOX_BPF_OBJECT` environment variable
3. `/usr/local/lib/blackbox/blackbox-bpf.o`
4. `/usr/lib/blackbox/blackbox-bpf.o`
5. `./blackbox-bpf.o`

If nothing is found, the daemon logs why, reports `bpf_attached: false` in
`blackbox status`, and keeps serving status and trigger dumps.

## Process filter

Set `[bpf].filter_tgids` to host process IDs, also called thread group
IDs (TGIDs). For example, to trace every thread of two processes that
run the same binary, set the following in the daemon config and restart it.

```toml
[bpf]
filter_tgids = [1234, 5678]
```

Blackbox checks both sides of a switch at the time it happens. This
includes workers that started before the daemon and workers that exit
before a dump. New threads are included automatically. A fork from a
selected process appears in its lifecycle, but a child process has its own
TGID and needs its own entry to collect its CPU history.

The list accepts up to 32 nonzero IDs. Set only one of `filter_tgids` and
`filter_pids`. Leave both empty for machine-wide collection. IDs are
numeric and fixed until restart. A different process reusing a selected
ID will also match. A service restarting with a different process ID
requires a config update and daemon restart.

Process filtering needs kernel BTF and a matching BPF object. If either
is unavailable the daemon reports the failure in `blackbox status` and
leaves collection disabled. [Schema 4](dump-format.md#process-scoped-traces)
preserves the process IDs for offline reports.

## cgroup attribution

Set `[bpf].cgroups = true` to record which cgroup v2 each task was in at
every switch. `blackbox report` then adds a `cpu by cgroup` table: CPU time,
share of busy time, and run-queue wait p99 and max for each service, slice
or container. Perfetto shows the path in each slice's `cgroup` argument.

```toml
[bpf]
cgroups = true
```

It works machine-wide or together with `filter_tgids`, but not with
`filter_pids`, and the daemon refuses that combination at startup. It reads
four kernel pointers per switch for each task, so it is off by default.
Measure it with `sudo CGROUPS=1 scripts/bench.sh` before enabling it on a
busy host.

The kernel reports a cgroup by ID. The daemon turns IDs into paths when a
dump is written by walking the cgroup2 mount, so a cgroup removed before
the dump keeps only its ID and the report says it was removed. A host
without a cgroup2 mount (cgroup v1 only) records every task in the root
cgroup; the daemon logs this at startup.

Like process filtering, it needs kernel BTF and a matching BPF object. If
either is unavailable the daemon reports the failure in `blackbox status`
and leaves collection disabled.

## cgroup filter

Set `[bpf].filter_cgroups` to record only tasks in those cgroup v2 paths or
any cgroup below them. Paths are relative to the cgroup2 mount, as
`systemd-cgls` or `/proc/<pid>/cgroup` show them:

```toml
[bpf]
filter_cgroups = ["/system.slice/nginx.service", "/kubepods.slice"]
```

- A task counts when its cgroup, or any parent up to 24 levels, is listed.
  Child cgroups created later are included.
- `systemctl restart` removes a unit's cgroup and creates a new one with a
  new ID. The daemon resolves the paths again every 0.5 s, so a restarted
  service is recorded again within about half a second.
- A path that does not exist yet is allowed: `blackbox status` lists it as
  `not present`, and it is recorded once created. Check that line for typos.
- It implies `cgroups = true`, and excludes `filter_pids` and
  `filter_tgids`. Up to 32 paths; `/` itself, `.` and `..` are rejected.
- Like the PID filter, only selected tasks have complete histories. The
  other side of a kept switch carries cgroup 0 and is left out of CPU and
  wait statistics. Dumps use [schema 5](dump-format.md#cgroup-scoped-traces).

## Command lines

Set `[bpf].cmdlines = true` to keep each exec's arguments, up to 248 bytes,
so the report shows `exec: /usr/bin/rsync (pid 4121): rsync -a /data
/backup` instead of only the path, which is cut at 15 characters. Longer
command lines end with `...`.
It costs one user-memory read per exec and works with every filter.

It is off by default because arguments can contain passwords and tokens,
and dumps keep them. Read [what is recorded](security.md#what-is-recorded)
before enabling it.

## Kernel stacks

Set `[bpf].stacks = true` to record the kernel stack (up to 24 frames) of
every task that blocks, at the moment it leaves the CPU. The report then
answers "blocked on what": a `blocked time by kernel stack` table ranks
stacks by total blocked time, with the sleep count and the task that
blocked there most, skipping the scheduler's own frames:

```text
       2.41s  318 sleeps, mostly pid 9120 postgres and 3 other tasks
              io_schedule+0x46
              folio_wait_bit_common+0x13d
              filemap_fault+0x5c2
```

Preempted tasks get no stack: they were not waiting for anything. Each
distinct stack is stored once (up to 16,384 live stacks); events keep a
4-byte ID. Addresses are turned into `function+0xoffset` from
`/proc/kallsyms` when a dump is written, and dumps never contain raw
kernel addresses. If symbols are hidden from the daemon, frames read `?`.

It uses the process hooks, so it works machine-wide, with `filter_tgids`
or with `filter_cgroups`, not with `filter_pids`. Its cost is a stack walk
per blocking switch; measure with `STACKS=1 scripts/bench.sh` before
enabling it on a busy host.

## Block I/O latency

Set `[bpf].block_io = true` to record the issue-to-completion time of every
block request. The report gains a `block i/o latency` table with count,
bytes, p50, p99 and max per device and operation, so a `psi_io` dump shows
which disk was slow and whether reads, writes or flushes were:

```text
  device         op          count      bytes       p50       p99       max
  nvme0n1        read         5120    80.0MiB     110us     1.9ms      14ms
  nvme0n1        write         904    31.2MiB     160us      38ms      41ms
  nvme0n1        flush          12         0B     1.2ms     9.8ms     9.8ms
```

Latency starts when the request is issued to the driver, so time spent
queued in the block layer before that is not included. Requests issued
before the daemon attached are skipped. Completions are kept in a window
with the same `max_events`/`max_seconds` caps as the scheduler history.

Block I/O is device-wide: requests complete in interrupt context, so
`filter_pids`, `filter_tgids` and `filter_cgroups` do not apply to it. It
works with all of them. A kernel without readable block tracepoint formats
logs why and records everything else.

## Interrupt time

Set `[bpf].irq = true` to sample how much of each CPU went to device
interrupt handlers and to each softirq vector (`NET_RX`, `TIMER`, `BLOCK`,
`RCU`...). A CPU busy in interrupts looks idle or slow to every task on it,
so this explains on-CPU time that the scheduler tables cannot. The report
gains an `interrupt time` table per CPU with the busiest vector and the
worst 250 ms interval, and Perfetto gets one counter track per CPU:

```text
    cpu  hardirq  softirq  busiest softirq       peak  peak at
      3     2.1%    38.4%  NET_RX 36.9%         91.0%  2026-12-28T10:02:30Z (250.0ms interval)
```

Nothing is emitted per interrupt: the BPF programs add up nanoseconds in
per-CPU counters, and the daemon reads them every 250 ms. Device handlers
(`irq_handler_entry`/`_exit`) are counted; the local timer interrupt and
IPIs do not pass through those tracepoints and are not. A handler that
interrupts a softirq counts as handler time only. Like `block_io` this is
CPU-wide and the filters do not apply.

## PID filter

`[bpf].filter_pids` (up to 32 thread IDs) is written into the
kernel-side `FILTER` map before any tracepoint attaches.

- A `sched_switch` record is kept when **either** side of the switch is listed.
- A lifecycle event is kept when its subject is listed.
- The filter is fixed for the daemon's lifetime; restart to change it.
- pid `0` (the idle task) is rejected: it sits on one side of most switches
  and would quietly turn the filter back into machine-wide tracing.
- Entries are kernel **thread** ids. Listing a multi-threaded process's pid
  traces its main thread only. Use `filter_tgids` for all threads.
- Run-queue latency is measured only for listed tasks. The other side of a
  kept switch has `runq_ns` 0 (unmeasured): its earlier switches and wakeups
  were filtered out, so any wait computed for it would be wrong.
- New dumps record the PID list. Reports and Perfetto use it to exclude
  neighbouring tasks from CPU and wait statistics. A filtered report shows
  the share of CPU time among the selected tasks.

The tracepoints still fire either way. What the filter removes is the ingest,
decode and history cost, which is most of the daemon's CPU (see
[overhead.md](overhead.md)).

## Journal

Off by default. With `[journal].enabled = true` the daemon also appends the
history window to disk, so the last window survives a daemon crash, a
`kill -9`, an OOM kill of the daemon itself, or a reboot. After one, rebuild
a dump from the files alone, with no daemon running:

```sh
sudo blackbox recover -o /tmp/incident.json   # reads [journal].dir from the config
blackbox report /tmp/incident.json
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Write the journal. |
| `dir` | `/var/lib/blackbox/journal` | Absolute path. Created mode `0700`; refused if it is a symlink or writable by group or others. |
| `max_bytes` | `268435456` (256 MiB) | Budget for all segment files together. At least `2 * segment_bytes`, at most 1 TiB. |
| `segment_bytes` | `16777216` (16 MiB) | A segment is closed at this size and the next one started. 64 KiB to 1 GiB. |
| `flush_interval_ms` | `1000` | How often new records are copied out, appended and `fdatasync`ed. 100 to 60000. A crash loses at most the newest interval. |

- The journal holds what the window holds: every switch, lifecycle event and
  enabled source (`stacks`, `block_io`, `irq`, cgroup paths). Stacks are
  symbolised before they are written, so a journal never carries raw kernel
  addresses.
- When the budget is reached the oldest segment is deleted. Each switch
  costs 92 bytes on disk, so at 100k switches/s the default budget holds
  about 28 s: raise `max_bytes` (or narrow the scope with a filter) to keep a
  full `max_seconds` window on a busy host. `blackbox recover` rebuilds at
  most `max_seconds` by default; `--all` keeps everything on disk.
- Cost: one copy of the new records under the runtime lock per flush (the
  same kind of copy a dump makes, but only of the increment), and one
  sequential append plus `fdatasync` per flush on its own thread.
- A failure (unwritable directory, full disk) never stops recording. It is
  logged once, shown as `FAILING` in `blackbox status`, and retried every
  flush. On a full disk the oldest segment is deleted and the budget is
  lowered to what fitted, for the rest of the run, so the journal keeps the
  newest history in the space there is.
- If records leave the in-memory window faster than one flush interval
  (`max_events` reached within a second), status shows `records missed`:
  lower `flush_interval_ms` or raise `max_events`.

## Post-dump hook

Off by default. With `[hook].command` set, the daemon runs that command
after every dump it writes (PSI, OOM, latency and manual dumps, including
`blackbox dump -o`), with the dump's absolute path appended as the last
argument. `blackbox recover` runs no hook: it needs no daemon.

```toml
[hook]
command    = ["/usr/local/bin/ship-dump", "--to", "backup"]
timeout_ms = 30000
```

| Key | Default | Meaning |
|---|---|---|
| `command` | `[]` (off) | Program and arguments as an array. Never passed to a shell: no quoting, globbing, `$VAR` or `;` is interpreted. The program must be an absolute path. At most 64 entries. |
| `timeout_ms` | `30000` | How long a run may take. At the timeout its whole process group gets `SIGKILL`. 100 to 600000. |

- The program file must be a regular, executable file owned by root or by
  the daemon's user and not writable by group or others, and so must every
  directory above it (sticky ones like `/tmp` excepted from the writability
  rule). The path must be canonical, naming the file itself: a symlink
  anywhere in it (`/bin/sh` on a merged-`/usr` system) or a `..` is refused,
  since a link could be swapped after the check. This is
  checked at startup, where a failure is a configuration error, and again
  before every run, where a failure is counted and logged.
- The environment is exactly `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`,
  `BLACKBOX_DUMP_PATH` (the dump's absolute path), `BLACKBOX_TRIGGER` (the
  trigger reason, like `psi_cpu`, `oom` or `manual`) and, when the trigger has
  one, `BLACKBOX_TRIGGER_DETAIL`. Nothing else of the daemon's environment
  is passed on. The working directory is `/`, stdin is `/dev/null`.
- The first 4 KiB of stdout and of stderr are logged on one line each, with
  newlines and control characters escaped. The rest is counted, not kept.
- It runs on its own thread, after the dump is complete and with no lock
  held: recording, triggers and the control socket never wait for it. One
  runs at a time. A dump that finishes while the previous hook still runs
  does not queue another: it is counted as skipped. Keep the hook quick, or
  have it hand the path to something else, if dumps can come in bursts.
- A failing, refused or killed hook never affects the daemon or the dump.
  `blackbox status` shows the command, runs, failures, skips and how the
  last run ended. Other local users see only the program and an argument
  count, not the arguments or dump paths, and the startup log names only
  the program. When the daemon stops, a running hook is killed.
- It runs with the daemon's user and, under the systemd unit, inside its
  sandbox, but without its capabilities: see
  [security.md](security.md#post-dump-hook). For an example that copies dumps
  off the host, see [operations.md](operations.md#shipping-dumps-off-the-host).

## Metrics

Off by default. With `[metrics].textfile` set the daemon writes its counters
in the Prometheus text format for node_exporter's
[textfile collector](https://github.com/prometheus/node_exporter#textfile-collector),
so drops, triggers and run-queue latency can be graphed and alerted on.
Wiring it up is in [operations.md](operations.md#metrics).

| Key | Default | Meaning |
|---|---|---|
| `textfile` | unset (off) | Absolute path of the file, ending in `.prom`, normally inside node_exporter's `--collector.textfile.directory`. |
| `interval_ms` | `15000` | How often the file is rewritten. 1000 to 300000. Checked even with `textfile` unset. |

| Metric | Type | Labels |
|---|---|---|
| `blackbox_build_info` | gauge, always 1 | `version` |
| `blackbox_start_time_seconds` | gauge | |
| `blackbox_bpf_attached` | gauge, 0 or 1 | |
| `blackbox_runq_measured` | gauge, 0 or 1 | |
| `blackbox_events_recorded_total` | counter | `stream`: `sched`, `lifecycle`, `block_io` (with `[bpf].block_io`) |
| `blackbox_events_evicted_total` | counter | `stream` |
| `blackbox_kernel_drops_total` | counter | `stream` |
| `blackbox_triggers_total` | counter: dumps attempted | `reason`: `manual`, `oom`, `psi_cpu`, `psi_io`, `psi_memory`, `runq_latency` |
| `blackbox_dumps_written_total`, `blackbox_dump_failures_total` | counter | |
| `blackbox_runq_waits` | gauge: waits in the window | (when run-queue latency is measured) |
| `blackbox_runq_latency_seconds` | gauge | `quantile`: `0.5`, `0.9`, `0.99` (when the window has waits) |
| `blackbox_runq_latency_max_seconds` | gauge | |
| `blackbox_stacks_dropped_total` | counter | (with `[bpf].stacks`) |
| `blackbox_journal_bytes`, `blackbox_journal_budget_bytes`, `blackbox_journal_failing` | gauge | (with `[journal]`) |
| `blackbox_journal_records_written_total`, `_records_missed_total`, `_records_skipped_total`, `_flushes_failed_total` | counter | (with `[journal]`) |
| `blackbox_hardirq_seconds_total` | counter | (with `[bpf].irq`) |
| `blackbox_softirq_seconds_total` | counter | `vector`: `HI`, `TIMER`, `NET_TX`, ... (with `[bpf].irq`) |

- Counters start at 0 when the daemon starts and only grow while it runs;
  `blackbox_start_time_seconds` changes on a restart. Run-queue percentiles
  are nearest-rank over the waits in the current history window (the same
  method as `blackbox report`), so they cover `max_seconds` or less when
  `max_events` binds. A wait at `4.294967295` s is saturated: at least that.
- Labels never name a process, pid or cgroup, so the series count is fixed.
- Cost: one copy of the window's run-queue waits under the runtime lock per
  interval (4 bytes per measured switch, at most `max_events`); sorting,
  formatting and the write happen on the metrics thread with no lock held.
- The file is replaced atomically (an `O_EXCL` temporary file named
  `.blackbox.prom.<pid>.tmp`, which node_exporter ignores, then a rename),
  mode `0644`. A missing directory is created `0755`. The directory must
  not be a symlink, nor writable by group or others unless sticky; every
  ancestor must also belong to root or the daemon's user. See
  [security.md](security.md#metrics-file). A symlink at the file name is
  replaced, never followed.
- A failed write never stops recording: it is logged once, shown as
  `FAILING` in `blackbox status`, and retried every interval. A clean stop
  removes the file it wrote (not anything put there since), so stale
  numbers are not served as live.

## Dumps on disk

- Written atomically (temporary file, then rename or link): an interrupted
  write never leaves a truncated trace.
- Files in the dump directory are mode `0600`. If the directory cannot be
  created (typically a non-root run against `/var/lib`), dumps fall back to
  `/tmp`.
- `blackbox dump -o PATH` writes exactly there (mode `0644`). The CLI resolves
  a relative `PATH` against your working directory, and only root or the
  daemon's owner may choose a path.
- `keep_last` must be positive. Omit it for unlimited retention. Retention
  matches `blackbox.json` and `blackbox-<timestamp>.json` with an optional
  numeric collision suffix such as `-1` before the extension. Keep unrelated
  files with those exact names outside the dump directory.
