# Operations

Practical notes for running `blackboxd` on a real machine.

## Privileges

Loading and attaching the BPF program is the only privileged operation.
Reading PSI (`/proc/pressure`) and generating reports need **no** privileges.

- Recommended: the systemd unit (`contrib/blackboxd.service`), which runs the
  daemon as the unprivileged `blackbox` user with four capabilities and
  nothing else (Linux 5.8 or newer). See [Run under systemd](#run-under-systemd).
- Simplest: run as **root** (`sudo blackbox start`). Also the only option on
  kernels before 5.8, which have no `CAP_BPF` or `CAP_PERFMON`.

| Capability | What for | Without it |
|---|---|---|
| `CAP_BPF` | Creating BPF maps and loading programs | Nothing attaches: `bpf_attached: false`, reason `CAP_BPF missing` |
| `CAP_PERFMON` | Tracing programs (tracepoints and raw tracepoints), kernel memory reads, kernel stack traces, the perf events tracepoints attach through | Nothing attaches: reason `CAP_PERFMON missing` |
| `CAP_DAC_READ_SEARCH` | Reading tracefs (`/sys/kernel/tracing`, `0700 root` on most distributions): every tracepoint is attached by an id read from there, and fork, wakeup and block I/O layouts come from its `format` files | Tracepoints cannot attach. A plain config fails with reason `CAP_DAC_READ_SEARCH missing`; with `[bpf].stacks`, `filter_tgids` or cgroups the switch hook is a raw tracepoint and still attaches, and status warns that fork/exec/exit, block I/O and interrupts are lost |
| `CAP_SYSLOG` | Kernel symbol addresses in `/proc/kallsyms`, only for `[bpf].stacks` | Stacks still record, but every frame prints as `?`; status warns `CAP_SYSLOG missing` |

One kernel setting matters as well. Every non-raw tracepoint attaches
through `perf_event_open`, and Debian and Ubuntu add
`kernel.perf_event_paranoid` levels above 2 (Debian defaults to 3, Ubuntu
to 4) at which many of their kernels accept only `CAP_SYS_ADMIN`, not
`CAP_PERFMON`. In the kernel VM tests that is Debian 6.1 and Ubuntu 5.15
and 6.8; Ubuntu 7.0 accepts `CAP_PERFMON`. The daemon then attaches what it
can (with `[bpf].stacks`, filters or cgroups the switch hook is a raw
tracepoint and still works) and `blackbox status` says `perf_event_open
refused tracepoints ... kernel.perf_event_paranoid is 4`. Fix it with
`kernel.perf_event_paranoid = 2`, the upstream default
(`contrib/blackbox.sysctl.conf`), or run as root with
`contrib/blackboxd-root.conf`.

`CAP_SYS_ADMIN` (root) covers `CAP_BPF` and `CAP_PERFMON`; a root daemon also
reads tracefs and kernel symbols. `CAP_SYSLOG` can be dropped from the unit
when stacks are off. `CAP_DAC_READ_SEARCH` lets the daemon read any file; the
unit's `ProtectSystem=strict` and `ProtectHome=yes` keep it from writing
anywhere but its own directories, and it never reads files other than
tracefs, `/proc`, `/sys`, its config and the BPF object.

`blackbox status` says `bpf collection: attached` when collection is live, or
`NOT attached` with a reason. A missing capability is named in that reason
(and in the daemon log, which also states the uid and capabilities it runs
with at startup), so a permissions problem and a missing object file read
differently. Partial losses appear as `warning` lines under the collection
state.

### Install from a package

Releases attach a `.deb` and an `.rpm` (x86_64), each with a `.sha256`:

```sh
sudo apt install ./blackbox_<version>-1_amd64.deb     # Debian, Ubuntu
sudo dnf install ./blackbox-<version>-1.x86_64.rpm    # Fedora, RHEL
```

| Path | What |
|---|---|
| `/usr/bin/blackbox`, `/usr/bin/blackboxd` | CLI and daemon |
| `/usr/lib/blackbox/blackbox-bpf.o` | BPF object (found by the default search, see [Placement](#placement-of-the-bpf-object)) |
| `/usr/lib/systemd/system/blackboxd.service` | The unit below, with `ExecStart=/usr/bin/blackboxd` |
| `/usr/lib/sysusers.d/blackbox.conf` | The `blackbox` system user |
| `/etc/blackbox/config.toml` | `examples/config.toml`; a conffile (rpm `%config(noreplace)`), kept across upgrades |
| `/usr/share/doc/blackbox/examples/` | `blackbox.sysctl.conf` and `blackboxd-root.conf`, not applied |

Installing creates the `blackbox` user (`systemd-sysusers`) and reloads
systemd, but does **not** enable or start the service:

```sh
sudo systemctl enable --now blackboxd
blackbox status
```

Two choices stay with the administrator. On Debian and Ubuntu kernels that
refuse `CAP_PERFMON` above `perf_event_paranoid` 2 (see
[Privileges](#privileges)), lowering it is a system-wide security decision, so
the package only ships the snippet:

```sh
sudo install -m644 /usr/share/doc/blackbox/examples/blackbox.sysctl.conf /etc/sysctl.d/60-blackbox.conf
sudo sysctl --system
```

The root drop-in for kernels before 5.8 is installed the same way, to
`/etc/systemd/system/blackboxd.service.d/root.conf`.

Upgrades leave a running daemon on the old build until `sudo systemctl
restart blackboxd` (a restart drops the in-memory history window). Removing
the package stops and disables the service; the `blackbox` user and the dumps
in `/var/lib/blackbox` are kept, also on purge, since dumps may be evidence.

Build the packages yourself (no root) with `cargo install --locked cargo-deb
cargo-generate-rpm`, then `cargo build --release`, `./crates/bpf/build.sh
release` and `scripts/package.sh`; they land in `target/package/`.

### Run under systemd

Without a package:

```sh
sudo install -m755 blackbox blackboxd /usr/local/bin/
sudo install -d /usr/local/lib/blackbox /etc/blackbox
sudo install -m644 blackbox-bpf.o /usr/local/lib/blackbox/
sudo install -m644 examples/config.toml /etc/blackbox/config.toml

# The service user and group, from the sysusers.d snippet.
sudo install -m644 contrib/blackbox.sysusers.conf /usr/lib/sysusers.d/blackbox.conf
sudo systemd-sysusers

# Debian and Ubuntu kernels that refuse CAP_PERFMON above level 2 (see above).
sudo install -m644 contrib/blackbox.sysctl.conf /etc/sysctl.d/60-blackbox.conf
sudo sysctl --system

sudo install -m644 contrib/blackboxd.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now blackboxd
blackbox status
```

Without `systemd-sysusers`, `sudo useradd --system --no-create-home --shell
/usr/sbin/nologin blackbox` creates the same user.

What the unit sets up:

- `User=blackbox`, `AmbientCapabilities=` and `CapabilityBoundingSet=` with the
  four capabilities above, `NoNewPrivileges=yes`.
- `RuntimeDirectory=blackbox` creates `/run/blackbox` (mode `0755`, owned by
  `blackbox`) for the control socket and PID file. The daemon leaves a
  directory it did not create untouched and makes the socket `0666`, so any
  local user can run `blackbox status`.
- `StateDirectory=blackbox` creates `/var/lib/blackbox`, owned by `blackbox`;
  the default dump directory `/var/lib/blackbox/dumps` is created inside it.
  Dumps there are `0600` and owned by `blackbox`, so read them with `sudo
  blackbox report ...`.
- `ProtectSystem=strict`: the rest of the file system is read-only to the
  daemon. A `[dump].dir` elsewhere needs a `ReadWritePaths=` line in a
  drop-in (`systemctl edit blackboxd`) and must be writable by `blackbox`.
- `LimitMEMLOCK=infinity`: kernels before 5.11 charge BPF maps to the locked
  memory limit, which the service user cannot raise itself.

Who may do what with the service running: `blackbox status` works for every
local user. `blackbox dump` and `blackbox stop` are allowed for root and the
`blackbox` user (the daemon's owner, checked with `SO_PEERCRED`); everyone
else gets `permission denied` unless `[ipc].restrict_mutations = false`.
`blackbox dump -o PATH` writes as the `blackbox` user inside the sandbox, so
the path must be somewhere that user may write and the unit does not make
read-only, such as `/var/lib/blackbox`. A path elsewhere (`/tmp`, a home
directory) fails with `Read-only file system`; take a plain `sudo blackbox
dump` and copy the file out of the dump directory instead.

Check the result:

```sh
systemctl show -p User,AmbientCapabilities blackboxd
grep Cap /proc/$(cat /run/blackbox/blackboxd.pid)/status
journalctl -u blackboxd | grep 'running as uid'
blackbox status        # "bpf collection    attached", no warning lines
```

On kernels before 5.8, install `contrib/blackboxd-root.conf` as a drop-in
(`/etc/systemd/system/blackboxd.service.d/root.conf`), which runs the same
unit as root with the capabilities a root daemon needs.

The unit's hardening leaves out three common options on purpose:
`PrivateTmp` (a `dump -o /tmp/...` would land in a private `/tmp` and look
like it succeeded), `ProtectKernelTunables` (it hides `/proc/kallsyms`) and
`ProtectKernelLogs` (it removes `CAP_SYSLOG` from the bounding set).

## Private control socket

Use `--socket PATH` on both programs to isolate a development daemon from
the system service. Choose a new path inside a private directory you own.
The daemon binds that path with mode `0600`, leaves existing files alone
and skips the system PID file. The CLI uses only that socket for status,
dump, start and stop. The usual paths still apply when the option is omitted.

```sh
work=$(mktemp -d)
printf '[dump]\ndir = "%s/dumps"\n' "$work" > "$work/config.toml"
blackboxd --no-bpf --socket "$work/control.sock" --config "$work/config.toml" &
daemon=$!
while [ ! -S "$work/control.sock" ] && kill -0 "$daemon" 2>/dev/null; do
    sleep 0.05
done
blackbox --socket "$work/control.sock" status
blackbox --socket "$work/control.sock" dump
blackbox --socket "$work/control.sock" stop
```

## Placement of the BPF object

The daemon looks for the object in this order:

1. `[bpf].object_path` in the config — a path set here that does not exist is a
   **startup error**;
2. the `BLACKBOX_BPF_OBJECT` environment variable;
3. `/usr/local/lib/blackbox/blackbox-bpf.o`
4. `/usr/lib/blackbox/blackbox-bpf.o`
5. `./blackbox-bpf.o` (handy when running from the repo)

A *search* that finds nothing is not fatal: the daemon logs it, reports
`bpf_attached: false`, and keeps serving manual and trigger (PSI/OOM) dumps.

## Tuning the window

Use the `switch history` line in `blackbox status` to see how much time
your switches cover. At a steady rate, the window is approximately
`min(max_seconds, max_events / switches_per_second)`. The default 250 000
events last 5 seconds at 50k switches/second and half a second at 500k, so
measure your own rate under load rather than at idle. If you need a longer window on a busy machine, raise `max_events`
(each switch is an 88-byte record plus queue overhead — 1M events is on the order
of tens of MB). `overhead.events_evicted` in a dump tells you how much was
thrown away to honour the cap.

## Trigger tuning

Each PSI trigger has a `threshold_pct` and a `consecutive` count. A trigger
fires only after the reading stays over threshold for `consecutive` samples in a
row, and re-arms only once the reading falls back below threshold. If you see no
PSI dumps, either nothing crossed the threshold or `keep_last` retention has
already rotated the old ones out — `blackbox status` shows the last trigger.

The OOM trigger is different: it is a discrete event, so it has no
`threshold_pct`/`consecutive`. The daemon watches the `oom_kill` counter in
`/proc/vmstat` and dumps the poll after it advances, reporting how many kills
happened in the burst. Disable it with `oom = { enabled = false }` under
`[pressure]`. The first reading after startup only establishes a baseline, so a
kill that happened before the daemon started is deliberately not reported.

The run-queue latency trigger (`[latency]`, off by default) dumps when the p99
wait for a CPU stays at or over `p99_ms`; the dump's reason is `runq_latency`.
See [configuration.md](configuration.md#triggers) for how it samples and when
it cannot fire.

Dumps land in `dump.dir`. With `timestamped_names = true` the filename carries a
millisecond timestamp, so several dumps in the same second do not overwrite each
other. `keep_last = N` prunes to the newest N dumps.

## Reading a dump

```sh
blackbox report incident.json                 # human-readable summary
blackbox report incident.json --per-cpu       # per-CPU breakdown
blackbox report incident.json --top 20        # longer consumer list
blackbox report incident.json --perfetto > incident.perfetto.json
```

The report's `process lifecycle` section lists fork/exec/exit events observed in
the window (most recent first), with the executed path for `exec` events. Dumps
of schema 2 and later include the `lifecycle` array; dumps written by an older
build (schema 1) load fine and simply have no lifecycle events. Schema 3 adds
`runq_ns` per event and the top-level `runq_measured`; schema 1 and 2 dumps
load with run-queue latency reported as not measured. With
`[bpf].filter_pids` set, the daemon only records lifecycle events whose subject
is in the list (a fork matches on parent *or* child), and `blackbox status`
prints `scope N pid(s)` so a filtered daemon cannot be mistaken for a
machine-wide one. With [process filtering](configuration.md#process-filter),
status lists the selected process IDs and the report includes a CPU total
for each process that ran.

Linux hands out pids in turn and wraps at `pid_max`, so a host that forks
tens of thousands of tasks can give one pid to two tasks within a window.
The report's per-task rows (CPU, run-queue waits and blocked time) start a
new row at each recorded fork of that pid, so the two tasks appear as two
rows with the same pid. A lost or evicted fork event joins them again.

Idle shares come from the idle task's slices, and a CPU's last slice runs
to the window end. The switch stream has no CPU hotplug events, so a CPU
taken offline inside the window looks like a CPU that went idle and stayed
idle: its offline time counts as idle in `cpu busy` and in the `--per-cpu`
table. Task times are not affected.

Open the Perfetto file by dragging it onto <https://ui.perfetto.dev/>.
Lifecycle events appear there as instant markers on each process's track.

## Comparing with a baseline

A dump on its own says what the machine was doing; it does not say what
was unusual. Keep a dump from a normal period and compare the incident
dump against it. No daemon is needed.

```sh
# Once, while the machine is healthy and under its usual load:
sudo blackbox dump -o /var/lib/blackbox/baseline.json

# During or after an incident:
sudo blackbox diff /var/lib/blackbox/baseline.json /var/lib/blackbox/dumps/blackbox.json
sudo blackbox diff baseline.json incident.json --top 20   # longer tables
```

Take the baseline with the same config as the daemon that records
incidents, at a comparable time of day, and retake it after a deploy or a
kernel update. Keep it outside `dump.dir` so `keep_last` never prunes it.

- Every rate is per second of its own dump's window, so a 30 s baseline
  and a 4 s incident dump compare directly. Switch-derived rates use the
  span the switch history covers, not the lifecycle window.
- Tasks are matched by name (`comm`), not pid, because pids differ between
  recordings; threads with the same name are added up. Process-scoped dumps
  match by `process/thread` name. Rows are ranked by the size of the change;
  `new` and `gone` mark names present in only one dump.
- CPU per task is a share of one CPU, as in `top`. Scheduler delay is
  runnable time per second. Run-queue latency compares p50/p90/p99/max and
  p99 per CPU. Kernel stacks are matched by function names without offsets.
  Block I/O compares p99 latency and request rate per device and operation;
  interrupt time compares each CPU's share.
- The `comparability` section comes first. It warns about different hosts,
  boots or kernels, a different scope (filters, cgroups), a source
  (run-queue latency, stacks, block I/O, interrupts) recorded in only one
  dump, less than a second of switch history, and more than 1% of switches
  lost to kernel drops. A source present on one side only is not compared.
- `blackbox diff` accepts every schema the reader does (1 to 5).

## Recovering after a crash

With `[journal].enabled = true` ([configuration](configuration.md#journal))
the window is also on disk, at most `flush_interval_ms` behind. When the
daemon died (crash, `kill -9`, OOM killer) or the machine rebooted before a
dump was written, rebuild one from the journal. No daemon is needed, and a
restarted daemon does not get in the way: it starts a new segment.

```sh
sudo blackbox recover --list                     # segments, boots, runs, damage
sudo blackbox recover -o /root/incident.json     # newest boot, configured window
blackbox report /root/incident.json
```

- The directory comes from `[journal].dir` in `--config` (default
  `/etc/blackbox/config.toml`), or `--dir`.
- Recovery takes the newest boot, then segments back to the first one
  recorded with a different scope (filters, `cgroups`, `stacks`), so a
  restarted daemon with the same config continues the same window. Choose
  another boot with `--boot ID` or one daemon run with `--run ID` (both shown
  by `--list`). Monotonic timestamps restart at boot, so two boots are never
  mixed in one dump.
- By default the dump holds the last `max_seconds` before the newest record,
  like a live dump; `--all` keeps everything on disk for that boot.
- The dump's trigger is `recovered`, and its wall-clock dates come from the
  journal, not from the clock of the machine you recover on.
- A write cut short by the crash (torn tail) and frames that fail their
  CRC are skipped and counted; everything else is kept.
- Output is written atomically, mode `0600`. Without `-o` it goes to
  `blackbox-recovered-<ms>.json` in the current directory.

## Shipping dumps off the host

`[hook]` ([configuration](configuration.md#post-dump-hook)) runs a local
command after every dump, with the dump's path as its last argument. The
daemon itself never uses the network; the hook decides where dumps go.

A root-owned script that copies each dump to a log host:

```sh
#!/bin/sh
# /usr/local/bin/ship-dump: argv is [--to HOST, dump path]
set -eu
host=$2
dump=$3
exec scp -q -o BatchMode=yes -o ConnectTimeout=10 \
    -i /etc/blackbox/ship_key "$dump" "blackbox@$host:incoming/"
```

```toml
[hook]
command    = ["/usr/local/bin/ship-dump", "--to", "logs.example.internal"]
timeout_ms = 60000
```

```sh
sudo install -o root -g root -m 0755 ship-dump /usr/local/bin/ship-dump
sudo systemctl restart blackboxd
sudo blackbox dump && blackbox status    # "post-dump hook" shows the last run
```

The systemd unit has no network (`PrivateNetwork=yes`,
`RestrictAddressFamilies=AF_UNIX`), and the hook inherits that, so under it
either keep the hook local or let the network in with a drop-in
(`systemctl edit blackboxd`):

```ini
[Service]
PrivateNetwork=no
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
```

The key must be readable by the `blackbox` user. Alternatively keep the
unit as it is and let the hook only hand the path on, for example by
copying the dump into a spool directory under `/var/lib/blackbox` that a
separate, networked service uploads.

One hook runs at a time: a dump that finishes while the previous upload is
still going is counted as `skipped` in `status`, and stays in the dump
directory. The hook's output is logged with control characters escaped,
and a hook still running at `timeout_ms` is killed with everything it
started.

## Metrics

`[metrics]` ([configuration](configuration.md#metrics)) writes a file for
node_exporter's textfile collector; node_exporter serves it with its own
metrics, so Blackbox itself still opens no network socket.

Under the systemd unit the daemon can only write below `/var/lib/blackbox`,
so give it node_exporter's textfile directory. With the common
`/var/lib/node_exporter/textfile_collector`:

```sh
# Sticky and group-writable: blackbox may add its file, but neither it nor
# anyone else in the group can rename or delete other users' files.
sudo install -d -o root -g blackbox -m 1775 /var/lib/node_exporter/textfile_collector
sudo systemctl edit blackboxd
#   [Service]
#   ReadWritePaths=/var/lib/node_exporter/textfile_collector
```

```toml
# /etc/blackbox/config.toml
[metrics]
textfile = "/var/lib/node_exporter/textfile_collector/blackbox.prom"
interval_ms = 15000
```

Then `sudo systemctl restart blackboxd`; `blackbox status` shows a
`metrics` line with the time of the last write, and node_exporter must run
with `--collector.textfile.directory=/var/lib/node_exporter/textfile_collector`.
The directory may belong to any user but must not be writable by group or
others unless it is sticky, and every directory above it must belong to root
or `blackbox` and not be group- or other-writable unless sticky; the daemon
refuses anything else. Alternatively keep the file in the daemon's own state
directory (`textfile = "/var/lib/blackbox/metrics/blackbox.prom"`, created
`0755`) and point `--collector.textfile.directory` there.

Useful queries and alerts:

```promql
# Kernel ring buffer drops: the recording has gaps.
increase(blackbox_kernel_drops_total[5m]) > 0
# Collection stopped, or the daemon is down (a clean stop removes the file;
# a crash leaves it behind, so also watch its age).
blackbox_bpf_attached == 0
absent(blackbox_bpf_attached)
time() - node_textfile_mtime_seconds{file=~".*blackbox.prom"} > 120
# Incidents per reason, and dumps that failed to write.
increase(blackbox_triggers_total[1h])
increase(blackbox_dump_failures_total[1h]) > 0
# Run-queue latency over the history window.
blackbox_runq_latency_seconds{quantile="0.99"}
```

The percentiles describe the window at the moment of the write, not the
whole interval since the previous one; graph `max_over_time` of them for a
per-scrape-interval worst case.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `bpf_attached: false`, reason names a capability | Not root and that capability is missing; see [Privileges](#privileges). Under the unit, check `AmbientCapabilities=` was not overridden by a drop-in. |
| `perf_event_open refused tracepoints` | `kernel.perf_event_paranoid` above 2 on a kernel that wants `CAP_SYS_ADMIN` there; see [Privileges](#privileges). |
| `warning  CAP_SYSLOG missing` | `[bpf].stacks` is on but `/proc/kallsyms` hides addresses from the daemon: stack frames print as `?`. Grant `CAP_SYSLOG`. |
| `dump -o PATH` fails with `Read-only file system` | The systemd unit's sandbox; write under `/var/lib/blackbox` or use the dump directory. |
| `bpf_attached: false`, reason mentions the object | Object not found, or built for a different kernel/BTF. Rebuild with `./crates/bpf/build.sh release`. |
| `bpf_attached: true`, `events retained 0` | Nothing is switching on the visible tasks, or the very first batch has not landed yet. If `status` shows `scope N pid(s)`, only events involving those pids are retained — a quiet or absent process explains an empty window instantly. |
| No lifecycle events in a dump | Expected when the window contains no forks/execs/exits; the section only renders when there is at least one. |
| A lifecycle tracepoint is not attached | Extremely rare; the daemon logs which one and keeps collecting `sched_switch`. Check the daemon log. |
| Window much shorter than `max_seconds` | `max_events` is the binding cap; raise it. |
| `kernel drops` shows `0` | Good: the BPF program counts records it could not queue (ring buffer full) in its per-CPU `DROPS` map, and the daemon reads it every second. A BPF object built before `DROPS` existed always reads 0, so on an old object check `events_evicted` and `window.truncated` instead. |
| `blackbox status` says the daemon is unreachable | Check the socket path it lists; a non-root daemon falls back to `/tmp/blackboxd.sock`. A root-started daemon creates `/run/blackbox` and the socket itself with permissive modes (`0755` dir, `0666` socket, from v0.2.1) so the CLI works unprivileged; if a 0600-type `Permission denied` appears, a stale daemon from before v0.2.1 is listening — restart it. Sysadmins who pre-create `/run/blackbox` with a stricter mode control exactly who can reach the socket. |
| `dump` or `stop` answers `permission denied` | Expected since v0.2.3: mutating requests are gated to the daemon's owner (the `blackbox` user under the systemd unit) and root via `SO_PEERCRED` (`status` stays open). Rerun with `sudo`, or set `[ipc].restrict_mutations = false` in the config on a single-user box. |

| `blackbox stop` says the daemon is still listening | A worker is stuck joining; the daemon's own deadline is the poll timeout. Check `/var/log/blackbox/blackboxd.log`, then signal the pid from the PID file (`sudo kill $(cat /run/blackbox/blackboxd.pid)`). |
| `status` shows the journal `FAILING` | The journal directory is unwritable or the disk is full. Recording continues in memory, the journal retries every flush, and on a full disk it deletes its oldest segment and lowers its budget to what fitted. Free space or fix the directory; the line clears on the next successful flush. |
| `status` shows the hook `not run: ...` | The program file failed its checks before that run: it, or a directory above it, became writable by group or others or changed owner. Fix the permissions; the next dump runs it again. |
| `status` shows hook runs `skipped while busy` | Dumps finished while the previous hook still ran. Make the hook quicker (hand the path on instead of uploading), or lower `timeout_ms`. |

| `status` shows the metrics file `FAILING` | Usually the directory: missing write access for the daemon's user (under the unit, a `ReadWritePaths=` drop-in is needed outside `/var/lib/blackbox`), writable by group or others without the sticky bit, a symlink, or an ancestor that belongs to another user or is group- or other-writable. Recording continues; the write is retried every interval. See [Metrics](#metrics). |
| `status` shows `records missed` | Records left the in-memory window before a flush copied them. Lower `flush_interval_ms` or raise `max_events`. |
| `blackbox stop` fails because the daemon is unreachable | The daemon is already down (confirmed by `blackbox status`), or only reachable on a socket path this CLI cannot see. It is not running — no cleanup is needed. |

## Shutdown

`blackbox stop` asks the daemon over the control socket to wind down; the daemon
flips the same stop flag a `SIGINT`/`SIGTERM` does, so the three shutdown paths
converge: both worker threads stop within a few hundred milliseconds and the
socket and PID file are removed. The systemd unit uses `Restart=on-failure`,
so a clean stop stays stopped.
