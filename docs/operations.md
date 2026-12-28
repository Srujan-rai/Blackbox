# Operations

Practical notes for running `blackboxd` on a real machine.

## Privileges

Loading and attaching the BPF program is the only privileged operation.

- Simplest: run as **root** (`sudo blackbox start`, or the systemd unit).
- Least privilege: run with **`CAP_BPF` + `CAP_PERFMON`** (Linux 5.8+). The
  daemon needs read access to tracefs as well.
- Reading PSI (`/proc/pressure`) and generating reports need **no** privileges.

`blackbox status` says `bpf collection: attached` when collection is live, or
`NOT attached` with a reason. A permissions problem and a missing object file
produce different reasons, so the message tells you which one you have.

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
`min(max_seconds, max_events / switches_per_second)`. At roughly 500k
events/second on an 8-CPU host, the default 250 000 events is only about half a
second. If you need a longer window on a busy machine, raise `max_events`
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

Open the Perfetto file by dragging it onto <https://ui.perfetto.dev/>.
Lifecycle events appear there as instant markers on each process's track.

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

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `bpf_attached: false`, reason mentions privileges | Not root and missing `CAP_BPF`/`CAP_PERFMON`. |
| `bpf_attached: false`, reason mentions the object | Object not found, or built for a different kernel/BTF. Rebuild with `./crates/bpf/build.sh release`. |
| `bpf_attached: true`, `events retained 0` | Nothing is switching on the visible tasks, or the very first batch has not landed yet. If `status` shows `scope N pid(s)`, only events involving those pids are retained — a quiet or absent process explains an empty window instantly. |
| No lifecycle events in a dump | Expected when the window contains no forks/execs/exits; the section only renders when there is at least one. |
| A lifecycle tracepoint is not attached | Extremely rare; the daemon logs which one and keeps collecting `sched_switch`. Check the daemon log. |
| Window much shorter than `max_seconds` | `max_events` is the binding cap; raise it. |
| `kernel drops` shows `0` | Good: the BPF program counts records it could not queue (ring buffer full) in its per-CPU `DROPS` map, and the daemon reads it every second. A BPF object built before `DROPS` existed always reads 0, so on an old object check `events_evicted` and `window.truncated` instead. |
| `blackbox status` says the daemon is unreachable | Check the socket path it lists; a non-root daemon falls back to `/tmp/blackboxd.sock`. A root-started daemon creates `/run/blackbox` and the socket itself with permissive modes (`0755` dir, `0666` socket, from v0.2.1) so the CLI works unprivileged; if a 0600-type `Permission denied` appears, a stale daemon from before v0.2.1 is listening — restart it. Sysadmins who pre-create `/run/blackbox` with a stricter mode control exactly who can reach the socket. |
| `dump` or `stop` answers `permission denied` | Expected since v0.2.3: mutating requests are gated to the daemon's owner and root via `SO_PEERCRED` (`status` stays open). Rerun with `sudo`, or set `[ipc].restrict_mutations = false` in the config on a single-user box. |

| `blackbox stop` says the daemon is still listening | A worker is stuck joining; the daemon's own deadline is the poll timeout. Check `/var/log/blackbox/blackboxd.log`, then signal the pid from the PID file (`sudo kill $(cat /run/blackbox/blackboxd.pid)`). |
| `status` shows the journal `FAILING` | The journal directory is unwritable or the disk is full. Recording continues in memory, the journal retries every flush, and on a full disk it deletes its oldest segment and lowers its budget to what fitted. Free space or fix the directory; the line clears on the next successful flush. |
| `status` shows `records missed` | Records left the in-memory window before a flush copied them. Lower `flush_interval_ms` or raise `max_events`. |
| `blackbox stop` fails because the daemon is unreachable | The daemon is already down (confirmed by `blackbox status`), or only reachable on a socket path this CLI cannot see. It is not running — no cleanup is needed. |

## Shutdown

`blackbox stop` asks the daemon over the control socket to wind down; the daemon
flips the same stop flag a `SIGINT`/`SIGTERM` does, so the three shutdown paths
converge: both worker threads stop within a few hundred milliseconds and the
socket and PID file are removed. The systemd unit uses `Restart=on-failure`,
so a clean stop stays stopped.
