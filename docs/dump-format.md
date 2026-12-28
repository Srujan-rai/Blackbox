# Dump format

Machine-wide and thread-filtered recordings use JSON schema 3. Process
filters use schema 4, cgroup filters schema 5. The reader accepts versions 1
through 5. All dumps are self-describing, so a trace from last week is still
interpretable without the machine it came from.

## Stability

From 1.0 the format is stable for every 1.x release:

- Every field documented on this page keeps its name, type and meaning.
  None is removed or renamed within 1.x.
- New fields may appear, always optional: absent means the feature was off
  or the recorder predates it, and a reader that ignores them still gets
  correct totals. Readers should ignore fields they do not know.
- A change to what an existing field means needs a new `schema_version`,
  written only by recordings that use it (as schemas 4 and 5 are only
  written for process and cgroup scope), so older readers refuse what they
  would misread instead of misreading it.
- Every 1.x reader loads every dump an earlier release wrote, back to
  schema 1.

The test `crates/cli/tests/frozen.rs` holds the full list of field paths
(`crates/cli/tests/fixtures/dump-keys.txt`) and fails when one disappears.

| Field | Contents |
|---|---|
| `trigger` | `reason` (`manual`, `psi_cpu`, `psi_memory`, `psi_io`, `oom`, `runq_latency`, or `recovered` for a dump rebuilt from the journal by `blackbox recover`) and a human-readable `detail` |
| `window` | monotonic and wall-clock endpoints and span of the retained records. `truncated` is `true` when `max_events` pushed out records newer than `max_seconds` before the window's end, so history the time limit would have kept is missing and the window is shorter than it. Records older than `max_seconds` leave as the window slides, which is not truncation. In a dump from `blackbox recover`, `true` means records left memory before the journal copied them |
| `overhead` | `events_recorded`, `events_evicted` (records the daemon pushed out of its history since attachment, by either limit, plus any older than this dump's window), `events_dropped_kernel`, `lifecycle_recorded`, `lifecycle_evicted`, `lifecycle_dropped_kernel` |
| `host` | hostname, kernel release, boot id, uptime at dump time |
| `clock_offset_ns` | `CLOCK_REALTIME - CLOCK_MONOTONIC`; add it to an event timestamp for wall-clock time |
| `events` | the `sched_switch` records, with raw monotonic ns timestamps. `runq_ns` (schema 3, omitted when 0) is how long `next_pid` waited on a run queue before this switch: from its last wakeup, or from the switch that preempted it if no wakeup came since. A task preempted after it set a sleep state and then woken while still queued counts from the wakeup, as the kernel's `run_delay` and `runqlat` do (see [validation](validation.md#a-task-preempted-while-going-to-sleep)) |
| `filter_pids` | Optional list of traced thread IDs. When both filters are absent, readers assume machine-wide collection. Older dumps can lack this field even when recorded with a filter. |
| `runq_measured` | `true` when the recording object measured run-queue latency. `false` (or absent) means woken tasks' waits are folded into blocked time. New in schema 3 |
| `lifecycle` | fork/exec/exit events with `kind`, `pid`, `peer_pid`, optional `value` (exit priority), `comm` and `name` (child comm on fork, executed path on exec). New in schema 2. With `[bpf].cmdlines`, an exec also has `argv` (the arguments, `argv[0]` first, at most 248 bytes in all) and `argv_truncated: true` when they were cut; both are omitted otherwise, and older readers ignore them |

## Process-scoped traces

Schema 4 adds a nonempty `filter_tgids` array of host process IDs. Each
switch carries `prev_tgid` and `next_tgid` alongside the existing thread
IDs `prev_pid` and `next_pid`. An omitted TGID means idle (ID zero).
Each lifecycle record carries its subject's `tgid`, the parent's for a
fork. Each switch must involve at least one selected process.

The other side may belong to an unrelated process. Only selected threads
contribute to CPU and wait statistics. An older reader rejects version 4
because interpreting it as a complete machine-wide trace could attribute
time to those neighbours. Perfetto uses the TGID as `pid` and the thread ID
as `tid`.

## cgroup attribution

Dumps recorded with `[bpf].cgroups` set `cgroups_recorded: true`. Each
switch then carries `prev_cgroup` and `next_cgroup`, the cgroup v2 ID of
each task at the time of the switch (omitted when 0). `cgroups` lists every
ID the events mention, sorted, as `{ "id": ..., "path": "/system.slice/x.service" }`;
`path` is `null` for a cgroup removed before the dump was written.

These fields need no new schema version: they change the meaning of no
existing field, and a reader that ignores them still computes correct
totals. A dump without `cgroups_recorded` must not carry cgroup IDs or
names.

## Interrupt time

Dumps recorded with `[bpf].irq` set `irq_recorded: true` and carry `irq`,
one sample per interval, oldest first:

```json
{ "ts_ns": 15430787310, "interval_ns": 250000000,
  "cpus": [ { "cpu": 3, "hardirq_ns": 5100000,
              "softirq_ns": [0, 210000, 0, 92000000, 0, 0, 0, 1300000, 0, 400000] } ] }
```

`ts_ns` is the end of the interval. `softirq_ns` follows the kernel's
vector order: `HI`, `TIMER`, `NET_TX`, `NET_RX`, `BLOCK`, `IRQ_POLL`,
`TASKLET`, `SCHED`, `HRTIMER`, `RCU`. CPUs with no interrupt time in an
interval are left out of it. No schema bump: older readers ignore the
field. A dump without `irq_recorded` must not carry samples.

## Block I/O

Dumps recorded with `[bpf].block_io` set `block_io_recorded: true` and
carry `block_io`, completed requests sorted by completion time:

```json
{ "ts_ns": 15430787310, "latency_ns": 1150925, "dev": 7340032,
  "sector": 0, "nr_sector": 8, "rwbs": "WS" }
```

`dev` is `major << 20 | minor`; `block_devices` names every device
mentioned, sorted, as `{ "dev": 7340032, "name": "loop0" }` (`null` if it
went away). `rwbs` holds the kernel's flag letters only. `error`, a
negative errno, is omitted when 0. `overhead` gains `block_io_recorded`,
`block_io_evicted` and `block_io_dropped_kernel`, omitted when 0; drops
count toward `lossy`. No schema bump: older readers ignore the fields. A
dump without `block_io_recorded` must not carry `block_io` or
`block_devices`.

## Kernel stacks

Dumps recorded with `[bpf].stacks` set `stacks_recorded: true`. A switch
whose outgoing task blocked may carry `prev_stack`, an ID into `stacks`
(omitted when 0: preempted, not captured, or the daemon's table was
full). `stacks` lists every referenced stack, sorted by ID, as
`{ "id": 3, "frames": ["__schedule+0x2f3", "schedule+0x27", "pipe_read+0x31c", ...] }`,
innermost frame first. A frame with no symbol is `?`; raw addresses are
never written. No schema bump: older readers ignore the fields. A dump
without `stacks_recorded` must not carry stack IDs or stacks.

## cgroup-scoped traces

Schema 5 adds a nonempty `filter_cgroups` array, the configured paths, and
requires `cgroups_recorded`. Only tasks in those cgroups or below have a
complete switch history. Their side of each switch carries a nonzero
`prev_cgroup`/`next_cgroup`; the other side carries 0 (omitted), even
though that task also has a cgroup. Each switch has at least one selected
side, and `runq_ns` is set only for a selected incoming task. An older
reader rejects version 5 for the same reason it rejects version 4.

## Reading `prev_state`

Each event carries the kernel's raw `prev_state` for the outgoing task:

| Value | Meaning | Reported as |
|---|---|---|
| has bit `0x100` (`TASK_REPORT_MAX`, ftrace `R+`) | involuntarily preempted | scheduler delay |
| `0` | still runnable, yielded | scheduler delay |
| anything else (`1` S, `2` D, `0x80` idle kthread, ...) | blocked | blocked time |

When `runq_measured` is true, the time between a blocked task's wakeup and
its next switch-in is also scheduler delay: it is split off the end of the
blocked gap using the `runq_ns` of the switch that ended it.

The blocked-time ranking shows the portion of each task's total that began
with `prev_state = 2` (D state). This can help investigate I/O stalls.
The scheduler alone cannot identify which resource caused a wait.

pid `0` is the per-CPU idle task. It runs on every CPU at once, so reports
count it as idle time instead of as a consumer or a delay.

## Completeness

`blackbox report` validates the schema and event ordering before rendering.

Drops and evictions are cumulative since attachment. Process mode counts
failed task reads as lost switches alongside ring overflow. The reported switch
drop rate is `dropped / (recorded + evicted + dropped)`. The report lists
lifecycle losses separately. A dropped event can make the duration of an
interval uncertain. Blackbox skips intervals where the outgoing PID differs
from the task last seen arriving on that CPU. An older BPF object without
the `DROPS` map reports zero drops.
