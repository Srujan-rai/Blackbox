# Architecture

Blackbox is three pieces with one job each:

| Piece | Runs as | Responsibility |
|---|---|---|
| `blackbox-bpf` | kernel (BPF) | Observe `sched_switch` and the process lifecycle (fork/exec/exit), stamp a CPU id, copy fixed-size records into two ring buffers. Nothing else. |
| `blackboxd` | userspace daemon | Drain the ring buffers into bounded history windows, poll PSI + the OOM counter, answer the control socket, write dumps. |
| `blackbox-core` | library | All analysis and formatting: interval reconstruction, PSI hysteresis, lifecycle decoding, dump schema, reports. |

The split is deliberate: everything hard and everything testable lives in
`blackbox-core`, which needs no privileges and runs in unit tests. The BPF
program only does what has to happen on every context switch.

## Why the history window is in userspace

A BPF ring buffer is a **transport**, not storage. Records leave it as soon as
they are read, and when it is full new records are rejected (and counted in
`DROPS`), so it cannot answer "what happened 20 seconds ago". If the daemon is
not draining it, new events are simply lost.

So the "last N seconds" window is a bounded `VecDeque<SchedSwitch>` in
`blackbox-core`, continuously refilled by the collector thread and capped two
ways:

- `history.max_events` — a hard memory cap, and
- `history.max_seconds` — a width cap.

The first cap reached limits the window. A dump records whether
`max_events` cut either stream short of `max_seconds` (`window.truncated`)
and the cumulative eviction count for each stream.

Lifecycle events get their own bounded window (`LifecycleRing`) with the same
two caps. They are orders of magnitude rarer than context switches, so in
practice the count cap never binds and a fork storm is the thing that makes it
evict (visible as `overhead.lifecycle_evicted`).

The honest consequence: **history exists only while `blackboxd` is running.**
There is no on-disk history, and a crash loses the window.

```
   sched_switch                    ringbuf (8 MB)              VecDeque (bounded)
   ─────────────  ──output()──►   ─────────────  ──drain──►  ──────────────────► dump
   per context switch              transport only              the actual history

   fork/exec/exit                  ringbuf (512 KB)            VecDeque (bounded)
   ─────────────────  ──output──►  ─────────────  ──drain──►  ──────────────────► dump
   per process event               transport only              the actual history
```

## Threads

`blackboxd` runs three long-lived threads sharing one `Runtime` behind a
`std::sync::Mutex`, a fourth with `[journal]` enabled, and one short-lived
thread per control connection.

1. **IPC thread** (main) — accepts connections and hands each to its own
   thread, which reads one line-delimited JSON request, sends one response
   and closes, so a slow or silent client cannot hold up anyone else.
   Admission is bounded: 32 connections in all and 4 per unprivileged uid
   (from `SO_PEERCRED`); root and the daemon owner are only bound by the
   total. A refused client is told it is busy, on one of at most 8 refusal
   threads (its request is read first, since closing a Unix socket with
   unread data resets it). Dumps are serialised by a gate in
   `collect::dump_now`, separate from the runtime lock, so concurrent
   requests cannot multiply memory. On shutdown the daemon waits up to 30 s
   for connections still running, so a dump in progress finishes.
2. **Collector thread** — waits on both ring buffers with a bounded timeout
   (one `poll(2)` on two fds), drains each batch, decodes every record with
   `SchedSwitch::from_bytes` / `LifecycleRecord::from_bytes`, and pushes into
   the two windows. Records are decoded with `offset_of!`-derived offsets and
   bounds-checked copies, so a short or corrupt record is dropped rather than
   misread.
3. **Trigger-poller thread** — reads `/proc/pressure/{cpu,memory,io}` and the
   `oom_kill` counter in `/proc/vmstat` every `pressure.poll_interval_ms`, feeds
   a `PressureMonitor` (hysteresis) and an `OomMonitor` (discrete counter), and
   writes a dump when either fires. With `[latency]` enabled it also closes a
   `LatencyMonitor` sample each poll; the collector fills that sample as it
   pushes events, so the history is never rescanned.

4. **Journal thread** (optional, `[journal]`) — every `flush_interval_ms`
   copies only the records added since its last flush out of the runtime,
   then names stacks, cgroups and devices, encodes, appends and
   `fdatasync`s with the lock released. See [The journal](#the-journal).

5. **Metrics thread** (optional, `[metrics]`) — every `interval_ms` copies
   the lifetime counters and the window's run-queue waits out of the
   runtime, then computes percentiles, formats the textfile
   (`blackbox_core::metrics`) and replaces it atomically with the lock
   released.

The collector reuses its batch buffers. Status and capture expire both
streams against the monotonic clock, including during quiet periods. A dump
copies the retained data under the runtime lock, then sorts it and streams
JSON into a temporary file after releasing the lock. The CLI also streams
Perfetto output so it can export a large trace without building a JSON tree
for all its slices.

## Failure posture

The daemon prefers to keep serving over dying:

- **A bad config file is fatal.** That is an operator mistake worth stopping
  for, and unknown keys are rejected so a typo never becomes a silent default.
- **A bad environment is not.** Missing object, no privileges, no BTF, no PSI,
  no OOM counter —
  each is logged loudly and surfaced in `blackbox status`
  (`bpf_attached: false` plus a reason). Manual dumps and trigger dumps
  (PSI/OOM) still work, and a daemon quietly collecting nothing is exactly the
  failure the status field exists to make impossible to miss.

## The journal

The window lives in memory, so without help it dies with the daemon. The
optional journal appends it to disk in small increments; `blackbox recover`
rebuilds a dump from the files alone (`blackbox_core::journal`).

**Lock discipline.** Every ring keeps a lifetime `pushed` counter. Under the
lock the journal thread copies only the records pushed since its cursor
(`Runtime::journal_delta`), plus the raw frames of the stacks they
reference, and releases it. Symbolising, cgroup and device names, encoding,
the write and `fdatasync` all happen unlocked, on its own thread, so a slow
disk can delay the journal but never the collector. Records that left the
ring before a flush could copy them are counted as `records missed`.

**Format.** A directory of `segment-<seq>.bbj` files, seq only growing. Each
starts with a magic and a header frame (format version, boot ID, host, run
ID, window, recording scope), then one or more batch frames per flush. A
frame is `"BBJF" | len u32 | crc32 u32 | kind u8 | payload`, little-endian;
a batch payload is a JSON block (lifecycle, block I/O, interrupt samples,
symbolised stacks with frame-local IDs, cgroup paths, device names,
counters, both clocks) followed by fixed 92-byte switch records. Batches
over 32768 switches are split across frames.

**Crash safety.** A crash can only leave a torn final frame, which fails its
length or CRC check and is ignored. A corrupt frame elsewhere is skipped by
scanning for the next frame magic. Segments rotate at `segment_bytes`; the
oldest are deleted before a write would exceed `max_bytes`. On ENOSPC the
open segment is abandoned, the oldest deleted, and the budget lowered to
what fitted, so the journal shrinks to the disk instead of failing every
flush. No failure reaches the collector.

**Recovery.** Monotonic time restarts at boot, so recovery picks one boot
(newest by default), then segments back to the first one recorded with a
different scope, and rebuilds the dump the way `Capture::into_dump` does:
sorted streams, the configured window ending at the newest record, stack IDs
renumbered by content, and the clock offset from the last batch.

## On-CPU interval reconstruction

The tracepoint gives a stream of switches:

```
… prev_comm/pid/state ──► next_comm/pid …      on CPU c, at time t
```

A task is *on CPU* on `c` from the switch that made it `next` until the switch
that makes it `prev`. Consecutive records are paired per CPU to produce those
intervals; the `prev_state` on the closing record says why the task left:

- still runnable, so this is **scheduler delay**: the task wanted the CPU and
  did not get it. That is `prev_state & 0x100` (`TASK_REPORT_MAX`, the
  kernel's marker for an involuntary preemption, shown as `R+` by ftrace) or
  `prev_state == 0` (a voluntary yield). Preemption is the common case;
  testing only for 0 misfiles it as blocking.
- anything else — the task **blocked** (sleep, I/O, …), which is *not* a
  scheduling problem and is reported separately.

pid 0 is the per-CPU idle task: every CPU has one, so it is "on CPU" in
parallel and is excluded from rankings, latency and the Perfetto tracks, and
reported as idle time instead.

When the two PIDs disagree, an intervening switch is missing and the CPU
interval is discarded. For a PID-filtered capture only listed threads have
complete switch histories. Their neighbours stay in the raw records for
context. Waits are paired independently by thread ID, so a switch-in at
the very end of the trace can close a wait even if it has no CPU slice.
A recorded fork clears any pending wait for the new child's PID.

### Run-queue latency

`prev_state` only sees waits that *start* with a preemption. A task that
slept and was woken also waits for a CPU, and from switches alone that wait
is indistinguishable from the sleep before it. So the BPF side measures it
directly, the way `runqlat` does:

- `sched_wakeup` and `sched_wakeup_new` store `pid -> now` in the `RUNQ` LRU
  hash (no ring-buffer traffic), and so does `sched_switch` for an outgoing
  task that is still runnable.
- `sched_switch` takes the incoming task's entry, deletes it, and writes the
  difference into the record's `runq_ns` (0 = unmeasured, saturated at
  `u32::MAX`, about 4.29 s). `sched_process_exit` deletes the exiting pid's
  entry so a recycled pid cannot inherit it.
- `RUNQ` is a common-LRU hash of 32,768 entries plus 256 per possible CPU
  (at most 1,024 CPUs), sized by the daemon at load time. Each CPU keeps
  free nodes it took from the shared list in private batches of up to 128,
  and when the shared list runs short the kernel evicts the least recently
  used entry: the task that has waited longest. Without the per-CPU part
  the map evicts live stamps well before it is full (see
  [validation](validation.md#run-queue-map-capacity)). A lost stamp reads
  as an unmeasured wait (0), never a wrong one.

Userspace then splits a blocked gap: the task slept until `start - runq_ns`,
then was runnable until `start`. A wait longer than the gap (cross-CPU clock
skew) makes the whole gap runnable. The report adds a p50/p90/p99/max
distribution and the tasks that waited longest in total.

`runq_ns` sits where the record's trailing padding used to be, so an object
built before it leaves those bytes undefined. The daemon only trusts the
field when the object has the `RUNQ` map and both wakeup tracepoints
attached; otherwise it zeroes it and the dump says `runq_measured: false`.

This is why the CPU id is stamped in BPF: it is not in the tracepoint payload,
and intervals cannot be rebuilt per CPU without it.

## Sharing tracepoints with perf

Each formatted tracepoint entry point returns 1 after its handler finishes, including when
a PID filter skips the event or a ring buffer fills. Returning zero in
these programs also suppresses events for other perf listeners attached
to that tracepoint. The default Aya tracepoint wrapper used by earlier
builds always returned zero. The kernel tests open independent perf
counters for all six hooks to catch a regression.

## Wire format

The BPF program emits 64-byte switch records for machine-wide and
thread-filtered collection. The raw-tracepoint hooks used for process
filtering and cgroup recording append two 32-bit TGIDs and two 64-bit
cgroup IDs, for 88 bytes; an older object writes 72 bytes without the
cgroup IDs. With `[bpf].stacks`, a blocking switch-out is a 288-byte record
instead: the 88 bytes, `stack_bytes: u32`, 4 bytes of padding, and 24
kernel return addresses. The collector accepts only the lengths for its
active mode. In
userspace each switch occupies 88 bytes, with the extra fields zero when
not recorded. TGIDs are kept only under `filter_tgids`: a machine-wide
recording with cgroups zeroes them, so its dump stays schema 3.

### Process filtering

For `filter_tgids`, the daemon reads the kernel BTF once at startup. It
obtains the offsets of `pid`, `tgid`, `comm`, `__state` and `exit_state`
in `task_struct` and checks field sizes. The raw switch and wakeup hooks
can then read the actual target tasks. The process calling a wakeup often
belongs to a different thread group from the one it wakes.

The switch hook uses the kernel's saved outgoing state when the BTF
prototype provides it. A separate hook for older kernels reads the task
state directly. Both convert it to the state reported by a formatted
switch. The lifecycle hooks use the executing task's TGID and store it in
the formerly reserved word at offset 28. The same filter array holds
either TIDs or TGIDs for the duration of an attachment.

### cgroup recording

With `[bpf].cgroups` the daemon also resolves `task_struct.cgroups`,
`css_set.dfl_cgrp`, `cgroup.kn` and `kernfs_node.id` from BTF into the
`CGROUP_LAYOUT` map, and the raw switch hook follows that chain for both
tasks. The result equals `bpf_get_current_cgroup_id()` for the current
task and the inode number of the cgroup's directory. A failed read records
0 instead of dropping the switch. IDs become paths only at dump time,
outside the runtime lock, by walking the cgroup2 mount (`cgroupfs.rs`).

`filter_cgroups` adds `kernfs_node.parent` (`__parent` since Linux 6.15)
to the layout. A side of a switch is kept when its cgroup or an ancestor is
in `CGROUP_FILTER`; the answer is cached per cgroup ID in the `CGROUP_KEEP`
LRU map with the `CGROUP_GEN` generation, since a cgroup's ancestry never
changes and IDs are not reused. The collector resolves the paths again
every 0.5 s and, when an ID changed, replaces the map entries and bumps the
generation, which invalidates every cached answer. The wakeup and
lifecycle hooks use the same test on the woken or current task.

### Formatted scheduler records

The tracepoint record itself includes the kernel's 8-byte `trace_entry` common
header, so payload offsets are `prev_comm` 8, `prev_pid` 24, `prev_state` 32,
`next_comm` 40, `next_pid` 56 — taken from
`/sys/kernel/tracing/events/sched/sched_switch/format`. Reading the wrong offset
is silent (wrong names, wrong pids), which is why the BPF crate documents the
source of those numbers and they are checked in review.

### Lifecycle wire format

The same discipline applies to the second record, `Lifecycle`
(`blackbox_core::lifecycle::LifecycleRecord`, also 64 bytes):

- `sched_process_fork` — the layout differs across kernels: older ones store
  both comms inline (`child_pid` at 44), newer ones as `__data_loc` strings
  (`child_pid` at 20), and a fixed offset reads string bytes as pids. So the
  parent's pid and comm come from helpers (the tracepoint fires in the
  parent), the child's comm is the parent's, and the daemon parses
  `child_pid`'s offset from the event's `format` file into the `FORK_LAYOUT`
  map before attaching (default 44 if unreadable).
- `sched_process_exec` — `filename` (a `__data_loc` whose low 16 bits are the
  byte offset of the string inside the record) 8, `pid` 12, `old_pid` 16. The
  string is read with `bpf_probe_read_kernel_str` at that dynamic offset and
  capped to 15 characters; a bogus offset yields an empty name, never a dropped
  event.
- `sched_process_exit` — `comm` 8, `pid` 24, `prio` 28.
- With `[bpf].stacks` (`STACKS_ON` map set to 1), the switch hook reserves
  a 288-byte `StackSwitch` in `EVENTS` when the outgoing task blocked
  (not preempted or yielding), copies the 88-byte switch into it, zeroes
  the frames and fills them with `bpf_get_stack` (kernel stack of the
  current task, which at `sched_switch` is still the outgoing one). The
  record is reserved rather than built on the stack, which BPF limits to
  512 bytes. The collector interns frames in `blackbox_core::stacks::StackTable`
  under the runtime lock once per batch; when the table is full it frees
  stacks no event in the window references, at most once per second.
  Symbols come from `/proc/kallsyms` in `Capture::into_dump`, unlocked.
- With `[bpf].cmdlines`, the exec hook writes a 320-byte `ExecArgs`
  record instead: the 64-byte `Lifecycle`, `args_len` and `truncated` as
  `u32`, then 248 bytes of NUL-separated arguments copied with
  `bpf_probe_read_user` from `current->mm->arg_start`, capped at `arg_end`.
  The offsets of `task_struct.mm` and `mm_struct.arg_start/arg_end` come
  from BTF into `CMDLINE_LAYOUT`. The record is reserved in the ring and
  its argument bytes zeroed first, so no stale ring memory reaches
  userspace. The collector tells the two record sizes apart
  (`lifecycle::decode_lifecycle`).
- `sched_wakeup` / `sched_wakeup_new` (no record emitted, see run-queue
  latency above) — only `pid` is read, at the offset the daemon parses from
  `sched_wakeup`'s `format` into `WAKEUP_LAYOUT` (default 24, after an inline
  `comm[16]`), for the same reason as fork.
- `irq_handler_entry`/`_exit` and `softirq_entry`/`_exit` (`[bpf].irq`, in
  `crates/bpf/src/irq.rs`): no record is emitted. Entry stores
  `bpf_ktime_get_ns()` in the per-CPU `IRQ_START` (slot 0 handlers, 1
  softirqs); exit adds the difference to the per-CPU `IRQ_TIME` (slot 0
  handlers, `1 + vec` each softirq) and a handler's time is added to an
  interrupted softirq's start so it is not counted twice. Only `vec` (u32
  at 8 in `softirq_exit`, all tested kernels) is read. The collector reads
  the map every 250 ms (`IRQ_SAMPLE`); the first read is a baseline and
  each later one becomes an `irq::IrqSample` of differences. Attaching is
  best-effort.
- `block_rq_issue` / `block_rq_complete` (`[bpf].block_io`, in
  `crates/bpf/src/block.rs`): issue stores `bpf_ktime_get_ns()` in the
  `BLOCK_INFLIGHT` LRU map keyed by `(dev, sector)`; completion takes it and
  writes a 48-byte `BlockIo` record (completion time, latency, sector, dev,
  nr_sector, error, 8 bytes of `rwbs`) to its own `BLOCK` ring, drops
  counted in `DROPS` slot 2. A completion with no recorded issue (issued
  before attach, or evicted) is skipped, never guessed. Offsets: `dev` 8,
  `sector` 16, `nr_sector` 24, `error` 28 on every tested kernel; `rwbs`
  moved from 32 to 34 in 7.0, so its offset is parsed from the format file
  into `BLOCK_LAYOUT`. Attaching is best-effort: on failure the daemon logs
  why and records switches without block I/O. Device names come from
  `/sys/dev/block/MAJ:MIN/uevent` at dump time (`blockdev.rs`, unlocked).

The [kernel matrix](validation.md#live-kernel-matrix) exercises these
layouts with a known child process. A lifecycle record whose `kind` is unknown is dropped in userspace,
and counted as malformed. Attaching the lifecycle tracepoints is best-effort:
if a kernel lacks one, the daemon logs it and keeps collecting `sched_switch`.

### The `FILTER` map

Alongside `EVENTS` and `LIFECYCLE` the object defines `FILTER`, a plain 33-entry
`BPF_MAP_TYPE_ARRAY` of `u32`. Slot 0 is the pid count (0 = trace everything,
the default); slots 1–32 hold the configured pids (`[bpf].filter_pids`, capped
at 32 by `MAX_FILTER_PIDS` in `blackbox-core`). The filter checks the
PIDs carried by each event.

- `sched_switch` checks `(prev_pid, next_pid)`. A match on either side
  keeps the event. A miss skips reading both task names and `prev_state`.
- Fork checks `(parent_pid, child_pid)`, exec checks `(pid, old_pid)` and
  exit checks the exiting PID.
- Both wakeup hooks check the woken PID. Only selected tasks accumulate
  run-queue waits.

With an empty filter the lookup is one map read (slot 0 reads 0) and always
passes. The daemon fills the map **before attaching any program** (via aya's
borrowed `map_mut`, deliberately not `take_map` — a taken map is removed from
the object, and a program loaded afterwards fails to resolve its reference), so
there is no window in which an attached tracepoint emits unfiltered records. The
map is written once at startup and never changed: the filter is fixed for the
daemon's lifetime.
