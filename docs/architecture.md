# Architecture

Blackbox is three pieces with one job each:

| Piece | Runs as | Responsibility |
|---|---|---|
| `blackbox-bpf` | kernel (BPF) | Observe `sched_switch` and the process lifecycle (fork/exec/exit), stamp a CPU id, copy fixed 64-byte records into two ring buffers. Nothing else. |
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

The retained window is the **smaller** of the two. On a quiet machine the time
cap wins; on a busy one the event cap does. A dump records which cap was hit
(`window.truncated`) and how many events were evicted (`overhead.events_evicted`).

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

`blackboxd` runs three threads sharing one `Runtime` behind a `std::sync::Mutex`.

1. **IPC thread** (main) — accepts one connection at a time, reads one
   line-delimited JSON request, sends one response, closes. Requests are rare
   (a human typing `status` or `dump`), so a connection table would be pure
   overhead and a crashed client could otherwise leave daemon state behind.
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

Every critical section is short (a batch push, a status copy, a dump write), so
`status` never waits behind a ring-buffer drain. Both workers re-check a
process-wide stop flag each iteration, so `SIGINT`/`SIGTERM` shutdown is bounded
to a few hundred milliseconds without interrupting a syscall mid-work.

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

## Wire format

The BPF struct and `blackbox_core::event::SchedSwitch` must stay byte-identical.
The BPF crate asserts `size_of::<SchedSwitch>() == 64` at compile time; the
userspace decoder rejects any record whose length is not exactly 64 rather than
padding or truncating, because a short record would silently misparse every
following field.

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
- `sched_wakeup` / `sched_wakeup_new` (no record emitted, see run-queue
  latency above) — only `pid` is read, at the offset the daemon parses from
  `sched_wakeup`'s `format` into `WAKEUP_LAYOUT` (default 24, after an inline
  `comm[16]`), for the same reason as fork.

These come from the same `…/events/sched/*/format` files and were verified
against a real kernel; they have been stable kernel ABI for the lifetime of the
tracepoints. A lifecycle record whose `kind` is unknown is dropped in userspace,
and counted as malformed. Attaching the lifecycle tracepoints is best-effort:
if a kernel lacks one, the daemon logs it and keeps collecting `sched_switch`.

### The `FILTER` map

Alongside `EVENTS` and `LIFECYCLE` the object defines `FILTER`, a plain 33-entry
`BPF_MAP_TYPE_ARRAY` of `u32`. Slot 0 is the pid count (0 = trace everything,
the default); slots 1–32 hold the configured pids (`[bpf].filter_pids`, capped
at 32 by `MAX_FILTER_PIDS` in `blackbox-core`). Every program calls
`passes_filter(pid, peer)`:

- `sched_switch` passes `(prev_pid, next_pid)` — the event is kept when either
  side of the switch is in the list;
- fork passes `(parent_pid, child_pid)`; exec and exit pass `(pid, old_pid)` /
  `(pid, 0)`.

With an empty filter the lookup is one map read (slot 0 reads 0) and always
passes. The daemon fills the map **before attaching any program** (via aya's
borrowed `map_mut`, deliberately not `take_map` — a taken map is removed from
the object, and a program loaded afterwards fails to resolve its reference), so
there is no window in which an attached tracepoint emits unfiltered records. The
map is written once at startup and never changed: the filter is fixed for the
daemon's lifetime.
