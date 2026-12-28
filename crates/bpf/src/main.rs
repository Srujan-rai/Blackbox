//! The BPF half of blackbox: observe `sched_switch` and process lifecycle
//! (fork/exec/exit), and publish to two ring buffers.
//!
//! Deliberately minimal. Everything hard -- reconstructing intervals, ranking
//! consumers, deciding whether a trace is complete -- happens in
//! `blackbox-core` in userspace, because logic here costs verifier budget and
//! runtime on every context switch on the machine.
//!
//! On licensing: reading the tracepoint context goes through
//! [`TracePointContext::read_at`], which lowers to `bpf_probe_read`. That
//! helper is GPL-only -- the kernel refuses to load a program that calls it
//! unless the program declares a GPL-compatible licence -- so this object is
//! declared `Dual MIT/GPL`. That is not the same as the daemon being GPL: the
//! object is dual licensed (you may still take it under MIT), and every
//! userspace crate here stays MIT. The GPL option exists only to satisfy the
//! kernel's helper rule.
//!
//! Reading the context with direct field loads would keep the object MIT, but
//! Rust/LLVM does not fold the field offset into the load for a `PTR_TO_CTX`
//! access: it emits `r2 = r1; r2 += offset; ld*(r2)`, which the verifier
//! rejects as "dereference of modified ctx ptr". `read_at` is therefore
//! required, not merely convenient.

#![no_std]
#![no_main]

mod block;
mod irq;
mod process;

use aya_ebpf::helpers::gen::bpf_ktime_get_ns;
use aya_ebpf::helpers::{
    bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_probe_read_kernel_str_bytes,
};
use aya_ebpf::macros::map;
use aya_ebpf::maps::{Array, LruHashMap, PerCpuArray, RingBuf};
use aya_ebpf::programs::TracePointContext;
use aya_ebpf::EbpfContext;

/// Ring buffer shared with userspace.
///
/// Size is fixed at compile time; userspace reads it as `EVENTS_LEN * 8` bytes
/// when sizing its poll buffer. 8 MB comfortably absorbs a burst on a large box
/// while the daemon does other work, and is the main reason kernel-side drops
/// should read zero in practice.
const EVENTS_LEN: usize = 1 << 20;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SchedSwitch {
    pub ts_ns: u64,
    pub prev_state: i64,
    pub prev_pid: u32,
    pub next_pid: u32,
    pub cpu: u32,
    pub prev_comm: [u8; 16],
    pub next_comm: [u8; 16],
    /// Run-queue wait of `next_pid` in ns (0 = unmeasured, u32::MAX =
    /// saturated). Explicit, not padding: padding bytes are undefined, and
    /// userspace must be able to trust a 0 here.
    pub runq_ns: u32,
}

// Keep the wire struct byte-identical to blackbox_core::event::SchedSwitch.
// A silent divergence here would produce garbage timestamps rather than an
// error, which is the worst failure mode available.
const _: () = assert!(core::mem::size_of::<SchedSwitch>() == 64);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size((EVENTS_LEN * 8) as u32, 0);

/// Lifecycle ring buffer (fork/exec/exit). Far smaller than `EVENTS`: these
/// events are rare compared to context switches, and 512 KiB absorbs any burst
/// (a fork bomb) while the daemon drains.
const LIFECYCLE_BYTES: u32 = 1 << 19;

#[map]
static LIFECYCLE: RingBuf = RingBuf::with_byte_size(LIFECYCLE_BYTES, 0);

/// Wire `kind` values, mirrored in blackbox_core::lifecycle.
pub const KIND_FORK: u32 = 0;
pub const KIND_EXEC: u32 = 1;
pub const KIND_EXIT: u32 = 2;

/// The record written for every lifecycle event. Must stay byte-identical to
/// blackbox_core::lifecycle::LifecycleRecord (64 bytes, offsets below).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Lifecycle {
    pub ts_ns: u64,
    pub value: i64,
    pub kind: u32,
    pub pid: u32,
    pub peer_pid: u32,
    pub tgid: u32,
    pub comm: [u8; 16],
    pub name: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<Lifecycle>() == 64);

/// Kernel-side drop counters: slot 0 counts `sched_switch` records and slot 1
/// lifecycle records lost to ring overflow. Slot 0 also counts failed task
/// reads in process mode. Per-CPU increments need no atomics on the hot path. The
/// daemon sums the CPUs. Without this, a ring buffer that overflowed during
/// the very stall being traced would leave no trace of having done so.
const DROP_SLOT_SCHED: u32 = 0;
const DROP_SLOT_LIFECYCLE: u32 = 1;
/// Block I/O completions lost to a full `BLOCK` ring (`[bpf].block_io`).
const DROP_SLOT_BLOCK: u32 = 2;

#[map]
static DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(3, 0);

#[inline(always)]
fn count_drop(slot: u32) {
    if let Some(counter) = DROPS.get_ptr_mut(slot) {
        // Per-CPU slot, and BPF programs do not migrate mid-run, so a plain
        // read-modify-write cannot race. `wrapping_add`, never `+=`: the BPF
        // profile builds with overflow-checks on, and `+=` would drag in a
        // panic path the verifier rejects ("last insn is not an exit or jmp").
        unsafe { *counter = (*counter).wrapping_add(1) };
    }
}

/// Optional PID filter, filled by the daemon from `[bpf].filter_pids`.
///
/// Layout: slot 0 holds the count (0 = trace everything, the default), slots
/// 1..=FILTER_MAX hold up to 32 pids. When a filter is set, only events whose
/// subject (prev/next for switches; pid/peer for lifecycle) appears in the list
/// are emitted. The point is ingest reduction on high-switch hosts: the
/// tracepoint still fires (it must, it has no choice), but the ring buffer,
/// userspace decode and history window only see the pids you care about.
const FILTER_MAX: usize = 32;

#[map]
static FILTER: Array<u32> = Array::with_max_entries((FILTER_MAX + 1) as u32, 0);

/// True when the event should be traced under the configured filter.
///
/// With no filter (slot 0 == 0) this is a single array read and always true.
/// With a filter it is a bounded linear scan: the loop runs over a constant
/// range (`1..FILTER_MAX + 1`) so the verifier can prove termination, and
/// breaks early once `count` is exhausted.
fn passes_filter(pid: u32, peer: u32) -> bool {
    listed(filter_count(), pid, peer)
}

// Lifecycle hooks run in the parent, execing or exiting task's context.
// The daemon sets this mode before any tracepoint is attached.
#[map]
static GROUP_MODE: Array<u32> = Array::with_max_entries(1, 0);

#[inline(always)]
fn lifecycle_group(pid: u32, peer: u32) -> Option<u32> {
    let mode = GROUP_MODE.get(0).copied().unwrap_or(0);
    if mode == process::CGROUP_FILTERED {
        process::current_selected().then_some(0)
    } else if mode != 0 {
        let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
        passes_filter(tgid, tgid).then_some(tgid)
    } else {
        passes_filter(pid, peer).then_some(0)
    }
}

/// Number of pids in the filter; 0 means "no filter, trace everything".
///
/// The map is created by the load and never goes away; if it somehow fails
/// to read, filter nothing rather than trace nothing.
#[inline(always)]
fn filter_count() -> u32 {
    match FILTER.get(0) {
        Some(c) => *c,
        None => 0,
    }
}

/// True when `pid` or `peer` is in a filter of `count` entries (or there is
/// no filter). Split from [`passes_filter`] so `sched_switch` reads the count
/// once and can ask about each side separately.
fn listed(count: u32, pid: u32, peer: u32) -> bool {
    if count == 0 {
        return true;
    }
    for i in 1..(FILTER_MAX + 1) {
        if (i as u32) > count {
            break;
        }
        if let Some(slot) = FILTER.get(i as u32) {
            if *slot == pid || *slot == peer {
                return true;
            }
        }
    }
    false
}

/// When each runnable-but-not-running task became runnable: pid -> ktime ns.
///
/// Written on wakeup (`sched_wakeup`, `sched_wakeup_new`) and when a task is
/// switched out still runnable (preempted or yielded); consumed (read and
/// deleted) when the task is switched back in, which is where the wait is
/// measured. LRU so a task that vanishes without being switched in (an exit
/// we missed) can never fill the map: the oldest entries simply age out.
/// 32k entries cover every runnable task on any realistic machine at once.
/// The daemon adds 256 per possible CPU at load time (`RUNQ_PER_CPU` in
/// crates/daemon/src/bpf.rs): CPUs hold free nodes of a common LRU map in
/// private batches, so it evicts before it is full.
const RUNQ_ENTRIES: u32 = 1 << 15;

#[map]
static RUNQ: LruHashMap<u32, u64> = LruHashMap::with_max_entries(RUNQ_ENTRIES, 0);

/// `prev_state` bit for involuntary preemption (ftrace `R+`). Mirrors
/// blackbox_core::event::TASK_REPORT_MAX.
const TASK_REPORT_MAX: i64 = 0x100;

#[inline(always)]
fn still_runnable(prev_state: i64) -> bool {
    prev_state == 0 || prev_state & TASK_REPORT_MAX != 0
}

/// Note that `pid` became runnable at `now`. Failures are ignored: a missing
/// entry only means that one wait reads as unmeasured.
#[inline(always)]
fn mark_runnable(pid: u32, now: u64) {
    if pid != 0 {
        let _ = RUNQ.insert(&pid, &now, 0);
    }
}

/// Take `pid`'s enqueue time and turn it into a wait, or 0 when unknown.
#[inline(always)]
fn take_wait(pid: u32, now: u64) -> u32 {
    if pid == 0 {
        return 0;
    }
    let since = match unsafe { RUNQ.get(&pid) } {
        Some(ts) => *ts,
        None => return 0,
    };
    let _ = RUNQ.remove(&pid);
    // Clocks are per-CPU but synchronised; a wakeup stamped on another CPU a
    // hair "after" this switch is a zero-length wait, not a huge one.
    let wait = now.saturating_sub(since);
    if wait == 0 {
        // 0 means "unmeasured" on the wire; a real wait is at least 1ns.
        1
    } else if wait > u32::MAX as u64 {
        u32::MAX
    } else {
        wait as u32
    }
}

// Aya's #[tracepoint] wrapper discards the handler result and returns 0.
// That also suppresses delivery to perf listeners on the same tracepoint.
// Return 1 on every path, including a PID mismatch or a full ring. Only
// Blackbox's own output should depend on our filter.
macro_rules! observe {
    ($name:ident, $handler:path) => {
        #[unsafe(no_mangle)]
        #[unsafe(link_section = "tracepoint")]
        pub fn $name(ctx: *mut core::ffi::c_void) -> u32 {
            $handler(TracePointContext::new(ctx));
            1
        }
    };
}

observe!(sched_switch, on_switch);
observe!(sched_wakeup, on_wakeup);
observe!(sched_wakeup_new, on_wakeup);
observe!(sched_process_fork, on_process_fork);
observe!(sched_process_exec, on_process_exec);
observe!(sched_process_exit, on_process_exit);
observe!(block_rq_issue, block::on_issue);
observe!(block_rq_complete, block::on_complete);
observe!(irq_handler_entry, irq::on_irq_entry);
observe!(irq_handler_exit, irq::on_irq_exit);
observe!(softirq_entry, irq::on_softirq_entry);
observe!(softirq_exit, irq::on_softirq_exit);

#[inline(always)]
fn on_switch(ctx: TracePointContext) {
    // The context is the whole trace event record, common header included, so
    // these offsets match
    //   /sys/kernel/tracing/events/sched/sched_switch/format
    // (the same file trace-cmd and libbpf read):
    //   common_type/flags/preempt_count/pid    0..8
    //   prev_comm[16]                            8
    //   prev_pid (u32)                          24
    //   prev_prio (i32, unused)                 28
    //   prev_state (i64)                        32
    //   next_comm[16]                           40
    //   next_pid (u32; next_prio follows)       56
    //
    // `read_at` fails only if the record is shorter than the ABI promises,
    // which should not happen; bail out rather than trace on a layout we do
    // not understand. These are `match`es and not `.unwrap()`s deliberately:
    // unwrap's panic path drags panic subprograms into the object, and aya
    // appends them after the program's final `exit`, which the verifier
    // rejects with "last insn is not an exit or jmp".
    let prev_pid: u32 = match unsafe { ctx.read_at(24) } {
        Ok(v) => v,
        Err(_) => return,
    };
    let next_pid: u32 = match unsafe { ctx.read_at(56) } {
        Ok(v) => v,
        Err(_) => return,
    };

    // Most switches on a filtered host may be unrelated. Skip three kernel
    // reads (two task names and prev_state) as well as the output work.
    let filter = filter_count();
    if !listed(filter, prev_pid, next_pid) {
        return;
    }
    let prev_comm: [u8; 16] = match unsafe { ctx.read_at(8) } {
        Ok(v) => v,
        Err(_) => return,
    };
    let prev_state: i64 = match unsafe { ctx.read_at(32) } {
        Ok(v) => v,
        Err(_) => return,
    };
    let next_comm: [u8; 16] = match unsafe { ctx.read_at(40) } {
        Ok(v) => v,
        Err(_) => return,
    };

    let now = unsafe { bpf_ktime_get_ns() };
    // A task that leaves still runnable starts waiting now; the incoming
    // task's wait, from whichever made it runnable last, ends now.
    //
    // Under a pid filter a switch is kept when *either* side is listed, but
    // only a listed task has all of its switches and wakeups seen. Timing an
    // unlisted side would pair a stale enqueue stamp with a much later
    // switch-in (everything in between was filtered out) and report an
    // inflated wait, so only listed tasks are timed; the other side reads as
    // unmeasured (0).
    if still_runnable(prev_state) && listed(filter, prev_pid, prev_pid) {
        mark_runnable(prev_pid, now);
    }
    let runq_ns = if listed(filter, next_pid, next_pid) {
        take_wait(next_pid, now)
    } else {
        0
    };

    let ev = SchedSwitch {
        ts_ns: now,
        prev_state,
        prev_pid,
        next_pid,
        // Not in the tracepoint payload. On-CPU intervals cannot be rebuilt
        // per-CPU without it, so it is cheaper to stamp it here than to keep
        // coherent per-CPU state in a map.
        cpu: unsafe { aya_ebpf::helpers::bpf_get_smp_processor_id() },
        prev_comm,
        next_comm,
        runq_ns,
    };

    // A failed output is dropped, never retried. Blocking or reserving space
    // would risk stalling the scheduler, and on the ring buffer an error means
    // the reader is too far behind anyway. The count of these is what
    // `events_dropped_kernel` in the dump reports.
    if EVENTS.output(&ev, 0).is_err() {
        count_drop(DROP_SLOT_SCHED);
    }
}

/// Try to publish a lifecycle record. Failure (kernel-side ring full) drops it;
/// same reasoning as `EVENTS.output`.
fn emit_lifecycle(ev: &Lifecycle) {
    if LIFECYCLE.output(ev, 0).is_err() {
        count_drop(DROP_SLOT_LIFECYCLE);
    }
}

/// Copy a tracepoint `__data_loc` string (the low 16 bits hold the byte offset
/// from the start of the record) into a capped NUL-terminated buffer.
///
/// The string lives in the trace entry itself — kernel memory — so the kernel
/// string reader is the right helper. A bogus offset (e.g. the field was
/// zeroed or the record is from an unexpected layout) yields an empty name
/// rather than a dropped event: the process identity is in `pid` either way.
fn read_data_loc_name(ctx: &TracePointContext, loc: u32) -> [u8; 16] {
    let mut name = [0u8; 16];
    let off = (loc & 0xffff) as usize;
    if off == 0 {
        return name;
    }
    let src = unsafe { (ctx.as_ptr() as *const u8).add(off) };
    let _ = unsafe { bpf_probe_read_kernel_str_bytes(src, &mut name) };
    // bpf_probe_read_kernel_str_bytes NUL-terminates within `name` on success;
    // a failure leaves zeros. Force the final byte so the buffer always ends.
    name[15] = 0;
    name
}

/// Where `pid` sits in the `sched_wakeup` / `sched_wakeup_new` record,
/// written by the daemon from tracefs (both events share one format). 0 =
/// unknown, use the classic 24 (after the inline `comm[16]` at 8). Resolved
/// at runtime for the same reason as `FORK_LAYOUT`: comm fields have moved
/// to `__data_loc` on newer kernels, which shifts everything after them.
#[map]
static WAKEUP_LAYOUT: Array<u32> = Array::with_max_entries(1, 0);

const WAKEUP_PID_DEFAULT: u32 = 24;

/// Record that the woken task is now runnable. Emits nothing to userspace:
/// the wait is reported on the switch that ends it, so wakeups cost a map
/// write and no ring buffer traffic.
#[inline(always)]
fn on_wakeup(ctx: TracePointContext) {
    let mut off = match WAKEUP_LAYOUT.get(0) {
        Some(o) => *o,
        None => 0,
    };
    if off == 0 || off > 1024 {
        off = WAKEUP_PID_DEFAULT;
    }
    let pid: u32 = match unsafe { ctx.read_at(off as usize) } {
        Ok(v) => v,
        Err(_) => return,
    };
    // Under a pid filter, only waits that a kept switch can report matter.
    if !passes_filter(pid, pid) {
        return;
    }
    mark_runnable(pid, unsafe { bpf_ktime_get_ns() });
}

/// Where `child_pid` sits in the `sched_process_fork` record, written by the
/// daemon from the tracepoint's `format` file before anything attaches.
///
/// The layout is not stable: older kernels store both comms inline as
/// `char[16]` (child_pid at 44), newer ones as `__data_loc` strings (child_pid
/// at 20). A fixed offset silently reads string bytes as pids, so the offset
/// is looked up at runtime instead. 0 = unknown, use the classic 44.
#[map]
static FORK_LAYOUT: Array<u32> = Array::with_max_entries(1, 0);

const FORK_CHILD_PID_DEFAULT: u32 = 44;

/// `fork` — a new task was created.
///
/// The tracepoint fires in the parent's context, so the parent's pid and comm
/// come from helpers rather than the record, and the child's comm is the
/// parent's (it is copied at fork; a later exec renames it). That leaves
/// `child_pid` as the only field read from the record, at the offset the
/// daemon resolved (see `FORK_LAYOUT`).
#[inline(always)]
fn on_process_fork(ctx: TracePointContext) {
    let parent_pid = bpf_get_current_pid_tgid() as u32;
    let comm = match bpf_get_current_comm() {
        Ok(c) => c,
        Err(_) => [0u8; 16],
    };
    let mut child_off = match FORK_LAYOUT.get(0) {
        Some(off) => *off,
        None => 0,
    };
    // A tracepoint record is small; anything else is a bogus map value.
    if child_off == 0 || child_off > 1024 {
        child_off = FORK_CHILD_PID_DEFAULT;
    }
    let child_pid: u32 = match unsafe { ctx.read_at(child_off as usize) } {
        Ok(v) => v,
        Err(_) => return,
    };
    let Some(tgid) = lifecycle_group(parent_pid, child_pid) else {
        return;
    };
    emit_lifecycle(&Lifecycle {
        ts_ns: unsafe { bpf_ktime_get_ns() },
        value: 0,
        kind: KIND_FORK,
        pid: parent_pid,
        peer_pid: child_pid,
        tgid,
        comm,
        name: comm,
    });
}

/// `exec` — a process replaced its image. Offsets match
/// /sys/kernel/tracing/events/sched/sched_process_exec/format:
///   common header                    0..8
///   filename (__data_loc)            8
///   pid (pid_t)                     12
///   old_pid (pid_t)                 16
#[inline(always)]
fn on_process_exec(ctx: TracePointContext) {
    let filename_loc: u32 = match unsafe { ctx.read_at(8) } {
        Ok(v) => v,
        Err(_) => 0,
    };
    let pid: u32 = match unsafe { ctx.read_at(12) } {
        Ok(v) => v,
        Err(_) => return,
    };
    let old_pid: u32 = match unsafe { ctx.read_at(16) } {
        Ok(v) => v,
        Err(_) => return,
    };
    let comm = match bpf_get_current_comm() {
        Ok(c) => c,
        Err(_) => [0u8; 16],
    };
    let Some(tgid) = lifecycle_group(pid, old_pid) else {
        return;
    };
    let event = Lifecycle {
        ts_ns: unsafe { bpf_ktime_get_ns() },
        value: 0,
        kind: KIND_EXEC,
        pid,
        peer_pid: old_pid,
        tgid,
        comm,
        name: read_data_loc_name(&ctx, filename_loc),
    };
    if !process::emit_exec_args(&event) {
        emit_lifecycle(&event);
    }
}

/// `exit` — a task is exiting. Offsets match
/// /sys/kernel/tracing/events/sched/sched_process_exit/format:
///   common header                    0..8
///   comm[16]                         8
///   pid (pid_t)                     24
///   prio (int)                      28
#[inline(always)]
fn on_process_exit(ctx: TracePointContext) {
    let comm: [u8; 16] = match unsafe { ctx.read_at(8) } {
        Ok(v) => v,
        Err(_) => return,
    };
    let pid: u32 = match unsafe { ctx.read_at(24) } {
        Ok(v) => v,
        Err(_) => return,
    };
    let prio: i32 = match unsafe { ctx.read_at(28) } {
        Ok(v) => v,
        Err(_) => return,
    };
    // An exiting task will never be switched in again; drop any pending
    // enqueue so a recycled pid cannot inherit it.
    let _ = RUNQ.remove(&pid);
    let Some(tgid) = lifecycle_group(pid, 0) else {
        return;
    };
    emit_lifecycle(&Lifecycle {
        ts_ns: unsafe { bpf_ktime_get_ns() },
        value: prio as i64,
        kind: KIND_EXIT,
        pid,
        peer_pid: 0,
        tgid,
        comm,
        name: [0u8; 16],
    });
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // Unreachable in practice: the program has no panicking paths and is built
    // with panic=abort. Looping is what aya expects here.
    loop {}
}

/// Licence declaration read by the kernel at load time.
///
/// `Dual MIT/GPL`, not plain MIT: `read_at` (above) calls `bpf_probe_read`,
/// which the kernel only permits for GPL-compatible programs. Dual licensing
/// keeps the source available under MIT while giving the kernel the GPL option
/// it demands. It does **not** make the userspace daemon GPL -- the BPF object
/// is an independent program, not linked into `blackboxd`.
///
/// The value type must be the bytes, not a `&[u8]`. `#[link_section]` puts the
/// *static's value* in the section, and a `&[u8]` is a fat pointer (address +
/// length), so a slice would emit pointer bytes that aya reads back as the
/// licence string and rejects ("invalid license"). A fixed-size array emits the
/// literal bytes instead.
#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
