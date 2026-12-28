//! Opt-in process filtering. A formatted sched_switch only carries thread
//! IDs. Raw tracepoints supply the task pointers for both sides, even for
//! threads created and destroyed within a single userspace poll interval.

use super::*;
use aya_ebpf::helpers::bpf_probe_read_kernel;
use aya_ebpf::helpers::gen::{bpf_get_current_task, bpf_get_stack, bpf_probe_read_user};
use aya_ebpf::macros::raw_tracepoint;
use aya_ebpf::maps::HashMap;
use aya_ebpf::programs::RawTracePointContext;

#[map]
static TASK_LAYOUT: Array<[u32; 5]> = Array::with_max_entries(1, 0);

/// Set by the daemon only when cgroups are recorded: `[mode, task.cgroups,
/// css_set.dfl_cgrp, cgroup.kn, kernfs_node.id, kernfs_node.parent]` from
/// this kernel's BTF. Mode 0 (the default) records no cgroups and costs no
/// reads, 1 records them, [`CGROUP_FILTERED`] also filters by them.
#[map]
static CGROUP_LAYOUT: Array<[u32; 6]> = Array::with_max_entries(1, 0);

pub(crate) const CGROUP_FILTERED: u32 = 2;

/// IDs of the cgroups selected by `[bpf].filter_cgroups`. The daemon
/// replaces them when a selected path is recreated with a new ID.
#[map]
static CGROUP_FILTER: HashMap<u64, u8> = HashMap::with_max_entries(64, 0);

/// Bumped by the daemon after each change to `CGROUP_FILTER`.
#[map]
static CGROUP_GEN: Array<u64> = Array::with_max_entries(1, 0);

/// Whether a cgroup is selected, cached per ID as `generation << 1 | keep`.
/// The ancestry of a cgroup never changes and IDs are never reused, so an
/// entry is stale only when the selection changed since it was written.
#[map]
static CGROUP_KEEP: LruHashMap<u64, u64> = LruHashMap::with_max_entries(16384, 0);

/// Levels walked from a task's cgroup towards the root.
const MAX_CGROUP_DEPTH: usize = 24;

#[repr(C)]
struct ProcessSwitch {
    event: SchedSwitch,
    prev_tgid: u32,
    next_tgid: u32,
    prev_cgroup: u64,
    next_cgroup: u64,
}

// Mirrors blackbox_core::event::SchedSwitch, cgroup IDs included.
const _: () = assert!(core::mem::size_of::<ProcessSwitch>() == 88);

/// Set to 1 by the daemon for `[bpf].stacks`: a blocking switch-out then
/// carries the outgoing task's kernel stack.
#[map]
static STACKS_ON: Array<u32> = Array::with_max_entries(1, 0);

/// Kernel frames per blocking switch-out. Mirrors
/// blackbox_core::event::STACK_DEPTH.
const STACK_DEPTH: usize = 24;

#[repr(C)]
struct StackSwitch {
    switch: ProcessSwitch,
    /// Bytes of `frames` filled by `bpf_get_stack`; 0 when it failed.
    stack_bytes: u32,
    _pad: u32,
    frames: [u64; STACK_DEPTH],
}

// Mirrors blackbox_core::event::STACK_RECORD_SIZE.
const _: () = assert!(core::mem::size_of::<StackSwitch>() == 288);

/// Publish `record` with the current task's kernel stack. At sched_switch
/// the current task is still the outgoing one. The record is reserved in
/// the ring: 288 bytes would not fit the 512-byte BPF stack with the rest.
#[inline(always)]
fn emit_with_stack(ctx: &RawTracePointContext, record: &ProcessSwitch) {
    let Some(mut entry) = EVENTS.reserve::<StackSwitch>(0) else {
        count_drop(DROP_SLOT_SCHED);
        return;
    };
    let out = entry.as_mut_ptr();
    unsafe {
        core::ptr::copy_nonoverlapping(record, &mut (*out).switch, 1);
        (*out)._pad = 0;
        let frames = (*out).frames.as_mut_ptr();
        // Ring memory is not zeroed; unused frames must not leak old bytes.
        for i in 0..STACK_DEPTH {
            frames.add(i).write(0);
        }
        let n = bpf_get_stack(
            ctx.as_ptr(),
            frames.cast(),
            (STACK_DEPTH * 8) as u32,
            0, // kernel stack
        );
        (*out).stack_bytes = if n > 0 { n as u32 } else { 0 };
    }
    entry.submit(0);
}

/// A task's cgroup: its kernfs node and ID. The ID is the same value
/// `bpf_get_current_cgroup_id` returns for the current task, and the inode
/// of its cgroup directory. `(0, 0)` when cgroups are not recorded or a read
/// fails; a missing label must not cost the switch itself.
#[inline(always)]
fn cgroup_of(task: u64, layout: &[u32; 6]) -> (u64, u64) {
    if layout[0] == 0 {
        return (0, 0);
    }
    let lookup = || -> Option<(u64, u64)> {
        let css_set = read::<u64>(task, layout[1])?;
        let cgroup = read::<u64>(css_set, layout[2])?;
        let node = read::<u64>(cgroup, layout[3])?;
        Some((node, read::<u64>(node, layout[4])?))
    };
    lookup().unwrap_or((0, 0))
}

/// True when the cgroup at `node` (ID `id`) or one of its ancestors is
/// selected. Cached, so the walk runs once per cgroup and selection.
#[inline(always)]
fn selected(node: u64, id: u64, layout: &[u32; 6]) -> bool {
    if id == 0 {
        return false;
    }
    let generation = CGROUP_GEN.get(0).copied().unwrap_or(0);
    if let Some(entry) = unsafe { CGROUP_KEEP.get(&id) } {
        if *entry >> 1 == generation {
            return *entry & 1 == 1;
        }
    }
    let mut current = node;
    let mut current_id = id;
    let mut keep = false;
    for _ in 0..MAX_CGROUP_DEPTH {
        if unsafe { CGROUP_FILTER.get(&current_id) }.is_some() {
            keep = true;
            break;
        }
        // A failed read leaves the answer unknown, so it is not cached.
        let Some(parent) = read::<u64>(current, layout[5]) else {
            return false;
        };
        if parent == 0 {
            break;
        }
        let Some(parent_id) = read::<u64>(parent, layout[4]) else {
            return false;
        };
        current = parent;
        current_id = parent_id;
    }
    let _ = CGROUP_KEEP.insert(&id, &(generation << 1 | keep as u64), 0);
    keep
}

/// Set by the daemon only when `[bpf].cmdlines` is on: `[1, task.mm,
/// mm_struct.arg_start, mm_struct.arg_end]` from this kernel's BTF.
#[map]
static CMDLINE_LAYOUT: Array<[u32; 4]> = Array::with_max_entries(1, 0);

/// Argument bytes copied per exec. Longer command lines are cut and flagged.
const ARGS_LEN: usize = 248;

/// An exec event followed by the new program's arguments. Mirrors
/// blackbox_core::lifecycle::ExecArgsRecord.
#[repr(C)]
struct ExecArgs {
    event: Lifecycle,
    /// Bytes of `args` filled: NUL-separated arguments.
    args_len: u32,
    /// 1 when the arguments were longer than `args`.
    truncated: u32,
    args: [u8; ARGS_LEN],
}

const _: () = assert!(core::mem::size_of::<ExecArgs>() == 320);

/// Publish `event` with the current task's arguments, when enabled.
/// Returns false when disabled, so the caller emits the plain record.
///
/// The exec tracepoint fires after the new image is set up, so
/// `mm->arg_start..arg_end` holds the new argv. Only that range is read:
/// the environment follows it in memory and must never be copied.
#[inline(always)]
pub(crate) fn emit_exec_args(event: &Lifecycle) -> bool {
    let Some(&[1, mm_off, start_off, end_off]) = CMDLINE_LAYOUT.get(0) else {
        return false;
    };
    let Some(mut entry) = LIFECYCLE.reserve::<ExecArgs>(0) else {
        count_drop(DROP_SLOT_LIFECYCLE);
        return true;
    };
    let record = entry.as_mut_ptr();
    let task = unsafe { bpf_get_current_task() };
    let range = read::<u64>(task, mm_off)
        .and_then(|mm| Some((read::<u64>(mm, start_off)?, read::<u64>(mm, end_off)?)));
    let (start, len) = match range {
        Some((start, end)) if end > start => (start, end - start),
        _ => (0, 0),
    };
    let n = if len > ARGS_LEN as u64 {
        ARGS_LEN as u32
    } else {
        len as u32
    };
    unsafe {
        (*record).event = *event;
        // Ring memory is not zeroed; clear it so no stale bytes reach userspace.
        let words = (*record).args.as_mut_ptr().cast::<u64>();
        for i in 0..ARGS_LEN / 8 {
            words.add(i).write_unaligned(0);
        }
        let copied = n > 0
            && bpf_probe_read_user((*record).args.as_mut_ptr().cast(), n, start as *const _) == 0;
        (*record).args_len = if copied { n } else { 0 };
        (*record).truncated = (copied && len > ARGS_LEN as u64) as u32;
    }
    entry.submit(0);
    true
}

/// Lifecycle hooks run in the subject's context (the parent for a fork).
#[inline(always)]
pub(crate) fn current_selected() -> bool {
    let layout = CGROUP_LAYOUT.get(0).copied().unwrap_or([0; 6]);
    let (node, id) = cgroup_of(unsafe { bpf_get_current_task() }, &layout);
    selected(node, id, &layout)
}

// The daemon fills offsets from this kernel's BTF before attaching. Raw
// tracepoint arguments occupy u64 slots, including the preempt flag.
#[inline(always)]
fn arg<const N: usize>(ctx: &RawTracePointContext) -> u64 {
    unsafe { *ctx.as_ptr().cast::<u64>().add(N) }
}

#[inline(always)]
fn read<T>(task: u64, offset: u32) -> Option<T> {
    let address = task.wrapping_add(offset as u64);
    unsafe { bpf_probe_read_kernel(address as *const T).ok() }
}

// Mirror __trace_sched_switch_state. A preempted task is runnable even
// when it already set a sleep state. The tracepoint reports the highest
// set bit in the union of the task and exit states.
#[inline(always)]
fn reported_state(preempt: bool, state: u32, exit: u32) -> i64 {
    if preempt {
        return TASK_REPORT_MAX;
    }
    if state & (0x1000 | 0x8000) != 0 {
        return 2; // RT-lock wait or frozen
    }
    if state & 0x402 == 0x402 {
        return 0x80; // TASK_IDLE
    }
    let flags = (state | exit) & 0x7f;
    for bit in [64, 32, 16, 8, 4, 2, 1] {
        if flags & bit != 0 {
            return bit as i64;
        }
    }
    0
}

#[raw_tracepoint]
pub fn group_switch(ctx: RawTracePointContext) -> u32 {
    if switch(&ctx, Some(arg::<3>(&ctx) as u32)).is_none() {
        count_drop(DROP_SLOT_SCHED);
    }
    0
}

#[raw_tracepoint]
pub fn group_switch_old(ctx: RawTracePointContext) -> u32 {
    if switch(&ctx, None).is_none() {
        count_drop(DROP_SLOT_SCHED);
    }
    0
}

#[inline(always)]
fn switch(ctx: &RawTracePointContext, state: Option<u32>) -> Option<()> {
    let [pid, tgid, comm, task_state, exit] = *TASK_LAYOUT.get(0)?;
    let prev = arg::<1>(ctx);
    let next = arg::<2>(ctx);
    let prev_tgid = read::<u32>(prev, tgid)?;
    let next_tgid = read::<u32>(next, tgid)?;
    let cgroups = CGROUP_LAYOUT.get(0).copied().unwrap_or([0; 6]);
    let (prev_node, mut prev_cgroup) = cgroup_of(prev, &cgroups);
    let (next_node, mut next_cgroup) = cgroup_of(next, &cgroups);
    let (keep_prev, keep_next) = if cgroups[0] == CGROUP_FILTERED {
        let keep_prev = selected(prev_node, prev_cgroup, &cgroups);
        let keep_next = selected(next_node, next_cgroup, &cgroups);
        // An unselected side reads 0 so readers know its history is partial.
        if !keep_prev {
            prev_cgroup = 0;
        }
        if !keep_next {
            next_cgroup = 0;
        }
        (keep_prev, keep_next)
    } else {
        let count = filter_count();
        (
            listed(count, prev_tgid, prev_tgid),
            listed(count, next_tgid, next_tgid),
        )
    };
    if !keep_prev && !keep_next {
        return Some(());
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let prev_pid = read(prev, pid)?;
    let next_pid = read(next, pid)?;
    let state = match state {
        Some(s) => s,
        None => read(prev, task_state)?,
    };
    let prev_state = reported_state(arg::<0>(ctx) != 0, state, read(prev, exit)?);
    if keep_prev && still_runnable(prev_state) {
        mark_runnable(prev_pid, now);
    }
    let event = SchedSwitch {
        ts_ns: now,
        prev_state,
        prev_pid,
        next_pid,
        cpu: unsafe { aya_ebpf::helpers::bpf_get_smp_processor_id() },
        prev_comm: read(prev, comm)?,
        next_comm: read(next, comm)?,
        runq_ns: if keep_next {
            take_wait(next_pid, now)
        } else {
            0
        },
    };
    let record = ProcessSwitch {
        event,
        prev_tgid,
        next_tgid,
        prev_cgroup,
        next_cgroup,
    };
    // Blocked (not preempted or yielding): record where it went to sleep.
    if keep_prev && !still_runnable(prev_state) && STACKS_ON.get(0) == Some(&1) {
        emit_with_stack(ctx, &record);
    } else if EVENTS.output(&record, 0).is_err() {
        count_drop(DROP_SLOT_SCHED);
    }
    Some(())
}

#[raw_tracepoint]
pub fn group_wakeup(ctx: RawTracePointContext) -> u32 {
    let task = arg::<0>(&ctx);
    if let Some(&[pid, tgid, ..]) = TASK_LAYOUT.get(0) {
        let cgroups = CGROUP_LAYOUT.get(0).copied().unwrap_or([0; 6]);
        let wanted = if cgroups[0] == CGROUP_FILTERED {
            let (node, id) = cgroup_of(task, &cgroups);
            Some(selected(node, id, &cgroups))
        } else {
            read(task, tgid).map(|group| passes_filter(group, group))
        };
        if wanted == Some(true) {
            if let Some(tid) = read(task, pid) {
                mark_runnable(tid, unsafe { bpf_ktime_get_ns() });
            }
        }
    }
    0
}
