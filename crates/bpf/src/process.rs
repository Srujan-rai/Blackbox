//! Opt-in process filtering. A formatted sched_switch only carries thread
//! IDs. Raw tracepoints supply the task pointers for both sides, even for
//! threads created and destroyed within a single userspace poll interval.

use super::*;
use aya_ebpf::helpers::bpf_probe_read_kernel;
use aya_ebpf::macros::raw_tracepoint;
use aya_ebpf::programs::RawTracePointContext;

#[map]
static TASK_LAYOUT: Array<[u32; 5]> = Array::with_max_entries(1, 0);

/// Set by the daemon only when `[bpf].cgroups` is on: `[1, task.cgroups,
/// css_set.dfl_cgrp, cgroup.kn, kernfs_node.id]` from this kernel's BTF.
/// All zero (the default) records no cgroups and costs no reads.
#[map]
static CGROUP_LAYOUT: Array<[u32; 5]> = Array::with_max_entries(1, 0);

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

/// The cgroup v2 ID of `task`: the same value `bpf_get_current_cgroup_id`
/// returns for the current task, and the inode of its cgroup directory.
/// 0 when cgroups are not recorded or a read fails; a missing label must not
/// cost the switch itself.
#[inline(always)]
fn cgroup_id(task: u64, layout: &[u32; 5]) -> u64 {
    if layout[0] == 0 {
        return 0;
    }
    let id = || -> Option<u64> {
        let css_set = read::<u64>(task, layout[1])?;
        let cgroup = read::<u64>(css_set, layout[2])?;
        let node = read::<u64>(cgroup, layout[3])?;
        read::<u64>(node, layout[4])
    };
    id().unwrap_or(0)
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
    let count = filter_count();
    let keep_prev = listed(count, prev_tgid, prev_tgid);
    let keep_next = listed(count, next_tgid, next_tgid);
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
    let cgroups = CGROUP_LAYOUT.get(0).copied().unwrap_or([0; 5]);
    let record = ProcessSwitch {
        event,
        prev_tgid,
        next_tgid,
        prev_cgroup: cgroup_id(prev, &cgroups),
        next_cgroup: cgroup_id(next, &cgroups),
    };
    if EVENTS.output(&record, 0).is_err() {
        count_drop(DROP_SLOT_SCHED);
    }
    Some(())
}

#[raw_tracepoint]
pub fn group_wakeup(ctx: RawTracePointContext) -> u32 {
    let task = arg::<0>(&ctx);
    if let Some(&[pid, tgid, ..]) = TASK_LAYOUT.get(0) {
        if let Some(group) = read(task, tgid) {
            if passes_filter(group, group) {
                if let Some(tid) = read(task, pid) {
                    mark_runnable(tid, unsafe { bpf_ktime_get_ns() });
                }
            }
        }
    }
    0
}
