//! Opt-in interrupt time (`[bpf].irq`): nanoseconds each CPU spent in
//! device interrupt handlers and in each softirq vector.
//!
//! Interrupts can arrive at 100k/s, so nothing is emitted per event: entry
//! stores a per-CPU start time and exit adds the difference to per-CPU
//! counters the daemon reads every 250 ms. Neither kind nests on one CPU:
//! handlers run with interrupts off and a softirq vector does not re-enter,
//! and a hardirq inside a softirq uses its own start slot. Offsets match
//! /sys/kernel/tracing/events/irq/{softirq_entry,softirq_exit}/format: `vec`
//! (u32) at 8, unchanged from 5.15 to 7.0. The handler events are timed
//! without reading their records.

use super::*;

/// Softirq vectors: HI, TIMER, NET_TX, NET_RX, BLOCK, IRQ_POLL, TASKLET,
/// SCHED, HRTIMER, RCU. Mirrors blackbox_core::irq::SOFTIRQ_NAMES.
const SOFTIRQS: u32 = 10;

/// Counter slots: 0 is device interrupt handlers, 1 + vec each softirq.
const SLOTS: u32 = 1 + SOFTIRQS;

/// Set to 1 by the daemon before attaching.
#[map]
static IRQ_ON: Array<u32> = Array::with_max_entries(1, 0);

/// Per-CPU start times: slot 0 a handler, slot 1 a softirq. 0 = none.
#[map]
static IRQ_START: PerCpuArray<u64> = PerCpuArray::with_max_entries(2, 0);

/// Per-CPU cumulative nanoseconds per slot.
#[map]
static IRQ_TIME: PerCpuArray<u64> = PerCpuArray::with_max_entries(SLOTS, 0);

#[inline(always)]
fn on() -> bool {
    IRQ_ON.get(0) == Some(&1)
}

#[inline(always)]
fn start(slot: u32) {
    if let Some(at) = IRQ_START.get_ptr_mut(slot) {
        unsafe { *at = bpf_ktime_get_ns() };
    }
}

/// Add the time since `start(start_slot)` to counter `slot` and return it.
/// An exit with no recorded entry (attached mid-interrupt) adds nothing.
#[inline(always)]
fn stop(start_slot: u32, slot: u32) -> u64 {
    let Some(at) = IRQ_START.get_ptr_mut(start_slot) else {
        return 0;
    };
    let began = unsafe { *at };
    if began == 0 {
        return 0;
    }
    unsafe { *at = 0 };
    let spent = unsafe { bpf_ktime_get_ns() }.wrapping_sub(began);
    if let Some(total) = IRQ_TIME.get_ptr_mut(slot) {
        // wrapping_add: see count_drop.
        unsafe { *total = (*total).wrapping_add(spent) };
    }
    spent
}

#[inline(always)]
pub(crate) fn on_irq_entry(_ctx: TracePointContext) {
    if on() {
        start(0);
    }
}

#[inline(always)]
pub(crate) fn on_irq_exit(_ctx: TracePointContext) {
    if !on() {
        return;
    }
    let spent = stop(0, 0);
    // A handler that interrupted a softirq is not that softirq's time.
    if let Some(soft) = IRQ_START.get_ptr_mut(1) {
        unsafe {
            if *soft != 0 {
                *soft = (*soft).wrapping_add(spent);
            }
        }
    }
}

#[inline(always)]
pub(crate) fn on_softirq_entry(_ctx: TracePointContext) {
    if on() {
        start(1);
    }
}

#[inline(always)]
pub(crate) fn on_softirq_exit(ctx: TracePointContext) {
    if !on() {
        return;
    }
    let vec: u32 = match unsafe { ctx.read_at(8) } {
        Ok(v) => v,
        Err(_) => return,
    };
    if vec < SOFTIRQS {
        stop(1, 1 + vec);
    }
}
