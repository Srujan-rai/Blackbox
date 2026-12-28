//! Opt-in block I/O latency (`[bpf].block_io`): issue-to-completion time of
//! every request, per device.
//!
//! `block_rq_issue` stores the issue time keyed by device and sector;
//! `block_rq_complete` takes it and emits one record. Offsets match
//! /sys/kernel/tracing/events/block/block_rq_{issue,complete}/format, which
//! agree from 5.15 to 7.0 on `dev` 8, `sector` 16, `nr_sector` 24 and, on
//! completion, `error` 28. `rwbs` moved (32 before `ioprio` was added in
//! front of it, 34 after) and grew from 8 to 10 bytes, so its offset comes
//! from the daemon, parsed from the format file.

use super::*;

/// `[enabled, rwbs offset in block_rq_complete]`, set by the daemon before
/// attaching. Disabled (the default) makes both programs return at once.
#[map]
static BLOCK_LAYOUT: Array<[u32; 2]> = Array::with_max_entries(1, 0);

/// Requests in flight: issue time by device and sector. LRU, so completions
/// the program never sees (a request merged or requeued away) cannot fill it.
#[map]
static BLOCK_INFLIGHT: LruHashMap<InflightKey, u64> = LruHashMap::with_max_entries(1 << 16, 0);

/// Completed requests. 256 KiB holds 5,000 records between drains.
#[map]
static BLOCK: RingBuf = RingBuf::with_byte_size(1 << 18, 0);

#[repr(C)]
#[derive(Clone, Copy)]
struct InflightKey {
    dev: u32,
    _pad: u32,
    sector: u64,
}

/// Mirrors blackbox_core::blockio::BlockIoRecord (48 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
struct BlockIo {
    /// Completion time.
    ts_ns: u64,
    /// Issue to completion.
    latency_ns: u64,
    sector: u64,
    dev: u32,
    nr_sector: u32,
    error: i32,
    _pad: u32,
    /// `R`, `W`, `D`, `F`, `N` plus modifiers (`S` sync, `M` metadata...).
    rwbs: [u8; 8],
}

const _: () = assert!(core::mem::size_of::<BlockIo>() == 48);

const RWBS_MAX_OFFSET: u32 = 256;

#[inline(always)]
fn enabled() -> Option<u32> {
    match BLOCK_LAYOUT.get(0) {
        Some(&[1, rwbs]) if rwbs <= RWBS_MAX_OFFSET => Some(rwbs),
        _ => None,
    }
}

#[inline(always)]
fn key(ctx: &TracePointContext) -> Option<InflightKey> {
    let dev: u32 = unsafe { ctx.read_at(8) }.ok()?;
    let sector: u64 = unsafe { ctx.read_at(16) }.ok()?;
    Some(InflightKey {
        dev,
        _pad: 0,
        sector,
    })
}

#[inline(always)]
pub(crate) fn on_issue(ctx: TracePointContext) {
    if enabled().is_none() {
        return;
    }
    if let Some(key) = key(&ctx) {
        let now = unsafe { bpf_ktime_get_ns() };
        let _ = BLOCK_INFLIGHT.insert(&key, &now, 0);
    }
}

#[inline(always)]
pub(crate) fn on_complete(ctx: TracePointContext) {
    let Some(rwbs_off) = enabled() else {
        return;
    };
    let Some(key) = key(&ctx) else {
        return;
    };
    // Unknown issue time: issued before we attached, or evicted.
    let Some(&issued) = (unsafe { BLOCK_INFLIGHT.get(&key) }) else {
        return;
    };
    let _ = BLOCK_INFLIGHT.remove(&key);
    let now = unsafe { bpf_ktime_get_ns() };
    let record = BlockIo {
        ts_ns: now,
        latency_ns: now.wrapping_sub(issued),
        sector: key.sector,
        dev: key.dev,
        nr_sector: unsafe { ctx.read_at(24) }.unwrap_or(0),
        error: unsafe { ctx.read_at(28) }.unwrap_or(0),
        _pad: 0,
        rwbs: unsafe { ctx.read_at(rwbs_off as usize) }.unwrap_or([0; 8]),
    };
    if BLOCK.output(&record, 0).is_err() {
        count_drop(DROP_SLOT_BLOCK);
    }
}
