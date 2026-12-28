//! Ring buffer records as the collector decodes them. The kernel writes
//! these, but a decoder must still turn any length and any bytes into either
//! a record or `None`.
#![no_main]

use blackbox_core::blockio::{dev_name, BlockIoEvent, BLOCK_IO_SIZE};
use blackbox_core::event::{SchedSwitch, STACK_RECORD_SIZE};
use blackbox_core::lifecycle::{decode_lifecycle, LifecycleRecord, EXEC_ARGS_SIZE};
use blackbox_core::stacks::{is_scheduler_frame, Symbols};
use blackbox_core::DumpEvent;
use libfuzzer_sys::fuzz_target;

/// Every record size the collector accepts, plus the bytes as given.
const SIZES: [usize; 7] = [
    48,
    64,
    72,
    88,
    STACK_RECORD_SIZE,
    EXEC_ARGS_SIZE,
    BLOCK_IO_SIZE,
];

fn decode(bytes: &[u8]) {
    if let Some(ev) = SchedSwitch::from_bytes(bytes) {
        let _ = (ev.prev_comm_str(), ev.next_comm_str(), ev.was_preempted());
        let _ = ev.runq_wait_ns();
        let _ = DumpEvent::from(&ev);
    }
    if let Some(ev) = SchedSwitch::from_process_bytes(bytes) {
        let _ = DumpEvent::from(&ev);
    }
    if let Some(stack) = SchedSwitch::kernel_stack(bytes) {
        assert!(stack.as_slice().len() <= blackbox_core::event::STACK_DEPTH);
    }
    if let Some(rec) = LifecycleRecord::from_bytes(bytes) {
        let _ = (rec.kind(), rec.comm_str(), rec.name_str());
    }
    if let Some(ev) = decode_lifecycle(bytes) {
        let _ = ev.describe();
        let _ = ev.argv.iter().count();
        let json = serde_json::to_string(&ev).expect("lifecycle event serialises");
        let _: blackbox_core::LifecycleEvent =
            serde_json::from_str(&json).expect("lifecycle event reparses");
    }
    if let Some(ev) = BlockIoEvent::from_bytes(bytes) {
        let _ = (ev.bytes(), ev.flags(), ev.op(), dev_name(ev.dev));
        let json = serde_json::to_string(&ev).expect("block event serialises");
        let _: BlockIoEvent = serde_json::from_str(&json).expect("block event reparses");
    }
}

fuzz_target!(|data: &[u8]| {
    decode(data);
    for size in SIZES {
        let mut sized = data.to_vec();
        sized.resize(size, 0);
        decode(&sized);
    }
    // /proc/kallsyms, read at dump time to name stack frames.
    if let Ok(text) = std::str::from_utf8(data) {
        let syms = Symbols::parse(text);
        let addrs: Vec<u64> = data
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();
        for frame in syms.resolve_stack(&addrs) {
            let _ = is_scheduler_frame(&frame);
        }
    }
});
