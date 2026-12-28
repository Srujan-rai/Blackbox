//! The raw event record emitted by the BPF program, and the naming details that
//! the kernel gives us.

use std::mem::offset_of;

/// Length of `TASK_COMM_LEN`. The kernel pads with NULs, and the last byte is
/// always reserved, so a comm is at most 15 characters.
pub const COMM_LEN: usize = 16;

/// `prev_state == 0` means the task was still runnable when it voluntarily gave
/// up the CPU (`sched_yield`, or the idle task handing over). See
/// [`is_runnable_state`] for the full "still runnable" test.
pub const TASK_RUNNING: i64 = 0;

/// Linux reports uninterruptible sleep as D. This is a scheduling state,
/// and on its own cannot establish which resource the task waited for.
pub(crate) const TASK_UNINTERRUPTIBLE: i64 = 0x02;

/// The bit the kernel reports in `prev_state` for an *involuntary* preemption.
///
/// `__trace_sched_switch_state()` ignores the task state on preemption and
/// returns `TASK_REPORT_MAX` instead (ftrace renders it as `R+`). It has been
/// `0x100` since Linux 4.14 (`TASK_REPORT` is `0x7f`, `TASK_REPORT_IDLE` is
/// `0x80`, and `TASK_REPORT_MAX` is the next bit up), which covers every
/// kernel blackbox supports. This is the common case of a runnable task
/// losing its CPU, so missing it misfiles real scheduler latency as blocking.
pub const TASK_REPORT_MAX: i64 = 0x100;

/// True when a task switched out in `prev_state` was still runnable, meaning
/// the time until it next runs is scheduler latency rather than blocking.
pub fn is_runnable_state(prev_state: i64) -> bool {
    prev_state == TASK_RUNNING || prev_state & TASK_REPORT_MAX != 0
}

/// pid 0 is the per-CPU idle task (`swapper/N`). Every CPU has one, all with
/// pid 0, so it is "on CPU" in parallel everywhere and is not a workload: it
/// is excluded from rankings and latency, and counted as idle time instead.
pub const IDLE_PID: u32 = 0;

/// `runq_ns` value meaning "not measured": the incoming task's enqueue was
/// not seen (it became runnable before the trace started, the object predates
/// run-queue tracking, or the incoming task is the idle task).
pub const RUNQ_UNKNOWN: u32 = 0;

/// `runq_ns` value meaning "at least this long": the wait did not fit in 32
/// bits of nanoseconds (about 4.29 s), so the BPF program saturated it.
pub const RUNQ_SATURATED: u32 = u32::MAX;

/// A single `sched_switch` observation.
///
/// This is the layout the BPF program writes into the ring buffer, so it must
/// stay `#[repr(C)]` and POD: fixed size, no pointers, no padding surprises.
/// The compile-time assertion below guards the wire size.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SchedSwitch {
    /// Monotonic clock (ktime), matching `CLOCK_MONOTONIC`.
    pub ts_ns: u64,
    /// `prev_state` from the tracepoint. See [`TASK_RUNNING`].
    pub prev_state: i64,
    pub prev_pid: u32,
    pub next_pid: u32,
    /// Stamped in BPF with `bpf_get_smp_processor_id()`.
    ///
    /// The `sched_switch` tracepoint payload does not carry a CPU field, but we
    /// cannot reconstruct on-CPU intervals without one, so the BPF program adds
    /// it. Cheaper than keeping per-CPU state on the kernel side.
    pub cpu: u32,
    pub prev_comm: [u8; COMM_LEN],
    pub next_comm: [u8; COMM_LEN],
    /// How long the incoming task waited on a run queue before this switch
    /// put it on a CPU, in nanoseconds: from its wakeup (`sched_wakeup` /
    /// `sched_wakeup_new`) or from the switch that preempted it, whichever
    /// made it runnable last. Measured in BPF, where both ends are visible.
    ///
    /// [`RUNQ_UNKNOWN`] (0) when unmeasured; [`RUNQ_SATURATED`] when longer
    /// than `u32` nanoseconds. Occupies what was trailing padding before
    /// schema 3, so the record is still 64 bytes; an older object leaves it
    /// undefined, and the daemon zeroes it for such objects.
    pub runq_ns: u32,
    /// Kernel thread groups, available only with process tracing. The
    /// original 64-byte wire record ends before these two fields.
    pub prev_tgid: u32,
    pub next_tgid: u32,
    /// cgroup v2 IDs (the kernfs inode of each task's default-hierarchy
    /// cgroup) at switch time, available only when `[bpf].cgroups` is on.
    /// 0 when not recorded.
    pub prev_cgroup: u64,
    pub next_cgroup: u64,
    /// Interned kernel stack of the outgoing task when it blocked, from
    /// `[bpf].stacks`; an index into the daemon's stack table, not a wire
    /// field. 0 when none was captured.
    pub prev_stack: u32,
}

/// Kernel frames captured per blocking switch-out with `[bpf].stacks`.
pub const STACK_DEPTH: usize = 24;

/// Up to [`STACK_DEPTH`] kernel return addresses, innermost first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KernelFrames {
    pub frames: [u64; STACK_DEPTH],
    pub len: usize,
}

impl KernelFrames {
    pub fn as_slice(&self) -> &[u64] {
        &self.frames[..self.len]
    }
}

/// A process record followed by `stack_bytes: u32`, padding, and
/// [`STACK_DEPTH`] kernel return addresses, as written by `bpf_get_stack`.
pub const STACK_RECORD_SIZE: usize = 88 + 8 + 8 * STACK_DEPTH;

const BASIC_SIZE: usize = offset_of!(SchedSwitch, prev_tgid);
/// The process record without cgroup IDs, as written by objects before them.
const PROCESS_SIZE: usize = offset_of!(SchedSwitch, prev_cgroup);
/// The process record with cgroup IDs: the last wire field ends here.
const CGROUP_SIZE: usize = offset_of!(SchedSwitch, prev_stack);
const _: () = assert!(BASIC_SIZE == 64 && PROCESS_SIZE == 72 && CGROUP_SIZE == 88);

impl SchedSwitch {
    /// Build an event from raw parts. Used by tests and by the replay path.
    pub fn new(
        ts_ns: u64,
        cpu: u32,
        prev_pid: u32,
        next_pid: u32,
        prev_state: i64,
        prev_comm: &[u8],
        next_comm: &[u8],
    ) -> Self {
        Self {
            ts_ns,
            prev_state,
            prev_pid,
            next_pid,
            cpu,
            prev_comm: comm_bytes(prev_comm),
            next_comm: comm_bytes(next_comm),
            runq_ns: RUNQ_UNKNOWN,
            prev_tgid: 0,
            next_tgid: 0,
            prev_cgroup: 0,
            next_cgroup: 0,
            prev_stack: 0,
        }
    }

    pub fn with_stack(mut self, stack: u32) -> Self {
        self.prev_stack = stack;
        self
    }

    /// The kernel return addresses carried by a stack record, innermost
    /// first, or `None` for any other record. Fixed-size, so the collector
    /// does not allocate per event.
    pub fn kernel_stack(bytes: &[u8]) -> Option<KernelFrames> {
        if bytes.len() != STACK_RECORD_SIZE {
            return None;
        }
        let len = u32::from_ne_bytes(field(bytes, CGROUP_SIZE)?) as usize;
        let mut out = KernelFrames {
            len: (len / 8).min(STACK_DEPTH),
            ..Default::default()
        };
        let start = CGROUP_SIZE + 8;
        for i in 0..out.len {
            out.frames[i] = u64::from_ne_bytes(field(bytes, start + 8 * i)?);
        }
        Some(out)
    }

    pub fn with_cgroups(mut self, prev: u64, next: u64) -> Self {
        self.prev_cgroup = prev;
        self.next_cgroup = next;
        self
    }

    pub fn with_tgids(mut self, prev: u32, next: u32) -> Self {
        self.prev_tgid = prev;
        self.next_tgid = next;
        self
    }

    /// Decode only the extended wire layouts written by the process hooks:
    /// 72 bytes with thread groups, 88 with cgroup IDs as well, or a stack
    /// record whose first 88 bytes are that (see [`Self::kernel_stack`]).
    pub fn from_process_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes = match bytes.len() {
            PROCESS_SIZE | CGROUP_SIZE => bytes,
            STACK_RECORD_SIZE => &bytes[..CGROUP_SIZE],
            _ => return None,
        };
        let event = Self::from_bytes(&bytes[..BASIC_SIZE])?.with_tgids(
            u32::from_ne_bytes(field(bytes, offset_of!(Self, prev_tgid))?),
            u32::from_ne_bytes(field(bytes, offset_of!(Self, next_tgid))?),
        );
        if bytes.len() == PROCESS_SIZE {
            return Some(event);
        }
        Some(event.with_cgroups(
            u64::from_ne_bytes(field(bytes, offset_of!(Self, prev_cgroup))?),
            u64::from_ne_bytes(field(bytes, offset_of!(Self, next_cgroup))?),
        ))
    }

    /// The same event with a measured run-queue wait for the incoming task.
    pub fn with_runq(mut self, runq_ns: u32) -> Self {
        self.runq_ns = runq_ns;
        self
    }

    /// The incoming task's run-queue wait, when one was measured.
    ///
    /// `None` for [`RUNQ_UNKNOWN`] and for the idle task, which is never
    /// "waiting" for a CPU: it is what a CPU runs when nothing is.
    pub fn runq_wait_ns(&self) -> Option<u64> {
        if self.runq_ns == RUNQ_UNKNOWN || self.next_pid == IDLE_PID {
            None
        } else {
            Some(u64::from(self.runq_ns))
        }
    }

    /// Decode one raw ring buffer record.
    ///
    /// The BPF program writes this struct into the ring buffer verbatim, so a
    /// basic record is exactly 64 bytes of native-endian
    /// fields — both halves run on the same machine, so native endianness is
    /// correct by construction. A wrong-length record is rejected outright
    /// rather than padded or truncated: a short record would silently misparse
    /// every field after the gap, which is worse than dropping it.
    ///
    /// Fully safe: field offsets come from `offset_of!` (compiler truth, so
    /// this tracks any layout change) and every copy is bounds-checked, so an
    /// unaligned or oddly-placed buffer works just as well.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != BASIC_SIZE {
            return None;
        }
        Some(Self {
            ts_ns: u64::from_ne_bytes(field(bytes, offset_of!(Self, ts_ns))?),
            prev_state: i64::from_ne_bytes(field(bytes, offset_of!(Self, prev_state))?),
            prev_pid: u32::from_ne_bytes(field(bytes, offset_of!(Self, prev_pid))?),
            next_pid: u32::from_ne_bytes(field(bytes, offset_of!(Self, next_pid))?),
            cpu: u32::from_ne_bytes(field(bytes, offset_of!(Self, cpu))?),
            prev_comm: field(bytes, offset_of!(Self, prev_comm))?,
            next_comm: field(bytes, offset_of!(Self, next_comm))?,
            runq_ns: u32::from_ne_bytes(field(bytes, offset_of!(Self, runq_ns))?),
            prev_tgid: 0,
            next_tgid: 0,
            prev_cgroup: 0,
            next_cgroup: 0,
            prev_stack: 0,
        })
    }

    pub fn prev_comm_str(&self) -> &str {
        comm_to_str(&self.prev_comm)
    }

    pub fn next_comm_str(&self) -> &str {
        comm_to_str(&self.next_comm)
    }

    /// True when the outgoing task was still runnable, i.e. it lost the CPU
    /// rather than blocking.
    pub fn was_preempted(&self) -> bool {
        is_runnable_state(self.prev_state)
    }
}

/// Copy `N` bytes out of `bytes` at `offset`, or `None` when out of bounds.
///
/// Bounds-checked via `get`, so a bad offset returns `None` instead of
/// panicking inside the daemon's collector thread.
pub(crate) fn field<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes.get(offset..offset + N)?.try_into().ok()
}

fn comm_bytes(src: &[u8]) -> [u8; COMM_LEN] {
    let mut out = [0u8; COMM_LEN];
    let n = src.len().min(COMM_LEN - 1);
    out[..n].copy_from_slice(&src[..n]);
    out
}

/// Decode a NUL-padded kernel comm into a `&str`.
pub fn comm_to_str(bytes: &[u8; COMM_LEN]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(COMM_LEN);
    // The kernel comm is ASCII in practice, but a task can rename itself to
    // non-UTF-8 bytes, so degrade rather than panic.
    std::str::from_utf8(&bytes[..end]).unwrap_or("<non-utf8>")
}

/// Make an untrusted string safe to print on a terminal.
///
/// Task names are chosen by whoever owns the task (`prctl(PR_SET_NAME)`), so
/// they can carry escape sequences that rewrite the screen, or a newline that
/// forges a report line. Control characters, and invisible characters that
/// reorder or hide text, are shown as Rust-style escapes. Dumps keep the
/// original; only text output goes through this.
pub(crate) fn printable(s: &str) -> std::borrow::Cow<'_, str> {
    fn unsafe_char(c: char) -> bool {
        c.is_control()
            || matches!(c,
                '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}' | '\u{feff}')
    }
    if !s.contains(unsafe_char) {
        return s.into();
    }
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        if unsafe_char(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_size_is_stable() {
        // Changing this changes the on-disk schema and the ring buffer layout,
        // so it is an error to change it without bumping SCHEMA_VERSION.
        assert_eq!(BASIC_SIZE, 64);
        assert_eq!(PROCESS_SIZE, 72);
        assert_eq!(CGROUP_SIZE, 88);
        assert_eq!(STACK_RECORD_SIZE, 288);
    }

    #[test]
    fn comm_is_truncated_at_nul() {
        let ev = SchedSwitch::new(0, 0, 1, 2, 0, b"systemd-journal", b"kworker/0:1");
        assert_eq!(ev.prev_comm_str(), "systemd-journal");
        assert_eq!(ev.next_comm_str(), "kworker/0:1");
    }

    #[test]
    fn comm_longer_than_buffer_is_truncated_to_15_bytes() {
        let ev = SchedSwitch::new(0, 0, 1, 2, 0, b"a-really-long-process-name", b"b");
        // The kernel reserves the final byte for a NUL terminator.
        assert_eq!(ev.prev_comm_str().len(), COMM_LEN - 1);
    }

    #[test]
    fn empty_comm_decodes_to_empty_string() {
        let ev = SchedSwitch::new(0, 0, 1, 2, 0, b"", b"x");
        assert_eq!(ev.prev_comm_str(), "");
    }

    #[test]
    fn non_utf8_comm_degrades_instead_of_panicking() {
        let mut raw = [0u8; COMM_LEN];
        raw[0] = 0xff;
        raw[1] = 0xfe;
        let ev = SchedSwitch {
            next_comm: raw,
            ..Default::default()
        };
        assert_eq!(ev.next_comm_str(), "<non-utf8>");
    }

    #[test]
    fn preemption_is_state_zero() {
        let preempted = SchedSwitch::new(0, 0, 1, 2, TASK_RUNNING, b"a", b"b");
        let blocked = SchedSwitch::new(0, 0, 1, 2, 1, b"a", b"b");
        assert!(preempted.was_preempted());
        assert!(!blocked.was_preempted());
    }

    /// Encode an event the way the BPF program lays it out: fields at their
    /// documented offsets. Written against the documented layout rather than
    /// `offset_of!` on purpose — if the struct drifts, these two disagree and
    /// the test fails instead of the parser quietly following the struct away
    /// from the wire format.
    fn wire_bytes(ev: &SchedSwitch) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..8].copy_from_slice(&ev.ts_ns.to_ne_bytes());
        out[8..16].copy_from_slice(&ev.prev_state.to_ne_bytes());
        out[16..20].copy_from_slice(&ev.prev_pid.to_ne_bytes());
        out[20..24].copy_from_slice(&ev.next_pid.to_ne_bytes());
        out[24..28].copy_from_slice(&ev.cpu.to_ne_bytes());
        out[28..44].copy_from_slice(&ev.prev_comm);
        out[44..60].copy_from_slice(&ev.next_comm);
        out[60..64].copy_from_slice(&ev.runq_ns.to_ne_bytes());
        out
    }

    #[test]
    fn field_offsets_match_the_documented_wire_layout() {
        // Changing any of these changes the ring buffer layout, so it needs a
        // rebuilt blackbox-bpf.o and a SCHEMA_VERSION bump — same rule as
        // `wire_size_is_stable`.
        assert_eq!(offset_of!(SchedSwitch, ts_ns), 0);
        assert_eq!(offset_of!(SchedSwitch, prev_state), 8);
        assert_eq!(offset_of!(SchedSwitch, prev_pid), 16);
        assert_eq!(offset_of!(SchedSwitch, next_pid), 20);
        assert_eq!(offset_of!(SchedSwitch, cpu), 24);
        assert_eq!(offset_of!(SchedSwitch, prev_comm), 28);
        assert_eq!(offset_of!(SchedSwitch, next_comm), 44);
        assert_eq!(offset_of!(SchedSwitch, runq_ns), 60);
    }

    #[test]
    fn process_records_require_both_group_ids_on_the_wire() {
        let event = SchedSwitch::new(1, 2, 3, 4, 1, b"worker", b"next").with_runq(123);
        let mut bytes = wire_bytes(&event).to_vec();
        assert!(SchedSwitch::from_process_bytes(&bytes).is_none());
        bytes.extend(51u32.to_ne_bytes());
        assert!(SchedSwitch::from_process_bytes(&bytes).is_none());
        bytes.extend(65u32.to_ne_bytes());
        assert_eq!(
            SchedSwitch::from_process_bytes(&bytes),
            Some(event.with_tgids(51, 65))
        );
        assert!(SchedSwitch::from_bytes(&bytes).is_none());
    }

    #[test]
    fn cgroup_records_carry_both_ids_after_the_thread_groups() {
        let event = SchedSwitch::new(1, 2, 3, 4, 1, b"worker", b"next").with_tgids(51, 65);
        let mut bytes = wire_bytes(&event).to_vec();
        bytes.extend(51u32.to_ne_bytes());
        bytes.extend(65u32.to_ne_bytes());
        bytes.extend(0x1234u64.to_ne_bytes());
        // Half a cgroup pair is no record at all.
        assert!(SchedSwitch::from_process_bytes(&bytes).is_none());
        bytes.extend(0x5678u64.to_ne_bytes());
        assert_eq!(
            SchedSwitch::from_process_bytes(&bytes),
            Some(event.with_cgroups(0x1234, 0x5678))
        );
        assert_eq!(offset_of!(SchedSwitch, prev_cgroup), 72);
        assert_eq!(offset_of!(SchedSwitch, next_cgroup), 80);
    }

    #[test]
    fn stack_records_decode_the_switch_and_its_frames() {
        let event = SchedSwitch::new(1, 2, 3, 4, 1, b"worker", b"next")
            .with_tgids(5, 6)
            .with_cgroups(7, 8);
        let mut bytes = wire_bytes(&event).to_vec();
        bytes.extend(5u32.to_ne_bytes());
        bytes.extend(6u32.to_ne_bytes());
        bytes.extend(7u64.to_ne_bytes());
        bytes.extend(8u64.to_ne_bytes());
        assert_eq!(SchedSwitch::kernel_stack(&bytes), None);
        bytes.extend(24u32.to_ne_bytes()); // three frames
        bytes.extend(0u32.to_ne_bytes());
        for frame in 1..=STACK_DEPTH as u64 {
            bytes.extend((0xffff_0000 + frame).to_ne_bytes());
        }
        assert_eq!(SchedSwitch::from_process_bytes(&bytes), Some(event));
        assert_eq!(
            SchedSwitch::kernel_stack(&bytes).unwrap().as_slice(),
            [0xffff_0001, 0xffff_0002, 0xffff_0003]
        );
        // A length past the buffer is clamped.
        bytes[88..92].copy_from_slice(&9999u32.to_ne_bytes());
        assert_eq!(SchedSwitch::kernel_stack(&bytes).unwrap().len, STACK_DEPTH);
    }

    #[test]
    fn from_bytes_round_trips_a_wire_record() {
        let ev = SchedSwitch::new(
            1_234_567_890_123,
            3,
            42,
            7,
            TASK_RUNNING,
            b"kworker/0:1",
            b"systemd-journal",
        )
        .with_runq(12_345);
        let decoded = SchedSwitch::from_bytes(&wire_bytes(&ev)).expect("record must decode");
        assert_eq!(decoded, ev);
        assert_eq!(decoded.runq_wait_ns(), Some(12_345));
        assert_eq!(decoded.prev_comm_str(), "kworker/0:1");
        assert_eq!(decoded.next_comm_str(), "systemd-journal");
    }

    #[test]
    fn from_bytes_tolerates_arbitrary_comm_bytes() {
        // A task can rename itself to non-UTF-8 bytes; decoding must still
        // produce the record, with comm decoding degrading separately.
        let mut ev = SchedSwitch::new(9, 0, 1, 2, -1, b"a", b"b");
        ev.prev_comm = [0xff; COMM_LEN];
        ev.prev_state = -5;
        let decoded = SchedSwitch::from_bytes(&wire_bytes(&ev)).expect("record must decode");
        assert_eq!(decoded, ev);
        assert_eq!(decoded.prev_comm_str(), "<non-utf8>");
    }

    #[test]
    fn runq_wait_is_none_when_unknown_or_idle() {
        let unknown = SchedSwitch::new(0, 0, 1, 2, 0, b"a", b"b");
        assert_eq!(unknown.runq_wait_ns(), None);
        // The idle task never waits for a CPU, whatever the field says.
        let idle = SchedSwitch::new(0, 0, 1, IDLE_PID, 0, b"a", b"swapper/0").with_runq(500);
        assert_eq!(idle.runq_wait_ns(), None);
        let saturated = SchedSwitch::new(0, 0, 1, 2, 0, b"a", b"b").with_runq(RUNQ_SATURATED);
        assert_eq!(saturated.runq_wait_ns(), Some(u64::from(u32::MAX)));
    }

    #[test]
    fn from_bytes_rejects_wrong_lengths() {
        let ev = SchedSwitch::new(1, 0, 1, 2, 0, b"a", b"b");
        let bytes = wire_bytes(&ev);
        // Too short, too long, and empty: none can be a whole record, and
        // guessing would corrupt every field after the first gap.
        assert_eq!(SchedSwitch::from_bytes(&bytes[..63]), None);
        assert_eq!(SchedSwitch::from_bytes(&bytes[..0]), None);
        let mut long = bytes.to_vec();
        long.push(0);
        assert_eq!(SchedSwitch::from_bytes(&long), None);
    }

    #[test]
    fn from_bytes_requires_no_alignment() {
        // Ring buffer items are aligned in practice, but a parser that only
        // works on aligned input invites unsafe or copy bugs elsewhere; this
        // one copies field by field, so any offset works.
        let ev = SchedSwitch::new(77, 2, 5, 6, 1, b"prev", b"next");
        let mut buf = [0u8; 65];
        buf[1..65].copy_from_slice(&wire_bytes(&ev));
        assert_eq!(SchedSwitch::from_bytes(&buf[1..]), Some(ev));
    }
}
