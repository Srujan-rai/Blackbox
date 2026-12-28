//! The on-disk dump format.
//!
//! A dump is the product of the whole tool, so the schema is deliberate: it is
//! native JSON rather than Perfetto's Chrome JSON, because it has to carry the
//! trigger reason, host metadata and self-overhead counters, and because a
//! native format can absorb the v0.3 event types without breaking anyone.
//! `blackbox report --perfetto` converts it on demand.
//!
//! Timestamps in `events` are raw monotonic nanoseconds (`CLOCK_MONOTONIC`),
//! exactly as the kernel reported them, because that is the clock the scheduler
//! tracepoints use and interpolating it is lossy. `clock_offset_ns` anchors them
//! to wall time so a reader can render a real date without trusting the
//! individual events.

use serde::{Deserialize, Serialize};

/// Bumped whenever the meaning of an existing field changes.
///
/// The event record is also a BPF wire struct, so changing its layout requires
/// bumping this as well as rebuilding the BPF object. Version 2 added the
/// `lifecycle` array (fork/exec/exit). Version 3 added per-event `runq_ns`
/// (run-queue latency measured in BPF) and the top-level `runq_measured`.
/// Older dumps still load; they simply have no run-queue measurements.
pub const SCHEMA_VERSION: u32 = 3;

/// cgroup attribution adds optional fields (`cgroups_recorded`, `cgroups` and
/// per-event `prev_cgroup`/`next_cgroup`) without a version bump: it changes
/// no existing field's meaning, and a reader that ignores them still gets
/// correct totals, just without the per-cgroup view.
///
/// Only process-scoped dumps require this version. Older readers would
/// mistakenly count the unselected side of a switch as a complete stream.
pub const PROCESS_SCHEMA_VERSION: u32 = 4;

/// Only cgroup-scoped dumps (`[bpf].filter_cgroups`) require this version.
/// The side of a switch outside the selected cgroups carries cgroup ID 0,
/// and an older reader would count its partial history as complete.
pub const CGROUP_SCHEMA_VERSION: u32 = 5;

/// The newest schema this build reads.
pub const MAX_SCHEMA_VERSION: u32 = CGROUP_SCHEMA_VERSION;

/// The oldest schema this build can still read.
pub const MIN_SCHEMA_VERSION: u32 = 1;

use crate::event::SchedSwitch;
use crate::lifecycle::LifecycleEvent;

/// A serialisable event, with comms as JSON strings rather than byte arrays.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DumpEvent {
    pub ts_ns: u64,
    pub cpu: u32,
    pub prev_pid: u32,
    pub prev_comm: String,
    /// Raw kernel state of the outgoing task. 0 (yielded) or the
    /// `TASK_REPORT_MAX` bit (preempted) mean it was still runnable; see
    /// [`crate::event::is_runnable_state`].
    pub prev_state: i64,
    pub next_pid: u32,
    pub next_comm: String,
    /// Nanoseconds the incoming task waited on a run queue before this
    /// switch; see [`SchedSwitch::runq_ns`]. Omitted when 0 (unmeasured), and
    /// absent in dumps before schema 3.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub runq_ns: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub prev_tgid: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub next_tgid: u32,
    /// cgroup v2 IDs of each side at switch time; see [`Dump::cgroups`].
    /// Omitted when 0 (not recorded).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub prev_cgroup: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub next_cgroup: u64,
    /// The outgoing task's kernel stack when it blocked; an ID in
    /// [`Dump::stacks`]. Omitted when 0 (none captured).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub prev_stack: u32,
}

/// A kernel stack of a blocked task, innermost frame first, as
/// `function+0xoffset`. `?` marks a frame with no symbol.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelStack {
    pub id: u32,
    pub frames: Vec<String>,
}

pub(crate) fn is_zero(v: &u32) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// A cgroup v2 ID and where it sat in the hierarchy when the dump was
/// written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupName {
    /// The kernfs ID the kernel reports (the directory's inode number under
    /// the cgroup2 mount). IDs are never reused while the system is up.
    pub id: u64,
    /// Path from the cgroup2 root, such as `/system.slice/nginx.service`.
    /// `None` when the cgroup was removed before the dump could resolve it.
    pub path: Option<String>,
}

impl From<&SchedSwitch> for DumpEvent {
    fn from(ev: &SchedSwitch) -> Self {
        Self {
            ts_ns: ev.ts_ns,
            cpu: ev.cpu,
            prev_pid: ev.prev_pid,
            prev_comm: ev.prev_comm_str().to_owned(),
            prev_state: ev.prev_state,
            next_pid: ev.next_pid,
            next_comm: ev.next_comm_str().to_owned(),
            runq_ns: ev.runq_ns,
            prev_tgid: ev.prev_tgid,
            next_tgid: ev.next_tgid,
            prev_cgroup: ev.prev_cgroup,
            next_cgroup: ev.next_cgroup,
            prev_stack: ev.prev_stack,
        }
    }
}

/// Why this dump was written.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TriggerInfo {
    /// Machine-readable kind, e.g. `psi_memory` or `manual`.
    pub reason: String,
    /// Human-readable elaboration, shown verbatim in reports.
    pub detail: String,
}

/// The span of scheduler history the dump covers.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct WindowInfo {
    /// Monotonic nanoseconds (CLOCK_MONOTONIC) of the oldest and newest
    /// retained events. These are what the kernel actually reported, so they
    /// are authoritative for computing durations.
    pub start_monotonic_ns: u64,
    pub end_monotonic_ns: u64,
    /// The same instants in wall-clock nanoseconds since the epoch, so a dump
    /// can be dated without re-deriving the offset.
    pub start_unix_ns: u64,
    pub end_unix_ns: u64,
    /// Width of the retained window, which may be shorter than the configured
    /// maximum if the daemon started recently.
    pub span_ns: u64,
    /// True when `max_events` pushed out records from inside the
    /// `max_seconds` window, so the window is shorter than the time cap
    /// alone would have kept. Records older than `max_seconds` leave as the
    /// window slides; that is not truncation. In a dump rebuilt by
    /// `blackbox recover`, true when the journal missed records.
    pub truncated: bool,
}

/// The daemon's own cost, recorded so a dump is self-describing about the
/// trustworthiness of its contents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OverheadInfo {
    /// Events currently retained in the history window.
    pub events_recorded: u64,
    /// Events dropped from the front because our own window was full.
    pub events_evicted: u64,
    /// Switches lost to kernel ring overflow or failed process metadata
    /// reads. The trace has holes and per-task totals may undercount.
    pub events_dropped_kernel: u64,
    /// Lifecycle events (fork/exec/exit) currently retained. Added in schema 2.
    #[serde(default)]
    pub lifecycle_recorded: u64,
    /// Lifecycle events dropped from the front because their window was full.
    #[serde(default)]
    pub lifecycle_evicted: u64,
    /// Lifecycle events the kernel ring buffer could not queue. Absent in
    /// dumps from daemons that predate kernel-side drop counting.
    #[serde(default)]
    pub lifecycle_dropped_kernel: u64,
    /// Block I/O completions retained, evicted from their window, and lost
    /// to a full kernel ring (`[bpf].block_io`). Absent when zero.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub block_io_recorded: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub block_io_evicted: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub block_io_dropped_kernel: u64,
}

impl OverheadInfo {
    /// True when the trace may be missing events.
    pub fn lossy(&self) -> bool {
        self.events_dropped_kernel > 0
            || self.lifecycle_dropped_kernel > 0
            || self.block_io_dropped_kernel > 0
    }
}

/// A block device number and its name when the dump was written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockDevice {
    /// `major << 20 | minor`, as the block tracepoints report it.
    pub dev: u32,
    /// Kernel name such as `nvme0n1` or `sda2`; `None` if it went away.
    pub name: Option<String>,
}

/// Fork times of each thread ID the lifecycle stream saw created. Linux
/// hands out pids cyclically, so a fork-heavy host can reuse one within a
/// window; without lifecycle events (or after they were lost) every pid has
/// one owner.
pub(crate) struct Lifetimes {
    forks: std::collections::HashMap<u32, Vec<u64>>,
}

impl Lifetimes {
    /// 0 for the owner already present when the window began, then one
    /// more for each recorded fork that created `pid` at or before `ts_ns`.
    /// The fork tracepoint fires before the child first runs, and the old
    /// owner was running before it, so a slice's start, a switch-in or a
    /// gap's end all place correctly.
    pub(crate) fn at(&self, pid: u32, ts_ns: u64) -> usize {
        self.forks
            .get(&pid)
            .map_or(0, |times| times.partition_point(|&t| t <= ts_ns))
    }
}

/// One complete dump.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Dump {
    pub schema_version: u32,
    /// Wall-clock nanoseconds at the moment the dump was written.
    pub generated_unix_ns: u64,
    /// `CLOCK_REALTIME - CLOCK_MONOTONIC` at dump time. Add to a monotonic
    /// event timestamp to get wall-clock nanoseconds.
    pub clock_offset_ns: i64,
    pub trigger: TriggerInfo,
    pub window: WindowInfo,
    pub host: HostSnapshot,
    pub overhead: OverheadInfo,
    pub events: Vec<DumpEvent>,
    /// Process lifecycle events (fork/exec/exit) in the same window.
    ///
    /// Added in schema version 2; absent in v1 dumps, where it defaults to
    /// empty so old traces still load.
    #[serde(default)]
    pub lifecycle: Vec<LifecycleEvent>,
    /// True when the recording object measured run-queue latency (wakeup to
    /// switch-in) for this window. False for dumps before schema 3 and for
    /// objects without the wakeup tracepoints: then scheduler delay is only
    /// known for preempted tasks, and a woken task's wait reads as blocked.
    #[serde(default)]
    pub runq_measured: bool,
    /// Only listed tasks have a complete switch stream in filtered traces.
    /// Older dumps have no scope metadata.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filter_pids: Vec<u32>,
    /// Process-scoped recordings carry the TGID of each side at switch time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filter_tgids: Vec<u32>,
    /// True when each switch carries the cgroup of both tasks
    /// (`[bpf].cgroups`). Absent in older dumps and when it was off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cgroups_recorded: bool,
    /// Every cgroup ID the events mention, with its path. Sorted by ID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cgroups: Vec<CgroupName>,
    /// Cgroup-scoped recordings (schema 5): the configured paths. A task
    /// in one of them or below has a nonzero cgroup ID on its side of each
    /// switch; the other side reads 0.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filter_cgroups: Vec<String>,
    /// True when interrupt time was sampled (`[bpf].irq`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub irq_recorded: bool,
    /// Interrupt time per CPU, one sample per interval, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub irq: Vec<crate::irq::IrqSample>,
    /// True when block I/O completions were recorded (`[bpf].block_io`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub block_io_recorded: bool,
    /// Completed block requests in the window, by completion time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block_io: Vec<crate::blockio::BlockIoEvent>,
    /// Every device `block_io` mentions, sorted by number.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block_devices: Vec<BlockDevice>,
    /// True when blocking switch-outs carry kernel stacks (`[bpf].stacks`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stacks_recorded: bool,
    /// Every stack the events reference, sorted by ID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stacks: Vec<KernelStack>,
}

/// A monotonic timestamp plus a clock offset, clamped to the `u64` range.
/// Both come from the file, so their sum must not be trusted to fit.
pub fn mono_to_unix(monotonic_ns: u64, clock_offset_ns: i64) -> u64 {
    (i128::from(monotonic_ns) + i128::from(clock_offset_ns)).clamp(0, i128::from(u64::MAX)) as u64
}

/// Add durations from a file without overflowing: a hostile dump can carry
/// timestamps whose sum does not fit, and a report must not panic on it.
pub(crate) fn add_ns(total: &mut u64, ns: u64) {
    *total = total.saturating_add(ns);
}

/// Sum durations, saturating; see [`add_ns`].
pub(crate) fn sum_ns(ns: impl IntoIterator<Item = u64>) -> u64 {
    ns.into_iter().fold(0, u64::saturating_add)
}

/// Host facts worth having next to every dump, since a trace without them is
/// hard to act on later.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HostSnapshot {
    pub hostname: String,
    pub kernel: String,
    pub boot_id: String,
    pub uptime_ns: u64,
}

impl Dump {
    /// Convert a monotonic event timestamp to wall-clock nanoseconds.
    pub fn unix_ns(&self, monotonic_ns: u64) -> u64 {
        mono_to_unix(monotonic_ns, self.clock_offset_ns)
    }

    /// Monotonic timestamps, chronological.
    pub fn monotonic_span(&self) -> u64 {
        self.events
            .windows(2)
            .map(|w| w[1].ts_ns.saturating_sub(w[0].ts_ns))
            .sum()
    }

    /// Verify the record and rebuild the on-CPU intervals.
    pub fn slices(&self) -> Vec<crate::oncpu::OnCpuSlice> {
        let events = self.events.iter().map(|e| {
            SchedSwitch::new(
                e.ts_ns,
                e.cpu,
                e.prev_pid,
                e.next_pid,
                e.prev_state,
                e.prev_comm.as_bytes(),
                e.next_comm.as_bytes(),
            )
            .with_runq(e.runq_ns)
            .with_tgids(e.prev_tgid, e.next_tgid)
            .with_cgroups(e.prev_cgroup, e.next_cgroup)
        });
        crate::oncpu::reconstruct_switches(
            events,
            self.window.end_monotonic_ns,
            &self.filter_pids,
            &self.filter_tgids,
            !self.filter_cgroups.is_empty(),
        )
    }

    /// True when this side of a switch belongs to a task whose whole switch
    /// history was recorded.
    pub(crate) fn tracks(&self, pid: u32, tgid: u32, cgroup: u64) -> bool {
        pid != crate::IDLE_PID
            && (self.filter_pids.is_empty() || self.filter_pids.contains(&pid))
            && (self.filter_tgids.is_empty() || self.filter_tgids.contains(&tgid))
            && (self.filter_cgroups.is_empty() || cgroup != 0)
    }

    /// True when the recording kept only part of the machine.
    pub fn scoped(&self) -> bool {
        !self.filter_pids.is_empty()
            || !self.filter_tgids.is_empty()
            || !self.filter_cgroups.is_empty()
    }

    /// Pair switch-outs and switch-ins by task, independently of CPU slices.
    /// The last switch-in often ends the window and has no positive-duration
    /// CPU slice. Its wait (including one that fired a trigger) is still real.
    /// Off-CPU gaps, each with the switch-out that started it, if seen.
    pub(crate) fn gaps_with_state(
        &self,
    ) -> impl Iterator<Item = (crate::oncpu::TaskGap<&str>, Option<&DumpEvent>)> {
        let mut off_cpu = std::collections::HashMap::new();
        let mut lifecycle = self.lifecycle.iter().peekable();
        self.events.iter().flat_map(move |ev| {
            // A fork starts a new lifetime even when the child reuses a pid
            // whose previous owner left the CPU within this window.
            while let Some(life) = lifecycle.next_if(|life| life.ts_ns <= ev.ts_ns) {
                if life.kind == crate::LifecycleKind::Fork {
                    off_cpu.remove(&life.peer_pid);
                }
            }
            if self.tracks(ev.prev_pid, ev.prev_tgid, ev.prev_cgroup) {
                off_cpu.insert(ev.prev_pid, ev);
            }
            let previous = off_cpu
                .remove(&ev.next_pid)
                .filter(|e| e.prev_tgid == ev.next_tgid);
            let wait = if self.tracks(ev.next_pid, ev.next_tgid, ev.next_cgroup) {
                u64::from(ev.runq_ns)
            } else {
                0
            };
            crate::oncpu::split_gap(
                ev.next_pid,
                ev.next_tgid,
                &ev.next_comm,
                previous.map(|e| (e.ts_ns, crate::is_runnable_state(e.prev_state))),
                ev.ts_ns,
                wait,
            )
            .map(move |gap| (gap, previous))
        })
    }

    /// Which owner of each thread ID held it at a given time, so per-task
    /// totals do not merge two tasks that held the same pid in one window.
    pub(crate) fn lifetimes(&self) -> Lifetimes {
        let mut forks: std::collections::HashMap<u32, Vec<u64>> = Default::default();
        for life in &self.lifecycle {
            if life.kind == crate::LifecycleKind::Fork {
                forks.entry(life.peer_pid).or_default().push(life.ts_ns);
            }
        }
        for times in forks.values_mut() {
            times.sort_unstable();
        }
        Lifetimes { forks }
    }

    /// Off-CPU gaps implied by the event stream, longest first.
    pub fn gaps(&self) -> Vec<crate::oncpu::TaskGap> {
        let mut gaps: Vec<_> = self
            .gaps_with_state()
            .map(|(gap, _)| gap.into_owned())
            .collect();
        crate::oncpu::sort_gaps(&mut gaps);
        gaps
    }

    /// Reject anything that cannot be interpreted.
    ///
    /// Called on load so a corrupt or foreign file fails with a clear message
    /// instead of producing a plausible-looking but wrong report.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version > MAX_SCHEMA_VERSION || self.schema_version < MIN_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {} (this build understands {}..={MAX_SCHEMA_VERSION})",
                self.schema_version, MIN_SCHEMA_VERSION
            ));
        }
        if self.schema_version == PROCESS_SCHEMA_VERSION {
            if self.filter_tgids.is_empty()
                || self.filter_tgids.len() > crate::config::MAX_FILTER_PIDS
                || self.filter_tgids.contains(&0)
                || !self.filter_pids.is_empty()
            {
                return Err("invalid process filter in schema 4".into());
            }
            if self
                .lifecycle
                .iter()
                .any(|e| !self.filter_tgids.contains(&e.tgid))
            {
                return Err("lifecycle event outside selected thread groups".into());
            }
            if self.events.iter().any(|e| {
                (e.prev_pid == 0) != (e.prev_tgid == 0)
                    || (e.next_pid == 0) != (e.next_tgid == 0)
                    || (e.runq_ns != 0 && !self.tracks(e.next_pid, e.next_tgid, 0))
                    || (!self.tracks(e.prev_pid, e.prev_tgid, 0)
                        && !self.tracks(e.next_pid, e.next_tgid, 0))
            }) {
                return Err("missing or inconsistent thread group in process-scoped switch".into());
            }
        } else if !self.filter_tgids.is_empty()
            || self.lifecycle.iter().any(|e| e.tgid != 0)
            || self
                .events
                .iter()
                .any(|e| e.prev_tgid != 0 || e.next_tgid != 0)
        {
            return Err("process scope requires schema 4".into());
        }
        if self.schema_version == CGROUP_SCHEMA_VERSION {
            if self.filter_cgroups.is_empty()
                || self.filter_cgroups.len() > crate::config::MAX_FILTER_PIDS
                || !self.cgroups_recorded
                || !self.filter_pids.is_empty()
            {
                return Err("invalid cgroup filter in schema 5".into());
            }
            if self.events.iter().any(|e| {
                (e.runq_ns != 0 && !self.tracks(e.next_pid, e.next_tgid, e.next_cgroup))
                    || (!self.tracks(e.prev_pid, e.prev_tgid, e.prev_cgroup)
                        && !self.tracks(e.next_pid, e.next_tgid, e.next_cgroup))
            }) {
                return Err("switch outside the selected cgroups".into());
            }
        } else if !self.filter_cgroups.is_empty() {
            return Err("cgroup scope requires schema 5".into());
        }
        if !self.irq_recorded && !self.irq.is_empty() {
            return Err("irq samples present but irq_recorded is not set".into());
        }
        if self.irq.iter().any(|s| s.interval_ns == 0) {
            return Err("irq sample with a zero interval".into());
        }
        if !self.block_io_recorded && (!self.block_io.is_empty() || !self.block_devices.is_empty())
        {
            return Err("block I/O present but block_io_recorded is not set".into());
        }
        if self.block_devices.windows(2).any(|w| w[1].dev <= w[0].dev) {
            return Err("block_devices must be sorted with distinct numbers".into());
        }
        if self.stacks_recorded {
            if self.stacks.iter().any(|s| s.id == 0)
                || self.stacks.windows(2).any(|w| w[1].id <= w[0].id)
            {
                return Err("stacks must have distinct nonzero IDs, sorted".into());
            }
            if self.events.iter().any(|e| {
                e.prev_stack != 0
                    && self
                        .stacks
                        .binary_search_by_key(&e.prev_stack, |s| s.id)
                        .is_err()
            }) {
                return Err("event references a stack the dump does not carry".into());
            }
        } else if !self.stacks.is_empty() || self.events.iter().any(|e| e.prev_stack != 0) {
            return Err("stacks present but stacks_recorded is not set".into());
        }
        if self.cgroups_recorded {
            if self.cgroups.iter().any(|c| c.id == 0)
                || self.cgroups.windows(2).any(|w| w[1].id <= w[0].id)
            {
                return Err("cgroup names must have distinct nonzero IDs, sorted".into());
            }
        } else if !self.cgroups.is_empty()
            || self
                .events
                .iter()
                .any(|e| e.prev_cgroup != 0 || e.next_cgroup != 0)
        {
            return Err("cgroup IDs present but cgroups_recorded is not set".into());
        }
        if self.filter_pids.len() > crate::config::MAX_FILTER_PIDS || self.filter_pids.contains(&0)
        {
            return Err(format!(
                "filter_pids must contain at most {} nonzero thread IDs",
                crate::config::MAX_FILTER_PIDS
            ));
        }
        if self.events.windows(2).any(|w| w[1].ts_ns < w[0].ts_ns) {
            return Err("events are not in chronological order".into());
        }
        if self.lifecycle.windows(2).any(|w| w[1].ts_ns < w[0].ts_ns) {
            return Err("lifecycle events are not in chronological order".into());
        }
        Ok(())
    }

    /// Construct a dump, deriving the wall-clock fields from monotonic
    /// endpoints and an offset read at the same instant.
    /// Nine fields, one call: this constructor exists so the derived wall-clock and
    /// window fields cannot be built inconsistently at each call site.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        trigger: TriggerInfo,
        window_start_mono: u64,
        window_end_mono: u64,
        events: Vec<DumpEvent>,
        lifecycle: Vec<LifecycleEvent>,
        overhead: OverheadInfo,
        host: HostSnapshot,
        generated_unix_ns: u64,
        clock_offset_ns: i64,
        truncated: bool,
    ) -> Self {
        let start_unix_ns = mono_to_unix(window_start_mono, clock_offset_ns);
        let end_unix_ns = mono_to_unix(window_end_mono, clock_offset_ns);
        Self {
            schema_version: SCHEMA_VERSION,
            generated_unix_ns,
            clock_offset_ns,
            trigger,
            window: WindowInfo {
                start_monotonic_ns: window_start_mono,
                end_monotonic_ns: window_end_mono,
                start_unix_ns,
                end_unix_ns,
                span_ns: window_end_mono.saturating_sub(window_start_mono),
                truncated,
            },
            host,
            overhead,
            events,
            lifecycle,
            runq_measured: false,
            filter_pids: Vec::new(),
            filter_tgids: Vec::new(),
            cgroups_recorded: false,
            cgroups: Vec::new(),
            filter_cgroups: Vec::new(),
            stacks_recorded: false,
            stacks: Vec::new(),
            irq_recorded: false,
            irq: Vec::new(),
            block_io_recorded: false,
            block_io: Vec::new(),
            block_devices: Vec::new(),
        }
    }

    /// The path of cgroup `id`, if the dump resolved it.
    pub fn cgroup_path(&self, id: u64) -> Option<&str> {
        let i = self.cgroups.binary_search_by_key(&id, |c| c.id).ok()?;
        self.cgroups[i].path.as_deref()
    }

    /// The name of block device `dev`, or `major:minor` when unknown.
    pub fn block_device_name(&self, dev: u32) -> String {
        self.block_devices
            .binary_search_by_key(&dev, |d| d.dev)
            .ok()
            .and_then(|i| self.block_devices[i].name.clone())
            .unwrap_or_else(|| crate::blockio::dev_name(dev))
    }

    /// The frames of stack `id`, if the dump carries it.
    pub fn stack(&self, id: u32) -> Option<&[String]> {
        let i = self.stacks.binary_search_by_key(&id, |s| s.id).ok()?;
        Some(&self.stacks[i].frames)
    }

    /// Every distinct nonzero cgroup ID in the events, sorted.
    pub fn cgroup_ids(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self
            .events
            .iter()
            .flat_map(|e| [e.prev_cgroup, e.next_cgroup])
            .filter(|&id| id != 0)
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(ts_ns: u64, cpu: u32, prev: u32, next: u32, state: i64) -> DumpEvent {
        DumpEvent {
            ts_ns,
            cpu,
            prev_pid: prev,
            prev_comm: "prev".into(),
            prev_state: state,
            next_pid: next,
            next_comm: "next".into(),
            runq_ns: 0,
            prev_tgid: 0,
            next_tgid: 0,
            prev_cgroup: 0,
            next_cgroup: 0,
            prev_stack: 0,
        }
    }

    fn dump() -> Dump {
        Dump::new(
            TriggerInfo {
                reason: "manual".into(),
                detail: "requested".into(),
            },
            // Window deliberately extends past the last event, as it does in practice, so
            // the task still running at the end gets a non-zero slice.
            0,
            21_000_000_000,
            vec![
                ev(0, 0, 999, 1, 1),
                ev(10_000_000_000, 0, 1, 2, 0),
                ev(20_000_000_000, 0, 2, 1, 0),
            ],
            Vec::new(),
            OverheadInfo {
                events_recorded: 3,
                events_evicted: 0,
                events_dropped_kernel: 0,
                lifecycle_recorded: 0,
                lifecycle_evicted: 0,
                lifecycle_dropped_kernel: 0,
                ..Default::default()
            },
            HostSnapshot::default(),
            1_700_000_000_000_000_000,
            1_700_000_000_000_000_000,
            false,
        )
    }

    #[test]
    fn monotonic_timestamps_convert_to_wall_clock() {
        let d = dump();
        assert_eq!(d.unix_ns(0), 1_700_000_000_000_000_000);
        assert_eq!(d.unix_ns(10_000_000_000), 1_700_000_010_000_000_000u64);
    }

    /// Found by fuzzing: a file's timestamp plus its clock offset overflowed.
    #[test]
    fn wall_clock_conversion_clamps_hostile_values() {
        let mut d = dump();
        d.clock_offset_ns = i64::MAX;
        assert_eq!(d.unix_ns(u64::MAX), u64::MAX);
        assert_eq!(d.unix_ns(i64::MAX as u64 + 1), u64::MAX);
        d.clock_offset_ns = i64::MIN;
        assert_eq!(d.unix_ns(0), 0);
        assert_eq!(d.unix_ns(u64::MAX), u64::MAX - (1 << 63));
        let w = Dump::new(
            d.trigger.clone(),
            u64::MAX,
            u64::MAX,
            Vec::new(),
            Vec::new(),
            OverheadInfo::default(),
            HostSnapshot::default(),
            0,
            i64::MAX,
            false,
        );
        assert_eq!(w.window.end_unix_ns, u64::MAX);
    }

    #[test]
    fn derived_window_fields_are_consistent() {
        let d = dump();
        assert_eq!(d.window.span_ns, 21_000_000_000);
        assert_eq!(d.window.start_monotonic_ns, 0);
        assert_eq!(d.window.end_monotonic_ns, 21_000_000_000);
        assert_eq!(
            d.window.end_unix_ns - d.window.start_unix_ns,
            d.window.span_ns
        );
    }

    #[test]
    fn slices_reconstruct_from_the_serialised_events() {
        let s = dump().slices();
        assert_eq!(s.len(), 3);
        assert_eq!(s[0].pid, 1);
        assert_eq!(s[0].duration_ns(), 10_000_000_000);
    }

    #[test]
    fn a_gap_can_span_both_edges_of_the_switch_history() {
        let mut d = dump();
        d.events = vec![ev(1_000, 0, 7, 0, 1), ev(6_000, 1, 0, 7, 0)];
        d.events[1].runq_ns = 1_500;
        d.runq_measured = true;
        d.window.end_monotonic_ns = 6_000;
        let gaps = d.gaps();
        assert_eq!(gaps.len(), 2);
        assert_eq!(
            (gaps[0].pid, gaps[0].runnable, gaps[0].duration_ns()),
            (7, false, 3_500)
        );
        assert_eq!(
            (gaps[1].pid, gaps[1].runnable, gaps[1].duration_ns()),
            (7, true, 1_500)
        );
        assert!(d.slices().iter().all(|s| s.pid != 7));
    }

    #[test]
    fn process_scope_retains_workers_and_excludes_neighbours_from_both_views() {
        let mut d = dump();
        d.schema_version = PROCESS_SCHEMA_VERSION;
        d.filter_tgids = vec![55];
        d.runq_measured = true;
        for event in &mut d.events {
            event.prev_tgid = if event.prev_pid == 1 { 55 } else { 77 };
            event.next_tgid = if event.next_pid == 1 { 55 } else { 77 };
            event.runq_ns = if event.next_pid == 1 { 4000 } else { 0 };
        }
        let d: Dump = serde_json::from_slice(&serde_json::to_vec(&d).unwrap()).unwrap();
        d.validate().unwrap();
        let slices = d.slices();
        assert_eq!(slices.len(), 2);
        assert!(slices.iter().all(|s| s.tgid == 55 && s.pid == 1));
        let report = crate::report::render_report(&d);
        assert!(report.contains("CPU by process"));
        assert!(report.contains("2 switch-ins measured"));
        assert!(!report.contains("tgid 77"));
        let trace: serde_json::Value =
            serde_json::from_str(&crate::perfetto::to_chrome_json(&d).unwrap()).unwrap();
        let sched: Vec<_> = trace["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["cat"] == "sched")
            .collect();
        assert!(sched.iter().any(|e| e["name"] == "runnable"));
        assert!(sched.iter().all(|e| e["pid"] == 55 && e["tid"] == 1));
    }

    #[test]
    fn reused_thread_id_cannot_bridge_unrelated_processes() {
        let mut d = dump();
        d.schema_version = PROCESS_SCHEMA_VERSION;
        d.filter_tgids = vec![11, 22];
        for (event, (prev, next)) in d.events.iter_mut().zip([(77, 11), (11, 77), (77, 22)]) {
            event.prev_tgid = prev;
            event.next_tgid = next;
        }
        d.validate().unwrap();
        assert!(d.gaps().is_empty());
        assert!(crate::oncpu::gaps(&d.slices()).is_empty());
        let groups: Vec<_> = d.slices().iter().map(|s| s.tgid).collect();
        assert_eq!(groups, [11, 22]);
    }

    #[test]
    fn process_dumps_reject_missing_scope_or_mismatched_ownership() {
        let mut d = dump();
        d.filter_tgids = vec![11];
        assert!(d.validate().is_err());
        d.schema_version = PROCESS_SCHEMA_VERSION;
        assert!(d.validate().is_err());
        for e in &mut d.events {
            e.prev_tgid = 22;
            e.next_tgid = 22;
        }
        assert!(d.validate().is_err());
        d.filter_tgids = vec![22];
        d.validate().unwrap();
        d.events[0].next_tgid = 33;
        d.validate().unwrap();
        d.events[0].runq_ns = 100;
        assert!(d.validate().is_err());
        d.events[0].runq_ns = 0;
        d.filter_pids = vec![1];
        assert!(d.validate().is_err());
    }

    #[test]
    fn legacy_dumps_cannot_claim_lifecycle_group_ownership() {
        let mut d = dump();
        d.lifecycle.push(LifecycleEvent {
            tgid: 22,
            ts_ns: 0,
            kind: crate::LifecycleKind::Exec,
            pid: 22,
            peer_pid: 22,
            value: 0,
            comm: "worker".into(),
            name: "worker".into(),
            argv: crate::lifecycle::Argv::default(),
            argv_truncated: false,
        });
        assert!(d.validate().is_err());
        d.lifecycle[0].tgid = 0;
        d.validate().unwrap();
    }

    #[test]
    fn filtered_dumps_exclude_even_a_repeated_neighbour() {
        let mut d = dump();
        d.filter_pids = vec![1];
        let back: Dump = serde_json::from_str(&serde_json::to_string(&d).unwrap()).unwrap();
        assert_eq!(back.filter_pids, [1]);
        assert_eq!(back.slices().len(), 2);
        assert!(back.slices().iter().all(|s| s.pid == 1));
        assert_eq!(back.gaps().len(), 1);
        assert_eq!(back.gaps()[0].pid, 1);
    }

    #[test]
    fn a_recycled_pid_does_not_inherit_a_wait_from_before_its_fork() {
        let mut d = dump();
        d.lifecycle.push(LifecycleEvent {
            tgid: 0,
            ts_ns: 15_000_000_000,
            kind: crate::LifecycleKind::Fork,
            pid: 2,
            peer_pid: 1,
            value: 0,
            comm: "parent".into(),
            name: "child".into(),
            argv: crate::lifecycle::Argv::default(),
            argv_truncated: false,
        });
        assert!(d.gaps().is_empty());
    }

    #[test]
    fn comms_survive_the_round_trip_through_strings() {
        let s = dump().slices();
        assert!(s.iter().all(|x| x.comm == "next"));
    }

    #[test]
    fn validation_rejects_a_foreign_schema_version() {
        let mut d = dump();
        d.schema_version = 99;
        assert!(d
            .validate()
            .unwrap_err()
            .contains("unsupported schema_version"));
    }

    #[test]
    fn validation_rejects_an_impossible_filter() {
        let mut d = dump();
        d.filter_pids = vec![0];
        assert!(d.validate().is_err());
        d.filter_pids = vec![1; crate::config::MAX_FILTER_PIDS + 1];
        assert!(d.validate().is_err());
    }

    /// A dump exactly as the schema 1 writer produced it: no `lifecycle`, no
    /// lifecycle counters, no run-queue fields. Deliberately literal text
    /// rather than today's struct with fields removed, so a field added later
    /// without `#[serde(default)]` breaks this test instead of old traces.
    const V1_DUMP: &str = r#"{
      "schema_version": 1,
      "generated_unix_ns": 1700000021000000000,
      "clock_offset_ns": 1700000000000000000,
      "trigger": { "reason": "psi_memory", "detail": "avg10 crossed" },
      "window": {
        "start_monotonic_ns": 1000000000,
        "end_monotonic_ns": 5000000000,
        "start_unix_ns": 1700000001000000000,
        "end_unix_ns": 1700000005000000000,
        "span_ns": 4000000000,
        "truncated": false
      },
      "host": { "hostname": "box", "kernel": "6.8.0", "boot_id": "b", "uptime_ns": 5000000000 },
      "overhead": { "events_recorded": 4, "events_evicted": 0, "events_dropped_kernel": 7 },
      "events": [
        { "ts_ns": 1000000000, "cpu": 0, "prev_pid": 0, "prev_comm": "swapper/0",
          "prev_state": 0, "next_pid": 10, "next_comm": "postgres" },
        { "ts_ns": 2000000000, "cpu": 0, "prev_pid": 10, "prev_comm": "postgres",
          "prev_state": 256, "next_pid": 11, "next_comm": "backup" },
        { "ts_ns": 4000000000, "cpu": 0, "prev_pid": 11, "prev_comm": "backup",
          "prev_state": 1, "next_pid": 10, "next_comm": "postgres" },
        { "ts_ns": 5000000000, "cpu": 0, "prev_pid": 10, "prev_comm": "postgres",
          "prev_state": 1, "next_pid": 0, "next_comm": "swapper/0" }
      ]
    }"#;

    #[test]
    fn a_real_v1_dump_loads_and_analyses() {
        let d: Dump = serde_json::from_str(V1_DUMP).unwrap();
        assert_eq!(d.validate(), Ok(()));
        assert!(d.lifecycle.is_empty());
        assert!(!d.runq_measured);
        assert_eq!(d.overhead.events_dropped_kernel, 7);
        assert_eq!(d.overhead.lifecycle_dropped_kernel, 0);

        // Not just parseable: postgres was preempted for two seconds, and that
        // must still come out as scheduler delay.
        let gaps = d.gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!((gaps[0].pid, gaps[0].runnable), (10, true));
        assert_eq!(gaps[0].duration_ns(), 2_000_000_000);

        let report = crate::report::render_report(&d);
        assert!(report.contains("postgres"));
        assert!(crate::perfetto::to_chrome_json(&d).is_ok());
    }

    #[test]
    fn a_v2_dump_without_runq_fields_still_loads_as_unmeasured() {
        // Strip what schema 3 added, as a v2 writer would have produced it.
        let mut d = dump();
        d.events[0].runq_ns = 900;
        d.runq_measured = true;
        let mut value = serde_json::to_value(&d).unwrap();
        value["schema_version"] = 2.into();
        value.as_object_mut().unwrap().remove("runq_measured");
        for ev in value["events"].as_array_mut().unwrap() {
            ev.as_object_mut().unwrap().remove("runq_ns");
        }
        let back: Dump = serde_json::from_value(value).unwrap();
        assert_eq!(back.validate(), Ok(()));
        assert!(!back.runq_measured);
        assert!(back.events.iter().all(|e| e.runq_ns == 0));
        assert!(back.slices().iter().all(|s| s.runq_ns.is_none()));
    }

    #[test]
    fn unmeasured_waits_are_left_out_of_the_json() {
        let text = serde_json::to_string(&dump()).unwrap();
        assert!(!text.contains("runq_ns"), "zero waits cost no bytes");
    }

    #[test]
    fn lifecycle_events_appear_in_the_dump_and_stay_ordered() {
        use crate::lifecycle::{LifecycleEvent, LifecycleKind};
        let mut d = dump();
        d.lifecycle = vec![
            LifecycleEvent {
                tgid: 0,
                ts_ns: 5_000_000_000,
                kind: LifecycleKind::Exec,
                pid: 42,
                peer_pid: 41,
                value: 0,
                comm: "bash".into(),
                name: "/usr/bin/psql".into(),
                argv: crate::lifecycle::Argv::default(),
                argv_truncated: false,
            },
            LifecycleEvent {
                tgid: 0,
                ts_ns: 6_000_000_000,
                kind: LifecycleKind::Exit,
                pid: 42,
                peer_pid: 0,
                value: 0,
                comm: "psql".into(),
                name: String::new(),
                argv: crate::lifecycle::Argv::default(),
                argv_truncated: false,
            },
        ];
        assert_eq!(d.validate(), Ok(()));
        let text = serde_json::to_string_pretty(&d).unwrap();
        let back: Dump = serde_json::from_str(&text).unwrap();
        assert_eq!(back.lifecycle, d.lifecycle);

        d.lifecycle.swap(0, 1);
        assert!(d.validate().unwrap_err().contains("lifecycle"));
    }

    #[test]
    fn cgroup_ids_require_the_recorded_flag_and_sorted_names() {
        let mut d = dump();
        d.events[1].next_cgroup = 42;
        assert!(d.validate().unwrap_err().contains("cgroups_recorded"));
        d.cgroups_recorded = true;
        d.validate().unwrap();
        assert_eq!(d.cgroup_ids(), vec![42]);
        let name = |id| CgroupName {
            id,
            path: Some(format!("/c{id}")),
        };
        d.cgroups = vec![name(42), name(7)];
        assert!(d.validate().is_err());
        d.cgroups = vec![name(7), name(42)];
        d.validate().unwrap();
        assert_eq!(d.cgroup_path(42), Some("/c42"));
        assert_eq!(d.cgroup_path(8), None);
        d.cgroups_recorded = false;
        d.events[1].next_cgroup = 0;
        assert!(d.validate().is_err(), "names without the flag");
    }

    /// pid 1 runs in the selected cgroup 300; pid 2 is outside it, so the
    /// BPF program leaves its side of each switch at cgroup 0.
    fn cgroup_scoped() -> Dump {
        let mut d = dump();
        d.schema_version = CGROUP_SCHEMA_VERSION;
        d.filter_cgroups = vec!["/svc".into()];
        d.cgroups_recorded = true;
        d.runq_measured = true;
        for e in &mut d.events {
            e.prev_cgroup = if e.prev_pid == 1 { 300 } else { 0 };
            e.next_cgroup = if e.next_pid == 1 { 300 } else { 0 };
            e.runq_ns = if e.next_pid == 1 { 4000 } else { 0 };
        }
        d.cgroups = vec![CgroupName {
            id: 300,
            path: Some("/svc/worker".into()),
        }];
        d
    }

    #[test]
    fn cgroup_scope_counts_only_selected_tasks() {
        let d: Dump =
            serde_json::from_slice(&serde_json::to_vec(&cgroup_scoped()).unwrap()).unwrap();
        d.validate().unwrap();
        let slices = d.slices();
        assert!(!slices.is_empty() && slices.iter().all(|s| s.pid == 1 && s.cgroup == 300));
        assert!(d.gaps().iter().all(|g| g.pid == 1));
        let report = crate::report::render_report(&d);
        assert!(report.contains("cgroups /svc and below"), "{report}");
        assert!(report.contains("share of CPU time recorded for the selected tasks"));
        assert!(!report.contains("task2"), "{report}");
        let trace = crate::perfetto::to_chrome_json(&d).unwrap();
        assert!(trace.contains("/svc/worker") && !trace.contains("task2"));
    }

    #[test]
    fn cgroup_scope_rejects_unselected_switches_and_misfiled_versions() {
        let mut d = cgroup_scoped();
        d.events[1].prev_cgroup = 0;
        d.events[1].next_cgroup = 0;
        assert!(d
            .validate()
            .unwrap_err()
            .contains("outside the selected cgroups"));

        let mut d = cgroup_scoped();
        d.events[1].runq_ns = 5; // a wait for unselected pid 2
        assert!(d.validate().is_err());

        let mut d = cgroup_scoped();
        d.schema_version = SCHEMA_VERSION;
        assert!(d.validate().unwrap_err().contains("schema 5"));

        let mut d = cgroup_scoped();
        d.filter_cgroups.clear();
        assert!(d.validate().is_err());

        let mut d = cgroup_scoped();
        d.cgroups_recorded = false;
        assert!(d.validate().is_err());
        assert!(cgroup_scoped().validate().is_ok());
    }

    #[test]
    fn cgroup_fields_stay_out_of_dumps_that_do_not_record_them() {
        let json = serde_json::to_string(&dump()).unwrap();
        assert!(!json.contains("cgroup"), "{json}");
        let mut d = dump();
        d.cgroups_recorded = true;
        d.events[0].prev_cgroup = 9;
        let back: Dump = serde_json::from_str(&serde_json::to_string(&d).unwrap()).unwrap();
        assert_eq!(back, d);
    }

    #[test]
    fn validation_rejects_out_of_order_events() {
        let mut d = dump();
        d.events.swap(0, 2);
        assert!(d.validate().is_err());
    }

    #[test]
    fn validation_accepts_a_good_dump() {
        assert_eq!(dump().validate(), Ok(()));
    }

    #[test]
    fn round_trips_through_json() {
        let d = dump();
        let text = serde_json::to_string_pretty(&d).unwrap();
        let back: Dump = serde_json::from_str(&text).unwrap();
        assert_eq!(back, d);
        assert_eq!(back.validate(), Ok(()));
    }

    #[test]
    fn lossy_flag_reflects_only_kernel_side_drops() {
        let mut o = OverheadInfo {
            events_recorded: 10,
            events_evicted: 100,
            events_dropped_kernel: 0,
            ..Default::default()
        };
        assert!(!o.lossy(), "our own eviction does not make the trace lossy");
        o.events_dropped_kernel = 1;
        assert!(o.lossy());
    }
}
