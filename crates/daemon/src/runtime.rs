use blackbox_core::blockio::{BlockIoEvent, BlockIoRing};
use blackbox_core::config::{Config, DumpConfig};
use blackbox_core::dump::KernelStack;
use blackbox_core::dump::{Dump, DumpEvent, HostSnapshot, OverheadInfo, TriggerInfo};
use blackbox_core::event::SchedSwitch;
use blackbox_core::history::HistoryRing;
use blackbox_core::ipc::{HookStatus, JournalStatus, MetricsStatus};
use blackbox_core::irq::{IrqRing, IrqSample};
use blackbox_core::journal::{Counters, SegmentHeader};
use blackbox_core::latency::{LatencyFired, LatencyMonitor};
use blackbox_core::lifecycle::{LifecycleEvent, LifecycleRing};
use blackbox_core::metrics::{IrqTotals, Snapshot, StreamCounters, KNOWN_REASONS};
use blackbox_core::oom::{OomFired, OomMonitor};
use blackbox_core::psi::{PressureMonitor, PsiSnapshot, TriggerFired};
use blackbox_core::stacks::{StackTable, Symbols};
use blackbox_core::{collect as collect_host, uptime_ns};
use nix::time::{clock_gettime, ClockId};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Mode for dumps written into the configured dump directory.
///
/// Owner-only: a dump is a scheduling trace of every process on the machine,
/// and the control socket already refuses to hand one to an unprivileged
/// user, so the file it lands in must not undo that.
const DUMP_DIR_MODE: u32 = 0o600;

/// Mode for a dump written to an explicit `blackbox dump -o PATH`. The caller
/// (root or the daemon owner, see `handle_client`) chose where it goes and
/// usually wants to read it straight back with `blackbox report`.
const EXPLICIT_DUMP_MODE: u32 = 0o644;

/// Explicit dumps that carry exec arguments (`[bpf].cmdlines`) stay
/// owner-only: arguments can hold passwords and tokens.
const EXPLICIT_PRIVATE_DUMP_MODE: u32 = 0o600;

#[derive(Debug)]
pub struct Runtime {
    history: HistoryRing,
    lifecycle: LifecycleRing,
    monitor: PressureMonitor,
    oom: OomMonitor,
    latency: LatencyMonitor,
    config: Config,
    last_trigger_reason: Option<String>,
    last_trigger_time: Option<u64>, // unix ns
    kernel_drops: u64,
    lifecycle_kernel_drops: u64,
    start_time: SystemTime,
    host_snapshot: HostSnapshot,
    bpf_attached: bool,
    bpf_error: Option<String>,
    /// Privileges missing for an optional part of collection (see
    /// `blackbox_core::caps::warnings`); shown by `blackbox status`.
    privilege_warnings: Vec<String>,
    runq_measured: bool,
    missing_cgroups: Vec<String>,
    block_io: BlockIoRing,
    block_io_kernel_drops: u64,
    /// True once the block I/O programs attached.
    block_io_active: bool,
    irq: IrqRing,
    irq_active: bool,
    stacks: StackTable,
    /// Event time of the last stack-table compaction, so a table whose live
    /// stacks alone fill it is not rescanned on every new stack.
    stacks_compacted_ns: Option<u64>,
    /// Last report from the journal thread, when `[journal]` is enabled.
    journal: Option<JournalStatus>,
    /// The post-dump hook's counters, when `[hook]` is configured.
    hook: Option<HookStatus>,
    /// Dump attempts by trigger reason, for `[metrics]`.
    triggers: BTreeMap<String, u64>,
    dumps_written: u64,
    dumps_failed: u64,
    /// Interrupt time of every sample since start, for `[metrics]`.
    irq_totals: IrqTotals,
    /// Last report from the metrics thread, when `[metrics]` is enabled.
    metrics: Option<MetricsStatus>,
}

/// How far the journal thread has read each stream, as ring push counts.
#[derive(Debug, Default, Clone)]
pub struct JournalCursor {
    events: u64,
    lifecycle: u64,
    block_io: u64,
    irq: u64,
    /// Records that left a ring before the journal copied them, per stream.
    missed: Counters,
}

impl JournalCursor {
    pub fn missed_total(&self) -> u64 {
        self.missed.events_missed + self.missed.lifecycle_missed + self.missed.block_io_missed
    }
}

/// The records added since the journal's last read, copied under the lock.
/// Stacks are still raw addresses: naming them happens outside the lock.
#[derive(Debug, Default)]
pub struct JournalDelta {
    pub switches: Vec<SchedSwitch>,
    pub lifecycle: Vec<LifecycleEvent>,
    pub block_io: Vec<BlockIoEvent>,
    pub irq: Vec<IrqSample>,
    pub stacks: Vec<(u32, Box<[u64]>)>,
    pub counters: Counters,
    pub unix_ns: u64,
    pub mono_ns: u64,
    pub runq_measured: bool,
    pub block_io_recorded: bool,
    pub irq_recorded: bool,
}

/// Everything a dump needs, copied out of the runtime under its lock.
///
/// Building the JSON is the slow part of a dump (sorting, a `String` per comm,
/// serialising tens of megabytes), and while the runtime lock is held the
/// collector cannot drain the kernel ring buffer. A dump is taken exactly
/// when the machine is under pressure, so stalling the drain then is how the
/// kernel ends up dropping the events the dump exists to keep. Capturing is a
/// plain copy; [`Capture::into_dump`] does the rest with no lock held.
#[derive(Debug, Clone)]
pub struct Capture {
    trigger: TriggerInfo,
    filter_pids: Vec<u32>,
    filter_tgids: Vec<u32>,
    cgroups: bool,
    filter_cgroups: Vec<String>,
    max_duration_ns: u64,
    irq_recorded: bool,
    irq: Vec<IrqSample>,
    block_io_recorded: bool,
    block_io: Vec<BlockIoEvent>,
    block_io_evicted: u64,
    block_io_kernel_drops: u64,
    stacks_recorded: bool,
    /// Raw frames of every stack the captured events reference.
    stacks: Vec<(u32, Box<[u64]>)>,
    events: Vec<SchedSwitch>,
    lifecycle: Vec<LifecycleEvent>,
    events_evicted: u64,
    kernel_drops: u64,
    lifecycle_evicted: u64,
    lifecycle_kernel_drops: u64,
    /// Newest switch or lifecycle record `max_events` pushed out.
    capped_ns: Option<u64>,
    host: HostSnapshot,
    generated_unix_ns: u64,
    clock_offset_ns: i64,
    runq_measured: bool,
}

impl Capture {
    /// Sort, convert and assemble the dump. Lock-free by construction.
    pub fn into_dump(self) -> Dump {
        let mut events = self.events;
        // Arrival order across CPUs is only approximately chronological.
        events.sort_by_key(|e| e.ts_ns);
        let mut lifecycle = self.lifecycle;
        lifecycle.sort_by_key(|e| e.ts_ns);

        // Both streams share one horizon. A quiet stream can still have old
        // records, including late arrivals hidden behind newer timestamps.
        let end_mono = events
            .last()
            .map(|e| e.ts_ns)
            .into_iter()
            .chain(lifecycle.last().map(|e| e.ts_ns))
            .max()
            .unwrap_or(0);
        let cutoff = end_mono.saturating_sub(self.max_duration_ns);
        let skipped = events.partition_point(|e| e.ts_ns < cutoff);
        let events = &events[skipped..];
        let skipped_life = lifecycle.partition_point(|e| e.ts_ns < cutoff);
        lifecycle.drain(..skipped_life);
        let mut block_io = self.block_io;
        block_io.sort_by_key(|e| e.ts_ns);
        let skipped_io = block_io.partition_point(|e| e.ts_ns < cutoff);
        block_io.drain(..skipped_io);
        let start_mono = events
            .first()
            .map(|e| e.ts_ns)
            .into_iter()
            .chain(lifecycle.first().map(|e| e.ts_ns))
            .min()
            .unwrap_or(0);

        let dump_events: Vec<DumpEvent> = events.iter().map(|e| e.into()).collect();
        let overhead = OverheadInfo {
            events_recorded: dump_events.len() as u64,
            events_evicted: self.events_evicted + skipped as u64,
            events_dropped_kernel: self.kernel_drops,
            lifecycle_recorded: lifecycle.len() as u64,
            lifecycle_evicted: self.lifecycle_evicted + skipped_life as u64,
            lifecycle_dropped_kernel: self.lifecycle_kernel_drops,
            block_io_recorded: block_io.len() as u64,
            block_io_evicted: self.block_io_evicted + skipped_io as u64,
            block_io_dropped_kernel: self.block_io_kernel_drops,
        };

        let mut dump = Dump::new(
            self.trigger,
            start_mono,
            end_mono,
            dump_events,
            lifecycle,
            overhead,
            self.host,
            self.generated_unix_ns,
            self.clock_offset_ns,
            // Truncated means `max_events` cut history from inside the
            // `max_seconds` window. Records older than the window left
            // because it slid, which every long-running daemon does.
            end_mono > 0 && self.capped_ns.is_some_and(|ts| ts >= cutoff),
        );
        dump.runq_measured = self.runq_measured;
        if self.irq_recorded {
            dump.irq_recorded = true;
            dump.irq = self.irq.into_iter().filter(|s| s.ts_ns >= cutoff).collect();
        }
        if self.block_io_recorded {
            dump.block_io_recorded = true;
            dump.block_devices = crate::blockdev::names(block_io.iter().map(|e| e.dev));
            dump.block_io = block_io;
        }
        if self.stacks_recorded {
            dump.stacks_recorded = true;
            dump.stacks = symbolize(&self.stacks, &dump.events);
        }
        dump.cgroups_recorded = self.cgroups;
        dump.filter_pids = self.filter_pids;
        if !self.filter_tgids.is_empty() {
            dump.schema_version = blackbox_core::dump::PROCESS_SCHEMA_VERSION;
            dump.filter_tgids = self.filter_tgids;
        }
        if !self.filter_cgroups.is_empty() {
            dump.schema_version = blackbox_core::dump::CGROUP_SCHEMA_VERSION;
            dump.filter_cgroups = self.filter_cgroups;
        }
        dump
    }
}

/// `CLOCK_MONOTONIC` now, in ns (0 if unreadable), for the collector.
pub fn monotonic_now() -> u64 {
    monotonic_ns().unwrap_or(0)
}

/// Name the frames of every stack `events` reference, from `/proc/kallsyms`.
/// Unreadable or restricted symbols give `?` frames: a dump never carries a
/// raw kernel address.
fn symbolize(raw: &[(u32, Box<[u64]>)], events: &[DumpEvent]) -> Vec<KernelStack> {
    let used: std::collections::BTreeSet<u32> = events
        .iter()
        .map(|e| e.prev_stack)
        .filter(|&id| id != 0)
        .collect();
    if used.is_empty() {
        return Vec::new();
    }
    let symbols = fs::read_to_string("/proc/kallsyms")
        .map(|text| Symbols::parse(&text))
        .unwrap_or_default();
    raw.iter()
        .filter(|(id, _)| used.contains(id))
        .map(|(id, frames)| KernelStack {
            id: *id,
            frames: symbols.resolve_stack(frames),
        })
        .collect()
}

/// `CLOCK_MONOTONIC` in nanoseconds: the clock `bpf_ktime_get_ns()` stamps
/// events with.
///
/// Not `/proc/uptime`: that is `CLOCK_BOOTTIME`, which keeps counting through
/// suspend while `CLOCK_MONOTONIC` does not, so after a laptop has slept the
/// two disagree by the total suspend time and every wall-clock date in a dump
/// would be off by that much. It also only has 10ms resolution. Reading a
/// clock needs no privilege.
fn monotonic_ns() -> Option<u64> {
    let ts = clock_gettime(ClockId::CLOCK_MONOTONIC).ok()?;
    let secs = u64::try_from(ts.tv_sec()).ok()?;
    let nanos = u64::try_from(ts.tv_nsec()).ok()?;
    Some(secs.saturating_mul(1_000_000_000).saturating_add(nanos))
}

pub(crate) fn unix_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

impl Runtime {
    pub fn new(history: HistoryRing, monitor: PressureMonitor, config: Config) -> Self {
        let proc_root = PathBuf::from("/proc");
        let host_snapshot = collect_host(&proc_root);
        let oom = OomMonitor::new(config.pressure.triggers.oom.enabled);
        let latency = LatencyMonitor::new(config.latency);
        // Lifecycle events are far rarer than sched_switch, so the same caps
        // are generous in practice while keeping the window identical.
        let lifecycle = LifecycleRing::new(config.history.max_events, config.history.max_seconds);
        let block_io = BlockIoRing::new(config.history.max_events, config.history.max_seconds);
        let max_seconds = config.history.max_seconds;
        let hook = config.hook.enabled().then(|| HookStatus::new(&config.hook));
        Self {
            history,
            lifecycle,
            monitor,
            oom,
            latency,
            config,
            last_trigger_reason: None,
            last_trigger_time: None,
            kernel_drops: 0,
            lifecycle_kernel_drops: 0,
            start_time: SystemTime::now(),
            host_snapshot,
            bpf_attached: false,
            bpf_error: None,
            privilege_warnings: Vec::new(),
            runq_measured: false,
            missing_cgroups: Vec::new(),
            block_io,
            block_io_kernel_drops: 0,
            block_io_active: false,
            irq: IrqRing::new(max_seconds),
            irq_active: false,
            stacks: StackTable::default(),
            stacks_compacted_ns: None,
            journal: None,
            hook,
            triggers: KNOWN_REASONS.iter().map(|r| (r.to_string(), 0)).collect(),
            dumps_written: 0,
            dumps_failed: 0,
            irq_totals: IrqTotals::default(),
            metrics: None,
        }
    }

    /// Copy out the numbers `[metrics]` reports, and the run-queue waits in
    /// the window (percentiles are computed after the lock is released).
    pub fn metrics_snapshot(&self) -> (Snapshot, Option<Vec<u64>>) {
        let waits = self.runq_measured.then(|| {
            self.history
                .iter()
                .filter_map(SchedSwitch::runq_wait_ns)
                .collect()
        });
        let mut streams = vec![
            StreamCounters {
                stream: "sched",
                recorded: self.history.pushed(),
                evicted: self.history.evicted(),
                kernel_drops: self.kernel_drops,
            },
            StreamCounters {
                stream: "lifecycle",
                recorded: self.lifecycle.pushed(),
                evicted: self.lifecycle.evicted(),
                kernel_drops: self.lifecycle_kernel_drops,
            },
        ];
        if self.config.bpf.block_io {
            streams.push(StreamCounters {
                stream: "block_io",
                recorded: self.block_io.pushed(),
                evicted: self.block_io.evicted(),
                kernel_drops: self.block_io_kernel_drops,
            });
        }
        let snapshot = Snapshot {
            version: env!("CARGO_PKG_VERSION").to_string(),
            start_time_unix_s: self
                .start_time
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            bpf_attached: self.bpf_attached,
            runq: None,
            streams,
            triggers: self.triggers.clone(),
            dumps_written: self.dumps_written,
            dumps_failed: self.dumps_failed,
            stacks_dropped: self.config.bpf.stacks.then_some(self.stacks.dropped),
            journal: self.journal.clone(),
            irq: self.irq_active.then(|| self.irq_totals.clone()),
        };
        (snapshot, waits)
    }

    /// Count a dump attempt for `reason`, before it is written.
    pub fn note_dump_attempt(&mut self, reason: &str) {
        *self.triggers.entry(reason.to_string()).or_default() += 1;
    }

    pub fn note_dump_failed(&mut self) {
        self.dumps_failed += 1;
    }

    pub fn set_metrics_status(&mut self, status: MetricsStatus) {
        self.metrics = Some(status);
    }

    pub fn metrics_status(&self) -> Option<&MetricsStatus> {
        self.metrics.as_ref()
    }

    /// Copy out what was recorded since `cursor` and advance it. A plain
    /// copy of the newest records, meant to run under the lock; encoding,
    /// symbol lookup and the disk write happen after it is released.
    pub fn journal_delta(&self, cursor: &mut JournalCursor) -> JournalDelta {
        let unix_ns = unix_now_ns();
        let mono_ns = monotonic_now();
        let (new, missed) = self.history.since(cursor.events);
        let switches: Vec<SchedSwitch> = new.copied().collect();
        cursor.events = self.history.pushed();
        cursor.missed.events_missed += missed;
        let (new, missed) = self.lifecycle.since(cursor.lifecycle);
        let lifecycle: Vec<LifecycleEvent> = new.cloned().collect();
        cursor.lifecycle = self.lifecycle.pushed();
        cursor.missed.lifecycle_missed += missed;
        let (new, missed) = self.block_io.since(cursor.block_io);
        let block_io: Vec<BlockIoEvent> = new.copied().collect();
        cursor.block_io = self.block_io.pushed();
        cursor.missed.block_io_missed += missed;
        let (new, _) = self.irq.since(cursor.irq);
        let irq: Vec<IrqSample> = new.cloned().collect();
        cursor.irq = self.irq.pushed();

        let stacks = if self.stacks.is_empty() {
            Vec::new()
        } else {
            let used: std::collections::BTreeSet<u32> = switches
                .iter()
                .map(|e| e.prev_stack)
                .filter(|&id| id != 0)
                .collect();
            used.into_iter()
                .filter_map(|id| Some((id, self.stacks.get(id)?.into())))
                .collect()
        };
        JournalDelta {
            switches,
            lifecycle,
            block_io,
            irq,
            stacks,
            counters: Counters {
                kernel_drops: self.kernel_drops,
                lifecycle_kernel_drops: self.lifecycle_kernel_drops,
                block_io_kernel_drops: self.block_io_kernel_drops,
                ..cursor.missed
            },
            unix_ns,
            mono_ns,
            runq_measured: self.runq_measured,
            block_io_recorded: self.block_io_active,
            irq_recorded: self.irq_active,
        }
    }

    /// The template for every journal segment header of this run.
    pub fn journal_header(&self, run_id: String) -> SegmentHeader {
        SegmentHeader {
            run_id,
            host: self.host_snapshot.clone(),
            max_duration_ns: self.history.max_duration_ns(),
            filter_pids: self.config.bpf.filter_pids.clone(),
            filter_tgids: self.config.bpf.filter_tgids.clone(),
            filter_cgroups: self.config.bpf.filter_cgroups.clone(),
            cgroups_recorded: self.config.bpf.records_cgroups(),
            stacks_recorded: self.config.bpf.stacks,
            ..Default::default()
        }
    }

    pub fn set_journal_status(&mut self, status: JournalStatus) {
        self.journal = Some(status);
    }

    pub fn journal_status(&self) -> Option<&JournalStatus> {
        self.journal.as_ref()
    }

    pub fn hook_status(&self) -> Option<&HookStatus> {
        self.hook.as_ref()
    }

    pub fn hook_status_mut(&mut self) -> Option<&mut HookStatus> {
        self.hook.as_mut()
    }

    pub fn observe_psi(&mut self, snapshot: &PsiSnapshot) -> Vec<TriggerFired> {
        self.monitor.observe(snapshot)
    }

    /// Fold one `oom_kill` counter reading in; `Some` means a new kill happened.
    pub fn observe_oom(&mut self, total: u64) -> Option<OomFired> {
        self.oom.observe(total)
    }

    pub fn set_block_io_active(&mut self, active: bool) {
        self.block_io_active = active;
    }

    pub fn block_io_active(&self) -> bool {
        self.block_io_active
    }

    pub fn set_irq_active(&mut self, active: bool) {
        self.irq_active = active;
    }

    pub fn irq_active(&self) -> bool {
        self.irq_active
    }

    pub fn record_irq(&mut self, sample: IrqSample) {
        self.irq_totals.add(&sample);
        self.irq.push(sample);
    }

    pub fn record_block_io(&mut self, event: BlockIoEvent) {
        self.block_io.push(event);
    }

    /// Like [`Self::record_switch`], with the outgoing task's kernel stack.
    pub fn record_switch_with_stack(&mut self, event: SchedSwitch, frames: &[u64]) {
        if self.stacks.is_full() && !frames.is_empty() {
            self.compact_stacks(event.ts_ns);
        }
        let id = self.stacks.intern(frames);
        self.record_switch(event.with_stack(id));
    }

    /// Free stacks no event in the window references. At most once per
    /// second of event time: when the live stacks alone fill the table, new
    /// ones are counted as dropped instead of rescanning history each time.
    fn compact_stacks(&mut self, now_ns: u64) {
        if self
            .stacks_compacted_ns
            .is_some_and(|last| now_ns.saturating_sub(last) < 1_000_000_000)
        {
            return;
        }
        self.stacks_compacted_ns = Some(now_ns);
        let live: std::collections::HashSet<u32> =
            self.history.iter().map(|e| e.prev_stack).collect();
        self.stacks.retain(|id| live.contains(&id));
    }

    /// Stacks not recorded because the table was full of live ones.
    pub fn stacks_dropped(&self) -> u64 {
        self.stacks.dropped
    }

    /// Add one switch to the history window and the latency sample.
    pub fn record_switch(&mut self, event: SchedSwitch) {
        self.latency.record(&event);
        self.history.push(event);
    }

    /// Keep status and captures current even if a filtered task stops running.
    pub fn expire_history(&mut self) {
        if let Some(now) = monotonic_ns() {
            let cutoff = now.saturating_sub(self.history.max_duration_ns());
            self.history.evict_before(cutoff);
            self.lifecycle.evict_before(cutoff);
            self.block_io.evict_before(cutoff);
            self.irq.evict_before(cutoff);
        }
    }

    /// Close the current latency sample; `Some` means the trigger fired.
    pub fn observe_latency(&mut self) -> Option<LatencyFired> {
        self.latency.observe()
    }

    pub fn latency_enabled(&self) -> bool {
        self.latency.enabled()
    }

    pub fn oom_enabled(&self) -> bool {
        self.oom.enabled()
    }

    pub fn history_mut(&mut self) -> &mut HistoryRing {
        &mut self.history
    }

    pub fn history(&self) -> &HistoryRing {
        &self.history
    }

    pub fn lifecycle_mut(&mut self) -> &mut LifecycleRing {
        &mut self.lifecycle
    }

    pub fn lifecycle(&self) -> &LifecycleRing {
        &self.lifecycle
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Record the kernel-side ring buffer drop totals, as counted by the BPF
    /// program itself (`sched_switch`, lifecycle).
    pub fn set_kernel_drops(&mut self, sched: u64, lifecycle: u64, block_io: u64) {
        self.block_io_kernel_drops = block_io;
        self.kernel_drops = sched;
        self.lifecycle_kernel_drops = lifecycle;
    }

    pub fn kernel_drops(&self) -> u64 {
        self.kernel_drops
    }

    pub fn lifecycle_kernel_drops(&self) -> u64 {
        self.lifecycle_kernel_drops
    }

    /// Record whether BPF collection is live and, when it is not, why not.
    ///
    /// Kept on the runtime rather than beside the collector thread so that
    /// `blackbox status` reads counters and collection state from one
    /// consistent snapshot under a single lock.
    pub fn set_bpf_status(&mut self, attached: bool, error: Option<String>) {
        self.bpf_attached = attached;
        self.bpf_error = error;
    }

    /// Record whether the attached object measures run-queue latency.
    /// Configured `filter_cgroups` paths that do not exist right now.
    pub fn missing_cgroups(&self) -> &[String] {
        &self.missing_cgroups
    }

    pub fn set_missing_cgroups(&mut self, missing: Vec<String>) {
        self.missing_cgroups = missing;
    }

    pub fn set_runq_measured(&mut self, measured: bool) {
        self.runq_measured = measured;
    }

    pub fn runq_measured(&self) -> bool {
        self.runq_measured
    }

    pub fn bpf_attached(&self) -> bool {
        self.bpf_attached
    }

    pub fn bpf_error(&self) -> &Option<String> {
        &self.bpf_error
    }

    pub fn set_privilege_warnings(&mut self, warnings: Vec<String>) {
        self.privilege_warnings = warnings;
    }

    pub fn add_privilege_warnings(&mut self, warnings: Vec<String>) {
        self.privilege_warnings.extend(warnings);
    }

    pub fn privilege_warnings(&self) -> &[String] {
        &self.privilege_warnings
    }

    pub fn last_trigger_reason(&self) -> &Option<String> {
        &self.last_trigger_reason
    }

    pub fn last_trigger_time(&self) -> Option<u64> {
        self.last_trigger_time
    }

    pub fn start_time(&self) -> SystemTime {
        self.start_time
    }

    pub fn host_snapshot(&self) -> &HostSnapshot {
        &self.host_snapshot
    }

    pub fn uptime_secs(&self) -> Option<u64> {
        self.start_time.elapsed().ok().map(|d| d.as_secs())
    }

    /// Copy out what a dump needs. Cheap: meant to run under the lock.
    pub fn capture(&self, trigger_reason: &str, trigger_detail: Option<&str>) -> Capture {
        // Read both clocks back to back so the offset between them is as
        // tight as the two syscalls allow.
        let generated_unix_ns = unix_now_ns();
        let mono = monotonic_ns().or_else(|| uptime_ns(Path::new("/proc")));
        let clock_offset_ns = (generated_unix_ns as i64) - (mono.unwrap_or(0) as i64);

        // Identity is fixed at startup; uptime is not, and a dump should say
        // how long the host had been up when it was taken.
        let mut host = self.host_snapshot.clone();
        if let Some(up) = uptime_ns(Path::new("/proc")) {
            host.uptime_ns = up;
        }

        Capture {
            filter_pids: self.config.bpf.filter_pids.clone(),
            filter_tgids: self.config.bpf.filter_tgids.clone(),
            // From the config, not the collector's state: events recorded
            // before a collector failure still carry their cgroups.
            cgroups: self.config.bpf.records_cgroups(),
            filter_cgroups: self.config.bpf.filter_cgroups.clone(),
            max_duration_ns: self.history.max_duration_ns(),
            stacks_recorded: self.config.bpf.stacks,
            stacks: self.captured_stacks(),
            // Stays set if the collector later stops: what was recorded
            // until then is still a block I/O recording.
            irq_recorded: self.irq_active,
            irq: self.irq.iter().cloned().collect(),
            block_io_recorded: self.block_io_active,
            block_io: self.block_io.iter().copied().collect(),
            block_io_evicted: self.block_io.evicted(),
            block_io_kernel_drops: self.block_io_kernel_drops,
            trigger: TriggerInfo {
                reason: trigger_reason.to_string(),
                detail: trigger_detail.unwrap_or("").to_string(),
            },
            events: self.history.iter().copied().collect(),
            lifecycle: self.lifecycle.iter().cloned().collect(),
            events_evicted: self.history.evicted(),
            kernel_drops: self.kernel_drops,
            lifecycle_evicted: self.lifecycle.evicted(),
            lifecycle_kernel_drops: self.lifecycle_kernel_drops,
            capped_ns: self.history.capped_ns().max(self.lifecycle.capped_ns()),
            host,
            generated_unix_ns,
            clock_offset_ns,
            runq_measured: self.runq_measured,
        }
    }

    /// Frames of every stack the history references, copied for a capture.
    fn captured_stacks(&self) -> Vec<(u32, Box<[u64]>)> {
        if self.stacks.is_empty() {
            return Vec::new();
        }
        let used: std::collections::BTreeSet<u32> = self
            .history
            .iter()
            .map(|e| e.prev_stack)
            .filter(|&id| id != 0)
            .collect();
        used.into_iter()
            .filter_map(|id| Some((id, self.stacks.get(id)?.into())))
            .collect()
    }

    pub fn build_dump(&self, trigger_reason: &str, trigger_detail: Option<&str>) -> Dump {
        self.capture(trigger_reason, trigger_detail).into_dump()
    }

    /// Write a dump, either to an explicit path or into the configured dir.
    ///
    /// `requested` is what `blackbox dump --output` asked for; `None` means
    /// "use the config". Retention and trigger bookkeeping run either way, so
    /// an explicitly-targeted dump counts like any other.
    pub fn dump_to(&mut self, requested: Option<&Path>) -> anyhow::Result<PathBuf> {
        let dump = self.build_dump("manual", Some("requested via CLI"));
        let path = persist(&self.config.dump, &dump, requested)?;
        self.note_trigger(&dump);
        Ok(path)
    }

    /// Build and write a dump for a fired PSI trigger.
    ///
    /// The reason is machine-readable ([`TriggerFired::reason`], e.g.
    /// `psi_memory`); the detail is the human sentence from
    /// [`TriggerFired::describe`], so a report can say exactly why this dump
    /// exists without re-deriving the threshold state.
    pub fn write_psi_dump(&mut self, trigger: &TriggerFired) -> anyhow::Result<PathBuf> {
        let dump = self.build_dump(&trigger.reason(), Some(&trigger.describe()));
        self.write_dump(&dump)
    }

    /// Build and write a dump for a fired OOM trigger.
    ///
    /// Same contract as [`Self::write_psi_dump`]: machine-readable reason
    /// (`oom`), human-readable detail naming how many kills and the running
    /// total.
    pub fn write_oom_dump(&mut self, fired: &OomFired) -> anyhow::Result<PathBuf> {
        let dump = self.build_dump(&fired.reason(), Some(&fired.describe()));
        self.write_dump(&dump)
    }

    pub fn write_dump(&mut self, dump: &Dump) -> anyhow::Result<PathBuf> {
        let path = persist(&self.config.dump, dump, None)?;
        self.note_trigger(dump);
        Ok(path)
    }

    /// Record that a dump was just written, for the status readout.
    pub fn note_trigger(&mut self, dump: &Dump) {
        self.dumps_written += 1;
        // Manual and automatic writes run concurrently and can finish in
        // reverse order. Status should describe the latest capture.
        if self
            .last_trigger_time
            .is_some_and(|ts| ts > dump.generated_unix_ns)
        {
            return;
        }
        self.last_trigger_reason = Some(dump.trigger.reason.clone());
        self.last_trigger_time = Some(dump.generated_unix_ns);
    }

    pub fn enforce_retention(&self) -> anyhow::Result<()> {
        enforce_retention(&self.config.dump)
    }
}

/// Serialise and write a dump, then apply retention. Needs no runtime lock.
///
/// With `requested`, the dump goes exactly there (replacing an existing file,
/// like a shell redirect). Without it, it goes into the configured directory
/// under a fresh name that never replaces an earlier dump, falling back to
/// `/tmp` when the directory cannot be created (typically a non-root run
/// against `/var/lib`): a dump that cannot be written at all is the failure
/// worth avoiding at all costs.
///
/// Every write is atomic (temporary file, then rename or link), so a crash
/// mid-dump never leaves a truncated file that `blackbox report` chokes on,
/// and the temporary file is created with `O_EXCL`, so a symlink planted in
/// a shared directory such as `/tmp` is never followed by a root daemon.
pub fn persist(cfg: &DumpConfig, dump: &Dump, requested: Option<&Path>) -> anyhow::Result<PathBuf> {
    let path = match requested {
        Some(target) => {
            if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            let mode = if dump.lifecycle.iter().any(|e| !e.argv.is_empty()) {
                EXPLICIT_PRIVATE_DUMP_MODE
            } else {
                EXPLICIT_DUMP_MODE
            };
            write_atomic(target, dump, mode, true)?
        }
        None => {
            let dir = if fs::create_dir_all(&cfg.dir).is_ok() {
                cfg.dir.clone()
            } else {
                PathBuf::from("/tmp")
            };
            let name = if cfg.timestamped_names {
                // Milliseconds, not seconds: a machine-wide stall can trip the
                // CPU, memory and I/O triggers within the same second. Same-ms
                // collisions get a numeric suffix rather than overwriting.
                format!("blackbox-{}.json", dump.generated_unix_ns / 1_000_000)
            } else {
                "blackbox.json".to_string()
            };
            // Untimestamped mode is one rolling file by definition.
            let replace = !cfg.timestamped_names;
            write_atomic(&dir.join(name), dump, DUMP_DIR_MODE, replace)?
        }
    };
    enforce_retention(cfg)?;
    Ok(path)
}

/// Stream a dump to `target` atomically and return where it landed.
///
/// `replace` renames over an existing target (a symlink there is replaced,
/// not followed). Otherwise the file is hard-linked into place, which fails
/// rather than clobbers, and a taken name gets a `-1`, `-2`, ... suffix.
fn write_atomic(target: &Path, dump: &Dump, mode: u32, replace: bool) -> anyhow::Result<PathBuf> {
    let dir = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let name = target
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("dump path {} has no file name", target.display()))?
        .to_string_lossy()
        .into_owned();

    let (tmp, file) = create_temp(dir, &name, mode)?;
    let result = (|| -> anyhow::Result<PathBuf> {
        // Avoid allocating another full copy of the trace during a stall.
        {
            let mut writer = BufWriter::with_capacity(64 * 1024, &file);
            serde_json::to_writer_pretty(&mut writer, dump)?;
            writer.flush()?;
        }
        file.sync_all()?;
        drop(file);
        if replace {
            fs::rename(&tmp, target)?;
            return Ok(target.to_path_buf());
        }
        let (stem, ext) = match name.rsplit_once('.') {
            Some((s, e)) => (s.to_string(), format!(".{e}")),
            None => (name.clone(), String::new()),
        };
        for n in 0..1000u32 {
            let candidate = if n == 0 {
                target.to_path_buf()
            } else {
                dir.join(format!("{stem}-{n}{ext}"))
            };
            match fs::hard_link(&tmp, &candidate) {
                Ok(()) => {
                    let _ = fs::remove_file(&tmp);
                    return Ok(candidate);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        anyhow::bail!("no free dump name next to {}", target.display())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Create a fresh, exclusively-owned temporary file next to the target.
fn create_temp(dir: &Path, name: &str, mode: u32) -> anyhow::Result<(PathBuf, fs::File)> {
    for attempt in 0..100u32 {
        let tmp = dir.join(format!(
            ".{name}.{}.{}.{attempt}.tmp",
            std::process::id(),
            unix_now_ns()
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
        {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(anyhow::Error::from(e).context(format!(
                    "creating a temporary dump file in {}",
                    dir.display()
                )))
            }
        }
    }
    anyhow::bail!(
        "could not create a temporary dump file in {}",
        dir.display()
    )
}

/// True for file names blackbox itself writes into the dump directory.
///
/// Retention must only ever delete its own dumps: a dump dir pointed at a
/// shared location (`/tmp`, a home directory) holds other `.json` files.
fn is_blackbox_dump(name: &str) -> bool {
    if name == "blackbox.json" {
        return true;
    }
    let Some(stem) = name
        .strip_prefix("blackbox-")
        .and_then(|s| s.strip_suffix(".json"))
    else {
        return false;
    };
    // Timestamp with an optional numeric collision suffix. A shared
    // directory may also contain blackbox-settings.json or a named export.
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match stem.split_once('-') {
        Some((timestamp, suffix)) => numeric(timestamp) && numeric(suffix),
        None => numeric(stem),
    }
}

/// Keep the newest `keep_last` blackbox dumps in the configured directory.
pub fn enforce_retention(cfg: &DumpConfig) -> anyhow::Result<()> {
    let Some(keep) = cfg.keep_last else {
        return Ok(());
    };
    let mut entries: Vec<(PathBuf, SystemTime)> = Vec::new();
    if let Ok(dir) = fs::read_dir(&cfg.dir) {
        for entry in dir.flatten() {
            let name = entry.file_name();
            if !is_blackbox_dump(&name.to_string_lossy()) {
                continue;
            }
            // Regular files only: never follow or delete through a symlink.
            let Ok(meta) = entry.metadata() else { continue };
            if !meta.file_type().is_file() {
                continue;
            }
            if let Ok(modified) = meta.modified() {
                entries.push((entry.path(), modified));
            }
        }
    }
    // Newest first (name breaks mtime ties: names embed the timestamp), so
    // everything past `keep` is the oldest to delete.
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
    for entry in entries.iter().skip(keep as usize) {
        let _ = fs::remove_file(&entry.0);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackbox_core::config::{Config, DumpConfig};

    /// Unique scratch dir per test, matching the style used in hostinfo tests.
    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bbd-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // The journal refuses a directory below a group-writable one (a
        // umask of 002 makes them so).
        fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        dir
    }

    fn runtime_in(dir: &Path, keep_last: Option<u32>) -> Runtime {
        let config = Config {
            dump: DumpConfig {
                dir: dir.to_path_buf(),
                keep_last,
                timestamped_names: false,
            },
            ..Config::default()
        };
        let history = HistoryRing::new(100, 30);
        Runtime::new(history, PressureMonitor::new(vec![]), config)
    }

    #[test]
    fn journal_deltas_copy_each_record_once_and_recover_like_a_dump() {
        use blackbox_core::journal::{recover, Batch, BatchMeta, JournalWriter, RecoverOptions};
        use blackbox_core::lifecycle::{LifecycleEvent, LifecycleKind};
        let dir = scratch("journal");
        let mut rt = runtime_in(&dir, None);
        let mut cursor = JournalCursor::default();
        let journal_dir = dir.join("journal");
        let mut writer = JournalWriter::new(
            journal_dir.clone(),
            1 << 20,
            64 << 10,
            rt.journal_header("1-1".into()),
        );
        let mut flush = |rt: &Runtime, cursor: &mut JournalCursor| {
            let d = rt.journal_delta(cursor);
            let n = d.switches.len();
            writer.append(&Batch {
                meta: BatchMeta {
                    unix_ns: d.unix_ns,
                    mono_ns: d.mono_ns,
                    counters: d.counters,
                    lifecycle: d.lifecycle,
                    ..Default::default()
                },
                switches: d.switches,
            });
            n
        };
        for i in 0..30u64 {
            rt.record_switch(SchedSwitch::new(1_000 + i, 0, 5, 6, 1, b"a", b"b"));
        }
        rt.lifecycle_mut().push(LifecycleEvent {
            tgid: 0,
            ts_ns: 1_010,
            kind: LifecycleKind::Exit,
            pid: 5,
            peer_pid: 0,
            value: 120,
            comm: "a".into(),
            name: String::new(),
            argv: blackbox_core::lifecycle::Argv::default(),
            argv_truncated: false,
        });
        assert_eq!(flush(&rt, &mut cursor), 30);
        assert_eq!(flush(&rt, &mut cursor), 0);
        for i in 30..50u64 {
            rt.record_switch(SchedSwitch::new(1_000 + i, 1, 6, 5, 0x100, b"b", b"a"));
        }
        assert_eq!(flush(&rt, &mut cursor), 20);

        let live = rt.build_dump("manual", None);
        let recovered = recover(&journal_dir, &RecoverOptions::default())
            .unwrap()
            .dump;
        assert_eq!(recovered.events, live.events);
        assert_eq!(recovered.lifecycle, live.lifecycle);
        assert_eq!(
            recovered.window.start_monotonic_ns,
            live.window.start_monotonic_ns
        );
        assert_eq!(
            recovered.window.end_monotonic_ns,
            live.window.end_monotonic_ns
        );
        assert_eq!(recovered.host.boot_id, live.host.boot_id);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recorded_switches_feed_both_the_history_and_the_latency_trigger() {
        let mut config = Config::default();
        config.latency.enabled = true;
        config.latency.p99_ms = 10;
        config.latency.consecutive = 1;
        let mut rt = Runtime::new(HistoryRing::default(), PressureMonitor::default(), config);
        for i in 0..100 {
            rt.record_switch(SchedSwitch::new(i, 0, 1, 2, 0, b"a", b"b").with_runq(20_000_000));
        }
        assert_eq!(rt.history().len(), 100);
        let fired = rt.observe_latency().expect("p99 is 20ms, limit 10ms");
        let dump = rt.build_dump(&fired.reason(), Some(&fired.describe()));
        assert_eq!(dump.trigger.reason, "runq_latency");
        assert!(dump.trigger.detail.contains("p99 >= 10ms"));
    }

    #[test]
    fn lifecycle_events_flow_into_the_dump_and_overhead() {
        use blackbox_core::lifecycle::{LifecycleEvent, LifecycleKind};
        let dir = scratch("lifecycle");
        let mut rt = runtime_in(&dir, None);
        assert!(rt.lifecycle().is_empty());
        rt.lifecycle_mut().push(LifecycleEvent {
            tgid: 0,
            ts_ns: 1_000,
            kind: LifecycleKind::Exec,
            pid: 77,
            peer_pid: 76,
            value: 0,
            comm: "bash".into(),
            name: "/usr/bin/git".into(),
            argv: blackbox_core::lifecycle::Argv::default(),
            argv_truncated: false,
        });
        let dump = rt.build_dump("manual", Some("requested"));
        assert_eq!(dump.lifecycle.len(), 1);
        assert_eq!(dump.lifecycle[0].pid, 77);
        assert_eq!(dump.lifecycle[0].name, "/usr/bin/git");
        assert_eq!(dump.overhead.lifecycle_recorded, 1);
        // The lifecycle event widens the window even with no sched events.
        assert_eq!(dump.window.span_ns, 0); // single event: span is 0, still bounded
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lifecycle_ring_caps_are_honoured_inside_the_runtime() {
        use blackbox_core::lifecycle::{LifecycleEvent, LifecycleKind};
        let dir = scratch("lifecycle-cap");
        let config = Config {
            dump: DumpConfig {
                dir: dir.to_path_buf(),
                keep_last: None,
                timestamped_names: false,
            },
            history: blackbox_core::config::HistoryConfig {
                max_events: 100,
                max_seconds: 30,
            },
            ..Config::default()
        };
        let mut rt = Runtime::new(
            HistoryRing::new(100, 30),
            PressureMonitor::new(vec![]),
            config,
        );
        for i in 0..200u32 {
            rt.lifecycle_mut().push(LifecycleEvent {
                tgid: 0,
                ts_ns: i as u64,
                kind: LifecycleKind::Exit,
                pid: i,
                peer_pid: 0,
                value: 120,
                comm: "x".into(),
                name: String::new(),
                argv: blackbox_core::lifecycle::Argv::default(),
                argv_truncated: false,
            });
        }
        assert!(rt.lifecycle().len() <= 100);
        assert!(rt.lifecycle().evicted() >= 100);
        assert!(rt.build_dump("manual", None).window.truncated);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn both_streams_share_the_newest_records_time_limit() {
        let mut rt = runtime_in(Path::new("."), None);
        rt.config.bpf.filter_pids = vec![42];
        let switch = |ts| SchedSwitch::new(ts, 0, 0, 42, 1, b"idle", b"worker");
        let life = |ts| LifecycleEvent {
            tgid: 0,
            ts_ns: ts,
            kind: blackbox_core::LifecycleKind::Exec,
            pid: 42,
            peer_pid: 42,
            value: 0,
            comm: "worker".into(),
            name: String::new(),
            argv: blackbox_core::lifecycle::Argv::default(),
            argv_truncated: false,
        };
        let second = 1_000_000_000;
        rt.lifecycle_mut().push(life(second));
        rt.record_switch(switch(100 * second));
        let dump = rt.build_dump("manual", None);
        assert!(dump.lifecycle.is_empty());
        assert_eq!(dump.filter_pids, [42]);
        assert_eq!(dump.overhead.lifecycle_evicted, 1);
        // The record left because the window slid past it, not because a
        // cap cut the window short.
        assert!(!dump.window.truncated);
        rt.lifecycle_mut().push(life(130 * second));
        assert_eq!(rt.build_dump("manual", None).window.span_ns, 30 * second);
        rt.lifecycle_mut().push(life(131 * second));
        let dump = rt.build_dump("manual", None);
        assert!(dump.events.is_empty());
        assert_eq!(dump.overhead.events_evicted, 1);
        assert_eq!(dump.window.span_ns, second);
    }

    #[test]
    fn a_late_write_does_not_roll_back_last_trigger() {
        let mut rt = runtime_in(Path::new("."), None);
        let older = rt.build_dump("manual", None);
        let mut newer = rt.build_dump("oom", None);
        newer.generated_unix_ns = older.generated_unix_ns + 1;
        rt.note_trigger(&newer);
        rt.note_trigger(&older);
        assert_eq!(rt.last_trigger_reason().as_deref(), Some("oom"));
    }

    #[test]
    fn dump_lands_in_the_configured_directory() {
        let dir = scratch("dump-dir");
        let mut rt = runtime_in(&dir, None);
        let dump = rt.build_dump("manual", Some("requested"));
        let path = rt.write_dump(&dump).unwrap();
        assert_eq!(path.parent().unwrap(), dir.as_path());
        assert!(path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_written_dump_is_remembered_for_status() {
        let dir = scratch("dump-last");
        let mut rt = runtime_in(&dir, None);
        assert!(rt.last_trigger_reason().is_none());
        let dump = rt.build_dump("psi_memory", Some("avg10 crossed"));
        rt.write_dump(&dump).unwrap();
        assert_eq!(rt.last_trigger_reason().as_deref(), Some("psi_memory"));
        assert!(rt.last_trigger_time().is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn retention_keeps_only_the_newest_dumps() {
        let dir = scratch("retention");
        // Three pre-existing dumps, distinctly aged so ordering is unambiguous.
        for i in 0..3u64 {
            let path = dir.join(format!("blackbox-{i}.json"));
            fs::write(&path, "{}").unwrap();
            let time = UNIX_EPOCH + std::time::Duration::from_secs(i);
            let f = fs::File::options().write(true).open(&path).unwrap();
            f.set_modified(time).unwrap();
        }
        let mut rt = runtime_in(&dir, Some(2));
        let dump = rt.build_dump("manual", None);
        rt.write_dump(&dump).unwrap();

        let remaining: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        // keep_last = 2: the new dump and the newest old one survive, the two
        // oldest go.
        assert_eq!(remaining.len(), 2, "got {remaining:?}");
        assert!(remaining.iter().any(|p| p.ends_with("blackbox-2.json")));
        assert!(!remaining.iter().any(|p| p.ends_with("blackbox-1.json")));
        assert!(!remaining.iter().any(|p| p.ends_with("blackbox-0.json")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_keep_last_means_nothing_is_deleted() {
        let dir = scratch("retention-off");
        for i in 0..5 {
            fs::write(dir.join(format!("old{i}.json")), "{}").unwrap();
        }
        let mut rt = runtime_in(&dir, None);
        let dump = rt.build_dump("manual", None);
        rt.write_dump(&dump).unwrap();
        assert_eq!(fs::read_dir(&dir).unwrap().flatten().count(), 6);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dump_to_honours_an_explicit_output_path() {
        let dir = scratch("dump-to");
        let target = dir.join("nested/chosen.json");
        let mut rt = runtime_in(&dir.join("unused"), None);
        let path = rt.dump_to(Some(&target)).unwrap();
        assert_eq!(path, target);
        assert!(target.exists());
        // Explicit dumps still count as triggers for the status readout.
        assert_eq!(rt.last_trigger_reason().as_deref(), Some("manual"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stacks_are_interned_and_only_referenced_ones_dumped() {
        let dir = scratch("stacks");
        let mut config = Config::default();
        config.bpf.stacks = true;
        config.dump.dir = dir.clone();
        let mut rt = Runtime::new(
            HistoryRing::new(2, 1000),
            PressureMonitor::new(vec![]),
            config,
        );
        let sw = |ts| SchedSwitch::new(ts, 0, 1, 2, 1, b"a", b"b");
        rt.record_switch_with_stack(sw(1), &[0xffff_ffff_8100_0010]);
        rt.record_switch_with_stack(sw(2), &[0xffff_ffff_8100_0020]);
        rt.record_switch_with_stack(sw(3), &[0xffff_ffff_8100_0020]);
        // The first event (and its stack) fell out of the 2-event window.
        let dump = rt.build_dump("manual", None);
        assert!(dump.stacks_recorded);
        assert_eq!(dump.stacks.len(), 1);
        assert_eq!(
            dump.events.iter().map(|e| e.prev_stack).collect::<Vec<_>>(),
            [2, 2]
        );
        dump.validate().unwrap();
        // Never a raw address, whatever /proc/kallsyms allows.
        let json = serde_json::to_string(&dump).unwrap();
        assert!(!json.contains("ffffffff81"), "{json}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn explicit_dumps_with_exec_arguments_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("dump-argv");
        let rt = runtime_in(&dir.join("unused"), None);
        let mut dump = rt.build_dump("manual", None);
        let mode = |name: &str, dump: &Dump| {
            let path = persist(&rt.config().dump, dump, Some(&dir.join(name))).unwrap();
            fs::metadata(path).unwrap().permissions().mode() & 0o777
        };
        assert_eq!(mode("plain.json", &dump), 0o644);
        dump.lifecycle.push(LifecycleEvent {
            ts_ns: 1,
            kind: blackbox_core::LifecycleKind::Exec,
            tgid: 0,
            pid: 7,
            peer_pid: 7,
            value: 0,
            comm: "mysql".into(),
            name: "/usr/bin/mysql".into(),
            argv: ["mysql", "-pSECRET"].into_iter().collect(),
            argv_truncated: false,
        });
        assert_eq!(mode("args.json", &dump), 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unwritable_dump_dir_falls_back_to_tmp() {
        // A file where the directory should be makes create_dir_all fail.
        let dir = scratch("dump-fallback");
        let blocker = dir.join("blocked");
        fs::write(&blocker, "not a directory").unwrap();
        let mut rt = runtime_in(&blocker, None);
        rt.config.dump.timestamped_names = true;
        let dump = rt.build_dump("manual", None);
        let path = rt.write_dump(&dump).unwrap();
        assert!(path.starts_with("/tmp"), "fell back to {path:?}");
        assert!(path.exists());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn truncated_flag_reflects_eviction() {
        let dir = scratch("truncated");
        let config = Config {
            dump: DumpConfig {
                dir: dir.clone(),
                keep_last: None,
                timestamped_names: false,
            },
            ..Config::default()
        };
        let mut history = HistoryRing::new(2, 30);
        use blackbox_core::event::SchedSwitch;
        for i in 0..5u64 {
            history.push(SchedSwitch::new(i * 1_000_000_000, 0, 1, 2, 0, b"a", b"b"));
        }
        let rt = Runtime::new(history, PressureMonitor::new(vec![]), config);
        let dump = rt.build_dump("manual", None);
        assert!(dump.window.truncated, "eviction must mark the window");
        assert_eq!(dump.overhead.events_evicted, 3);
        assert_eq!(dump.overhead.events_recorded, 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_window_that_only_slid_is_not_truncated() {
        // A daemon older than max_seconds evicts by time on every push.
        // That is the window, not a cut in it.
        let mut history = HistoryRing::new(1_000, 30);
        use blackbox_core::event::SchedSwitch;
        for i in 0..100u64 {
            history.push(SchedSwitch::new(i * 1_000_000_000, 0, 1, 2, 0, b"a", b"b"));
        }
        assert!(history.evicted() > 0);
        let rt = Runtime::new(history, PressureMonitor::new(vec![]), Config::default());
        let dump = rt.build_dump("manual", None);
        assert!(!dump.window.truncated);
        assert_eq!(dump.window.span_ns, 30_000_000_000);
    }

    #[test]
    fn a_count_cap_older_than_the_window_is_not_truncation() {
        let mut history = HistoryRing::new(2, 30);
        use blackbox_core::event::SchedSwitch;
        let second = 1_000_000_000;
        // The count cap pushes out records at 0 and 1 s; much later the
        // window holds 100..101 s and nothing it should have was lost.
        for ts in [0, 1, 2, 100, 101] {
            history.push(SchedSwitch::new(ts * second, 0, 1, 2, 0, b"a", b"b"));
        }
        assert_eq!(history.capped_ns(), Some(second));
        let rt = Runtime::new(history, PressureMonitor::new(vec![]), Config::default());
        assert!(!rt.build_dump("manual", None).window.truncated);
    }

    #[test]
    fn empty_history_yields_an_empty_valid_dump() {
        let dir = scratch("empty");
        let rt = runtime_in(&dir, None);
        let dump = rt.build_dump("manual", None);
        assert!(dump.events.is_empty());
        assert_eq!(dump.validate(), Ok(()));
        assert!(!dump.window.truncated, "nothing was evicted");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn uptime_counts_up_from_construction() {
        let dir = scratch("uptime");
        let rt = runtime_in(&dir, None);
        assert!(rt.uptime_secs().is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn psi_triggers_write_dumps_tagged_with_their_machine_reason() {
        use blackbox_core::psi::{AvgWindow, Resource};

        let dir = scratch("psi-dump");
        let mut rt = runtime_in(&dir, None);
        for (resource, expected) in [
            (Resource::Cpu, "psi_cpu"),
            (Resource::Memory, "psi_memory"),
            (Resource::Io, "psi_io"),
        ] {
            let trigger = TriggerFired {
                resource,
                window: AvgWindow::Avg10,
                value_pct: 41.25,
                threshold_pct: 20.0,
                consecutive: 4,
            };
            let path = rt.write_psi_dump(&trigger).unwrap();
            let dump: Dump = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
            assert_eq!(dump.trigger.reason, expected);
            assert_eq!(dump.trigger.detail, trigger.describe());
            assert!(
                dump.trigger.detail.starts_with("psi "),
                "detail must stay human-readable: {}",
                dump.trigger.detail
            );
            // Writing the dump is what status remembers as "last trigger".
            assert_eq!(rt.last_trigger_reason().as_deref(), Some(expected));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oom_triggers_write_dumps_tagged_with_their_machine_reason() {
        let dir = scratch("oom-dump");
        let mut rt = runtime_in(&dir, None);
        // The first reading only establishes a baseline; no dump for history.
        assert!(rt.observe_oom(0).is_none());
        let fired = rt.observe_oom(1).expect("one kill must fire");
        let path = rt.write_oom_dump(&fired).unwrap();
        let dump: Dump = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(dump.trigger.reason, "oom");
        assert_eq!(dump.trigger.detail, fired.describe());
        assert!(
            dump.trigger.detail.contains("OOM"),
            "detail must stay human-readable: {}",
            dump.trigger.detail
        );
        assert_eq!(rt.last_trigger_reason().as_deref(), Some("oom"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oom_burst_is_reported_as_a_count_not_a_boolean() {
        let dir = scratch("oom-burst");
        let mut rt = runtime_in(&dir, None);
        rt.observe_oom(5);
        let fired = rt.observe_oom(8).expect("three kills");
        assert_eq!(fired.delta, 3);
        assert!(fired.describe().contains("3 times"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dumps_carry_whether_runq_latency_was_measured() {
        let dir = scratch("runq-flag");
        let mut rt = runtime_in(&dir, None);
        rt.history_mut()
            .push(SchedSwitch::new(1_000, 0, 1, 2, 0, b"a", b"b").with_runq(4_000));
        let off = rt.build_dump("manual", None);
        assert!(!off.runq_measured, "off until the collector says otherwise");
        rt.set_runq_measured(true);
        let on = rt.build_dump("manual", None);
        assert!(on.runq_measured);
        assert_eq!(on.events[0].runq_ns, 4_000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bpf_status_defaults_to_not_attached_and_round_trips() {
        let dir = scratch("bpf-status");
        let mut rt = runtime_in(&dir, None);
        // Before any collector thread reports in: not attached, no reason yet.
        assert!(!rt.bpf_attached());
        assert_eq!(rt.bpf_error(), &None);
        rt.set_bpf_status(true, None);
        assert!(rt.bpf_attached());
        assert_eq!(rt.bpf_error(), &None);
        rt.set_bpf_status(false, Some("no blackbox-bpf.o found".into()));
        assert!(!rt.bpf_attached());
        assert_eq!(rt.bpf_error().as_deref(), Some("no blackbox-bpf.o found"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn timestamped_dumps_a_millisecond_apart_do_not_overwrite_each_other() {
        // A machine-wide stall can fire several triggers in the same second;
        // second-granular names would lose all but the first dump.
        let dir = scratch("dump-ms");
        let config = Config {
            dump: DumpConfig {
                dir: dir.clone(),
                keep_last: None,
                timestamped_names: true,
            },
            ..Config::default()
        };
        let mut rt = Runtime::new(
            HistoryRing::new(100, 30),
            PressureMonitor::new(vec![]),
            config,
        );
        let first = rt.build_dump("psi_cpu", Some("first"));
        let mut second = rt.build_dump("psi_memory", Some("second"));
        second.generated_unix_ns = first.generated_unix_ns + 1_000_000;
        let path_a = rt.write_dump(&first).unwrap();
        let path_b = rt.write_dump(&second).unwrap();
        assert_ne!(path_a, path_b, "1ms apart must be distinct names");
        assert!(path_a.exists() && path_b.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn retention_never_deletes_files_blackbox_did_not_write() {
        // A dump dir pointed at a shared place holds other people's JSON.
        let dir = scratch("retention-foreign");
        fs::write(dir.join("package.json"), "{}").unwrap();
        fs::write(dir.join("notes.json"), "{}").unwrap();
        fs::write(dir.join("blackbox-notes.json"), "{}").unwrap();
        assert!(is_blackbox_dump("blackbox-1670000000000-1.json"));
        assert!(!is_blackbox_dump("blackbox-123-backup.json"));
        let mut rt = runtime_in(&dir, Some(1));
        for _ in 0..3 {
            let dump = rt.build_dump("manual", None);
            rt.write_dump(&dump).unwrap();
        }
        assert!(dir.join("package.json").exists());
        assert!(dir.join("notes.json").exists());
        assert!(dir.join("blackbox-notes.json").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn same_millisecond_dumps_get_distinct_names() {
        let dir = scratch("dump-same-ms");
        let config = Config {
            dump: DumpConfig {
                dir: dir.clone(),
                keep_last: None,
                timestamped_names: true,
            },
            ..Config::default()
        };
        let mut rt = Runtime::new(
            HistoryRing::new(100, 30),
            PressureMonitor::new(vec![]),
            config,
        );
        let first = rt.build_dump("psi_cpu", None);
        let mut second = rt.build_dump("psi_io", None);
        second.generated_unix_ns = first.generated_unix_ns;
        let a = rt.write_dump(&first).unwrap();
        let b = rt.write_dump(&second).unwrap();
        assert_ne!(a, b, "a collision must not overwrite");
        assert!(a.exists() && b.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dumps_in_the_dump_dir_are_owner_only_and_leave_no_temp_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("dump-mode");
        let mut rt = runtime_in(&dir, None);
        let dump = rt.build_dump("manual", None);
        let path = rt.write_dump(&dump).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let names: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["blackbox.json".to_string()]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_explicit_output_replaces_a_symlink_instead_of_following_it() {
        let dir = scratch("dump-symlink");
        let victim = dir.join("victim");
        fs::write(&victim, "precious").unwrap();
        let target = dir.join("out.json");
        std::os::unix::fs::symlink(&victim, &target).unwrap();
        let mut rt = runtime_in(&dir.join("dumps"), None);
        rt.dump_to(Some(&target)).unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "precious");
        assert!(!fs::symlink_metadata(&target)
            .unwrap()
            .file_type()
            .is_symlink());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dump_wall_clock_tracks_the_monotonic_clock() {
        // The offset must be REALTIME - MONOTONIC, so "now" on the monotonic
        // clock maps to roughly the dump's own generation time.
        let dir = scratch("dump-clock");
        let rt = runtime_in(&dir, None);
        let dump = rt.build_dump("manual", None);
        let mono_now = super::monotonic_ns().unwrap();
        let mapped = dump.unix_ns(mono_now);
        let diff = mapped.abs_diff(dump.generated_unix_ns);
        assert!(diff < 1_000_000_000, "off by {diff}ns");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn metrics_snapshot_counts_every_dump_and_reads_the_window() {
        let dir = scratch("metrics");
        let mut rt = runtime_in(&dir, None);
        for i in 0..10u64 {
            rt.record_switch(
                SchedSwitch::new(i, 0, 1, 2, 0, b"a", b"b").with_runq(1_000 * (i as u32 + 1)),
            );
        }
        let (snap, waits) = rt.metrics_snapshot();
        assert_eq!(waits, None, "not measured: no waits copied");
        assert_eq!(snap.streams[0].recorded, 10);
        assert_eq!(snap.triggers.get("psi_io"), Some(&0));
        assert_eq!(snap.stacks_dropped, None);
        assert_eq!(snap.irq, None);

        rt.set_runq_measured(true);
        rt.note_dump_attempt("manual");
        rt.dump_to(None).unwrap();
        rt.note_dump_attempt("oom");
        rt.note_dump_failed();
        let (snap, waits) = rt.metrics_snapshot();
        assert_eq!(waits.map(|w| w.len()), Some(10));
        assert_eq!(snap.triggers.get("manual"), Some(&1));
        assert_eq!(snap.triggers.get("oom"), Some(&1));
        assert_eq!((snap.dumps_written, snap.dumps_failed), (1, 1));
        let _ = fs::remove_dir_all(&dir);
    }
}
