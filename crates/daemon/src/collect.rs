//! The two worker threads: BPF ring buffer drain and trigger polling.
//!
//! Both loops are built the same way on purpose: they wait on something with
//! a bounded timeout (or sleep in short slices) and re-check the process-wide
//! stop flag each time round, so SIGINT/SIGTERM shutdown is bounded to a few
//! hundred milliseconds without ever interrupting a syscall mid-work.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use blackbox_core::blockio::BlockIoEvent;
use blackbox_core::event::{KernelFrames, SchedSwitch, RUNQ_UNKNOWN};
use blackbox_core::lifecycle::LifecycleEvent;
use blackbox_core::oom;
use blackbox_core::psi;
use nix::errno::Errno;
use nix::poll::{poll, PollFd, PollFlags};
use std::os::fd::AsFd;

use crate::bpf::{describe_failure, load_scoped, set_cgroup_filter, CgroupMode, Loaded, Sources};
use crate::runtime::{persist, Runtime};

/// What the IPC thread and both workers share.
///
/// A plain std mutex: every critical section here is short (a batch push, a
/// status read, a window copy) and std's is dependency-free, which matters
/// more than fairness for three threads.
pub type SharedRuntime = Arc<Mutex<Runtime>>;

/// Process-wide stop flag, flipped by the signal handler and by main during
/// shutdown.
///
/// A static rather than an `Arc` because the signal handler that sets it
/// cannot capture anything — one global is simpler than two mechanisms that
/// could disagree about whether shutdown has begun.
static STOP: AtomicBool = AtomicBool::new(false);

/// Ask every loop to finish. Idempotent; safe to call from anywhere.
pub fn request_stop() {
    STOP.store(true, Ordering::SeqCst);
}

pub fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}

/// Take the runtime lock, tolerating poisoning.
///
/// Poison means some thread panicked mid-update. The fields served from here
/// (counters, history, status) are written one at a time, so the values stay
/// individually meaningful; serving a slightly-stale readout beats cascading
/// a panic and losing the daemon outright.
pub fn lock_runtime(runtime: &SharedRuntime) -> MutexGuard<'_, Runtime> {
    runtime.lock().unwrap_or_else(|e| e.into_inner())
}

/// Serialises dumps; see [`dump_now`].
static DUMP_GATE: Mutex<()> = Mutex::new(());

/// Take a dump without holding the runtime lock while it is written.
///
/// Three phases: copy the window out under the lock (cheap), build and write
/// the JSON with no lock held (the slow part), then re-take the lock briefly
/// to record the trigger for `status`. The collector keeps draining the
/// kernel ring buffer throughout, which matters because dumps happen exactly
/// when the machine is busiest.
///
/// The post-dump hook (`[hook]`) is started last, with neither the dump
/// gate nor the runtime lock held; starting it only spawns a thread.
pub fn dump_now(
    runtime: &SharedRuntime,
    reason: &str,
    detail: Option<&str>,
    requested: Option<&Path>,
) -> anyhow::Result<PathBuf> {
    let path = write_dump(runtime, reason, detail, requested)?;
    crate::hook::after_dump(runtime, &path, reason, detail);
    Ok(path)
}

fn write_dump(
    runtime: &SharedRuntime,
    reason: &str,
    detail: Option<&str>,
    requested: Option<&Path>,
) -> anyhow::Result<PathBuf> {
    // One dump at a time. Control connections are served concurrently, and
    // each dump copies the whole window: several at once would multiply the
    // daemon's memory exactly when the machine is short of it. This is not
    // the runtime lock, so recording continues while a dump waits here.
    let _one_at_a_time = DUMP_GATE.lock().unwrap_or_else(|e| e.into_inner());
    let (capture, dump_cfg) = {
        let mut rt = lock_runtime(runtime);
        rt.expire_history();
        rt.note_dump_attempt(reason);
        (rt.capture(reason, detail), rt.config().dump.clone())
    };
    let mut dump = capture.into_dump();
    if dump.cgroups_recorded {
        dump.cgroups = crate::cgroupfs::names(&dump.cgroup_ids());
    }
    let written = persist(&dump_cfg, &dump, requested);
    let mut rt = lock_runtime(runtime);
    match &written {
        Ok(_) => rt.note_trigger(&dump),
        Err(_) => rt.note_dump_failed(),
    }
    written
}

/// How often the kernel-side drop counters are read. They only matter for
/// status and dumps, so once a second is plenty.
const DROP_REFRESH: Duration = Duration::from_secs(1);

/// How long each wait blocks before the stop flag is re-checked. This is
/// also the idle wakeup rate, so it stays small but need not be tiny.
const IDLE_POLL_MS: u16 = 250;

/// How long events are left to accumulate in the ring buffer between drains.
///
/// Without this the collector traces itself in a loop: blocking in `poll` is
/// a `sched_switch`, that event makes the ring buffer readable, and the
/// collector is woken to read the record of its own sleep. On an idle 8-CPU
/// laptop that ran at about 247k sleeps/s, used 0.64 of a core, and flushed
/// the whole history window every half second.
///
/// 10 ms caps it at about 100 wakeups/s. The 8 MiB `EVENTS` buffer holds
/// about 116k basic or 87k process records including 8-byte headers.
/// It takes over 10M switches/s to fill it in that time.
const COALESCE: Duration = Duration::from_millis(10);

/// How often `[bpf].filter_cgroups` paths are resolved again. A restarted
/// service is recorded again at most this long after its new cgroup appears.
const CGROUP_REFRESH: Duration = Duration::from_millis(500);

/// How often interrupt time is sampled (`[bpf].irq`): the resolution of the
/// report's peak column and of the Perfetto counters.
const IRQ_SAMPLE: Duration = Duration::from_millis(250);

/// Record which configured cgroup paths do not exist, for `status`. Only
/// takes the lock when the answer changed.
fn note_missing_cgroups(runtime: &SharedRuntime, missing: &[String]) {
    let mut rt = lock_runtime(runtime);
    if rt.missing_cgroups() != missing {
        if !missing.is_empty() {
            eprintln!("blackboxd: selected cgroups not present (yet): {missing:?}");
        }
        rt.set_missing_cgroups(missing.to_vec());
    }
}

/// Events decoded before the runtime lock is taken to push them. Bounds how
/// long the collector can spend outside the lock (and how much it can hold)
/// even during a burst.
const MAX_BATCH: usize = 4096;

/// Load the BPF program, then drain the ring buffer into the history window
/// until the stop flag is set.
///
/// On any load/attach failure this returns after recording the reason on the
/// runtime — degraded mode, not a crash: status, manual dumps and PSI
/// triggers keep working, and `blackbox status` carries the explanation.
pub fn run_collector(runtime: SharedRuntime, object: PathBuf) {
    // The pid filter is fixed for the lifetime of the daemon; take it from the
    // config once so the load sees a stable picture.
    let cfg = lock_runtime(&runtime).config().bpf.clone();
    let filter_pids = &cfg.filter_pids;
    // Process scope and cgroup recording share the raw-tracepoint records.
    // Thread groups are kept only when a process filter asked for them: a
    // machine-wide trace with them would claim a scope it was not given.
    let scoped = !cfg.filter_tgids.is_empty();
    let cgroups = cfg.records_cgroups();
    let stacks = cfg.stacks;
    let process = scoped || cgroups || stacks;
    // Paths are resolved again while running: restarting a service removes
    // its cgroup and creates a new one with a new ID.
    let mut cgroup_ids = Vec::new();
    let mode = if cfg.filter_cgroups.is_empty() {
        if cgroups {
            CgroupMode::Record
        } else {
            CgroupMode::Off
        }
    } else {
        let (ids, missing) = crate::cgroupfs::resolve(&cfg.filter_cgroups);
        note_missing_cgroups(&runtime, &missing);
        cgroup_ids = ids.clone();
        CgroupMode::Filter(ids)
    };
    let Loaded {
        mut ebpf,
        events: mut ringbuf,
        mut lifecycle,
        drops,
        runq,
        mut block,
        irq,
        notes,
    } = match load_scoped(
        &object,
        filter_pids,
        &cfg.filter_tgids,
        mode,
        Sources {
            cmdlines: cfg.cmdlines,
            stacks,
            block_io: cfg.block_io,
            irq: cfg.irq,
        },
    ) {
        Ok(loaded) => loaded,
        Err(err) => {
            let reason = describe_failure(&err, &object);
            eprintln!("blackboxd: {reason}");
            lock_runtime(&runtime).set_bpf_status(false, Some(reason));
            return;
        }
    };
    let latency_enabled = {
        let mut rt = lock_runtime(&runtime);
        rt.set_bpf_status(true, None);
        rt.add_privilege_warnings(notes);
        rt.set_runq_measured(runq);
        rt.set_block_io_active(block.is_some());
        rt.set_irq_active(irq.is_some());
        rt.latency_enabled()
    };
    if !runq {
        eprintln!(
            "blackboxd: run-queue latency not measured ({} predates it, or the wakeup \
             tracepoints are unavailable); delays cover preempted tasks only",
            object.display()
        );
    }
    if latency_enabled && !runq {
        eprintln!(
            "blackboxd: [latency] is enabled but run-queue latency is not measured; \
             that trigger will never fire"
        );
    }
    if drops.is_none() {
        eprintln!(
            "blackboxd: {} has no DROPS map (older build); kernel-side drops will read 0",
            object.display()
        );
    }
    let mut last_drop_read = Instant::now();
    let mut last_cgroup_check = Instant::now();
    let mut cgroup_generation = 1;
    if !cfg.filter_cgroups.is_empty() {
        eprintln!(
            "blackboxd: recording only cgroups {:?} and below",
            cfg.filter_cgroups
        );
    } else if cgroups {
        eprintln!("blackboxd: recording each task's cgroup at every switch");
    }
    if stacks {
        eprintln!("blackboxd: recording the kernel stack of every task that blocks");
    }
    if block.is_some() {
        eprintln!("blackboxd: recording block I/O latency");
    }
    if irq.is_some() {
        eprintln!("blackboxd: sampling interrupt time every {IRQ_SAMPLE:?}");
    }
    // The previous reading and when it was taken; the first one is only a
    // baseline, since counters started before this daemon could too.
    let mut irq_last: Option<(u64, Vec<blackbox_core::irq::Counters>)> = None;
    if cgroups && !crate::cgroupfs::v2_mounted() {
        eprintln!(
            "blackboxd: no cgroup2 mount found; every task will be reported in the \
             root cgroup and paths cannot be resolved"
        );
    }
    if scoped {
        eprintln!(
            "blackboxd: collecting all threads of processes {:?} via {}",
            cfg.filter_tgids,
            object.display()
        );
    } else if process {
        eprintln!(
            "blackboxd: collecting sched_switch events via {} (process hooks)",
            object.display()
        );
    } else if filter_pids.is_empty() {
        eprintln!(
            "blackboxd: collecting sched_switch events via {}",
            object.display()
        );
    } else {
        eprintln!(
            "blackboxd: collecting sched_switch and lifecycle events for {} pid(s) ({:?}) via {}",
            filter_pids.len(),
            filter_pids,
            object.display()
        );
    }

    // `ebpf` is bound (not the bare `_` pattern, which would drop it
    // immediately): it owns the programs' links, so it must live until this
    // function returns. Dropping it at the end of the scope is what detaches
    // the tracepoints — shutdown = detach.
    let mut collected: u64 = 0;
    let mut lifecycle_collected: u64 = 0;
    let mut malformed: u64 = 0;
    let mut malformed_lifecycle: u64 = 0;

    // Set when a drain stopped at its batch cap with records possibly left.
    let mut backlog = false;
    let mut batch = Vec::with_capacity(MAX_BATCH);
    let mut lifecycle_batch: Vec<LifecycleEvent> = Vec::with_capacity(64);
    let mut block_batch: Vec<BlockIoEvent> = Vec::new();
    let mut malformed_block: u64 = 0;

    while !stop_requested() {
        // At the top of the loop, so no `continue` below can skip it. Skipped
        // only to catch up on a backlog.
        if !backlog {
            thread::sleep(COALESCE);
        }

        // Wait for data with a timeout so quiet systems still notice the stop
        // flag. aya's `RingBuf::next` is non-blocking with no blocking
        // variant, so poll(2) on the ring buffers' fds is the wait.
        // The `PollFd`s are scoped: they borrow the ring buffers, and the
        // drains below need mutable borrows, so the two must not coexist.
        let ready = {
            let mut fds = [
                PollFd::new(ringbuf.as_fd(), PollFlags::POLLIN),
                PollFd::new(lifecycle.as_fd(), PollFlags::POLLIN),
            ];
            poll(&mut fds, IDLE_POLL_MS).and_then(|n| {
                let failed = PollFlags::POLLERR | PollFlags::POLLHUP | PollFlags::POLLNVAL;
                if fds
                    .iter()
                    .any(|fd| fd.revents().is_some_and(|flags| flags.intersects(failed)))
                {
                    return Err(Errno::EIO);
                }
                Ok(n)
            })
        };
        match ready {
            // A signal interrupted poll; the loop head re-checks the flag.
            Err(Errno::EINTR) => continue,
            Err(err) => {
                let reason = format!("ring buffer poll failed: {err}");
                eprintln!("blackboxd: {reason}; stopping collection");
                lock_runtime(&runtime).set_bpf_status(false, Some(reason));
                break;
            }
            // Ready or timed out — try draining either way; an empty ring
            // costs one position comparison.
            Ok(_) => {}
        }

        // Decode into a local batch first, then lock once to push it. The
        // lock is never held while reading a ring buffer, and never once
        // per event.
        // Count discarded records toward the cap too. A stale object must
        // never keep us inside a drain indefinitely.
        let mut switches_read = 0;
        for _ in 0..MAX_BATCH {
            let Some(item) = ringbuf.next() else { break };
            switches_read += 1;
            let switch = if process {
                SchedSwitch::from_process_bytes(&item).map(|e| {
                    let e = if scoped { e } else { e.with_tgids(0, 0) };
                    if cgroups {
                        e
                    } else {
                        e.with_cgroups(0, 0)
                    }
                })
            } else {
                SchedSwitch::from_bytes(&item)
            };
            let frames = if stacks {
                SchedSwitch::kernel_stack(&item).unwrap_or_default()
            } else {
                KernelFrames::default()
            };
            match switch {
                // Without run-queue tracking those 4 bytes are undefined
                // padding from an older object, not a measurement.
                Some(event) if !runq => batch.push((event.with_runq(RUNQ_UNKNOWN), frames)),
                Some(event) => batch.push((event, frames)),
                None => {
                    malformed += 1;
                    if malformed == 1 {
                        // One loud warning, not one per record: the size
                        // cannot change mid-run, so the cause is a single
                        // stale object, not a stream of new problems.
                        eprintln!(
                            "blackboxd: sched_switch record of unexpected size discarded — \
                             {} may be a stale build (further discards only counted)",
                            object.display()
                        );
                    }
                }
            }
        }

        // Drain lifecycle events independently with the same work limit.
        let mut lifecycle_read = 0;
        for _ in 0..MAX_BATCH {
            let Some(item) = lifecycle.next() else { break };
            lifecycle_read += 1;
            match blackbox_core::lifecycle::decode_lifecycle(&item) {
                Some(mut event) => {
                    // Older objects used these bytes as padding, and only a
                    // process filter gives the group meaning.
                    if !scoped {
                        event.tgid = 0;
                    }
                    lifecycle_batch.push(event);
                }
                None => {
                    malformed_lifecycle += 1;
                    if malformed_lifecycle == 1 {
                        eprintln!(
                            "blackboxd: lifecycle record of unexpected size or kind discarded — \
                             {} may be a stale build (further discards only counted)",
                            object.display()
                        );
                    }
                }
            }
        }

        // Block completions: the ring is drained every pass, so it needs no
        // poll entry of its own.
        let mut block_read = 0;
        if let Some(ring) = block.as_mut() {
            for _ in 0..MAX_BATCH {
                let Some(item) = ring.next() else { break };
                block_read += 1;
                match BlockIoEvent::from_bytes(&item) {
                    Some(event) => block_batch.push(event),
                    None => {
                        malformed_block += 1;
                        if malformed_block == 1 {
                            eprintln!(
                                "blackboxd: block I/O record of unexpected size discarded — \
                                 {} may be a stale build (further discards only counted)",
                                object.display()
                            );
                        }
                    }
                }
            }
        }

        backlog =
            switches_read == MAX_BATCH || lifecycle_read == MAX_BATCH || block_read == MAX_BATCH;

        if let Some(map) = irq.as_ref() {
            let now = crate::runtime::monotonic_now();
            let due = irq_last
                .as_ref()
                .is_none_or(|(at, _)| now.saturating_sub(*at) >= IRQ_SAMPLE.as_nanos() as u64);
            if due {
                let counters = crate::bpf::read_irq(map);
                if let Some((at, before)) = irq_last.take() {
                    let sample = blackbox_core::irq::sample(now, now - at, &before, &counters);
                    lock_runtime(&runtime).record_irq(sample);
                }
                irq_last = Some((now, counters));
            }
        }

        if let Some(drops) = drops.as_ref() {
            if last_drop_read.elapsed() >= DROP_REFRESH {
                last_drop_read = Instant::now();
                let (sched, life, block_io) = crate::bpf::read_drops(drops);
                lock_runtime(&runtime).set_kernel_drops(sched, life, block_io);
            }
        }

        if !cfg.filter_cgroups.is_empty() && last_cgroup_check.elapsed() >= CGROUP_REFRESH {
            last_cgroup_check = Instant::now();
            let (ids, missing) = crate::cgroupfs::resolve(&cfg.filter_cgroups);
            if ids != cgroup_ids {
                cgroup_generation += 1;
                match set_cgroup_filter(&mut ebpf, &cgroup_ids, &ids, cgroup_generation) {
                    Ok(()) => {
                        eprintln!("blackboxd: selected cgroup IDs are now {ids:?}");
                        cgroup_ids = ids;
                    }
                    // Kept as is; the next check tries again.
                    Err(err) => eprintln!("blackboxd: cannot update the cgroup filter: {err:#}"),
                }
            }
            note_missing_cgroups(&runtime, &missing);
        }

        if batch.is_empty() && lifecycle_batch.is_empty() && block_batch.is_empty() {
            continue;
        }
        collected += batch.len() as u64;
        lifecycle_collected += lifecycle_batch.len() as u64;
        let mut rt = lock_runtime(&runtime);
        for (event, frames) in batch.drain(..) {
            if frames.len == 0 {
                rt.record_switch(event);
            } else {
                rt.record_switch_with_stack(event, frames.as_slice());
            }
        }
        for event in lifecycle_batch.drain(..) {
            rt.lifecycle_mut().push(event);
        }
        for event in block_batch.drain(..) {
            rt.record_block_io(event);
        }
    }

    // `ebpf` and the ring buffers drop here: detach, then close.
    eprintln!(
        "blackboxd: collector stopped ({collected} sched_switch and \
         {lifecycle_collected} lifecycle events recorded, {} malformed)",
        malformed + malformed_lifecycle
    );
}

/// Poll `/proc/pressure` and `/proc/vmstat` on the configured interval and
/// write a dump for every trigger that fires, until the stop flag is set.
///
/// PSI hysteresis lives entirely in `PressureMonitor` (consecutive samples,
/// re-arm only after the pressure recedes); this loop adds no debouncing of
/// its own so the configured semantics are the only ones in effect. OOM is a
/// discrete counter, so the only state is the previous `oom_kill` value, held
/// in `OomMonitor`.
pub fn run_triggers(runtime: SharedRuntime) {
    // Read once: the config is immutable for the daemon's lifetime (no
    // reload), and holding the lock just for this would be pointless.
    let (poll_interval_ms, oom_enabled, latency_enabled) = {
        let rt = lock_runtime(&runtime);
        (
            rt.config().pressure.poll_interval_ms,
            rt.oom_enabled(),
            rt.latency_enabled(),
        )
    };
    let poll_interval = Duration::from_millis(poll_interval_ms);
    eprintln!(
        "blackboxd: polling /proc/pressure{} every {}ms",
        if oom_enabled { " and /proc/vmstat" } else { "" },
        poll_interval.as_millis()
    );

    // Remember the first failure so a persistent one logs once instead of
    // once per poll (250ms spam would bury everything else).
    let mut psi_broken: Option<String> = None;
    let mut oom_broken: Option<String> = None;

    while !stop_requested() {
        // PSI first: it is the richer signal, and a PSI read failing must not
        // stop the OOM counter (the two proc files fail independently).
        match psi::read_snapshot(Path::new("/proc")) {
            Ok(snapshot) => {
                if let Some(previous) = psi_broken.take() {
                    eprintln!("blackboxd: PSI reads recovered (was failing: {previous})");
                }
                // Short lock for evaluation, then one lock per dump, so a
                // status request only waits for the dump being written right
                // now, not all of them.
                //
                // Nothing in this arm may `continue`: the sleep lives at the
                // bottom of the loop, so continuing here would skip it and spin
                // the poller at full speed (reading /proc/pressure and taking
                // the runtime lock in a tight loop). An empty `fired` is the
                // common case and is simply a no-op `for`.
                let fired = lock_runtime(&runtime).observe_psi(&snapshot);
                for trigger in fired {
                    let detail = trigger.describe();
                    match dump_now(&runtime, &trigger.reason(), Some(&detail), None) {
                        Ok(path) => eprintln!(
                            "blackboxd: PSI trigger {} fired, wrote {}",
                            trigger.reason(),
                            path.display()
                        ),
                        Err(err) => eprintln!(
                            "blackboxd: PSI trigger {} fired but the dump failed: {err:#}",
                            trigger.reason()
                        ),
                    }
                }
            }
            Err(err) => {
                if psi_broken.is_none() {
                    eprintln!(
                        "blackboxd: cannot read /proc/pressure, no pressure triggers until \
                         it recovers: {err}"
                    );
                }
                psi_broken = Some(err.to_string());
            }
        }

        // OOM is independent of PSI, so a failing /proc/pressure must not
        // silence it. Same no-`continue` rule as above.
        if oom_enabled {
            match oom::read_oom_kill(Path::new("/proc")) {
                Ok(total) => {
                    if let Some(previous) = oom_broken.take() {
                        eprintln!(
                            "blackboxd: OOM counter reads recovered (was failing: {previous})"
                        );
                    }
                    let fired = lock_runtime(&runtime).observe_oom(total);
                    if let Some(fired) = fired {
                        let detail = fired.describe();
                        match dump_now(&runtime, &fired.reason(), Some(&detail), None) {
                            Ok(path) => {
                                eprintln!("blackboxd: OOM trigger fired, wrote {}", path.display())
                            }
                            Err(err) => eprintln!(
                                "blackboxd: OOM trigger fired but the dump failed: {err:#}"
                            ),
                        }
                    }
                }
                Err(err) => {
                    if oom_broken.is_none() {
                        eprintln!(
                            "blackboxd: cannot read the OOM counter, no OOM triggers until \
                             it recovers: {err}"
                        );
                    }
                    oom_broken = Some(err.to_string());
                }
            }
        }

        // Fed by the collector, so without BPF there are no waits and this
        // never fires. Bound with `let` first: `dump_now` takes the lock again.
        if latency_enabled {
            let fired = lock_runtime(&runtime).observe_latency();
            if let Some(fired) = fired {
                let detail = fired.describe();
                match dump_now(&runtime, &fired.reason(), Some(&detail), None) {
                    Ok(path) => eprintln!(
                        "blackboxd: latency trigger fired ({detail}), wrote {}",
                        path.display()
                    ),
                    Err(err) => {
                        eprintln!("blackboxd: latency trigger fired but the dump failed: {err:#}")
                    }
                }
            }
        }

        sleep_until_stop(poll_interval);
    }
    eprintln!("blackboxd: trigger poller stopped");
}

/// Sleep for `total`, waking early only to check the stop flag.
///
/// Sliced rather than one sleep because a configured poll interval can be as
/// long as 10s, and shutdown should not inherit that latency.
pub(crate) fn sleep_until_stop(total: Duration) {
    let deadline = Instant::now() + total;
    while !stop_requested() {
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        thread::sleep((deadline - now).min(Duration::from_millis(50)));
    }
}
