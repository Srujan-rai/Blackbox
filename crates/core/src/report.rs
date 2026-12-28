//! The text summary printed by `blackbox report`.
//!
//! Ordered by how fast it answers the question someone actually has, which is
//! usually "what was it doing?". So: what triggered this, is the trace complete
//! enough to trust, who was eating the CPU, and who was starved. Everything else
//! is below the fold.

use crate::event::printable;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::dump::{add_ns, sum_ns, Dump, Lifetimes};
use crate::oncpu::{OnCpuSlice, TaskGap};

/// How much detail to print.
#[derive(Clone, Copy, Debug)]
pub struct ReportOptions {
    /// Rows in each ranked table.
    pub top: usize,
    /// Per-CPU breakdown instead of a single ranking.
    pub per_cpu: bool,
}

impl Default for ReportOptions {
    fn default() -> Self {
        Self {
            top: 10,
            per_cpu: false,
        }
    }
}

pub fn render_report(dump: &Dump) -> String {
    render_report_with(dump, ReportOptions::default())
}

pub fn render_report_with(dump: &Dump, opts: ReportOptions) -> String {
    let mut out = String::new();
    let slices = dump.slices();
    let filtered = dump.scoped();

    header(&mut out, dump);
    integrity(&mut out, dump, &slices);
    if !dump.filter_tgids.is_empty() {
        process_totals(&mut out, &slices);
    }
    let lifetimes = dump.lifetimes();
    top_consumers(&mut out, &slices, &lifetimes, opts, filtered);
    if dump.cgroups_recorded {
        cgroup_table(&mut out, dump, &slices, opts);
    }
    runq_latency(&mut out, dump, &lifetimes, opts);
    gap_tables(&mut out, dump, &lifetimes, opts);
    if dump.block_io_recorded {
        block_io_table(&mut out, dump);
    }
    if dump.irq_recorded {
        irq_table(&mut out, dump, opts);
    }
    lifecycle_section(&mut out, dump, opts);
    if opts.per_cpu {
        per_cpu_table(&mut out, &slices, filtered);
    }

    out
}

fn header(out: &mut String, dump: &Dump) {
    rule(out, "blackbox trace");
    kv(out, "generated", &format_wall(dump.generated_unix_ns));
    kv(out, "trigger", &dump.trigger.reason);
    kv(out, "detail", &dump.trigger.detail);
    if !dump.filter_tgids.is_empty() {
        kv(
            out,
            "scope",
            &format!("all threads of process(es) {:?}", dump.filter_tgids),
        );
    }
    if !dump.filter_cgroups.is_empty() {
        let paths: Vec<_> = dump.filter_cgroups.iter().map(|p| printable(p)).collect();
        kv(
            out,
            "scope",
            &format!("cgroups {} and below", paths.join(", ")),
        );
    }
    if !dump.filter_pids.is_empty() {
        kv(
            out,
            "scope",
            &format!("filtered to pids {:?}", dump.filter_pids),
        );
    }
    kv(
        out,
        "window",
        &format!("{:.3}s", ns_to_s(dump.window.span_ns)),
    );
    // An empty window has 0/0 monotonic endpoints, which would "cover" the
    // boot instant; there is no real interval to date.
    let has_window = !(dump.events.is_empty() && dump.lifecycle.is_empty());
    if !dump.window.truncated && has_window {
        kv(
            out,
            "covering",
            &format!(
                "{} to {}",
                format_wall(dump.window.start_unix_ns),
                format_wall(dump.window.end_unix_ns)
            ),
        );
    }
    kv(
        out,
        "host",
        &format!("{} ({})", dump.host.hostname, dump.host.kernel),
    );
    out.push('\n');
}

/// State plainly whether the numbers below can be trusted.
fn integrity(out: &mut String, dump: &Dump, slices: &[OnCpuSlice]) {
    rule(out, "completeness");
    kv(out, "events", &dump.overhead.events_recorded.to_string());
    kv(out, "on-cpu slices", &slices.len().to_string());
    // Always state the loss position: "no drops" is only reassuring if the
    // reader can see the line was considered and came back clean.
    if dump.overhead.events_dropped_kernel > 0 {
        let dropped = dump.overhead.events_dropped_kernel;
        // Both drops and evictions are cumulative since attachment.
        let seen = dropped
            .saturating_add(dump.overhead.events_recorded)
            .saturating_add(dump.overhead.events_evicted);
        let pct = (dropped as f64 / seen as f64) * 100.0;
        kv(
            out,
            "kernel drops",
            &format!(
                "{dropped} ({pct:.1}% of events seen since attachment) WARNING: totals may be incomplete"
            ),
        );
    } else {
        kv(out, "kernel drops", "0");
    }
    if dump.overhead.events_evicted > 0 {
        kv(
            out,
            "history evicted",
            &dump.overhead.events_evicted.to_string(),
        );
    }
    if dump.overhead.lifecycle_recorded > 0 {
        kv(
            out,
            "lifecycle events",
            &dump.overhead.lifecycle_recorded.to_string(),
        );
    }
    if dump.overhead.lifecycle_evicted > 0 {
        kv(
            out,
            "lifecycle evicted",
            &dump.overhead.lifecycle_evicted.to_string(),
        );
    }
    if dump.overhead.lifecycle_dropped_kernel > 0 {
        kv(
            out,
            "lifecycle drops",
            &format!(
                "{} WARNING: fork, exec or exit events lost since attachment",
                dump.overhead.lifecycle_dropped_kernel
            ),
        );
    }
    if dump.overhead.block_io_dropped_kernel > 0 {
        kv(
            out,
            "block i/o drops",
            &format!(
                "{} WARNING: completed requests lost since attachment",
                dump.overhead.block_io_dropped_kernel
            ),
        );
    }
    if dump.window.truncated {
        kv(
            out,
            "window",
            "truncated by max_events: older history within max_seconds was discarded",
        );
    }
    // The window spans both event streams. On a busy machine the event cap can
    // leave a fraction of a second of switches next to many seconds of (rare)
    // lifecycle events, and the analysis below only covers the former.
    if let (Some(first), Some(last)) = (dump.events.first(), dump.events.last()) {
        let covered = last.ts_ns.saturating_sub(first.ts_ns);
        if covered < dump.window.span_ns / 10 * 9 {
            kv(
                out,
                "switch history",
                &format!(
                    "only {:.3}s of the {:.3}s window has context switches",
                    ns_to_s(covered),
                    ns_to_s(dump.window.span_ns)
                ),
            );
        }
    }
    if dump.events.is_empty() {
        kv(out, "note", "no events were retained in this window");
    }
    out.push('\n');
}

// Keep the same thread label in every table. A recycled TID in another
// selected process must never contribute to the first process's totals.
fn task_label(tgid: u32, tid: u32) -> String {
    if tgid == 0 {
        format!("pid {tid:<8}")
    } else {
        format!("tgid {tgid:<8} tid {tid:<8}")
    }
}

fn process_totals(out: &mut String, slices: &[OnCpuSlice]) {
    rule(out, "CPU by process");
    let mut totals = std::collections::BTreeMap::<u32, u64>::new();
    for slice in slices {
        add_ns(totals.entry(slice.tgid).or_default(), slice.duration_ns());
    }
    if totals.is_empty() {
        out.push_str("  no on-cpu activity recorded\n");
    }
    for (tgid, ns) in totals {
        out.push_str(&format!("  {:>10}  tgid {tgid}\n", fmt_dur(ns)));
    }
    out.push('\n');
}

fn top_consumers(
    out: &mut String,
    slices: &[OnCpuSlice],
    lifetimes: &Lifetimes,
    opts: ReportOptions,
    filtered: bool,
) {
    rule(out, "top cpu consumers");
    // A filtered recording only observes time for the selected tasks.
    // Otherwise include idle in the denominator and report it separately.
    let capacity_ns = sum_ns(slices.iter().map(OnCpuSlice::duration_ns));
    let idle_ns = sum_ns(
        slices
            .iter()
            .filter(|s| s.is_idle())
            .map(OnCpuSlice::duration_ns),
    );
    let pct_of = |ns: u64| {
        if capacity_ns == 0 {
            0.0
        } else {
            (ns as f64 / capacity_ns as f64) * 100.0
        }
    };

    // Slices are chronological, so a task that exec'd is named by the
    // program it became, not the shell it was forked as. A pid handed to a
    // new task within the window is a separate row.
    let mut totals: HashMap<(u32, u32, usize), (&str, u64)> = HashMap::new();
    for s in slices.iter().filter(|s| !s.is_idle()) {
        let owner = lifetimes.at(s.pid, s.start_ns);
        let e = totals.entry((s.tgid, s.pid, owner)).or_insert((&s.comm, 0));
        e.0 = &s.comm;
        add_ns(&mut e.1, s.duration_ns());
    }
    let mut rows: Vec<_> = totals
        .into_iter()
        .map(|(pid, (comm, ns))| (pid, comm, ns))
        .collect();
    // pid breaks ties so the same dump always renders the same report.
    rows.sort_by_key(|r| (Reverse(r.2), r.0));

    if capacity_ns == 0 {
        out.push_str("  no on-cpu activity recorded\n\n");
        return;
    }
    if filtered {
        out.push_str("  share of CPU time recorded for the selected tasks\n\n");
    } else {
        out.push_str(&format!(
            "  cpu busy {:.1}%, idle {:.1}% of observed cpu time\n\n",
            100.0 - pct_of(idle_ns),
            pct_of(idle_ns)
        ));
    }
    for ((tgid, tid, _), comm, ns) in rows.iter().take(opts.top) {
        let task = task_label(*tgid, *tid);
        let comm = printable(comm);
        out.push_str(&format!(
            "  {:6.2}%  {:>10}  {task} {comm}\n",
            pct_of(*ns),
            fmt_dur(*ns)
        ));
    }
    if rows.len() > opts.top {
        out.push_str(&format!("  ... and {} more\n", rows.len() - opts.top));
    }
    out.push('\n');
}

/// CPU time and run-queue waits per cgroup: which service or container the
/// busy and the starved tasks belong to. A task's cgroup is taken at each
/// switch-in, so a task moved mid-window is counted where it ran.
fn cgroup_table(out: &mut String, dump: &Dump, slices: &[OnCpuSlice], opts: ReportOptions) {
    rule(out, "cpu by cgroup");
    #[derive(Default)]
    struct Row {
        cpu_ns: u64,
        waits: Vec<u64>,
    }
    let mut rows: HashMap<u64, Row> = HashMap::new();
    for s in slices.iter().filter(|s| !s.is_idle()) {
        add_ns(
            &mut rows.entry(s.cgroup).or_default().cpu_ns,
            s.duration_ns(),
        );
    }
    if dump.runq_measured {
        for e in &dump.events {
            // Same rule as the run-queue section: measured, and a tracked task.
            if e.runq_ns != crate::event::RUNQ_UNKNOWN
                && dump.tracks(e.next_pid, e.next_tgid, e.next_cgroup)
            {
                let waits = &mut rows.entry(e.next_cgroup).or_default().waits;
                waits.push(u64::from(e.runq_ns));
            }
        }
    }
    let busy = sum_ns(rows.values().map(|r| r.cpu_ns));
    if busy == 0 && rows.values().all(|r| r.waits.is_empty()) {
        out.push_str("  no on-cpu activity recorded\n\n");
        return;
    }
    let mut rows: Vec<(u64, Row)> = rows.into_iter().collect();
    rows.sort_by_key(|(id, r)| (Reverse(r.cpu_ns), *id));
    out.push_str(&format!(
        "  {:>7}  {:>10}  {:>10}  {:>10}  cgroup\n",
        "busy", "cpu", "wait p99", "wait max"
    ));
    for (id, row) in rows.iter_mut().take(opts.top) {
        row.waits.sort_unstable();
        let (p99, max) = match row.waits.last() {
            Some(&max) => (fmt_wait(percentile(&row.waits, 99.0)), fmt_wait(max)),
            None => ("-".to_string(), "-".to_string()),
        };
        let share = if busy == 0 {
            0.0
        } else {
            row.cpu_ns as f64 * 100.0 / busy as f64
        };
        let name = match (*id, dump.cgroup_path(*id)) {
            (0, _) => "(unknown)".to_string(),
            (_, Some(path)) => printable(path).into_owned(),
            (id, None) => format!("cgroup {id} (removed before the dump)"),
        };
        out.push_str(&format!(
            "  {share:6.2}%  {:>10}  {p99:>10}  {max:>10}  {name}\n",
            fmt_dur(row.cpu_ns)
        ));
    }
    if rows.len() > opts.top {
        out.push_str(&format!("  ... and {} more\n", rows.len() - opts.top));
    }
    out.push_str("  busy is the share of non-idle cpu time\n\n");
}

/// Run-queue latency as measured in BPF: for every switch-in, how long the
/// task had been runnable. This is the distribution `runqlat` shows, and the
/// one number that answers "was the box starved for CPU?".
fn runq_latency(out: &mut String, dump: &Dump, lifetimes: &Lifetimes, opts: ReportOptions) {
    if dump.events.is_empty() {
        return;
    }
    rule(out, "run-queue latency");
    if !dump.runq_measured {
        out.push_str(
            "  not measured: this trace was recorded without the wakeup tracepoints\n  \
             (an older BPF object), so woken tasks' waits count as blocked time below\n\n",
        );
        return;
    }

    let mut waits: Vec<u64> = Vec::new();
    // pid -> (comm, total, count, max)
    let mut per_task = HashMap::new();
    for e in &dump.events {
        if e.runq_ns == crate::event::RUNQ_UNKNOWN
            || !dump.tracks(e.next_pid, e.next_tgid, e.next_cgroup)
        {
            continue;
        }
        let w = u64::from(e.runq_ns);
        waits.push(w);
        let owner = lifetimes.at(e.next_pid, e.ts_ns);
        let t = per_task.entry((e.next_tgid, e.next_pid, owner)).or_insert((
            e.next_comm.as_str(),
            0u64,
            0u64,
            0u64,
        ));
        t.0 = e.next_comm.as_str();
        add_ns(&mut t.1, w);
        t.2 += 1;
        t.3 = t.3.max(w);
    }
    if waits.is_empty() {
        out.push_str("  no switch-ins with a measured wait in this window\n\n");
        return;
    }
    waits.sort_unstable();

    out.push_str(&format!(
        "  time from wakeup or preemption until running, {} switch-ins measured\n\n",
        waits.len()
    ));
    let max = *waits.last().expect("non-empty");
    out.push_str(&format!(
        "  p50 {:>8}   p90 {:>8}   p99 {:>8}   max {}\n\n",
        fmt_wait(percentile(&waits, 50.0)),
        fmt_wait(percentile(&waits, 90.0)),
        fmt_wait(percentile(&waits, 99.0)),
        fmt_wait(max),
    ));

    // Decade buckets: the shape (a fat tail past 1ms) matters more here than
    // resolution, and six rows fit any terminal.
    const BUCKETS: [(u64, &str); 6] = [
        (10_000, "< 10us"),
        (100_000, "10-100us"),
        (1_000_000, "100us-1ms"),
        (10_000_000, "1-10ms"),
        (100_000_000, "10-100ms"),
        (u64::MAX, ">= 100ms"),
    ];
    let mut counts = [0u64; BUCKETS.len()];
    for w in &waits {
        let i = BUCKETS
            .iter()
            .position(|(limit, _)| w < limit)
            .unwrap_or(BUCKETS.len() - 1);
        counts[i] += 1;
    }
    let peak = counts.iter().copied().max().unwrap_or(1).max(1);
    for ((_, label), n) in BUCKETS.iter().zip(counts) {
        // Any non-empty bucket gets at least one mark, so a rare tail is
        // never drawn as nothing.
        let width = if n == 0 {
            0
        } else {
            ((n * 30).div_ceil(peak)).max(1) as usize
        };
        out.push_str(&format!("  {label:>10}  {:<30} {n}\n", "#".repeat(width)));
    }
    out.push('\n');

    out.push_str("  most time waiting for a cpu\n\n");
    let mut rows: Vec<_> = per_task.into_iter().collect();
    rows.sort_by_key(|(pid, t)| (Reverse(t.1), *pid));
    for ((tgid, tid, _), (comm, total, count, worst)) in rows.iter().take(opts.top) {
        let task = task_label(*tgid, *tid);
        let comm = printable(comm);
        out.push_str(&format!(
            "  {:>10}  {task} {comm}  ({count} waits, worst {})\n",
            fmt_dur(*total),
            fmt_wait(*worst)
        ));
    }
    if rows.len() > opts.top {
        out.push_str(&format!("  ... and {} more\n", rows.len() - opts.top));
    }
    out.push('\n');
}

/// A run-queue wait for display. The BPF side saturates waits at `u32::MAX`
/// ns (about 4.29 s), so any statistic that lands on that value is a lower
/// bound and says so with `>=`, whichever percentile it is.
pub(crate) fn fmt_wait(ns: u64) -> String {
    if ns >= u64::from(crate::event::RUNQ_SATURATED) {
        format!(">={}", fmt_dur(ns))
    } else {
        fmt_dur(ns)
    }
}

/// Nearest-rank percentile of an ascending, non-empty slice.
pub(crate) fn percentile(sorted: &[u64], pct: f64) -> u64 {
    let rank = ((pct / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

fn gap_tables(out: &mut String, dump: &Dump, lifetimes: &Lifetimes, opts: ReportOptions) {
    #[derive(Default)]
    struct Blocked<'a> {
        comm: &'a str,
        total_ns: u64,
        uninterruptible_ns: u64,
    }
    let mut totals: HashMap<(u32, u32, usize), Blocked> = HashMap::new();
    let mut runnable = Vec::new();
    // stack id -> (blocked ns, gaps, ns per task)
    let mut by_stack: ByStack = HashMap::new();
    for (gap, previous) in dump.gaps_with_state() {
        let state = previous.map(|e| e.prev_state);
        if let Some(stack) = previous.map(|e| e.prev_stack).filter(|&s| s != 0) {
            if !gap.runnable {
                let row = by_stack.entry(stack).or_default();
                add_ns(&mut row.0, gap.duration_ns());
                row.1 += 1;
                add_ns(
                    row.2.entry((gap.tgid, gap.pid, gap.comm)).or_default(),
                    gap.duration_ns(),
                );
            }
        }
        if gap.runnable {
            runnable.push(gap);
        } else {
            let owner = lifetimes.at(gap.pid, gap.end_ns);
            let row = totals.entry((gap.tgid, gap.pid, owner)).or_default();
            row.comm = gap.comm;
            add_ns(&mut row.total_ns, gap.duration_ns());
            if state == Some(crate::event::TASK_UNINTERRUPTIBLE) {
                add_ns(&mut row.uninterruptible_ns, gap.duration_ns());
            }
        }
    }
    // Only the top N waits need sorting. Blocked gaps are already aggregated.
    let key = |g: &TaskGap<&str>| (Reverse(g.duration_ns()), g.pid, g.start_ns);
    if runnable.len() > opts.top {
        runnable.select_nth_unstable_by_key(opts.top, key);
        runnable.truncate(opts.top);
    }
    runnable.sort_unstable_by_key(key);

    rule(out, "longest scheduler delays");
    if dump.runq_measured {
        out.push_str(
            "  time a runnable task spent waiting for a cpu, after a wakeup or preemption\n\n",
        );
    } else {
        out.push_str("  time a preempted task spent waiting to get its cpu back\n\n");
    }
    if runnable.is_empty() && opts.top > 0 {
        out.push_str("  none recorded\n");
    }
    for g in runnable {
        out.push_str(&format!(
            "  {:>10}  {} {}\n",
            fmt_dur(g.duration_ns()),
            task_label(g.tgid, g.pid),
            printable(g.comm)
        ));
    }
    out.push('\n');

    rule(out, "most blocked time");
    out.push_str("  time tasks spent blocked, i.e. waiting on something other than a cpu\n\n");
    let mut rows: Vec<_> = totals.into_iter().collect();
    rows.sort_unstable_by_key(|(pid, row)| (Reverse(row.total_ns), *pid));
    if rows.is_empty() {
        out.push_str("  none recorded\n\n");
        return;
    }
    for ((tgid, tid, _), row) in rows.iter().take(opts.top) {
        let task = task_label(*tgid, *tid);
        let comm = printable(row.comm);
        out.push_str(&format!("  {:>10}  {task} {comm}", fmt_dur(row.total_ns)));
        if row.uninterruptible_ns > 0 {
            out.push_str(&format!(
                "  ({} in uninterruptible sleep, D state)",
                fmt_dur(row.uninterruptible_ns)
            ));
        }
        out.push('\n');
    }
    out.push('\n');
    if dump.stacks_recorded {
        stack_table(out, dump, by_stack, opts);
    }
}

/// Per kernel stack: blocked ns, sleeps, and blocked ns per (tgid, pid, comm).
type ByStack<'a> = HashMap<u32, (u64, u64, HashMap<(u32, u32, &'a str), u64>)>;

/// Interrupt time per CPU over the window, with its worst interval.
fn irq_table(out: &mut String, dump: &Dump, opts: ReportOptions) {
    #[derive(Default)]
    struct Row {
        total: crate::irq::IrqCpu,
        /// Highest share of one interval, and when it ended.
        peak: f64,
        peak_ts: u64,
    }
    rule(out, "interrupt time");
    let span = sum_ns(dump.irq.iter().map(|s| s.interval_ns));
    out.push_str("  share of each cpu spent in device interrupt handlers and softirqs\n\n");
    let mut rows: BTreeMap<u32, Row> = BTreeMap::new();
    for sample in &dump.irq {
        for c in &sample.cpus {
            let row = rows.entry(c.cpu).or_default();
            row.total.cpu = c.cpu;
            add_ns(&mut row.total.hardirq_ns, c.hardirq_ns);
            for (sum, ns) in row.total.softirq_ns.iter_mut().zip(c.softirq_ns) {
                add_ns(sum, ns);
            }
            let share = c.total() as f64 / sample.interval_ns as f64;
            if share > row.peak {
                row.peak = share;
                row.peak_ts = sample.ts_ns;
            }
        }
    }
    if rows.is_empty() || span == 0 {
        out.push_str("  none recorded\n\n");
        return;
    }
    let pct = |ns: u64| 100.0 * ns as f64 / span as f64;
    let mut rows: Vec<Row> = rows.into_values().collect();
    rows.sort_unstable_by_key(|r| (Reverse(r.total.total()), r.total.cpu));
    out.push_str(&format!(
        "  {:>5} {:>8} {:>8}  {:<16} {:>9}  {}\n",
        "cpu", "hardirq", "softirq", "busiest softirq", "peak", "peak at"
    ));
    for row in rows.into_iter().take(opts.top) {
        let busiest = row
            .total
            .busiest_softirq()
            .map(|(name, ns)| format!("{name} {:.1}%", pct(ns)))
            .unwrap_or_else(|| "-".into());
        let interval = dump.irq.first().map_or(0, |s| s.interval_ns);
        out.push_str(&format!(
            "  {:>5} {:>7.1}% {:>7.1}%  {:<16} {:>8.1}%  {} ({} interval)\n",
            row.total.cpu,
            pct(row.total.hardirq_ns),
            pct(row.total.softirq_total()),
            busiest,
            row.peak * 100.0,
            format_wall(dump.unix_ns(row.peak_ts)),
            fmt_dur(interval),
        ));
    }
    out.push('\n');
}

/// Block I/O latency per device and operation.
fn block_io_table(out: &mut String, dump: &Dump) {
    use crate::blockio::BlockOp;
    rule(out, "block i/o latency");
    out.push_str("  issue to completion, per device and operation\n\n");
    let mut rows: BTreeMap<(String, BlockOp), (Vec<u64>, u64, u64)> = BTreeMap::new();
    for io in &dump.block_io {
        let row = rows
            .entry((dump.block_device_name(io.dev), io.op()))
            .or_default();
        row.0.push(io.latency_ns);
        add_ns(&mut row.1, io.bytes());
        row.2 += u64::from(io.error != 0);
    }
    if rows.is_empty() {
        out.push_str("  none recorded\n\n");
        return;
    }
    out.push_str(&format!(
        "  {:<14} {:<8} {:>8} {:>10} {:>9} {:>9} {:>9}\n",
        "device", "op", "count", "bytes", "p50", "p99", "max"
    ));
    for ((device, op), (mut lat, bytes, errors)) in rows {
        lat.sort_unstable();
        out.push_str(&format!(
            "  {:<14} {:<8} {:>8} {:>10} {:>9} {:>9} {:>9}",
            printable(&device),
            op.name(),
            lat.len(),
            fmt_bytes(bytes),
            fmt_dur(percentile(&lat, 50.0)),
            fmt_dur(percentile(&lat, 99.0)),
            fmt_dur(*lat.last().unwrap_or(&0)),
        ));
        if errors > 0 {
            out.push_str(&format!("  {errors} failed"));
        }
        out.push('\n');
    }
    out.push('\n');
}

fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if n < 1024 {
        return format!("{n}B");
    }
    let mut v = n as f64 / 1024.0;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    format!("{v:.1}{}", UNITS[unit])
}

/// Kernel frames shown per stack, after the scheduler's own.
const STACK_FRAMES_SHOWN: usize = 6;

fn stack_table(out: &mut String, dump: &Dump, by_stack: ByStack, opts: ReportOptions) {
    rule(out, "blocked time by kernel stack");
    out.push_str("  where in the kernel tasks went to sleep, innermost frame first\n\n");
    let mut rows: Vec<_> = by_stack.into_iter().collect();
    rows.sort_unstable_by_key(|(id, (ns, _, _))| (Reverse(*ns), *id));
    if rows.is_empty() {
        out.push_str("  none recorded\n\n");
        return;
    }
    for (id, (ns, count, tasks)) in rows.into_iter().take(opts.top) {
        let mut tasks: Vec<_> = tasks.into_iter().collect();
        tasks.sort_unstable_by_key(|((tgid, pid, _), ns)| (Reverse(*ns), *tgid, *pid));
        let ((tgid, pid, comm), _) = tasks[0];
        let others = match tasks.len() - 1 {
            0 => String::new(),
            1 => " and 1 other task".into(),
            n => format!(" and {n} other tasks"),
        };
        out.push_str(&format!(
            "  {:>10}  {count} sleep{}, mostly {} {}{others}\n",
            fmt_dur(ns),
            if count == 1 { "" } else { "s" },
            task_label(tgid, pid).trim_end(),
            printable(comm),
        ));
        let frames = dump.stack(id).unwrap_or_default();
        let shown: Vec<_> = frames
            .iter()
            .skip_while(|f| crate::stacks::is_scheduler_frame(f))
            .take(STACK_FRAMES_SHOWN)
            .collect();
        if shown.is_empty() {
            out.push_str("              (no symbols: kernel addresses were hidden)\n");
        }
        for f in shown {
            out.push_str(&format!("              {}\n", printable(f)));
        }
    }
    out.push('\n');
}

fn per_cpu_table(out: &mut String, slices: &[OnCpuSlice], filtered: bool) {
    rule(out, "per-cpu");
    // Every CPU is listed: --top limits rankings, and silently dropping
    // CPUs past 16 on a large box would hide the hot one.
    // (busy, observed): idle-task time counts toward what was observed on the
    // CPU but not toward busy, otherwise every CPU reads as 100% busy.
    let mut per: HashMap<u32, (u64, u64)> = HashMap::new();
    for s in slices {
        let e = per.entry(s.cpu).or_default();
        add_ns(&mut e.1, s.duration_ns());
        if !s.is_idle() {
            add_ns(&mut e.0, s.duration_ns());
        }
    }
    let mut rows: Vec<(u32, (u64, u64))> = per.into_iter().collect();
    rows.sort_by_key(|(cpu, _)| *cpu);
    for (cpu, (busy, observed)) in rows.iter() {
        if filtered {
            out.push_str(&format!(
                "  cpu {cpu:<4} {:>10} on selected tasks\n",
                fmt_dur(*busy)
            ));
            continue;
        }
        let pct = if *observed == 0 {
            0.0
        } else {
            (*busy as f64 / *observed as f64) * 100.0
        };
        out.push_str(&format!(
            "  cpu {cpu:<4} {:>10} busy  {pct:5.1}%\n",
            fmt_dur(*busy)
        ));
    }
    out.push('\n');
}

/// The fork/exec/exit events in the window, most recent first.
///
/// Deliberately the last section: the numbers above it are the answer to "what
/// was it doing?", while this is the answer to "what changed around the stall?".
fn lifecycle_section(out: &mut String, dump: &Dump, opts: ReportOptions) {
    if dump.lifecycle.is_empty() {
        return;
    }
    rule(out, "process lifecycle");
    out.push_str("  fork / exec / exit observed in the window (most recent first)\n");
    let counts = dump
        .lifecycle
        .iter()
        .fold((0usize, 0usize, 0usize), |acc, e| match e.kind {
            crate::lifecycle::LifecycleKind::Fork => (acc.0 + 1, acc.1, acc.2),
            crate::lifecycle::LifecycleKind::Exec => (acc.0, acc.1 + 1, acc.2),
            crate::lifecycle::LifecycleKind::Exit => (acc.0, acc.1, acc.2 + 1),
        });
    kv(
        out,
        "counts",
        &format!("{} fork, {} exec, {} exit", counts.0, counts.1, counts.2),
    );
    out.push('\n');
    for event in dump.lifecycle.iter().rev().take(opts.top) {
        out.push_str(&format!("  {}\n", event.describe()));
    }
    if dump.lifecycle.len() > opts.top {
        out.push_str(&format!(
            "  ... and {} earlier events\n",
            dump.lifecycle.len() - opts.top
        ));
    }
    out.push('\n');
}

pub(crate) fn rule(out: &mut String, title: &str) {
    out.push('\n');
    out.push_str(title);
    out.push('\n');
    for _ in 0..title.chars().count() {
        out.push('-');
    }
    out.push('\n');
}

pub(crate) fn kv(out: &mut String, k: &str, v: &str) {
    out.push_str(&format!("  {k:<16} {}\n", printable(v)));
}

/// Human-readable duration, switching unit so the number stays short.
///
/// Each unit starts where the one below would round up to it, so 999.96 ms
/// prints as `1.00s` rather than `1000.0ms`. The thresholds are integers so
/// the choice is exact at the boundaries.
pub fn fmt_dur(ns: u64) -> String {
    let s = ns as f64 / 1e9;
    if ns >= 99_950_000_000 {
        format!("{s:.0}s")
    } else if ns >= 9_995_000_000 {
        format!("{s:.1}s")
    } else if ns >= 999_950_000 {
        format!("{s:.2}s")
    } else if ns >= 999_500 {
        format!("{:.1}ms", s * 1e3)
    } else if ns >= 1_000 {
        format!("{:.0}us", s * 1e6)
    } else if ns > 0 {
        // Sub-microsecond intervals are real and show up in scheduler data.
        // Rounding them to "0us" would read as "nothing happened".
        format!("{ns}ns")
    } else {
        "0".to_string()
    }
}

pub(crate) fn ns_to_s(ns: u64) -> f64 {
    ns as f64 / 1e9
}

/// Wall-clock nanoseconds as a UTC timestamp.
///
/// Hand-rolled rather than pulling in a date library: blackbox has no
/// dependencies beyond serde for this, and UTC has no timezone database to go
/// wrong.
pub fn format_wall(unix_ns: u64) -> String {
    let secs = unix_ns / 1_000_000_000;
    let (y, mo, d, h, mi, s) = civil_from_unix(secs as i64);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// Convert Unix seconds to a UTC civil date (Howard Hinnant's algorithm).
fn civil_from_unix(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, mi, s) = (
        (rem / 3600) as u32,
        ((rem % 3600) / 60) as u32,
        (rem % 60) as u32,
    );
    // Shift the epoch to 0000-03-01 so leap days land at the end of the cycle.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if mo <= 2 { y + 1 } else { y };
    (y, mo, d, h, mi, s)
}

/// Current wall-clock nanoseconds since the epoch.
pub fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::dump::{DumpEvent, OverheadInfo, TriggerInfo};

    const NS: u64 = 1_000_000_000;

    fn ev(ts_ns: u64, cpu: u32, prev: u32, next: u32, state: i64) -> DumpEvent {
        DumpEvent {
            ts_ns,
            cpu,
            prev_pid: prev,
            prev_comm: "prev".into(),
            prev_state: state,
            next_pid: next,
            next_comm: format!("task{next}"),
            runq_ns: 0,
            prev_tgid: 0,
            next_tgid: 0,
            prev_cgroup: 0,
            next_cgroup: 0,
            prev_stack: 0,
        }
    }

    fn dump(events: Vec<DumpEvent>, end: u64) -> Dump {
        Dump::new(
            TriggerInfo {
                reason: "psi_memory".into(),
                detail: "psi memory avg10=41.00% >= 20.00% for 4 consecutive samples".into(),
            },
            0,
            end,
            events,
            Vec::new(),
            OverheadInfo::default(),
            crate::dump::HostSnapshot::default(),
            1_700_000_000_000_000_000,
            1_700_000_000_000_000_000,
            false,
        )
    }

    /// Found by fuzzing: a valid file whose durations, interrupt counters
    /// or byte counts sum past `u64::MAX` overflowed the report's totals.
    pub(crate) fn huge() -> Dump {
        let mut d = dump(
            vec![
                ev(0, 0, 0, 1, 0),
                ev(0, 1, 0, 1, 0),
                ev(0, 2, 0, 2, 0),
                ev(u64::MAX - 1, 2, 2, 0, 1),
            ],
            u64::MAX,
        );
        d.clock_offset_ns = i64::MAX;
        d.irq_recorded = true;
        let cpu = crate::irq::IrqCpu {
            cpu: 0,
            hardirq_ns: u64::MAX,
            softirq_ns: [u64::MAX; 10],
        };
        d.irq = vec![
            crate::irq::IrqSample {
                ts_ns: 1,
                interval_ns: u64::MAX,
                cpus: vec![cpu.clone()],
            },
            crate::irq::IrqSample {
                ts_ns: 2,
                interval_ns: u64::MAX,
                cpus: vec![cpu],
            },
        ];
        d.block_io_recorded = true;
        let io = crate::blockio::BlockIoEvent {
            ts_ns: 1,
            latency_ns: u64::MAX,
            dev: 1,
            sector: u64::MAX,
            nr_sector: u32::MAX,
            error: -5,
            rwbs: *b"W\0\0\0\0\0\0\0",
        };
        d.block_io = vec![io; 3];
        d.validate().unwrap();
        d
    }

    #[test]
    fn hostile_totals_saturate_instead_of_panicking() {
        let d = huge();
        for per_cpu in [false, true] {
            let r = render_report_with(&d, ReportOptions { top: 10, per_cpu });
            assert!(r.contains("interrupt time"), "{r}");
        }
        crate::perfetto::to_chrome_json(&d).unwrap();
    }

    /// A forked shell that execs a workload switches in under the shell's
    /// name first. Every table must show the name it ran under last, not
    /// the one it had for its first millisecond.
    #[test]
    fn a_task_that_execs_is_named_by_its_latest_comm() {
        let mut events = vec![
            ev(0, 0, 999, 5, 1),
            ev(NS / 1000, 0, 5, 7, 0x100),
            ev(2 * NS / 1000, 0, 7, 5, 1),
            ev(9 * NS, 0, 5, 7, 1),
            ev(10 * NS, 0, 7, 5, 0),
        ];
        events[0].next_comm = "sh".into();
        events[2].next_comm = "stress".into();
        events[4].next_comm = "stress".into();
        events[4].runq_ns = 1;
        let mut d = dump(events, 11 * NS);
        d.runq_measured = true;
        let r = render_report_with(
            &d,
            ReportOptions {
                top: 10,
                per_cpu: false,
            },
        );
        let rows: Vec<&str> = r.lines().filter(|l| l.contains("pid 5 ")).collect();
        assert!(rows.len() >= 3, "{r}");
        for row in rows {
            assert!(row.contains(" stress"), "stale name in {row:?}\n{r}");
        }
    }

    /// task1 hogs CPU 0 for 9s then is preempted while still runnable;
    /// task2 blocks for 1s waiting on something other than a cpu.
    fn sample() -> Dump {
        dump(
            vec![
                ev(0, 0, 999, 1, 1),
                ev(9 * NS, 0, 1, 2, 0),
                ev(11 * NS, 0, 2, 3, 1),
                ev(12 * NS, 0, 3, 2, 0),
                ev(13 * NS, 0, 2, 1, 0),
            ],
            14 * NS,
        )
    }

    #[test]
    fn cgroup_table_attributes_cpu_and_waits_to_each_cgroup() {
        use crate::dump::CgroupName;
        let cgroup = |pid: u32| match pid {
            1 => 100,
            2 => 200,
            3 => 300,
            _ => 0,
        };
        let mut d = sample();
        for e in &mut d.events {
            e.prev_cgroup = cgroup(e.prev_pid);
            e.next_cgroup = cgroup(e.next_pid);
        }
        d.events[2].runq_ns = 7_000_000; // task3 waited 7ms
        d.events[4].runq_ns = 2_000_000; // task1 waited 2ms
        d.runq_measured = true;
        d.cgroups_recorded = true;
        d.cgroups = vec![
            CgroupName {
                id: 100,
                path: Some("/system.slice/a.service".into()),
            },
            CgroupName {
                id: 200,
                path: Some("/evil\x1b[2J\n".into()),
            },
            CgroupName {
                id: 300,
                path: None,
            },
        ];
        d.validate().unwrap();
        let r = render_report(&d);
        let table = section(&r, "cpu by cgroup", "run-queue latency");
        let lines: Vec<&str> = table.lines().filter(|l| l.contains('%')).collect();
        // task1 ran 0-9s and 13-14s; task2 9-11s and 12-13s; task3 11-12s.
        assert!(lines[0].contains("71.43%") && lines[0].contains("/system.slice/a.service"));
        assert!(lines[0].contains("2.0ms"), "{table}");
        assert!(
            lines[1].contains("21.43%") && lines[1].contains("-"),
            "{table}"
        );
        assert!(
            lines[2].contains("7.14%") && lines[2].contains("7.0ms"),
            "{table}"
        );
        assert!(lines[2].contains("cgroup 300 (removed before the dump)"));
        // A cgroup path is chosen by whoever can create cgroups.
        assert!(
            !table.contains('\x1b') && table.contains("\\u{1b}"),
            "{table}"
        );
        assert!(!render_report(&sample()).contains("cpu by cgroup"));
    }

    #[test]
    fn hostile_names_cannot_drive_the_terminal_or_forge_lines() {
        use crate::lifecycle::{LifecycleEvent, LifecycleKind};
        // Any local user can name a task this with prctl(PR_SET_NAME), and the
        // report is usually read from a root shell.
        const EVIL: &str = "\x1b[2J\u{9b}\n\u{202e}x";
        let mut d = sample();
        for e in &mut d.events {
            e.prev_comm = EVIL.into();
            e.next_comm = EVIL.into();
            e.runq_ns = 5_000;
        }
        d.trigger.detail = EVIL.into();
        d.host.hostname = EVIL.into();
        d.lifecycle = [
            LifecycleKind::Fork,
            LifecycleKind::Exec,
            LifecycleKind::Exit,
        ]
        .into_iter()
        .map(|kind| LifecycleEvent {
            tgid: 0,
            ts_ns: NS,
            kind,
            pid: 1,
            peer_pid: 2,
            value: 0,
            comm: EVIL.into(),
            name: EVIL.into(),
            argv: crate::lifecycle::Argv::default(),
            argv_truncated: false,
        })
        .collect();

        let r = render_report(&d);
        for c in ['\x1b', '\u{9b}', '\u{202e}'] {
            assert!(!r.contains(c), "{c:?} reached the output:\n{r:?}");
        }
        let safe = EVIL.escape_default().to_string();
        assert!(r.contains(&safe), "names stay recognisable:\n{r}");
        // A raw newline would leave the rest of the name on a line of its own.
        assert!(!r.lines().any(|l| l.starts_with("\\u{202e}x")), "{r}");
    }

    #[test]
    fn says_when_switch_history_covers_only_part_of_the_window() {
        // Switches in the last second of a 10s window that lifecycle events
        // stretched: the header alone would suggest 10s of scheduling data.
        let d = dump(
            vec![ev(9 * NS, 0, 1, 2, 0), ev(10 * NS, 0, 2, 1, 0)],
            10 * NS,
        );
        let r = render_report(&d);
        assert!(r.contains("only 1.000s of the 10.000s window"), "{r}");
        // Nothing to warn about when switches span the window.
        assert!(!render_report(&sample()).contains("switch history"));
    }

    #[test]
    fn report_states_the_trigger_verbatim() {
        let r = render_report(&sample());
        assert!(r.contains("psi_memory"));
        assert!(r.contains("41.00%"));
        assert!(r.contains("consecutive samples"));
    }

    #[test]
    fn report_ranks_the_busiest_task_first() {
        let r = render_report(&sample());
        let section = section(&r, "top cpu consumers", "longest scheduler delays");
        let first = section.lines().find(|l| l.contains("pid ")).unwrap();
        assert!(first.contains("task1"), "got: {first}");
    }

    #[test]
    fn percentages_sum_consistently() {
        let r = render_report(&sample());
        assert!(r.contains('%'));
        let s = render_report(&sample());
        assert_eq!(r, s, "rendering is deterministic");
    }

    #[test]
    fn preemption_and_blocking_are_reported_separately() {
        let r = render_report(&sample());
        let delays = section(&r, "longest scheduler delays", "most blocked time");
        assert!(
            delays.contains("task1"),
            "task1 was preempted while runnable"
        );
        assert!(
            !delays.contains("task2"),
            "blocked time must not be listed as scheduler delay"
        );

        let blocked = section(&r, "most blocked time", "per-cpu");
        assert!(blocked.contains("task2"), "task2 was sleeping, not starved");
        assert!(!blocked.contains("task1"));
    }

    /// Text between two section headings, so assertions cannot leak across
    /// sections and produce false confidence.
    fn section<'a>(report: &'a str, start: &str, end: &str) -> &'a str {
        let from = report
            .find(start)
            .unwrap_or_else(|| panic!("section {start:?} missing"));
        let rest = &report[from..];
        match rest.find(end) {
            Some(at) => &rest[..at],
            None => rest,
        }
    }

    #[test]
    fn kernel_drops_are_surfaced_as_a_warning() {
        let mut d = sample();
        d.overhead.events_dropped_kernel = 42;
        let r = render_report(&d);
        assert!(r.contains("WARNING"));
        assert!(r.contains("42"));
    }

    #[test]
    fn kernel_drops_are_reported_as_a_share_of_events_seen() {
        let mut d = sample();
        d.overhead.events_recorded = 98;
        d.overhead.events_dropped_kernel = 2;
        let r = render_report(&d);
        // 2 dropped out of 100 seen.
        assert!(r.contains("2.0% of events seen"), "got:\n{r}");
    }

    #[test]
    fn loss_counts_cover_the_same_lifetime_and_include_lifecycle() {
        let mut d = sample();
        d.overhead.events_recorded = 8;
        d.overhead.events_evicted = 90;
        d.overhead.events_dropped_kernel = 2;
        d.overhead.lifecycle_dropped_kernel = 3;
        d.overhead.lifecycle_evicted = 7;
        let r = render_report(&d);
        assert!(r.contains("2.0% of events seen since attachment"));
        assert!(r.contains("lifecycle evicted 7"));
        assert!(r
            .lines()
            .any(|l| l.contains("lifecycle drops") && l.contains("3 WARNING")));
    }

    #[test]
    fn filtered_output_does_not_claim_machine_wide_utilisation() {
        let mut d = sample();
        d.filter_pids = vec![1];
        let report = render_report_with(
            &d,
            ReportOptions {
                top: 10,
                per_cpu: true,
            },
        );
        assert!(report.contains("filtered to pids [1]"));
        assert!(report.contains("on selected tasks"));
        assert!(!report.contains("busy"));
        assert!(!report.contains("task2"));
    }

    #[test]
    fn a_wait_on_the_final_switch_is_ranked() {
        let mut last = ev(NS, 0, 1, 2, 1);
        last.runq_ns = 40_000_000;
        let mut d = dump(vec![ev(0, 0, 0, 1, 0), last], NS);
        d.runq_measured = true;
        let report = render_report(&d);
        let delays = section(&report, "longest scheduler delays", "most blocked time");
        assert!(delays.contains("40.0ms  pid 2"));
    }

    #[test]
    fn d_state_time_excludes_the_wait_for_a_cpu_and_interruptible_sleep() {
        let mut wake = ev(2 * NS, 0, 2, 1, 1);
        wake.runq_ns = 500_000_000;
        let mut d = dump(
            vec![
                ev(0, 0, 0, 1, 0),
                ev(NS, 0, 1, 2, 2),
                wake,
                ev(3 * NS, 0, 1, 2, 1),
                ev(4 * NS, 0, 2, 1, 1),
            ],
            4 * NS,
        );
        d.runq_measured = true;
        let report = render_report(&d);
        let row = report
            .lines()
            .find(|l| l.contains("uninterruptible sleep"))
            .unwrap();
        assert!(row.contains("1.50s  pid 1"));
        assert!(row.contains("500.0ms in uninterruptible sleep"));
    }

    #[test]
    fn an_idle_trace_still_reports_utilisation() {
        let d = dump(vec![ev(0, 0, 1, 0, 1)], NS);
        assert!(render_report(&d).contains("cpu busy 0.0%, idle 100.0%"));
    }

    #[test]
    fn a_clean_trace_states_zero_drops_explicitly() {
        let r = render_report(&sample());
        // Whitespace-insensitive: the key column spacing is presentation, not
        // content.
        let line = r.lines().find(|l| l.contains("kernel drops")).unwrap();
        assert!(line.split_whitespace().last() == Some("0"), "got: {line}");
        assert!(!r.contains("WARNING"));
    }

    #[test]
    fn no_kernel_drops_means_no_warning() {
        assert!(!render_report(&sample()).contains("WARNING"));
    }

    #[test]
    fn empty_dump_renders_without_panicking() {
        let r = render_report(&dump(vec![], 0));
        assert!(r.contains("blackbox trace"));
        assert!(r.contains("no on-cpu activity"));
    }

    #[test]
    fn truncated_window_is_called_out() {
        let mut d = sample();
        d.window.truncated = true;
        assert!(render_report(&d).contains("truncated"));
    }

    #[test]
    fn per_cpu_section_is_opt_in() {
        assert!(!render_report(&sample()).contains("per-cpu"));
        let r = render_report_with(
            &sample(),
            ReportOptions {
                per_cpu: true,
                ..Default::default()
            },
        );
        assert!(r.contains("per-cpu"));
    }

    #[test]
    fn top_limit_is_respected() {
        let mut events = vec![ev(0, 0, 999, 1, 1)];
        for i in 1..30 {
            events.push(ev(i * 100_000_000, 0, i as u32, i as u32 + 1, 0));
        }
        let d = dump(events, 3 * NS);
        let r = render_report_with(
            &d,
            ReportOptions {
                top: 3,
                per_cpu: false,
            },
        );
        let section = section(&r, "top cpu consumers", "longest scheduler delays");
        let rows = section.lines().filter(|l| l.contains("pid ")).count();
        assert!(
            rows <= 4,
            "got {rows} rows, expected top plus overflow note"
        );
    }

    #[test]
    fn durations_pick_a_readable_unit() {
        assert_eq!(fmt_dur(0), "0");
        assert_eq!(fmt_dur(500), "500ns");
        assert_eq!(fmt_dur(5_000), "5us");
        assert_eq!(fmt_dur(5_000_000), "5.0ms");
        assert_eq!(fmt_dur(2_500_000_000), "2.50s");
        assert_eq!(fmt_dur(45_000_000_000), "45.0s");
        assert_eq!(fmt_dur(250_000_000_000), "250s");
    }

    #[test]
    fn rounding_up_to_a_unit_boundary_moves_to_the_next_unit() {
        // Each value rounds up to the next unit's first number at the
        // current precision, and prints in that unit instead.
        assert_eq!(fmt_dur(999_960_000), "1.00s");
        assert_eq!(fmt_dur(999_600), "1.0ms");
        assert_eq!(fmt_dur(9_996_000_000), "10.0s");
        assert_eq!(fmt_dur(99_960_000_000), "100s");
        // Just below each boundary keeps the smaller unit.
        assert_eq!(fmt_dur(999_940_000), "999.9ms");
        assert_eq!(fmt_dur(999_400), "999us");
        assert_eq!(fmt_dur(9_994_000_000), "9.99s");
        assert_eq!(fmt_dur(99_940_000_000), "99.9s");
        assert_eq!(fmt_dur(999), "999ns");
        assert_eq!(fmt_dur(1_000), "1us");
    }

    #[test]
    fn sub_microsecond_durations_do_not_render_as_zero() {
        // Scheduler slices land in this range routinely, and "0us" would read
        // as no activity rather than a very short interval.
        assert_ne!(fmt_dur(1), "0");
        assert_ne!(fmt_dur(999), "0");
    }

    #[test]
    fn epoch_formats_as_known_utc() {
        assert_eq!(format_wall(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn known_dates_round_trip() {
        // Including a leap day and a post-leap-day boundary, since the civil
        // date algorithm is easy to get subtly wrong.
        assert_eq!(
            format_wall(1_700_000_000_000_000_000),
            "2023-11-14T22:13:20Z"
        );
        assert_eq!(format_wall(951_782_400_000_000_000), "2000-02-29T00:00:00Z");
        assert_eq!(
            format_wall(1_583_020_800_000_000_000),
            "2020-03-01T00:00:00Z"
        );
    }

    #[test]
    fn lifecycle_events_render_in_their_own_section() {
        use crate::lifecycle::{LifecycleEvent, LifecycleKind};
        let mut d = sample();
        d.lifecycle = vec![
            LifecycleEvent {
                tgid: 0,
                ts_ns: NS,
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
                ts_ns: 2 * NS,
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
        d.overhead.lifecycle_recorded = 2;
        let r = render_report(&d);
        let sec = section(&r, "process lifecycle", "per-cpu");
        assert!(sec.contains("1 exec, 1 exit"), "got:\n{sec}");
        assert!(sec.contains("/usr/bin/psql"), "got:\n{sec}");
        assert!(sec.contains("exit:  psql (pid 42"), "got:\n{sec}");
    }

    /// A thread-only trace in which pid 50 exits and the pid is handed to a
    /// new task, which the lifecycle stream shows as a fork of child 50.
    fn reused_pid() -> Dump {
        use crate::lifecycle::{LifecycleEvent, LifecycleKind};
        let named = |mut e: DumpEvent, prev: &str, next: &str| {
            e.prev_comm = prev.into();
            e.next_comm = next.into();
            e
        };
        let mut d = dump(
            vec![
                DumpEvent {
                    runq_ns: 4_000_000,
                    ..named(ev(0, 0, 0, 50, 0), "swapper/0", "old")
                },
                named(ev(NS, 0, 50, 0, 0x10), "old", "swapper/0"),
                // The new owner waited 1 ms after its wakeup.
                DumpEvent {
                    runq_ns: 1_000_000,
                    ..named(ev(3 * NS, 0, 0, 50, 0), "swapper/0", "new")
                },
                named(ev(4 * NS, 0, 50, 0, 1), "new", "swapper/0"),
                DumpEvent {
                    runq_ns: 2_000_000,
                    ..named(ev(6 * NS, 0, 0, 50, 0), "swapper/0", "new")
                },
                named(ev(7 * NS, 0, 50, 0, 1), "new", "swapper/0"),
            ],
            8 * NS,
        );
        d.runq_measured = true;
        let life = |ts_ns, kind, pid, peer_pid, comm: &str| LifecycleEvent {
            tgid: 0,
            ts_ns,
            kind,
            pid,
            peer_pid,
            value: 0,
            comm: comm.into(),
            name: String::new(),
            argv: crate::lifecycle::Argv::default(),
            argv_truncated: false,
        };
        d.lifecycle = vec![
            life(NS, LifecycleKind::Exit, 50, 0, "old"),
            life(2 * NS, LifecycleKind::Fork, 7, 50, "new"),
        ];
        d.overhead.lifecycle_recorded = 2;
        d
    }

    #[test]
    fn a_reused_pid_is_two_rows_in_the_cpu_ranking() {
        let r = render_report(&reused_pid());
        let top = section(&r, "top cpu consumers", "run-queue latency");
        assert!(top.contains("1.00s  pid 50       old"), "got:\n{top}");
        assert!(top.contains("2.00s  pid 50       new"), "got:\n{top}");
        assert!(!top.contains("3.00s"), "got:\n{top}");
    }

    #[test]
    fn a_reused_pid_keeps_its_owners_apart_in_waits_and_blocked_time() {
        let r = render_report(&reused_pid());
        let waits = section(&r, "most time waiting", "longest scheduler delays");
        assert!(
            waits.contains("3.0ms  pid 50       new  (2 waits"),
            "got:\n{waits}"
        );
        assert!(
            waits.contains("4.0ms  pid 50       old  (1 waits"),
            "got:\n{waits}"
        );
        // The old owner's death and the new owner's birth are not one sleep.
        let blocked = section(&r, "most blocked time", "process lifecycle");
        assert!(
            blocked.contains("2.00s  pid 50       new"),
            "got:\n{blocked}"
        );
        assert!(!blocked.contains("old"), "got:\n{blocked}");
    }

    /// Documented behaviour (docs/operations.md, "Reading a dump"): the
    /// switch stream has no hotplug events, so a CPU taken offline looks
    /// like one that went idle and stayed idle. Its last idle slice runs to
    /// the window end. Task totals are exact; only idle shares grow.
    #[test]
    fn an_offline_cpus_idle_slice_runs_to_the_window_end() {
        let d = dump(
            vec![
                ev(0, 0, 0, 1, 0),
                ev(0, 1, 0, 2, 0),
                // CPU 1 goes offline: its last switch is to the idle task.
                ev(2 * NS, 1, 2, 0, 1),
            ],
            10 * NS,
        );
        let slices = d.slices();
        let idle: Vec<_> = slices.iter().filter(|s| s.is_idle()).collect();
        assert_eq!(idle.len(), 1);
        assert_eq!(
            (idle[0].cpu, idle[0].start_ns, idle[0].end_ns),
            (1, 2 * NS, 10 * NS)
        );

        let r = render_report_with(
            &d,
            ReportOptions {
                per_cpu: true,
                ..Default::default()
            },
        );
        let top = section(&r, "top cpu consumers", "run-queue latency");
        assert!(top.contains("cpu busy 60.0%, idle 40.0%"), "got:\n{top}");
        assert!(top.contains("10.0s  pid 1 "), "got:\n{top}");
        assert!(top.contains("2.00s  pid 2 "), "got:\n{top}");
        let per_cpu = section(&r, "per-cpu", "\n\n");
        assert!(
            per_cpu.contains("cpu 1         2.00s busy   20.0%"),
            "got:\n{per_cpu}"
        );
    }

    #[test]
    fn lifecycle_section_is_absent_when_there_are_no_events() {
        assert!(!render_report(&sample()).contains("process lifecycle"));
    }

    #[test]
    fn wall_clock_is_plausible_now() {
        let s = format_wall(now_unix_ns());
        assert!(s.starts_with("20"), "got {s}");
        assert!(s.ends_with('Z'));
    }

    #[test]
    fn idle_task_is_reported_as_idle_not_as_a_consumer_or_a_delay() {
        // swapper (pid 0) runs 0..8s, task1 8..10s, then swapper again.
        let d = dump(
            vec![
                ev(0, 0, 999, 0, 1),
                ev(8 * NS, 0, 0, 1, 0),
                ev(10 * NS, 0, 1, 0, 1),
                ev(11 * NS, 0, 0, 1, 0),
            ],
            12 * NS,
        );
        let r = render_report_with(
            &d,
            ReportOptions {
                top: 10,
                per_cpu: true,
            },
        );
        let top = section(&r, "top cpu consumers", "longest scheduler delays");
        assert!(!top.contains("pid 0 "), "idle is not a consumer: {top}");
        assert!(top.contains("idle 75.0%"), "got: {top}");
        let delays = section(&r, "longest scheduler delays", "most blocked time");
        assert!(!delays.contains("pid 0 "), "idle is not latency: {delays}");
        let per_cpu = section(&r, "per-cpu", "\u{0}");
        assert!(per_cpu.contains(" 25.0%"), "busy excludes idle: {per_cpu}");
    }

    #[test]
    fn an_empty_dump_does_not_claim_to_cover_the_boot_instant() {
        let r = render_report(&dump(Vec::new(), 0));
        assert!(!r.contains("covering"), "got: {r}");
    }

    /// task2 sleeps from 11s; it is woken and then waits 500ms for a cpu,
    /// getting it back at 13s. Run-queue waits are measured.
    fn measured() -> Dump {
        let mut wake = ev(13 * NS, 0, 3, 2, 0);
        wake.runq_ns = 500_000_000;
        let mut d = dump(
            vec![
                ev(0, 0, 999, 1, 1),
                ev(9 * NS, 0, 1, 2, 0),
                ev(11 * NS, 0, 2, 3, 1),
                wake,
                ev(14 * NS, 0, 2, 1, 0),
            ],
            15 * NS,
        );
        d.events[1].runq_ns = 20_000;
        d.runq_measured = true;
        d
    }

    #[test]
    fn unmeasured_traces_say_so_instead_of_guessing() {
        let r = render_report(&sample());
        let rq = section(&r, "run-queue latency", "longest scheduler delays");
        assert!(rq.contains("not measured"), "got: {rq}");
    }

    #[test]
    fn measured_traces_show_percentiles_and_who_waited() {
        let r = render_report(&measured());
        let rq = section(&r, "run-queue latency", "longest scheduler delays");
        assert!(rq.contains("2 switch-ins measured"), "got: {rq}");
        assert!(rq.contains("p99"), "got: {rq}");
        assert!(rq.contains("max 500.0ms"), "got: {rq}");
        let top = rq
            .lines()
            .skip_while(|l| !l.contains("most time waiting"))
            .find(|l| l.contains("pid "))
            .expect("a waiting task row");
        assert!(top.contains("task2"), "got: {top}");
        assert!(top.contains("2 waits, worst 500.0ms"), "got: {top}");
    }

    #[test]
    fn a_woken_tasks_wait_is_a_delay_not_blocked_time() {
        let r = render_report(&measured());
        let delays = section(&r, "longest scheduler delays", "most blocked time");
        assert!(delays.contains("500.0ms  pid 2"), "got: {delays}");
        let blocked = section(&r, "most blocked time", "process lifecycle");
        // 11s..13s off cpu, of which the last 500ms was run-queue wait.
        assert!(blocked.contains("1.50s  pid 2"), "got: {blocked}");
    }

    #[test]
    fn saturated_waits_are_marked_as_lower_bounds() {
        let cap = u64::from(crate::event::RUNQ_SATURATED);
        assert!(fmt_wait(cap).starts_with(">="));
        assert!(!fmt_wait(cap - 1).starts_with(">="));
        assert!(!fmt_wait(1_000).starts_with(">="));
    }

    #[test]
    fn blocked_time_is_grouped_by_kernel_stack() {
        let sleep = |ts, prev, stack| DumpEvent {
            prev_stack: stack,
            ..ev(ts, 0, prev, 0, 1)
        };
        let mut d = dump(
            vec![
                sleep(NS, 2, 1),
                ev(4 * NS, 0, 0, 2, 0), // pid 2 blocked 3s in stack 1
                sleep(5 * NS, 3, 1),
                ev(6 * NS, 0, 0, 3, 0), // pid 3 blocked 1s in stack 1
                sleep(6 * NS, 4, 2),
                ev(8 * NS, 0, 0, 4, 0), // pid 4 blocked 2s in stack 2
            ],
            10 * NS,
        );
        d.stacks_recorded = true;
        d.stacks = vec![
            crate::dump::KernelStack {
                id: 1,
                frames: [
                    "__schedule+0x1",
                    "schedule+0x2",
                    "pipe_read+0x10",
                    "vfs_read+0x5",
                ]
                .map(String::from)
                .to_vec(),
            },
            crate::dump::KernelStack {
                id: 2,
                frames: vec!["__schedule+0x1".into(), "?".into()],
            },
        ];
        d.validate().unwrap();
        let r = render_report(&d);
        let table = section(&r, "blocked time by kernel stack", "process lifecycle");
        let first = table.find("4.00s  2 sleeps, mostly pid 2 task2 and 1 other task");
        let second = table.find("2.00s  1 sleep, mostly pid 4 task4");
        assert!(
            first.is_some() && second.is_some() && first < second,
            "{table}"
        );
        assert!(
            table.contains("pipe_read+0x10\n              vfs_read+0x5"),
            "{table}"
        );
        assert!(!table.contains("__schedule"), "{table}");
        assert!(table.contains("(no symbols"), "{table}");
        // Without stacks the section is absent.
        assert!(!render_report(&dump(vec![], NS)).contains("kernel stack"));
    }

    #[test]
    fn block_io_is_summarised_per_device_and_operation() {
        let io = |ts, latency_ms: u64, rwbs: &str, error| {
            let mut flags = [0u8; 8];
            flags[..rwbs.len()].copy_from_slice(rwbs.as_bytes());
            crate::blockio::BlockIoEvent {
                ts_ns: ts,
                latency_ns: latency_ms * 1_000_000,
                dev: (259 << 20) | 1,
                sector: 0,
                nr_sector: 8,
                error,
                rwbs: flags,
            }
        };
        let mut d = dump(vec![], 10 * NS);
        d.block_io_recorded = true;
        d.block_io = vec![io(1, 1, "R", 0), io(2, 3, "RA", 0), io(3, 40, "WS", -5)];
        d.block_devices = vec![crate::dump::BlockDevice {
            dev: (259 << 20) | 1,
            name: Some("nvme0n1p1".into()),
        }];
        d.validate().unwrap();
        let r = render_report(&d);
        let table = section(&r, "block i/o latency", "process lifecycle");
        assert!(
            table.contains(
                "nvme0n1p1      read            2     8.0KiB     1.0ms     3.0ms     3.0ms"
            ),
            "{table}"
        );
        assert!(
            table.contains("write           1     4.0KiB    40.0ms") && table.contains("1 failed"),
            "{table}"
        );
        d.block_devices.clear();
        assert!(render_report(&d).contains("259:1"));
        assert!(!render_report(&dump(vec![], NS)).contains("block i/o"));
    }

    #[test]
    fn interrupt_time_is_summarised_per_cpu_with_its_peak() {
        use crate::irq::{IrqCpu, IrqSample};
        let cpu = |cpu, hard, net_rx| {
            let mut c = IrqCpu {
                cpu,
                hardirq_ns: hard,
                ..Default::default()
            };
            c.softirq_ns[3] = net_rx;
            c
        };
        let mut d = dump(vec![], 10 * NS);
        d.irq_recorded = true;
        d.irq = vec![
            IrqSample {
                ts_ns: NS,
                interval_ns: NS / 4,
                cpus: vec![cpu(0, 0, NS / 100), cpu(3, NS / 40, NS / 20)],
            },
            IrqSample {
                ts_ns: NS + NS / 4,
                interval_ns: NS / 4,
                cpus: vec![cpu(3, 0, NS / 200)],
            },
        ];
        d.validate().unwrap();
        let r = render_report(&d);
        let table = section(&r, "interrupt time", "process lifecycle");
        let lines: Vec<_> = table.lines().filter(|l| l.contains('%')).collect();
        // cpu 3: 25ms hardirq of 500ms = 5%, 55ms NET_RX = 11%, peak 30%.
        assert!(
            lines[0]
                .trim_start()
                .starts_with("3     5.0%    11.0%  NET_RX 11.0%"),
            "{table}"
        );
        assert!(
            lines[0].contains("30.0%") && lines[0].contains("250.0ms interval"),
            "{table}"
        );
        assert!(
            lines[1].trim_start().starts_with("0     0.0%     2.0%"),
            "{table}"
        );
        assert!(!render_report(&dump(vec![], NS)).contains("interrupt time"));
    }

    #[test]
    fn percentile_uses_nearest_rank() {
        let v: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&v, 50.0), 50);
        assert_eq!(percentile(&v, 99.0), 99);
        assert_eq!(percentile(&v, 100.0), 100);
        assert_eq!(percentile(&[7], 50.0), 7);
    }
}
