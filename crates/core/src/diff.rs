//! The text comparison printed by `blackbox diff`: what changed between a
//! dump taken when the machine was healthy and one taken during an incident.
//!
//! Two dumps rarely cover windows of the same length, so nothing here
//! compares raw totals: every amount is divided by the time its own dump
//! covers. pids differ between the two recordings (and between boots), so
//! tasks are matched by name, and threads with the same name are added
//! together. Before any number, the comparison says whether the two dumps
//! can be compared at all.

use std::collections::{BTreeMap, HashMap};

use crate::dump::{add_ns, sum_ns, Dump};
use crate::event::printable;
use crate::report::{fmt_dur, fmt_wait, format_wall, kv, ns_to_s, percentile, rule};

/// How much detail to print.
#[derive(Clone, Copy, Debug)]
pub struct DiffOptions {
    /// Rows in each ranked table.
    pub top: usize,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self { top: 10 }
    }
}

/// Switch history shorter than this gives rates too noisy to compare.
pub const SHORT_WINDOW_NS: u64 = 1_000_000_000;

/// Share of switches lost to kernel drops above which a side is flagged.
pub const HIGH_DROP_PCT: f64 = 1.0;

/// Kernel frames, after the scheduler's own, that identify a blocking stack.
const STACK_KEY_FRAMES: usize = 4;

/// How a value is printed.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Unit {
    /// Already a percentage.
    Percent,
    /// Events per second.
    PerSec,
    /// Nanoseconds, a latency rather than a rate.
    Time,
    /// Nanoseconds per second of window.
    TimePerSec,
}

/// One compared quantity. `None` means the dump does not have it at all.
#[derive(Clone, Debug)]
struct Row {
    label: String,
    unit: Unit,
    base: Option<f64>,
    inc: Option<f64>,
    note: String,
    /// True when a missing side means the thing was absent (new or gone),
    /// false when that dump cannot measure it.
    presence: bool,
}

impl Row {
    fn new(label: impl Into<String>, unit: Unit, base: Option<f64>, inc: Option<f64>) -> Self {
        Self {
            label: label.into(),
            unit,
            base,
            inc,
            note: String::new(),
            presence: true,
        }
    }

    /// Incident minus baseline, a missing side counting as zero.
    fn change(&self) -> f64 {
        self.inc.unwrap_or(0.0) - self.base.unwrap_or(0.0)
    }
}

/// Measured run-queue waits, all cpus then per cpu, each sorted.
type Waits = (Vec<u64>, BTreeMap<u32, Vec<u64>>);

/// Everything compared, measured from one dump, already normalised.
struct Profile {
    /// Time the switch history covers: first switch to window end. Rates
    /// derived from switches use this, not the whole window, because the
    /// event cap can leave far less switch history than lifecycle history.
    switch_ns: u64,
    window_ns: u64,
    switches: u64,
    forks: u64,
    execs: u64,
    exits: u64,
    /// Machine-wide only: non-idle share of observed cpu time.
    busy_pct: Option<f64>,
    /// Task name -> cpu time per second, as a percentage of one cpu.
    cpu: BTreeMap<String, f64>,
    /// Task name -> runnable (waiting for a cpu) ns per second.
    delay: BTreeMap<String, f64>,
    /// Measured run-queue waits, overall and per cpu, sorted.
    runq: Option<Waits>,
    /// Kernel stack (function names) -> blocked ns per second.
    stacks: Option<BTreeMap<String, f64>>,
    /// "device op" -> sorted latencies.
    block: Option<BTreeMap<String, Vec<u64>>>,
    /// cpu -> share of the cpu in interrupt handlers and softirqs.
    irq: Option<BTreeMap<u32, f64>>,
    /// Switches lost to the kernel, % of all seen since attachment.
    drop_pct: f64,
}

/// `amount` per second of `ns`.
fn per_sec(amount: f64, ns: u64) -> f64 {
    if ns == 0 {
        0.0
    } else {
        amount * 1e9 / ns as f64
    }
}

/// A stack's identity across dumps: the first frames below the scheduler,
/// without offsets, so a rebuilt kernel still matches.
fn stack_key(frames: &[String]) -> String {
    let names: Vec<&str> = frames
        .iter()
        .skip_while(|f| crate::stacks::is_scheduler_frame(f))
        .take(STACK_KEY_FRAMES)
        .map(|f| f.split('+').next().unwrap_or(f))
        .collect();
    if names.is_empty() {
        "(no symbols: kernel addresses were hidden)".into()
    } else {
        names.join(" < ")
    }
}

impl Profile {
    /// `by_process`: label threads as `process/thread`, used only when both
    /// dumps carry thread groups.
    fn new(dump: &Dump, by_process: bool) -> Self {
        let switch_ns = dump.events.first().map_or(0, |first| {
            dump.window.end_monotonic_ns.saturating_sub(first.ts_ns)
        });
        // Thread group -> its leader's name, for process/thread labels.
        let mut leaders: HashMap<u32, &str> = HashMap::new();
        if by_process {
            for e in &dump.events {
                if e.prev_tgid != 0 && e.prev_pid == e.prev_tgid {
                    leaders.insert(e.prev_tgid, &e.prev_comm);
                }
                if e.next_tgid != 0 && e.next_pid == e.next_tgid {
                    leaders.insert(e.next_tgid, &e.next_comm);
                }
            }
        }
        let name = |tgid: u32, comm: &str| -> String {
            if by_process && tgid != 0 {
                format!("{}/{comm}", leaders.get(&tgid).copied().unwrap_or("?"))
            } else {
                comm.to_owned()
            }
        };

        let slices = dump.slices();
        let capacity = sum_ns(slices.iter().map(|s| s.duration_ns()));
        let idle = sum_ns(
            slices
                .iter()
                .filter(|s| s.is_idle())
                .map(|s| s.duration_ns()),
        );
        let busy_pct = (!dump.scoped() && capacity > 0)
            .then(|| 100.0 * (capacity - idle) as f64 / capacity as f64);
        let mut cpu_ns: BTreeMap<String, u64> = BTreeMap::new();
        for s in slices.iter().filter(|s| !s.is_idle()) {
            add_ns(
                cpu_ns.entry(name(s.tgid, &s.comm)).or_default(),
                s.duration_ns(),
            );
        }
        let cpu = cpu_ns
            .into_iter()
            .map(|(k, ns)| (k, 100.0 * per_sec(ns as f64, switch_ns) / 1e9))
            .collect();

        let mut delay_ns: BTreeMap<String, u64> = BTreeMap::new();
        let mut stack_ns: BTreeMap<String, u64> = BTreeMap::new();
        for (gap, previous) in dump.gaps_with_state() {
            if gap.runnable {
                add_ns(
                    delay_ns.entry(name(gap.tgid, gap.comm)).or_default(),
                    gap.duration_ns(),
                );
                continue;
            }
            let stack = previous.map_or(0, |e| e.prev_stack);
            if dump.stacks_recorded && stack != 0 {
                let key = stack_key(dump.stack(stack).unwrap_or_default());
                add_ns(stack_ns.entry(key).or_default(), gap.duration_ns());
            }
        }
        let rate = |m: BTreeMap<String, u64>| -> BTreeMap<String, f64> {
            m.into_iter()
                .map(|(k, ns)| (k, per_sec(ns as f64, switch_ns)))
                .collect()
        };

        let runq = dump.runq_measured.then(|| {
            let mut all = Vec::new();
            let mut by_cpu: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
            for e in &dump.events {
                if e.runq_ns != crate::event::RUNQ_UNKNOWN
                    && dump.tracks(e.next_pid, e.next_tgid, e.next_cgroup)
                {
                    all.push(u64::from(e.runq_ns));
                    by_cpu.entry(e.cpu).or_default().push(u64::from(e.runq_ns));
                }
            }
            all.sort_unstable();
            by_cpu.values_mut().for_each(|v| v.sort_unstable());
            (all, by_cpu)
        });

        let block = dump.block_io_recorded.then(|| {
            let mut rows: BTreeMap<String, Vec<u64>> = BTreeMap::new();
            for io in &dump.block_io {
                let key = format!("{} {}", dump.block_device_name(io.dev), io.op().name());
                rows.entry(key).or_default().push(io.latency_ns);
            }
            rows.values_mut().for_each(|v| v.sort_unstable());
            rows
        });

        let irq = dump.irq_recorded.then(|| {
            let span = sum_ns(dump.irq.iter().map(|s| s.interval_ns));
            let mut ns: BTreeMap<u32, u64> = BTreeMap::new();
            for sample in &dump.irq {
                for c in &sample.cpus {
                    add_ns(ns.entry(c.cpu).or_default(), c.total());
                }
            }
            ns.into_iter()
                .map(|(cpu, ns)| (cpu, 100.0 * per_sec(ns as f64, span) / 1e9))
                .collect()
        });

        let o = &dump.overhead;
        let seen = o
            .events_dropped_kernel
            .saturating_add(o.events_recorded)
            .saturating_add(o.events_evicted);
        let drop_pct = if seen == 0 {
            0.0
        } else {
            100.0 * o.events_dropped_kernel as f64 / seen as f64
        };

        let count = |kind| dump.lifecycle.iter().filter(|e| e.kind == kind).count() as u64;
        use crate::lifecycle::LifecycleKind;
        Self {
            switch_ns,
            window_ns: dump.window.span_ns,
            switches: dump.events.len() as u64,
            forks: count(LifecycleKind::Fork),
            execs: count(LifecycleKind::Exec),
            exits: count(LifecycleKind::Exit),
            busy_pct,
            cpu,
            delay: rate(delay_ns),
            runq,
            stacks: dump.stacks_recorded.then(|| rate(stack_ns)),
            block,
            irq,
            drop_pct,
        }
    }
}

/// Compare `baseline` (taken when the machine was healthy) with `incident`.
pub fn render_diff(baseline: &Dump, incident: &Dump, opts: DiffOptions) -> String {
    let by_process = !baseline.filter_tgids.is_empty() && !incident.filter_tgids.is_empty();
    let base = Profile::new(baseline, by_process);
    let inc = Profile::new(incident, by_process);
    let mut out = String::new();

    rule(&mut out, "blackbox diff");
    for (side, dump) in [("baseline", baseline), ("incident", incident)] {
        kv(
            &mut out,
            side,
            &format!(
                "{} at {}, {:.3}s window, {} ({})",
                dump.trigger.reason,
                format_wall(dump.generated_unix_ns),
                ns_to_s(dump.window.span_ns),
                dump.host.hostname,
                dump.host.kernel
            ),
        );
    }
    kv(
        &mut out,
        "matching",
        if by_process {
            "tasks are matched by process/thread name (comm), not pid; same names are added up"
        } else {
            "tasks are matched by name (comm), not pid; threads with the same name are added up"
        },
    );
    kv(
        &mut out,
        "rates",
        "per second of each dump's own window, so windows of different length compare",
    );
    out.push('\n');

    comparability(&mut out, baseline, incident, &base, &inc);
    summary(&mut out, &base, &inc);

    rule(&mut out, "cpu by task");
    out.push_str("  cpu time per second of window, as a share of one cpu (as in top)\n\n");
    table(
        &mut out,
        keyed(&base.cpu, &inc.cpu, Unit::Percent),
        "task",
        opts,
    );

    rule(&mut out, "scheduler delay by task");
    out.push_str("  time spent runnable but waiting for a cpu, per second of window\n\n");
    if baseline.runq_measured != incident.runq_measured {
        out.push_str(
            "  not comparable: run-queue latency was measured in only one dump, so a woken\n  \
             task's wait counts as delay there and as blocked time in the other\n\n",
        );
    } else {
        table(
            &mut out,
            keyed(&base.delay, &inc.delay, Unit::TimePerSec),
            "task",
            opts,
        );
    }

    runq_section(&mut out, &base, &inc, opts);
    if let Some((b, i)) = source(
        &mut out,
        "blocked time by kernel stack",
        &base.stacks,
        &inc.stacks,
    ) {
        out.push_str(
            "  time tasks spent asleep, per second, by where in the kernel they blocked\n\n",
        );
        table(
            &mut out,
            keyed(b, i, Unit::TimePerSec),
            "stack, innermost first",
            opts,
        );
    }
    if let Some((b, i)) = source(&mut out, "block i/o latency", &base.block, &inc.block) {
        out.push_str("  p99 issue-to-completion latency per device and operation\n\n");
        let mut rows = Vec::new();
        for key in union(b, i) {
            let p99 =
                |m: &BTreeMap<String, Vec<u64>>| m.get(&key).map(|v| percentile(v, 99.0) as f64);
            let rate = |m: &BTreeMap<String, Vec<u64>>, ns| {
                format!(
                    "{:.1}/s",
                    per_sec(m.get(&key).map_or(0, Vec::len) as f64, ns)
                )
            };
            let mut row = Row::new(key.clone(), Unit::Time, p99(b), p99(i));
            row.note = format!(
                "  ({} -> {})",
                rate(b, base.window_ns),
                rate(i, inc.window_ns)
            );
            rows.push(row);
        }
        table(&mut out, rows, "device op  (requests per second)", opts);
    }
    if let Some((b, i)) = source(&mut out, "interrupt time", &base.irq, &inc.irq) {
        out.push_str("  share of each cpu spent in device interrupt handlers and softirqs\n\n");
        // A cpu with no interrupt time in any interval is simply absent.
        let rows = union(b, i)
            .into_iter()
            .map(|cpu| {
                let get = |m: &BTreeMap<u32, f64>| Some(m.get(&cpu).copied().unwrap_or(0.0));
                Row::new(format!("cpu {cpu}"), Unit::Percent, get(b), get(i))
            })
            .collect();
        table(&mut out, rows, "cpu", opts);
    }
    out
}

/// Say whether the two dumps measure the same thing, before any number.
fn comparability(out: &mut String, b: &Dump, i: &Dump, bp: &Profile, ip: &Profile) {
    rule(out, "comparability");
    let mut warnings: Vec<String> = Vec::new();
    if b.host.hostname != i.host.hostname {
        warnings.push(format!(
            "different hosts ({} and {}): this compares two machines",
            b.host.hostname, i.host.hostname
        ));
    } else if b.host.boot_id != i.host.boot_id {
        warnings.push(
            "different boots of the same host: fine for a baseline, but pids, cgroup IDs \
             and anything that changed at the reboot differ"
                .into(),
        );
    }
    if b.host.kernel != i.host.kernel {
        warnings.push(format!(
            "different kernels ({} and {}): scheduler behaviour and stacks may differ",
            b.host.kernel, i.host.kernel
        ));
    }
    let (bs, is) = (scope(b), scope(i));
    if bs != is {
        warnings.push(format!(
            "different scope (baseline {bs}, incident {is}): tasks outside either scope \
             show as new or gone"
        ));
    }
    for (name, bh, ih) in [
        ("run-queue latency", b.runq_measured, i.runq_measured),
        ("kernel stacks", b.stacks_recorded, i.stacks_recorded),
        ("block i/o", b.block_io_recorded, i.block_io_recorded),
        ("interrupt time", b.irq_recorded, i.irq_recorded),
    ] {
        if bh != ih {
            let side = if bh { "baseline" } else { "incident" };
            warnings.push(format!("{name} recorded only in the {side}: not compared"));
        }
    }
    for (side, dump, p) in [("baseline", b, bp), ("incident", i, ip)] {
        if dump.events.is_empty() {
            warnings.push(format!("the {side} has no context switches"));
        } else if p.switch_ns < SHORT_WINDOW_NS {
            warnings.push(format!(
                "the {side} covers only {:.3}s of context switches: its rates are noisy",
                ns_to_s(p.switch_ns)
            ));
        }
        if p.drop_pct > HIGH_DROP_PCT {
            warnings.push(format!(
                "the {side} lost {:.1}% of switches to kernel drops: its totals undercount",
                p.drop_pct
            ));
        }
        let o = &dump.overhead;
        if o.lifecycle_dropped_kernel > 0 || o.block_io_dropped_kernel > 0 {
            warnings.push(format!(
                "the {side} lost {} fork/exec/exit and {} block i/o events to kernel drops",
                o.lifecycle_dropped_kernel, o.block_io_dropped_kernel
            ));
        }
    }
    if warnings.is_empty() {
        out.push_str("  no problems: same host, boot, kernel, scope and sources, few drops\n");
    }
    for w in warnings {
        out.push_str(&format!("  WARNING: {}\n", printable(&w)));
    }
    out.push('\n');
}

/// What part of the machine a dump recorded.
fn scope(d: &Dump) -> String {
    let sorted = |v: &[u32]| {
        let mut v = v.to_vec();
        v.sort_unstable();
        v
    };
    if !d.filter_cgroups.is_empty() {
        let mut paths = d.filter_cgroups.clone();
        paths.sort();
        format!("cgroups {}", paths.join(", "))
    } else if !d.filter_tgids.is_empty() {
        format!("processes {:?}", sorted(&d.filter_tgids))
    } else if !d.filter_pids.is_empty() {
        format!("threads {:?}", sorted(&d.filter_pids))
    } else {
        "machine-wide".into()
    }
}

fn summary(out: &mut String, b: &Profile, i: &Profile) {
    rule(out, "summary");
    let mut rows = vec![Row::new(
        "context switches",
        Unit::PerSec,
        Some(per_sec(b.switches as f64, b.switch_ns)),
        Some(per_sec(i.switches as f64, i.switch_ns)),
    )];
    if b.busy_pct.is_some() || i.busy_pct.is_some() {
        let mut busy = Row::new("cpu busy, all cpus", Unit::Percent, b.busy_pct, i.busy_pct);
        // A scoped recording cannot see the whole machine.
        busy.presence = false;
        rows.push(busy);
    }
    for (label, bn, inn) in [
        ("forks", b.forks, i.forks),
        ("execs", b.execs, i.execs),
        ("exits", b.exits, i.exits),
    ] {
        rows.push(Row::new(
            label,
            Unit::PerSec,
            Some(per_sec(bn as f64, b.window_ns)),
            Some(per_sec(inn as f64, i.window_ns)),
        ));
    }
    rows.push(Row::new(
        "switches lost to kernel drops (since attach)",
        Unit::Percent,
        Some(b.drop_pct),
        Some(i.drop_pct),
    ));
    header(out, "");
    for row in &rows {
        line(out, row);
    }
    out.push('\n');
}

fn runq_section(out: &mut String, b: &Profile, i: &Profile, opts: DiffOptions) {
    let Some(((ball, bcpu), (iall, icpu))) = source(out, "run-queue latency", &b.runq, &i.runq)
    else {
        return;
    };
    out.push_str("  time from wakeup or preemption until running; per cpu p99 below\n\n");
    let pct = |v: &[u64], p: f64| (!v.is_empty()).then(|| percentile(v, p) as f64);
    let mut rows: Vec<Row> = [("p50", 50.0), ("p90", 90.0), ("p99", 99.0), ("max", 100.0)]
        .into_iter()
        .map(|(label, p)| Row::new(label, Unit::Time, pct(ball, p), pct(iall, p)))
        .collect();
    rows.push(Row::new(
        "measured switch-ins",
        Unit::PerSec,
        Some(per_sec(ball.len() as f64, b.switch_ns)),
        Some(per_sec(iall.len() as f64, i.switch_ns)),
    ));
    header(out, "all cpus");
    for row in &rows {
        line(out, row);
    }
    out.push('\n');
    let rows = union(bcpu, icpu)
        .into_iter()
        .map(|cpu| {
            let get = |m: &BTreeMap<u32, Vec<u64>>| m.get(&cpu).and_then(|v| pct(v, 99.0));
            Row::new(format!("cpu {cpu} p99"), Unit::Time, get(bcpu), get(icpu))
        })
        .collect();
    table(out, rows, "cpu", opts);
}

/// Print the section title. Returns both sides when both recorded the
/// source; otherwise says which one lacks it and returns `None`.
fn source<'a, T>(
    out: &mut String,
    title: &str,
    b: &'a Option<T>,
    i: &'a Option<T>,
) -> Option<(&'a T, &'a T)> {
    match (b, i) {
        (None, None) => None,
        (Some(b), Some(i)) => {
            rule(out, title);
            Some((b, i))
        }
        (b, _) => {
            rule(out, title);
            let side = if b.is_some() { "baseline" } else { "incident" };
            out.push_str(&format!("  not compared: recorded only in the {side}\n\n"));
            None
        }
    }
}

/// Every key of either map, sorted.
fn union<K: Ord + Clone, V>(b: &BTreeMap<K, V>, i: &BTreeMap<K, V>) -> Vec<K> {
    let mut keys: Vec<K> = b.keys().chain(i.keys()).cloned().collect();
    keys.sort();
    keys.dedup();
    keys
}

/// One row per name; a name missing on one side is new or gone.
fn keyed(b: &BTreeMap<String, f64>, i: &BTreeMap<String, f64>, unit: Unit) -> Vec<Row> {
    union(b, i)
        .into_iter()
        .map(|k| {
            let (bv, iv) = (b.get(&k).copied(), i.get(&k).copied());
            Row::new(k, unit, bv, iv)
        })
        .collect()
}

/// Rows ranked by the size of their change, largest first.
fn table(out: &mut String, mut rows: Vec<Row>, what: &str, opts: DiffOptions) {
    if rows.is_empty() {
        out.push_str("  none recorded in either dump\n\n");
        return;
    }
    rows.sort_by(|x, y| {
        y.change()
            .abs()
            .total_cmp(&x.change().abs())
            .then_with(|| x.label.cmp(&y.label))
    });
    header(out, what);
    for row in rows.iter().take(opts.top) {
        line(out, row);
    }
    if rows.len() > opts.top {
        out.push_str(&format!("  ... and {} more\n", rows.len() - opts.top));
    }
    out.push('\n');
}

fn header(out: &mut String, what: &str) {
    let line = format!(
        "  {:>10} {:>10} {:>10}  {what}",
        "baseline", "incident", "change"
    );
    out.push_str(line.trim_end());
    out.push('\n');
}

fn line(out: &mut String, row: &Row) {
    let show = |v: Option<f64>| v.map_or_else(|| "-".to_string(), |v| value(row.unit, v));
    let change = match (row.base, row.inc) {
        (None, _) | (_, None) if !row.presence => "-".to_string(),
        (None, Some(_)) => "new".to_string(),
        (Some(_), None) => "gone".to_string(),
        _ => {
            let c = row.change();
            let sign = if c > 0.0 {
                "+"
            } else if c < 0.0 {
                "-"
            } else {
                ""
            };
            format!("{sign}{}", value(row.unit, c.abs()))
        }
    };
    out.push_str(&format!(
        "  {:>10} {:>10} {:>10}  {}{}\n",
        show(row.base),
        show(row.inc),
        change,
        printable(&row.label),
        printable(&row.note),
    ));
}

fn value(unit: Unit, v: f64) -> String {
    match unit {
        Unit::Percent => format!("{v:.2}%"),
        Unit::PerSec if v >= 100.0 => format!("{v:.0}/s"),
        Unit::PerSec if v >= 1.0 => format!("{v:.1}/s"),
        Unit::PerSec => format!("{v:.2}/s"),
        Unit::Time => fmt_wait(v.round() as u64),
        Unit::TimePerSec => format!("{}/s", fmt_dur(v.round() as u64)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dump::{
        BlockDevice, DumpEvent, HostSnapshot, KernelStack, OverheadInfo, TriggerInfo,
    };

    const NS: u64 = 1_000_000_000;
    const MS: u64 = 1_000_000;

    /// Labels of the table rows in `section`, in printed order.
    fn ranked_labels(out: &str, section: &str) -> Vec<String> {
        let body = out.split(&format!("\n{section}\n")).nth(1).unwrap();
        let body = body.split("\n\n\n").next().unwrap();
        body.lines()
            .filter(|l| {
                let b = l.as_bytes();
                b.len() > 36 && b[12] == b' ' && b[23] == b' ' && &b[34..36] == b"  "
            })
            .filter(|l| !l.contains("  baseline   incident"))
            .map(|l| l[36..].to_string())
            .collect()
    }

    fn ev(ts_ns: u64, cpu: u32, prev: (u32, &str), next: (u32, &str), state: i64) -> DumpEvent {
        DumpEvent {
            ts_ns,
            cpu,
            prev_pid: prev.0,
            prev_comm: prev.1.into(),
            prev_state: state,
            next_pid: next.0,
            next_comm: next.1.into(),
            runq_ns: 0,
            prev_tgid: 0,
            next_tgid: 0,
            prev_cgroup: 0,
            next_cgroup: 0,
            prev_stack: 0,
        }
    }

    fn dump(events: Vec<DumpEvent>, end: u64) -> Dump {
        let d = Dump::new(
            TriggerInfo {
                reason: "manual".into(),
                detail: String::new(),
            },
            0,
            end,
            events,
            Vec::new(),
            OverheadInfo::default(),
            HostSnapshot {
                hostname: "db1".into(),
                kernel: "7.0.0".into(),
                boot_id: "boot-a".into(),
                uptime_ns: 0,
            },
            1_700_000_000_000_000_000,
            1_700_000_000_000_000_000,
            false,
        );
        d.validate().unwrap();
        d
    }

    /// One cpu over `secs` seconds: `name` (pid `pid`) runs for `busy`
    /// seconds from the start, then the cpu is idle.
    fn busy(pid: u32, name: &str, busy: u64, secs: u64) -> Dump {
        dump(
            vec![
                ev(0, 0, (0, "swapper/0"), (pid, name), 0),
                ev(busy * NS, 0, (pid, name), (0, "swapper/0"), 1),
            ],
            secs * NS,
        )
    }

    fn row<'a>(out: &'a str, label: &str) -> &'a str {
        out.lines()
            .find(|l| l.ends_with(&format!("  {label}")))
            .unwrap_or_else(|| panic!("no row {label:?} in\n{out}"))
    }

    /// Found by fuzzing: see `report::tests::huge`.
    #[test]
    fn hostile_totals_saturate_instead_of_panicking() {
        let d = crate::report::tests::huge();
        let base = dump(vec![], 10 * NS);
        render_diff(&d, &d, DiffOptions::default());
        render_diff(&base, &d, DiffOptions::default());
        render_diff(&d, &base, DiffOptions { top: 0 });
    }

    #[test]
    fn rates_are_normalised_by_each_window() {
        // Same 50% load and the same switch rate over 10s and over 40s.
        let base = busy(10, "worker", 5, 10);
        let inc = busy(20, "worker", 20, 40);
        let out = render_diff(&base, &inc, DiffOptions::default());
        let line = row(&out, "worker");
        assert!(
            line.contains("50.00%") && line.trim_start().starts_with("50.00%"),
            "{out}"
        );
        assert!(line.contains(" 0.00% "), "{line}");
        assert!(row(&out, "cpu busy, all cpus").contains(" 0.00% "), "{out}");
        // 2 switches in 10s and 2 in 40s: the rate falls by a factor of 4.
        let switches = row(&out, "context switches");
        assert!(
            switches.contains("0.20/s") && switches.contains("0.05/s"),
            "{switches}"
        );
    }

    #[test]
    fn tasks_match_by_name_not_pid() {
        let base = busy(10, "worker", 2, 10);
        let inc = busy(4321, "worker", 8, 10);
        let out = render_diff(&base, &inc, DiffOptions::default());
        let line = row(&out, "worker");
        assert!(line.contains("20.00%") && line.contains("80.00%"), "{line}");
        assert!(line.contains("+60.00%"), "{line}");
        assert!(!out.contains("new") && !out.contains("gone"), "{out}");
        assert!(out.contains("matched by name (comm), not pid"));
    }

    #[test]
    fn threads_with_one_name_add_up() {
        let base = busy(10, "worker", 2, 10);
        let inc = dump(
            vec![
                ev(0, 0, (0, "swapper/0"), (11, "worker"), 0),
                ev(0, 1, (0, "swapper/1"), (12, "worker"), 0),
                ev(3 * NS, 0, (11, "worker"), (0, "swapper/0"), 1),
                ev(3 * NS, 1, (12, "worker"), (0, "swapper/1"), 1),
            ],
            10 * NS,
        );
        let out = render_diff(&base, &inc, DiffOptions::default());
        assert!(row(&out, "worker").contains("60.00%"), "{out}");
    }

    #[test]
    fn rows_in_one_dump_are_new_or_gone_and_ranked_by_change() {
        let base = dump(
            vec![
                ev(0, 0, (0, "swapper/0"), (10, "old"), 0),
                ev(NS, 0, (10, "old"), (11, "steady"), 1),
                ev(2 * NS, 0, (11, "steady"), (0, "swapper/0"), 1),
            ],
            10 * NS,
        );
        let inc = dump(
            vec![
                ev(0, 0, (0, "swapper/0"), (20, "hog"), 0),
                ev(9 * NS, 0, (20, "hog"), (21, "steady"), 1),
                ev(10 * NS, 0, (21, "steady"), (0, "swapper/0"), 1),
            ],
            11 * NS,
        );
        let out = render_diff(&base, &inc, DiffOptions::default());
        let hog = row(&out, "hog");
        assert!(
            hog.trim_start().starts_with('-') && hog.contains("new"),
            "{hog}"
        );
        assert!(row(&out, "old").contains("gone"), "{out}");
        let tasks = ranked_labels(&out, "cpu by task");
        assert_eq!(tasks, ["hog", "old", "steady"], "{out}");
    }

    #[test]
    fn missing_sources_are_named_and_not_compared() {
        let base = busy(10, "worker", 2, 10);
        let mut inc = busy(10, "worker", 2, 10);
        inc.events[0].runq_ns = 5 * MS as u32;
        inc.runq_measured = true;
        inc.irq_recorded = true;
        inc.validate().unwrap();
        let out = render_diff(&base, &inc, DiffOptions::default());
        assert!(
            out.contains("WARNING: run-queue latency recorded only in the incident"),
            "{out}"
        );
        assert!(out.contains("WARNING: interrupt time recorded only in the incident"));
        assert!(out.contains("run-queue latency\n-----------------\n  not compared"));
        assert!(out.contains("scheduler delay by task") && out.contains("not comparable"));
        assert!(!out.contains("stack"), "{out}");
        assert!(!out.contains("no problems"));
    }

    #[test]
    fn comparable_dumps_say_so() {
        let out = render_diff(
            &busy(1, "a", 2, 10),
            &busy(1, "a", 3, 10),
            DiffOptions::default(),
        );
        assert!(out.contains("no problems: same host"), "{out}");
        assert!(!out.contains("WARNING"));
    }

    #[test]
    fn hosts_scope_short_windows_and_drops_are_flagged() {
        let base = busy(1, "a", 2, 10);
        let mut inc = dump(
            vec![
                ev(0, 0, (0, "swapper/0"), (1, "a"), 0),
                ev(NS / 10, 0, (1, "a"), (0, "swapper/0"), 1),
            ],
            NS / 2,
        );
        inc.host.hostname = "evil\x1b[2J".into();
        inc.host.kernel = "6.1.0".into();
        inc.filter_pids = vec![1];
        inc.overhead.events_recorded = 90;
        inc.overhead.events_dropped_kernel = 10;
        inc.validate().unwrap();
        let out = render_diff(&base, &inc, DiffOptions::default());
        for want in [
            "WARNING: different hosts (db1 and evil\\u{1b}[2J)",
            "WARNING: different kernels (7.0.0 and 6.1.0)",
            "WARNING: different scope (baseline machine-wide, incident threads [1])",
            "WARNING: the incident covers only 0.500s",
            "WARNING: the incident lost 10.0% of switches",
        ] {
            assert!(out.contains(want), "{want}\n{out}");
        }
        assert!(!out.contains('\x1b'));
        // A scoped dump has no machine-wide busy share.
        let busy = row(&out, "cpu busy, all cpus");
        assert!(busy.contains("20.00%") && !busy.contains("gone"), "{busy}");
    }

    #[test]
    fn names_from_dumps_are_escaped() {
        let base = busy(1, "ok", 2, 10);
        let inc = busy(1, "x\x1b[31m\u{202e}", 2, 10);
        let out = render_diff(&base, &inc, DiffOptions::default());
        assert!(!out.contains('\x1b') && !out.contains('\u{202e}'), "{out}");
        assert!(out.contains("x\\u{1b}[31m\\u{202e}"), "{out}");
    }

    #[test]
    fn scheduler_delay_is_a_rate() {
        // `w` is preempted (runnable) for 1s of a 10s window, then 4s of 20s.
        let delayed = |wait: u64, secs: u64| {
            dump(
                vec![
                    ev(0, 0, (0, "swapper/0"), (5, "w"), 0),
                    ev(NS, 0, (5, "w"), (6, "x"), 0),
                    ev((1 + wait) * NS, 0, (6, "x"), (5, "w"), 1),
                ],
                secs * NS,
            )
        };
        let out = render_diff(&delayed(1, 10), &delayed(4, 20), DiffOptions::default());
        let section = out.split("scheduler delay by task").nth(1).unwrap();
        let line = row(section, "w");
        assert!(
            line.contains("100.0ms/s") && line.contains("200.0ms/s"),
            "{line}"
        );
        assert!(line.contains("+100.0ms/s"), "{line}");
    }

    #[test]
    fn run_queue_latency_per_cpu() {
        let with_waits = |waits: &[(u32, u64)]| {
            let mut events = Vec::new();
            for (n, &(cpu, wait)) in waits.iter().enumerate() {
                let mut e = ev(n as u64 * MS, cpu, (0, "swapper"), (100 + n as u32, "t"), 0);
                e.runq_ns = wait as u32;
                events.push(e);
            }
            let mut d = dump(events, 2 * NS);
            d.runq_measured = true;
            d
        };
        let base = with_waits(&[(0, 10_000), (1, 20_000)]);
        let inc = with_waits(&[(0, 10_000), (1, 30 * MS)]);
        let out = render_diff(&base, &inc, DiffOptions::default());
        assert!(row(&out, "cpu 1 p99").contains("+30.0ms"), "{out}");
        assert!(row(&out, "max").contains("30.0ms"), "{out}");
        assert_eq!(
            ranked_labels(&out, "run-queue latency").last().unwrap(),
            "cpu 0 p99"
        );
    }

    #[test]
    fn stacks_match_by_function_names() {
        let blocked = |offset: &str, id: u32, sleep: u64| {
            let mut d = dump(
                vec![
                    ev(0, 0, (0, "swapper/0"), (7, "db"), 0),
                    ev(NS, 0, (7, "db"), (0, "swapper/0"), 2),
                    ev((1 + sleep) * NS, 0, (0, "swapper/0"), (7, "db"), 0),
                ],
                10 * NS,
            );
            d.events[1].prev_stack = id;
            d.stacks_recorded = true;
            d.stacks = vec![KernelStack {
                id,
                frames: vec![
                    "__schedule+0x1".into(),
                    "schedule+0x2".into(),
                    format!("io_schedule+{offset}"),
                    format!("folio_wait_bit+{offset}"),
                ],
            }];
            d.validate().unwrap();
            d
        };
        let out = render_diff(
            &blocked("0x10", 1, 1),
            &blocked("0x99", 9, 5),
            DiffOptions::default(),
        );
        let line = row(&out, "io_schedule < folio_wait_bit");
        assert!(
            line.contains("100.0ms/s") && line.contains("500.0ms/s"),
            "{out}"
        );
    }

    #[test]
    fn block_io_and_irq_compare_per_device_and_cpu() {
        use crate::blockio::BlockIoEvent;
        use crate::irq::{IrqCpu, IrqSample};
        let with = |lat: u64, n: usize, irq_ns: u64| {
            let mut d = busy(1, "a", 1, 10);
            d.block_io_recorded = true;
            d.block_devices = vec![BlockDevice {
                dev: 1 << 20,
                name: Some("sda".into()),
            }];
            d.block_io = (0..n)
                .map(|k| BlockIoEvent {
                    ts_ns: k as u64,
                    latency_ns: lat,
                    dev: 1 << 20,
                    sector: 0,
                    nr_sector: 8,
                    error: 0,
                    rwbs: *b"R\0\0\0\0\0\0\0",
                })
                .collect();
            d.irq_recorded = true;
            d.irq = vec![IrqSample {
                ts_ns: NS,
                interval_ns: NS,
                cpus: vec![IrqCpu {
                    cpu: 2,
                    hardirq_ns: irq_ns,
                    ..Default::default()
                }],
            }];
            d.validate().unwrap();
            d
        };
        let base = with(MS, 10, 10 * MS);
        let mut inc = with(40 * MS, 50, 0);
        inc.irq[0].cpus.clear();
        let out = render_diff(&base, &inc, DiffOptions::default());
        let line = out.lines().find(|l| l.contains("sda read")).unwrap();
        assert!(line.contains("1.0ms") && line.contains("40.0ms"), "{line}");
        assert!(line.contains("(1.0/s -> 5.0/s)"), "{line}");
        // A cpu with no interrupt time is zero, not gone.
        let cpu = row(&out, "cpu 2");
        assert!(
            cpu.contains("1.00%") && cpu.contains("-1.00%") && !cpu.contains("gone"),
            "{cpu}"
        );
    }

    #[test]
    fn process_scoped_dumps_label_by_process() {
        let scoped = |tid: u32, secs: u64| {
            let mut d = dump(
                vec![
                    ev(0, 0, (0, "swapper/0"), (50, "nginx"), 0),
                    ev(NS, 0, (50, "nginx"), (tid, "worker"), 1),
                    ev(secs * NS, 0, (tid, "worker"), (0, "swapper/0"), 1),
                ],
                10 * NS,
            );
            d.schema_version = crate::dump::PROCESS_SCHEMA_VERSION;
            d.filter_tgids = vec![50];
            d.events[0].next_tgid = 50;
            d.events[1].prev_tgid = 50;
            d.events[1].next_tgid = 50;
            d.events[2].prev_tgid = 50;
            d.validate().unwrap();
            d
        };
        let out = render_diff(&scoped(51, 2), &scoped(77, 5), DiffOptions::default());
        assert!(row(&out, "nginx/worker").contains("+30.00%"), "{out}");
        assert!(out.contains("process/thread name"));
    }
}
