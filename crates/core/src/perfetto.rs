//! Perfetto export.
//!
//! Emits the Chrome JSON trace format rather than Perfetto's native protobuf.
//! Perfetto's Trace Processor accepts Chrome JSON directly, so `ui.perfetto.dev`
//! opens the output with nothing installed on the reader's machine, which is the
//! single biggest adoption lever this tool has. Hand-rolling protobuf for our
//! own event types would be a lot of code for no visible gain, so protobuf stays
//! a later optimisation if dump size ever matters.
//!
//! The event model is the classic one: one complete (`ph:"X"`) event per
//! on-CPU slice, per task, so each task gets a track and a stall shows up as a
//! gap in it. Gaps where the task was runnable but had no CPU (scheduler
//! latency) are drawn as `runnable` slices on the same track, so waiting is
//! visible at a glance instead of hiding in slice arguments.

use std::collections::BTreeMap;
use std::io::Write;

use serde::ser::SerializeSeq;
use serde::{Serialize, Serializer};
use serde_json::{json, Value};

use crate::dump::Dump;
use crate::oncpu::OnCpuSlice;

/// Knobs for export size versus completeness.
#[derive(Clone, Copy, Debug)]
pub struct ExportOptions {
    /// Maximum on-CPU slices to emit. Beyond this the oldest are dropped, since
    /// the moments just before the trigger are the interesting ones.
    pub max_slices: usize,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            max_slices: 200_000,
        }
    }
}

/// Convert a dump to Chrome JSON.
pub fn to_chrome_json(dump: &Dump) -> Result<String, serde_json::Error> {
    to_chrome_json_with(dump, ExportOptions::default())
}

pub fn to_chrome_json_with(dump: &Dump, opts: ExportOptions) -> Result<String, serde_json::Error> {
    serde_json::to_string(&trace(dump, opts))
}

/// Write a trace directly to a buffered output without a full JSON tree or
/// output string in memory. The string API above uses the same serializer.
pub fn write_chrome_json(
    writer: impl Write,
    dump: &Dump,
    opts: ExportOptions,
) -> serde_json::Result<()> {
    serde_json::to_writer(writer, &trace(dump, opts))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Trace<'a> {
    display_time_unit: &'static str,
    other_data: Value,
    trace_events: TraceEvents<'a>,
}

struct TraceEvents<'a> {
    dump: &'a Dump,
    slices: Vec<OnCpuSlice>,
    dropped: usize,
    max_slices: usize,
}

fn trace(dump: &Dump, opts: ExportOptions) -> Trace<'_> {
    // PID 0 runs on many CPUs at once. Its overlapping slices cannot share
    // a Chrome track. Exclude it before applying the export budget.
    let mut slices = dump.slices();
    slices.retain(|s| !s.is_idle());
    let dropped = slices.len().saturating_sub(opts.max_slices);
    Trace {
        display_time_unit: "ms",
        other_data: json!({
            "blackbox": {
                "schemaVersion": dump.schema_version,
                "trigger": dump.trigger,
                "host": dump.host,
                "window": dump.window,
                "overhead": dump.overhead,
                "filterPids": dump.filter_pids,
                "filterTgids": dump.filter_tgids,
                "filterCgroups": dump.filter_cgroups,
                "slicesEmitted": slices.len() - dropped,
                "slicesDroppedForSize": dropped,
            },
        }),
        trace_events: TraceEvents {
            dump,
            slices,
            dropped,
            max_slices: opts.max_slices,
        },
    }
}

// These events dominate large exports. Borrow names and serialize numeric
// fields directly so each event costs no heap allocations.
#[derive(Serialize)]
struct SchedEvent<'a> {
    args: SchedArgs<'a>,
    cat: &'static str,
    dur: f64,
    name: &'static str,
    ph: &'static str,
    pid: u32,
    tid: u32,
    ts: f64,
}

#[derive(Serialize)]
#[serde(untagged)]
enum SchedArgs<'a> {
    OnCpu {
        comm: &'a str,
        cpu: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        runq_wait_us: Option<f64>,
        /// The task's cgroup path, or its ID when the path is unknown.
        #[serde(skip_serializing_if = "Option::is_none")]
        cgroup: Option<CgroupLabel<'a>>,
    },
    Runnable {
        waiting_for_cpu_us: f64,
    },
}

#[derive(Serialize)]
#[serde(untagged)]
enum CgroupLabel<'a> {
    Path(&'a str),
    Id(u64),
}

fn cgroup_label(dump: &Dump, id: u64) -> Option<CgroupLabel<'_>> {
    if id == 0 {
        return None;
    }
    Some(
        dump.cgroup_path(id)
            .map_or(CgroupLabel::Id(id), CgroupLabel::Path),
    )
}

fn process_id(tgid: u32, tid: u32) -> u32 {
    if tgid == 0 {
        tid
    } else {
        tgid
    }
}

impl Serialize for TraceEvents<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let dump = self.dump;
        let kept = &self.slices[self.dropped..];
        let base_ns = dump.window.start_monotonic_ns;
        let mut events = serializer.serialize_seq(None)?;

        // Name tracks once, in pid order, including a task whose final
        // switch-in has a wait but no time left to run in this window.
        // Chronological, so the latest name wins: a task that exec'd is
        // named by the program it became.
        let mut names = BTreeMap::new();
        for s in kept {
            names.insert((s.tgid, s.pid), s.comm.as_str());
        }
        if self.max_slices > 0 {
            if let Some(last) = dump
                .events
                .last()
                .filter(|e| dump.tracks(e.next_pid, e.next_tgid, e.next_cgroup))
            {
                names
                    .entry((last.next_tgid, last.next_pid))
                    .or_insert(&last.next_comm);
            }
        }
        for ev in &dump.lifecycle {
            if ev.kind == crate::lifecycle::LifecycleKind::Exec && !ev.comm.is_empty() {
                names.entry((ev.tgid, ev.pid)).or_insert(&ev.comm);
            }
        }
        for ((tgid, pid), comm) in names {
            if tgid != 0 {
                events.serialize_element(&json!({
                    "name": "thread_name", "ph": "M", "pid": tgid, "tid": pid,
                    "args": { "name": comm },
                }))?;
                if tgid != pid {
                    continue;
                }
            }
            events.serialize_element(&json!({
                "name": "process_name", "ph": "M", "pid": pid, "tid": pid,
                "args": { "name": comm },
            }))?;
        }

        for s in kept {
            events.serialize_element(&SchedEvent {
                name: "on-cpu",
                cat: "sched",
                ph: "X",
                ts: ns_to_us(s.start_ns.saturating_sub(base_ns)),
                dur: ns_to_us(s.duration_ns()),
                pid: process_id(s.tgid, s.pid),
                tid: s.pid,
                args: SchedArgs::OnCpu {
                    cpu: s.cpu,
                    comm: &s.comm,
                    runq_wait_us: s.runq_ns.map(ns_to_us),
                    cgroup: cgroup_label(dump, s.cgroup),
                },
            })?;
        }

        // A wait can precede its first visible slice. Clip it to the window
        // and omit waits that ended before the retained slice budget.
        let earliest = if self.dropped > 0 {
            kept.first().map_or(u64::MAX, |s| s.start_ns)
        } else {
            base_ns
        };
        if self.max_slices > 0 {
            for (g, _) in dump
                .gaps_with_state()
                .filter(|(g, _)| g.runnable && g.end_ns >= earliest)
            {
                let start = g.start_ns.max(base_ns);
                if g.end_ns <= start {
                    continue;
                }
                let dur = ns_to_us(g.end_ns - start);
                events.serialize_element(&SchedEvent {
                    name: "runnable",
                    cat: "sched",
                    ph: "X",
                    ts: ns_to_us(start - base_ns),
                    dur,
                    pid: process_id(g.tgid, g.pid),
                    tid: g.pid,
                    args: SchedArgs::Runnable {
                        waiting_for_cpu_us: dur,
                    },
                })?;
            }
        }

        // Lifecycle events become instant markers on their process's track, so a
        // fork storm or a dying daemon is visible next to the scheduling picture.
        for ev in &dump.lifecycle {
            let (name, args) = match ev.kind {
                crate::lifecycle::LifecycleKind::Fork => (
                    format!(
                        "fork: {} (pid {}) -> {} (pid {})",
                        ev.comm, ev.pid, ev.name, ev.peer_pid
                    ),
                    json!({ "child_pid": ev.peer_pid, "child_comm": ev.name }),
                ),
                crate::lifecycle::LifecycleKind::Exec => (
                    format!("exec: {}", ev.name),
                    if ev.argv.is_empty() {
                        json!({ "old_pid": ev.peer_pid, "path": ev.name })
                    } else {
                        json!({
                            "old_pid": ev.peer_pid,
                            "path": ev.name,
                            "argv": &ev.argv,
                            "argv_truncated": ev.argv_truncated,
                        })
                    },
                ),
                crate::lifecycle::LifecycleKind::Exit => (
                    format!("exit: {} (pid {})", ev.comm, ev.pid),
                    json!({ "prio": ev.value }),
                ),
            };
            events.serialize_element(&json!({
                "name": name,
                "cat": "process",
                "ph": "I",
                "s": "t",
                "ts": ns_to_us(ev.ts_ns.saturating_sub(base_ns)),
                "pid": process_id(ev.tgid,ev.pid),
                "tid": ev.pid,
                "args": args,
            }))?;
        }

        // Interrupt time as one counter track per CPU, in percent of the
        // interval, set at the start of each interval. A CPU missing from a
        // sample had none, so it reads 0 rather than holding its last value.
        let irq_cpus: std::collections::BTreeSet<u32> = dump
            .irq
            .iter()
            .flat_map(|s| s.cpus.iter().map(|c| c.cpu))
            .collect();
        for sample in &dump.irq {
            let start = sample.ts_ns.saturating_sub(sample.interval_ns);
            for &cpu in &irq_cpus {
                let c = sample.cpus.iter().find(|c| c.cpu == cpu);
                let pct = |ns: u64| 100.0 * ns as f64 / sample.interval_ns as f64;
                events.serialize_element(&json!({
                    "name": format!("interrupt time cpu {cpu} (%)"),
                    "cat": "irq",
                    "ph": "C",
                    "ts": ns_to_us(start.saturating_sub(base_ns)),
                    "pid": 0,
                    "args": {
                        "hardirq": c.map_or(0.0, |c| pct(c.hardirq_ns)),
                        "softirq": c.map_or(0.0, |c| pct(c.softirq_total())),
                    },
                }))?;
            }
        }

        // Mark where the trigger fired, so the export is self-locating.
        events.serialize_element(&json!({
            "name": format!("trigger: {}", dump.trigger.reason),
            "cat": "blackbox",
            "ph": "I",
            "s": "t",
            "ts": ns_to_us(dump.window.end_monotonic_ns.saturating_sub(base_ns)),
            "pid": 0,
            "tid": 0,
            "args": { "detail": dump.trigger.detail },
        }))?;

        events.end()
    }
}

/// Chrome trace timestamps are microseconds and may be fractional.
fn ns_to_us(ns: u64) -> f64 {
    ns as f64 / 1_000.0
}

#[cfg(test)]
mod tests {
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

    fn dump_with(events: Vec<DumpEvent>, end: u64) -> Dump {
        Dump::new(
            TriggerInfo {
                reason: "manual".into(),
                detail: "test".into(),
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

    fn sample() -> Dump {
        dump_with(
            vec![
                ev(0, 0, 999, 1, 1),
                ev(NS, 0, 1, 2, 0),
                ev(2 * NS, 0, 2, 1, 0),
            ],
            3 * NS,
        )
    }

    fn parse(s: &str) -> Value {
        serde_json::from_str(s).expect("valid JSON")
    }

    #[test]
    fn a_task_that_execs_is_named_by_its_latest_comm() {
        let mut events = vec![
            ev(0, 0, 999, 5, 1),
            ev(NS / 1000, 0, 5, 7, 0x100),
            ev(2 * NS / 1000, 0, 7, 5, 1),
        ];
        events[0].next_comm = "sh".into();
        events[2].next_comm = "stress".into();
        let v = parse(&to_chrome_json(&dump_with(events, 10 * NS)).unwrap());
        let names: Vec<&Value> = v["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["ph"] == "M" && e["tid"] == 5)
            .map(|e| &e["args"]["name"])
            .collect();
        assert_eq!(names, ["stress"]);
    }

    #[test]
    fn interrupt_time_becomes_counter_tracks() {
        let mut d = sample();
        d.irq_recorded = true;
        let mut busy = crate::irq::IrqCpu {
            cpu: 2,
            hardirq_ns: 25_000_000,
            ..Default::default()
        };
        busy.softirq_ns[1] = 50_000_000;
        d.irq = vec![
            crate::irq::IrqSample {
                ts_ns: d.window.start_monotonic_ns + 250_000_000,
                interval_ns: 250_000_000,
                cpus: vec![busy],
            },
            crate::irq::IrqSample {
                ts_ns: d.window.start_monotonic_ns + 500_000_000,
                interval_ns: 250_000_000,
                cpus: vec![],
            },
        ];
        let v: Value = serde_json::from_str(&to_chrome_json(&d).unwrap()).unwrap();
        let counters: Vec<_> = v["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["ph"] == "C")
            .collect();
        assert_eq!(counters.len(), 2);
        assert_eq!(counters[0]["name"], "interrupt time cpu 2 (%)");
        assert_eq!(counters[0]["args"]["hardirq"], 10.0);
        assert_eq!(counters[0]["args"]["softirq"], 20.0);
        assert_eq!(
            counters[1]["args"]["softirq"], 0.0,
            "a quiet interval reads 0"
        );
    }

    #[test]
    fn output_is_valid_chrome_json_with_the_expected_top_level_keys() {
        let v = parse(&to_chrome_json(&sample()).unwrap());
        assert!(v.get("traceEvents").unwrap().is_array());
        assert!(v.get("otherData").unwrap().get("blackbox").is_some());
        assert_eq!(v["displayTimeUnit"], "ms");
    }

    #[test]
    fn emits_one_complete_event_per_on_cpu_slice() {
        let v = parse(&to_chrome_json(&sample()).unwrap());
        let slices: Vec<&Value> = v["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["ph"] == "X" && e["name"] == "on-cpu")
            .collect();
        // task1, task2, task1 across the window.
        assert_eq!(slices.len(), 3);
        assert!(slices.iter().all(|e| e["cat"] == "sched"));
    }

    #[test]
    fn timestamps_are_microseconds_relative_to_window_start() {
        let v = parse(&to_chrome_json(&sample()).unwrap());
        let first = v["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["ph"] == "X" && e["name"] == "on-cpu")
            .unwrap();
        assert_eq!(first["ts"].as_f64(), Some(0.0));
        assert_eq!(first["dur"].as_f64(), Some(1_000_000.0));
    }

    #[test]
    fn runnable_gaps_become_their_own_slices() {
        // task1 yields at 1s (prev_state 0, still runnable) and gets the CPU
        // back at 2s: one second of scheduler latency on task1's track.
        let v = parse(&to_chrome_json(&sample()).unwrap());
        let runnable: Vec<&Value> = v["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["name"] == "runnable")
            .collect();
        assert_eq!(runnable.len(), 1);
        assert_eq!(runnable[0]["pid"], 1);
        assert_eq!(runnable[0]["ts"].as_f64(), Some(1_000_000.0));
        assert_eq!(runnable[0]["dur"].as_f64(), Some(1_000_000.0));
    }

    #[test]
    fn blocked_gaps_are_not_drawn_as_runnable() {
        // task1 blocks (state 1) at 1s and runs again at 2s with no measured
        // wait: that gap is sleep, not scheduler latency.
        let d = dump_with(
            vec![
                ev(0, 0, 999, 1, 1),
                ev(NS, 0, 1, 2, 1),
                ev(2 * NS, 0, 2, 1, 1),
            ],
            3 * NS,
        );
        let v = parse(&to_chrome_json(&d).unwrap());
        assert!(v["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["name"] != "runnable"));
    }

    #[test]
    fn a_wait_starting_before_the_window_is_clipped_to_it() {
        // task1's first slice reports a 5s run-queue wait, but the window
        // starts at 0: the runnable slice must not start before it.
        let mut first = ev(NS, 0, 999, 1, 1);
        first.runq_ns = 3_000_000_000;
        let d = dump_with(vec![first, ev(2 * NS, 0, 1, 2, 1)], 3 * NS);
        let v = parse(&to_chrome_json(&d).unwrap());
        let r = v["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "runnable")
            .expect("a runnable slice for the measured wait");
        assert_eq!(r["ts"].as_f64(), Some(0.0));
        assert_eq!(r["dur"].as_f64(), Some(1_000_000.0));
    }

    #[test]
    fn zero_length_slices_still_get_a_positive_duration() {
        // Perfetto drops zero-duration X events, which would silently lose data.
        let d = dump_with(vec![ev(0, 0, 999, 1, 1), ev(0, 0, 1, 2, 0)], 0);
        let v = parse(&to_chrome_json(&d).unwrap());
        for e in v["traceEvents"].as_array().unwrap() {
            if e["ph"] == "X" {
                assert!(e["dur"].as_f64().unwrap() > 0.0);
            }
        }
    }

    #[test]
    fn process_names_are_declared_once_per_pid() {
        let v = parse(&to_chrome_json(&sample()).unwrap());
        let meta: Vec<&Value> = v["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["name"] == "process_name")
            .collect();
        assert_eq!(meta.len(), 2, "task1 and task2 only");
        let mut pids: Vec<u64> = meta.iter().map(|e| e["pid"].as_u64().unwrap()).collect();
        pids.sort_unstable();
        assert_eq!(pids, vec![1, 2]);
    }

    #[test]
    fn trigger_marker_is_present_and_at_the_window_end() {
        let v = parse(&to_chrome_json(&sample()).unwrap());
        let t = v["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"].as_str().unwrap().starts_with("trigger:"))
            .expect("trigger marker");
        assert_eq!(t["ts"].as_f64(), Some(3_000_000.0));
        assert_eq!(t["args"]["detail"], "test");
    }

    #[test]
    fn cpu_is_recorded_in_args() {
        let v = parse(&to_chrome_json(&sample()).unwrap());
        let s = v["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["ph"] == "X")
            .unwrap();
        assert_eq!(s["args"]["cpu"], 0);
        assert_eq!(s["args"]["comm"], "task1");
        assert!(s["args"].get("cgroup").is_none());
    }

    #[test]
    fn cgroups_label_slices_by_path_or_id() {
        let mut d = sample();
        for e in &mut d.events {
            e.next_cgroup = if e.next_pid == 1 { 5 } else { 6 };
        }
        d.cgroups_recorded = true;
        d.cgroups = vec![crate::dump::CgroupName {
            id: 5,
            path: Some("/a.slice".into()),
        }];
        let v = parse(&to_chrome_json(&d).unwrap());
        let label = |pid: u32| {
            v["traceEvents"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["ph"] == "X" && e["tid"] == pid && e["name"] == "on-cpu")
                .map(|e| e["args"]["cgroup"].clone())
                .unwrap()
        };
        assert_eq!(label(1), "/a.slice");
        assert_eq!(label(2), 6);
    }

    #[test]
    fn metadata_records_trigger_and_overhead() {
        let v = parse(&to_chrome_json(&sample()).unwrap());
        let b = &v["otherData"]["blackbox"];
        assert_eq!(b["trigger"]["reason"], "manual");
        assert_eq!(b["schemaVersion"], crate::dump::SCHEMA_VERSION);
        assert!(b["overhead"].is_object());
    }

    #[test]
    fn slice_budget_drops_the_oldest_and_says_so() {
        // Alternate the running task so each event produces a distinct slice,
        // rather than repeating one pid and merging into a single interval.
        let events: Vec<DumpEvent> = (0..50u64)
            .map(|i| {
                let (prev, next) = if i % 2 == 1 { (1, 2) } else { (2, 1) };
                ev(i * NS, 0, prev, next, 0)
            })
            .collect();
        let d = dump_with(events, 50 * NS);
        assert_eq!(d.slices().len(), 50, "fixture should yield 50 slices");

        let opts = ExportOptions { max_slices: 10 };
        let v = parse(&to_chrome_json_with(&d, opts).unwrap());
        let n = v["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["ph"] == "X" && e["name"] == "on-cpu")
            .count();
        assert_eq!(n, 10);
        assert_eq!(v["otherData"]["blackbox"]["slicesDroppedForSize"], 40);
    }

    #[test]
    fn within_budget_nothing_is_dropped() {
        let v = parse(&to_chrome_json(&sample()).unwrap());
        assert_eq!(v["otherData"]["blackbox"]["slicesDroppedForSize"], 0);
        assert_eq!(v["otherData"]["blackbox"]["slicesEmitted"], 3);
    }

    #[test]
    fn lifecycle_events_become_instant_markers() {
        use crate::lifecycle::{LifecycleEvent, LifecycleKind};
        let mut d = sample();
        d.lifecycle = vec![LifecycleEvent {
            tgid: 0,
            ts_ns: NS,
            kind: LifecycleKind::Exit,
            pid: 9,
            peer_pid: 0,
            value: 120,
            comm: "worker".into(),
            name: String::new(),
            argv: crate::lifecycle::Argv::default(),
            argv_truncated: false,
        }];
        let v = parse(&to_chrome_json(&d).unwrap());
        let instants: Vec<&Value> = v["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["ph"] == "I" && e["cat"] == "process")
            .collect();
        assert_eq!(instants.len(), 1);
        let ev = instants[0];
        assert!(ev["name"].as_str().unwrap().starts_with("exit: worker"));
        assert_eq!(ev["pid"], 9);
        assert_eq!(ev["ts"].as_f64(), Some(1_000_000.0));
        assert_eq!(ev["args"]["prio"], 120);
    }

    #[test]
    fn empty_dump_still_produces_a_loadable_trace() {
        let d = dump_with(vec![], 0);
        let s = to_chrome_json(&d).unwrap();
        let v = parse(&s);
        assert!(v["traceEvents"].is_array());
    }

    #[test]
    fn export_is_deterministic() {
        assert_eq!(
            to_chrome_json(&sample()).unwrap(),
            to_chrome_json(&sample()).unwrap()
        );
    }

    #[test]
    fn streamed_trace_keeps_the_last_wait_without_inventing_cpu_time() {
        let mut last = ev(2 * NS, 0, 5, 9, 1);
        last.runq_ns = 40_000_000;
        let mut d = dump_with(vec![ev(NS, 0, 9, 5, 1), last], 2 * NS);
        d.runq_measured = true;
        d.filter_pids = vec![9];
        let mut buf = Vec::new();
        write_chrome_json(&mut buf, &d, ExportOptions::default()).unwrap();
        assert_eq!(buf, to_chrome_json(&d).unwrap().as_bytes());
        let v: Value = serde_json::from_slice(&buf).unwrap();
        let events = v["traceEvents"].as_array().unwrap();
        assert!(events
            .iter()
            .all(|e| e["pid"] != 5 && e["name"] != "on-cpu"));
        let wait = events.iter().find(|e| e["name"] == "runnable").unwrap();
        assert_eq!(wait["pid"], 9);
        assert_eq!(wait["dur"], 40_000.0);
        assert_eq!(v["otherData"]["blackbox"]["filterPids"], json!([9]));
    }

    #[test]
    fn zero_budget_omits_scheduler_slices_and_waits() {
        let v = parse(&to_chrome_json_with(&sample(), ExportOptions { max_slices: 0 }).unwrap());
        let events = v["traceEvents"].as_array().unwrap();
        assert!(events.iter().all(|e| e["cat"] != "sched"));
        assert_eq!(v["otherData"]["blackbox"]["slicesDroppedForSize"], 3);
    }

    #[test]
    fn sub_microsecond_timing_survives_export() {
        let d = dump_with(
            vec![
                ev(0, 0, 999, 1, 1),
                ev(1_500, 0, 1, 2, 0),
                ev(2_250, 0, 2, 1, 0),
            ],
            3_000,
        );
        let v = parse(&to_chrome_json(&d).unwrap());
        let durs: Vec<f64> = v["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["ph"] == "X" && e["name"] == "on-cpu")
            .map(|e| e["dur"].as_f64().unwrap())
            .collect();
        assert_eq!(durs, vec![1.5, 0.75, 0.75]);
    }

    #[test]
    fn idle_task_slices_are_not_exported() {
        let d = dump_with(
            vec![ev(0, 0, 999, 0, 1), ev(0, 1, 999, 0, 1), ev(NS, 0, 0, 5, 0)],
            2 * NS,
        );
        let v = parse(&to_chrome_json(&d).unwrap());
        let idle = v["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["ph"] == "X" && e["pid"] == 0)
            .count();
        assert_eq!(idle, 0);
    }

    #[test]
    fn measured_waits_are_attached_to_their_slice() {
        let mut e = ev(10 * NS, 0, 999, 1, 1);
        e.runq_ns = 1_500;
        let d = dump_with(vec![e], 20 * NS);
        let v: Value = serde_json::from_str(&to_chrome_json(&d).unwrap()).unwrap();
        let slice = v["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == "on-cpu")
            .expect("an on-cpu slice");
        assert_eq!(slice["args"]["runq_wait_us"].as_f64(), Some(1.5));
    }
}
