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

use serde_json::{json, Value};

use crate::dump::Dump;
use crate::oncpu::{self, OnCpuSlice};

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
    // The idle task (pid 0) runs on every CPU at once. Emitted on one track
    // its slices overlap, which Chrome JSON cannot represent (X events on a
    // thread must nest), so Perfetto mangles or drops them. Idle reads
    // clearly as the gaps in the real tasks' tracks instead.
    let all: Vec<OnCpuSlice> = dump.slices().into_iter().filter(|s| !s.is_idle()).collect();
    let (kept, dropped) = trim(&all, opts.max_slices);
    let base_ns = dump.window.start_monotonic_ns;

    let mut events: Vec<Value> = Vec::with_capacity(kept.len() * 2 + 4);

    // Process-name metadata first, so tracks are labelled from the outset.
    // Declared per unique pid: Chrome only accepts one per pid. Exec events
    // also label their pid, since a brand-new binary may never appear as a
    // sched slice (it ran on another CPU outside the window, or exited).
    let mut task_meta = unique_tasks(&kept);
    let mut declared: std::collections::HashSet<u32> =
        task_meta.iter().map(|(pid, _)| *pid).collect();
    for ev in &dump.lifecycle {
        if ev.kind == crate::lifecycle::LifecycleKind::Exec
            && !ev.comm.is_empty()
            && declared.insert(ev.pid)
        {
            task_meta.push((ev.pid, ev.comm.clone()));
        }
    }
    task_meta.sort_by_key(|(pid, _)| *pid);
    for (pid, comm) in &task_meta {
        events.push(json!({
            "name": "process_name",
            "ph": "M",
            "pid": pid,
            "tid": pid,
            "args": { "name": comm },
        }));
    }

    for s in &kept {
        let mut args = json!({ "cpu": s.cpu, "comm": s.comm });
        // Click a slice in Perfetto to see how long the task queued for it.
        if let Some(wait) = s.runq_ns {
            args["runq_wait_us"] = json!(ns_to_us(wait));
        }
        events.push(json!({
            "name": "on-cpu",
            "cat": "sched",
            "ph": "X",
            // Chrome trace timestamps are microseconds.
            "ts": ns_to_us(s.start_ns.saturating_sub(base_ns)),
            // Fractional microseconds keep sub-µs slices distinct; integer
            // truncation made adjacent short slices overlap and nest wrongly.
            "dur": ns_to_us(s.duration_ns()).max(0.001),
            "pid": s.pid,
            "tid": s.pid,
            "args": args,
        }));
    }

    // Runnable gaps between a task's slices: it wanted a CPU and did not
    // have one. They sit strictly between that task's on-CPU slices, so they
    // never overlap them on the track. A wait that began before the window
    // (a first slice's measured run-queue wait) is clipped to the window.
    for g in oncpu::gaps(&kept).into_iter().filter(|g| g.runnable) {
        let start = g.start_ns.max(base_ns);
        if g.end_ns <= start {
            continue;
        }
        events.push(json!({
            "name": "runnable",
            "cat": "sched",
            "ph": "X",
            "ts": ns_to_us(start - base_ns),
            "dur": ns_to_us(g.end_ns - start).max(0.001),
            "pid": g.pid,
            "tid": g.pid,
            "args": { "waiting_for_cpu_us": ns_to_us(g.end_ns - start) },
        }));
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
                json!({ "old_pid": ev.peer_pid, "path": ev.name }),
            ),
            crate::lifecycle::LifecycleKind::Exit => (
                format!("exit: {} (pid {})", ev.comm, ev.pid),
                json!({ "prio": ev.value }),
            ),
        };
        events.push(json!({
            "name": name,
            "cat": "process",
            "ph": "I",
            "s": "t",
            "ts": ns_to_us(ev.ts_ns.saturating_sub(base_ns)),
            "pid": ev.pid,
            "tid": ev.pid,
            "args": args,
        }));
    }

    // Mark where the trigger fired, so the export is self-locating.
    events.push(json!({
        "name": format!("trigger: {}", dump.trigger.reason),
        "cat": "blackbox",
        "ph": "I",
        "s": "t",
        "ts": ns_to_us(dump.window.end_monotonic_ns.saturating_sub(base_ns)),
        "pid": 0,
        "tid": 0,
        "args": { "detail": dump.trigger.detail },
    }));

    let trace = json!({
        "displayTimeUnit": "ms",
        "traceEvents": events,
        "otherData": {
            "blackbox": {
                "schemaVersion": dump.schema_version,
                "trigger": dump.trigger,
                "host": dump.host,
                "window": dump.window,
                "overhead": dump.overhead,
                "slicesEmitted": kept.len(),
                "slicesDroppedForSize": dropped,
            },
        },
    });

    serde_json::to_string(&trace)
}

/// Chrome trace timestamps are microseconds and may be fractional.
fn ns_to_us(ns: u64) -> f64 {
    ns as f64 / 1_000.0
}

/// Drop the oldest slices once over budget, reporting how many went.
fn trim(slices: &[OnCpuSlice], max: usize) -> (Vec<OnCpuSlice>, usize) {
    if slices.len() <= max {
        return (slices.to_vec(), 0);
    }
    let start = slices.len() - max;
    (slices[start..].to_vec(), start)
}

fn unique_tasks(slices: &[OnCpuSlice]) -> Vec<(u32, String)> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for s in slices {
        if seen.insert(s.pid) {
            out.push((s.pid, s.comm.clone()));
        }
    }
    out.sort_by_key(|(pid, _)| *pid);
    out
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
            ts_ns: NS,
            kind: LifecycleKind::Exit,
            pid: 9,
            peer_pid: 0,
            value: 120,
            comm: "worker".into(),
            name: String::new(),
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
