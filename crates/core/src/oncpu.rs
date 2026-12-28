//! Turning a stream of switch events back into on-CPU intervals.
//!
//! `sched_switch` tells us who left and who arrived, never how long anybody ran.
//! But the transitions carry enough information to recover durations exactly:
//! on each CPU the events arrive in order, so an interval is bounded by the two
//! switches that surround it.
//!
//! Doing this in userspace rather than keeping per-CPU state in BPF is
//! deliberate. Kernel-side tracking would mean a per-CPU map that must stay
//! coherent with the switch stream under concurrency. Reconstructing afterwards
//! keeps that work off the hot path.
//!
//! The payoff beyond "top CPU consumer" is the `prev_state` carried on each
//! interval, which distinguishes scheduler latency from time genuinely blocked:
//! a task that was still `TASK_RUNNING` when it lost the CPU owed the CPU time
//! it did not get, while a task in an interruptible sleep was waiting on
//! something else.
//!
//! That `prev_state` test alone only sees latency that *started* with a
//! preemption. A task that slept and was woken also waits for a CPU, and from
//! switches alone that wait is indistinguishable from the sleep before it.
//! When the BPF object measures it (`SchedSwitch::runq_ns`, from the wakeup
//! tracepoints), the tail of a blocked gap is split off as runnable time.

use std::cmp::Reverse;
use std::collections::HashMap;

use crate::event::{is_runnable_state, SchedSwitch, IDLE_PID};

/// One uninterrupted stretch of wall time a task held a CPU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnCpuSlice {
    pub pid: u32,
    /// Process ID if captured. Zero for an ordinary thread-only trace.
    pub tgid: u32,
    /// cgroup v2 ID when cgroup attribution was recorded, else 0.
    pub cgroup: u64,
    pub comm: String,
    pub cpu: u32,
    pub start_ns: u64,
    pub end_ns: u64,
    /// `prev_state` observed when this task was switched out, if the slice was
    /// closed by a real switch. `None` for the trailing still-running slice.
    pub end_state: Option<i64>,
    /// Run-queue wait measured in BPF for the switch that started this
    /// slice: how long the task was runnable before it got the CPU. `None`
    /// when unmeasured (older object, or the enqueue predates the trace).
    pub runq_ns: Option<u64>,
}

impl OnCpuSlice {
    pub fn duration_ns(&self) -> u64 {
        self.end_ns.saturating_sub(self.start_ns)
    }

    /// True when the task lost the CPU while still runnable, i.e. it was
    /// preempted rather than blocked.
    pub fn was_preempted(&self) -> bool {
        self.end_state.is_some_and(is_runnable_state)
    }

    /// True for the per-CPU idle task (pid 0, `swapper/N`).
    pub fn is_idle(&self) -> bool {
        self.pid == IDLE_PID
    }
}

/// A period when a task held no CPU, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskGap<S = String> {
    pub pid: u32,
    /// Process ID if captured. Zero for an ordinary thread-only trace.
    pub tgid: u32,
    pub comm: S,
    pub start_ns: u64,
    pub end_ns: u64,
    /// True when the task was runnable-but-not-running, which is scheduler
    /// latency. False when it was blocked on something.
    pub runnable: bool,
}

impl<S> TaskGap<S> {
    pub fn duration_ns(&self) -> u64 {
        self.end_ns.saturating_sub(self.start_ns)
    }
}

/// Rebuild per-CPU on-CPU intervals from a chronological event stream.
///
/// `events` must be sorted by `ts_ns`; [`crate::history::HistoryRing::snapshot`]
/// guarantees that. `window_end_ns` closes the interval of the task that was
/// still running when observation stopped.
///
/// The task occupying a CPU at the very start of the window is unknowable from
/// switch events alone, so that CPU's first slice begins at the first observed
/// switch. The resulting undercount is bounded by the window, and is reported
/// as such rather than being papered over.
pub fn reconstruct(events: &[SchedSwitch], window_end_ns: u64) -> Vec<OnCpuSlice> {
    reconstruct_switches(events.iter().copied(), window_end_ns, &[], &[], false)
}

/// Pair switches as they arrive. Keep just one open slice per CPU instead of
/// materialising both a decoded event array and a second index over it.
pub(crate) fn reconstruct_switches(
    events: impl Iterator<Item = SchedSwitch>,
    window_end_ns: u64,
    filter_pids: &[u32],
    filter_tgids: &[u32],
    cgroup_scoped: bool,
) -> Vec<OnCpuSlice> {
    #[derive(Default)]
    struct CpuState {
        running: Option<OnCpuSlice>,
        previous: Option<OnCpuSlice>,
    }

    let mut cpus = HashMap::<u32, CpuState>::new();
    let mut out = Vec::with_capacity(events.size_hint().0);
    for ev in events {
        let state = cpus.entry(ev.cpu).or_default();
        if let Some(mut slice) = state.running.take() {
            // A mismatch proves there was an unobserved switch. Neither
            // its duration nor the outgoing state belongs to this task.
            if slice.pid == ev.prev_pid && slice.tgid == ev.prev_tgid && slice.start_ns <= ev.ts_ns
            {
                slice.end_ns = ev.ts_ns;
                slice.end_state = Some(ev.prev_state);
                push_slice(&mut out, &mut state.previous, slice);
            }
        }
        // The unlisted side of a filtered switch has an incomplete timeline,
        // even when the same neighbour happens to appear on both sides.
        if (filter_pids.is_empty() || filter_pids.contains(&ev.next_pid))
            && (filter_tgids.is_empty() || filter_tgids.contains(&ev.next_tgid))
            && (!cgroup_scoped || ev.next_cgroup != 0)
        {
            state.running = Some(OnCpuSlice {
                pid: ev.next_pid,
                tgid: ev.next_tgid,
                cgroup: ev.next_cgroup,
                comm: ev.next_comm_str().to_owned(),
                cpu: ev.cpu,
                start_ns: ev.ts_ns,
                end_ns: window_end_ns,
                end_state: None,
                runq_ns: ev.runq_wait_ns(),
            });
        }
    }
    for mut state in cpus.into_values() {
        if let Some(slice) = state.running {
            push_slice(&mut out, &mut state.previous, slice);
        }
        if let Some(last) = state.previous {
            out.push(last);
        }
    }
    out.sort_unstable_by_key(|s| (s.start_ns, s.cpu));
    out
}

/// Append a slice, merging with the previous one when it is the same task on
/// the same CPU over contiguous time.
///
/// Consecutive switches back to a task that never really left would otherwise
/// produce a run of zero-length fragments, which wreck both the Perfetto
/// rendering and the top-consumer ranking.
fn push_slice(out: &mut Vec<OnCpuSlice>, prev: &mut Option<OnCpuSlice>, slice: OnCpuSlice) {
    if slice.duration_ns() == 0 {
        return;
    }
    if let Some(last) = prev.as_ref() {
        if last.pid == slice.pid
            && last.tgid == slice.tgid
            && last.cgroup == slice.cgroup
            && last.cpu == slice.cpu
            && last.end_ns == slice.start_ns
        {
            let last = prev.as_mut().expect("checked above");
            last.end_ns = slice.end_ns;
            last.end_state = slice.end_state;
            return;
        }
    }
    if let Some(last) = prev.take() {
        out.push(last);
    }
    *prev = Some(slice);
}

/// Derive off-CPU gaps from on-CPU slices.
///
/// A gap is runnable when the task was preempted on the way out, and blocked
/// otherwise. Sorting by start makes each task's intervals a proper sequence, so
/// only genuine gaps are emitted rather than overlaps.
///
/// When the slice that ends a blocked gap carries a measured run-queue wait,
/// the gap is split: the task slept until its wakeup, then waited for a CPU.
/// The second part is scheduler latency and is emitted as a runnable gap.
/// A task's first slice in the window gets a runnable gap for its wait too,
/// since the wakeup that preceded it was measured even though the sleep
/// before it was not.
///
/// The idle task is skipped: pid 0 runs on every CPU at once, so "gaps"
/// between its slices on different CPUs are artefacts, and an idle CPU
/// waiting for work is not scheduler latency.
pub fn gaps(slices: &[OnCpuSlice]) -> Vec<TaskGap> {
    let mut per_pid: HashMap<(u32, u32), Vec<&OnCpuSlice>> = HashMap::new();
    for s in slices.iter().filter(|s| !s.is_idle()) {
        per_pid.entry((s.pid, s.tgid)).or_default().push(s);
    }

    let mut out = Vec::new();
    for ((pid, tgid), mut v) in per_pid {
        v.sort_by_key(|s| s.start_ns);
        let Some(&first) = v.first() else { continue };
        let mut latest = first;
        out.extend(
            split_gap(
                pid,
                tgid,
                &first.comm,
                None,
                first.start_ns,
                first.runq_ns.unwrap_or(0),
            )
            .map(TaskGap::into_owned),
        );
        // Overlapping slices must not open a phantom gap behind a shorter
        // neighbour. Always compare against the latest end so far.
        for &b in &v[1..] {
            out.extend(
                split_gap(
                    pid,
                    tgid,
                    &b.comm,
                    Some((latest.end_ns, latest.was_preempted())),
                    b.start_ns,
                    b.runq_ns.unwrap_or(0),
                )
                .map(TaskGap::into_owned),
            );
            if b.end_ns >= latest.end_ns {
                latest = b;
            }
        }
    }
    sort_gaps(&mut out);
    out
}

pub(crate) fn sort_gaps(gaps: &mut [TaskGap]) {
    gaps.sort_unstable_by_key(|g| (Reverse(g.duration_ns()), g.pid, g.start_ns));
}

impl TaskGap<&str> {
    pub(crate) fn into_owned(self) -> TaskGap {
        TaskGap {
            pid: self.pid,
            tgid: self.tgid,
            comm: self.comm.to_owned(),
            start_ns: self.start_ns,
            end_ns: self.end_ns,
            runnable: self.runnable,
        }
    }
}

/// A known switch-out supplies the start and state. With no switch-out,
/// a measured wait is still evidence of a runnable interval. Borrow the
/// name so reports and exports need no allocation per gap.
pub(crate) fn split_gap(
    pid: u32,
    tgid: u32,
    comm: &str,
    previous: Option<(u64, bool)>,
    end: u64,
    wait: u64,
) -> impl Iterator<Item = TaskGap<&str>> {
    let wake = end.saturating_sub(wait);
    let (start, preempted) = previous.unwrap_or((wake, false));
    let runnable_at = if preempted { start } else { wake.max(start) };
    let gap = |start_ns, end_ns, runnable| TaskGap {
        pid,
        tgid,
        comm,
        start_ns,
        end_ns,
        runnable,
    };
    [
        (start < runnable_at).then(|| gap(start, runnable_at, false)),
        (runnable_at < end).then(|| gap(runnable_at, end, true)),
    ]
    .into_iter()
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::TASK_RUNNING;

    const NS: u64 = 1_000_000_000;

    fn ev(ts: u64, cpu: u32, prev: u32, next: u32, state: i64) -> SchedSwitch {
        SchedSwitch::new(ts, cpu, prev, next, state, b"prev", b"next")
    }

    #[test]
    fn reconstructs_a_single_cpu_timeline() {
        // A runs 0..10, B runs 10..20, A runs 20..25.
        let events = vec![
            ev(0, 0, 999, 1, 1),
            ev(10 * NS, 0, 1, 2, 0),
            ev(20 * NS, 0, 2, 1, 0),
        ];
        let s = reconstruct(&events, 25 * NS);
        assert_eq!(s.len(), 3);
        assert_eq!((s[0].pid, s[0].start_ns, s[0].end_ns), (1, 0, 10 * NS));
        assert_eq!(
            (s[1].pid, s[1].start_ns, s[1].end_ns),
            (2, 10 * NS, 20 * NS)
        );
        assert_eq!(
            (s[2].pid, s[2].start_ns, s[2].end_ns),
            (1, 20 * NS, 25 * NS)
        );
    }

    #[test]
    fn total_on_cpu_time_equals_window_span() {
        // The reconstruction must not lose or invent time.
        let events = vec![
            ev(0, 0, 999, 1, 1),
            ev(10 * NS, 0, 1, 2, 0),
            ev(10 * NS + 500_000_000, 0, 2, 3, 0),
            ev(20 * NS, 0, 3, 1, 0),
        ];
        let s = reconstruct(&events, 20 * NS);
        let total: u64 = s.iter().map(OnCpuSlice::duration_ns).sum();
        assert_eq!(total, 20 * NS);
    }

    #[test]
    fn cpus_are_reconstructed_independently() {
        let events = vec![
            ev(0, 0, 999, 1, 1),
            ev(0, 1, 999, 2, 1),
            ev(5 * NS, 0, 1, 3, 0),
            ev(9 * NS, 1, 2, 4, 0),
        ];
        let s = reconstruct(&events, 10 * NS);
        assert_eq!(s.len(), 4);
        // Global ordering is by start time, so the two cpus interleave.
        let cpus: Vec<u32> = s.iter().map(|x| x.cpu).collect();
        assert_eq!(cpus, vec![0, 1, 0, 1]);
        let on_cpu0: Vec<u32> = s.iter().filter(|x| x.cpu == 0).map(|x| x.pid).collect();
        let on_cpu1: Vec<u32> = s.iter().filter(|x| x.cpu == 1).map(|x| x.pid).collect();
        assert_eq!(on_cpu0, vec![1, 3], "task 1 then task 3");
        assert_eq!(on_cpu1, vec![2, 4], "task 2 then task 4");
    }

    #[test]
    fn trailing_task_is_closed_at_window_end_without_a_state() {
        let events = vec![ev(0, 0, 999, 7, 1)];
        let s = reconstruct(&events, 42 * NS);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].end_ns, 42 * NS);
        assert_eq!(s[0].end_state, None);
        assert!(!s[0].was_preempted());
    }

    #[test]
    fn window_end_before_last_event_does_not_invent_negative_time() {
        let events = vec![ev(10 * NS, 0, 999, 1, 1)];
        let s = reconstruct(&events, 5 * NS);
        // Nothing sensible can be said about a window that ends before the only
        // event in it; what must not happen is a negative or bogus duration.
        assert!(s.iter().all(|x| x.duration_ns() == 0));
        assert!(s.len() <= 1);
    }

    #[test]
    fn zero_length_slices_are_discarded() {
        // Two switches at the identical timestamp cannot produce a real interval.
        let events = vec![ev(5 * NS, 0, 999, 1, 1), ev(5 * NS, 0, 1, 2, 0)];
        let s = reconstruct(&events, 5 * NS);
        assert!(s.iter().all(|x| x.duration_ns() > 0));
    }

    #[test]
    fn identical_adjacent_slices_are_merged() {
        // Task 2 is scheduled for an instant at 10s and displaced immediately.
        // That produces a zero-length fragment, and task 1's own time is
        // contiguous either side of it.
        let events = vec![
            ev(0, 0, 999, 1, 1),
            ev(10 * NS, 0, 1, 2, 0),
            ev(10 * NS, 0, 2, 1, 0),
            ev(20 * NS, 0, 1, 3, 0),
        ];
        let s = reconstruct(&events, 21 * NS);
        assert_eq!(s.len(), 2, "the instant fragment is dropped and 1 merges");
        assert_eq!(s[0].pid, 1);
        assert_eq!(s[0].start_ns, 0);
        assert_eq!(s[0].end_ns, 20 * NS, "task 1's time is contiguous");
        assert_eq!(s[1].pid, 3);
    }

    #[test]
    fn empty_input_yields_no_slices() {
        assert!(reconstruct(&[], 0).is_empty());
    }

    #[test]
    fn a_missing_switch_does_not_charge_unknown_time_to_the_previous_task() {
        let events = [
            ev(0, 0, 0, 42, 0),
            ev(NS, 0, 42, 4, 1),
            // The switch away from task 4 is missing.
            ev(4 * NS, 0, 8, 42, 0),
        ];
        let slices = reconstruct(&events, 5 * NS);
        assert_eq!(slices.len(), 2);
        assert!(slices.iter().all(|s| s.pid == 42 && s.duration_ns() == NS));
    }

    #[test]
    fn slices_are_sorted_globally_by_start_time() {
        let events = vec![
            ev(5 * NS, 1, 999, 2, 1),
            ev(0, 0, 999, 1, 1),
            ev(9 * NS, 0, 1, 3, 0),
        ];
        let s = reconstruct(&events, 10 * NS);
        let starts: Vec<u64> = s.iter().map(|x| x.start_ns).collect();
        let mut sorted = starts.clone();
        sorted.sort_unstable();
        assert_eq!(starts, sorted);
    }

    #[test]
    fn gaps_separate_runnable_latency_from_blocked_time() {
        let events = vec![
            ev(0, 0, 999, 1, 1),
            // Task 1 preempted while still runnable.
            ev(10 * NS, 0, 1, 2, TASK_RUNNING),
            // Task 2 blocks in an interruptible sleep.
            ev(12 * NS, 0, 2, 3, 1),
            ev(13 * NS, 0, 3, 2, 0),
            ev(14 * NS, 0, 2, 1, 0),
        ];
        let slices = reconstruct(&events, 15 * NS);
        let g = gaps(&slices);

        let for_one = g.iter().find(|x| x.pid == 1).expect("gap for task 1");
        assert!(for_one.runnable, "preempted task owes scheduler latency");
        assert_eq!(for_one.duration_ns(), 4 * NS);

        // Task 2 must come back for a gap to exist at all; what matters is that
        // the gap it left is classified as blocked, not as starved.
        let for_two = g.iter().find(|x| x.pid == 2).expect("gap for task 2");
        assert!(!for_two.runnable, "sleeping task is not scheduler latency");
        assert_eq!(for_two.duration_ns(), NS);
    }

    #[test]
    fn gaps_are_sorted_longest_first() {
        let events = vec![
            ev(0, 0, 999, 1, 1),
            ev(NS, 0, 1, 2, 0),
            ev(2 * NS, 0, 2, 1, 0),
            ev(30 * NS, 0, 1, 2, 0),
        ];
        let slices = reconstruct(&events, 31 * NS);
        let g = gaps(&slices);
        assert!(g.len() >= 2);
        assert!(g[0].duration_ns() >= g[1].duration_ns());
    }

    #[test]
    fn overlapping_slices_do_not_produce_negative_gaps() {
        // Out-of-order arrivals can leave intervals that touch or overlap.
        let slices = vec![
            OnCpuSlice {
                pid: 1,
                tgid: 0,
                cgroup: 0,
                comm: "a".into(),
                cpu: 0,
                start_ns: 0,
                end_ns: 10,
                end_state: Some(0),
                runq_ns: None,
            },
            OnCpuSlice {
                pid: 1,
                tgid: 0,
                cgroup: 0,
                comm: "a".into(),
                cpu: 0,
                start_ns: 5,
                end_ns: 20,
                end_state: Some(0),
                runq_ns: None,
            },
        ];
        assert!(gaps(&slices).is_empty());
    }

    fn slice(pid: u32, cpu: u32, start_ns: u64, end_ns: u64, state: i64) -> OnCpuSlice {
        OnCpuSlice {
            pid,
            tgid: 0,
            cgroup: 0,
            comm: "t".into(),
            cpu,
            start_ns,
            end_ns,
            end_state: Some(state),
            runq_ns: None,
        }
    }

    #[test]
    fn involuntary_preemption_is_scheduler_latency() {
        // The kernel reports a preempted task as TASK_REPORT_MAX ("R+"), not
        // 0. Treating that as blocked would hide exactly the latency the
        // report exists to show.
        use crate::event::TASK_REPORT_MAX;
        let events = vec![
            ev(0, 0, 999, 1, 1),
            ev(10 * NS, 0, 1, 2, TASK_REPORT_MAX),
            ev(14 * NS, 0, 2, 1, 1),
        ];
        let slices = reconstruct(&events, 15 * NS);
        let g = gaps(&slices);
        let for_one = g.iter().find(|x| x.pid == 1).expect("gap for task 1");
        assert!(for_one.runnable);
        assert_eq!(for_one.duration_ns(), 4 * NS);
    }

    #[test]
    fn sleeping_states_are_not_latency() {
        // Interruptible (1), uninterruptible (2) and TASK_IDLE kthreads
        // (TASK_REPORT_IDLE, 0x80) all block; none is scheduler latency.
        for state in [1, 2, 0x80] {
            assert!(!crate::event::is_runnable_state(state), "state {state:#x}");
        }
        assert!(crate::event::is_runnable_state(0));
        assert!(crate::event::is_runnable_state(0x100));
    }

    #[test]
    fn idle_task_never_produces_gaps() {
        // pid 0 is on every CPU at once; its "gaps" are not latency.
        let slices = vec![
            slice(0, 0, 0, 10, 0),
            slice(0, 1, 20, 30, 0),
            slice(0, 0, 40, 50, 0),
        ];
        assert!(gaps(&slices).is_empty());
    }

    #[test]
    fn a_long_slice_is_not_hidden_by_a_shorter_overlapping_one() {
        // Slice b sits inside a; c starts after b ends but before a ends.
        // There is no gap: the task was on CPU through a until 100.
        let slices = vec![
            slice(1, 0, 0, 100, 0),
            slice(1, 1, 10, 20, 0),
            slice(1, 1, 50, 120, 0),
        ];
        assert!(gaps(&slices).is_empty());
    }

    fn ev_runq(ts: u64, cpu: u32, prev: u32, next: u32, state: i64, runq: u32) -> SchedSwitch {
        ev(ts, cpu, prev, next, state).with_runq(runq)
    }

    #[test]
    fn woken_task_wait_is_split_out_of_blocked_time() {
        // Task 1 sleeps at 10s and is switched back in at 14s, having waited
        // 1s on the run queue after its wakeup. Without the measurement all
        // 4s read as blocked; with it, 3s blocked + 1s scheduler latency.
        let events = vec![
            ev(0, 0, 999, 1, 1),
            ev(10 * NS, 0, 1, 2, 1),
            ev_runq(14 * NS, 0, 2, 1, 0, NS as u32),
        ];
        let g = gaps(&reconstruct(&events, 15 * NS));
        let mine: Vec<&TaskGap> = g.iter().filter(|x| x.pid == 1).collect();
        assert_eq!(mine.len(), 2, "{mine:?}");
        let blocked = mine.iter().find(|x| !x.runnable).expect("blocked part");
        let waiting = mine.iter().find(|x| x.runnable).expect("runnable part");
        assert_eq!((blocked.start_ns, blocked.end_ns), (10 * NS, 13 * NS));
        assert_eq!((waiting.start_ns, waiting.end_ns), (13 * NS, 14 * NS));
    }

    #[test]
    fn unmeasured_blocked_gap_stays_whole() {
        let events = vec![
            ev(0, 0, 999, 1, 1),
            ev(10 * NS, 0, 1, 2, 1),
            ev(14 * NS, 0, 2, 1, 0),
        ];
        let g = gaps(&reconstruct(&events, 15 * NS));
        let mine: Vec<&TaskGap> = g.iter().filter(|x| x.pid == 1).collect();
        assert_eq!(mine.len(), 1);
        assert!(!mine[0].runnable);
        assert_eq!(mine[0].duration_ns(), 4 * NS);
    }

    #[test]
    fn a_wait_longer_than_the_gap_makes_the_whole_gap_runnable() {
        let events = vec![
            ev(0, 0, 999, 1, 1),
            ev(10 * NS, 0, 1, 2, 1),
            ev_runq(11 * NS, 0, 2, 1, 0, (3 * NS) as u32),
        ];
        let g = gaps(&reconstruct(&events, 12 * NS));
        let mine: Vec<&TaskGap> = g.iter().filter(|x| x.pid == 1).collect();
        assert_eq!(mine.len(), 1, "{mine:?}");
        assert!(mine[0].runnable);
        assert_eq!(mine[0].duration_ns(), NS);
    }

    #[test]
    fn first_slice_in_window_reports_its_measured_wait() {
        // The wakeup preceded the first switch-in we saw; the wait is still
        // real latency even though the sleep before it is outside the trace.
        let events = vec![ev_runq(5 * NS, 0, 999, 1, 1, 2_000_000)];
        let g = gaps(&reconstruct(&events, 6 * NS));
        assert_eq!(g.len(), 1);
        assert!(g[0].runnable);
        assert_eq!((g[0].start_ns, g[0].end_ns), (5 * NS - 2_000_000, 5 * NS));
    }

    #[test]
    fn merged_slices_keep_the_wait_of_the_first_fragment() {
        let events = vec![
            ev_runq(0, 0, 999, 1, 1, 7),
            ev(10 * NS, 0, 1, 2, 0),
            ev(10 * NS, 0, 2, 1, 0),
            ev(20 * NS, 0, 1, 3, 0),
        ];
        let s = reconstruct(&events, 21 * NS);
        assert_eq!(s[0].pid, 1);
        assert_eq!(s[0].runq_ns, Some(7));
    }
}
