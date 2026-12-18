//! Run-queue latency trigger.
//!
//! PSI says how much of the time *something* was stalled, averaged over at
//! least ten seconds. It can stay low while a latency-sensitive box is already
//! missing deadlines. This trigger watches the waits themselves: it fires when
//! the p99 run-queue wait stays at or above a limit.
//!
//! No histogram and no history scan is needed. "p99 is at least T" is the same
//! statement as "fewer than `ceil(0.99 * n)` waits were below T", so counting
//! all waits and the slow ones is exact. That keeps the cost on the collector's
//! push path at a couple of integer updates per event.
//!
//! A wait is known only once the task gets a CPU, so a task that is still
//! queued is not visible here until it runs.

use serde::{Deserialize, Serialize};

use crate::event::SchedSwitch;

/// Machine-readable dump reason for a latency trigger.
pub const REASON: &str = "runq_latency";

/// Tuning, as it appears under `[latency]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LatencyConfig {
    /// Off by default: a sensible limit depends on the workload.
    pub enabled: bool,
    /// Fire when the p99 wait is at least this many milliseconds.
    pub p99_ms: u32,
    /// Consecutive samples at or over the limit before firing, and consecutive
    /// samples under it before re-arming.
    pub consecutive: u32,
    /// Waits needed to judge one sample. With only a few, p99 is just the
    /// single worst wait.
    pub min_samples: u32,
}

impl Default for LatencyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            p99_ms: 50,
            consecutive: 4,
            min_samples: 100,
        }
    }
}

/// Highest usable `p99_ms`. Waits saturate at `u32::MAX` ns (about 4.29 s), so
/// a limit above that could never be reached.
pub const MAX_P99_MS: u32 = u32::MAX / 1_000_000;

/// A fired latency trigger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatencyFired {
    pub p99_ms: u32,
    pub consecutive: u32,
    /// Waits in the sample that fired, and how many were at or over the limit.
    pub total: u64,
    pub slow: u64,
    /// Longest wait in that sample.
    pub max_ns: u32,
}

impl LatencyFired {
    pub fn reason(&self) -> String {
        REASON.to_string()
    }

    /// One-line human-readable explanation, embedded verbatim in the dump.
    pub fn describe(&self) -> String {
        let at_least = if self.max_ns == crate::event::RUNQ_SATURATED {
            ">="
        } else {
            ""
        };
        format!(
            "run-queue wait p99 >= {}ms for {} consecutive samples \
             (last: {} of {} waits over the limit, max {at_least}{:.1}ms)",
            self.p99_ms,
            self.consecutive,
            self.slow,
            self.total,
            f64::from(self.max_ns) / 1e6,
        )
    }
}

/// Counts waits between polls and applies the hysteresis.
#[derive(Debug)]
pub struct LatencyMonitor {
    cfg: LatencyConfig,
    limit_ns: u32,
    total: u64,
    slow: u64,
    max_ns: u32,
    over_streak: u32,
    under_streak: u32,
    armed: bool,
}

impl LatencyMonitor {
    pub fn new(cfg: LatencyConfig) -> Self {
        Self {
            cfg,
            limit_ns: cfg.p99_ms.saturating_mul(1_000_000),
            total: 0,
            slow: 0,
            max_ns: 0,
            over_streak: 0,
            under_streak: 0,
            armed: true,
        }
    }

    pub fn enabled(&self) -> bool {
        self.cfg.enabled
    }

    /// Count one switch. Called for every event, so it must stay cheap.
    /// Unmeasured waits and the idle task are skipped.
    pub fn record(&mut self, ev: &SchedSwitch) {
        if !self.cfg.enabled || ev.runq_wait_ns().is_none() {
            return;
        }
        self.total += 1;
        self.slow += u64::from(ev.runq_ns >= self.limit_ns);
        self.max_ns = self.max_ns.max(ev.runq_ns);
    }

    /// Close the current sample and report whether the trigger fired.
    ///
    /// A sample with fewer than `min_samples` waits is left open and keeps
    /// collecting until a later poll, rather than being judged or discarded.
    pub fn observe(&mut self) -> Option<LatencyFired> {
        if !self.cfg.enabled || self.total == 0 || self.total < u64::from(self.cfg.min_samples) {
            return None;
        }
        let (total, slow, max_ns) = (self.total, self.slow, self.max_ns);
        (self.total, self.slow, self.max_ns) = (0, 0, 0);

        // Nearest rank, as in the report: p99 is the ceil(0.99 n)-th smallest.
        let rank = (total * 99).div_ceil(100);
        if total - slow >= rank {
            self.over_streak = 0;
            self.under_streak = self.under_streak.saturating_add(1);
            // PSI averages are smooth, so one low reading re-arms that trigger.
            // These samples are raw and noisy: one quiet poll in the middle of
            // an incident must not lead to a second dump.
            if self.under_streak >= self.cfg.consecutive {
                self.armed = true;
            }
            return None;
        }

        self.under_streak = 0;
        self.over_streak = self.over_streak.saturating_add(1);
        if !self.armed || self.over_streak < self.cfg.consecutive {
            return None;
        }
        self.armed = false;
        Some(LatencyFired {
            p99_ms: self.cfg.p99_ms,
            consecutive: self.cfg.consecutive,
            total,
            slow,
            max_ns,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{RUNQ_SATURATED, RUNQ_UNKNOWN};

    const MS: u32 = 1_000_000;

    fn cfg(consecutive: u32) -> LatencyConfig {
        LatencyConfig {
            enabled: true,
            p99_ms: 50,
            consecutive,
            min_samples: 100,
        }
    }

    fn feed(m: &mut LatencyMonitor, n: u32, wait_ns: u32) {
        for _ in 0..n {
            m.record(&SchedSwitch::new(0, 0, 1, 2, 0, b"a", b"b").with_runq(wait_ns));
        }
    }

    /// One poll's worth of waits, clearly over or under the limit.
    fn sample(m: &mut LatencyMonitor, over: bool) -> Option<LatencyFired> {
        feed(m, 100, if over { 60 * MS } else { MS });
        m.observe()
    }

    #[test]
    fn p99_boundary_matches_nearest_rank() {
        // 100 waits: p99 is the 99th smallest, so one slow wait is not enough
        // and two are.
        let mut m = LatencyMonitor::new(cfg(1));
        feed(&mut m, 99, MS);
        feed(&mut m, 1, 60 * MS);
        assert_eq!(m.observe(), None);
        feed(&mut m, 98, MS);
        feed(&mut m, 2, 60 * MS);
        let fired = m.observe().expect("p99 is 60ms");
        assert_eq!((fired.total, fired.slow, fired.max_ns), (100, 2, 60 * MS));
    }

    #[test]
    fn a_wait_exactly_at_the_limit_counts() {
        let mut m = LatencyMonitor::new(cfg(1));
        feed(&mut m, 100, 50 * MS - 1);
        assert_eq!(m.observe(), None);
        feed(&mut m, 100, 50 * MS);
        assert!(m.observe().is_some());
    }

    #[test]
    fn needs_consecutive_samples_and_a_dip_restarts_the_count() {
        let mut m = LatencyMonitor::new(cfg(3));
        assert!(sample(&mut m, true).is_none());
        assert!(sample(&mut m, true).is_none());
        assert!(sample(&mut m, false).is_none());
        assert!(sample(&mut m, true).is_none());
        assert!(sample(&mut m, true).is_none());
        assert!(sample(&mut m, true).is_some());
    }

    #[test]
    fn one_incident_is_one_dump_even_with_a_dip_in_it() {
        let mut m = LatencyMonitor::new(cfg(2));
        sample(&mut m, true);
        assert!(sample(&mut m, true).is_some());
        for over in [true, true, false, true, true, true] {
            assert!(sample(&mut m, over).is_none());
        }
        // Two quiet samples in a row end the incident and re-arm.
        sample(&mut m, false);
        sample(&mut m, false);
        sample(&mut m, true);
        assert!(sample(&mut m, true).is_some());
    }

    #[test]
    fn a_thin_sample_keeps_collecting_across_polls() {
        let mut m = LatencyMonitor::new(cfg(1));
        feed(&mut m, 60, 60 * MS);
        assert_eq!(m.observe(), None);
        feed(&mut m, 40, 60 * MS);
        assert_eq!(m.observe().map(|f| f.total), Some(100));
        // And the sample really was closed.
        assert_eq!(m.observe(), None);
    }

    #[test]
    fn unmeasured_waits_and_the_idle_task_are_ignored() {
        let mut m = LatencyMonitor::new(cfg(1));
        feed(&mut m, 200, RUNQ_UNKNOWN);
        for _ in 0..200 {
            m.record(&SchedSwitch::new(0, 0, 1, 0, 0, b"a", b"b").with_runq(60 * MS));
        }
        assert_eq!(m.observe(), None);
    }

    #[test]
    fn disabled_never_fires() {
        let mut m = LatencyMonitor::new(LatencyConfig {
            enabled: false,
            ..cfg(1)
        });
        assert!(sample(&mut m, true).is_none());
    }

    #[test]
    fn description_names_the_limit_and_marks_a_saturated_max() {
        let mut m = LatencyMonitor::new(cfg(1));
        feed(&mut m, 100, RUNQ_SATURATED);
        let text = m.observe().unwrap().describe();
        assert!(text.contains("p99 >= 50ms"), "got: {text}");
        assert!(text.contains("100 of 100"), "got: {text}");
        assert!(text.contains("max >=4295.0ms"), "got: {text}");
    }
}
