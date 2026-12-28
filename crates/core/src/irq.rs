//! Interrupt time per CPU (`[bpf].irq`): how much of each CPU went to
//! device interrupt handlers and to each softirq vector, sampled into a
//! window like every other history.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Softirq vectors in kernel order (`enum softirq` / `softirq_to_name`).
pub const SOFTIRQ_NAMES: [&str; 10] = [
    "HI", "TIMER", "NET_TX", "NET_RX", "BLOCK", "IRQ_POLL", "TASKLET", "SCHED", "HRTIMER", "RCU",
];

/// Counter slots read from the BPF map: device handlers, then each vector.
pub const SLOTS: usize = 1 + SOFTIRQ_NAMES.len();

/// Cumulative counters of one CPU, as read from the kernel.
pub type Counters = [u64; SLOTS];

/// One CPU's interrupt time within one sample interval.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrqCpu {
    pub cpu: u32,
    /// Device interrupt handlers (`irq_handler_entry`/`_exit`). The local
    /// timer and IPIs do not go through these and are not included.
    #[serde(default)]
    pub hardirq_ns: u64,
    /// Per vector, in [`SOFTIRQ_NAMES`] order. Time a device handler spent
    /// interrupting a softirq is counted as handler time only.
    #[serde(default)]
    pub softirq_ns: [u64; 10],
}

impl IrqCpu {
    pub fn softirq_total(&self) -> u64 {
        crate::dump::sum_ns(self.softirq_ns)
    }

    pub fn total(&self) -> u64 {
        self.hardirq_ns.saturating_add(self.softirq_total())
    }

    /// The vector with the most time, if any had time.
    pub fn busiest_softirq(&self) -> Option<(&'static str, u64)> {
        let (i, &ns) = self
            .softirq_ns
            .iter()
            .enumerate()
            .max_by_key(|(i, ns)| (**ns, std::cmp::Reverse(*i)))?;
        (ns > 0).then(|| (SOFTIRQ_NAMES[i], ns))
    }
}

/// Interrupt time of every CPU that had any, over `interval_ns` ending at
/// `ts_ns`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrqSample {
    pub ts_ns: u64,
    pub interval_ns: u64,
    pub cpus: Vec<IrqCpu>,
}

/// The time between two readings of the cumulative counters, per CPU. A
/// counter that went backwards (map reset) counts as 0, not as a huge value.
pub fn sample(ts_ns: u64, interval_ns: u64, before: &[Counters], now: &[Counters]) -> IrqSample {
    let cpus = now
        .iter()
        .enumerate()
        .filter_map(|(cpu, now)| {
            let before = before.get(cpu).copied().unwrap_or([0; SLOTS]);
            let d: Vec<u64> = (0..SLOTS)
                .map(|i| now[i].saturating_sub(before[i]))
                .collect();
            let mut out = IrqCpu {
                cpu: cpu as u32,
                hardirq_ns: d[0],
                ..Default::default()
            };
            out.softirq_ns.copy_from_slice(&d[1..]);
            (out.total() > 0).then_some(out)
        })
        .collect();
    IrqSample {
        ts_ns,
        interval_ns,
        cpus,
    }
}

/// Samples within the history window.
#[derive(Debug)]
pub struct IrqRing {
    samples: VecDeque<IrqSample>,
    max_duration_ns: u64,
    /// Records ever pushed: a cursor for incremental readers (the journal).
    pushed: u64,
}

impl IrqRing {
    pub fn new(max_seconds: u64) -> Self {
        Self {
            samples: VecDeque::new(),
            max_duration_ns: max_seconds.saturating_mul(1_000_000_000),
            pushed: 0,
        }
    }

    pub fn push(&mut self, sample: IrqSample) {
        self.evict_before(sample.ts_ns.saturating_sub(self.max_duration_ns));
        self.samples.push_back(sample);
        self.pushed += 1;
    }

    pub fn evict_before(&mut self, cutoff_ns: u64) {
        while self.samples.front().is_some_and(|s| s.ts_ns < cutoff_ns) {
            self.samples.pop_front();
        }
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &IrqSample> {
        self.samples.iter()
    }

    /// Records pushed over the ring's lifetime. Never reset, so it serves as
    /// a cursor for a reader that copies only what is new (the journal).
    pub fn pushed(&self) -> u64 {
        self.pushed
    }

    /// Records pushed after `cursor` (an earlier [`Self::pushed`]) that are
    /// still retained, in arrival order, and how many of the new ones were
    /// already evicted before this read.
    pub fn since(&self, cursor: u64) -> (impl Iterator<Item = &IrqSample>, u64) {
        let new = self.pushed.saturating_sub(cursor);
        let kept = new.min(self.samples.len() as u64) as usize;
        let start = self.samples.len() - kept;
        (self.samples.range(start..), new - kept as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_are_differences_and_skip_quiet_cpus() {
        let mut a = [[0u64; SLOTS]; 3];
        let mut b = a;
        a[0][0] = 100;
        b[0][0] = 150; // 50 ns of handlers on cpu 0
        b[0][1 + 3] = 70; // NET_RX
        b[0][1 + 1] = 20; // TIMER
        a[2][1 + 9] = 500;
        b[2][1 + 9] = 400; // went backwards: 0, so cpu 2 is quiet
        let s = sample(1_000, 250, &a, &b);
        assert_eq!(s.cpus.len(), 1);
        let c = &s.cpus[0];
        assert_eq!(
            (c.cpu, c.hardirq_ns, c.softirq_total(), c.total()),
            (0, 50, 90, 140)
        );
        assert_eq!(c.busiest_softirq(), Some(("NET_RX", 70)));
        assert_eq!(IrqCpu::default().busiest_softirq(), None);
        // A CPU that appeared since the last read starts from zero.
        let s = sample(1_000, 250, &a[..1], &b);
        assert_eq!(s.cpus.len(), 2);
    }

    #[test]
    fn the_ring_keeps_only_the_window() {
        let mut r = IrqRing::new(1);
        for ts in [0, 500_000_000, 1_600_000_000] {
            r.push(IrqSample {
                ts_ns: ts,
                ..Default::default()
            });
        }
        assert_eq!(r.len(), 1);
    }
}
