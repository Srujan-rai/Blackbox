//! The bounded, continuously-drained history window.
//!
//! This lives in userspace, not in BPF, and that is the central design decision
//! of the project. A BPF ring buffer cannot keep history: records leave it once
//! read, and when it is full new records are rejected, not queued. So the ring buffer is only
//! ever used as a lock-free transport from the kernel, and the actual "last N
//! seconds" window is this structure, refilled continuously by the daemon.
//!
//! The consequence, documented in the README: history only exists while
//! `blackboxd` is running.

use std::collections::VecDeque;

use crate::event::SchedSwitch;

/// Default window: up to 250k events, 30 seconds wide.
///
/// The count cap is the one that usually binds. A busy multi-core machine
/// emits hundreds of thousands to millions of `sched_switch` events per
/// second (an 8-core desktop under load is ~1M/s), so 250k events is a few
/// hundred milliseconds, not 30 seconds. 18 MB of switch records buys that window;
/// raise `max_events` for a wider one, and watch `evicted` to see the cap.
pub const DEFAULT_MAX_EVENTS: usize = 250_000;
pub const DEFAULT_MAX_SECONDS: u64 = 30;

/// A bounded event window with both a count and a time cap.
#[derive(Debug)]
pub struct HistoryRing {
    events: VecDeque<SchedSwitch>,
    max_events: usize,
    max_duration_ns: u64,
    evicted: u64,
    /// Newest timestamp the count cap pushed out, if it ever did.
    capped_ns: Option<u64>,
    /// Records ever pushed: a cursor for incremental readers (the journal).
    pushed: u64,
}

impl HistoryRing {
    pub fn new(max_events: usize, max_seconds: u64) -> Self {
        Self {
            events: VecDeque::with_capacity(max_events.min(8192)),
            max_events: max_events.max(1),
            max_duration_ns: max_seconds.saturating_mul(1_000_000_000),
            evicted: 0,
            capped_ns: None,
            pushed: 0,
        }
    }

    /// Make room before pushing so a full ring never doubles its allocation.
    pub fn push(&mut self, ev: SchedSwitch) {
        if self.events.len() == self.max_events {
            if let Some(old) = self.events.pop_front() {
                self.capped_ns = self.capped_ns.max(Some(old.ts_ns));
            }
            self.evicted += 1;
        }
        self.evict_before(ev.ts_ns.saturating_sub(self.max_duration_ns));
        self.events.push_back(ev);
        self.pushed += 1;
    }

    /// Advance the window even when this stream goes quiet.
    pub fn evict_before(&mut self, cutoff_ns: u64) {
        while self.events.front().is_some_and(|e| e.ts_ns < cutoff_ns) {
            self.events.pop_front();
            self.evicted += 1;
        }
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Number of events dropped from the front because the window was full.
    ///
    /// This is *our* backpressure, distinct from kernel-side drops.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Newest timestamp `max_events` ever pushed out. Time-based eviction is
    /// the window sliding and is not counted: a dump is truncated only when
    /// this falls inside its `max_seconds` window, i.e. the count cap cut
    /// history the time cap would have kept.
    pub fn capped_ns(&self) -> Option<u64> {
        self.capped_ns
    }

    pub fn max_events(&self) -> usize {
        self.max_events
    }

    pub fn max_duration_ns(&self) -> u64 {
        self.max_duration_ns
    }

    /// Timestamp of the oldest retained event, if any.
    pub fn start_ns(&self) -> Option<u64> {
        self.events.front().map(|e| e.ts_ns)
    }

    /// Timestamp of the newest retained event, if any.
    pub fn end_ns(&self) -> Option<u64> {
        self.events.back().map(|e| e.ts_ns)
    }

    pub fn iter(&self) -> impl Iterator<Item = &SchedSwitch> {
        self.events.iter()
    }

    /// Records pushed over the ring's lifetime. Never reset, so it serves as
    /// a cursor for a reader that copies only what is new (the journal).
    pub fn pushed(&self) -> u64 {
        self.pushed
    }

    /// Records pushed after `cursor` (an earlier [`Self::pushed`]) that are
    /// still retained, in arrival order, and how many of the new ones were
    /// already evicted before this read.
    pub fn since(&self, cursor: u64) -> (impl Iterator<Item = &SchedSwitch>, u64) {
        let new = self.pushed.saturating_sub(cursor);
        let kept = new.min(self.events.len() as u64) as usize;
        let start = self.events.len() - kept;
        (self.events.range(start..), new - kept as u64)
    }

    /// Chronological snapshot, oldest first.
    ///
    /// Sorts because arrival order across CPUs is only approximately
    /// timestamp-ordered. The sort cost is paid once, at dump time.
    pub fn snapshot(&self) -> Vec<SchedSwitch> {
        let mut out: Vec<SchedSwitch> = self.events.iter().copied().collect();
        out.sort_by_key(|e| e.ts_ns);
        out
    }

    /// Drop all events but keep running counters.
    ///
    /// `evicted` is deliberately *not* reset: it is a lifetime measure of how
    /// much history the daemon failed to retain, and cumulative totals are what
    /// you want in a status readout after the fact.
    pub fn clear(&mut self) {
        self.events.clear();
    }
}

impl Default for HistoryRing {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_EVENTS, DEFAULT_MAX_SECONDS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(ts_ns: u64) -> SchedSwitch {
        SchedSwitch::new(ts_ns, 0, 1, 2, 0, b"a", b"b")
    }

    #[test]
    fn evicts_oldest_when_count_cap_is_hit() {
        let mut h = HistoryRing::new(3, 1_000);
        for i in 0..5 {
            h.push(ev(i));
        }
        assert_eq!(h.len(), 3);
        assert_eq!(h.evicted(), 2);
        // Oldest retained is the third event.
        assert_eq!(h.start_ns(), Some(2));
        assert_eq!(h.end_ns(), Some(4));
    }

    #[test]
    fn evicts_oldest_when_time_cap_is_hit() {
        // 1 second cap, 400ms between events.
        let mut h = HistoryRing::new(1000, 1);
        for i in 0..10 {
            h.push(ev(i * 400_000_000));
        }
        // 0, 0.4, 0.8, 1.2 -> span from 0.4 to 1.2 is 0.8s, within cap.
        assert!(h.start_ns().unwrap() >= 400_000_000);
        assert!(h.end_ns().unwrap() - h.start_ns().unwrap() <= 1_000_000_000);
    }

    #[test]
    fn retains_a_single_event_even_if_its_own_span_exceeds_the_cap() {
        let mut h = HistoryRing::new(10, 1);
        h.push(ev(0));
        h.push(ev(5_000_000_000));
        // Would-be eviction must not empty the ring.
        assert_eq!(h.len(), 1);
        assert_eq!(h.start_ns(), Some(5_000_000_000));
    }

    #[test]
    fn zero_max_events_is_clamped_to_one() {
        let mut h = HistoryRing::new(0, 1);
        h.push(ev(1));
        h.push(ev(2));
        assert_eq!(h.len(), 1);
    }

    #[test]
    fn eviction_survives_out_of_order_arrival() {
        // An older event arriving late must not cause underflow or eviction of
        // the whole window.
        let mut h = HistoryRing::new(100, 1);
        for i in 0..5 {
            h.push(ev(i * 100_000_000));
        }
        h.push(ev(0));
        assert!(!h.is_empty());
        assert!(h.end_ns().unwrap() >= h.start_ns().unwrap());
    }

    #[test]
    fn snapshot_is_chronological_even_when_pushed_out_of_order() {
        let mut h = HistoryRing::new(100, 100);
        h.push(ev(30));
        h.push(ev(10));
        h.push(ev(20));
        let snap = h.snapshot();
        assert_eq!(
            snap.iter().map(|e| e.ts_ns).collect::<Vec<_>>(),
            vec![10, 20, 30]
        );
    }

    #[test]
    fn clear_keeps_lifetime_eviction_count() {
        let mut h = HistoryRing::new(2, 100);
        for i in 0..5 {
            h.push(ev(i));
        }
        assert_eq!(h.evicted(), 3);
        h.clear();
        assert!(h.is_empty());
        assert_eq!(h.evicted(), 3);
    }

    #[test]
    fn since_returns_only_new_records_and_counts_the_ones_already_gone() {
        let mut h = HistoryRing::new(4, 1_000);
        assert_eq!(h.since(0).0.count(), 0);
        h.push(ev(1));
        h.push(ev(2));
        let cursor = h.pushed();
        let (new, missed) = h.since(0);
        assert_eq!(new.map(|e| e.ts_ns).collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(missed, 0);
        for ts in 3..9 {
            h.push(ev(ts));
        }
        // Six pushed since the cursor, but the ring keeps four.
        let (new, missed) = h.since(cursor);
        assert_eq!(new.map(|e| e.ts_ns).collect::<Vec<_>>(), vec![5, 6, 7, 8]);
        assert_eq!(missed, 2);
        assert_eq!(h.since(h.pushed()).0.count(), 0);
        h.clear();
        assert_eq!(h.since(cursor).1, 6);
    }

    #[test]
    fn capacity_does_not_preallocate_the_whole_window() {
        let h = HistoryRing::new(1_000_000, 30);
        assert!(h.events.capacity() <= 8192);
    }

    #[test]
    fn rotating_a_full_ring_does_not_grow_it() {
        let mut h = HistoryRing::new(8, 30);
        let capacity = h.events.capacity();
        for ts in 0..100 {
            h.push(ev(ts));
        }
        assert_eq!(h.events.capacity(), capacity);
        h.evict_before(100);
        assert!(h.is_empty());
        assert_eq!(h.evicted(), 100);
    }
}
