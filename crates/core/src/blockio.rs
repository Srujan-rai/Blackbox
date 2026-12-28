//! Block I/O latency (`[bpf].block_io`): one record per completed request,
//! issue to completion, kept in a window like the scheduler history.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Wire size of a block I/O record; mirrors the BPF crate's `BlockIo`.
pub const BLOCK_IO_SIZE: usize = 48;

/// One completed block request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockIoEvent {
    /// Completion time, `CLOCK_MONOTONIC` ns like every other event.
    pub ts_ns: u64,
    /// Issue to completion: time spent in the device and its driver, not
    /// in the block layer's queue before issue.
    pub latency_ns: u64,
    /// Kernel device number (`major << 20 | minor`), see [`dev_name`].
    pub dev: u32,
    pub sector: u64,
    /// Sectors completed, 512 bytes each.
    pub nr_sector: u32,
    /// Negative errno, 0 on success.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub error: i32,
    /// The kernel's request flags: `R` read, `W` write, `D` discard, `F`
    /// flush, `N` none, with modifiers such as `S` (sync) or `M` (metadata).
    #[serde(with = "rwbs_text")]
    pub rwbs: [u8; 8],
}

fn is_zero(n: &i32) -> bool {
    *n == 0
}

mod rwbs_text {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(rwbs: &[u8; 8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::text(rwbs))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 8], D::Error> {
        let text = String::deserialize(d)?;
        let mut out = [0u8; 8];
        for (slot, b) in out
            .iter_mut()
            .zip(text.bytes().filter(u8::is_ascii_alphabetic))
        {
            *slot = b;
        }
        Ok(out)
    }
}

/// The flag letters up to the first NUL; anything else is dropped, so a
/// bad offset cannot put arbitrary bytes in a report.
fn text(rwbs: &[u8; 8]) -> String {
    rwbs.iter()
        .take_while(|&&b| b != 0)
        .filter(|b| b.is_ascii_alphabetic())
        .map(|&b| b as char)
        .collect()
}

/// What a request did, from its flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BlockOp {
    Read,
    Write,
    Discard,
    Flush,
    Other,
}

impl BlockOp {
    pub fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Discard => "discard",
            Self::Flush => "flush",
            Self::Other => "other",
        }
    }
}

impl BlockIoEvent {
    /// Decode a wire record; `None` unless exactly [`BLOCK_IO_SIZE`] bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != BLOCK_IO_SIZE {
            return None;
        }
        let u64_at = |o: usize| u64::from_ne_bytes(bytes[o..o + 8].try_into().unwrap());
        let u32_at = |o: usize| u32::from_ne_bytes(bytes[o..o + 4].try_into().unwrap());
        Some(Self {
            ts_ns: u64_at(0),
            latency_ns: u64_at(8),
            sector: u64_at(16),
            dev: u32_at(24),
            nr_sector: u32_at(28),
            error: u32_at(32) as i32,
            rwbs: bytes[40..48].try_into().unwrap(),
        })
    }

    pub fn bytes(&self) -> u64 {
        u64::from(self.nr_sector) * 512
    }

    pub fn flags(&self) -> String {
        text(&self.rwbs)
    }

    /// A leading `F` is a cache flush before the request; with data it is
    /// still a write. A write with no data is a flush: `fsync` issues one,
    /// and by completion the kernel has cleared its flush flag (`WS`, 0
    /// sectors, seen on 7.0).
    pub fn op(&self) -> BlockOp {
        let flags = self.flags();
        if flags.contains('D') {
            BlockOp::Discard
        } else if (flags.starts_with('F') || flags.contains('W')) && self.nr_sector == 0
            || flags.starts_with('F') && !flags[1..].contains(['R', 'W'])
        {
            BlockOp::Flush
        } else if flags.contains('W') {
            BlockOp::Write
        } else if flags.contains('R') {
            BlockOp::Read
        } else if flags.contains('F') {
            BlockOp::Flush
        } else {
            BlockOp::Other
        }
    }
}

/// `major:minor` of a kernel device number as block tracepoints report it
/// (`MINORBITS` = 20).
pub fn dev_name(dev: u32) -> String {
    format!("{}:{}", dev >> 20, dev & 0xf_ffff)
}

/// Completed requests in a window bounded by count and age, like
/// [`crate::history::HistoryRing`].
#[derive(Debug)]
pub struct BlockIoRing {
    events: VecDeque<BlockIoEvent>,
    max_events: usize,
    max_duration_ns: u64,
    evicted: u64,
    /// Records ever pushed: a cursor for incremental readers (the journal).
    pushed: u64,
}

impl BlockIoRing {
    pub fn new(max_events: usize, max_seconds: u64) -> Self {
        Self {
            events: VecDeque::with_capacity(max_events.min(8192)),
            max_events: max_events.max(1),
            max_duration_ns: max_seconds.saturating_mul(1_000_000_000),
            evicted: 0,
            pushed: 0,
        }
    }

    pub fn push(&mut self, ev: BlockIoEvent) {
        if self.events.len() == self.max_events {
            self.events.pop_front();
            self.evicted += 1;
        }
        self.evict_before(ev.ts_ns.saturating_sub(self.max_duration_ns));
        self.events.push_back(ev);
        self.pushed += 1;
    }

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

    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    pub fn iter(&self) -> impl Iterator<Item = &BlockIoEvent> {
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
    pub fn since(&self, cursor: u64) -> (impl Iterator<Item = &BlockIoEvent>, u64) {
        let new = self.pushed.saturating_sub(cursor);
        let kept = new.min(self.events.len() as u64) as usize;
        let start = self.events.len() - kept;
        (self.events.range(start..), new - kept as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn io(ts_ns: u64, latency_ns: u64, dev: u32, rwbs: &str) -> BlockIoEvent {
        let mut flags = [0u8; 8];
        flags[..rwbs.len()].copy_from_slice(rwbs.as_bytes());
        BlockIoEvent {
            ts_ns,
            latency_ns,
            dev,
            sector: 8,
            nr_sector: 8,
            error: 0,
            rwbs: flags,
        }
    }

    #[test]
    fn records_decode_and_round_trip() {
        let mut bytes = Vec::new();
        bytes.extend(10u64.to_ne_bytes());
        bytes.extend(2_000u64.to_ne_bytes());
        bytes.extend(4096u64.to_ne_bytes());
        bytes.extend(((259u32 << 20) | 1).to_ne_bytes());
        bytes.extend(16u32.to_ne_bytes());
        bytes.extend((-5i32).to_ne_bytes());
        bytes.extend(0u32.to_ne_bytes());
        bytes.extend(*b"WS\0\x1b[2J\0");
        let ev = BlockIoEvent::from_bytes(&bytes).unwrap();
        assert_eq!((ev.ts_ns, ev.latency_ns, ev.sector), (10, 2_000, 4096));
        assert_eq!(dev_name(ev.dev), "259:1");
        assert_eq!((ev.bytes(), ev.error), (8192, -5));
        assert_eq!(ev.flags(), "WS", "bytes after the NUL are ignored");
        assert_eq!(ev.op(), BlockOp::Write);
        let json = serde_json::to_string(&ev).unwrap();
        assert!(json.contains(r#""rwbs":"WS""#), "{json}");
        let back: BlockIoEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(back.flags(), "WS");
        assert!(BlockIoEvent::from_bytes(&bytes[..47]).is_none());
    }

    #[test]
    fn operations_follow_the_flags() {
        for (flags, op) in [
            ("R", BlockOp::Read),
            ("RA", BlockOp::Read),
            ("WSM", BlockOp::Write),
            ("FWS", BlockOp::Write),
            ("FF", BlockOp::Flush),
            ("F", BlockOp::Flush),
            ("DS", BlockOp::Discard),
            ("N", BlockOp::Other),
            ("", BlockOp::Other),
        ] {
            assert_eq!(io(0, 0, 0, flags).op(), op, "{flags}");
        }
        let empty_flush = BlockIoEvent {
            nr_sector: 0,
            ..io(0, 0, 0, "FWS")
        };
        assert_eq!(empty_flush.op(), BlockOp::Flush);
        let completed_flush = BlockIoEvent {
            nr_sector: 0,
            ..io(0, 0, 0, "WS")
        };
        assert_eq!(completed_flush.op(), BlockOp::Flush);
    }

    #[test]
    fn the_ring_is_bounded_by_count_and_age() {
        let mut r = BlockIoRing::new(2, 1);
        for ts in [1, 2, 3] {
            r.push(io(ts, 1, 1, "R"));
        }
        assert_eq!((r.len(), r.evicted()), (2, 1));
        r.push(io(2_000_000_000, 1, 1, "R"));
        assert_eq!((r.len(), r.evicted()), (1, 3));
    }
}
