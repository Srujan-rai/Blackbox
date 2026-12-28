//! Kernel stacks of blocked tasks: interning while recording, symbols at
//! dump time.
//!
//! With `[bpf].stacks` every blocking switch-out carries up to
//! [`crate::event::STACK_DEPTH`] kernel return addresses. Most are repeats
//! (a handful of ways to sleep account for nearly all blocking), so the
//! daemon keeps each distinct stack once in a [`StackTable`] and events keep
//! a 4-byte ID. Addresses become `function+0xoffset` only when a dump is
//! written, from `/proc/kallsyms`, and dumps never carry raw addresses: they
//! would reveal the kernel's randomised base (KASLR) to anyone who can read
//! a dump.

use std::collections::HashMap;

/// Distinct stacks kept before the table must be compacted.
pub const MAX_STACKS: usize = 16_384;

/// Distinct kernel stacks, each with a stable nonzero ID.
#[derive(Debug, Default)]
pub struct StackTable {
    ids: HashMap<Box<[u64]>, u32>,
    /// `frames[id - 1]`; `None` for a slot freed by [`Self::retain`].
    frames: Vec<Option<Box<[u64]>>>,
    free: Vec<u32>,
    /// Stacks not interned because the table was full.
    pub dropped: u64,
}

impl StackTable {
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    pub fn is_full(&self) -> bool {
        self.ids.len() >= MAX_STACKS
    }

    /// The ID of `frames`, adding it if new. 0 for an empty stack, or when
    /// the table is full (counted in [`Self::dropped`]).
    pub fn intern(&mut self, frames: &[u64]) -> u32 {
        if frames.is_empty() {
            return 0;
        }
        if let Some(&id) = self.ids.get(frames) {
            return id;
        }
        if self.is_full() {
            self.dropped += 1;
            return 0;
        }
        let boxed: Box<[u64]> = frames.into();
        let id = match self.free.pop() {
            Some(id) => {
                self.frames[id as usize - 1] = Some(boxed.clone());
                id
            }
            None => {
                self.frames.push(Some(boxed.clone()));
                self.frames.len() as u32
            }
        };
        self.ids.insert(boxed, id);
        id
    }

    pub fn get(&self, id: u32) -> Option<&[u64]> {
        self.frames.get((id as usize).checked_sub(1)?)?.as_deref()
    }

    /// Free every stack whose ID `keep` rejects. IDs of the others do not
    /// change, so events that reference them stay valid. The daemon calls
    /// this with the IDs still referenced by its history when the table
    /// fills up.
    pub fn retain(&mut self, keep: impl Fn(u32) -> bool) {
        for (i, slot) in self.frames.iter_mut().enumerate() {
            let id = i as u32 + 1;
            if slot.is_some() && !keep(id) {
                if let Some(frames) = slot.take() {
                    self.ids.remove(&frames);
                }
                self.free.push(id);
            }
        }
    }
}

/// Kernel symbols, sorted by address, from `/proc/kallsyms` text.
#[derive(Debug, Default)]
pub struct Symbols {
    syms: Vec<(u64, Box<str>)>,
}

impl Symbols {
    /// Parse `address type name [module]` lines. Zero addresses (what an
    /// unprivileged reader sees under `kptr_restrict`) are skipped, so such a
    /// table resolves nothing rather than everything to one symbol.
    pub fn parse(text: &str) -> Self {
        let mut syms: Vec<(u64, Box<str>)> = text
            .lines()
            .filter_map(|line| {
                let mut parts = line.split_ascii_whitespace();
                let addr = u64::from_str_radix(parts.next()?, 16).ok()?;
                let kind = parts.next()?;
                let name = parts.next()?;
                // Text symbols only: return addresses point into code.
                let code = matches!(kind, "t" | "T" | "w" | "W");
                (addr != 0 && code).then(|| (addr, name.into()))
            })
            .collect();
        syms.sort_unstable_by_key(|(addr, _)| *addr);
        Self { syms }
    }

    pub fn is_empty(&self) -> bool {
        self.syms.is_empty()
    }

    /// `name+0xoffset` for a return address, or `None` outside the table.
    pub fn resolve(&self, addr: u64) -> Option<String> {
        let i = self
            .syms
            .partition_point(|(a, _)| *a <= addr)
            .checked_sub(1)?;
        let (base, name) = &self.syms[i];
        Some(format!("{name}+{:#x}", addr - base))
    }

    /// Names for a stack, innermost first. An address with no symbol is
    /// written as `?`, never as the address itself.
    pub fn resolve_stack(&self, frames: &[u64]) -> Vec<String> {
        frames
            .iter()
            .map(|&a| self.resolve(a).unwrap_or_else(|| "?".into()))
            .collect()
    }
}

/// True for frames that only say "this task went to sleep": the scheduler
/// and the tracing machinery that recorded the switch. Reports skip them to
/// show the reason a task blocked.
pub fn is_scheduler_frame(frame: &str) -> bool {
    let name = frame.split('+').next().unwrap_or(frame);
    name.starts_with("__schedule")
        || name.starts_with("schedule")
        || name.starts_with("__traceiter_")
        || name.starts_with("bpf_")
        || name.starts_with("__bpf_")
        || name.starts_with("trace_")
        || name.starts_with("__trace_")
        || name.starts_with("perf_trace_")
        || name == "?"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interning_dedups_and_survives_compaction() {
        let mut t = StackTable::default();
        let a = t.intern(&[1, 2, 3]);
        let b = t.intern(&[4, 5]);
        assert_eq!((a, b), (1, 2));
        assert_eq!(t.intern(&[1, 2, 3]), a);
        assert_eq!(t.intern(&[]), 0);
        t.retain(|id| id == b);
        assert_eq!(t.get(a), None);
        assert_eq!(t.get(b), Some(&[4, 5][..]));
        // A freed slot is reused; the surviving ID does not move.
        assert_eq!(t.intern(&[9]), a);
        assert_eq!(t.intern(&[4, 5]), b);
        assert_eq!(t.get(0), None);
    }

    #[test]
    fn a_full_table_counts_instead_of_growing() {
        let mut t = StackTable::default();
        for i in 0..MAX_STACKS as u64 {
            assert_ne!(t.intern(&[i + 1]), 0);
        }
        assert!(t.is_full());
        assert_eq!(t.intern(&[u64::MAX]), 0);
        assert_eq!(t.dropped, 1);
        assert_eq!(t.intern(&[1]), 1, "known stacks still resolve");
    }

    #[test]
    fn symbols_resolve_to_name_and_offset_only() {
        let text = "\
ffffffff81000000 T _stext
ffffffff81100000 T schedule
ffffffff81100200 t schedule_timeout
ffffffff81200000 D some_data
ffffffffc0000000 t ext4_sync_file\t[ext4]
";
        let s = Symbols::parse(text);
        assert_eq!(
            s.resolve(0xffffffff81100210).as_deref(),
            Some("schedule_timeout+0x10")
        );
        assert_eq!(
            s.resolve(0xffffffffc0000004).as_deref(),
            Some("ext4_sync_file+0x4")
        );
        // Data symbols are not where return addresses point.
        assert_eq!(
            s.resolve(0xffffffff81200008).as_deref(),
            Some("schedule_timeout+0xffe08")
        );
        assert_eq!(s.resolve(0x1000), None);
        let names = s.resolve_stack(&[0xffffffff81100004, 0x10]);
        assert_eq!(names, ["schedule+0x4", "?"]);
        assert!(names.iter().all(|n| !n.contains("ffffffff")));
        // Under kptr_restrict every address reads 0: resolve nothing.
        assert!(Symbols::parse("0000000000000000 T schedule\n").is_empty());
    }

    #[test]
    fn scheduler_frames_are_recognised() {
        for f in [
            "__schedule+0x1",
            "schedule+0x2",
            "schedule_hrtimeout_range+0x3",
            "?",
        ] {
            assert!(is_scheduler_frame(f), "{f}");
        }
        for f in ["pipe_read+0x10", "do_nanosleep+0x5", "io_schedule+0x1"] {
            assert!(!is_scheduler_frame(f), "{f}");
        }
    }
}
