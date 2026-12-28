//! The journal thread (`[journal]`): every flush interval, copy the records
//! added since the last flush out of the runtime (under the lock, a plain
//! copy), then name stacks, cgroups and devices, encode, append and
//! `fdatasync` with no lock held. Format, budget and failure handling live
//! in [`blackbox_core::journal`].
//!
//! A journal failure never stops recording: it is logged once, shown in
//! `blackbox status`, and retried on the next flush.

use std::collections::HashMap;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Context;
use blackbox_core::config::JournalConfig;
use blackbox_core::dump::{BlockDevice, CgroupName, KernelStack};
use blackbox_core::journal::{Batch, BatchMeta, Flush, JournalWriter, SegmentHeader};
use blackbox_core::stacks::Symbols;

use crate::collect::{lock_runtime, sleep_until_stop, stop_requested, SharedRuntime};
use crate::runtime::{JournalCursor, JournalDelta};

/// How long a parsed `/proc/kallsyms` is reused before it is read again
/// (modules loaded since then resolve after this).
const SYMBOLS_REFRESH: Duration = Duration::from_secs(300);

/// Cached names beyond this are dropped and looked up again.
const MAX_CACHED_NAMES: usize = 100_000;

/// Start the journal thread if `[journal].enabled`.
pub fn spawn(runtime: &SharedRuntime) -> anyhow::Result<Option<thread::JoinHandle<()>>> {
    let run_id = format!(
        "{}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        std::process::id()
    );
    let (cfg, header) = {
        let rt = lock_runtime(runtime);
        (rt.config().journal.clone(), rt.journal_header(run_id))
    };
    if !cfg.enabled {
        return Ok(None);
    }
    let runtime = runtime.clone();
    let handle = thread::Builder::new()
        .name("journal".into())
        .spawn(move || run(runtime, cfg, header))
        .context("spawning journal thread")?;
    Ok(Some(handle))
}

fn run(runtime: SharedRuntime, cfg: JournalConfig, header: SegmentHeader) {
    eprintln!(
        "blackboxd: journaling to {} every {}ms within {} bytes",
        cfg.dir.display(),
        cfg.flush_interval_ms,
        cfg.max_bytes
    );
    let cgroups_recorded = header.cgroups_recorded;
    let mut writer = JournalWriter::new(cfg.dir.clone(), cfg.max_bytes, cfg.segment_bytes, header)
        .with_owner(nix::unistd::geteuid().as_raw());
    lock_runtime(&runtime).set_journal_status(writer.status().clone());
    let mut cursor = JournalCursor::default();
    let mut names = Names::default();
    let interval = Duration::from_millis(cfg.flush_interval_ms);
    loop {
        // Read the flag first: the last pass after a stop request still
        // flushes what was recorded up to it.
        let stopping = stop_requested();
        let delta = lock_runtime(&runtime).journal_delta(&mut cursor);
        let batch = names.batch(delta, cgroups_recorded);
        if batch.records() > 0 {
            match writer.append(&batch) {
                Flush::Written => {}
                Flush::Skipped(n) => {
                    // Rare and the same every time once it happens: log the first.
                    if writer.status().records_skipped == n {
                        eprintln!(
                            "blackboxd: journal left out {n} record(s) larger than \
                             journal.segment_bytes; raise it to keep them"
                        );
                    }
                }
                Flush::Recovered(previous) => {
                    eprintln!("blackboxd: journal writes recovered (was failing: {previous})")
                }
                Flush::Failed { error, first } => {
                    if first {
                        eprintln!(
                            "blackboxd: journal write failed; recording continues in memory \
                             and the journal retries every flush: {error}"
                        );
                    }
                }
            }
        }
        writer.note_missed(cursor.missed_total());
        let status = writer.status().clone();
        lock_runtime(&runtime).set_journal_status(status);
        if stopping {
            break;
        }
        sleep_until_stop(interval);
    }
    eprintln!("blackboxd: journal stopped");
}

/// Names that only the live host can supply, looked up once and cached:
/// kernel symbols, cgroup paths, block device names.
#[derive(Default)]
struct Names {
    symbols: Option<(Instant, Symbols)>,
    cgroups: HashMap<u64, Option<String>>,
    devices: HashMap<u32, Option<String>>,
}

impl Names {
    fn symbols(&mut self) -> &Symbols {
        let stale = self
            .symbols
            .as_ref()
            .is_none_or(|(at, _)| at.elapsed() > SYMBOLS_REFRESH);
        if stale {
            let symbols = std::fs::read_to_string("/proc/kallsyms")
                .map(|text| Symbols::parse(&text))
                .unwrap_or_default();
            self.symbols = Some((Instant::now(), symbols));
        }
        &self.symbols.as_ref().expect("set above").1
    }

    fn batch(&mut self, d: JournalDelta, cgroups_recorded: bool) -> Batch {
        let stacks = if d.stacks.is_empty() {
            Vec::new()
        } else {
            let symbols = self.symbols();
            d.stacks
                .iter()
                .map(|(id, frames)| KernelStack {
                    id: *id,
                    frames: symbols.resolve_stack(frames),
                })
                .collect()
        };

        let mut cgroups = Vec::new();
        if cgroups_recorded {
            let mut ids: Vec<u64> = d
                .switches
                .iter()
                .flat_map(|e| [e.prev_cgroup, e.next_cgroup])
                .filter(|&id| id != 0)
                .collect();
            ids.sort_unstable();
            ids.dedup();
            let unknown: Vec<u64> = ids
                .iter()
                .copied()
                .filter(|id| !self.cgroups.contains_key(id))
                .collect();
            if !unknown.is_empty() {
                if self.cgroups.len() > MAX_CACHED_NAMES {
                    self.cgroups.clear();
                }
                for name in crate::cgroupfs::names(&unknown) {
                    self.cgroups.insert(name.id, name.path);
                }
            }
            cgroups = ids
                .into_iter()
                .map(|id| CgroupName {
                    id,
                    path: self.cgroups.get(&id).cloned().flatten(),
                })
                .collect();
        }

        let mut devs: Vec<u32> = d.block_io.iter().map(|e| e.dev).collect();
        devs.sort_unstable();
        devs.dedup();
        let unknown: Vec<u32> = devs
            .iter()
            .copied()
            .filter(|dev| !self.devices.contains_key(dev))
            .collect();
        if !unknown.is_empty() {
            if self.devices.len() > MAX_CACHED_NAMES {
                self.devices.clear();
            }
            for dev in crate::blockdev::names(unknown.into_iter()) {
                self.devices.insert(dev.dev, dev.name);
            }
        }
        let block_devices = devs
            .into_iter()
            .map(|dev| BlockDevice {
                dev,
                name: self.devices.get(&dev).cloned().flatten(),
            })
            .collect();

        Batch {
            meta: BatchMeta {
                unix_ns: d.unix_ns,
                mono_ns: d.mono_ns,
                uptime_ns: blackbox_core::uptime_ns(std::path::Path::new("/proc")).unwrap_or(0),
                runq_measured: d.runq_measured,
                block_io_recorded: d.block_io_recorded,
                irq_recorded: d.irq_recorded,
                counters: d.counters,
                lifecycle: d.lifecycle,
                block_io: d.block_io,
                irq: d.irq,
                stacks,
                cgroups,
                block_devices,
            },
            switches: d.switches,
        }
    }
}
