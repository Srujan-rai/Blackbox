//! Helpers shared by the fuzz targets.

use arbitrary::Arbitrary;
use blackbox_core::blockio::BlockIoEvent;
use blackbox_core::diff::{render_diff, DiffOptions};
use blackbox_core::dump::Dump;
use blackbox_core::dump::{BlockDevice, CgroupName, HostSnapshot, KernelStack, WindowInfo};
use blackbox_core::irq::{IrqCpu, IrqSample};
use blackbox_core::lifecycle::{LifecycleEvent, LifecycleKind};
use blackbox_core::perfetto::{write_chrome_json, ExportOptions};
use blackbox_core::report::{render_report_with, ReportOptions};
use blackbox_core::{DumpEvent, OverheadInfo, TriggerInfo};

/// Everything `blackbox report` does with a dump that passed `validate`:
/// both text layouts and the Perfetto export. None of it may panic.
pub fn render_all(dump: &Dump) {
    for (top, per_cpu) in [(10, false), (3, true), (0, false)] {
        let _ = render_report_with(dump, ReportOptions { top, per_cpu });
    }
    let mut out = Vec::new();
    write_chrome_json(&mut out, dump, ExportOptions::default()).expect("Perfetto export failed");
    // The export must be JSON a trace viewer can parse.
    let _: serde_json::Value = serde_json::from_slice(&out).expect("Perfetto export is not JSON");
    let mut small = Vec::new();
    write_chrome_json(&mut small, dump, ExportOptions { max_slices: 1 }).expect("export failed");
    let _ = render_diff(dump, dump, DiffOptions::default());
}

/// `blackbox diff`: both orders, two table sizes.
pub fn diff_both(a: &Dump, b: &Dump) {
    for top in [10, 0] {
        let _ = render_diff(a, b, DiffOptions { top });
        let _ = render_diff(b, a, DiffOptions { top });
    }
}

/// The load path of `blackbox report`: parse, validate, then render.
pub fn report_bytes(data: &[u8]) {
    let Ok(dump) = serde_json::from_slice::<Dump>(data) else {
        return;
    };
    if dump.validate().is_err() {
        return;
    }
    render_all(&dump);
    // A dump that loaded must survive a write and a reload unchanged.
    let again = serde_json::to_vec(&dump).expect("dump serialises");
    let back: Dump = serde_json::from_slice(&again).expect("written dump reloads");
    assert!(back.validate().is_ok(), "written dump no longer validates");
}

// ------------------------------------------------ structured dumps

#[derive(Arbitrary, Debug)]
pub struct Ev {
    ts_ns: u64,
    cpu: u8,
    prev_pid: u8,
    next_pid: u8,
    prev_state: i64,
    runq_ns: u32,
    prev_tgid: u8,
    next_tgid: u8,
    prev_cgroup: u8,
    next_cgroup: u8,
    prev_stack: u8,
    wide: Option<(u32, u32, u32)>,
}

#[derive(Arbitrary, Debug)]
pub struct Life {
    ts_ns: u64,
    kind: u8,
    tgid: u8,
    pid: u32,
    peer_pid: u32,
    value: i64,
    comm: String,
    name: String,
    argv: Vec<String>,
}

#[derive(Arbitrary, Debug)]
pub struct Input {
    schema_version: u8,
    generated_unix_ns: u64,
    clock_offset_ns: i64,
    window: (u64, u64, u64, u64, u64, bool),
    uptime_ns: u64,
    overhead: [u64; 9],
    events: Vec<Ev>,
    lifecycle: Vec<Life>,
    runq_measured: bool,
    filter_pids: Vec<u8>,
    filter_tgids: Vec<u8>,
    cgroups_recorded: bool,
    cgroups: Vec<(u8, Option<String>)>,
    filter_cgroups: Vec<String>,
    irq: Option<Vec<(u64, u64, Vec<(u32, u64, [u64; 10])>)>>,
    block_io: Option<Vec<(u64, u64, u32, u64, u32, i32, [u8; 8])>>,
    stacks: Option<Vec<(u8, Vec<String>)>>,
    sorted: bool,
}

pub fn build(i: Input) -> Dump {
    let comm = |pid: u32| format!("t{pid}");
    let mut events: Vec<DumpEvent> = i
        .events
        .into_iter()
        .map(|e| {
            let (cpu, prev_pid, next_pid) = e.wide.unwrap_or((
                u32::from(e.cpu % 8),
                u32::from(e.prev_pid % 16),
                u32::from(e.next_pid % 16),
            ));
            DumpEvent {
                ts_ns: e.ts_ns,
                cpu,
                prev_pid,
                prev_comm: comm(prev_pid),
                prev_state: e.prev_state,
                next_pid,
                next_comm: comm(next_pid),
                runq_ns: e.runq_ns,
                prev_tgid: u32::from(e.prev_tgid % 4),
                next_tgid: u32::from(e.next_tgid % 4),
                prev_cgroup: u64::from(e.prev_cgroup % 4),
                next_cgroup: u64::from(e.next_cgroup % 4),
                prev_stack: u32::from(e.prev_stack % 4),
            }
        })
        .collect();
    let mut lifecycle: Vec<LifecycleEvent> = i
        .lifecycle
        .into_iter()
        .map(|l| LifecycleEvent {
            ts_ns: l.ts_ns,
            kind: match l.kind % 3 {
                0 => LifecycleKind::Fork,
                1 => LifecycleKind::Exec,
                _ => LifecycleKind::Exit,
            },
            tgid: u32::from(l.tgid % 4),
            pid: l.pid,
            peer_pid: l.peer_pid,
            value: l.value,
            comm: l.comm,
            name: l.name,
            argv: l.argv.into_iter().collect(),
            argv_truncated: false,
        })
        .collect();
    if i.sorted {
        events.sort_by_key(|e| e.ts_ns);
        lifecycle.sort_by_key(|e| e.ts_ns);
    }
    let (start, end, start_unix, end_unix, span, truncated) = i.window;
    let o = i.overhead;
    let mut dump = Dump::new(
        TriggerInfo {
            reason: "manual".into(),
            detail: String::new(),
        },
        0,
        0,
        events,
        lifecycle,
        OverheadInfo {
            events_recorded: o[0],
            events_evicted: o[1],
            events_dropped_kernel: o[2],
            lifecycle_recorded: o[3],
            lifecycle_evicted: o[4],
            lifecycle_dropped_kernel: o[5],
            block_io_recorded: o[6],
            block_io_evicted: o[7],
            block_io_dropped_kernel: o[8],
        },
        HostSnapshot {
            hostname: "h".into(),
            kernel: "k".into(),
            boot_id: "b".into(),
            uptime_ns: i.uptime_ns,
        },
        0,
        0,
        false,
    );
    dump.schema_version = u32::from(i.schema_version % 7);
    dump.generated_unix_ns = i.generated_unix_ns;
    dump.clock_offset_ns = i.clock_offset_ns;
    dump.window = WindowInfo {
        start_monotonic_ns: start,
        end_monotonic_ns: end,
        start_unix_ns: start_unix,
        end_unix_ns: end_unix,
        span_ns: span,
        truncated,
    };
    dump.runq_measured = i.runq_measured;
    dump.filter_pids = i
        .filter_pids
        .into_iter()
        .map(|p| u32::from(p % 16))
        .collect();
    dump.filter_tgids = i
        .filter_tgids
        .into_iter()
        .map(|p| u32::from(p % 4))
        .collect();
    dump.cgroups_recorded = i.cgroups_recorded;
    let mut cgroups: Vec<CgroupName> = i
        .cgroups
        .into_iter()
        .map(|(id, path)| CgroupName {
            id: u64::from(id % 4),
            path,
        })
        .collect();
    cgroups.sort_by_key(|c| c.id);
    cgroups.dedup_by_key(|c| c.id);
    dump.cgroups = cgroups;
    dump.filter_cgroups = i.filter_cgroups;
    if let Some(irq) = i.irq {
        dump.irq_recorded = true;
        dump.irq = irq
            .into_iter()
            .map(|(ts_ns, interval_ns, cpus)| IrqSample {
                ts_ns,
                interval_ns,
                cpus: cpus
                    .into_iter()
                    .map(|(cpu, hardirq_ns, softirq_ns)| IrqCpu {
                        cpu,
                        hardirq_ns,
                        softirq_ns,
                    })
                    .collect(),
            })
            .collect();
    }
    if let Some(block_io) = i.block_io {
        dump.block_io_recorded = true;
        dump.block_io = block_io
            .into_iter()
            .map(
                |(ts_ns, latency_ns, dev, sector, nr_sector, error, rwbs)| BlockIoEvent {
                    ts_ns,
                    latency_ns,
                    dev,
                    sector,
                    nr_sector,
                    error,
                    rwbs,
                },
            )
            .collect();
        let mut devs: Vec<u32> = dump.block_io.iter().map(|e| e.dev).collect();
        devs.sort_unstable();
        devs.dedup();
        dump.block_devices = devs
            .into_iter()
            .map(|dev| BlockDevice {
                dev,
                name: Some(format!("d{dev}")),
            })
            .collect();
    }
    if let Some(stacks) = i.stacks {
        dump.stacks_recorded = true;
        let mut stacks: Vec<KernelStack> = stacks
            .into_iter()
            .map(|(id, frames)| KernelStack {
                id: u32::from(id % 4),
                frames,
            })
            .collect();
        stacks.sort_by_key(|s| s.id);
        stacks.dedup_by_key(|s| s.id);
        dump.stacks = stacks;
    }
    if i.sorted {
        normalise(&mut dump);
    }
    dump
}

/// Drop what `validate` would reject for this schema, so most inputs reach
/// the renderers instead of stopping at validation.
fn normalise(dump: &mut Dump) {
    let process = dump.schema_version == 4;
    let cgroup = dump.schema_version == 5;
    if !process {
        dump.filter_tgids.clear();
        dump.lifecycle.iter_mut().for_each(|e| e.tgid = 0);
    } else {
        dump.filter_pids.clear();
        dump.filter_tgids.retain(|&t| t != 0);
        if dump.filter_tgids.is_empty() {
            dump.filter_tgids.push(1);
        }
    }
    if cgroup {
        dump.filter_pids.clear();
        dump.cgroups_recorded = true;
        if dump.filter_cgroups.is_empty() {
            dump.filter_cgroups.push("/a".into());
        }
    } else {
        dump.filter_cgroups.clear();
    }
    dump.filter_pids.retain(|&p| p != 0);
    dump.filter_pids.truncate(32);
    dump.filter_tgids.truncate(32);
    dump.filter_cgroups.truncate(32);
    let (cgroups, stacks) = (dump.cgroups_recorded, dump.stacks_recorded);
    let known: Vec<u32> = dump.stacks.iter().map(|s| s.id).collect();
    dump.stacks.retain(|s| s.id != 0);
    dump.cgroups.retain(|c| c.id != 0);
    for e in &mut dump.events {
        if !process {
            e.prev_tgid = 0;
            e.next_tgid = 0;
        } else {
            e.prev_tgid = if e.prev_pid == 0 {
                0
            } else {
                e.prev_tgid.max(1)
            };
            e.next_tgid = if e.next_pid == 0 {
                0
            } else {
                e.next_tgid.max(1)
            };
        }
        if !cgroups {
            e.prev_cgroup = 0;
            e.next_cgroup = 0;
        }
        if !stacks || !known.contains(&e.prev_stack) {
            e.prev_stack = 0;
        }
    }
    dump.irq
        .iter_mut()
        .for_each(|s| s.interval_ns = s.interval_ns.max(1));
}
