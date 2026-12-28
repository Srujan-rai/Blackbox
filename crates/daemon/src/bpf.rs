use anyhow::{anyhow, Context, Result};
use aya::{
    maps::{Array, MapData, PerCpuArray, RingBuf},
    programs::{RawTracePoint, TracePoint},
    Ebpf,
};
use aya_log::EbpfLogger;
use blackbox_core::config::MAX_FILTER_PIDS;
use blackbox_core::tracefs;
use std::path::Path;

/// `RUNQ_ENTRIES` in the BPF object: the run-queue stamps it must hold at
/// once, one per task that is waiting for a CPU.
const RUNQ_BASE: u32 = 1 << 15;
/// Extra `RUNQ` entries per possible CPU.
///
/// `RUNQ` is a common-LRU hash. Each CPU takes free nodes from the shared
/// list in batches of up to 128 (`LOCAL_FREE_TARGET` in
/// kernel/bpf/bpf_lru_list.c) and keeps them on its own free list, out of
/// reach of the others. When the shared list runs short the kernel evicts
/// the least recently used entry, which is the task that has waited
/// longest, so the map starts evicting live stamps well before it is full.
/// On a 4-CPU guest a 2,048-entry map measured every wait with 1,500
/// queued tasks and lost 63% of them with 1,900. Two batches per CPU
/// keeps `RUNQ_BASE` usable however many CPUs there are.
const RUNQ_PER_CPU: u32 = 256;
/// Bounds the extra memory on hosts that report thousands of possible CPUs:
/// about 64 bytes per entry, so at most about 19 MiB in all.
const RUNQ_MAX_CPUS: u32 = 1024;

/// `RUNQ`'s size for a host with `possible_cpus` CPUs.
fn runq_entries(possible_cpus: usize) -> u32 {
    let cpus = u32::try_from(possible_cpus)
        .unwrap_or(u32::MAX)
        .clamp(1, RUNQ_MAX_CPUS);
    RUNQ_BASE + cpus * RUNQ_PER_CPU
}

/// Everything the collector needs from a loaded object.
pub struct Loaded {
    /// Owns the program links: dropping it detaches the tracepoints.
    pub ebpf: Ebpf,
    pub events: RingBuf<MapData>,
    pub lifecycle: RingBuf<MapData>,
    /// Kernel-side drop counters, or `None` for an object built before the
    /// `DROPS` map existed (it still loads; drops then read 0).
    pub drops: Option<PerCpuArray<MapData, u64>>,
    /// True when the object measures run-queue latency and both wakeup
    /// tracepoints attached. When false, the `runq_ns` bytes of each record
    /// are not to be trusted (an older object leaves them as undefined
    /// padding) and the collector zeroes them.
    pub runq: bool,
    /// Completed block requests (`[bpf].block_io`), or `None` when not
    /// requested or the block tracepoints could not be used.
    pub block: Option<RingBuf<MapData>>,
    /// Cumulative per-CPU interrupt time (`[bpf].irq`), or `None`.
    pub irq: Option<PerCpuArray<MapData, u64>>,
    /// Hooks lost to a privilege refusal while the rest attached, for
    /// `blackbox status` (e.g. tracepoints refused by `perf_event_open`).
    pub notes: Vec<String>,
}

/// Slots in the BPF `DROPS` per-CPU array; mirrors the BPF crate.
const DROP_SLOT_SCHED: u32 = 0;
const DROP_SLOT_LIFECYCLE: u32 = 1;
const DROP_SLOT_BLOCK: u32 = 2;

/// Sum the per-CPU drop counters: `(sched_switch, lifecycle, block I/O)`.
/// An object with only two slots reads 0 for block I/O.
///
/// A read failure yields 0 for that slot rather than an error: the counters
/// are diagnostics, and a missing reading must not stop collection.
pub fn read_drops(drops: &PerCpuArray<MapData, u64>) -> (u64, u64, u64) {
    let sum = |slot: u32| {
        drops
            .get(&slot, 0)
            .map(|values| values.iter().fold(0u64, |acc, v| acc.saturating_add(*v)))
            .unwrap_or(0)
    };
    (
        sum(DROP_SLOT_SCHED),
        sum(DROP_SLOT_LIFECYCLE),
        sum(DROP_SLOT_BLOCK),
    )
}

/// Load `blackbox-bpf.o`, attach its tracepoints, and hand back both ring
/// buffers plus the drop counters.
///
/// `sched_switch` is required: without it there is no trace at all, so a
/// failure there is a load failure. The three lifecycle tracepoints
/// (fork/exec/exit) are best-effort — if a kernel lacks one, the daemon logs
/// it and keeps collecting switches, because a partial trace beats none.
///
/// `filter_pids` populates the kernel-side `FILTER` map: a non-empty list
/// narrows what is emitted to events involving those pids (see
/// `blackbox_core::config::BpfConfig`). Longer lists are truncated at
/// [`MAX_FILTER_PIDS`]; config validation has already rejected them, this is
/// defence in depth.
///
/// The returned `Ebpf` is not just a handle: it owns the programs' links, so
/// dropping it detaches the tracepoints. Callers must keep it alive for as
/// long as they want events (the collector thread holds it for its whole
/// lifetime, which makes shutdown = detach).
pub fn load_and_attach(bpf_obj: &Path, filter_pids: &[u32]) -> Result<Loaded> {
    load_scoped(
        bpf_obj,
        filter_pids,
        &[],
        CgroupMode::Off,
        Sources::default(),
    )
}

/// How the process hooks treat cgroups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CgroupMode {
    Off,
    Record,
    /// Record, and keep only tasks in these cgroup IDs or their descendants.
    Filter(Vec<u64>),
}

impl CgroupMode {
    fn layout_mode(&self) -> u32 {
        match self {
            CgroupMode::Off => 0,
            CgroupMode::Record => 1,
            CgroupMode::Filter(_) => 2,
        }
    }
}

/// Replace the selected cgroup IDs, then bump the generation so every
/// cached decision is made again. Used when a selected path is recreated.
pub fn set_cgroup_filter(ebpf: &mut Ebpf, old: &[u64], new: &[u64], generation: u64) -> Result<()> {
    let mut map: aya::maps::HashMap<_, u64, u8> = ebpf
        .map_mut("CGROUP_FILTER")
        .context("missing CGROUP_FILTER")?
        .try_into()?;
    for id in new {
        map.insert(id, 1, 0)?;
    }
    for id in old.iter().filter(|id| !new.contains(id)) {
        // Already gone is fine: the goal is that it is not selected.
        let _ = map.remove(id);
    }
    let gen = ebpf.map_mut("CGROUP_GEN").context("missing CGROUP_GEN")?;
    Array::<_, u64>::try_from(gen)?.set(0, generation, 0)?;
    Ok(())
}

/// The opt-in data sources of `[bpf]`, each off by default.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Sources {
    pub cmdlines: bool,
    pub stacks: bool,
    pub block_io: bool,
    pub irq: bool,
}

/// Like [`load_and_attach`], for process scope and cgroup recording. Either
/// uses the raw-tracepoint programs, which see both tasks' `task_struct`.
pub(crate) fn load_scoped(
    bpf_obj: &Path,
    filter_pids: &[u32],
    filter_tgids: &[u32],
    cgroups: CgroupMode,
    sources: Sources,
) -> Result<Loaded> {
    let Sources {
        cmdlines,
        stacks,
        block_io,
        irq,
    } = sources;
    // An object without `RUNQ` ignores the size.
    let cpus = aya::util::nr_cpus().unwrap_or(1);
    let mut ebpf = aya::EbpfLoader::new()
        .map_max_entries("RUNQ", runq_entries(cpus))
        .load_file(bpf_obj)
        .with_context(|| format!("loading {}", bpf_obj.display()))?;
    // The aya-log reader is optional and must not fail the load. Our BPF
    // program does not use aya-log, so its `AYA_LOGS` map is absent and init
    // returns MapNotFound every time — treating that as an error would make
    // every load fail even though nothing is actually wrong.
    match EbpfLogger::init(&mut ebpf) {
        // A future program that does log gets picked up here (its records go
        // through the `log` crate, which the daemon does not currently route
        // anywhere — fine, because today there are none).
        Ok(_) => {}
        Err(aya_log::Error::MapNotFound) => {}
        Err(e) => eprintln!("blackboxd: aya-log reader failed to start: {e}"),
    }

    // Populate the pid filter BEFORE attaching anything: a tracepoint firing
    // with an empty FILTER map (slot 0 == 0) emits every event. The window
    // between attach and map-write would otherwise let a handful of unfiltered
    // records into the trace.
    let has_runq_map = ebpf.map("RUNQ").is_some();
    let process = !filter_tgids.is_empty() || cgroups != CgroupMode::Off || stacks;
    if process {
        // Never silently broaden a requested scope with an older object.
        let mode = ebpf
            .map_mut("GROUP_MODE")
            .context("filter_tgids requires a newer BPF object")?;
        // The lifecycle hooks filter by cgroup in mode 2, by TGID otherwise.
        let group_mode = if matches!(cgroups, CgroupMode::Filter(_)) {
            2
        } else {
            1
        };
        Array::<_, u32>::try_from(mode)?.set(0, group_mode, 0)?;
        let layout = crate::task_layout::TaskLayout::load(cgroups.layout_mode())?;
        let map = ebpf.map_mut("TASK_LAYOUT").context("missing TASK_LAYOUT")?;
        Array::<_, [u32; 5]>::try_from(map)?.set(0, layout.offsets, 0)?;
        if let Some(offsets) = layout.cgroups {
            // An object without the map would record no cgroups at all.
            let map = ebpf
                .map_mut("CGROUP_LAYOUT")
                .context("bpf.cgroups requires a newer BPF object")?;
            Array::<_, [u32; 6]>::try_from(map)
                .context("bpf.cgroups requires a newer BPF object")?
                .set(0, offsets, 0)?;
        }
        if let CgroupMode::Filter(ids) = &cgroups {
            set_cgroup_filter(&mut ebpf, &[], ids, 1)?;
        }
        configure_filter(&mut ebpf, filter_tgids)?;
        if stacks {
            let map = ebpf
                .map_mut("STACKS_ON")
                .context("bpf.stacks requires a newer BPF object")?;
            Array::<_, u32>::try_from(map)?.set(0, 1, 0)?;
        }
        let switches = raw_program(&mut ebpf, layout.switch_program)?;
        switches.attach("sched_switch")?;
    } else {
        configure_filter(&mut ebpf, filter_pids)?;
        if has_runq_map {
            configure_wakeup_layout(&mut ebpf);
        }
        attach_required(&mut ebpf, "sched_switch", "sched", "sched_switch")?;
    }
    configure_fork_layout(&mut ebpf);
    if cmdlines {
        // Set before the exec hook attaches, like every other layout.
        let layout = crate::task_layout::cmdline_layout()?;
        let map = ebpf
            .map_mut("CMDLINE_LAYOUT")
            .context("bpf.cmdlines requires a newer BPF object")?;
        Array::<_, [u32; 4]>::try_from(map)?.set(0, layout, 0)?;
    }
    let mut notes = Vec::new();
    for event in [
        "sched_process_fork",
        "sched_process_exec",
        "sched_process_exit",
    ] {
        if let Err(err) = attach_required(&mut ebpf, event, "sched", event) {
            eprintln!("blackboxd: lifecycle tracepoint {event} not available: {err:#}");
            note_refusal(&mut notes, "fork/exec/exit", &err);
        }
    }
    // Run-queue latency needs both wakeup paths: without sched_wakeup_new a
    // freshly forked task's first wait would go unmeasured, and with only
    // part of the picture the numbers would look complete without being so.
    let runq = if process {
        let wake = raw_program(&mut ebpf, "group_wakeup")?;
        wake.attach("sched_wakeup")?;
        wake.attach("sched_wakeup_new")?;
        true
    } else {
        has_runq_map
            && ["sched_wakeup", "sched_wakeup_new"].iter().all(|event| {
                match attach_required(&mut ebpf, event, "sched", event) {
                    Ok(()) => true,
                    Err(err) => {
                        eprintln!(
                            "blackboxd: {event} not available, run-queue latency off: {err:#}"
                        );
                        false
                    }
                }
            })
    };

    let block = block_io && attach_block_io(&mut ebpf, &mut notes);
    let irq = irq && attach_irq(&mut ebpf, &mut notes);

    let events_map = ebpf
        .take_map("EVENTS")
        .ok_or_else(|| anyhow!("map 'EVENTS' not found"))?;
    let ringbuf = RingBuf::try_from(events_map)?;
    let lifecycle_map = ebpf
        .take_map("LIFECYCLE")
        .ok_or_else(|| anyhow!("map 'LIFECYCLE' not found"))?;
    let lifecycle = RingBuf::try_from(lifecycle_map)?;
    // Taken only now, after every program is loaded (see configure_filter on
    // why taking a map earlier breaks later loads). Optional so an object
    // built before DROPS existed keeps working.
    let drops = match ebpf.take_map("DROPS") {
        Some(map) => match PerCpuArray::try_from(map) {
            Ok(array) => Some(array),
            Err(err) => {
                eprintln!("blackboxd: DROPS map unusable, kernel drops will read 0: {err}");
                None
            }
        },
        None => None,
    };
    let block = if block {
        ebpf.take_map("BLOCK")
            .and_then(|m| RingBuf::try_from(m).ok())
    } else {
        None
    };
    let irq = if irq {
        ebpf.take_map("IRQ_TIME")
            .and_then(|m| PerCpuArray::try_from(m).ok())
    } else {
        None
    };
    Ok(Loaded {
        ebpf,
        events: ringbuf,
        lifecycle,
        drops,
        runq,
        block,
        irq,
        notes,
    })
}

/// Record that `what` was lost because `perf_event_open` refused it, once.
fn note_refusal(notes: &mut Vec<String>, what: &str, err: &anyhow::Error) {
    if let Some(why) = crate::privilege::perf_refusal(err) {
        let note = format!("{what} not recorded: {why}");
        if !notes.contains(&note) {
            notes.push(note);
        }
    }
}

/// Enable and attach the interrupt-time programs. Best-effort, like block
/// I/O: on failure the daemon logs why and records everything else.
fn attach_irq(ebpf: &mut Ebpf, notes: &mut Vec<String>) -> bool {
    let attached = ebpf
        .map_mut("IRQ_ON")
        .ok_or_else(|| anyhow!("the BPF object predates interrupt time"))
        .and_then(|map| Ok(Array::<_, u32>::try_from(map)?.set(0, 1, 0)?))
        .and_then(|()| {
            for event in [
                "irq_handler_entry",
                "irq_handler_exit",
                "softirq_entry",
                "softirq_exit",
            ] {
                attach_required(ebpf, event, "irq", event)?;
            }
            Ok(())
        });
    match attached {
        Ok(()) => true,
        Err(err) => {
            eprintln!("blackboxd: interrupt time not recorded: {err:#}");
            note_refusal(notes, "interrupt time", &err);
            false
        }
    }
}

/// Read every CPU's cumulative interrupt counters. A slot that fails to
/// read leaves zeros, which the next sample's difference absorbs.
pub fn read_irq(map: &PerCpuArray<MapData, u64>) -> Vec<blackbox_core::irq::Counters> {
    let mut cpus: Vec<blackbox_core::irq::Counters> = Vec::new();
    for slot in 0..blackbox_core::irq::SLOTS {
        let Ok(values) = map.get(&(slot as u32), 0) else {
            continue;
        };
        if cpus.len() < values.len() {
            cpus.resize(values.len(), [0; blackbox_core::irq::SLOTS]);
        }
        for (cpu, v) in values.iter().enumerate() {
            cpus[cpu][slot] = *v;
        }
    }
    cpus
}

/// Configure and attach the block I/O programs. Best-effort: on failure the
/// daemon logs why and records switches without block I/O.
fn attach_block_io(ebpf: &mut Ebpf, notes: &mut Vec<String>) -> bool {
    // `rwbs` moved when `ioprio` was added in front of it; read where.
    let Some(rwbs) = tracefs::read_field_offset("block", "block_rq_complete", "rwbs") else {
        eprintln!("blackboxd: cannot read block_rq_complete's format; block I/O not recorded");
        return false;
    };
    let configured = ebpf
        .map_mut("BLOCK_LAYOUT")
        .ok_or_else(|| anyhow!("{} predates block I/O recording", "the BPF object"))
        .and_then(|map| Ok(Array::<_, [u32; 2]>::try_from(map)?.set(0, [1, rwbs], 0)?));
    let attached = configured.and_then(|()| {
        for event in ["block_rq_issue", "block_rq_complete"] {
            attach_required(ebpf, event, "block", event)?;
        }
        Ok(())
    });
    match attached {
        Ok(()) => true,
        Err(err) => {
            eprintln!("blackboxd: block I/O not recorded: {err:#}");
            note_refusal(notes, "block I/O", &err);
            false
        }
    }
}

fn raw_program<'a>(ebpf: &'a mut Ebpf, name: &str) -> Result<&'a mut RawTracePoint> {
    let program: &mut RawTracePoint = ebpf
        .program_mut(name)
        .with_context(|| format!("missing process filter program {name}"))?
        .try_into()?;
    program.load().with_context(|| format!("loading {name}"))?;
    Ok(program)
}

/// Fill the kernel-side `FILTER` array from the config.
///
/// Slot 0 is the count (0 = no filtering); slots 1.. hold pids. The BPF
/// programs read this on every event, so it is written once at startup and
/// never touched again — there is deliberately no live-update path.
///
/// This deliberately uses `map_mut` (a borrow) rather than `take_map`:
/// `take_map` removes the map from the object, so a program that is *loaded
/// afterwards* fails to resolve its reference with "fd is not pointing to
/// valid bpf_map". The map must stay owned by the object until every program
/// is loaded; writing through a borrow keeps that guarantee. When the `Array`
/// handle drops, the kernel map itself survives (owned by the loaded object).
fn configure_filter(ebpf: &mut Ebpf, filter_pids: &[u32]) -> Result<()> {
    let filter_map = ebpf
        .map_mut("FILTER")
        .ok_or_else(|| anyhow!("map 'FILTER' not found"))?;
    let mut filter: Array<&mut MapData, u32> = filter_map.try_into()?;
    let count = filter_pids.len().min(MAX_FILTER_PIDS) as u32;
    filter.set(0, count, 0)?;
    for (i, pid) in filter_pids.iter().take(MAX_FILTER_PIDS).enumerate() {
        filter.set((i + 1) as u32, *pid, 0)?;
    }
    Ok(())
}

/// Tell the fork program where `child_pid` lives on this kernel.
///
/// Read from tracefs because the record's layout differs across kernels (see
/// `FORK_LAYOUT` in the BPF crate). Best-effort: a missing map (older object)
/// or unreadable format leaves the BPF default in place, and fork is a
/// best-effort tracepoint anyway.
fn configure_fork_layout(ebpf: &mut Ebpf) {
    let Some(offset) = tracefs::read_field_offset("sched", "sched_process_fork", "child_pid")
    else {
        eprintln!(
            "blackboxd: cannot read sched_process_fork's format; assuming the classic layout"
        );
        return;
    };
    let Some(map) = ebpf.map_mut("FORK_LAYOUT") else {
        return;
    };
    let result = Array::<&mut MapData, u32>::try_from(map).and_then(|mut a| a.set(0, offset, 0));
    if let Err(err) = result {
        eprintln!("blackboxd: cannot configure the fork layout: {err}");
    }
}

/// Tell the wakeup programs where `pid` lives in the `sched_wakeup` record.
///
/// Same reasoning and failure posture as [`configure_fork_layout`]: a wrong
/// offset reads the wrong bytes as a pid, so take it from tracefs, and fall
/// back to the BPF default when it cannot be read.
fn configure_wakeup_layout(ebpf: &mut Ebpf) {
    let Some(offset) = tracefs::read_field_offset("sched", "sched_wakeup", "pid") else {
        eprintln!("blackboxd: cannot read sched_wakeup's format; assuming the classic layout");
        return;
    };
    let Some(map) = ebpf.map_mut("WAKEUP_LAYOUT") else {
        return;
    };
    let result = Array::<&mut MapData, u32>::try_from(map).and_then(|mut a| a.set(0, offset, 0));
    if let Err(err) = result {
        eprintln!("blackboxd: cannot configure the wakeup layout: {err}");
    }
}

/// Look up a tracepoint program, load it and attach it to its event.
fn attach_required(ebpf: &mut Ebpf, program: &str, category: &str, event: &str) -> Result<()> {
    let prog: &mut TracePoint = ebpf
        .program_mut(program)
        .ok_or_else(|| anyhow!("program '{program}' not found"))?
        .try_into()?;
    prog.load()?;
    prog.attach(category, event)?;
    Ok(())
}

/// Turn a load/attach failure into an operator-facing explanation.
///
/// aya's errors are precise but not actionable — "error loading /path:
/// Permission denied" does not tell anyone what to do next, and a daemon that
/// will run degraded owes them that, because the alternative is reading logs
/// to find out why `events_recorded` never climbs.
///
/// A missing capability or unreadable tracefs is named first: the kernel
/// reports those as a bare `EPERM`, and aya reports an unreadable tracefs as
/// "tracefs not found", so the error alone would point the wrong way.
pub fn describe_failure(err: &anyhow::Error, object: &Path) -> String {
    let mut causes = crate::privilege::bpf_blockers();
    if causes.is_empty() {
        causes.extend(crate::privilege::perf_refusal(err));
    }
    explain_failure(err, object, &causes)
}

fn explain_failure(err: &anyhow::Error, object: &Path, blockers: &[String]) -> String {
    let mut msg = format!(
        "cannot collect sched_switch events from {}: {err:#}",
        object.display()
    );
    if !blockers.is_empty() {
        return format!("{} ({msg})", blockers.join("; "));
    }

    // Walk the chain for the underlying io errors: the causes an operator can
    // actually fix are permissions, a missing file, and a missing tracefs.
    let kinds: Vec<std::io::ErrorKind> = err
        .chain()
        .filter_map(|e| e.downcast_ref::<std::io::Error>())
        .map(|e| e.kind())
        .collect();
    let text = format!("{err:#}").to_lowercase();

    if kinds.contains(&std::io::ErrorKind::PermissionDenied) || text.contains("not permitted") {
        msg.push_str(
            "; loading BPF needs root or CAP_BPF+CAP_PERFMON, \
             and attaching needs read access to tracefs (CAP_DAC_READ_SEARCH)",
        );
    } else if text.contains("tracefs") {
        msg.push_str("; tracefs is not mounted — mount -t tracefs tracefs /sys/kernel/tracing");
    } else if kinds.contains(&std::io::ErrorKind::NotFound) || text.contains("no such file") {
        msg.push_str(
            "; the object (or a kernel interface it needs) is missing — \
             rebuild with ./crates/bpf/build.sh release or point [bpf].object_path at it",
        );
    } else if text.contains("btf")
        || text.contains("reloc")
        || text.contains("verifier")
        || text.contains("parsing")
    {
        msg.push_str(
            "; the object may not match this kernel — rebuild it on this machine, \
             and check that /sys/kernel/btf/vmlinux exists (CONFIG_DEBUG_INFO_BTF)",
        );
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn runq_grows_with_the_cpus_that_can_strand_free_entries() {
        assert_eq!(runq_entries(0), RUNQ_BASE + RUNQ_PER_CPU);
        assert_eq!(runq_entries(4), RUNQ_BASE + 1024);
        assert_eq!(runq_entries(256), RUNQ_BASE + 65_536);
        assert_eq!(runq_entries(8192), runq_entries(1024));
        assert_eq!(runq_entries(usize::MAX), 294_912);
    }

    fn err_with_io(kind: std::io::ErrorKind) -> anyhow::Error {
        anyhow::Error::from(std::io::Error::from(kind))
    }

    #[test]
    fn permission_errors_get_the_capabilities_hint() {
        let msg = explain_failure(
            &err_with_io(std::io::ErrorKind::PermissionDenied),
            Path::new("./blackbox-bpf.o"),
            &[],
        );
        assert!(msg.contains("CAP_BPF"), "got: {msg}");
        assert!(
            msg.contains("./blackbox-bpf.o"),
            "must name the object: {msg}"
        );
    }

    #[test]
    fn eperm_from_a_syscall_error_is_recognised_too() {
        // bpf(2) failures surface as raw os errors ("Operation not
        // permitted") rather than a kind we can downcast through every layer.
        let err = anyhow::Error::msg("BPF syscall error: Operation not permitted (os error 1)");
        let msg = explain_failure(&err, Path::new("/x/blackbox-bpf.o"), &[]);
        assert!(msg.contains("CAP_BPF"), "got: {msg}");
    }

    #[test]
    fn missing_object_gets_the_rebuild_hint() {
        let msg = explain_failure(
            &err_with_io(std::io::ErrorKind::NotFound),
            &PathBuf::from("/nowhere/blackbox-bpf.o"),
            &[],
        );
        assert!(msg.contains("build.sh"), "got: {msg}");
    }

    #[test]
    fn missing_tracefs_gets_a_mount_command() {
        let err = anyhow::Error::msg("tracefs not found");
        let msg = explain_failure(&err, Path::new("./blackbox-bpf.o"), &[]);
        assert!(msg.contains("mount -t tracefs"), "got: {msg}");
    }

    #[test]
    fn unrecognised_failures_still_report_the_full_chain() {
        let err = anyhow::Error::msg("some novel kernel refusal");
        let msg = explain_failure(&err, Path::new("./blackbox-bpf.o"), &[]);
        assert!(msg.contains("some novel kernel refusal"), "got: {msg}");
        // No hint is better than a wrong one.
        assert!(!msg.contains("CAP_BPF"), "got: {msg}");
    }

    #[test]
    fn missing_privileges_come_first_and_replace_the_generic_hint() {
        // aya's message for an unreadable tracefs; the hint would say mount it.
        let err = anyhow::Error::msg("tracefs not found");
        let blockers = ["CAP_DAC_READ_SEARCH missing: tracefs is not readable".to_string()];
        let msg = explain_failure(&err, Path::new("./blackbox-bpf.o"), &blockers);
        assert!(msg.starts_with("CAP_DAC_READ_SEARCH missing"), "got: {msg}");
        assert!(
            msg.contains("tracefs not found"),
            "keeps the raw error: {msg}"
        );
        assert!(!msg.contains("mount -t tracefs"), "got: {msg}");
    }
}
