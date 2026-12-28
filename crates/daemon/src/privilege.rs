//! What the daemon can find out about its own privileges.
//!
//! The daemon runs as root or, under `contrib/blackboxd.service`, as a
//! service user with `CAP_BPF`, `CAP_PERFMON`, `CAP_DAC_READ_SEARCH` and
//! `CAP_SYSLOG`. This reads the facts (`/proc` and two probes); turning them
//! into explanations is `blackbox_core::caps`, which is pure and tested.

use std::fs;
use std::io::{BufRead, BufReader};

use blackbox_core::caps::{self, CapSet, Probe, Tracefs};
use blackbox_core::tracefs::TRACEFS_ROOTS;

/// Probe capabilities, tracefs access and (with `stacks`) whether
/// `/proc/kallsyms` shows addresses. `None` when `/proc` does not say what
/// the capabilities are, so nothing is claimed missing on a guess.
pub fn probe(stacks: bool) -> Option<Probe> {
    let status = fs::read_to_string("/proc/thread-self/status")
        .or_else(|_| fs::read_to_string("/proc/self/status"))
        .ok()?;
    let caps = caps::effective(&status)?;
    let last_cap = fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse().ok());
    let kallsyms_hidden = if stacks { kallsyms_hidden() } else { None };
    Some(Probe {
        caps,
        last_cap,
        tracefs: tracefs_access(),
        kallsyms_hidden,
    })
}

/// The same test aya makes before resolving a tracepoint id (a known mount
/// point that lists at least one entry), but telling "denied" apart from
/// "not there": aya reports both as "tracefs not found".
fn tracefs_access() -> Tracefs {
    let mut denied = false;
    for root in TRACEFS_ROOTS {
        match fs::read_dir(root) {
            Ok(mut entries) => {
                if entries.next().is_some() {
                    return Tracefs::Readable;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => denied = true,
            Err(_) => {}
        }
    }
    if denied {
        Tracefs::Denied
    } else {
        Tracefs::Missing
    }
}

/// The kernel decides per opener whether `/proc/kallsyms` shows addresses,
/// so the first text symbol, read by this process, is the answer.
fn kallsyms_hidden() -> Option<bool> {
    let file = fs::File::open("/proc/kallsyms").ok()?;
    BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .find_map(|line| caps::kallsyms_line_hidden(&line))
}

/// Explanation for a tracepoint `perf_event_open` refused, or `None` when
/// `err` is not that. aya reports it as "`perf_event_open_trace_point`
/// failed: Permission denied (os error 13)".
pub fn perf_refusal(err: &anyhow::Error) -> Option<String> {
    let text = format!("{err:#}");
    if !text.contains("perf_event_open")
        || !(text.contains("os error 13") || text.contains("os error 1)"))
    {
        return None;
    }
    let caps = fs::read_to_string("/proc/thread-self/status")
        .ok()
        .and_then(|s| caps::effective(&s))
        .unwrap_or_default();
    let paranoid = fs::read_to_string("/proc/sys/kernel/perf_event_paranoid")
        .ok()
        .and_then(|s| s.trim().parse().ok());
    Some(caps::perf_refusal(caps, paranoid))
}

/// Reasons BPF collection cannot work with the current privileges, for a
/// load failure's explanation. Empty when nothing is known to be missing.
pub fn bpf_blockers() -> Vec<String> {
    probe(false)
        .map(|p| caps::bpf_blockers(&p))
        .unwrap_or_default()
}

/// Log who the daemon runs as and what it may do, and return the
/// non-fatal warnings for `blackbox status`.
pub fn log_startup(stacks: bool) -> Vec<String> {
    let Some(probe) = probe(stacks) else {
        eprintln!("blackboxd: cannot read capabilities from /proc/self/status");
        return Vec::new();
    };
    let uid = nix::unistd::geteuid().as_raw();
    let held = describe_set(probe.caps);
    eprintln!("blackboxd: running as uid {uid} with {held}");
    let warnings = caps::warnings(&probe, stacks);
    for warning in &warnings {
        eprintln!("blackboxd: {warning}");
    }
    warnings
}

fn describe_set(caps: CapSet) -> String {
    let names = caps.names();
    if names.is_empty() {
        "none of CAP_BPF, CAP_PERFMON, CAP_DAC_READ_SEARCH, CAP_SYSLOG".to_string()
    } else {
        names.join(", ")
    }
}
