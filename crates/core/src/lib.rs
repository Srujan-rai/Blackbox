//! Pure, privilege-free core of blackbox.
//!
//! Everything in this crate is ordinary userspace Rust with no BPF dependency,
//! which is deliberate: the analysis logic is where the real complexity lives,
//! and keeping it here means it can be unit tested on any machine, including
//! ones that cannot load BPF at all.
//!
//! The only thing that does *not* live here is the BPF object itself
//! (`crates/bpf`), which is compiled for `bpfel-unknown-none` and linked into
//! the daemon.

pub mod blockio;
pub mod caps;
pub mod config;
pub mod diff;
pub mod dump;
pub mod event;
pub mod history;
pub mod hook;
pub mod hostinfo;
pub mod ipc;
pub mod irq;
pub mod journal;
pub mod latency;
pub mod lifecycle;
pub mod metrics;
pub mod oncpu;
pub mod oom;
pub mod perfetto;
pub mod psi;
pub mod report;
pub mod stacks;
pub mod tracefs;

pub use config::Config;
pub use dump::{Dump, DumpEvent, OverheadInfo, TriggerInfo, WindowInfo, SCHEMA_VERSION};
pub use event::{
    is_runnable_state, KernelFrames, SchedSwitch, IDLE_PID, RUNQ_SATURATED, RUNQ_UNKNOWN,
    TASK_REPORT_MAX, TASK_RUNNING,
};
pub use history::HistoryRing;
pub use hostinfo::{collect, uptime_ns};
pub use ipc::{
    default_socket_path, DumpResult, Request, Response, StatusInfo, DEFAULT_SOCKET_PATHS,
};
pub use latency::{LatencyConfig, LatencyFired, LatencyMonitor};
pub use lifecycle::{LifecycleEvent, LifecycleKind, LifecycleRecord, LifecycleRing};
pub use oncpu::{gaps, reconstruct, OnCpuSlice, TaskGap};
pub use oom::{OomFired, OomMonitor};
pub use perfetto::to_chrome_json;
pub use psi::{
    PressureMonitor, PressureTrigger, PsiSample, PsiSnapshot, PsiStat, Resource, TriggerFired,
};
pub use report::render_report;
