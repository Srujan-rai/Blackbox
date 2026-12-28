//! Configuration, loaded from TOML.
//!
//! `deny_unknown_fields` is deliberate. A silently ignored typo in a threshold
//! is much worse than a startup failure: someone debugging a missed capture
//! would have no reason to suspect the config was not read at all.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::history::{DEFAULT_MAX_EVENTS, DEFAULT_MAX_SECONDS};
use crate::hook::HookConfig;
use crate::latency::{LatencyConfig, MAX_P99_MS};
use crate::metrics::MetricsConfig;
use crate::psi::{AvgWindow, PressureTrigger, Resource};

/// Default configuration file location.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/blackbox/config.toml";

/// Environment variable naming the BPF object, consulted after an explicit
/// `[bpf].object_path` and before the built-in search list.
pub const BPF_OBJECT_ENV: &str = "BLACKBOX_BPF_OBJECT";

/// Where the BPF object is looked for when nothing names one explicitly.
///
/// The order is deliberate: a daemon started by systemd has no useful working
/// directory, so the packaged install location comes first; a developer
/// running from the repo root gets `./blackbox-bpf.o` last.
pub const DEFAULT_BPF_OBJECT_PATHS: &[&str] = &[
    "/usr/local/lib/blackbox/blackbox-bpf.o",
    "/usr/lib/blackbox/blackbox-bpf.o",
    "./blackbox-bpf.o",
];

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub history: HistoryConfig,
    pub pressure: PressureConfig,
    pub latency: LatencyConfig,
    pub dump: DumpConfig,
    pub bpf: BpfConfig,
    pub ipc: IpcConfig,
    pub journal: JournalConfig,
    pub hook: HookConfig,
    pub metrics: MetricsConfig,
}

/// Smallest and largest `[journal].segment_bytes`.
pub const MIN_JOURNAL_SEGMENT_BYTES: u64 = 64 * 1024;
pub const MAX_JOURNAL_SEGMENT_BYTES: u64 = 1 << 30;
/// Largest `[journal].max_bytes` (1 TiB): a guard against a unit typo.
pub const MAX_JOURNAL_BYTES: u64 = 1 << 40;

/// The optional on-disk rolling journal (`[journal]`): the history window,
/// appended to disk in small increments so it survives a daemon crash.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JournalConfig {
    /// Off by default: it writes every recorded event to disk.
    pub enabled: bool,
    /// Directory for segment files, created `0700`. Must be absolute, and
    /// must not be a symlink or writable by group or others.
    pub dir: PathBuf,
    /// Disk budget for all segments together. The oldest segment is deleted
    /// before a write would exceed it. At least two segments.
    pub max_bytes: u64,
    /// Size at which a segment is closed and the next one started.
    pub segment_bytes: u64,
    /// How often new records are copied out and appended (and fdatasynced).
    /// A crash loses at most this much of the newest history.
    pub flush_interval_ms: u64,
}

impl Default for JournalConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            dir: PathBuf::from("/var/lib/blackbox/journal"),
            max_bytes: 256 << 20,
            segment_bytes: 16 << 20,
            flush_interval_ms: 1000,
        }
    }
}

impl JournalConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |msg: String| Err(ConfigError::Invalid(msg));
        if !self.dir.is_absolute() {
            return invalid(format!(
                "journal.dir {} must be an absolute path",
                self.dir.display()
            ));
        }
        if !(MIN_JOURNAL_SEGMENT_BYTES..=MAX_JOURNAL_SEGMENT_BYTES).contains(&self.segment_bytes) {
            return invalid(format!(
                "journal.segment_bytes {} outside {MIN_JOURNAL_SEGMENT_BYTES}..={MAX_JOURNAL_SEGMENT_BYTES}",
                self.segment_bytes
            ));
        }
        if self.max_bytes < 2 * self.segment_bytes || self.max_bytes > MAX_JOURNAL_BYTES {
            return invalid(format!(
                "journal.max_bytes {} must be at least twice journal.segment_bytes ({}) and at \
                 most {MAX_JOURNAL_BYTES}",
                self.max_bytes, self.segment_bytes
            ));
        }
        if !(100..=60_000).contains(&self.flush_interval_ms) {
            return invalid(format!(
                "journal.flush_interval_ms {} outside 100..=60000",
                self.flush_interval_ms
            ));
        }
        Ok(())
    }
}

/// Where to find the compiled BPF object (`blackbox-bpf.o`) and how to scope
/// what it traces.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BpfConfig {
    /// Explicit path to the object. `None` means search: `BLACKBOX_BPF_OBJECT`
    /// and then [`DEFAULT_BPF_OBJECT_PATHS`]. A path that is set but missing
    /// fails startup (caught by [`Config::validate`]) rather than falling
    /// back — silently ignoring a typo would defeat the point of naming one.
    pub object_path: Option<PathBuf>,
    /// Trace only these pids: a `sched_switch` record is kept when the pid on
    /// either side of the switch is in the list; a lifecycle event is kept when
    /// its subject (`pid`, or `parent_pid`/`child_pid` for a fork) is.
    /// Empty (the default) traces everything machine-wide. The point is ingest
    /// reduction on high-switch hosts — the tracepoint still fires, but the
    /// ring buffer, decode and history only see the listed pids. Limited to
    /// [`MAX_FILTER_PIDS`] entries; more are rejected at startup.
    pub filter_pids: Vec<u32>,
    /// Process IDs. Includes every thread, even ones created after attachment.
    /// Select either individual threads or whole processes.
    pub filter_tgids: Vec<u32>,
    /// Record each task's cgroup v2 at every switch, so reports can say which
    /// service or container was busy or starved. Off by default: it reads
    /// four more kernel pointers per switch. Works machine-wide or with
    /// `filter_tgids`, not with `filter_pids`.
    pub cgroups: bool,
    /// Record only tasks in these cgroup v2 paths or their descendants, such
    /// as `/system.slice/nginx.service`. Paths are relative to the cgroup2
    /// mount and re-resolved while running, so a service restart that
    /// recreates its cgroup is followed. Implies `cgroups`.
    pub filter_cgroups: Vec<String>,
    /// Record each exec's arguments (up to 248 bytes) in the dump. Off by
    /// default: command lines can carry passwords or tokens, and dumps keep
    /// them. Works with every filter.
    pub cmdlines: bool,
    /// Record the kernel stack of every task that blocks, so reports can say
    /// where it slept (disk, lock, pipe, futex). Off by default: it costs a
    /// stack walk per blocking switch. Works machine-wide, with
    /// `filter_tgids` or with `filter_cgroups`, not with `filter_pids`.
    pub stacks: bool,
    /// Record the issue-to-completion latency of every block I/O request,
    /// per device. Off by default. Device-wide: the pid and cgroup filters
    /// do not apply, since requests complete in interrupt context.
    pub block_io: bool,
    /// Sample how much of each CPU went to device interrupt handlers and to
    /// each softirq vector. Off by default. CPU-wide, like `block_io`: the
    /// filters do not apply.
    pub irq: bool,
}

impl BpfConfig {
    /// True when switches carry cgroup IDs.
    pub fn records_cgroups(&self) -> bool {
        self.cgroups || !self.filter_cgroups.is_empty()
    }
}

/// A cgroup path below the root: `/a/b`, no empty, `.` or `..` component.
/// The root itself is rejected; selecting it would record everything.
fn valid_cgroup_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    !rest.is_empty()
        && !path.contains('\0')
        && rest
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

/// How many pids `[bpf].filter_pids` may list. Mirrors `FILTER_MAX` in the BPF
/// crate (each filter slot costs one array-map entry); keep the two in sync.
pub const MAX_FILTER_PIDS: usize = 32;

/// Who may use the control socket's mutating requests.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IpcConfig {
    /// When true (the default), `dump` and `stop` are only honoured when the
    /// caller's real uid — read via `SO_PEERCRED` — is the daemon's owner or
    /// root. `status` stays open to every local user. Set `false` to let any
    /// local user trigger dumps or stop the daemon (the pre-v0.2.3 behaviour,
    /// matching the `0666` control socket).
    pub restrict_mutations: bool,
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self {
            restrict_mutations: true,
        }
    }
}

impl BpfConfig {
    /// Resolve which BPF object to load.
    ///
    /// Order, first hit wins:
    /// 1. `[bpf].object_path` — explicit, so a missing file is an error rather
    ///    than a fallthrough.
    /// 2. `env_path` — normally `Some` only when `BLACKBOX_BPF_OBJECT` is set;
    ///    treated as explicit for the same reason.
    /// 3. `search` — the built-in locations. Finding nothing here is an
    ///    environment problem rather than a bad config file, so the caller
    ///    reports it (status, log) and runs degraded instead of exiting.
    pub fn resolve_object(&self, env_path: Option<&Path>) -> Result<PathBuf, ConfigError> {
        self.resolve_object_among(env_path, DEFAULT_BPF_OBJECT_PATHS)
    }

    /// [`Self::resolve_object`] against an explicit candidate list; split out
    /// so tests can exercise the search logic without depending on which
    /// files happen to exist on the build machine.
    fn resolve_object_among(
        &self,
        env_path: Option<&Path>,
        search: &[&str],
    ) -> Result<PathBuf, ConfigError> {
        if let Some(path) = &self.object_path {
            return if path.is_file() {
                Ok(path.clone())
            } else {
                Err(ConfigError::BpfObject(format!(
                    "bpf.object_path {} does not exist or is not a file",
                    path.display()
                )))
            };
        }
        if let Some(path) = env_path {
            return if path.is_file() {
                Ok(path.to_path_buf())
            } else {
                Err(ConfigError::BpfObject(format!(
                    "{BPF_OBJECT_ENV} points at {}, which does not exist or is not a file",
                    path.display()
                )))
            };
        }
        for candidate in search {
            let path = Path::new(candidate);
            if path.is_file() {
                return Ok(path.to_path_buf());
            }
        }
        Err(ConfigError::BpfObject(format!(
            "no blackbox-bpf.o found (tried {}); set [bpf].object_path or {BPF_OBJECT_ENV}",
            search.join(", ")
        )))
    }
}

/// How much scheduler history to keep in memory.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HistoryConfig {
    /// Hard cap on retained events. 18 MB at 72 bytes per switch.
    pub max_events: usize,
    /// Hard cap on the retained window's width.
    pub max_seconds: u64,
}

impl Default for HistoryConfig {
    fn default() -> Self {
        Self {
            max_events: DEFAULT_MAX_EVENTS,
            max_seconds: DEFAULT_MAX_SECONDS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PressureConfig {
    /// How often to read /proc/pressure. Must be short relative to the
    /// shortest window watched (avg10), or the consecutive-sample
    /// requirement stops meaning anything.
    pub poll_interval_ms: u64,
    #[serde(flatten)]
    pub triggers: PressureTriggers,
}

impl Default for PressureConfig {
    fn default() -> Self {
        Self {
            // Comfortably finer than the shortest window watched (avg10), so
            // the consecutive-sample counter tracks real samples rather than
            // undersampling the stall.
            poll_interval_ms: 250,
            triggers: PressureTriggers::default(),
        }
    }
}

/// Triggers are flattened into `[pressure]` so the TOML reads naturally:
///
/// ```toml
/// [pressure]
/// poll_interval_ms = 250
/// cpu    = { threshold_pct = 80.0, consecutive = 4 }
/// memory = { threshold_pct = 20.0 }
/// io     = { enabled = false }
/// oom    = { enabled = true }
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PressureTriggers {
    #[serde(deserialize_with = "deserialize_cpu")]
    pub cpu: TriggerTuning,
    pub memory: TriggerTuning,
    pub io: TriggerTuning,
    /// OOM is not a pressure level, so it has no threshold or window: it fires
    /// on the `oom_kill` counter in `/proc/vmstat` moving at all.
    pub oom: OomTuning,
}

// A partial CPU table must inherit the CPU threshold, even when it overrides
// only e.g. `consecutive`. TriggerTuning's generic default is for memory/I/O.
fn deserialize_cpu<'de, D: serde::Deserializer<'de>>(de: D) -> Result<TriggerTuning, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CpuTuning {
        threshold_pct: Option<f64>,
        #[serde(flatten)]
        rest: TriggerTuning,
    }
    let cpu = CpuTuning::deserialize(de)?;
    Ok(TriggerTuning {
        threshold_pct: cpu
            .threshold_pct
            .unwrap_or_else(|| TriggerTuning::with_defaults(Resource::Cpu).threshold_pct),
        ..cpu.rest
    })
}

impl PressureTriggers {
    /// Expand into the trigger list the monitor evaluates.
    pub fn expand(&self) -> Vec<PressureTrigger> {
        [Resource::Cpu, Resource::Memory, Resource::Io]
            .into_iter()
            .map(|resource| {
                let tuning = match resource {
                    Resource::Cpu => &self.cpu,
                    Resource::Memory => &self.memory,
                    Resource::Io => &self.io,
                };
                PressureTrigger {
                    resource,
                    enabled: tuning.enabled,
                    window: tuning.window,
                    threshold_pct: tuning.threshold_pct,
                    consecutive: tuning.consecutive,
                }
            })
            .collect()
    }
}

/// OOM kill trigger. Count-based, so the only knob is whether to watch it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OomTuning {
    pub enabled: bool,
}

impl Default for OomTuning {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// Per-resource tuning; anything omitted keeps the resource's default.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TriggerTuning {
    pub enabled: bool,
    pub window: AvgWindow,
    pub threshold_pct: f64,
    pub consecutive: u32,
}

impl Default for TriggerTuning {
    fn default() -> Self {
        // A resource-blind fallback, used only when a tuning block is absent and
        // no resource-specific default applies. The memory-like values match
        // PressureTrigger::default.
        let base = PressureTrigger::default();
        Self {
            enabled: base.enabled,
            window: base.window,
            threshold_pct: base.threshold_pct,
            consecutive: base.consecutive,
        }
    }
}

impl TriggerTuning {
    fn with_defaults(resource: Resource) -> Self {
        let base = PressureTrigger::default();
        Self {
            enabled: base.enabled,
            window: base.window,
            threshold_pct: base.threshold_pct,
            consecutive: base.consecutive,
        }
        .scaled_for(resource)
    }

    /// Resource-appropriate defaults, chosen so each fires on a stall a human
    /// would call one.
    fn scaled_for(self, resource: Resource) -> Self {
        match resource {
            // Memory and I/O stall far below this and recover quickly, so they
            // trip early. Sustained CPU saturation is normal on a busy box, so
            // wait for it to be extreme before calling it an incident.
            Resource::Cpu => TriggerTuning {
                threshold_pct: 80.0,
                ..self
            },
            Resource::Memory => TriggerTuning {
                threshold_pct: 20.0,
                ..self
            },
            Resource::Io => TriggerTuning {
                threshold_pct: 20.0,
                ..self
            },
        }
    }
}

impl Default for PressureTriggers {
    fn default() -> Self {
        Self {
            cpu: TriggerTuning::with_defaults(Resource::Cpu),
            memory: TriggerTuning::with_defaults(Resource::Memory),
            io: TriggerTuning::with_defaults(Resource::Io),
            oom: OomTuning::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DumpConfig {
    /// Where dumps are written.
    pub dir: PathBuf,
    /// How many dumps to keep. `None` means unlimited.
    pub keep_last: Option<u32>,
    /// Append a timestamp to the filename.
    pub timestamped_names: bool,
}

impl Default for DumpConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("/var/lib/blackbox/dumps"),
            keep_last: None,
            timestamped_names: true,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read config {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid TOML in {path}: {source}")]
    Parse {
        path: String,
        #[source]
        source: toml::de::Error,
    },
    #[error("invalid configuration: {0}")]
    Invalid(String),
    /// Locating the BPF object failed. Unlike the variants above this is
    /// usually the environment (nothing installed, no privileges path to it)
    /// rather than a malformed config file, so the daemon reports it and
    /// degrades instead of refusing to start.
    #[error("{0}")]
    BpfObject(String),
}

impl Config {
    /// Parse from a TOML string.
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    /// Load from disk.
    ///
    /// Only an absent default config is optional. Propagate other IO errors
    /// so a typo in --config never silently changes the recording scope.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e)
                if path == Path::new(DEFAULT_CONFIG_PATH)
                    && e.kind() == std::io::ErrorKind::NotFound =>
            {
                return Ok(Self::default())
            }
            Err(source) => {
                return Err(ConfigError::Io {
                    path: path.display().to_string(),
                    source,
                })
            }
        };
        Self::from_toml(&text).map_err(|source| ConfigError::Parse {
            path: path.display().to_string(),
            source,
        })
    }

    /// Reject values that would misbehave at runtime.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.dump.keep_last == Some(0) {
            return Err(ConfigError::Invalid(
                "dump.keep_last must be at least 1 or omitted for unlimited retention".into(),
            ));
        }
        if self.history.max_events == 0 {
            return Err(ConfigError::Invalid(
                "history.max_events must be at least 1".into(),
            ));
        }
        if self.history.max_seconds == 0 {
            return Err(ConfigError::Invalid(
                "history.max_seconds must be at least 1".into(),
            ));
        }
        if self.pressure.poll_interval_ms == 0 {
            return Err(ConfigError::Invalid(
                "pressure.poll_interval_ms must be at least 1".into(),
            ));
        }
        // A poll interval far longer than the shortest window watched makes the
        // consecutive-sample counter meaningless: a sustained stall could be
        // missed entirely between samples.
        if self.pressure.poll_interval_ms > 10_000 {
            return Err(ConfigError::Invalid(
                "pressure.poll_interval_ms above 10000 exceeds every avg window blackbox watches"
                    .into(),
            ));
        }
        for t in self.pressure.triggers.expand() {
            if t.consecutive == 0 {
                return Err(ConfigError::Invalid(format!(
                    "pressure.{}.consecutive must be at least 1",
                    t.resource.as_str()
                )));
            }
            if !(0.0..=100.0).contains(&t.threshold_pct) {
                return Err(ConfigError::Invalid(format!(
                    "trigger for {} has threshold_pct {} outside 0..=100",
                    t.resource.as_str(),
                    t.threshold_pct
                )));
            }
        }
        // Checked even when disabled, so flipping `enabled` later cannot
        // surface an old mistake.
        if !(1..=MAX_P99_MS).contains(&self.latency.p99_ms) {
            return Err(ConfigError::Invalid(format!(
                "latency.p99_ms {} outside 1..={MAX_P99_MS} (recorded waits saturate at 4.29s)",
                self.latency.p99_ms
            )));
        }
        if self.latency.consecutive == 0 || self.latency.min_samples == 0 {
            return Err(ConfigError::Invalid(
                "latency.consecutive and latency.min_samples must be at least 1".into(),
            ));
        }
        // An explicitly named BPF object that is missing is a config mistake
        // (typo, stale path), and a daemon quietly collecting nothing would be
        // the worst way to discover it — the same reasoning as
        // `deny_unknown_fields` above. When no path is named, "nothing
        // installed yet" is an environment condition instead, and resolution
        // reports it to status while the daemon keeps serving.
        if let Some(path) = &self.bpf.object_path {
            if !path.is_file() {
                return Err(ConfigError::Invalid(format!(
                    "bpf.object_path {} does not exist or is not a file",
                    path.display()
                )));
            }
        }
        if !self.bpf.filter_tgids.is_empty() && !self.bpf.filter_pids.is_empty() {
            return Err(ConfigError::Invalid(
                "choose either bpf.filter_pids or bpf.filter_tgids".into(),
            ));
        }
        if !self.bpf.filter_cgroups.is_empty() {
            if !self.bpf.filter_pids.is_empty() || !self.bpf.filter_tgids.is_empty() {
                return Err(ConfigError::Invalid(
                    "choose one of bpf.filter_pids, bpf.filter_tgids and bpf.filter_cgroups".into(),
                ));
            }
            if self.bpf.filter_cgroups.len() > MAX_FILTER_PIDS {
                return Err(ConfigError::Invalid(format!(
                    "bpf.filter_cgroups accepts up to {MAX_FILTER_PIDS} paths"
                )));
            }
            if let Some(bad) = self
                .bpf
                .filter_cgroups
                .iter()
                .find(|p| !valid_cgroup_path(p))
            {
                return Err(ConfigError::Invalid(format!(
                    "bpf.filter_cgroups entry {bad:?} must be an absolute path below the \
                     cgroup2 root, like \"/system.slice/nginx.service\", without . or .."
                )));
            }
        }
        // Cgroup recording uses the process hooks, which filter by process.
        if self.bpf.stacks && !self.bpf.filter_pids.is_empty() {
            return Err(ConfigError::Invalid(
                "bpf.stacks works machine-wide, with bpf.filter_tgids or with \
                 bpf.filter_cgroups, not with bpf.filter_pids"
                    .into(),
            ));
        }
        if self.bpf.cgroups && !self.bpf.filter_pids.is_empty() {
            return Err(ConfigError::Invalid(
                "bpf.cgroups works machine-wide or with bpf.filter_tgids, not with \
                 bpf.filter_pids"
                    .into(),
            ));
        }
        if self.bpf.filter_tgids.len() > MAX_FILTER_PIDS || self.bpf.filter_tgids.contains(&0) {
            return Err(ConfigError::Invalid(format!(
                "bpf.filter_tgids accepts up to {MAX_FILTER_PIDS} nonzero process IDs"
            )));
        }
        if self.bpf.filter_pids.len() > MAX_FILTER_PIDS {
            return Err(ConfigError::Invalid(format!(
                "bpf.filter_pids lists {} pids; the filter is limited to {MAX_FILTER_PIDS}",
                self.bpf.filter_pids.len()
            )));
        }
        // pid 0 is the idle task, on one side of a large share of all
        // switches: listing it would quietly turn the filter back into
        // machine-wide tracing, defeating the reason to set one.
        if self.bpf.filter_pids.contains(&0) {
            return Err(ConfigError::Invalid(
                "bpf.filter_pids contains 0 (the idle task), which would match nearly every \
                 context switch; list real pids only"
                    .into(),
            ));
        }
        // Checked even when disabled, like `[latency]`.
        self.journal.validate()?;
        // The program file itself is checked by the daemon, which knows its
        // own uid (`hook::check_program`).
        self.hook.validate().map_err(ConfigError::Invalid)?;
        self.metrics.validate().map_err(ConfigError::Invalid)?;
        Ok(())
    }

    /// Serialise back to TOML.
    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).expect("Config is always serialisable")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_trigger_is_off_by_default_and_configurable() {
        assert!(!Config::default().latency.enabled);
        let c = Config::from_toml("[latency]\nenabled = true\np99_ms = 20\n").unwrap();
        assert!(c.latency.enabled);
        assert_eq!(c.latency.p99_ms, 20);
        assert_eq!(c.latency.consecutive, LatencyConfig::default().consecutive);
        assert!(c.validate().is_ok());
        assert!(Config::from_toml("[latency]\np99 = 20\n").is_err());
    }

    #[test]
    fn latency_limits_that_could_never_work_are_rejected() {
        for bad in [
            "p99_ms = 0",
            "p99_ms = 4295",
            "consecutive = 0",
            "min_samples = 0",
        ] {
            let c = Config::from_toml(&format!("[latency]\n{bad}\n")).unwrap();
            assert!(c.validate().is_err(), "{bad} should be rejected");
        }
        let c = Config::from_toml("[latency]\np99_ms = 4294\n").unwrap();
        assert!(c.validate().is_ok());
    }

    #[test]
    fn journal_is_off_by_default_and_validated() {
        assert!(!Config::default().journal.enabled);
        let c = Config::from_toml(
            "[journal]\nenabled = true\ndir = \"/tmp/j\"\nmax_bytes = 1048576\n\
             segment_bytes = 65536\nflush_interval_ms = 250\n",
        )
        .unwrap();
        assert!(c.journal.enabled);
        assert!(c.validate().is_ok());
        assert!(Config::from_toml("[journal]\nbudget = 1\n").is_err());
        for bad in [
            "dir = \"relative\"",
            "segment_bytes = 1024",
            "max_bytes = 65536\nsegment_bytes = 65536",
            "max_bytes = 2199023255552",
            "flush_interval_ms = 10",
            "flush_interval_ms = 600000",
        ] {
            let c = Config::from_toml(&format!("[journal]\n{bad}\n")).unwrap();
            assert!(c.validate().is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn hook_is_off_by_default_and_validated() {
        assert!(!Config::default().hook.enabled());
        let c = Config::from_toml(
            "[hook]\ncommand = [\"/usr/local/bin/ship-dump\", \"--host\", \"x\"]\n\
             timeout_ms = 5000\n",
        )
        .unwrap();
        assert!(c.hook.enabled() && c.validate().is_ok());
        assert_eq!(c.hook.timeout_ms, 5000);
        assert!(Config::from_toml("[hook]\ncmd = [\"/bin/true\"]\n").is_err());
        // A shell string is not an argv.
        assert!(Config::from_toml("[hook]\ncommand = \"/bin/true\"\n").is_err());
        for bad in [
            "command = [\"true\"]",
            "timeout_ms = 0",
            "timeout_ms = 3600000",
        ] {
            let c = Config::from_toml(&format!("[hook]\n{bad}\n")).unwrap();
            assert!(c.validate().is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn the_annotated_example_config_loads_and_matches_the_journal_defaults() {
        let c = Config::from_toml(include_str!("../../../examples/config.toml")).unwrap();
        assert!(c.validate().is_ok());
        assert_eq!(c.journal, JournalConfig::default());
        assert_eq!(c.hook, HookConfig::default());
    }

    #[test]
    fn defaults_are_valid() {
        assert!(Config::default().validate().is_ok());
    }

    #[test]
    fn empty_file_yields_defaults() {
        assert_eq!(Config::from_toml("").unwrap(), Config::default());
    }

    #[test]
    fn round_trips_through_toml() {
        let c = Config::default();
        assert_eq!(Config::from_toml(&c.to_toml()).unwrap(), c);
    }

    #[test]
    fn ipc_section_defaults_to_restricting_mutations() {
        // Status stays open; dump/stop are the daemon owner's or root's by
        // default, and an operator can widen them explicitly.
        assert!(Config::default().ipc.restrict_mutations);
        let relaxed = Config::from_toml("[ipc]\nrestrict_mutations = false\n").unwrap();
        assert!(!relaxed.ipc.restrict_mutations);
        // The widened config still round-trips with all other defaults intact.
        assert_eq!(Config::from_toml(&relaxed.to_toml()).unwrap(), relaxed);
    }

    #[test]
    fn partial_config_keeps_other_defaults() {
        let c = Config::from_toml(
            r#"
            [history]
            max_seconds = 60
            "#,
        )
        .unwrap();
        assert_eq!(c.history.max_seconds, 60);
        assert_eq!(
            c.history.max_events,
            HistoryConfig::default().max_events,
            "untouched keys keep their default"
        );
    }

    #[test]
    fn partial_trigger_overrides_only_what_it_names() {
        let c = Config::from_toml(
            r#"
            [pressure]
            memory = { threshold_pct = 5.0 }
            "#,
        )
        .unwrap();
        let mem = c
            .pressure
            .triggers
            .expand()
            .into_iter()
            .find(|t| t.resource == Resource::Memory)
            .unwrap();
        assert_eq!(mem.threshold_pct, 5.0);
        assert_eq!(mem.window, AvgWindow::Avg10, "default kept");
        assert_eq!(mem.consecutive, 4, "default kept");
    }

    #[test]
    fn partial_cpu_tuning_keeps_its_own_threshold() {
        let c = Config::from_toml("[pressure]\ncpu = { consecutive = 2 }").unwrap();
        assert_eq!(c.pressure.triggers.cpu.threshold_pct, 80.0);
        assert_eq!(c.pressure.triggers.cpu.consecutive, 2);
        let c = Config::from_toml("[pressure]\ncpu = { threshold_pct = 20.0 }").unwrap();
        assert_eq!(c.pressure.triggers.cpu.threshold_pct, 20.0);
        assert!(Config::from_toml("[pressure]\ncpu = { threshhold_pct = 10 }").is_err());
    }

    #[test]
    fn reject_settings_that_silently_discard_incidents() {
        for text in [
            "[dump]\nkeep_last = 0",
            "[pressure]\ncpu = { consecutive = 0 }",
        ] {
            assert!(Config::from_toml(text).unwrap().validate().is_err());
        }
    }

    #[test]
    fn triggers_can_be_disabled_individually() {
        let c = Config::from_toml(
            r#"
            [pressure]
            io = { enabled = false }
            "#,
        )
        .unwrap();
        let triggers = c.pressure.triggers.expand();
        let io = triggers
            .iter()
            .find(|t| t.resource == Resource::Io)
            .unwrap();
        let cpu = triggers
            .iter()
            .find(|t| t.resource == Resource::Cpu)
            .unwrap();
        assert!(!io.enabled);
        assert!(cpu.enabled);
    }

    #[test]
    fn every_resource_is_covered_exactly_once() {
        let triggers = Config::default().pressure.triggers.expand();
        assert_eq!(triggers.len(), 3);
        for r in Resource::ALL {
            assert_eq!(triggers.iter().filter(|t| t.resource == r).count(), 1);
        }
    }

    #[test]
    fn oom_defaults_to_enabled() {
        assert!(Config::default().pressure.triggers.oom.enabled);
    }

    #[test]
    fn oom_can_be_disabled_independently_of_pressure() {
        let c = Config::from_toml("[pressure]\noom = { enabled = false }\n").unwrap();
        assert!(!c.pressure.triggers.oom.enabled);
        // The pressure triggers are untouched by the OOM knob.
        assert_eq!(c.pressure.triggers.expand().len(), 3);
        assert!(c.pressure.triggers.cpu.enabled);
    }

    #[test]
    fn oom_is_not_a_pressure_resource() {
        // OOM is count-based, so it must not appear in the pressure trigger
        // list (which carries thresholds and windows it has no use for).
        let triggers = Config::default().pressure.triggers.expand();
        assert!(triggers
            .iter()
            .all(|t| t.resource != Resource::Cpu || t.enabled));
        assert_eq!(triggers.len(), 3);
    }

    #[test]
    fn unknown_oom_key_is_rejected() {
        let err = Config::from_toml("[pressure]\noom = { threshhold = 1.0 }\n").unwrap_err();
        assert!(err.to_string().contains("threshhold"));
    }

    #[test]
    fn default_thresholds_are_distinct_per_resource() {
        // A shared default would mean one threshold makes sense for both a
        // memory stall and CPU saturation, which it does not.
        let t = Config::default().pressure.triggers.expand();
        let cpu = t.iter().find(|x| x.resource == Resource::Cpu).unwrap();
        let mem = t.iter().find(|x| x.resource == Resource::Memory).unwrap();
        assert!(cpu.threshold_pct > mem.threshold_pct);
    }

    #[test]
    fn unknown_key_is_rejected_rather_than_ignored() {
        let err = Config::from_toml("[history]\nmax_secondz = 60\n").unwrap_err();
        assert!(err.to_string().contains("max_secondz"));
    }

    #[test]
    fn unknown_trigger_is_rejected() {
        assert!(Config::from_toml("[pressure]\nswap = { threshold_pct = 1.0 }\n").is_err());
    }

    #[test]
    fn zero_history_caps_are_rejected() {
        let c = Config::from_toml("[history]\nmax_events = 0\n").unwrap();
        assert!(c.validate().is_err());
    }

    #[test]
    fn out_of_range_threshold_is_rejected() {
        let c = Config::from_toml("[pressure]\nmemory = { threshold_pct = 150.0 }\n").unwrap();
        assert!(c.validate().is_err());
        let neg = Config::from_toml("[pressure]\nmemory = { threshold_pct = -1.0 }\n").unwrap();
        assert!(neg.validate().is_err());
    }

    #[test]
    fn absurd_poll_interval_is_rejected() {
        let c = Config::from_toml("[pressure]\npoll_interval_ms = 60000\n").unwrap();
        assert!(c.validate().is_err());
    }

    #[test]
    fn zero_poll_interval_is_rejected() {
        let c = Config::from_toml("[pressure]\npoll_interval_ms = 0\n").unwrap();
        assert!(c.validate().is_err());
    }

    #[test]
    fn missing_file_reports_the_path() {
        let err = Config::load(Path::new("/nonexistent/blackbox.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::Io { .. }));
        assert!(err.to_string().contains("blackbox.toml"));
    }

    /// A scratch file that certainly exists, for BPF object-path tests.
    fn scratch_object(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "bb-bpf-object-{tag}-{}-{:?}.o",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, "").unwrap();
        path
    }

    #[test]
    fn bpf_section_parses() {
        let c = Config::from_toml("[bpf]\nobject_path = \"/opt/bb/blackbox-bpf.o\"\n").unwrap();
        assert_eq!(
            c.bpf.object_path,
            Some(PathBuf::from("/opt/bb/blackbox-bpf.o"))
        );
    }

    #[test]
    fn config_without_a_bpf_section_keeps_the_default() {
        // Existing configs predate the section, so absence must mean "search"
        // and never a parse error.
        let c = Config::from_toml("[history]\nmax_seconds = 60\n").unwrap();
        assert_eq!(c.bpf, BpfConfig::default());
        assert_eq!(c.bpf.object_path, None);
    }

    #[test]
    fn unknown_bpf_key_is_rejected() {
        let err = Config::from_toml("[bpf]\nobject_pathz = \"/x\"\n").unwrap_err();
        assert!(err.to_string().contains("object_pathz"));
    }

    #[test]
    fn cgroups_are_off_by_default_and_exclude_thread_filters() {
        assert!(!Config::default().bpf.cgroups);
        assert!(!Config::default().bpf.stacks, "stacks are opt-in");
        assert!(!Config::default().bpf.block_io, "block I/O is opt-in");
        assert!(!Config::default().bpf.irq, "interrupt time is opt-in");
        assert!(Config::from_toml("[bpf]\nirq = true")
            .unwrap()
            .validate()
            .is_ok());
        let c = Config::from_toml("[bpf]\nblock_io = true\nfilter_pids = [4]").unwrap();
        assert!(c.validate().is_ok() && c.bpf.block_io);
        assert!(Config::from_toml("[bpf]\nstacks = true")
            .unwrap()
            .validate()
            .is_ok());
        let c = Config::from_toml("[bpf]\nstacks = true\nfilter_tgids = [4]").unwrap();
        assert!(c.validate().is_ok());
        let c = Config::from_toml("[bpf]\nstacks = true\nfilter_pids = [4]").unwrap();
        assert!(c.validate().is_err());
        assert!(!Config::default().bpf.cmdlines, "command lines are opt-in");
        let c = Config::from_toml("[bpf]\ncmdlines = true\nfilter_pids = [3]").unwrap();
        assert!(c.validate().is_ok() && c.bpf.cmdlines);
        for (toml, ok) in [
            ("cgroups = true", true),
            ("cgroups = true\nfilter_tgids = [19]", true),
            ("cgroups = true\nfilter_pids = [19]", false),
        ] {
            let cfg = Config::from_toml(&format!("[bpf]\n{toml}")).unwrap();
            assert_eq!(cfg.validate().is_ok(), ok, "{toml}");
            assert!(Config::from_toml(&cfg.to_toml()).unwrap().bpf.cgroups);
        }
    }

    #[test]
    fn cgroup_filter_takes_clean_paths_and_excludes_other_filters() {
        let c = Config::from_toml("[bpf]\nfilter_cgroups = [\"/system.slice/a.service\"]").unwrap();
        c.validate().unwrap();
        assert!(c.bpf.records_cgroups() && !c.bpf.cgroups);
        for bad in ["/", "rel", "/a/../b", "/a//b", "/./a", ""] {
            let mut cfg = Config::default();
            cfg.bpf.filter_cgroups = vec![bad.into()];
            assert!(cfg.validate().is_err(), "{bad:?}");
        }
        let mut cfg = c.clone();
        cfg.bpf.filter_cgroups.push("/x/".into());
        cfg.validate().unwrap();
        cfg.bpf.filter_tgids = vec![9];
        assert!(cfg.validate().is_err());
        let mut cfg = c;
        cfg.bpf.filter_cgroups = vec!["/a".into(); MAX_FILTER_PIDS + 1];
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn process_filter_is_explicit_and_exclusive() {
        let c = Config::from_toml("[bpf]\nfilter_tgids = [19, 28]").unwrap();
        assert!(c.validate().is_ok());
        assert_eq!(
            Config::from_toml(&c.to_toml()).unwrap().bpf.filter_tgids,
            [19, 28]
        );
        for entries in ["filter_tgids=[0]", "filter_pids=[19]\nfilter_tgids=[28]"] {
            let cfg = Config::from_toml(&format!("[bpf]\n{entries}")).unwrap();
            assert!(cfg.validate().is_err());
        }
        let mut cfg = Config::default();
        cfg.bpf.filter_tgids = vec![1; MAX_FILTER_PIDS + 1];
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn filter_pids_parse_and_round_trip() {
        let c = Config::from_toml("[bpf]\nfilter_pids = [100, 200, 300]\n").unwrap();
        assert_eq!(c.bpf.filter_pids, vec![100, 200, 300]);
        let back = Config::from_toml(&c.to_toml()).unwrap();
        assert_eq!(back, c);
    }

    #[test]
    fn filter_pids_absent_means_trace_everything() {
        let c = Config::from_toml("[history]\nmax_seconds = 60\n").unwrap();
        assert!(c.bpf.filter_pids.is_empty(), "default must be no filter");
        assert_eq!(c.bpf, BpfConfig::default());
    }

    #[test]
    fn filter_pids_at_the_limit_is_accepted_and_above_it_is_rejected() {
        let ok = Config {
            bpf: BpfConfig {
                filter_pids: (1..=MAX_FILTER_PIDS as u32).collect(),
                ..BpfConfig::default()
            },
            ..Config::default()
        };
        assert!(ok.validate().is_ok());
        let too_many = Config {
            bpf: BpfConfig {
                filter_pids: (1..=MAX_FILTER_PIDS as u32 + 1).collect(),
                ..BpfConfig::default()
            },
            ..Config::default()
        };
        let err = too_many.validate().unwrap_err();
        assert!(
            err.to_string().contains(&format!("{MAX_FILTER_PIDS}")),
            "got: {err}"
        );
    }

    #[test]
    fn explicit_object_path_that_exists_is_used_verbatim() {
        let path = scratch_object("explicit");
        let c = Config {
            bpf: BpfConfig {
                object_path: Some(path.clone()),
                ..BpfConfig::default()
            },
            ..Config::default()
        };
        assert!(c.validate().is_ok());
        // The search list is irrelevant once a path is named.
        assert_eq!(c.bpf.resolve_object(None).unwrap(), path);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn explicit_object_path_that_is_missing_is_fatal_to_the_config() {
        let c = Config {
            bpf: BpfConfig {
                object_path: Some(PathBuf::from("/nonexistent/blackbox-bpf.o")),
                ..BpfConfig::default()
            },
            ..Config::default()
        };
        let err = c.validate().unwrap_err();
        assert!(err.to_string().contains("blackbox-bpf.o"));
        // Resolution reports the same condition under the non-fatal variant,
        // for callers that have not run validate.
        let err = c.bpf.resolve_object(None).unwrap_err();
        assert!(matches!(err, ConfigError::BpfObject(_)));
        assert!(err.to_string().contains("blackbox-bpf.o"));
    }

    #[test]
    fn env_object_is_preferred_over_the_search_list() {
        let env = scratch_object("env");
        let hit = scratch_object("hit");
        let c = Config::default();
        let found = c
            .bpf
            .resolve_object_among(Some(&env), &[hit.to_str().unwrap()])
            .unwrap();
        assert_eq!(found, env, "explicit env must win over search");
        let found = c
            .bpf
            .resolve_object_among(None, &[hit.to_str().unwrap()])
            .unwrap();
        assert_eq!(found, hit, "search applies only without an explicit path");
        let _ = std::fs::remove_file(&env);
        let _ = std::fs::remove_file(&hit);
    }

    #[test]
    fn env_object_that_is_missing_names_the_variable() {
        let err = Config::default()
            .bpf
            .resolve_object_among(Some(Path::new("/nonexistent/bb.o")), &[])
            .unwrap_err();
        assert!(err.to_string().contains(BPF_OBJECT_ENV));
    }

    #[test]
    fn search_list_is_tried_in_order() {
        let first = scratch_object("first");
        let second = scratch_object("second");
        let missing = "/nonexistent/blackbox-bpf.o";
        let c = Config::default();
        let found = c
            .bpf
            .resolve_object_among(
                None,
                &[missing, first.to_str().unwrap(), second.to_str().unwrap()],
            )
            .unwrap();
        assert_eq!(found, first, "first existing candidate must win");
        let found = c
            .bpf
            .resolve_object_among(None, &[second.to_str().unwrap(), first.to_str().unwrap()])
            .unwrap();
        assert_eq!(found, second, "order is honoured, not preference");
        let _ = std::fs::remove_file(&first);
        let _ = std::fs::remove_file(&second);
    }

    #[test]
    fn search_miss_lists_every_candidate_and_the_escape_hatches() {
        let err = Config::default()
            .bpf
            .resolve_object_among(None, &["/nope/a.o", "/nope/b.o"])
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("/nope/a.o") && msg.contains("/nope/b.o"));
        assert!(msg.contains(BPF_OBJECT_ENV));
        assert!(msg.contains("[bpf].object_path"));
    }

    #[test]
    fn filter_pids_rejects_the_idle_task() {
        let cfg = Config::from_toml("[bpf]\nfilter_pids = [0, 42]\n").unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("idle task"), "got: {err}");
    }

    #[test]
    fn metrics_are_off_by_default_and_validated() {
        assert!(!Config::default().metrics.enabled());
        let c = Config::from_toml(
            "[metrics]\ntextfile = \"/var/lib/node_exporter/textfile_collector/blackbox.prom\"\n",
        )
        .unwrap();
        assert!(c.metrics.enabled());
        assert_eq!(c.metrics.interval_ms, 15_000);
        assert!(c.validate().is_ok());
        assert!(Config::from_toml("[metrics]\npath = \"/x.prom\"\n").is_err());
        let c = Config::from_toml("[metrics]\ninterval_ms = 10\n").unwrap();
        assert!(c
            .validate()
            .unwrap_err()
            .to_string()
            .contains("interval_ms"));
        let c = Config::from_toml("[metrics]\ntextfile = \"/x/blackbox.txt\"\n").unwrap();
        assert!(c.validate().unwrap_err().to_string().contains(".prom"));
    }
}
