//! Metrics for node_exporter's textfile collector (`[metrics]`).
//!
//! The daemon copies a [`Snapshot`] of its counters out of the runtime under
//! the lock, then formats it here and writes the file with no lock held.
//! Everything in this module is pure: formatting, the run-queue percentiles
//! and config validation, so the exact output is unit tested.
//!
//! Cardinality is deliberately small and fixed: labels name a stream, a
//! trigger reason, a quantile or a softirq vector, never a pid, a comm or a
//! cgroup. Every `_total` is a counter that only grows over the daemon's
//! life; the window statistics are gauges.

use std::collections::BTreeMap;
use std::fmt::{Display, Write as _};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::ipc::JournalStatus;
use crate::irq::{IrqSample, SOFTIRQ_NAMES};

/// Shortest and longest `[metrics].interval_ms`.
pub const MIN_INTERVAL_MS: u64 = 1_000;
pub const MAX_INTERVAL_MS: u64 = 300_000;

/// Trigger reasons always present in `blackbox_triggers_total`, so a rate
/// over them works before the first incident instead of seeing no series.
pub const KNOWN_REASONS: [&str; 6] = [
    "manual",
    crate::oom::REASON,
    "psi_cpu",
    "psi_io",
    "psi_memory",
    crate::latency::REASON,
];

/// `[metrics]`: off unless `textfile` is set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsConfig {
    /// Where to write the metrics, normally inside node_exporter's
    /// `--collector.textfile.directory`. Must be absolute and end in
    /// `.prom`, the only files that collector reads.
    pub textfile: Option<PathBuf>,
    /// How often the file is rewritten.
    pub interval_ms: u64,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            textfile: None,
            interval_ms: 15_000,
        }
    }
}

impl MetricsConfig {
    pub fn enabled(&self) -> bool {
        self.textfile.is_some()
    }

    /// Checked even when `textfile` is unset, like `[latency]`.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_INTERVAL_MS..=MAX_INTERVAL_MS).contains(&self.interval_ms) {
            return Err(format!(
                "metrics.interval_ms {} outside {MIN_INTERVAL_MS}..={MAX_INTERVAL_MS}",
                self.interval_ms
            ));
        }
        let Some(path) = &self.textfile else {
            return Ok(());
        };
        if !path.is_absolute() {
            return Err(format!(
                "metrics.textfile {} must be an absolute path",
                path.display()
            ));
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if !name.ends_with(".prom") || name.len() <= ".prom".len() || name.starts_with('.') {
            return Err(format!(
                "metrics.textfile {} must name a file ending in .prom (node_exporter reads \
                 only those) whose name does not start with a dot",
                path.display()
            ));
        }
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(format!(
                "metrics.textfile {} must not contain ..",
                path.display()
            ));
        }
        Ok(())
    }
}

/// One record stream's lifetime counters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StreamCounters {
    /// `sched`, `lifecycle` or `block_io`.
    pub stream: &'static str,
    pub recorded: u64,
    pub evicted: u64,
    pub kernel_drops: u64,
}

/// Interrupt time summed over every CPU and sample since the daemon started.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IrqTotals {
    pub hardirq_ns: u64,
    pub softirq_ns: [u64; SOFTIRQ_NAMES.len()],
}

impl IrqTotals {
    pub fn add(&mut self, sample: &IrqSample) {
        for cpu in &sample.cpus {
            self.hardirq_ns = self.hardirq_ns.saturating_add(cpu.hardirq_ns);
            for (total, ns) in self.softirq_ns.iter_mut().zip(cpu.softirq_ns) {
                *total = total.saturating_add(ns);
            }
        }
    }
}

/// Run-queue waits in the current history window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunqWindow {
    pub waits: u64,
    /// p50, p90, p99 and max in ns; `None` with no waits in the window.
    pub quantiles: Option<[u64; 4]>,
}

impl RunqWindow {
    /// Nearest-rank percentiles, the same method as the text report.
    pub fn from_waits(mut waits: Vec<u64>) -> Self {
        if waits.is_empty() {
            return Self::default();
        }
        waits.sort_unstable();
        let p = |pct| crate::report::percentile(&waits, pct);
        Self {
            waits: waits.len() as u64,
            quantiles: Some([p(50.0), p(90.0), p(99.0), waits[waits.len() - 1]]),
        }
    }
}

/// Everything the file reports, copied out of the runtime.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub version: String,
    pub start_time_unix_s: u64,
    pub bpf_attached: bool,
    /// `Some` only when the BPF object measures run-queue waits.
    pub runq: Option<RunqWindow>,
    pub streams: Vec<StreamCounters>,
    /// Dump attempts by trigger reason.
    pub triggers: BTreeMap<String, u64>,
    pub dumps_written: u64,
    pub dumps_failed: u64,
    /// `Some` with `[bpf].stacks`.
    pub stacks_dropped: Option<u64>,
    /// `Some` with `[journal]` enabled.
    pub journal: Option<JournalStatus>,
    /// `Some` with `[bpf].irq` attached.
    pub irq: Option<IrqTotals>,
}

/// Escape a label value: backslash, double quote and newline.
pub fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// Escape HELP text: backslash and newline.
fn escape_help(text: &str) -> String {
    text.replace('\\', "\\\\").replace('\n', "\\n")
}

fn seconds(ns: u64) -> f64 {
    ns as f64 / 1e9
}

struct Out(String);

impl Out {
    fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {}", escape_help(help));
        let _ = writeln!(self.0, "# TYPE {name} {kind}");
    }

    fn sample(&mut self, name: &str, labels: &[(&str, &str)], value: impl Display) {
        self.0.push_str(name);
        if !labels.is_empty() {
            self.0.push('{');
            for (i, (key, val)) in labels.iter().enumerate() {
                if i > 0 {
                    self.0.push(',');
                }
                let _ = write!(self.0, "{key}=\"{}\"", escape_label(val));
            }
            self.0.push('}');
        }
        let _ = writeln!(self.0, " {value}");
    }

    fn single(&mut self, name: &str, kind: &str, help: &str, value: impl Display) {
        self.family(name, kind, help);
        self.sample(name, &[], value);
    }

    fn per_stream(
        &mut self,
        name: &str,
        help: &str,
        streams: &[StreamCounters],
        f: impl Fn(&StreamCounters) -> u64,
    ) {
        self.family(name, "counter", help);
        for s in streams {
            self.sample(name, &[("stream", s.stream)], f(s));
        }
    }
}

/// Prometheus text exposition format, version 0.0.4.
pub fn render(s: &Snapshot) -> String {
    let mut out = Out(String::with_capacity(4096));
    out.family(
        "blackbox_build_info",
        "gauge",
        "Version of the running blackboxd.",
    );
    out.sample("blackbox_build_info", &[("version", &s.version)], 1);
    out.single(
        "blackbox_start_time_seconds",
        "gauge",
        "Unix time the daemon started; counters restart from 0 when it changes.",
        s.start_time_unix_s,
    );
    out.single(
        "blackbox_bpf_attached",
        "gauge",
        "1 while the BPF programs are attached and events are flowing.",
        u8::from(s.bpf_attached),
    );
    out.single(
        "blackbox_runq_measured",
        "gauge",
        "1 when the BPF object measures run-queue latency.",
        u8::from(s.runq.is_some()),
    );

    out.per_stream(
        "blackbox_events_recorded_total",
        "Records added to the in-memory history, per stream.",
        &s.streams,
        |c| c.recorded,
    );
    out.per_stream(
        "blackbox_events_evicted_total",
        "Records that left the history window because a max_events or max_seconds cap \
         was reached, per stream.",
        &s.streams,
        |c| c.evicted,
    );
    out.per_stream(
        "blackbox_kernel_drops_total",
        "Records the kernel ring buffer could not queue, per stream.",
        &s.streams,
        |c| c.kernel_drops,
    );

    out.family(
        "blackbox_triggers_total",
        "counter",
        "Dumps attempted, by trigger reason.",
    );
    for (reason, n) in &s.triggers {
        out.sample("blackbox_triggers_total", &[("reason", reason)], n);
    }
    out.single(
        "blackbox_dumps_written_total",
        "counter",
        "Dumps written successfully.",
        s.dumps_written,
    );
    out.single(
        "blackbox_dump_failures_total",
        "counter",
        "Dumps that could not be written.",
        s.dumps_failed,
    );

    if let Some(runq) = &s.runq {
        out.single(
            "blackbox_runq_waits",
            "gauge",
            "Run-queue waits in the current history window.",
            runq.waits,
        );
        if let Some([p50, p90, p99, max]) = runq.quantiles {
            const NAME: &str = "blackbox_runq_latency_seconds";
            out.family(
                NAME,
                "gauge",
                "Run-queue wait (wakeup to running) over the current history window, \
                 nearest-rank percentile. Waits saturate at 4.294967295.",
            );
            out.sample(NAME, &[("quantile", "0.5")], seconds(p50));
            out.sample(NAME, &[("quantile", "0.9")], seconds(p90));
            out.sample(NAME, &[("quantile", "0.99")], seconds(p99));
            out.single(
                "blackbox_runq_latency_max_seconds",
                "gauge",
                "Longest run-queue wait in the current history window.",
                seconds(max),
            );
        }
    }

    if let Some(dropped) = s.stacks_dropped {
        out.single(
            "blackbox_stacks_dropped_total",
            "counter",
            "Kernel stacks not kept because the stack table was full.",
            dropped,
        );
    }

    if let Some(j) = &s.journal {
        out.single(
            "blackbox_journal_bytes",
            "gauge",
            "Bytes in the journal's segment files.",
            j.bytes,
        );
        out.single(
            "blackbox_journal_budget_bytes",
            "gauge",
            "The journal's disk budget (journal.max_bytes).",
            j.max_bytes,
        );
        out.single(
            "blackbox_journal_records_written_total",
            "counter",
            "Records appended to the journal.",
            j.records_written,
        );
        out.single(
            "blackbox_journal_records_missed_total",
            "counter",
            "Records that left memory before a journal flush copied them.",
            j.records_missed,
        );
        out.single(
            "blackbox_journal_records_skipped_total",
            "counter",
            "Records left out of the journal because one alone is larger than a segment.",
            j.records_skipped,
        );
        out.single(
            "blackbox_journal_flushes_failed_total",
            "counter",
            "Journal flushes that failed.",
            j.flushes_failed,
        );
        out.single(
            "blackbox_journal_failing",
            "gauge",
            "1 while journal writes are failing.",
            u8::from(j.error.is_some()),
        );
    }

    if let Some(irq) = &s.irq {
        out.single(
            "blackbox_hardirq_seconds_total",
            "counter",
            "CPU time in device interrupt handlers, all CPUs.",
            seconds(irq.hardirq_ns),
        );
        const NAME: &str = "blackbox_softirq_seconds_total";
        out.family(
            NAME,
            "counter",
            "CPU time in softirqs, all CPUs, per vector.",
        );
        for (vector, ns) in SOFTIRQ_NAMES.iter().zip(irq.softirq_ns) {
            out.sample(NAME, &[("vector", vector)], seconds(ns));
        }
    }
    out.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::irq::IrqCpu;

    fn snapshot() -> Snapshot {
        let mut triggers: BTreeMap<String, u64> =
            KNOWN_REASONS.iter().map(|r| (r.to_string(), 0)).collect();
        triggers.insert("manual".into(), 2);
        Snapshot {
            version: "0.7.0".into(),
            start_time_unix_s: 1_700_000_000,
            bpf_attached: true,
            runq: Some(RunqWindow::from_waits(vec![
                1_000, 2_000, 3_000, 4_000, 5_000, 6_000, 7_000, 8_000, 9_000, 1_500_000,
            ])),
            streams: vec![
                StreamCounters {
                    stream: "sched",
                    recorded: 1000,
                    evicted: 10,
                    kernel_drops: 1,
                },
                StreamCounters {
                    stream: "lifecycle",
                    recorded: 20,
                    evicted: 0,
                    kernel_drops: 0,
                },
            ],
            triggers,
            dumps_written: 1,
            dumps_failed: 1,
            stacks_dropped: None,
            journal: None,
            irq: None,
        }
    }

    #[test]
    fn exact_output() {
        let expected = r#"# HELP blackbox_build_info Version of the running blackboxd.
# TYPE blackbox_build_info gauge
blackbox_build_info{version="0.7.0"} 1
# HELP blackbox_start_time_seconds Unix time the daemon started; counters restart from 0 when it changes.
# TYPE blackbox_start_time_seconds gauge
blackbox_start_time_seconds 1700000000
# HELP blackbox_bpf_attached 1 while the BPF programs are attached and events are flowing.
# TYPE blackbox_bpf_attached gauge
blackbox_bpf_attached 1
# HELP blackbox_runq_measured 1 when the BPF object measures run-queue latency.
# TYPE blackbox_runq_measured gauge
blackbox_runq_measured 1
# HELP blackbox_events_recorded_total Records added to the in-memory history, per stream.
# TYPE blackbox_events_recorded_total counter
blackbox_events_recorded_total{stream="sched"} 1000
blackbox_events_recorded_total{stream="lifecycle"} 20
# HELP blackbox_events_evicted_total Records that left the history window because a max_events or max_seconds cap was reached, per stream.
# TYPE blackbox_events_evicted_total counter
blackbox_events_evicted_total{stream="sched"} 10
blackbox_events_evicted_total{stream="lifecycle"} 0
# HELP blackbox_kernel_drops_total Records the kernel ring buffer could not queue, per stream.
# TYPE blackbox_kernel_drops_total counter
blackbox_kernel_drops_total{stream="sched"} 1
blackbox_kernel_drops_total{stream="lifecycle"} 0
# HELP blackbox_triggers_total Dumps attempted, by trigger reason.
# TYPE blackbox_triggers_total counter
blackbox_triggers_total{reason="manual"} 2
blackbox_triggers_total{reason="oom"} 0
blackbox_triggers_total{reason="psi_cpu"} 0
blackbox_triggers_total{reason="psi_io"} 0
blackbox_triggers_total{reason="psi_memory"} 0
blackbox_triggers_total{reason="runq_latency"} 0
# HELP blackbox_dumps_written_total Dumps written successfully.
# TYPE blackbox_dumps_written_total counter
blackbox_dumps_written_total 1
# HELP blackbox_dump_failures_total Dumps that could not be written.
# TYPE blackbox_dump_failures_total counter
blackbox_dump_failures_total 1
# HELP blackbox_runq_waits Run-queue waits in the current history window.
# TYPE blackbox_runq_waits gauge
blackbox_runq_waits 10
# HELP blackbox_runq_latency_seconds Run-queue wait (wakeup to running) over the current history window, nearest-rank percentile. Waits saturate at 4.294967295.
# TYPE blackbox_runq_latency_seconds gauge
blackbox_runq_latency_seconds{quantile="0.5"} 0.000005
blackbox_runq_latency_seconds{quantile="0.9"} 0.000009
blackbox_runq_latency_seconds{quantile="0.99"} 0.0015
# HELP blackbox_runq_latency_max_seconds Longest run-queue wait in the current history window.
# TYPE blackbox_runq_latency_max_seconds gauge
blackbox_runq_latency_max_seconds 0.0015
"#;
        assert_eq!(render(&snapshot()), expected);
    }

    #[test]
    fn optional_sections_appear_only_when_enabled() {
        let mut s = snapshot();
        s.runq = None;
        let text = render(&s);
        assert!(text.contains("blackbox_runq_measured 0\n"));
        assert!(!text.contains("blackbox_runq_latency"));
        assert!(!text.contains("journal"));
        assert!(!text.contains("irq"));
        assert!(!text.contains("stacks"));

        s.runq = Some(RunqWindow::from_waits(Vec::new()));
        let text = render(&s);
        assert!(text.contains("blackbox_runq_waits 0\n"));
        assert!(!text.contains("blackbox_runq_latency_seconds"));

        s.stacks_dropped = Some(3);
        s.journal = Some(JournalStatus {
            bytes: 4096,
            max_bytes: 1 << 20,
            flushes_failed: 2,
            error: Some("disk full".into()),
            ..Default::default()
        });
        let mut irq = IrqTotals::default();
        irq.add(&IrqSample {
            ts_ns: 0,
            interval_ns: 1,
            cpus: vec![
                IrqCpu {
                    cpu: 0,
                    hardirq_ns: 1_000_000,
                    softirq_ns: [0, 0, 0, 2_000_000_000, 0, 0, 0, 0, 0, 0],
                },
                IrqCpu {
                    cpu: 1,
                    hardirq_ns: 500_000,
                    softirq_ns: [0; 10],
                },
            ],
        });
        s.irq = Some(irq);
        let text = render(&s);
        for line in [
            "blackbox_stacks_dropped_total 3\n",
            "blackbox_journal_bytes 4096\n",
            "blackbox_journal_flushes_failed_total 2\n",
            "blackbox_journal_failing 1\n",
            "blackbox_hardirq_seconds_total 0.0015\n",
            "blackbox_softirq_seconds_total{vector=\"NET_RX\"} 2\n",
            "blackbox_softirq_seconds_total{vector=\"RCU\"} 0\n",
        ] {
            assert!(text.contains(line), "missing {line:?} in:\n{text}");
        }
    }

    #[test]
    fn every_family_has_help_and_type_before_its_samples() {
        let text = render(&snapshot());
        let mut declared = std::collections::HashSet::new();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                declared.insert(rest.split(' ').next().unwrap().to_string());
            } else if !line.starts_with('#') {
                let name = line.split(['{', ' ']).next().unwrap();
                assert!(declared.contains(name), "{name} has no TYPE");
                assert!(name.starts_with("blackbox_"));
            }
        }
    }

    #[test]
    fn label_values_are_escaped() {
        assert_eq!(escape_label("plain"), "plain");
        assert_eq!(escape_label(r#"a"b"#), r#"a\"b"#);
        assert_eq!(escape_label(r"a\b"), r"a\\b");
        assert_eq!(escape_label("a\nb"), r"a\nb");
        let mut s = snapshot();
        s.version = "1\"\n\\".into();
        assert!(render(&s).contains(r#"blackbox_build_info{version="1\"\n\\"} 1"#));
    }

    #[test]
    fn percentiles_use_nearest_rank() {
        let w = RunqWindow::from_waits((1..=100).rev().collect());
        assert_eq!(w.waits, 100);
        assert_eq!(w.quantiles, Some([50, 90, 99, 100]));
        let w = RunqWindow::from_waits(vec![7]);
        assert_eq!(w.quantiles, Some([7, 7, 7, 7]));
        assert_eq!(RunqWindow::from_waits(Vec::new()).quantiles, None);
    }

    #[test]
    fn config_bounds() {
        let ok = MetricsConfig {
            textfile: Some("/var/lib/node_exporter/textfile_collector/blackbox.prom".into()),
            ..Default::default()
        };
        assert!(ok.validate().is_ok());
        assert!(MetricsConfig::default().validate().is_ok());
        assert!(!MetricsConfig::default().enabled());
        for bad in [
            "relative/blackbox.prom",
            "/var/lib/x/blackbox.txt",
            "/var/lib/x/.prom",
            "/var/lib/x/.hidden.prom",
            "/var/lib/x/../y/blackbox.prom",
            "/",
        ] {
            let cfg = MetricsConfig {
                textfile: Some(bad.into()),
                ..Default::default()
            };
            assert!(cfg.validate().is_err(), "{bad} accepted");
        }
        for ms in [0, 999, 300_001] {
            let cfg = MetricsConfig {
                interval_ms: ms,
                ..Default::default()
            };
            assert!(cfg.validate().is_err(), "{ms} accepted");
        }
    }
}
