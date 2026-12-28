//! IPC protocol between CLI and daemon.
//!
//! Uses a simple JSON protocol over Unix domain sockets.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Request {
    Status,
    Dump { output: Option<String> },
    Stop,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Response {
    Status(Box<StatusInfo>),
    Dump(DumpResult),
    Stop(StopResult),
    Error(String),
}

/// Every field defaults when absent, so a reply from an older 1.x daemon
/// still parses in a newer CLI (docs/compatibility.md).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StatusInfo {
    pub running: bool,
    pub pid: Option<u32>,
    pub uptime_secs: Option<u64>,
    pub events_recorded: u64,
    /// Approximate time covered by the retained scheduler switches.
    #[serde(default)]
    pub switch_span_ns: Option<u64>,
    pub events_evicted: u64,
    pub events_dropped_kernel: u64,
    /// Lifecycle records the kernel ring buffer could not queue.
    /// `#[serde(default)]` so a new CLI parses an older daemon's reply.
    #[serde(default)]
    pub lifecycle_dropped_kernel: u64,
    pub last_trigger_reason: Option<String>,
    pub last_trigger_time: Option<u64>, // unix ns
    pub socket: String,
    pub dump_dir: String,
    pub config_path: String,
    /// Whether the BPF program is attached and events are flowing.
    ///
    /// False is a legitimate state (no privileges, no object, `--no-bpf`), but
    /// it must be visible: a daemon quietly collecting nothing is exactly the
    /// failure this field exists to prevent.
    #[serde(default)]
    pub bpf_attached: bool,
    /// Why collection is not live when `bpf_attached` is false. `None` while
    /// the collector thread is still starting up. `#[serde(default)]` so this
    /// CLI still parses a status reply from an older daemon that lacks both
    /// fields.
    #[serde(default)]
    pub bpf_error: Option<String>,
    /// Missing privileges that make part of collection worse without
    /// stopping it, e.g. no `CAP_SYSLOG` with `[bpf].stacks` on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub privilege_warnings: Vec<String>,
    /// The pid filter applied at load, if any. Empty means machine-wide
    /// tracing. `#[serde(default)]` so a new CLI parses a status reply from an
    /// older daemon that does not have the field.
    #[serde(default)]
    pub filter_pids: Vec<u32>,
    /// Whole processes selected by thread group ID.
    #[serde(default, skip_serializing_if = "<[u32]>::is_empty")]
    pub filter_tgids: Box<[u32]>,
    /// Whether run-queue latency (wakeup to switch-in) is being measured.
    /// False with an older BPF object. `#[serde(default)]` for older daemons.
    #[serde(default)]
    pub runq_measured: bool,
    /// Whether each switch records both tasks' cgroups (`[bpf].cgroups`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cgroups: bool,
    /// Whether exec events carry their arguments (`[bpf].cmdlines`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cmdlines: bool,
    /// Whether blocking switch-outs carry kernel stacks (`[bpf].stacks`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stacks: bool,
    /// Stacks not kept because the daemon's table was full of live ones.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub stacks_dropped: u64,
    /// Whether block I/O latency is being recorded (`[bpf].block_io`, and
    /// the block tracepoints attached).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub block_io: bool,
    /// Whether interrupt time is being sampled (`[bpf].irq`, attached).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub irq: bool,
    /// `[bpf].filter_cgroups`, when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_scope: Option<Box<CgroupScope>>,
    /// The on-disk journal (`[journal]`), when enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal: Option<Box<JournalStatus>>,
    /// The post-dump hook (`[hook]`), when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook: Option<Box<HookStatus>>,
    /// The node_exporter textfile (`[metrics]`), when enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<Box<MetricsStatus>>,
}

/// The post-dump hook's configuration and what its runs did.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HookStatus {
    /// The full argv for the daemon's owner and root; only the program for
    /// anyone else (see `hidden_args`).
    pub command: Vec<String>,
    /// Arguments left out of `command` for a caller who may not dump.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub hidden_args: u64,
    pub timeout_ms: u64,
    /// Runs finished, successful or not (refusals and spawn errors too).
    #[serde(default)]
    pub runs: u64,
    /// Runs that did not exit with status 0.
    #[serde(default)]
    pub failures: u64,
    /// Dumps whose hook was not run because the previous one still ran.
    #[serde(default)]
    pub skipped: u64,
    #[serde(default)]
    pub running: bool,
    /// How the last run ended, e.g. "exited with status 0".
    #[serde(default)]
    pub last_outcome: Option<String>,
    /// The dump the last run was given.
    #[serde(default)]
    pub last_dump: Option<String>,
    /// When the last run ended (unix ns).
    #[serde(default)]
    pub last_unix_ns: Option<u64>,
}

/// What the metrics thread last reported.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MetricsStatus {
    pub textfile: String,
    pub interval_ms: u64,
    /// Wall-clock nanoseconds of the last successful write.
    #[serde(default)]
    pub last_write_unix_ns: Option<u64>,
    #[serde(default)]
    pub writes: u64,
    #[serde(default)]
    pub writes_failed: u64,
    /// The current failure, cleared by the next successful write.
    #[serde(default)]
    pub error: Option<String>,
}

/// What the journal thread last reported.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct JournalStatus {
    pub dir: String,
    /// Bytes in the journal's own segment files right now.
    pub bytes: u64,
    pub max_bytes: u64,
    pub segments: u64,
    /// Wall-clock nanoseconds up to which records are on disk: when the
    /// last successful flush copied them.
    #[serde(default)]
    pub last_flush_unix_ns: Option<u64>,
    /// Records appended since the daemon started.
    #[serde(default)]
    pub records_written: u64,
    /// Records that left the in-memory window before a flush could copy
    /// them (the window is smaller than one flush interval of traffic).
    #[serde(default)]
    pub records_missed: u64,
    /// Flushes that failed; their records are not on disk.
    #[serde(default)]
    pub flushes_failed: u64,
    /// Records left out because one alone encodes larger than a frame may
    /// be (a segment, at most); they are not on disk.
    #[serde(default)]
    pub records_skipped: u64,
    /// The current failure, cleared by the next successful flush.
    #[serde(default)]
    pub error: Option<String>,
}

/// The cgroup filter as the daemon sees it now.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CgroupScope {
    /// The configured paths.
    pub paths: Vec<String>,
    /// Those that do not exist right now; recorded once created.
    #[serde(default)]
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DumpResult {
    pub success: bool,
    pub path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StopResult {
    pub success: bool,
    pub message: String,
}

/// Default socket paths to try
pub const DEFAULT_SOCKET_PATHS: &[&str] = &[
    "/run/blackbox/blackboxd.sock",
    "/var/run/blackbox/blackboxd.sock",
    "/tmp/blackboxd.sock",
];

pub fn default_socket_path() -> &'static str {
    DEFAULT_SOCKET_PATHS[0]
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_reply_with_only_the_first_fields_still_parses() {
        // A 0.3 daemon's reply lacks everything added since; a 1.x CLI
        // must still read it.
        let old = r#"{"Status":{"running":true,"events_recorded":5}}"#;
        let Response::Status(s) = serde_json::from_str::<Response>(old).unwrap() else {
            panic!("not a status reply");
        };
        assert_eq!(s.events_recorded, 5);
        assert!(s.hook.is_none() && s.metrics.is_none() && s.journal.is_none());
    }

    #[test]
    fn status_round_trips_through_json() {
        let req = Request::Status;
        let text = serde_json::to_string(&req).unwrap();
        assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), req);

        let resp = Response::Status(
            StatusInfo {
                running: true,
                pid: Some(42),
                uptime_secs: Some(7),
                events_recorded: 10,
                switch_span_ns: Some(250_000_000),
                events_evicted: 3,
                events_dropped_kernel: 1,
                lifecycle_dropped_kernel: 2,
                last_trigger_reason: Some("manual".into()),
                last_trigger_time: Some(123),
                socket: "/run/blackbox/blackboxd.sock".into(),
                dump_dir: "/var/lib/blackbox/dumps".into(),
                config_path: "/etc/blackbox/config.toml".into(),
                bpf_attached: true,
                bpf_error: None,
                privilege_warnings: Vec::new(),
                filter_pids: vec![42, 43],
                filter_tgids: Box::default(),
                runq_measured: false,
                cgroups: false,
                cmdlines: false,
                stacks: false,
                stacks_dropped: 0,
                block_io: false,
                irq: false,
                cgroup_scope: None,
                journal: Some(Box::new(JournalStatus {
                    dir: "/var/lib/blackbox/journal".into(),
                    bytes: 4096,
                    error: Some("disk full".into()),
                    ..Default::default()
                })),
                hook: Some(Box::new(HookStatus {
                    command: vec!["/usr/local/bin/ship".into()],
                    runs: 2,
                    failures: 1,
                    last_outcome: Some("exited with status 3".into()),
                    ..Default::default()
                })),
                metrics: Some(Box::new(MetricsStatus {
                    textfile: "/var/lib/blackbox/metrics/blackbox.prom".into(),
                    writes: 3,
                    ..Default::default()
                })),
            }
            .into(),
        );
        let text = serde_json::to_string(&resp).unwrap();
        match serde_json::from_str::<Response>(&text).unwrap() {
            Response::Status(s) => {
                let journal = s.journal.as_deref().unwrap();
                assert_eq!(journal.bytes, 4096);
                assert_eq!(journal.error.as_deref(), Some("disk full"));
                let hook = s.hook.as_deref().unwrap();
                assert_eq!((hook.runs, hook.failures), (2, 1));
                assert_eq!(hook.command, ["/usr/local/bin/ship"]);
                assert_eq!(s.metrics.as_deref().map(|m| m.writes), Some(3));
                assert_eq!(s.pid, Some(42));
                assert_eq!(s.switch_span_ns, Some(250_000_000));
                assert_eq!(s.events_dropped_kernel, 1);
                assert_eq!(s.last_trigger_reason.as_deref(), Some("manual"));
                assert!(s.bpf_attached);
                assert_eq!(s.bpf_error, None);
                assert_eq!(s.filter_pids, vec![42, 43]);
            }
            other => panic!("expected status, got {other:?}"),
        }
    }

    #[test]
    fn degraded_status_round_trips_with_its_reason() {
        let resp = Response::Status(
            StatusInfo {
                bpf_attached: false,
                bpf_error: Some("no blackbox-bpf.o found".into()),
                ..StatusInfo::default()
            }
            .into(),
        );
        let text = serde_json::to_string(&resp).unwrap();
        match serde_json::from_str::<Response>(&text).unwrap() {
            Response::Status(s) => {
                assert!(!s.bpf_attached);
                assert_eq!(s.bpf_error.as_deref(), Some("no blackbox-bpf.o found"));
            }
            other => panic!("expected status, got {other:?}"),
        }
    }

    #[test]
    fn status_json_from_an_older_daemon_without_bpf_fields_still_parses() {
        // A new CLI talking to a pre-collection daemon must not fail on the
        // missing keys; it should read as "not attached, no reason given".
        let mut value = serde_json::to_value(Response::Status(
            StatusInfo {
                running: true,
                ..StatusInfo::default()
            }
            .into(),
        ))
        .unwrap();
        let obj = value
            .get_mut("Status")
            .expect("externally tagged")
            .as_object_mut()
            .expect("object");
        obj.remove("bpf_attached");
        obj.remove("bpf_error");
        obj.remove("switch_span_ns");
        match serde_json::from_value::<Response>(value).unwrap() {
            Response::Status(s) => {
                assert!(s.running);
                assert_eq!(s.switch_span_ns, None);
                assert!(!s.bpf_attached);
                assert_eq!(s.bpf_error, None);
            }
            other => panic!("expected status, got {other:?}"),
        }
    }

    #[test]
    fn dump_request_keeps_an_optional_output_path() {
        let with = Request::Dump {
            output: Some("/tmp/x.json".into()),
        };
        let without = Request::Dump { output: None };
        for req in [with, without] {
            let text = serde_json::to_string(&req).unwrap();
            assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), req);
        }
    }

    #[test]
    fn error_response_carries_its_message() {
        let resp = Response::Error("boom".into());
        let text = serde_json::to_string(&resp).unwrap();
        assert_eq!(
            serde_json::from_str::<Response>(&text).unwrap(),
            Response::Error("boom".into())
        );
    }

    #[test]
    fn stop_request_and_response_round_trip_through_json() {
        let req = Request::Stop;
        let text = serde_json::to_string(&req).unwrap();
        assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), req);

        let resp = Response::Stop(StopResult {
            success: true,
            message: "stop requested".into(),
        });
        let text = serde_json::to_string(&resp).unwrap();
        match serde_json::from_str::<Response>(&text).unwrap() {
            Response::Stop(s) => {
                assert!(s.success);
                assert_eq!(s.message, "stop requested");
            }
            other => panic!("expected stop response, got {other:?}"),
        }
    }

    #[test]
    fn default_socket_is_listed_first() {
        assert_eq!(default_socket_path(), DEFAULT_SOCKET_PATHS[0]);
    }
}
