use anyhow::Result;
use blackbox_core::diff::{render_diff, DiffOptions};
use blackbox_core::dump::Dump;
use blackbox_core::event::printable;
use blackbox_core::ipc::{Request, Response, StatusInfo, DEFAULT_SOCKET_PATHS};
use blackbox_core::perfetto::{write_chrome_json, ExportOptions};
use blackbox_core::report::{render_report_with, ReportOptions};
use clap::{Parser, Subcommand};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "blackbox", version, about = "Manage blackbox trace collection")]
struct Cli {
    /// Use only this control socket, including when starting a daemon.
    #[arg(long, global = true)]
    socket: Option<String>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start the blackbox daemon
    Start {
        /// Path to config file
        #[arg(long, default_value = "/etc/blackbox/config.toml")]
        config: PathBuf,
        /// Run in this terminal instead of detaching
        #[arg(long)]
        foreground: bool,
    },
    /// Show daemon status
    Status,
    /// Stop the daemon cleanly (workers joined, socket and PID file removed)
    Stop,
    /// Trigger a manual dump
    Dump {
        /// Output file
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Generate a report from a dump file
    Report {
        /// Dump file to analyze
        file: PathBuf,
        /// Emit Perfetto Chrome JSON instead of text
        #[arg(long)]
        perfetto: bool,
        /// Limit number of rows in tables
        #[arg(long, default_value_t = 10)]
        top: usize,
        /// Include per-CPU breakdown
        #[arg(long)]
        per_cpu: bool,
    },
    /// Compare a dump from normal operation with one from an incident (no
    /// daemon needed)
    Diff {
        /// Dump taken while the machine was healthy
        baseline: PathBuf,
        /// Dump taken during the incident
        incident: PathBuf,
        /// Limit number of rows in tables
        #[arg(long, default_value_t = 10)]
        top: usize,
    },
    /// Rebuild a dump from the on-disk journal, with no daemon running
    /// (after a crash, kill or reboot)
    Recover {
        /// Journal directory. Defaults to `[journal].dir` from --config.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Config file to read the journal directory from
        #[arg(long, default_value = "/etc/blackbox/config.toml")]
        config: PathBuf,
        /// Where to write the dump (replaced if it exists). Defaults to
        /// blackbox-recovered-<ms>.json in the current directory.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Recover this boot (default: the newest segment's)
        #[arg(long)]
        boot: Option<String>,
        /// Recover one daemon run only, as shown by --list
        #[arg(long)]
        run: Option<String>,
        /// Keep everything on disk for that boot, not just the configured
        /// history window
        #[arg(long)]
        all: bool,
        /// List the segments and what they hold instead of recovering
        #[arg(long)]
        list: bool,
    },
}

/// Read and validate a dump of any supported schema version.
fn load_dump(file: &Path) -> Result<Dump> {
    let bytes = fs::read(file).map_err(|e| anyhow::anyhow!("reading {}: {e}", file.display()))?;
    // Release the input buffer before reconstructing the trace.
    let dump: Dump =
        serde_json::from_slice(&bytes).map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
    drop(bytes);
    dump.validate()
        .map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
    Ok(dump)
}

// Explicit sockets must never fall back to a system daemon, even during stop.
fn socket_paths<'a>(socket: &'a Option<&'a str>) -> &'a [&'a str] {
    match socket {
        Some(path) => std::slice::from_ref(path),
        None => DEFAULT_SOCKET_PATHS,
    }
}

fn send_request(socket: Option<&str>, req: &Request) -> Result<Response> {
    let mut errors = Vec::new();
    for path in socket_paths(&socket) {
        match UnixStream::connect(path) {
            Ok(mut stream) => {
                let data = serde_json::to_string(req)?;
                stream.write_all(data.as_bytes())?;
                stream.write_all(b"\n")?;
                stream.shutdown(std::net::Shutdown::Write).ok();
                let mut buf = String::new();
                stream.read_to_string(&mut buf)?;
                return Ok(serde_json::from_str(&buf)?);
            }
            Err(e) => errors.push(format!("  {path}: {e}")),
        }
    }
    Err(anyhow::anyhow!(
        "blackboxd is not reachable on any socket:\n{}\n\
         start it with `blackbox start` (or check it with your service manager)",
        errors.join("\n")
    ))
}

/// Spawn blackboxd next to this binary, falling back to PATH.
fn daemon_command() -> Command {
    let sibling = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("blackboxd")));
    match sibling {
        Some(path) if path.exists() => Command::new(path),
        _ => Command::new("blackboxd"),
    }
}

/// Start the daemon and confirm it is accepting requests.
fn start(config: &Path, foreground: bool, socket: Option<&str>) -> Result<()> {
    // A daemon that already answers would otherwise make the readiness probe
    // below report the *old* daemon as freshly started.
    if let Ok(Response::Status(info)) = send_request(socket, &Request::Status) {
        anyhow::bail!(
            "blackboxd is already running (pid {}) on {}; `blackbox stop` it first",
            info.pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "?".into()),
            info.socket
        );
    }
    let mut cmd = daemon_command();
    cmd.arg("--config").arg(config);
    if let Some(path) = socket {
        cmd.arg("--socket").arg(path);
    }

    if foreground {
        // Foreground: hand the terminal to the daemon so its logs and Ctrl-C
        // behave the way a service manager would give them.
        let status = cmd
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()?;
        return if status.success() {
            Ok(())
        } else {
            Err(anyhow::anyhow!("blackboxd exited with {status}"))
        };
    }

    use std::os::unix::process::CommandExt;
    // A detached daemon still needs somewhere to write its logs, since nobody
    // is holding its stderr. Prefer the system log directory and fall back to
    // /tmp the same way the socket binding does.
    let (log_path, log) = open_log()?;
    let log_err = log.try_clone()?;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .process_group(0)
        .spawn()?;

    // Detached children report their own fate through the socket: a daemon
    // that died on a bad config would otherwise look like a success here.
    let mut last_err = String::from("daemon did not answer");
    for _ in 0..50 {
        thread::sleep(Duration::from_millis(100));
        match send_request(socket, &Request::Status) {
            Ok(Response::Status(info)) => {
                println!(
                    "blackboxd started (pid {}), listening on {}",
                    info.pid
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "?".into()),
                    info.socket
                );
                println!("  logs: {}", log_path.display());
                return Ok(());
            }
            Ok(Response::Error(e)) => last_err = e,
            Ok(_) => last_err = "unexpected response".into(),
            Err(e) => last_err = e.to_string(),
        }
        // The child may have exited already; do not wait the full 5s on it,
        // and send the reader to the log rather than to socket chatter that
        // could not have happened.
        if let Some(status) = child.try_wait()? {
            return Err(anyhow::anyhow!(
                "blackboxd exited immediately ({status}); see {}",
                log_path.display()
            ));
        }
    }
    Err(anyhow::anyhow!("blackboxd did not come up: {last_err}"))
}

/// Open a writable log file for a detached daemon.
///
/// Each candidate is judged by actually opening the file, not by whether its
/// directory exists: after one `sudo blackbox start`, `/var/log/blackbox` is
/// root-owned, and a later unprivileged start must fall through to `/tmp`
/// instead of failing with a bare "Permission denied".
fn open_log() -> Result<(PathBuf, fs::File)> {
    let mut errors = Vec::new();
    for dir in ["/var/log/blackbox", "/tmp"] {
        let path = PathBuf::from(dir).join("blackboxd.log");
        let opened = fs::create_dir_all(dir)
            .and_then(|_| fs::OpenOptions::new().create(true).append(true).open(&path));
        match opened {
            Ok(file) => return Ok((path, file)),
            Err(e) => errors.push(format!("  {}: {e}", path.display())),
        }
    }
    Err(anyhow::anyhow!(
        "no writable log file for the daemon:\n{}",
        errors.join("\n")
    ))
}

fn print_status(info: StatusInfo) {
    println!("blackboxd status");
    println!("  running         {}", info.running);
    println!(
        "  pid             {}",
        info.pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".into())
    );
    println!(
        "  uptime          {}",
        info.uptime_secs
            .map(|s| format!("{s}s"))
            .unwrap_or_else(|| "-".into())
    );
    println!("  socket          {}", info.socket);
    println!("  config          {}", info.config_path);
    println!("  dump dir        {}", info.dump_dir);
    println!();
    // Collection state gets its own block: a daemon that is up but not
    // collecting is the failure people actually need to notice, and burying
    // it under the ring buffer counters would hide exactly that.
    if info.bpf_attached {
        println!("bpf collection    attached");
        if info.runq_measured {
            println!("  runq latency    measured (wakeup and preemption to switch-in)");
        } else {
            println!("  runq latency    not measured (older BPF object or no wakeup tracepoints)");
        }
        if let Some(scope) = &info.cgroup_scope {
            println!(
                "  scope           cgroups {} and below",
                scope.paths.join(", ")
            );
            if !scope.missing.is_empty() {
                println!(
                    "  not present     {} (recorded once created)",
                    scope.missing.join(", ")
                );
            }
        } else if !info.filter_tgids.is_empty() {
            println!(
                "  scope           all threads of process(es) {:?}",
                info.filter_tgids
            );
        } else if info.filter_pids.is_empty() {
            println!("  scope           machine-wide (no pid filter)");
        } else {
            println!(
                "  scope           {} pid(s): {:?}",
                info.filter_pids.len(),
                info.filter_pids
            );
        }
        if info.cmdlines {
            println!("  exec arguments  recorded (up to 248 bytes each)");
        }
        if info.cgroups {
            println!("  cgroups         recorded for both tasks of every switch");
        }
        if info.irq {
            println!("  interrupts      time per cpu sampled every 250ms");
        }
        if info.block_io {
            println!("  block i/o       latency recorded per device");
        }
        if info.stacks {
            println!("  kernel stacks   recorded when a task blocks");
            if info.stacks_dropped > 0 {
                println!(
                    "                  {} not kept: stack table full",
                    info.stacks_dropped
                );
            }
        }
    } else {
        println!("bpf collection    NOT attached");
        match &info.bpf_error {
            Some(err) => println!("  reason          {err}"),
            // No verdict yet: the collector thread has not finished loading.
            None => println!("  reason          starting up (no verdict yet)"),
        }
    }
    // Warnings describe a collection that runs with parts missing; when
    // nothing attached, the reason above already says why.
    if info.bpf_attached {
        for warning in &info.privilege_warnings {
            println!("  warning         {warning}");
        }
    }
    println!();
    println!("ring buffer");
    println!("  events retained {}", info.events_recorded);
    if let Some(span) = info.switch_span_ns {
        println!("  switch history  {:.3}s", span as f64 / 1e9);
    }
    println!("  history evicted {}", info.events_evicted);
    if info.events_dropped_kernel > 0 {
        println!(
            "  kernel drops    {} since attachment (totals may be incomplete)",
            info.events_dropped_kernel
        );
    } else {
        println!("  kernel drops    0");
    }
    if info.lifecycle_dropped_kernel > 0 {
        println!(
            "  lifecycle drops {} (fork/exec/exit events lost)",
            info.lifecycle_dropped_kernel
        );
    }
    println!();
    match (&info.last_trigger_reason, info.last_trigger_time) {
        (Some(reason), Some(ts)) => println!("last trigger      {reason} at unix {ts}ns"),
        (Some(reason), None) => println!("last trigger      {reason}"),
        _ => println!("last trigger      none yet"),
    }
    print_journal(&info);
    print_hook(&info);
    print_metrics(&info);
}

fn print_hook(info: &StatusInfo) {
    let Some(h) = &info.hook else { return };
    // The command comes from root's config, the outcome from the daemon;
    // escaped all the same, like everything printed to a terminal here.
    let command: Vec<_> = h.command.iter().map(|a| printable(a)).collect();
    println!();
    if h.hidden_args > 0 {
        println!(
            "post-dump hook    {} ({} argument(s) shown only to the daemon owner and root)",
            command.join(" "),
            h.hidden_args
        );
    } else {
        println!("post-dump hook    {}", command.join(" "));
    }
    println!("  timeout         {} ms", h.timeout_ms);
    println!(
        "  runs            {} ({} failed, {} skipped while busy){}",
        h.runs,
        h.failures,
        h.skipped,
        if h.running { ", one running now" } else { "" }
    );
    match (&h.last_outcome, &h.last_dump) {
        (Some(outcome), Some(dump)) => println!(
            "  last run        {} for {}",
            printable(outcome),
            printable(dump)
        ),
        (Some(outcome), None) => println!("  last run        {}", printable(outcome)),
        _ => println!("  last run        none yet"),
    }
}

fn print_metrics(info: &StatusInfo) {
    let Some(m) = &info.metrics else { return };
    println!();
    println!(
        "metrics           {} every {}ms",
        printable(&m.textfile),
        m.interval_ms
    );
    match m.last_write_unix_ns {
        Some(ts) => println!("  last write      {} ({} written)", unix_text(ts), m.writes),
        None => println!("  last write      none yet"),
    }
    if let Some(err) = &m.error {
        println!("  FAILING         {}", printable(err));
    }
    if m.writes_failed > 0 {
        println!("  failed writes   {}", m.writes_failed);
    }
}

fn print_journal(info: &StatusInfo) {
    let Some(j) = &info.journal else { return };
    println!();
    println!("journal           {}", j.dir);
    println!(
        "  on disk         {} bytes in {} segment(s), budget {}",
        j.bytes, j.segments, j.max_bytes
    );
    match j.last_flush_unix_ns {
        Some(ts) => println!("  on disk up to   unix {ts}ns"),
        None => println!("  last flush      none yet"),
    }
    println!("  records written {}", j.records_written);
    if j.records_missed > 0 {
        println!(
            "  records missed  {} (left memory before a flush; lower flush_interval_ms)",
            j.records_missed
        );
    }
    if let Some(err) = &j.error {
        println!("  FAILING         {err}");
    }
    if j.records_skipped > 0 {
        println!(
            "  skipped records {} larger than a segment (not on disk; raise segment_bytes)",
            j.records_skipped
        );
    }
    if j.flushes_failed > 0 {
        println!(
            "  failed flushes  {} (their records are not on disk)",
            j.flushes_failed
        );
    }
}

/// Write `dump` to `target` atomically, owner-only: the journal and the
/// dump both hold every process name on the host.
fn write_private(target: &Path, dump: &Dump) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let name = target
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} has no file name", target.display()))?
        .to_string_lossy()
        .into_owned();
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| anyhow::anyhow!("creating {}: {e}", tmp.display()))?;
    let written = (|| -> Result<()> {
        let mut out = std::io::BufWriter::with_capacity(64 * 1024, &file);
        serde_json::to_writer_pretty(&mut out, dump)?;
        out.flush()?;
        drop(out);
        file.sync_all()?;
        fs::rename(&tmp, target)?;
        Ok(())
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}

fn unix_text(ns: u64) -> String {
    format!(
        "unix {}.{:03}s",
        ns / 1_000_000_000,
        ns % 1_000_000_000 / 1_000_000
    )
}

fn list_journal(dir: &Path) -> Result<()> {
    let segments = blackbox_core::journal::summarize(dir)
        .map_err(|e| anyhow::anyhow!("reading {}: {e}", dir.display()))?;
    if segments.is_empty() {
        println!("no journal segments in {}", dir.display());
        return Ok(());
    }
    for s in segments {
        let name = s.path.file_name().unwrap_or_default().to_string_lossy();
        match (&s.header, &s.error) {
            (_, Some(err)) => println!("{name}  unreadable: {err}"),
            (None, None) => println!("{name}  {} bytes, no readable header", s.bytes),
            (Some(h), None) => {
                println!(
                    "{name}  {} bytes  boot {}  run {}  {} records in {} batches{}{}{}",
                    s.bytes,
                    // From files on disk: escape like any other text.
                    blackbox_core::event::printable(&h.host.boot_id),
                    blackbox_core::event::printable(&h.run_id),
                    s.records,
                    s.batches,
                    s.last_unix_ns
                        .map(|ns| format!(", last {}", unix_text(ns)))
                        .unwrap_or_default(),
                    if s.corrupt_frames > 0 {
                        format!(", {} corrupt frame(s) skipped", s.corrupt_frames)
                    } else {
                        String::new()
                    },
                    if s.torn_tail { ", torn tail" } else { "" },
                );
            }
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let socket = cli.socket.as_deref();
    match cli.cmd {
        Cmd::Start { config, foreground } => start(&config, foreground, socket)?,
        Cmd::Status => match send_request(socket, &Request::Status)? {
            Response::Status(info) => print_status(*info),
            Response::Error(e) => anyhow::bail!(e),
            _ => anyhow::bail!("unexpected response from daemon"),
        },
        Cmd::Stop => match send_request(socket, &Request::Stop)? {
            Response::Stop(result) => {
                if !result.success {
                    anyhow::bail!(result.message);
                }
                println!("blackboxd: {}", result.message);
                // Give the daemon a moment to join its workers and remove the
                // socket and PID file, so `stop` reports the finished state
                // rather than the requested one. A socket that survives the
                // deadline means a worker is stuck.
                let mut gone = false;
                for _ in 0..50 {
                    let any = socket_paths(&socket)
                        .iter()
                        .any(|p| UnixStream::connect(p).is_ok());
                    if !any {
                        gone = true;
                        break;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                if gone {
                    println!("blackboxd stopped");
                } else {
                    anyhow::bail!(
                        "blackboxd acknowledged the stop but is still listening; \
                         check its log or send SIGTERM to its pid"
                    );
                }
            }
            Response::Error(e) => anyhow::bail!(e),
            _ => anyhow::bail!("unexpected response from daemon"),
        },
        Cmd::Dump { output } => {
            // The daemon resolves paths against its own working directory
            // (`/` under systemd), so a relative -o must be made absolute
            // here, against the caller's.
            let output_str = output
                .as_deref()
                .map(std::path::absolute)
                .transpose()?
                .map(|p| p.to_string_lossy().to_string());
            match send_request(socket, &Request::Dump { output: output_str })? {
                Response::Dump(result) => {
                    if !result.success {
                        anyhow::bail!(result.message);
                    }
                    match result.path {
                        Some(path) => println!("dump written to {path}"),
                        None => println!("{}", result.message),
                    }
                }
                Response::Error(e) => anyhow::bail!(e),
                _ => anyhow::bail!("unexpected response from daemon"),
            }
        }
        Cmd::Report {
            file,
            perfetto,
            top,
            per_cpu,
        } => {
            let dump = load_dump(&file)?;
            if perfetto {
                let mut out =
                    std::io::BufWriter::with_capacity(64 * 1024, std::io::stdout().lock());
                write_chrome_json(&mut out, &dump, ExportOptions::default())?;
                writeln!(out)?;
                out.flush()?;
            } else {
                println!(
                    "{}",
                    render_report_with(&dump, ReportOptions { top, per_cpu })
                );
            }
        }
        Cmd::Diff {
            baseline,
            incident,
            top,
        } => {
            let baseline = load_dump(&baseline)?;
            let incident = load_dump(&incident)?;
            println!("{}", render_diff(&baseline, &incident, DiffOptions { top }));
        }
        Cmd::Recover {
            dir,
            config,
            output,
            boot,
            run,
            all,
            list,
        } => {
            let dir = match dir {
                Some(dir) => dir,
                None => blackbox_core::Config::load(&config)?.journal.dir,
            };
            if list {
                return list_journal(&dir);
            }
            let opts = blackbox_core::journal::RecoverOptions {
                boot_id: boot,
                run_id: run,
                all,
            };
            let recovered =
                blackbox_core::journal::recover(&dir, &opts).map_err(|e| anyhow::anyhow!(e))?;
            let dump = &recovered.dump;
            let target = output.unwrap_or_else(|| {
                PathBuf::from(format!(
                    "blackbox-recovered-{}.json",
                    dump.generated_unix_ns / 1_000_000
                ))
            });
            write_private(&target, dump)?;
            println!("recovered dump written to {}", target.display());
            println!(
                "  boot {}, {} segment(s) used, {} skipped",
                recovered.boot_id, recovered.segments_used, recovered.segments_skipped
            );
            println!(
                "  {} switches, {} lifecycle events over {:.3}s, last written {}",
                dump.events.len(),
                dump.lifecycle.len(),
                dump.window.span_ns as f64 / 1e9,
                unix_text(dump.generated_unix_ns)
            );
            if recovered.torn_tails > 0 || recovered.corrupt_frames > 0 {
                println!(
                    "  ignored {} torn tail(s) and {} corrupt frame(s)",
                    recovered.torn_tails, recovered.corrupt_frames
                );
            }
        }
    }
    Ok(())
}
