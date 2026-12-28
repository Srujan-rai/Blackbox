use anyhow::Result;
use blackbox_core::dump::Dump;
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
            // Release the input buffer before reconstructing the trace.
            let dump: Dump = serde_json::from_slice(&fs::read(&file)?)?;
            dump.validate().map_err(|e| anyhow::anyhow!(e))?;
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
    }
    Ok(())
}
