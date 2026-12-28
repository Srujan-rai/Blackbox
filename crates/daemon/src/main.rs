//! blackboxd: collects sched_switch events via BPF ring buffer, polls PSI for
//! pressure-triggered dumps, and writes self-describing dump files.
//!
//! Three threads share one `Runtime` behind a std mutex: the IPC loop (this
//! thread), the BPF collector, and the PSI poller. Locks are held only for
//! short, self-contained critical sections — a batch push, a status copy, a
//! window copy — so serving status never waits on a ring buffer drain.
//!
//! The IPC half is a line-delimited JSON protocol over a Unix socket: one
//! request per connection, one response, then close. Requests are rare (a human
//! asking for status or a dump), so per-connection setup beats keeping a
//! connection table, and a crashed client cannot leave the daemon holding state.
//!
//! Failure posture: the daemon prefers to keep serving over dying. A config
//! file it cannot accept is fatal (that is an operator mistake worth stopping
//! for); anything about the environment — no BPF object, no privileges, no
//! PSI — is reported loudly, surfaced as `bpf_attached: false` plus a reason
//! in `blackbox status`, and the daemon continues in degraded mode.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Context;
use blackbox_core::config::{Config, BPF_OBJECT_ENV};
use blackbox_core::history::HistoryRing;
use blackbox_core::ipc::{DumpResult, Request, Response, StatusInfo, StopResult};
use blackbox_core::psi::PressureMonitor;
use blackboxd::collect::{
    dump_now, lock_runtime, request_stop, run_collector, run_triggers, stop_requested,
    SharedRuntime,
};
use blackboxd::runtime::Runtime;
use clap::Parser;
use nix::errno::Errno;
use nix::poll::{poll, PollFd, PollFlags};
use nix::sys::signal::{sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::unistd::geteuid;

#[derive(Parser)]
#[command(name = "blackboxd", version, about = "Blackbox daemon")]
struct Cli {
    /// Path to the config file. A missing file at the default location means
    /// defaults; a malformed one is a startup failure.
    #[arg(long, default_value = "/etc/blackbox/config.toml")]
    config: PathBuf,

    /// Bind a private control socket in an existing directory. Skip the system PID file.
    #[arg(long)]
    socket: Option<String>,

    /// Skip BPF collection entirely (IPC and PSI only).
    ///
    /// The daemon also degrades to this on its own when the program cannot be
    /// loaded; this flag just makes it intentional. Either way `blackbox
    /// status` reports `bpf_attached: false` with the reason.
    #[arg(long)]
    no_bpf: bool,
}

const PID_PATH: &str = "/run/blackbox/blackboxd.pid";

/// How long the control-socket poll waits before re-checking the stop flag.
/// Also the shutdown latency bound for the IPC thread.
const ACCEPT_POLL_MS: u16 = 250;

/// How long a client gets to send its whole one-line request, and to take the
/// response. Real requests arrive in microseconds. This is a total deadline,
/// not a per-read timeout: a client trickling one byte at a time must not pin
/// a connection thread, and with it one of the [`MAX_CLIENTS`] slots.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

/// Largest request accepted, newline included. The biggest real request is a
/// `dump` with an absolute path (PATH_MAX is 4096), so this leaves headroom
/// while stopping a client that never sends a newline from growing memory.
const MAX_REQUEST_BYTES: usize = 8 * 1024;

/// Connections served at once. Each has its own thread, so one slow client
/// no longer holds up `status`, `dump` or `stop` for everyone else.
const MAX_CLIENTS: usize = 32;

/// Connections one unprivileged user may hold at once. Root and the daemon's
/// owner are not limited per user, so another user's connection flood can
/// never lock the operator out; they still count toward [`MAX_CLIENTS`].
const MAX_CLIENTS_PER_USER: usize = 4;

/// How long shutdown waits for connections still being served, so a dump in
/// progress finishes writing instead of leaving a temporary file behind.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

/// Admission control for concurrent connections.
#[derive(Default)]
struct Slots {
    state: Mutex<SlotState>,
    idle: Condvar,
}

#[derive(Default)]
struct SlotState {
    total: usize,
    /// Unprivileged connections per uid.
    per_user: HashMap<u32, usize>,
}

/// Held by a connection's thread; frees its slot on drop, panics included.
struct Slot {
    slots: Arc<Slots>,
    limited_uid: Option<u32>,
}

impl Slots {
    /// A slot for a peer, or `None` when the daemon or this user is at its
    /// limit. `uid` is `None` for a peer whose credentials could not be read;
    /// such peers share one per-user budget.
    fn acquire(self: &Arc<Self>, uid: Option<u32>, privileged: bool) -> Option<Slot> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.total >= MAX_CLIENTS {
            return None;
        }
        let limited_uid = if privileged {
            None
        } else {
            let key = uid.unwrap_or(u32::MAX);
            let n = st.per_user.entry(key).or_insert(0);
            if *n >= MAX_CLIENTS_PER_USER {
                return None;
            }
            *n += 1;
            Some(key)
        };
        st.total += 1;
        Some(Slot {
            slots: Arc::clone(self),
            limited_uid,
        })
    }

    /// Wait until every connection has finished, or `grace` has passed.
    /// Returns the number still running.
    fn wait_idle(&self, grace: Duration) -> usize {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (st, _) = self
            .idle
            .wait_timeout_while(st, grace, |st| st.total > 0)
            .unwrap_or_else(|e| e.into_inner());
        st.total
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut st = self.slots.state.lock().unwrap_or_else(|e| e.into_inner());
        st.total -= 1;
        if let Some(uid) = self.limited_uid {
            if let Some(n) = st.per_user.get_mut(&uid) {
                *n -= 1;
                if *n == 0 {
                    st.per_user.remove(&uid);
                }
            }
        }
        if st.total == 0 {
            self.slots.idle.notify_all();
        }
    }
}

/// Why a request line could not be read.
#[derive(Debug, PartialEq, Eq)]
enum ReadError {
    TooLarge,
    TimedOut,
    Closed,
    Io(std::io::ErrorKind),
}

/// Read one newline-terminated request from `stream`, at most `max` bytes,
/// finishing before `deadline`. Bytes after the newline are ignored (clients
/// send exactly one request per connection).
fn read_request(stream: &UnixStream, max: usize, deadline: Instant) -> Result<String, ReadError> {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 1024];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ReadError::TimedOut);
        }
        stream
            .set_read_timeout(Some(left))
            .map_err(|e| ReadError::Io(e.kind()))?;
        let n = match (&*stream).read(&mut chunk) {
            Ok(0) => return Err(ReadError::Closed),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(ReadError::TimedOut)
            }
            Err(e) => return Err(ReadError::Io(e.kind())),
        };
        let take = &chunk[..n];
        if let Some(nl) = take.iter().position(|&b| b == b'\n') {
            if buf.len() + nl + 1 > max {
                return Err(ReadError::TooLarge);
            }
            buf.extend_from_slice(&take[..nl]);
            return String::from_utf8(buf)
                .map_err(|_| ReadError::Io(std::io::ErrorKind::InvalidData));
        }
        if buf.len() + n >= max {
            return Err(ReadError::TooLarge);
        }
        buf.extend_from_slice(take);
    }
}

/// May `peer_uid` run a mutating request (`dump` / `stop`)?
///
/// The kernel sets `SO_PEERCRED` at connect time and it cannot be spoofed
/// across a Unix socket, so this is the caller's real identity. Root and the
/// daemon's own owner always pass; everyone else is denied unless the operator
/// explicitly widened the socket with `[ipc].restrict_mutations = false`.
/// `status` is never restricted.
fn mutations_allowed(peer_uid: Option<u32>) -> bool {
    match peer_uid {
        Some(uid) => uid == 0 || uid == geteuid().as_raw(),
        None => false,
    }
}

/// Refusals answered at once; past this a refused connection is just closed.
const MAX_REFUSALS: usize = 8;

/// Refusals in progress, bounded by [`MAX_REFUSALS`].
static REFUSALS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Tell a client over its limit why, without blocking the accept loop.
///
/// The request is read first: closing a Unix socket with unread data resets
/// the connection, and the client would see that instead of the reason.
fn refuse_busy(stream: UnixStream) {
    use std::sync::atomic::Ordering;
    if REFUSALS.fetch_add(1, Ordering::AcqRel) >= MAX_REFUSALS {
        REFUSALS.fetch_sub(1, Ordering::AcqRel);
        return;
    }
    let spawned = thread::Builder::new()
        .name("blackbox-refuse".into())
        .spawn(move || {
            let deadline = Instant::now() + Duration::from_millis(200);
            let _ = read_request(&stream, MAX_REQUEST_BYTES, deadline);
            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
            let msg = serde_json::to_string(&Response::Error(format!(
                "busy: the daemon serves at most {MAX_CLIENTS} connections, \
                 {MAX_CLIENTS_PER_USER} per user; retry shortly"
            )))
            .unwrap_or_default();
            let _ = (&stream).write_all(format!("{msg}\n").as_bytes());
            REFUSALS.fetch_sub(1, Ordering::AcqRel);
        });
    if spawned.is_err() {
        REFUSALS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn handle_client(
    stream: UnixStream,
    runtime: &SharedRuntime,
    socket_path: &str,
    config_path: &str,
) -> anyhow::Result<()> {
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let line = match read_request(&stream, MAX_REQUEST_BYTES, deadline) {
        Ok(line) => line,
        Err(ReadError::TooLarge) => {
            // Say why, so a buggy client is debuggable; then hang up.
            let _ = stream.set_write_timeout(Some(REQUEST_TIMEOUT));
            let msg = serde_json::to_string(&Response::Error(format!(
                "request larger than {MAX_REQUEST_BYTES} bytes"
            )))?;
            let _ = (&stream).write_all(msg.as_bytes());
            let _ = (&stream).write_all(b"\n");
            return Ok(());
        }
        Err(_) => return Ok(()),
    };
    let req: Request = match serde_json::from_str(&line) {
        Ok(r) => r,
        Err(_) => {
            // A newer client's request, or garbage: say so rather than hang
            // up, so the client can tell "unsupported" from "daemon died".
            let _ = stream.set_write_timeout(Some(REQUEST_TIMEOUT));
            let msg = serde_json::to_string(&Response::Error(
                "unknown or malformed request; is this CLI newer than the daemon?".into(),
            ))?;
            let _ = (&stream).write_all(msg.as_bytes());
            let _ = (&stream).write_all(b"\n");
            return Ok(());
        }
    };

    // Who is on the other end? Checked once, before the request body is even
    // matched, so access-control decisions cannot race with the request being
    // filled in. A peer that vanished mid-request reads as None and is denied
    // any mutating action.
    let peer_uid = getsockopt::<_, PeerCredentials>(&stream, PeerCredentials)
        .map(|c| c.uid())
        .ok();
    let privileged = mutations_allowed(peer_uid);
    let mutating_ok = {
        let rt = lock_runtime(runtime);
        !rt.config().ipc.restrict_mutations || privileged
    };

    let resp = match req {
        Request::Status => {
            // Lock only long enough to copy the readout out; the socket write
            // below can block on a slow client and must not hold the runtime.
            let mut rt = lock_runtime(runtime);
            rt.expire_history();
            Response::Status(
                StatusInfo {
                    running: true,
                    pid: Some(std::process::id()),
                    uptime_secs: rt.uptime_secs(),
                    events_recorded: rt.history().len() as u64,
                    switch_span_ns: rt
                        .history()
                        .start_ns()
                        .zip(rt.history().end_ns())
                        .map(|(start, end)| end.saturating_sub(start)),
                    events_evicted: rt.history().evicted(),
                    // Counted by the BPF program itself (the DROPS map), since
                    // aya's ring buffer API does not expose overflows. Reads 0
                    // with an object built before that map existed.
                    events_dropped_kernel: rt.kernel_drops(),
                    lifecycle_dropped_kernel: rt.lifecycle_kernel_drops(),
                    last_trigger_reason: rt.last_trigger_reason().clone(),
                    last_trigger_time: rt.last_trigger_time(),
                    socket: socket_path.to_string(),
                    dump_dir: rt.config().dump.dir.to_string_lossy().to_string(),
                    config_path: config_path.to_string(),
                    bpf_attached: rt.bpf_attached(),
                    bpf_error: rt.bpf_error().clone(),
                    privilege_warnings: rt.privilege_warnings().to_vec(),
                    filter_pids: rt.config().bpf.filter_pids.clone(),
                    filter_tgids: rt.config().bpf.filter_tgids.clone().into_boxed_slice(),
                    runq_measured: rt.runq_measured(),
                    cgroups: rt.config().bpf.records_cgroups(),
                    cmdlines: rt.config().bpf.cmdlines,
                    stacks: rt.config().bpf.stacks,
                    stacks_dropped: rt.stacks_dropped(),
                    block_io: rt.block_io_active(),
                    irq: rt.irq_active(),
                    cgroup_scope: (!rt.config().bpf.filter_cgroups.is_empty()).then(|| {
                        Box::new(blackbox_core::ipc::CgroupScope {
                            paths: rt.config().bpf.filter_cgroups.clone(),
                            missing: rt.missing_cgroups().to_vec(),
                        })
                    }),
                    journal: rt.journal_status().cloned().map(Box::new),
                    // Arguments can name hosts or carry tokens: only the
                    // owner and root see them, and the last dump's path.
                    hook: rt
                        .hook_status()
                        .map(|h| Box::new(hook_status_for(h, privileged))),
                    metrics: rt.metrics_status().cloned().map(Box::new),
                }
                .into(),
            )
        }
        Request::Dump { output } => {
            if !mutating_ok {
                // Access-control response, matching the error path's style:
                // never drop the connection for a request we can answer.
                Response::Error(
                    "permission denied: dumps are restricted to the daemon owner or root; \
                     rerun with sudo, or set [ipc].restrict_mutations = false"
                        .to_string(),
                )
            } else if let Err(reason) = check_output_path(output.as_deref(), privileged) {
                Response::Error(reason)
            } else {
                // Only the window copy runs under the runtime lock; building
                // and writing the JSON does not, so the collector keeps
                // draining the kernel ring buffer while a dump is written.
                match dump_now(
                    runtime,
                    "manual",
                    Some("requested via CLI"),
                    output.as_deref().map(Path::new),
                ) {
                    Ok(path) => Response::Dump(DumpResult {
                        success: true,
                        path: Some(path.to_string_lossy().to_string()),
                        message: "manual dump completed".to_string(),
                    }),
                    // Report the failure over the socket: dropping the connection
                    // instead would leave the CLI staring at an EOF with no cause.
                    Err(err) => Response::Dump(DumpResult {
                        success: false,
                        path: None,
                        message: format!("dump failed: {err:#}"),
                    }),
                }
            }
        }
        Request::Stop => {
            if !mutating_ok {
                Response::Error(
                    "permission denied: stop is restricted to the daemon owner or root; \
                     rerun with sudo, or set [ipc].restrict_mutations = false"
                        .to_string(),
                )
            } else {
                // Ask every loop to wind down; serve() returns on the next loop
                // iteration once the response below is on the wire, and main()
                // then joins the workers and removes the socket and PID file —
                // the same clean shutdown path a SIGTERM takes.
                request_stop();
                Response::Stop(StopResult {
                    success: true,
                    message: "stop requested".to_string(),
                })
            }
        }
    };

    let mut stream = stream;
    // A client that never reads its answer must not pin the IPC thread either.
    // Responses are small (a status is about 1 KiB), so this rarely matters,
    // but a full socket buffer would otherwise block here forever.
    stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
    let data = serde_json::to_string(&resp)?;
    stream.write_all(data.as_bytes())?;
    stream.write_all(b"\n")?;
    Ok(())
}

/// The hook's status as `privileged` (the daemon owner or root) may see it:
/// everyone else gets the program and an argument count only.
fn hook_status_for(
    status: &blackbox_core::ipc::HookStatus,
    privileged: bool,
) -> blackbox_core::ipc::HookStatus {
    if privileged {
        status.clone()
    } else {
        status.redacted()
    }
}

/// Is an explicit `dump -o PATH` acceptable from this caller?
///
/// The daemon writes the file with its own privileges (root, or the service
/// user of `contrib/blackboxd.service`), so a path chosen by somebody else is
/// a file-overwrite primitive: only root or the daemon's owner may name one,
/// even when `restrict_mutations = false` lets everyone trigger dumps into
/// the dump directory. The path must also be absolute: a relative one would
/// resolve against the daemon's working directory (`/` under systemd), not
/// the caller's. The CLI absolutises paths before sending them.
fn check_output_path(output: Option<&str>, privileged: bool) -> Result<(), String> {
    let Some(output) = output else { return Ok(()) };
    if !privileged {
        return Err(
            "permission denied: only the daemon owner or root may choose a dump path; \
             omit -o to write into the configured dump directory"
                .to_string(),
        );
    }
    if !Path::new(output).is_absolute() {
        return Err(format!(
            "dump path {output:?} is relative; the daemon cannot know the caller's \
             working directory, so send an absolute path"
        ));
    }
    Ok(())
}

/// Bind the control socket, trying each known location in turn.
///
/// `/run` needs root, and a developer run does not have it, so failure to bind
/// the preferred path falls through to the next rather than aborting. The path
/// that actually worked is what every later status line reports.
fn bind_socket() -> anyhow::Result<(UnixListener, String)> {
    // A socket that still answers belongs to a running daemon. Unlinking it
    // would orphan that daemon (alive, tracing, unreachable) and run two
    // collectors side by side, so refuse instead. Checked across every
    // location first: a root daemon on /run must not start beside a
    // developer daemon already answering on /tmp, either.
    for path in blackbox_core::DEFAULT_SOCKET_PATHS.iter() {
        if UnixStream::connect(path).is_ok() {
            return Err(anyhow::anyhow!(
                "another blackboxd is already listening on {path}; stop it first \
                 (blackbox stop)"
            ));
        }
    }
    for path in blackbox_core::DEFAULT_SOCKET_PATHS.iter() {
        // The CLI connects as the invoking user, not root, so the socket the
        // daemon creates must be reachable by non-root users too:
        // `connect(2)` on a Unix socket needs write permission on the socket
        // file itself (and the directory must be traversable). Widen what we
        // create — 0666 on the socket, 0755 on a runtime directory we just
        // made. A pre-existing parent is left untouched (a sysadmin-owned
        // /run/blackbox keeps its mode; /tmp stays 1777).
        if let Some(parent) = Path::new(path).parent() {
            if !parent.exists() && fs::create_dir_all(parent).is_ok() {
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o755));
            }
        }
        // A socket file left by a crashed daemon would make bind fail forever.
        let _ = fs::remove_file(path);
        if let Ok(listener) = UnixListener::bind(path) {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o666));
            return Ok((listener, (*path).to_string()));
        }
    }
    Err(anyhow::anyhow!(
        "failed to bind any of {:?}",
        blackbox_core::DEFAULT_SOCKET_PATHS
    ))
}

/// Resolve which BPF object to load, from config then environment.
///
/// Failure comes back as the operator-facing message — the same text goes to
/// the log and into `bpf_error` on the status reply.
fn resolve_bpf_object(runtime: &SharedRuntime) -> Result<PathBuf, String> {
    let env_object = std::env::var_os(BPF_OBJECT_ENV).map(PathBuf::from);
    let rt = lock_runtime(runtime);
    rt.config()
        .bpf
        .resolve_object(env_object.as_deref())
        .map_err(|err| err.to_string())
}

/// Install SIGINT/SIGTERM handlers that flip the shared stop flag.
///
/// `SA_RESTART` so a signal never tears a syscall out from under a worker:
/// every loop re-checks the stop flag on its own timer anyway (the kernel
/// never restarts `poll` regardless — signals surface there as EINTR, which
/// the loops handle — and the PSI thread sleeps in slices), and the
/// control-socket read has its own timeout. No shutdown path depends on
/// EINTR arriving at the right moment.
fn install_signal_handlers() -> anyhow::Result<()> {
    let action = SigAction::new(
        SigHandler::Handler(on_signal),
        SaFlags::SA_RESTART,
        SigSet::empty(),
    );
    // SAFETY: `on_signal` performs a single atomic store, which is
    // async-signal-safe by construction, and the returned previous action is
    // an owned value we discard without dereferencing anything.
    #[allow(unsafe_code)]
    unsafe {
        sigaction(Signal::SIGINT, &action)?;
        sigaction(Signal::SIGTERM, &action)?;
    }
    Ok(())
}

/// Signal handler body: only the stop-flag store may run here — no locks, no
/// allocation, no I/O.
extern "C" fn on_signal(_sig: std::os::raw::c_int) {
    request_stop();
}

/// Spawn a named worker thread. Names show up in `ps`/`/proc`, which is the
/// cheapest way to tell the two loops apart when something hangs.
fn spawn_worker(
    name: &str,
    body: impl FnOnce() + Send + 'static,
) -> anyhow::Result<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name(name.to_string())
        .spawn(body)
        .with_context(|| format!("spawning {name} thread"))
}

/// Serve the control socket until the stop flag is set or accept fails.
///
/// `poll` with a timeout instead of a blocking accept: SIGINT/SIGTERM only
/// flip a flag, and a thread parked in `accept(2)` would never observe it.
/// The timeout doubles as the IPC thread's shutdown latency bound.
fn serve(listener: &UnixListener, runtime: &SharedRuntime, socket_path: &str, config_path: &str) {
    let slots = Arc::new(Slots::default());
    let socket_path: Arc<str> = socket_path.into();
    let config_path: Arc<str> = config_path.into();
    accept_loop(listener, runtime, &slots, &socket_path, &config_path);
    let left = slots.wait_idle(SHUTDOWN_GRACE);
    if left > 0 {
        eprintln!("blackboxd: {left} control connection(s) still busy at shutdown");
    }
}

fn accept_loop(
    listener: &UnixListener,
    runtime: &SharedRuntime,
    slots: &Arc<Slots>,
    socket_path: &Arc<str>,
    config_path: &Arc<str>,
) {
    loop {
        if stop_requested() {
            return;
        }
        // Scoped: the `PollFd` borrows the listener, and `accept` below needs
        // its own borrow, so the two must not coexist.
        let ready = {
            let mut fds = [PollFd::new(listener.as_fd(), PollFlags::POLLIN)];
            poll(&mut fds, ACCEPT_POLL_MS)
        };
        match ready {
            // The signal handler ran somewhere; loop and re-check the flag.
            Err(Errno::EINTR) => continue,
            Err(err) => {
                eprintln!("blackboxd: control socket poll failed: {err}");
                return;
            }
            Ok(0) => continue, // timeout
            Ok(_) => {}
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let uid = getsockopt::<_, PeerCredentials>(&stream, PeerCredentials)
                    .map(|c| c.uid())
                    .ok();
                let Some(slot) = slots.acquire(uid, mutations_allowed(uid)) else {
                    refuse_busy(stream);
                    continue;
                };
                let runtime = Arc::clone(runtime);
                let (socket_path, config_path) = (Arc::clone(socket_path), Arc::clone(config_path));
                let spawned =
                    thread::Builder::new()
                        .name("blackbox-client".into())
                        .spawn(move || {
                            let _slot = slot;
                            if let Err(err) =
                                handle_client(stream, &runtime, &socket_path, &config_path)
                            {
                                // Dump failures are already reported over the
                                // socket; what is left is a client that
                                // disconnected mid-response.
                                eprintln!("blackboxd: request failed: {err:#}");
                            }
                        });
                if let Err(err) = spawned {
                    // The closure (stream and slot) is dropped with the error.
                    eprintln!("blackboxd: cannot start a control connection thread: {err}");
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                eprintln!("blackboxd: accept on the control socket failed: {err}");
                return;
            }
        }
    }
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // A missing config at the default path is normal (usable with no config);
    // a config that exists but cannot be read or parsed is a real failure and
    // must not be silently replaced by defaults.
    let config = Config::load(&cli.config)?;
    config.validate()?;
    if let Some(program) = config.hook.program() {
        let owner = geteuid().as_raw();
        blackbox_core::hook::check_program(program, owner)
            .map_err(|why| anyhow::anyhow!("invalid configuration: hook.command: {why}"))?;
    }
    // Before any thread exists, so every thread (and the hook they start)
    // inherits empty ambient and inheritable sets.
    match blackboxd::hook::drop_inheritable_caps() {
        Ok(()) => {}
        Err(why) if config.hook.enabled() => {
            return Err(anyhow::anyhow!("{why}; refusing to run [hook] with them"))
        }
        Err(why) => eprintln!("blackboxd: {why}"),
    }
    if config.hook.enabled() {
        // The program only: arguments may carry secrets, and logs travel.
        eprintln!(
            "blackboxd: after each dump running {} with {} argument(s) (timeout {} ms)",
            config.hook.command[0].escape_debug(),
            config.hook.command.len() - 1,
            config.hook.timeout_ms
        );
    }

    install_signal_handlers()?;

    let history = HistoryRing::new(config.history.max_events, config.history.max_seconds);
    let monitor = PressureMonitor::new(config.pressure.triggers.expand());
    let runtime: SharedRuntime = Arc::new(Mutex::new(Runtime::new(history, monitor, config)));

    let (listener, socket_path) = if let Some(path) = &cli.socket {
        // Never unlink an existing file or probe the system sockets here.
        let listener = UnixListener::bind(path).with_context(|| format!("binding {path}"))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        (listener, path.clone())
    } else {
        bind_socket()?
    };

    // Workers start before the PID file: if a spawn fails, what remains is at
    // most a stale socket (the next start removes it before binding) and no
    // PID file advertising a daemon that is not running.
    let mut workers = Vec::new();
    if cli.no_bpf {
        // Deliberate degraded mode: no resolution attempt, status says why.
        lock_runtime(&runtime)
            .set_bpf_status(false, Some("collection disabled by --no-bpf".to_string()));
    } else {
        match resolve_bpf_object(&runtime) {
            Ok(object) => {
                // Say up front what this process may do: under the systemd
                // unit it is a service user with a few capabilities, not root.
                let stacks = lock_runtime(&runtime).config().bpf.stacks;
                let warnings = blackboxd::privilege::log_startup(stacks);
                lock_runtime(&runtime).set_privilege_warnings(warnings);
                let runtime_for_worker = runtime.clone();
                workers.push(spawn_worker("bpf-collector", move || {
                    run_collector(runtime_for_worker, object)
                })?);
            }
            // Environment problem, not a config problem: log it, record it for
            // `blackbox status`, and keep serving IPC and PSI. Dying here
            // would leave the operator with nothing to ask.
            Err(reason) => {
                eprintln!("blackboxd: {reason}");
                lock_runtime(&runtime).set_bpf_status(false, Some(reason));
            }
        }
    }
    let runtime_for_psi = runtime.clone();
    workers.push(spawn_worker("trigger-poller", move || {
        run_triggers(runtime_for_psi)
    })?);
    if let Some(journal) = blackboxd::journal::spawn(&runtime)? {
        workers.push(journal);
    }
    if let Some(metrics) = blackboxd::metrics::spawn(&runtime)? {
        workers.push(metrics);
    }

    // PID file, best-effort: writing it needs a writable /run, which a
    // non-root run does not have. Ignoring the failure keeps the daemon
    // usable in both cases.
    if cli.socket.is_none() {
        if let Some(parent) = Path::new(PID_PATH).parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(PID_PATH, format!("{}", std::process::id()));
    }

    eprintln!("blackboxd listening on {socket_path}");

    serve(
        &listener,
        &runtime,
        &socket_path,
        &cli.config.to_string_lossy(),
    );

    // Shutdown: signal the workers, then join. Both loops re-check the stop
    // flag within ~250ms (collector and IPC poll timeouts; the trigger thread
    // sleeps in slices), so these joins are bounded in practice. The collector
    // dropping its `Ebpf` handle is what detaches the tracepoint.
    request_stop();
    for worker in workers {
        let _ = worker.join();
    }
    // A hook still running is killed within one tick of the stop flag.
    blackboxd::hook::shutdown();
    let _ = fs::remove_file(&socket_path);
    if cli.socket.is_none() {
        let _ = fs::remove_file(PID_PATH);
    }
    eprintln!("blackboxd: stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_limit_each_user_but_never_the_operator() {
        let slots = Arc::new(Slots::default());
        let user: Vec<_> = (0..MAX_CLIENTS_PER_USER)
            .map(|_| {
                slots
                    .acquire(Some(1000), false)
                    .expect("within the per-user limit")
            })
            .collect();
        assert!(
            slots.acquire(Some(1000), false).is_none(),
            "fifth connection of uid 1000"
        );
        assert!(
            slots.acquire(Some(1001), false).is_some(),
            "another user is unaffected"
        );
        // Root and the owner are not limited per user, only by the total.
        let operator: Vec<_> = (0..MAX_CLIENTS - MAX_CLIENTS_PER_USER)
            .map(|_| slots.acquire(Some(0), true).expect("operator slot"))
            .collect();
        assert!(slots.acquire(Some(0), true).is_none(), "total limit");
        drop(operator);
        drop(user);
        assert!(
            slots.acquire(Some(1000), false).is_some(),
            "slots come back on drop"
        );
        assert_eq!(slots.wait_idle(Duration::from_millis(10)), 0);
        let held = slots.acquire(None, false).unwrap();
        assert_eq!(
            slots.wait_idle(Duration::from_millis(10)),
            1,
            "times out while busy"
        );
        let waiter = {
            let slots = Arc::clone(&slots);
            thread::spawn(move || slots.wait_idle(Duration::from_secs(5)))
        };
        thread::sleep(Duration::from_millis(20));
        drop(held);
        assert_eq!(
            waiter.join().unwrap(),
            0,
            "woken when the last connection ends"
        );
    }

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    #[test]
    fn reads_one_request_line() {
        let (a, mut b) = UnixStream::pair().unwrap();
        b.write_all(b"{\"type\":\"status\"}\nignored").unwrap();
        assert_eq!(
            read_request(&a, 64, far()).unwrap(),
            "{\"type\":\"status\"}"
        );
    }

    #[test]
    fn request_split_across_writes_is_joined() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let t = thread::spawn(move || {
            b.write_all(b"ab").unwrap();
            thread::sleep(Duration::from_millis(20));
            b.write_all(b"cd\n").unwrap();
        });
        assert_eq!(read_request(&a, 64, far()).unwrap(), "abcd");
        t.join().unwrap();
    }

    #[test]
    fn oversized_request_is_refused_without_buffering_it_all() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let t = thread::spawn(move || {
            // Never sends a newline; the writer just keeps going until the
            // reader hangs up.
            let junk = [b'x'; 4096];
            while b.write_all(&junk).is_ok() {}
        });
        assert_eq!(read_request(&a, 8192, far()), Err(ReadError::TooLarge));
        drop(a);
        t.join().unwrap();
    }

    #[test]
    fn line_exactly_at_the_limit_is_refused_and_one_under_is_accepted() {
        let (a, mut b) = UnixStream::pair().unwrap();
        b.write_all(b"1234567\n").unwrap();
        assert_eq!(read_request(&a, 8, far()).unwrap(), "1234567");
        let (a, mut b) = UnixStream::pair().unwrap();
        b.write_all(b"12345678\n").unwrap();
        assert_eq!(read_request(&a, 8, far()), Err(ReadError::TooLarge));
    }

    #[test]
    fn trickling_client_hits_the_total_deadline() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let t = thread::spawn(move || {
            // One byte every 50 ms: each read succeeds, so only a total
            // deadline (not a per-read timeout) can stop this.
            for _ in 0..40 {
                if b.write_all(b"x").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });
        let start = Instant::now();
        let deadline = start + Duration::from_millis(300);
        assert_eq!(read_request(&a, 8192, deadline), Err(ReadError::TimedOut));
        assert!(start.elapsed() < Duration::from_millis(600));
        drop(a);
        t.join().unwrap();
    }

    #[test]
    fn client_that_hangs_up_early_is_dropped_quietly() {
        let (a, mut b) = UnixStream::pair().unwrap();
        b.write_all(b"{\"type\"").unwrap();
        drop(b);
        assert_eq!(read_request(&a, 64, far()), Err(ReadError::Closed));
    }

    #[test]
    fn only_the_owner_and_root_see_the_hook_arguments() {
        let cfg = blackbox_core::hook::HookConfig {
            command: vec!["/bin/ship".into(), "--key".into(), "s3cret".into()],
            ..Default::default()
        };
        let mut status = blackbox_core::ipc::HookStatus::new(&cfg);
        status.last_dump = Some("/d/a.json".into());
        let full = hook_status_for(&status, true);
        assert_eq!(full, status);
        let other = hook_status_for(&status, false);
        assert_eq!(
            (other.command.as_slice(), other.hidden_args),
            (&["/bin/ship".to_string()][..], 2)
        );
        assert_eq!(other.last_dump, None);
    }

    #[test]
    fn no_output_path_is_always_fine() {
        assert!(check_output_path(None, false).is_ok());
        assert!(check_output_path(None, true).is_ok());
    }

    #[test]
    fn unprivileged_callers_cannot_choose_where_root_writes() {
        let err = check_output_path(Some("/etc/passwd"), false).unwrap_err();
        assert!(err.contains("permission denied"), "got: {err}");
    }

    #[test]
    fn relative_paths_are_rejected() {
        let err = check_output_path(Some("incident.json"), true).unwrap_err();
        assert!(err.contains("relative"), "got: {err}");
        assert!(check_output_path(Some("/tmp/incident.json"), true).is_ok());
    }
}
