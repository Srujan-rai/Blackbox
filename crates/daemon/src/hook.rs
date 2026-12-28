//! Running the post-dump hook (`[hook]`).
//!
//! [`after_dump`] is called once a dump is on disk, after the dump gate and
//! the runtime lock are released. It only starts a thread and returns; the
//! thread checks the program again, starts it in its own process group,
//! reads its output up to a cap, kills the whole group at the timeout (or at
//! daemon shutdown) and always reaps it. One hook runs at a time: a dump
//! that finishes while the previous hook still runs is counted as skipped.
//! Nothing here can stop the daemon: every failure is logged and counted.

use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, ChildStderr, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use blackbox_core::hook::{check_program, environment, CappedOutput, HookConfig, Outcome};
use nix::poll::{poll, PollFd, PollFlags};
use nix::sys::signal::{killpg, Signal};
use nix::unistd::Pid;

use crate::collect::{lock_runtime, stop_requested, SharedRuntime};

/// Set while a hook thread exists.
static BUSY: AtomicBool = AtomicBool::new(false);

/// The current (or last) hook thread, joined at shutdown.
static THREAD: Mutex<Option<thread::JoinHandle<()>>> = Mutex::new(None);

/// How often the supervisor wakes to check the child, the clock and the
/// stop flag while waiting for output.
const TICK_MS: u16 = 50;

/// How long output is still read after the command exited, for a
/// background process that kept its pipes open.
const DRAIN: Duration = Duration::from_millis(200);

/// Clear this thread's ambient and inheritable capabilities, so nothing
/// started later keeps them across `execve`. Called by `main` before any
/// other thread exists: threads inherit their creator's sets.
///
/// Under the systemd unit the daemon holds `CAP_BPF` and friends as ambient
/// capabilities, which an unprivileged `execve` would pass straight to the
/// hook. The daemon's own effective and permitted sets are untouched.
pub fn drop_inheritable_caps() -> Result<(), String> {
    caps::clear(None, caps::CapSet::Ambient)
        .map_err(|e| format!("cannot clear ambient capabilities: {e}"))?;
    caps::clear(None, caps::CapSet::Inheritable)
        .map_err(|e| format!("cannot clear inheritable capabilities: {e}"))
}

/// This thread's ambient set is empty, as far as `/proc` says.
fn ambient_clear() -> Result<(), String> {
    let status = std::fs::read_to_string("/proc/thread-self/status")
        .map_err(|e| format!("cannot read /proc/thread-self/status: {e}"))?;
    match blackbox_core::caps::ambient(&status) {
        Some(set) if set.0 != 0 => Err(format!(
            "ambient capabilities {:#x} are set and would pass to the hook",
            set.0
        )),
        _ => Ok(()),
    }
}

/// Clears [`BUSY`] when the hook thread ends, panics included.
struct Busy;

impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::SeqCst);
    }
}

/// Start the hook for a dump just written, if one is configured. Returns
/// at once; never blocks on the command.
pub fn after_dump(runtime: &SharedRuntime, dump: &Path, reason: &str, detail: Option<&str>) {
    let cfg = lock_runtime(runtime).config().hook.clone();
    if !cfg.enabled() || stop_requested() {
        return;
    }
    let dump = std::path::absolute(dump).unwrap_or_else(|_| dump.to_path_buf());
    // Held from the busy check until the new handle is stored, so the slot
    // always holds the newest hook thread, and the one it replaces has
    // finished (it cleared BUSY on its way out): joining it cannot wait.
    let mut slot = THREAD.lock().unwrap_or_else(|e| e.into_inner());
    if BUSY
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        drop(slot);
        eprintln!(
            "blackboxd: hook still running; not run for {}",
            dump.display()
        );
        if let Some(status) = lock_runtime(runtime).hook_status_mut() {
            status.note_skipped();
        }
        return;
    }
    let busy = Busy;
    if let Some(previous) = slot.take() {
        let _ = previous.join();
    }
    if let Some(status) = lock_runtime(runtime).hook_status_mut() {
        status.note_started();
    }
    let owner = nix::unistd::geteuid().as_raw();
    let (reason, detail) = (reason.to_string(), detail.map(str::to_string));
    let thread_runtime = runtime.clone();
    let thread_dump = dump.clone();
    let spawned = thread::Builder::new()
        .name("dump-hook".into())
        .spawn(move || {
            let _busy = busy;
            let outcome = run(&cfg, owner, &thread_dump, &reason, detail.as_deref());
            finish(&thread_runtime, &thread_dump, &outcome);
        });
    match spawned {
        Ok(handle) => *slot = Some(handle),
        // The closure, and with it `busy`, was dropped with the error.
        Err(err) => {
            drop(slot);
            finish(runtime, &dump, &Outcome::Failed(err.to_string()));
        }
    }
}

/// Wait for a running hook. The hook thread sees the stop flag within one
/// tick and kills its command, so this is bounded.
pub fn shutdown() {
    let handle = THREAD.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(handle) = handle {
        let _ = handle.join();
    }
}

fn finish(runtime: &SharedRuntime, dump: &Path, outcome: &Outcome) {
    if outcome.success() {
        eprintln!("blackboxd: hook {outcome} for {}", dump.display());
    } else {
        eprintln!("blackboxd: hook FAILED, {outcome}, for {}", dump.display());
    }
    if let Some(status) = lock_runtime(runtime).hook_status_mut() {
        status.note_finished(outcome, dump, crate::runtime::unix_now_ns());
    }
}

fn run(cfg: &HookConfig, owner: u32, dump: &Path, reason: &str, detail: Option<&str>) -> Outcome {
    let Some(program) = cfg.program() else {
        return Outcome::Refused("no command".into());
    };
    // Again, not just at startup: the file may have changed since.
    let resolved = match check_program(program, owner) {
        Ok(resolved) => resolved,
        Err(why) => return Outcome::Refused(why),
    };
    if let Err(why) = ambient_clear() {
        return Outcome::Refused(why);
    }
    let mut command = Command::new(&resolved);
    command
        .arg0(program)
        .args(&cfg.command[1..])
        .arg(dump)
        .env_clear()
        .envs(environment(dump, reason, detail))
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Its own group, so the timeout kills what it started too.
        .process_group(0);
    let child = match spawn_retrying(&mut command) {
        Ok(child) => child,
        Err(err) => return Outcome::Failed(format!("{}: {err}", resolved.display())),
    };
    supervise(child, Duration::from_millis(cfg.timeout_ms), cfg.timeout_ms)
}

/// `spawn`, retried briefly on `ETXTBSY`: exec fails while any process
/// holds the program open for writing, which includes a child forked
/// elsewhere in this process in the instant before its own exec closes the
/// inherited descriptor, or an admin replacing the script right then.
fn spawn_retrying(command: &mut Command) -> std::io::Result<Child> {
    const ETXTBSY: i32 = 26;
    let mut tries = 0;
    loop {
        match command.spawn() {
            Err(err) if err.raw_os_error() == Some(ETXTBSY) && tries < 20 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            other => return other,
        }
    }
}

/// Wait for `child`, reading its output, killing its process group at
/// `timeout` or shutdown. Always reaps it.
fn supervise(mut child: Child, timeout: Duration, timeout_ms: u64) -> Outcome {
    let deadline = Instant::now() + timeout;
    let mut pipes = Pipes {
        stdout: child.stdout.take(),
        stderr: child.stderr.take(),
        out: CappedOutput::default(),
        err: CappedOutput::default(),
    };
    let outcome = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                break match (status.code(), status.signal()) {
                    (Some(code), _) => Outcome::Exited(code),
                    (None, Some(sig)) => Outcome::Signaled(sig),
                    (None, None) => Outcome::Failed(format!("unknown exit status {status:?}")),
                };
            }
            Ok(None) => {}
            Err(err) => {
                kill_group(&mut child);
                break Outcome::Failed(format!("cannot wait for the hook: {err}"));
            }
        }
        if stop_requested() {
            kill_group(&mut child);
            break Outcome::Stopped;
        }
        if Instant::now() >= deadline {
            kill_group(&mut child);
            break Outcome::TimedOut(timeout_ms);
        }
        pipes.pump(TICK_MS);
    };
    // What was written just before the exit; bounded, since something the
    // command left running may hold the pipes open.
    let drain_until = Instant::now() + DRAIN;
    while pipes.open() && Instant::now() < drain_until {
        pipes.pump(TICK_MS);
    }
    for (name, output) in [("stdout", &pipes.out), ("stderr", &pipes.err)] {
        if !output.is_empty() {
            eprintln!("blackboxd: hook {name}: {}", output.render());
        }
    }
    outcome
}

/// SIGKILL the process group (and the child itself, in case it left the
/// group), then reap the child.
fn kill_group(child: &mut Child) {
    if let Ok(pid) = i32::try_from(child.id()) {
        let _ = killpg(Pid::from_raw(pid), Signal::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

struct Pipes {
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    out: CappedOutput,
    err: CappedOutput,
}

impl Pipes {
    fn open(&self) -> bool {
        self.stdout.is_some() || self.stderr.is_some()
    }

    /// Wait up to `timeout_ms` for output and read what is there. A pipe
    /// at end of file or failing is closed.
    fn pump(&mut self, timeout_ms: u16) {
        if !self.open() {
            thread::sleep(Duration::from_millis(timeout_ms.into()));
            return;
        }
        let (out_ready, err_ready) = {
            let mut fds = Vec::with_capacity(2);
            if let Some(p) = &self.stdout {
                fds.push(PollFd::new(p.as_fd(), PollFlags::POLLIN));
            }
            if let Some(p) = &self.stderr {
                fds.push(PollFd::new(p.as_fd(), PollFlags::POLLIN));
            }
            if poll(&mut fds, timeout_ms).is_err() {
                return; // EINTR; the caller loops
            }
            let ready: Vec<bool> = fds
                .iter()
                .map(|fd| fd.revents().is_some_and(|r| !r.is_empty()))
                .collect();
            match (self.stdout.is_some(), self.stderr.is_some()) {
                (true, true) => (ready[0], ready[1]),
                (true, false) => (ready[0], false),
                (false, _) => (false, ready[0]),
            }
        };
        // poll said readable or hung up, so one read does not block.
        if out_ready && !read_once(self.stdout.as_mut(), &mut self.out) {
            self.stdout = None;
        }
        if err_ready && !read_once(self.stderr.as_mut(), &mut self.err) {
            self.stderr = None;
        }
    }
}

/// Read once into `into`; false at end of file or on error.
fn read_once(pipe: Option<&mut impl Read>, into: &mut CappedOutput) -> bool {
    let Some(pipe) = pipe else { return false };
    let mut buf = [0u8; 4096];
    match pipe.read(&mut buf) {
        Ok(0) => false,
        Ok(n) => {
            into.push(&buf[..n]);
            true
        }
        Err(err) => err.kind() == std::io::ErrorKind::Interrupted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn script(tag: &str, body: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("bbd-hook-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.canonicalize().unwrap().join("hook");
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn cfg(path: &Path, args: &[&str], timeout_ms: u64) -> HookConfig {
        let mut command = vec![path.display().to_string()];
        command.extend(args.iter().map(|s| s.to_string()));
        HookConfig {
            command,
            timeout_ms,
        }
    }

    fn owner(path: &Path) -> u32 {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(path).unwrap().uid()
    }

    fn ancestors_usable(path: &Path) -> bool {
        check_program(path, owner(path)).is_ok()
    }

    #[test]
    fn runs_with_the_dump_path_last_and_a_minimal_environment() {
        let out = std::env::temp_dir().join(format!("bbd-hook-out-{}", std::process::id()));
        let path = script(
            "env",
            &format!(
                "printf '%s|' \"$@\" > {out}; echo >> {out}; env | sort >> {out}; echo 'to stdout'; exit 3",
                out = out.display()
            ),
        );
        if !ancestors_usable(&path) {
            return; // a temp dir this test cannot vouch for
        }
        let outcome = run(
            &cfg(&path, &["a b", "$HOME;x"], 5_000),
            owner(&path),
            Path::new("/d/blackbox-1.json"),
            "manual",
            Some("requested via CLI"),
        );
        assert_eq!(outcome, Outcome::Exited(3));
        let text = fs::read_to_string(&out).unwrap();
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some("a b|$HOME;x|/d/blackbox-1.json|"));
        // The shell itself adds PWD and the like.
        let shell_own = ["PWD=", "OLDPWD=", "SHLVL=", "_="];
        let env: Vec<&str> = lines
            .filter(|l| !shell_own.iter().any(|p| l.starts_with(p)))
            .collect();
        assert_eq!(
            env,
            [
                "BLACKBOX_DUMP_PATH=/d/blackbox-1.json",
                "BLACKBOX_TRIGGER=manual",
                "BLACKBOX_TRIGGER_DETAIL=requested via CLI",
                &format!("PATH={}", blackbox_core::hook::HOOK_PATH),
            ]
        );
        let _ = fs::remove_file(&out);
    }

    #[test]
    fn a_hanging_hook_and_its_children_are_killed_at_the_timeout() {
        let pidfile = std::env::temp_dir().join(format!("bbd-hook-pid-{}", std::process::id()));
        let path = script(
            "hang",
            &format!(
                "sleep 30 & echo $! > {}; echo started; wait",
                pidfile.display()
            ),
        );
        if !ancestors_usable(&path) {
            return;
        }
        let started = Instant::now();
        let outcome = run(
            &cfg(&path, &[], 300),
            owner(&path),
            Path::new("/d/x.json"),
            "manual",
            None,
        );
        assert_eq!(outcome, Outcome::TimedOut(300));
        assert!(started.elapsed() < Duration::from_secs(5));
        let pid: i32 = fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // The background sleep was in the group: gone, or a zombie waiting
        // for init (it is not our child).
        thread::sleep(Duration::from_millis(100));
        let state = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        assert!(
            state.is_empty() || state.contains(") Z"),
            "grandchild survived: {state}"
        );
        let _ = fs::remove_file(&pidfile);
    }

    #[test]
    fn an_unsafe_program_is_refused_before_it_runs() {
        let path = script("open", "exit 0");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap();
        let outcome = run(
            &cfg(&path, &[], 1000),
            owner(&path),
            Path::new("/d"),
            "manual",
            None,
        );
        assert!(
            matches!(outcome, Outcome::Refused(ref why) if why.contains("writable")),
            "{outcome:?}"
        );
    }
}
