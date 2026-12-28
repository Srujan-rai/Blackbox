//! The post-dump hook (`[hook]`): a local command run after every dump the
//! daemon writes, with the dump's path as its last argument.
//!
//! Everything here is the part that needs no process: validating the
//! config, checking the program file, building the environment, capping and
//! escaping what the command prints, and keeping the counters `status`
//! shows. Starting, watching and killing the process is the daemon's
//! (`blackboxd::hook`).

use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::event::printable;
use crate::ipc::HookStatus;

/// Default and bounds of `[hook].timeout_ms`.
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const MAX_TIMEOUT_MS: u64 = 600_000;
/// Most entries `[hook].command` may have, and the longest one in bytes.
pub const MAX_ARGS: usize = 64;
pub const MAX_ARG_BYTES: usize = 4096;
/// Bytes kept from each of the command's stdout and stderr for the log.
pub const OUTPUT_CAP: usize = 4096;
/// The only search path the command sees.
pub const HOOK_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// `[hook]`. Off unless `command` is set.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HookConfig {
    /// Program and arguments, never interpreted by a shell. The first entry
    /// must be an absolute path. The dump's path is appended.
    pub command: Vec<String>,
    /// How long the command may run before its whole process group is
    /// killed.
    pub timeout_ms: u64,
}

impl Default for HookConfig {
    fn default() -> Self {
        Self {
            command: Vec::new(),
            timeout_ms: DEFAULT_TIMEOUT_MS,
        }
    }
}

impl HookConfig {
    pub fn enabled(&self) -> bool {
        !self.command.is_empty()
    }

    /// The program, when enabled.
    pub fn program(&self) -> Option<&Path> {
        self.command.first().map(Path::new)
    }

    /// Checks that need no file system. The timeout is checked even when
    /// the hook is off, like `[latency]`.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(format!(
                "hook.timeout_ms {} outside {MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS}",
                self.timeout_ms
            ));
        }
        if self.command.len() > MAX_ARGS {
            return Err(format!("hook.command has more than {MAX_ARGS} entries"));
        }
        if let Some(bad) = self
            .command
            .iter()
            .find(|a| a.contains('\0') || a.len() > MAX_ARG_BYTES)
        {
            return Err(format!(
                "hook.command entry {:?} contains a NUL byte or is longer than \
                 {MAX_ARG_BYTES} bytes",
                printable(bad)
            ));
        }
        if let Some(program) = self.command.first() {
            if !Path::new(program).is_absolute() {
                return Err(format!(
                    "hook.command program {:?} must be an absolute path (no PATH search, \
                     no shell)",
                    printable(program)
                ));
            }
        }
        Ok(())
    }
}

/// What a check needs to know about one file or directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileFacts {
    pub mode: u32,
    pub uid: u32,
    pub is_file: bool,
    pub is_dir: bool,
}

impl FileFacts {
    fn of(meta: &fs::Metadata) -> Self {
        Self {
            mode: meta.mode(),
            uid: meta.uid(),
            is_file: meta.is_file(),
            is_dir: meta.is_dir(),
        }
    }
}

/// The program file itself: a regular, executable file of root or `owner`
/// (the daemon's effective uid) that only its owner can change.
pub fn judge_program(path: &Path, facts: FileFacts, owner: u32) -> Result<(), String> {
    let shown = path.display();
    if !facts.is_file {
        return Err(format!("{shown} is not a regular file"));
    }
    if facts.mode & 0o022 != 0 {
        return Err(format!("{shown} is writable by group or others"));
    }
    if facts.uid != 0 && facts.uid != owner {
        return Err(format!(
            "{shown} belongs to uid {}, neither root nor this daemon (uid {owner})",
            facts.uid
        ));
    }
    if facts.mode & 0o111 == 0 {
        return Err(format!("{shown} is not executable"));
    }
    Ok(())
}

/// A directory above the program: anyone who could rename an entry in it
/// could swap the program, so it must be root's or `owner`'s and not
/// writable by group or others, unless sticky (like `/tmp`).
pub fn judge_ancestor(path: &Path, facts: FileFacts, owner: u32) -> Result<(), String> {
    let shown = path.display();
    if !facts.is_dir {
        return Err(format!("{shown} is not a directory"));
    }
    let sticky = facts.mode & 0o1000 != 0;
    if facts.mode & 0o022 != 0 && !sticky {
        return Err(format!("{shown} is writable by group or others"));
    }
    if facts.uid != 0 && facts.uid != owner {
        return Err(format!(
            "{shown} belongs to uid {}, neither root nor this daemon (uid {owner})",
            facts.uid
        ));
    }
    Ok(())
}

/// Check `program` and every directory above it. The path must already be
/// canonical (no symlink anywhere in it, no `..`): a symlink in the
/// configured path could be swapped between this check and the `execve`
/// by whoever owns it, so only a path whose every component is checked
/// here is accepted. Returns the path to execute. Called at startup and
/// again before every run, since the file can change in between.
pub fn check_program(program: &Path, owner: u32) -> Result<PathBuf, String> {
    if !program.is_absolute() {
        return Err(format!("{} is not an absolute path", program.display()));
    }
    let resolved = fs::canonicalize(program)
        .map_err(|e| format!("cannot resolve {}: {e}", program.display()))?;
    if resolved != program {
        return Err(format!(
            "{} is not a canonical path (it resolves to {}); name the file itself, \
             with no symlink or .. in the path",
            program.display(),
            resolved.display()
        ));
    }
    let meta = fs::symlink_metadata(program)
        .map_err(|e| format!("cannot stat {}: {e}", program.display()))?;
    judge_program(program, FileFacts::of(&meta), owner)?;
    for ancestor in program.ancestors().skip(1) {
        let meta = fs::symlink_metadata(ancestor)
            .map_err(|e| format!("cannot stat {}: {e}", ancestor.display()))?;
        judge_ancestor(ancestor, FileFacts::of(&meta), owner)?;
    }
    Ok(program.to_path_buf())
}

/// The command's whole environment: a fixed `PATH` and what the dump is.
/// Nothing of the daemon's own environment is passed on.
pub fn environment(
    dump_path: &Path,
    reason: &str,
    detail: Option<&str>,
) -> Vec<(&'static str, OsString)> {
    let mut env = vec![
        ("PATH", OsString::from(HOOK_PATH)),
        ("BLACKBOX_DUMP_PATH", dump_path.as_os_str().to_owned()),
        ("BLACKBOX_TRIGGER", OsString::from(reason)),
    ];
    if let Some(detail) = detail {
        env.push(("BLACKBOX_TRIGGER_DETAIL", OsString::from(detail)));
    }
    env
}

/// The first [`OUTPUT_CAP`] bytes of one output stream; the rest is only
/// counted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CappedOutput {
    kept: Vec<u8>,
    dropped: u64,
}

impl CappedOutput {
    pub fn push(&mut self, bytes: &[u8]) {
        let room = OUTPUT_CAP.saturating_sub(self.kept.len());
        let take = room.min(bytes.len());
        self.kept.extend_from_slice(&bytes[..take]);
        self.dropped += (bytes.len() - take) as u64;
    }

    pub fn is_empty(&self) -> bool {
        self.kept.is_empty() && self.dropped == 0
    }

    /// One log line: invalid UTF-8 replaced, control and invisible
    /// characters (newlines and terminal escapes included) escaped, so a
    /// hostile command cannot forge log lines or drive the terminal of
    /// whoever reads the log.
    pub fn render(&self) -> String {
        let text = String::from_utf8_lossy(&self.kept);
        let mut line = printable(text.trim_end()).into_owned();
        if self.dropped > 0 {
            line.push_str(&format!(" [{} more bytes not kept]", self.dropped));
        }
        line
    }
}

/// How one run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Exited(i32),
    Signaled(i32),
    /// Ran past `timeout_ms`; its process group was killed.
    TimedOut(u64),
    /// The daemon stopped while it ran; its process group was killed.
    Stopped,
    /// Not started: the program failed its checks.
    Refused(String),
    /// Could not be started or waited for.
    Failed(String),
}

impl Outcome {
    pub fn success(&self) -> bool {
        matches!(self, Outcome::Exited(0))
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Exited(code) => write!(f, "exited with status {code}"),
            Outcome::Signaled(sig) => write!(f, "killed by signal {sig}"),
            Outcome::TimedOut(ms) => write!(f, "killed after the {ms} ms timeout"),
            Outcome::Stopped => write!(f, "killed at daemon shutdown"),
            Outcome::Refused(why) => write!(f, "not run: {}", printable(why)),
            Outcome::Failed(why) => write!(f, "failed to run: {}", printable(why)),
        }
    }
}

impl HookStatus {
    pub fn new(cfg: &HookConfig) -> Self {
        Self {
            command: cfg.command.clone(),
            timeout_ms: cfg.timeout_ms,
            ..Self::default()
        }
    }

    /// What a caller who may not dump sees: the program and how many
    /// arguments follow it (they may name hosts, keys or tokens), and not
    /// which dump the last run was given.
    pub fn redacted(&self) -> Self {
        Self {
            command: self.command.iter().take(1).cloned().collect(),
            hidden_args: self.command.len().saturating_sub(1) as u64,
            last_dump: None,
            ..self.clone()
        }
    }

    pub fn note_started(&mut self) {
        self.running = true;
    }

    pub fn note_skipped(&mut self) {
        self.skipped += 1;
    }

    pub fn note_finished(&mut self, outcome: &Outcome, dump_path: &Path, unix_ns: u64) {
        self.running = false;
        self.runs += 1;
        if !outcome.success() {
            self.failures += 1;
        }
        self.last_outcome = Some(outcome.to_string());
        self.last_dump = Some(dump_path.display().to_string());
        self.last_unix_ns = Some(unix_ns);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn cfg(command: &[&str]) -> HookConfig {
        HookConfig {
            command: command.iter().map(|s| s.to_string()).collect(),
            ..HookConfig::default()
        }
    }

    #[test]
    fn off_by_default_and_validated() {
        let c = HookConfig::default();
        assert!(!c.enabled() && c.validate().is_ok());
        assert_eq!(c.timeout_ms, DEFAULT_TIMEOUT_MS);
        assert!(cfg(&["/usr/local/bin/ship", "--to", "a b; rm -rf /"])
            .validate()
            .is_ok());
        for bad in [
            cfg(&["ship"]),
            cfg(&["./ship"]),
            cfg(&["/bin/ship\0x"]),
            cfg(&["/bin/ship", "a\0b"]),
            cfg(&["/bin/ship", &"x".repeat(MAX_ARG_BYTES + 1)]),
            cfg(&vec!["/bin/ship"; MAX_ARGS + 1]),
            HookConfig {
                timeout_ms: MIN_TIMEOUT_MS - 1,
                ..HookConfig::default()
            },
            HookConfig {
                timeout_ms: MAX_TIMEOUT_MS + 1,
                ..HookConfig::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?} should be rejected");
        }
    }

    fn facts(mode: u32, uid: u32, is_file: bool) -> FileFacts {
        FileFacts {
            mode,
            uid,
            is_file,
            is_dir: !is_file,
        }
    }

    #[test]
    fn program_must_be_owned_unwritable_and_executable() {
        let p = Path::new("/x");
        assert!(judge_program(p, facts(0o100755, 0, true), 1000).is_ok());
        assert!(judge_program(p, facts(0o100700, 1000, true), 1000).is_ok());
        let refused = |f| judge_program(p, f, 1000).unwrap_err();
        assert!(refused(facts(0o040755, 0, false)).contains("not a regular file"));
        assert!(refused(facts(0o100775, 0, true)).contains("writable"));
        assert!(refused(facts(0o100757, 0, true)).contains("writable"));
        assert!(refused(facts(0o100755, 1001, true)).contains("uid 1001"));
        assert!(refused(facts(0o100644, 0, true)).contains("not executable"));
    }

    #[test]
    fn ancestors_may_be_sticky_but_not_open() {
        let p = Path::new("/d");
        assert!(judge_ancestor(p, facts(0o040755, 0, false), 1000).is_ok());
        assert!(judge_ancestor(p, facts(0o041777, 0, false), 1000).is_ok());
        assert!(judge_ancestor(p, facts(0o040777, 0, false), 1000).is_err());
        assert!(judge_ancestor(p, facts(0o040775, 1000, false), 1000).is_err());
        assert!(judge_ancestor(p, facts(0o040755, 1001, false), 1000).is_err());
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("bbh-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir.canonicalize().unwrap()
    }

    #[test]
    fn check_program_wants_a_canonical_path_and_rechecks_the_file() {
        let dir = scratch("check");
        let owner = fs::metadata(&dir).unwrap().uid();
        let program = dir.join("ship");
        fs::write(&program, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        let ancestors_ok = dir.ancestors().all(|a| {
            let m = fs::symlink_metadata(a).unwrap();
            judge_ancestor(a, FileFacts::of(&m), owner).is_ok()
        });
        if ancestors_ok {
            assert_eq!(check_program(&program, owner).unwrap(), program);
        }
        // A symlink to the program, or to a directory above it, could be
        // swapped after the check: refused even though the target is fine.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&program, &link).unwrap();
        assert!(check_program(&link, owner)
            .unwrap_err()
            .contains("not a canonical path"));
        let dir_link = dir.join("dirlink");
        std::os::unix::fs::symlink(&dir, &dir_link).unwrap();
        assert!(check_program(&dir_link.join("ship"), owner)
            .unwrap_err()
            .contains("not a canonical path"));
        let dotdot = dir.join("sub");
        fs::create_dir(&dotdot).unwrap();
        assert!(check_program(&dotdot.join("../ship"), owner)
            .unwrap_err()
            .contains("not a canonical path"));
        fs::set_permissions(&program, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(check_program(&program, owner)
            .unwrap_err()
            .contains("writable"));
        assert!(check_program(&dir.join("missing"), owner).is_err());
        assert!(check_program(Path::new("ship"), owner).is_err());
        assert!(check_program(&dir, owner)
            .unwrap_err()
            .contains("not a regular file"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn environment_is_minimal() {
        let env = environment(Path::new("/d/blackbox-1.json"), "psi_cpu", Some("cpu 90%"));
        let names: Vec<_> = env.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            names,
            [
                "PATH",
                "BLACKBOX_DUMP_PATH",
                "BLACKBOX_TRIGGER",
                "BLACKBOX_TRIGGER_DETAIL"
            ]
        );
        assert_eq!(env[1].1, "/d/blackbox-1.json");
        assert_eq!(env[2].1, "psi_cpu");
        assert_eq!(environment(Path::new("/d"), "manual", None).len(), 3);
    }

    #[test]
    fn output_is_capped_and_escaped() {
        let mut out = CappedOutput::default();
        assert!(out.is_empty());
        out.push(b"line one\n\x1b[31mred\x1b]0;title\x07\n");
        assert_eq!(out.render(), r"line one\n\u{1b}[31mred\u{1b}]0;title\u{7}");
        let mut big = CappedOutput::default();
        big.push(&vec![b'a'; OUTPUT_CAP - 1]);
        big.push(b"bcd");
        let line = big.render();
        assert!(line.starts_with("aaa") && line.contains('b') && !line.contains('c'));
        assert!(line.ends_with(" [2 more bytes not kept]"), "{line}");
        let mut bad = CappedOutput::default();
        bad.push(b"\xff\xfeok");
        assert_eq!(bad.render(), "\u{fffd}\u{fffd}ok");
    }

    #[test]
    fn redacted_status_keeps_only_the_program_and_an_argument_count() {
        let mut s = HookStatus::new(&cfg(&["/bin/ship", "--token", "s3cret"]));
        s.note_finished(&Outcome::Exited(0), Path::new("/d/a.json"), 5);
        let r = s.redacted();
        assert_eq!(r.command, ["/bin/ship"]);
        assert_eq!(r.hidden_args, 2);
        assert_eq!(r.last_dump, None);
        assert_eq!(
            (r.runs, r.last_outcome.clone()),
            (1, s.last_outcome.clone())
        );
        let text = serde_json::to_string(&r).unwrap();
        assert!(
            !text.contains("s3cret") && !text.contains("a.json"),
            "{text}"
        );
        assert_eq!(
            HookStatus::new(&cfg(&["/bin/ship"])).redacted().hidden_args,
            0
        );
    }

    #[test]
    fn status_counts_runs_failures_and_skips() {
        let mut s = HookStatus::new(&cfg(&["/bin/ship"]));
        s.note_started();
        assert!(s.running);
        s.note_finished(&Outcome::Exited(0), Path::new("/d/a.json"), 5);
        s.note_skipped();
        s.note_started();
        s.note_finished(&Outcome::TimedOut(100), Path::new("/d/b.json"), 6);
        assert!(!s.running);
        assert_eq!((s.runs, s.failures, s.skipped), (2, 1, 1));
        assert_eq!(
            s.last_outcome.as_deref(),
            Some("killed after the 100 ms timeout")
        );
        assert_eq!(s.last_dump.as_deref(), Some("/d/b.json"));
        assert_eq!(
            Outcome::Refused("x\x1by".into()).to_string(),
            "not run: x\\u{1b}y"
        );
    }
}
