//! The metrics thread (`[metrics]`): every interval, copy the counters out
//! of the runtime (under the lock, a plain copy), then compute percentiles,
//! format and write the node_exporter textfile with no lock held. The format
//! lives in [`blackbox_core::metrics`].
//!
//! A failed write never stops recording: it is logged once, shown in
//! `blackbox status`, and retried on the next interval.
//!
//! The file is written by a root-capable daemon into a directory it may not
//! own, so every write checks the path (the journal's ownership rule, with
//! the last directory relaxed), then opens the directory once with
//! `O_DIRECTORY | O_NOFOLLOW` and does the create, rename and unlink relative
//! to that descriptor: a directory swapped after the check is never written.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use blackbox_core::ipc::MetricsStatus;
use blackbox_core::metrics::{render, RunqWindow};
use nix::errno::Errno;
use nix::fcntl::{renameat, AtFlags, OFlag};
use nix::sys::stat::{fstatat, SFlag};
use nix::unistd::{unlinkat, UnlinkatFlags};

use crate::collect::{lock_runtime, sleep_until_stop, stop_requested, SharedRuntime};

/// node_exporter runs as its own user and must be able to read the file.
const TEXTFILE_MODE: u32 = 0o644;

/// Device and inode of a file this process put in place.
pub type FileId = (u64, u64);

/// Start the metrics thread if `[metrics].textfile` is set.
pub fn spawn(runtime: &SharedRuntime) -> anyhow::Result<Option<thread::JoinHandle<()>>> {
    let cfg = lock_runtime(runtime).config().metrics.clone();
    let Some(path) = cfg.textfile else {
        return Ok(None);
    };
    let interval_ms = cfg.interval_ms;
    let runtime = runtime.clone();
    let handle = thread::Builder::new()
        .name("metrics".into())
        .spawn(move || run(runtime, &path, interval_ms))
        .context("spawning metrics thread")?;
    Ok(Some(handle))
}

fn run(runtime: SharedRuntime, path: &Path, interval_ms: u64) {
    eprintln!(
        "blackboxd: writing metrics to {} every {interval_ms}ms",
        path.display()
    );
    let owner = nix::unistd::geteuid().as_raw();
    let mut status = MetricsStatus {
        textfile: path.display().to_string(),
        interval_ms,
        ..Default::default()
    };
    let mut written: Option<FileId> = None;
    let interval = Duration::from_millis(interval_ms);
    while !stop_requested() {
        let (mut snapshot, waits) = {
            let mut rt = lock_runtime(&runtime);
            rt.expire_history();
            rt.metrics_snapshot()
        };
        snapshot.runq = waits.map(RunqWindow::from_waits);
        match write_textfile(path, &render(&snapshot), owner) {
            Ok(id) => {
                written = Some(id);
                if let Some(previous) = status.error.take() {
                    eprintln!("blackboxd: metrics writes recovered (was failing: {previous})");
                }
                status.writes += 1;
                status.last_write_unix_ns = Some(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos() as u64,
                );
            }
            Err(err) => {
                let err = format!("{err:#}");
                if status.error.is_none() {
                    eprintln!(
                        "blackboxd: cannot write metrics; recording continues and the write \
                         is retried every interval: {err}"
                    );
                }
                status.writes_failed += 1;
                status.error = Some(err);
            }
        }
        lock_runtime(&runtime).set_metrics_status(status.clone());
        sleep_until_stop(interval);
    }
    // A stopped daemon must not leave numbers that look live behind, but it
    // removes only the file it wrote itself, after checking the path again.
    if let Some(id) = written {
        if let Err(err) = remove_written(path, owner, id) {
            eprintln!("blackboxd: left the metrics file in place: {err:#}");
        }
    }
    eprintln!("blackboxd: metrics stopped");
}

/// Group- or other-writable and not sticky. In a sticky directory (like
/// `/tmp`) only an entry's owner may rename or delete it.
fn shared_writable(mode: u32) -> bool {
    mode & 0o022 != 0 && mode & 0o1000 == 0
}

/// Every ancestor of `dir` (not `dir` itself) must belong to root or
/// `owner` and must not be shared-writable, so no other user can rename one
/// and swap the directory. With `existing_only`, ancestors that do not exist
/// yet are skipped (they are about to be created by this process).
fn check_ancestors(dir: &Path, owner: u32, existing_only: bool) -> io::Result<()> {
    for ancestor in dir.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let meta = match fs::symlink_metadata(ancestor) {
            Ok(meta) => meta,
            Err(e) if existing_only && e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("{}: {e}", ancestor.display()),
                ))
            }
        };
        if shared_writable(meta.mode()) {
            return Err(io::Error::other(format!(
                "{} is writable by group or others and not sticky; refusing to write \
                 metrics below it",
                ancestor.display()
            )));
        }
        if meta.uid() != 0 && meta.uid() != owner {
            return Err(io::Error::other(format!(
                "{} belongs to uid {}, neither root nor this daemon (uid {owner}); \
                 refusing to write metrics below it",
                ancestor.display(),
                meta.uid()
            )));
        }
    }
    Ok(())
}

fn check_leaf(dir: &Path, meta: &fs::Metadata) -> io::Result<()> {
    if meta.file_type().is_symlink() {
        return Err(io::Error::other(format!(
            "{} is a symlink; refusing to write metrics there",
            dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(io::Error::other(format!(
            "{} is not a directory",
            dir.display()
        )));
    }
    if shared_writable(meta.mode()) {
        return Err(io::Error::other(format!(
            "{} is writable by group or others and not sticky; refusing to write metrics \
             there (chmod g-w,o-w, or add the sticky bit: chmod +t)",
            dir.display()
        )));
    }
    Ok(())
}

/// The journal's rule (`blackbox_core::journal::prepare_dir_owned`), with
/// the leaf relaxed for node_exporter setups:
///
/// - every ancestor must belong to root or `owner` and must not be writable
///   by group or others unless sticky;
/// - the directory itself must be a real directory (not a symlink), not
///   writable by group or others unless sticky, and may belong to anyone
///   (a `root:node_exporter` directory, say).
pub fn check_dir_owned(dir: &Path, owner: u32) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", dir.display())))?;
    check_leaf(dir, &meta)?;
    check_ancestors(dir, owner, false)
}

/// A checked metrics directory, held open: every operation is relative to
/// this descriptor, never to the path.
#[derive(Debug)]
pub struct TextfileDir {
    dir: File,
    path: PathBuf,
}

impl TextfileDir {
    /// Check `path`, create it (`0755`, readable by node_exporter) when
    /// `create` and it is missing, check it fully, and open it. Existing
    /// ancestors are checked before anything is created.
    pub fn open(path: &Path, owner: u32, create: bool) -> io::Result<Self> {
        check_ancestors(path, owner, true)?;
        if create && fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(path)
                .map_err(|e| {
                    io::Error::new(e.kind(), format!("creating {}: {e}", path.display()))
                })?;
        }
        check_dir_owned(path, owner)?;
        let checked = fs::symlink_metadata(path)?;
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags((OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC).bits())
            .open(path)
            .map_err(|e| io::Error::new(e.kind(), format!("opening {}: {e}", path.display())))?;
        // What was opened must be what was checked.
        let opened = dir.metadata()?;
        if (opened.dev(), opened.ino()) != (checked.dev(), checked.ino()) {
            return Err(io::Error::other(format!(
                "{} changed while it was being checked",
                path.display()
            )));
        }
        check_leaf(path, &opened)?;
        Ok(Self {
            dir,
            path: path.to_path_buf(),
        })
    }

    fn fd(&self) -> i32 {
        self.dir.as_raw_fd()
    }

    /// Replace `name` with `text` atomically: a fresh temporary file (named
    /// so node_exporter, which reads only `*.prom`, ignores it), created
    /// `O_EXCL | O_NOFOLLOW`, mode `0644`, then renamed over `name` within
    /// this directory. A symlink at `name` is replaced, never followed.
    pub fn write(&self, name: &str, text: &str) -> anyhow::Result<FileId> {
        anyhow::ensure!(
            !name.is_empty() && !name.contains('/') && name != "." && name != "..",
            "bad metrics file name {name:?}"
        );
        let tmp = format!(".{name}.{}.tmp", std::process::id());
        // A leftover from a crash of this same pid (after a reboot, say)
        // would make the create fail. It is only unlinked, never followed.
        match unlinkat(Some(self.fd()), tmp.as_str(), UnlinkatFlags::NoRemoveDir) {
            Ok(()) | Err(Errno::ENOENT) => {}
            Err(e) => {
                return Err(io::Error::from(e))
                    .with_context(|| format!("removing stale {}", self.path.join(&tmp).display()))
            }
        }
        // std opens files only by path, and wrapping a raw descriptor from
        // openat needs `unsafe`. This path resolves through the descriptor
        // held open above, not through the directory's name.
        let via_fd = format!("/proc/self/fd/{}/{tmp}", self.fd());
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC).bits())
            .mode(TEXTFILE_MODE)
            .open(&via_fd)
            .with_context(|| format!("creating {}", self.path.join(&tmp).display()))?;
        let result = (|| -> anyhow::Result<FileId> {
            // The umask may have narrowed the mode; node_exporter must read it.
            file.set_permissions(fs::Permissions::from_mode(TEXTFILE_MODE))?;
            (&file).write_all(text.as_bytes())?;
            let meta = file.metadata()?;
            renameat(Some(self.fd()), tmp.as_str(), Some(self.fd()), name)
                .map_err(io::Error::from)
                .with_context(|| format!("renaming into {}", self.path.join(name).display()))?;
            Ok((meta.dev(), meta.ino()))
        })();
        if result.is_err() {
            let _ = unlinkat(Some(self.fd()), tmp.as_str(), UnlinkatFlags::NoRemoveDir);
        }
        result
    }

    /// Unlink `name` only if it is still the regular file `id` this process
    /// wrote. Returns whether it was removed.
    pub fn remove_if(&self, name: &str, id: FileId) -> io::Result<bool> {
        let st = match fstatat(Some(self.fd()), name, AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::ENOENT) => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let regular =
            SFlag::from_bits_truncate(st.st_mode & SFlag::S_IFMT.bits()) == SFlag::S_IFREG;
        if !regular || (st.st_dev, st.st_ino) != id {
            return Ok(false);
        }
        unlinkat(Some(self.fd()), name, UnlinkatFlags::NoRemoveDir)?;
        Ok(true)
    }
}

fn split(target: &Path) -> anyhow::Result<(&Path, &str)> {
    let dir = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow::anyhow!("{} has no directory", target.display()))?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("{} has no usable file name", target.display()))?;
    Ok((dir, name))
}

/// Check the target's directory (creating it if missing), then replace the
/// file; returns the identity of the file now in place.
pub fn write_textfile(target: &Path, text: &str, owner: u32) -> anyhow::Result<FileId> {
    let (dir, name) = split(target)?;
    TextfileDir::open(dir, owner, true)?.write(name, text)
}

/// Remove `target` if it is still the file `id` this process wrote, after
/// checking its directory again.
pub fn remove_written(target: &Path, owner: u32, id: FileId) -> anyhow::Result<bool> {
    let (dir, name) = split(target)?;
    Ok(TextfileDir::open(dir, owner, false)?.remove_if(name, id)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "blackbox-metrics-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    #[test]
    fn writes_atomically_with_a_readable_mode_and_replaces() {
        let dir = scratch("write");
        let target = dir.join("blackbox.prom");
        write_textfile(&target, "a 1\n", me()).unwrap();
        let id = write_textfile(&target, "a 2\n", me()).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "a 2\n");
        let meta = fs::metadata(&target).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o644);
        assert_eq!((meta.dev(), meta.ino()), id);
        // Nothing but the target is left behind.
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_symlink_at_the_target_is_replaced_not_followed() {
        let dir = scratch("link");
        let victim = dir.join("victim");
        fs::write(&victim, "keep").unwrap();
        let target = dir.join("blackbox.prom");
        std::os::unix::fs::symlink(&victim, &target).unwrap();
        write_textfile(&target, "a 1\n", me()).unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        assert!(fs::symlink_metadata(&target).unwrap().is_file());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_stale_temp_name_is_unlinked_not_followed() {
        let dir = scratch("stale");
        let victim = dir.join("victim");
        fs::write(&victim, "keep").unwrap();
        let tmp = dir.join(format!(".blackbox.prom.{}.tmp", std::process::id()));
        std::os::unix::fs::symlink(&victim, &tmp).unwrap();
        write_textfile(&dir.join("blackbox.prom"), "a 1\n", me()).unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        assert!(fs::symlink_metadata(&tmp).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unsafe_directories_are_refused() {
        let dir = scratch("perm");
        let open = dir.join("open");
        fs::create_dir(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
        let err = write_textfile(&open.join("blackbox.prom"), "a 1\n", me()).unwrap_err();
        assert!(
            err.to_string().contains("writable by group or others"),
            "{err}"
        );

        // A group-writable leaf is refused too, unless sticky.
        let group = dir.join("group");
        fs::create_dir(&group).unwrap();
        fs::set_permissions(&group, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(write_textfile(&group.join("blackbox.prom"), "a 1\n", me()).is_err());
        fs::set_permissions(&group, fs::Permissions::from_mode(0o1775)).unwrap();
        write_textfile(&group.join("blackbox.prom"), "a 1\n", me()).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o1777)).unwrap();
        write_textfile(&open.join("blackbox.prom"), "a 1\n", me()).unwrap();

        let link = dir.join("link");
        std::os::unix::fs::symlink(&group, &link).unwrap();
        let err = write_textfile(&link.join("blackbox.prom"), "a 1\n", me()).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");

        // A missing directory is created, readable by node_exporter.
        write_textfile(&dir.join("new/blackbox.prom"), "a 1\n", me()).unwrap();
        let mode = fs::metadata(dir.join("new")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_group_writable_ancestor_is_refused_even_when_the_leaf_is_safe() {
        let dir = scratch("ancestor");
        let parent = dir.join("shared");
        let leaf = parent.join("metrics");
        fs::create_dir_all(&leaf).unwrap();
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o775)).unwrap();
        let err = write_textfile(&leaf.join("blackbox.prom"), "a 1\n", me()).unwrap_err();
        assert!(err.to_string().contains("shared is writable"), "{err}");
        // Sticky is the exception, as for /tmp.
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o1775)).unwrap();
        write_textfile(&leaf.join("blackbox.prom"), "a 1\n", me()).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nothing_is_created_below_an_unsafe_ancestor() {
        let dir = scratch("create");
        let parent = dir.join("shared");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();
        let missing = parent.join("a/b");
        assert!(write_textfile(&missing.join("blackbox.prom"), "a 1\n", me()).is_err());
        assert!(
            fs::symlink_metadata(parent.join("a")).is_err(),
            "created anyway"
        );
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_ancestor_owned_by_another_uid_is_refused_but_a_leaf_may_be() {
        // Pretend the daemon is a different uid: the scratch directories,
        // owned by the test's real uid, then belong to "another user".
        let other = me().wrapping_add(1);
        let dir = scratch("owner");
        let leaf = dir.join("metrics");
        fs::create_dir(&leaf).unwrap();
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o755)).unwrap();
        let err = check_dir_owned(&leaf, other).unwrap_err();
        assert!(
            err.to_string().contains("neither root nor this daemon"),
            "{err}"
        );
        assert!(write_textfile(&leaf.join("blackbox.prom"), "a 1\n", other).is_err());
        // The scratch directory itself sits below root-owned, sticky /tmp.
        if std::env::temp_dir() == Path::new("/tmp") {
            check_dir_owned(&dir, other).unwrap();
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_the_file_this_process_wrote_is_removed() {
        let dir = scratch("remove");
        let target = dir.join("blackbox.prom");
        let id = write_textfile(&target, "a 1\n", me()).unwrap();

        // Someone else's file at the name is left alone.
        let other = dir.join("other");
        fs::write(&other, "theirs").unwrap();
        fs::rename(&other, &target).unwrap();
        assert!(!remove_written(&target, me(), id).unwrap());
        assert_eq!(fs::read_to_string(&target).unwrap(), "theirs");

        // So is a symlink, and the file it points to.
        fs::remove_file(&target).unwrap();
        let id = write_textfile(&target, "a 1\n", me()).unwrap();
        fs::rename(&target, dir.join("mine")).unwrap();
        std::os::unix::fs::symlink(dir.join("mine"), &target).unwrap();
        assert!(!remove_written(&target, me(), id).unwrap());
        assert!(dir.join("mine").exists());

        fs::remove_file(&target).unwrap();
        let id = write_textfile(&target, "a 1\n", me()).unwrap();
        assert!(remove_written(&target, me(), id).unwrap());
        assert!(fs::symlink_metadata(&target).is_err());
        // Already gone: nothing to do.
        assert!(!remove_written(&target, me(), id).unwrap());

        // Not after the directory became unsafe.
        let id = write_textfile(&target, "a 1\n", me()).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(remove_written(&target, me(), id).is_err());
        assert!(target.exists());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn writes_go_to_the_directory_that_was_checked_even_if_swapped() {
        let base = scratch("swap");
        let dir = base.join("metrics");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let handle = TextfileDir::open(&dir, me(), false).unwrap();
        // Swap the directory for another after the check.
        fs::rename(&dir, base.join("moved")).unwrap();
        fs::create_dir(&dir).unwrap();
        handle.write("blackbox.prom", "a 1\n").unwrap();
        assert!(base.join("moved/blackbox.prom").is_file());
        assert!(!dir.join("blackbox.prom").exists());
        fs::remove_dir_all(&base).unwrap();
    }
}
