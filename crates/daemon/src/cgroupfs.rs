//! Turn cgroup v2 IDs into paths.
//!
//! The kernel reports a cgroup by its kernfs ID, which on 64-bit kernels is
//! the inode number of the cgroup's directory under the cgroup2 mount. So a
//! walk of that mount, matching inode numbers, names every cgroup that still
//! exists. One that was removed before the dump keeps only its ID.
//!
//! This runs at dump time with no runtime lock held, and never in the
//! collector: a walk costs a `stat` per cgroup.

use blackbox_core::dump::CgroupName;
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Directories visited before the walk gives up, so a host with an absurd
/// number of cgroups cannot make a dump arbitrarily slow.
const MAX_DIRS: usize = 100_000;

/// Where cgroup2 is mounted, from `/proc/self/mountinfo`.
pub fn v2_mount() -> Option<PathBuf> {
    let info = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    mount_from(&info)
}

pub fn v2_mounted() -> bool {
    v2_mount().is_some()
}

/// The first cgroup2 mount point in mountinfo text. A line is
/// `id parent dev root mountpoint options [optional...] - fstype source ...`.
fn mount_from(info: &str) -> Option<PathBuf> {
    info.lines().find_map(|line| {
        let (left, right) = line.split_once(" - ")?;
        if right.split(' ').next()? != "cgroup2" {
            return None;
        }
        left.split(' ').nth(4).map(|p| PathBuf::from(unescape(p)))
    })
}

/// mountinfo escapes space, tab, newline and backslash as octal (`\040`).
fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let octal = bytes.get(i + 1..i + 4).and_then(|d| {
            let s = std::str::from_utf8(d).ok()?;
            u8::from_str_radix(s, 8).ok()
        });
        match (bytes[i], octal) {
            (b'\\', Some(b)) => {
                out.push(b);
                i += 4;
            }
            (b, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// IDs of the configured paths that exist now, and the paths that do not.
/// A path is relative to the cgroup2 mount; config validation has already
/// rejected `.`, `..` and the root.
pub fn resolve(paths: &[String]) -> (Vec<u64>, Vec<String>) {
    resolve_in(v2_mount().as_deref(), paths)
}

fn resolve_in(root: Option<&Path>, paths: &[String]) -> (Vec<u64>, Vec<String>) {
    let mut ids = Vec::new();
    let mut missing = Vec::new();
    for path in paths {
        let found = root.and_then(|root| {
            let meta = std::fs::symlink_metadata(root.join(path.trim_start_matches('/'))).ok()?;
            meta.is_dir().then(|| meta.ino())
        });
        match found {
            Some(id) => ids.push(id),
            None => missing.push(path.clone()),
        }
    }
    ids.sort_unstable();
    ids.dedup();
    (ids, missing)
}

/// Names for `ids`, sorted by ID. Every ID is listed; those not found under
/// the mount (removed, or no cgroup2 mount at all) get `path: None`.
pub fn names(ids: &[u64]) -> Vec<CgroupName> {
    let found = match v2_mount() {
        Some(root) => walk(&root, ids),
        None => HashMap::new(),
    };
    let mut out: Vec<CgroupName> = ids
        .iter()
        .map(|&id| CgroupName {
            id,
            path: found.get(&id).cloned(),
        })
        .collect();
    out.sort_by_key(|c| c.id);
    out.dedup_by_key(|c| c.id);
    out
}

/// Breadth-first walk of `root`, recording the path of each wanted inode.
fn walk(root: &Path, ids: &[u64]) -> HashMap<u64, String> {
    let mut wanted: HashSet<u64> = ids.iter().copied().collect();
    let mut found = HashMap::new();
    let mut queue = std::collections::VecDeque::from([(root.to_path_buf(), String::from("/"))]);
    let mut visited = 0;
    while let Some((dir, rel)) = queue.pop_front() {
        if wanted.is_empty() || visited == MAX_DIRS {
            break;
        }
        visited += 1;
        // symlink_metadata: cgroupfs has no links, and following one could
        // leave the hierarchy.
        let Ok(meta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if wanted.remove(&meta.ino()) {
            found.insert(meta.ino(), rel.clone());
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                let name = entry.file_name().to_string_lossy().into_owned();
                let child = if rel == "/" {
                    format!("/{name}")
                } else {
                    format!("{rel}/{name}")
                };
                queue.push_back((entry.path(), child));
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_cgroup2_mount_and_unescapes_it() {
        let info = "\
24 1 0:22 / /sys/fs/cgroup/cpu rw - cgroup cgroup rw,cpu
25 1 0:23 / /sys/fs/my\\040cgroups rw,nosuid - cgroup2 cgroup2 rw
26 1 0:24 / /other rw - cgroup2 cgroup2 rw
";
        assert_eq!(mount_from(info), Some(PathBuf::from("/sys/fs/my cgroups")));
        assert_eq!(mount_from("1 0 0:1 / / rw - ext4 /dev/sda rw\n"), None);
        assert_eq!(unescape("a\\134b\\012"), "a\\b\n");
        assert_eq!(unescape("trailing\\04"), "trailing\\04");
    }

    #[test]
    fn resolve_reports_present_and_missing_paths() {
        let tmp = std::env::temp_dir().join(format!("bb-cgr-{}", std::process::id()));
        std::fs::create_dir_all(tmp.join("a/b")).unwrap();
        std::fs::write(tmp.join("file"), b"").unwrap();
        let paths = ["/a/b", "/missing", "/file", "/a/b/"].map(String::from);
        let (ids, missing) = resolve_in(Some(&tmp), &paths);
        let expected = std::fs::metadata(tmp.join("a/b")).unwrap().ino();
        std::fs::remove_dir_all(&tmp).unwrap();
        assert_eq!(ids, vec![expected]);
        assert_eq!(missing, ["/missing", "/file"]);
        let (ids, missing) = resolve_in(None, &paths[..1]);
        assert!(ids.is_empty() && missing == ["/a/b"]);
    }

    #[test]
    fn walk_names_directories_by_inode() {
        let tmp = std::env::temp_dir().join(format!("bb-cg-{}", std::process::id()));
        let leaf = tmp.join("system.slice").join("a.service");
        std::fs::create_dir_all(&leaf).unwrap();
        let ino = |p: &Path| std::fs::metadata(p).unwrap().ino();
        let ids = [ino(&tmp), ino(&leaf), u64::MAX];
        let found = walk(&tmp, &ids);
        std::fs::remove_dir_all(&tmp).unwrap();
        assert_eq!(found.get(&ids[0]).map(String::as_str), Some("/"));
        assert_eq!(
            found.get(&ids[1]).map(String::as_str),
            Some("/system.slice/a.service")
        );
        assert!(!found.contains_key(&u64::MAX));
    }
}
