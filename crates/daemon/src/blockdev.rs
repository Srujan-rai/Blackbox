//! Block device names for dumps, from sysfs. Read when a dump is written,
//! outside the runtime lock, like cgroup paths.

use blackbox_core::dump::BlockDevice;
use std::collections::BTreeSet;
use std::path::Path;

/// Names of the distinct devices in `devs`, sorted by number.
pub fn names(devs: impl Iterator<Item = u32>) -> Vec<BlockDevice> {
    names_in(Path::new("/sys/dev/block"), devs)
}

fn names_in(root: &Path, devs: impl Iterator<Item = u32>) -> Vec<BlockDevice> {
    devs.collect::<BTreeSet<_>>()
        .into_iter()
        .map(|dev| BlockDevice {
            dev,
            name: name_in(root, dev),
        })
        .collect()
}

/// `DEVNAME` from `<root>/MAJ:MIN/uevent`, such as `nvme0n1p2`.
fn name_in(root: &Path, dev: u32) -> Option<String> {
    let uevent = std::fs::read_to_string(
        root.join(blackbox_core::blockio::dev_name(dev))
            .join("uevent"),
    )
    .ok()?;
    uevent
        .lines()
        .find_map(|l| l.strip_prefix("DEVNAME="))
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_come_from_uevent_and_missing_devices_stay_unnamed() {
        let root = std::env::temp_dir().join(format!("blackbox-blockdev-{}", std::process::id()));
        let dir = root.join("259:1");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("uevent"),
            "MAJOR=259\nMINOR=1\nDEVNAME=nvme0n1p1\nDEVTYPE=partition\n",
        )
        .unwrap();
        let nvme = (259 << 20) | 1;
        let gone = 8 << 20;
        let got = names_in(&root, [nvme, gone, nvme].into_iter());
        assert_eq!(
            got,
            [
                BlockDevice {
                    dev: gone,
                    name: None
                },
                BlockDevice {
                    dev: nvme,
                    name: Some("nvme0n1p1".into())
                },
            ]
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
