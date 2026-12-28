//! `blackbox diff` on the historical dumps: every schema version loads, and
//! the comparison names what one side lacks.
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixture(version: u32) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/v{version}.json"))
}

fn diff(args: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_blackbox"))
        .arg("diff")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn diffs_dumps_across_schema_versions() {
    for (base, inc) in [(1, 3), (2, 3), (3, 3), (3, 1)] {
        let output = diff(&[&fixture(base), &fixture(inc)]);
        assert!(
            output.status.success(),
            "v{base} v{inc}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("blackbox diff") && text.contains("cpu by task"));
        assert!(text.contains("matched by name (comm), not pid"));
        // All three were recorded on one boot of one VM.
        assert!(!text.contains("different hosts") && !text.contains("different boots"));
        let measured_once = (base == 3) != (inc == 3);
        assert_eq!(
            text.contains("run-queue latency recorded only in the"),
            measured_once,
            "{text}"
        );
        // The fixtures hold under a second of switches each.
        assert!(text.contains("its rates are noisy"), "{text}");
    }
}

#[test]
fn a_bad_dump_names_the_file() {
    let dir = std::env::temp_dir().join(format!("blackbox-diff-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bad = dir.join("bad.json");
    std::fs::write(&bad, b"{\"schema_version\": 99}").unwrap();
    let output = diff(&[&fixture(3), &bad]);
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("bad.json"));
}
