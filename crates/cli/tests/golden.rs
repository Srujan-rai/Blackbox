//! Exercise the real CLI, including schema validation and writing to stdout.
use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn report(file: &Path, options: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_blackbox"))
        .arg("report")
        .arg(file)
        .args(options)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}: {}",
        file.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn historical_dumps_render_in_both_formats() {
    for (version, lifecycle, runnable) in [(1, 0, 0), (2, 8, 0), (3, 6, 24)] {
        let file =
            Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/v{version}.json"));
        let original: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(original["schema_version"], version);
        let text = report(&file, &[]);
        assert!(text.contains("bpf-collector"));
        assert_eq!(text.contains("lifecycle events"), version >= 2);
        assert_eq!(text.contains("not measured"), version < 3);
        if version == 3 {
            assert!(text.contains("24 switch-ins measured"));
        }

        let trace: Value = serde_json::from_str(&report(&file, &["--perfetto"])).unwrap();
        let events = trace["traceEvents"].as_array().unwrap();
        let count =
            |field: &str, value: &str| events.iter().filter(|event| event[field] == value).count();
        assert_eq!(count("name", "on-cpu"), 23);
        assert_eq!(count("name", "runnable"), runnable);
        assert_eq!(count("cat", "process"), lifecycle);
    }
}
