//! The dump schema and the config keys are stable from 1.0 (see
//! docs/dump-format.md and docs/configuration.md, "Stability"). These tests
//! fail when a field or key is renamed or removed, so such a change cannot
//! happen by accident.
//!
//! Adding an optional field or key is allowed: regenerate the lists with
//! `BLESS=1 cargo test -p blackbox --test frozen` and document the addition.
//! Removing or renaming one, or changing what an existing one means, is not
//! allowed within 1.x.
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use blackbox_core::config::Config;
use blackbox_core::dump::Dump;
use serde_json::Value;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Every key path in `value`: `a.b`, with `[]` for array elements.
fn paths(value: &Value, prefix: &str, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (key, inner) in map {
                let path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                out.insert(path.clone());
                paths(inner, &path, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                paths(item, &format!("{prefix}[]"), out);
            }
        }
        _ => {}
    }
}

fn check(list: &str, found: &BTreeSet<String>) {
    let file = fixtures().join(list);
    let text: String = found.iter().map(|p| format!("{p}\n")).collect();
    if std::env::var_os("BLESS").is_some() {
        std::fs::write(&file, &text).unwrap();
        return;
    }
    let frozen = std::fs::read_to_string(&file).unwrap();
    let frozen: BTreeSet<String> = frozen.lines().map(str::to_owned).collect();
    let missing: Vec<_> = frozen.difference(found).collect();
    let added: Vec<_> = found.difference(&frozen).collect();
    assert!(
        missing.is_empty(),
        "{list}: these frozen names are gone; renaming or removing one breaks 1.x \
         readers and configs: {missing:?}"
    );
    assert!(
        added.is_empty(),
        "{list}: new names {added:?}; document them as optional additions, then \
         regenerate with BLESS=1"
    );
}

#[test]
fn dump_fields_are_frozen() {
    // Every historical schema plus a dump with every optional source, read
    // by this build and written back: a renamed or dropped struct field
    // loses its key on the way through.
    let mut found = BTreeSet::new();
    for name in [
        "v1.json",
        "v2.json",
        "v3.json",
        "features.json",
        "process.json",
        "cgroup.json",
        "threads.json",
    ] {
        let bytes = std::fs::read(fixtures().join(name)).unwrap();
        let dump: Dump = serde_json::from_slice(&bytes).unwrap();
        dump.validate()
            .unwrap_or_else(|e| panic!("{name} does not validate: {e}"));
        paths(&serde_json::to_value(&dump).unwrap(), "", &mut found);
    }
    check("dump-keys.txt", &found);
}

#[test]
fn config_keys_are_frozen() {
    let mut found = BTreeSet::new();
    paths(
        &serde_json::to_value(Config::default()).unwrap(),
        "",
        &mut found,
    );
    check("config-keys.txt", &found);
}
