//! Integration test: every shipped OCSF fixture must parse as valid JSON.
//!
//! Fixtures live in `irone-rs/tests/fixtures/` and serve as a catalog of
//! real(ish) OCSF events for manual rule development. They are not yet
//! wired into `rule_test_cases.rs`, but this test guards against anyone
//! committing malformed JSON — a broken fixture silently breaks the
//! documentation path until the next person tries to copy from it.

use std::path::{Path, PathBuf};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests")
        .join("fixtures")
}

#[test]
fn all_ocsf_fixtures_parse() {
    let root = fixtures_dir();
    if !root.is_dir() {
        // Fixtures directory is optional. Skip if absent (e.g. sparse checkout).
        eprintln!("fixtures dir not found at {}; skipping", root.display());
        return;
    }

    let mut count = 0usize;
    let mut failures = Vec::new();
    walk_json(&root.join("ocsf"), &mut count, &mut failures);

    assert!(
        count > 0,
        "no JSON fixtures found under {}/ocsf",
        root.display()
    );
    assert!(
        failures.is_empty(),
        "\n{} of {} fixtures failed to parse:\n  - {}\n",
        failures.len(),
        count,
        failures.join("\n  - ")
    );
}

#[test]
fn scenario_jsonl_files_parse() {
    let root = fixtures_dir();
    let scenarios = root.join("scenarios");
    if !scenarios.is_dir() {
        eprintln!("scenarios dir not found; skipping");
        return;
    }

    let mut count = 0usize;
    let mut failures = Vec::new();
    for entry in std::fs::read_dir(&scenarios)
        .expect("read scenarios dir")
        .flatten()
    {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
            continue;
        }
        let content = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        for (i, line) in content.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            count += 1;
            if let Err(e) = serde_json::from_str::<serde_json::Value>(line) {
                failures.push(format!("{}:{} — {e}", path.display(), i + 1));
            }
        }
    }

    assert!(
        count > 0,
        "no JSONL events found under {}",
        scenarios.display()
    );
    assert!(
        failures.is_empty(),
        "\n{} of {} scenario events failed to parse:\n  - {}\n",
        failures.len(),
        count,
        failures.join("\n  - ")
    );
}

fn walk_json(dir: &Path, count: &mut usize, failures: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_json(&path, count, failures);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        *count += 1;
        let content = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                failures.push(format!("{}: read error — {e}", path.display()));
                continue;
            }
        };
        if let Err(e) = serde_json::from_str::<serde_json::Value>(&content) {
            failures.push(format!("{}: {e}", path.display()));
        }
    }
}
