//! Standalone detection-rule validator.
//!
//! Walks `rules/*.yaml`, loads them via `DetectionRunner`, and enforces
//! metadata quality checks that are too strict for the runtime parser but
//! belong in CI / local pre-commit:
//!
//! * Every YAML file must load cleanly (catches syntax errors and
//!   unknown event classes).
//! * Every rule must have a non-empty description, author, and at least
//!   one MITRE technique.
//! * MITRE IDs must match `^T\d{4}(\.\d{3})?$`.
//! * At least one rule must carry embedded `test_cases`.
//!
//! Usage:
//!
//! ```text
//! cargo run -p irone-core --bin validate-rules -- [rules-dir]
//! ```
//!
//! Default `rules-dir` is `rules` (relative to the current working
//! directory). Exits 0 on success, 1 on any validation failure.

use std::path::Path;
use std::process::ExitCode;
use std::sync::OnceLock;

use irone_core::detections::DetectionRunner;
use regex::Regex;

/// Validate a MITRE ATT&CK technique id against the canonical format.
///
/// Accepts `T####` (parent technique) and `T####.###` (sub-technique).
/// Anything else — wrong digit count, missing `T`, lowercase, extra
/// characters — is rejected.
fn is_valid_mitre_id(id: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^T\d{4}(\.\d{3})?$").expect("static MITRE regex is valid"))
        .is_match(id)
}

fn main() -> ExitCode {
    let rules_dir = std::env::args().nth(1).unwrap_or_else(|| "rules".into());
    let path = Path::new(&rules_dir);

    if !path.is_dir() {
        eprintln!("error: rules directory '{rules_dir}' does not exist");
        return ExitCode::FAILURE;
    }

    // Count YAML files on disk — the runner silently ignores files that
    // fail to parse, so we compare this against the loaded count below.
    let yaml_files = match count_yaml_files(path) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("error: failed to read {rules_dir}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut runner = DetectionRunner::new();
    let loaded = runner.load_rules_from_directory(path);

    println!("Scanned {yaml_files} YAML files in {rules_dir}, loaded {loaded} rules.");

    let mut errors = Vec::new();

    if loaded < yaml_files {
        errors.push(format!(
            "{} YAML file(s) failed to load — see warnings above for details (loaded {loaded} of {yaml_files})",
            yaml_files - loaded
        ));
    }

    let mut rules_with_test_cases = 0usize;

    for rule in runner.list_rules(false) {
        let meta = rule.metadata();
        let is_canary = meta.tags.iter().any(|t| t == "canary");

        if meta.description.trim().is_empty() {
            errors.push(format!("{}: missing description", meta.id));
        }
        if meta.author.trim().is_empty() {
            errors.push(format!("{}: missing author", meta.id));
        }
        // Canary rules are honey-token test fixtures, not attack-pattern
        // detections — they legitimately have no MITRE mapping.
        if meta.mitre_attack.is_empty() && !is_canary {
            errors.push(format!(
                "{}: missing mitre_attack (at least one technique required; tag with 'canary' to exempt)",
                meta.id
            ));
        }
        for mitre_id in &meta.mitre_attack {
            if !is_valid_mitre_id(mitre_id) {
                errors.push(format!(
                    "{}: invalid MITRE id '{}' (expected T#### or T####.###)",
                    meta.id, mitre_id
                ));
            }
        }
        if meta.data_sources.is_empty() {
            errors.push(format!(
                "{}: missing data_sources (empty list means 'runs on every source' — usually unintentional)",
                meta.id
            ));
        }
    }

    // Count how many YAML files embed `test_cases`. We don't require 100%
    // coverage yet, but we want CI to fail loudly if coverage regresses
    // to zero.
    match count_test_case_files(path) {
        Ok(n) => rules_with_test_cases = n,
        Err(e) => errors.push(format!("failed to scan test_cases: {e}")),
    }

    if rules_with_test_cases == 0 {
        errors.push(
            "no rules carry embedded test_cases — the integration test `rule_test_cases` \
             would panic. Add test_cases to at least one rule."
                .into(),
        );
    }

    if errors.is_empty() {
        println!("Valid: {loaded} rules, {rules_with_test_cases} with embedded test_cases.");
        ExitCode::SUCCESS
    } else {
        eprintln!("\nFound {} validation error(s):", errors.len());
        for err in &errors {
            eprintln!("  - {err}");
        }
        ExitCode::FAILURE
    }
}

fn count_yaml_files(dir: &Path) -> std::io::Result<usize> {
    let mut n = 0;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.path().extension().and_then(|e| e.to_str()) == Some("yaml") {
            n += 1;
        }
    }
    Ok(n)
}

/// Count YAML files that contain a top-level `test_cases:` key.
///
/// This is a cheap string scan rather than a full parse — correct enough
/// for the "at least one rule has tests" sanity check.
fn count_test_case_files(dir: &Path) -> std::io::Result<usize> {
    let mut n = 0;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
            continue;
        }
        let content = std::fs::read_to_string(&path)?;
        // Match top-level key (column 0 or after a document separator).
        if content.lines().any(|line| line.starts_with("test_cases:")) {
            n += 1;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::is_valid_mitre_id;
    use proptest::prelude::*;

    // Canonical examples from the ATT&CK matrix. If the regex ever
    // breaks these, an alarm should fire.
    #[test]
    fn accepts_well_known_techniques() {
        assert!(is_valid_mitre_id("T1078"));
        assert!(is_valid_mitre_id("T1078.004"));
        assert!(is_valid_mitre_id("T1562.008"));
        assert!(is_valid_mitre_id("T1098.001"));
        assert!(is_valid_mitre_id("T1611"));
    }

    #[test]
    fn rejects_common_typos() {
        assert!(!is_valid_mitre_id(""));
        assert!(!is_valid_mitre_id("T"));
        assert!(!is_valid_mitre_id("T107")); // 3 digits
        assert!(!is_valid_mitre_id("T10789")); // 5 digits
        assert!(!is_valid_mitre_id("t1078")); // lowercase
        assert!(!is_valid_mitre_id("T1078.04")); // 2 sub-digits
        assert!(!is_valid_mitre_id("T1078.0004")); // 4 sub-digits
        assert!(!is_valid_mitre_id("T1078.")); // trailing dot
        assert!(!is_valid_mitre_id(".T1078")); // leading dot
        assert!(!is_valid_mitre_id("T1078 ")); // trailing space
        assert!(!is_valid_mitre_id(" T1078")); // leading space
        assert!(!is_valid_mitre_id("T1078a")); // trailing garbage
    }

    // SE-12: Any string matching the canonical ATT&CK grammar is accepted.
    // The grammar is `T` + 4 digits + optional (`.` + 3 digits). Generating
    // valid IDs from the regex and asserting acceptance catches regressions
    // where the validator regex diverges from the spec.
    proptest! {
        #[test]
        fn accepts_canonical_grammar(
            parent in 1000u16..9999,
            sub in proptest::option::of(100u16..999),
        ) {
            let id = match sub {
                Some(s) => format!("T{parent}.{s:03}"),
                None => format!("T{parent}"),
            };
            prop_assert!(is_valid_mitre_id(&id), "rejected valid id: {id}");
        }
    }

    // SE-13: Random noise should almost never parse as a valid MITRE id.
    // The only acceptable strings are the tiny subset matching the grammar,
    // so we assert that arbitrary ASCII noise is rejected — with a filter
    // to skip the vanishingly rare case where proptest generates a valid id.
    proptest! {
        #[test]
        fn rejects_arbitrary_noise(s in "[a-zA-Z0-9._-]{0,20}") {
            // Skip anything that happens to match the canonical grammar —
            // proptest will generate real IDs occasionally and we don't
            // want to false-flag those.
            prop_assume!(!regex::Regex::new(r"^T\d{4}(\.\d{3})?$").unwrap().is_match(&s));
            prop_assert!(!is_valid_mitre_id(&s), "accepted invalid id: {s:?}");
        }
    }
}
