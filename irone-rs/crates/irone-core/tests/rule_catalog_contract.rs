//! Integration test: every rule's `data_sources` value must resolve
//! against the default catalog produced by
//! `DataCatalog::register_security_lake_sources`.
//!
//! This guards the most subtle bug I found during the 2026-04-11 audit:
//! if a rule says `data_sources: [vpc-flow-logs]` but the catalog
//! registers `"vpc-flow"`, `run_all`'s source filter silently drops the
//! rule. Tests still pass (the rule loads fine), clippy is silent
//! (both are strings), and production logs show the rule "running"
//! (because `load_rules_from_directory` succeeded). The rule just
//! never actually executes against real data.
//!
//! GCP rules are an explicit exception: AWS Security Lake doesn't
//! natively ingest GCP audit logs, so those rules ship disabled until
//! a custom source is wired up. This test allowlists them.

use std::collections::HashSet;
use std::path::PathBuf;

use irone_core::catalog::DataCatalog;

fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("rules")
}

/// Source names that intentionally have no catalog entry.
///
/// Add to this list only when a data source is truly aspirational —
/// i.e., the rules exist as a future coverage target but the source
/// isn't (yet) ingested by Security Lake. Rules targeting these
/// sources MUST also be marked `enabled: false` so they don't pretend
/// to participate in production scans.
const ALLOWED_UNWIRED_SOURCES: &[&str] = &[
    "gcp-audit", // GCP audit logs — not ingested by AWS Security Lake
];

#[test]
fn every_rule_data_source_is_registered_or_explicitly_allowlisted() {
    let dir = rules_dir();
    assert!(dir.is_dir(), "Rules directory not found: {}", dir.display());

    // Build the canonical catalog the same way production does.
    let mut catalog = DataCatalog::new();
    catalog.register_security_lake_sources("test_db", "us-west-2");
    let registered: HashSet<String> = catalog
        .list_sources()
        .into_iter()
        .map(|s| s.name.clone())
        .collect();

    // Walk rules/ and collect every distinct data_sources value
    let mut seen_sources: HashSet<String> = HashSet::new();
    let mut rule_source_map: Vec<(String, Vec<String>)> = Vec::new();

    let entries: Vec<_> = std::fs::read_dir(&dir)
        .expect("read rules dir")
        .flatten()
        .filter(|e| {
            e.path()
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext == "yaml")
        })
        .collect();

    for entry in entries {
        let path = entry.path();
        let content = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let yaml: serde_yaml::Value = serde_yaml::from_str(&content)
            .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));

        let rules = match yaml {
            serde_yaml::Value::Sequence(s) => s,
            other => vec![other],
        };

        for rule in rules {
            let Some(m) = rule.as_mapping() else { continue };
            let rule_id = m
                .get(serde_yaml::Value::String("id".into()))
                .and_then(serde_yaml::Value::as_str)
                .unwrap_or("<no-id>")
                .to_string();
            let Some(ds_val) = m.get(serde_yaml::Value::String("data_sources".into())) else {
                continue;
            };
            let Some(ds_seq) = ds_val.as_sequence() else {
                continue;
            };
            let sources: Vec<String> = ds_seq
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect();
            for s in &sources {
                seen_sources.insert(s.clone());
            }
            rule_source_map.push((rule_id, sources));
        }
    }

    // Every seen source must be either registered or in the allowlist.
    let allow: HashSet<&str> = ALLOWED_UNWIRED_SOURCES.iter().copied().collect();
    let mut unresolved: Vec<String> = seen_sources
        .iter()
        .filter(|s| !registered.contains(s.as_str()) && !allow.contains(s.as_str()))
        .cloned()
        .collect();
    unresolved.sort();

    assert!(
        unresolved.is_empty(),
        "\nRule YAML references {} data source(s) that are NOT registered in \
        the default Security Lake catalog and NOT in the allowlist:\n  - {}\n\n\
        This means any rule targeting these sources will be silently skipped \
        by run_all's source filter. Either:\n  (a) register the source in \
        irone-core/src/catalog/registry.rs::register_security_lake_sources, or\n\
        (b) add the source to ALLOWED_UNWIRED_SOURCES with an explanatory \
        comment AND mark affected rules enabled: false.\n\n\
        Registered sources: {:?}\n",
        unresolved.len(),
        unresolved.join("\n  - "),
        {
            let mut reg: Vec<_> = registered.iter().collect();
            reg.sort();
            reg
        }
    );

    eprintln!(
        "Contract validated: {} rules reference {} distinct sources, all resolved.",
        rule_source_map.len(),
        seen_sources.len(),
    );
}

/// Rules in the GCP allowlist MUST be disabled — otherwise they show
/// up in detection runs as "enabled but silent" which is the most
/// confusing UX state. This test catches the case where someone
/// enables a GCP rule without wiring up GCP ingestion first.
#[test]
fn allowlisted_unwired_sources_have_disabled_rules() {
    let dir = rules_dir();
    let allow: HashSet<&str> = ALLOWED_UNWIRED_SOURCES.iter().copied().collect();

    let mut offenders: Vec<String> = Vec::new();

    let entries: Vec<_> = std::fs::read_dir(&dir)
        .expect("read rules dir")
        .flatten()
        .filter(|e| {
            e.path()
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext == "yaml")
        })
        .collect();

    for entry in entries {
        let path = entry.path();
        let content = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let yaml: serde_yaml::Value = serde_yaml::from_str(&content)
            .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
        let rules = match yaml {
            serde_yaml::Value::Sequence(s) => s,
            other => vec![other],
        };
        for rule in rules {
            let Some(m) = rule.as_mapping() else { continue };
            let rule_id = m
                .get(serde_yaml::Value::String("id".into()))
                .and_then(serde_yaml::Value::as_str)
                .unwrap_or("<no-id>")
                .to_string();
            let enabled = m
                .get(serde_yaml::Value::String("enabled".into()))
                .and_then(serde_yaml::Value::as_bool)
                .unwrap_or(true);
            let Some(ds_val) = m.get(serde_yaml::Value::String("data_sources".into())) else {
                continue;
            };
            let Some(ds_seq) = ds_val.as_sequence() else {
                continue;
            };
            let has_unwired = ds_seq
                .iter()
                .filter_map(serde_yaml::Value::as_str)
                .any(|s| allow.contains(s));
            if has_unwired && enabled {
                offenders.push(rule_id);
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "\n{} rule(s) target an allowlisted (unwired) data source but are \
        still enabled: true. Mark them `enabled: false` or wire up the source.\n\
        Offenders:\n  - {}\n",
        offenders.len(),
        offenders.join("\n  - ")
    );
}
