//! Diagnose why OCSF rules match nothing: run the same shared scan the
//! alerting Lambda runs, then show what the rule filters actually see.
//!
//! Usage: `cargo run -p irone-aws --example debug_rule_match --release`
//! (run from `irone-rs/` so `rules/` resolves; `LOOKBACK_MINUTES` overrides 60)

#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, HashMap};

use chrono::{Duration, Utc};
use irone_core::catalog::{DataSource, DataSourceType};
use irone_core::connectors::ocsf::{OCSFEventClass, SecurityLakeQueries, get_nested_value};
use irone_core::detections::DetectionRunner;

use irone_aws::iceberg::IcebergConnector;

#[tokio::main]
async fn main() {
    let sdk = aws_config::defaults(aws_config::BehaviorVersion::latest())
        .region(aws_config::Region::new("us-west-2"))
        .load()
        .await;
    let src = DataSource {
        name: "cloudtrail".into(),
        source_type: DataSourceType::SecurityLake,
        description: String::new(),
        database: Some("amazon_security_lake_glue_db_us_west_2".into()),
        table: Some("amazon_security_lake_table_us_west_2_cloud_trail_mgmt_2_0".into()),
        s3_location: None,
        region: "us-west-2".into(),
        schema_fields: HashMap::new(),
        connector_class: None,
        connector_config: HashMap::new(),
        health_check_query: None,
        expected_freshness_minutes: 60,
        tags: vec![],
    };
    let conn = IcebergConnector::new(src, &sdk).await.expect("connector");
    let end = Utc::now();
    let start = end - Duration::minutes(60);
    let qr = conn
        .query_by_event_class(OCSFEventClass::ApiActivity, start, end, 50_000, None)
        .await
        .expect("scan");
    let rows = qr.to_maps();
    println!("rows: {}", rows.len());
    if let Some(first) = rows.first() {
        let keys: Vec<_> = first.keys().cloned().collect();
        println!("first row top-level keys ({}): {keys:?}", keys.len());
        for path in [
            "api.operation",
            "api.service.name",
            "status",
            "time_dt",
            "actor.session.issuer",
            "cloud.region",
        ] {
            println!("  {path:<22} -> {:?}", get_nested_value(first, path));
        }
        let s = serde_json::to_string(first).unwrap();
        println!("first row json (truncated): {}", &s[..s.len().min(1500)]);
    }
    let mut ops: BTreeMap<String, usize> = BTreeMap::new();
    let mut times: Vec<String> = Vec::new();
    for r in &rows {
        let op = get_nested_value(r, "api.operation").map_or("<none>".into(), ToString::to_string);
        *ops.entry(op).or_default() += 1;
        if let Some(t) = get_nested_value(r, "time_dt") {
            times.push(t.to_string());
        }
    }
    times.sort();
    println!(
        "time_dt range in scan: {:?} .. {:?} (window {start} .. {end})",
        times.first(),
        times.last()
    );
    let mut v: Vec<_> = ops.into_iter().collect();
    v.sort_by_key(|e| std::cmp::Reverse(e.1));
    println!("top api.operation values: {:?}", &v[..v.len().min(12)]);

    // Full dry run: every cloudtrail rule, same entry point as the Lambda.
    let lookback: i64 = std::env::var("LOOKBACK_MINUTES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    let mut runner = DetectionRunner::new();
    let loaded = runner.load_rules_from_directory(std::path::Path::new("rules"));
    let results = runner
        .run_all(&conn, None, None, lookback, Some("cloudtrail"))
        .await;
    println!(
        "\ndry run: {loaded} rules loaded, {} ran (lookback {lookback}m)",
        results.len()
    );
    let brief = |m: &serde_json::Map<String, serde_json::Value>| {
        [
            "time_dt",
            "api.service.name",
            "api.operation",
            "status",
            "actor.session.issuer",
            "actor.user.type",
            "actor.invoked_by",
        ]
        .map(|p| get_nested_value(m, p).map_or("-".into(), ToString::to_string))
        .join(" | ")
    };
    for r in results.iter().filter(|r| r.triggered || r.error.is_some()) {
        println!(
            "  {:<45} triggered={} matches={} severity={:?} error={:?}",
            r.rule_id, r.triggered, r.match_count, r.severity, r.error
        );
        for m in r.matches.iter().take(4) {
            println!("      {}", brief(m));
        }
    }
    println!("\nIAM write rows in window:");
    for row in rows.iter().filter(|r| {
        get_nested_value(r, "api.service.name").and_then(|v| v.as_str())
            == Some("iam.amazonaws.com")
            && !get_nested_value(r, "api.operation")
                .and_then(|v| v.as_str())
                .is_some_and(|o| o.starts_with("Get") || o.starts_with("List"))
    }) {
        println!("      {}", brief(row));
    }
}
