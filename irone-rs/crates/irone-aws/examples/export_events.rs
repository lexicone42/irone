//! Export one fixed window of Security Lake events, with what the detection
//! engine makes of that same window, so another implementation of the rules
//! can be checked against this one.
//!
//! Usage (from `irone-rs/`):
//!
//! ```sh
//! OUT_DIR=/some/dir cargo run -p irone-aws --example export_events --release
//! ```
//!
//! For each source it writes `OUT_DIR/SOURCE/events.jsonl` (one event per
//! line) and `OUT_DIR/SOURCE/results.json`, which holds the window, any event
//! class whose scan hit the row limit, and `{rule_id, match_count, triggered,
//! error}` for each rule.
//!
//! `SOURCES` is a comma-separated list (default: all six). `LOOKBACK_MINUTES`
//! (default 60) is the window's length, and `END_MINUTES_AGO` (default 30) is
//! how long ago it ends, so that both scans read data that has settled.

use std::collections::HashMap;
use std::io::Write;

use chrono::{Duration, Utc};
use irone_core::catalog::{DataSource, DataSourceType};
use irone_core::connectors::ocsf::{OCSFEventClass, SecurityLakeQueries};
use irone_core::detections::DetectionRunner;

use irone_aws::iceberg::IcebergConnector;

/// The same cap as the runner's shared scan.
const LIMIT: usize = 100_000;

/// Each source that rules name, its table's suffix, and the event classes its rules read.
const SOURCES: &[(&str, &str, &[OCSFEventClass])] = &[
    (
        "cloudtrail",
        "cloud_trail_mgmt",
        &[
            OCSFEventClass::ApiActivity,
            OCSFEventClass::Authentication,
            OCSFEventClass::AccountChange,
        ],
    ),
    ("eks-audit", "eks_audit", &[OCSFEventClass::ApiActivity]),
    (
        "lambda-execution",
        "lambda_execution",
        &[OCSFEventClass::ApiActivity],
    ),
    (
        "route53-resolver",
        "route53",
        &[OCSFEventClass::DnsActivity],
    ),
    (
        "vpc-flow-logs",
        "vpc_flow",
        &[OCSFEventClass::NetworkActivity],
    ),
    (
        "security-hub",
        "sh_findings",
        &[OCSFEventClass::ComplianceFinding],
    ),
];

fn minutes(name: &str, default: i64) -> i64 {
    std::env::var(name)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

#[tokio::main]
async fn main() {
    let out_dir = std::env::var("OUT_DIR").expect("set OUT_DIR");
    let wanted = std::env::var("SOURCES").ok();
    let lookback = minutes("LOOKBACK_MINUTES", 60);
    let end = Utc::now() - Duration::minutes(minutes("END_MINUTES_AGO", 30));
    let start = end - Duration::minutes(lookback);

    let sdk = aws_config::defaults(aws_config::BehaviorVersion::latest())
        .region(aws_config::Region::new("us-west-2"))
        .load()
        .await;
    let mut runner = DetectionRunner::new();
    let loaded = runner.load_rules_from_directory(std::path::Path::new("rules"));
    println!("window {start} .. {end}, {loaded} rules loaded");

    for (source, table, classes) in SOURCES {
        if let Some(wanted) = &wanted
            && !wanted.split(',').any(|name| name.trim() == *source)
        {
            continue;
        }
        let src = DataSource {
            name: (*source).into(),
            source_type: DataSourceType::SecurityLake,
            description: String::new(),
            database: Some("amazon_security_lake_glue_db_us_west_2".into()),
            table: Some(format!("amazon_security_lake_table_us_west_2_{table}_2_0")),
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

        let dir = format!("{out_dir}/{source}");
        std::fs::create_dir_all(&dir).expect("out dir");
        let mut events = std::fs::File::create(format!("{dir}/events.jsonl")).expect("events");
        let mut total = 0;
        let mut truncated: Vec<&str> = Vec::new();
        for class in *classes {
            let rows = conn
                .query_by_event_class(*class, start, end, LIMIT, None)
                .await
                .expect("scan")
                .to_maps();
            total += rows.len();
            if rows.len() >= LIMIT {
                truncated.push(class.name());
            }
            for row in &rows {
                writeln!(events, "{}", serde_json::to_string(row).expect("json")).expect("write");
            }
        }

        let results = runner
            .run_all(&conn, Some(start), Some(end), lookback, Some(source))
            .await;
        let rules: Vec<serde_json::Value> = results
            .iter()
            .map(|r| {
                serde_json::json!({
                    "rule_id": r.rule_id,
                    "match_count": r.match_count,
                    "triggered": r.triggered,
                    "error": r.error,
                })
            })
            .collect();
        let summary = serde_json::json!({
            "source": source,
            "start": start.to_rfc3339(),
            "end": end.to_rfc3339(),
            "events": total,
            "truncated_classes": truncated,
            "rules": rules,
        });
        std::fs::write(
            format!("{dir}/results.json"),
            serde_json::to_string_pretty(&summary).expect("json"),
        )
        .expect("results");
        println!(
            "{source}: {total} events, {} rules ran, {} triggered{}",
            results.len(),
            results.iter().filter(|r| r.triggered).count(),
            if truncated.is_empty() {
                String::new()
            } else {
                format!(", truncated: {truncated:?}")
            }
        );
    }
}
