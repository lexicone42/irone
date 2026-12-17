//! `CloudWatch` Embedded Metric Format (EMF) emission.
//!
//! EMF turns a structured log line into `CloudWatch` metrics: you write JSON
//! containing an `_aws` block describing which of its fields are metrics, and
//! `CloudWatch` extracts them at log-ingestion time. No `PutMetricData` call,
//! no extra latency on the request path, no additional IAM permissions.
//!
//! # Why this writes to stdout directly
//!
//! Every irone binary installs `tracing_subscriber::fmt().json()`, which wraps
//! event fields inside its own envelope:
//!
//! ```text
//! {"timestamp":"...","level":"INFO","fields":{"message":"...","_aws":{...}}}
//! ```
//!
//! `CloudWatch` only recognises `_aws` at the **root** of the log line, so an
//! EMF document emitted through `tracing` would be silently ignored — it would
//! look like a normal log line and no metrics would ever appear. Emitting with
//! `println!` bypasses the subscriber's envelope and puts `_aws` where
//! `CloudWatch` looks for it. In Lambda, stdout is captured into `CloudWatch`
//! Logs, so this needs no transport of its own.
//!
//! # Cost model: metrics are billed, properties are free
//!
//! Only names declared in `_aws.CloudWatchMetrics[].Metrics[]` become custom
//! metrics, billed per metric per month. Every other top-level field rides
//! along as a searchable log property at no additional cost beyond log
//! ingestion — queryable in Logs Insights, just not graphable or alarmable.
//!
//! Dimensions multiply that cost: one metric dimensioned by a 6-value key is
//! six billed metrics, not one. So irone emits a small set of undimensioned
//! metrics and pushes per-source detail into properties via
//! [`MetricDocument::property`].
//!
//! # Example
//!
//! ```
//! use irone_core::metrics::{MetricDocument, Unit};
//!
//! MetricDocument::new()
//!     .metric("RulesChecked", 53.0, Unit::Count)
//!     .metric("RunDurationMs", 160.5, Unit::Milliseconds)
//!     .property("sources", "route53,security-hub")
//!     .emit();
//! ```

use serde::Serialize;
use serde_json::{Map, Value};

/// Metric namespace all irone metrics are published under.
pub const NAMESPACE: &str = "irone";

/// `CloudWatch` metric units, limited to the ones irone actually emits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    Count,
    Milliseconds,
    Seconds,
    Bytes,
    None,
}

impl Unit {
    /// The exact string `CloudWatch` expects for this unit.
    fn as_str(self) -> &'static str {
        match self {
            Self::Count => "Count",
            Self::Milliseconds => "Milliseconds",
            Self::Seconds => "Seconds",
            Self::Bytes => "Bytes",
            Self::None => "None",
        }
    }
}

#[derive(Debug, Serialize)]
struct MetricDefinition {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Unit")]
    unit: &'static str,
}

/// A single EMF document: a set of metrics plus arbitrary context properties.
///
/// Build with [`MetricDocument::new`], add values, then call
/// [`MetricDocument::emit`]. Nothing is written until `emit` is called.
#[derive(Debug, Default)]
pub struct MetricDocument {
    definitions: Vec<MetricDefinition>,
    dimensions: Vec<String>,
    values: Map<String, Value>,
}

impl MetricDocument {
    /// Start an empty document in the [`NAMESPACE`] namespace.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a billed metric.
    ///
    /// Each distinct name (multiplied by the cardinality of any dimensions)
    /// becomes one `CloudWatch` custom metric. Keep this set small.
    #[must_use]
    pub fn metric(mut self, name: &str, value: f64, unit: Unit) -> Self {
        self.definitions.push(MetricDefinition {
            name: name.to_string(),
            unit: unit.as_str(),
        });
        self.values.insert(name.to_string(), json_number(value));
        self
    }

    /// Add a [`Unit::Count`] metric from a `usize`.
    ///
    /// Counts are the dominant case and callers almost always hold a `usize`
    /// (`Vec::len`, a tally), so this keeps the precision-loss cast in one
    /// audited place instead of at every call site.
    #[must_use]
    pub fn count(self, name: &str, value: usize) -> Self {
        self.metric(name, count_to_f64(value), Unit::Count)
    }

    /// Add a [`Unit::Milliseconds`] metric from an elapsed [`std::time::Duration`].
    ///
    /// Goes through `as_secs_f64` rather than `as_millis`, which avoids a
    /// `u128` -> `f64` cast entirely and keeps sub-millisecond resolution —
    /// irone's scans routinely finish in well under a millisecond.
    #[must_use]
    pub fn duration_ms(self, name: &str, elapsed: std::time::Duration) -> Self {
        self.metric(name, elapsed.as_secs_f64() * 1000.0, Unit::Milliseconds)
    }

    /// Add a free-form context property.
    ///
    /// Searchable in Logs Insights and attached to the same log line as the
    /// metrics, but not extracted as a metric — so it costs nothing beyond log
    /// ingestion and cannot be alarmed on.
    #[must_use]
    pub fn property(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.values.insert(name.to_string(), value.into());
        self
    }

    /// Add a dimension, which is both a property and a metric key.
    ///
    /// Every metric in this document is then reported once per distinct value
    /// of this dimension. That multiplies billed metric count, so prefer
    /// [`MetricDocument::property`] unless you genuinely need to alarm on the
    /// breakdown.
    #[must_use]
    pub fn dimension(mut self, name: &str, value: &str) -> Self {
        self.dimensions.push(name.to_string());
        self.values
            .insert(name.to_string(), Value::String(value.to_string()));
        self
    }

    /// Render the document as a single-line EMF JSON string.
    ///
    /// Separated from [`MetricDocument::emit`] so tests can assert on the
    /// output without writing to stdout.
    pub fn to_json(&self, timestamp_ms: i64) -> String {
        let mut root = self.values.clone();

        let cloudwatch_metrics = serde_json::json!([{
            "Namespace": NAMESPACE,
            // A single empty dimension set means "report these metrics with no
            // dimensions". CloudWatch rejects an empty outer array.
            "Dimensions": [self.dimensions.clone()],
            "Metrics": self.definitions,
        }]);

        root.insert(
            "_aws".to_string(),
            serde_json::json!({
                "Timestamp": timestamp_ms,
                "CloudWatchMetrics": cloudwatch_metrics,
            }),
        );

        // Compact, newline-free: CloudWatch treats each line as one log event.
        serde_json::to_string(&Value::Object(root))
            .unwrap_or_else(|e| format!(r#"{{"emf_serialize_error":"{e}"}}"#))
    }

    /// Write the document to stdout for `CloudWatch` to extract.
    ///
    /// No-op when there are no metrics to report, so callers can build
    /// documents unconditionally.
    pub fn emit(self) {
        if self.definitions.is_empty() {
            return;
        }
        println!("{}", self.to_json(now_ms()));
    }
}

/// Current time as epoch milliseconds, which is the only form EMF accepts.
fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Widen a count to `f64` for EMF.
///
/// `f64` holds integers exactly up to 2^53. irone's counts are rule and source
/// tallies in the tens, so the precision loss clippy warns about is not
/// reachable here.
#[allow(clippy::cast_precision_loss)]
fn count_to_f64(value: usize) -> f64 {
    value as f64
}

/// Convert to a JSON number, falling back to 0 for non-finite values.
///
/// `serde_json` cannot represent NaN or infinity, and would otherwise silently
/// produce `null` — which `CloudWatch` rejects for a declared metric.
fn json_number(value: f64) -> Value {
    serde_json::Number::from_f64(value).map_or_else(|| Value::from(0), Value::Number)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(doc: &MetricDocument) -> Value {
        serde_json::from_str(&doc.to_json(1_754_000_000_000)).expect("valid JSON")
    }

    #[test]
    fn emits_aws_block_at_root() {
        // The whole point: CloudWatch only looks for `_aws` at the top level.
        let doc = MetricDocument::new().metric("RulesChecked", 53.0, Unit::Count);
        let v = parse(&doc);
        assert!(v.get("_aws").is_some(), "_aws must be a root-level key");
        assert_eq!(v["_aws"]["Timestamp"], 1_754_000_000_000_i64);
    }

    #[test]
    fn metric_value_sits_beside_the_definition() {
        let doc = MetricDocument::new().metric("RulesChecked", 53.0, Unit::Count);
        let v = parse(&doc);
        let defs = &v["_aws"]["CloudWatchMetrics"][0]["Metrics"];
        assert_eq!(defs[0]["Name"], "RulesChecked");
        assert_eq!(defs[0]["Unit"], "Count");
        // The value itself lives at the root, not inside _aws.
        assert_eq!(v["RulesChecked"], 53.0);
    }

    #[test]
    fn properties_are_not_declared_as_metrics() {
        // This is the cost boundary: properties must never show up in Metrics[].
        let doc = MetricDocument::new()
            .metric("RulesChecked", 53.0, Unit::Count)
            .property("sources", "route53,security-hub");
        let v = parse(&doc);
        let names: Vec<&str> = v["_aws"]["CloudWatchMetrics"][0]["Metrics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["Name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["RulesChecked"]);
        assert_eq!(v["sources"], "route53,security-hub");
    }

    #[test]
    fn undimensioned_documents_carry_one_empty_dimension_set() {
        let doc = MetricDocument::new().metric("RulesChecked", 1.0, Unit::Count);
        let v = parse(&doc);
        let dims = &v["_aws"]["CloudWatchMetrics"][0]["Dimensions"];
        assert_eq!(dims.as_array().unwrap().len(), 1);
        assert!(dims[0].as_array().unwrap().is_empty());
    }

    #[test]
    fn dimensions_appear_in_both_the_key_list_and_the_body() {
        let doc = MetricDocument::new()
            .metric("ScanDurationMs", 12.5, Unit::Milliseconds)
            .dimension("Source", "route53");
        let v = parse(&doc);
        assert_eq!(
            v["_aws"]["CloudWatchMetrics"][0]["Dimensions"][0][0],
            "Source"
        );
        assert_eq!(v["Source"], "route53");
    }

    #[test]
    fn output_is_a_single_line() {
        // Multi-line output would be split into separate CloudWatch log events
        // and the EMF document would never parse.
        let doc = MetricDocument::new()
            .metric("RulesChecked", 53.0, Unit::Count)
            .property("note", "a value");
        assert!(!doc.to_json(0).contains('\n'));
    }

    #[test]
    fn non_finite_values_degrade_to_zero_not_null() {
        // CloudWatch rejects a declared metric whose value is null.
        let doc = MetricDocument::new().metric("Bad", f64::NAN, Unit::Count);
        let v = parse(&doc);
        assert_eq!(v["Bad"], 0);
    }

    #[test]
    fn empty_document_emits_nothing() {
        let doc = MetricDocument::new().property("only", "context");
        assert!(doc.definitions.is_empty());
    }
}
