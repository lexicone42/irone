use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration as StdDuration, Instant};

use chrono::{DateTime, Duration, Utc};
use futures::stream::{self, StreamExt};
use regex::Regex;
use tracing::{debug, info, warn};

use super::rule::{
    DetectionMetadata, DetectionQuery, DetectionResult, DetectionRule, DualTargetDetectionRule,
    FieldFilter, FilterOp, OCSFDetectionRule, SQLDetectionRule, Severity, apply_filters,
};
use crate::connectors::base::DataConnector;
use crate::connectors::ocsf::{ColumnFilter, OCSFEventClass, SecurityLakeQueries};
use crate::connectors::result::QueryResult;

/// Runs detection rules against data source connectors.
///
/// Only YAML rules are loaded from the filesystem — no arbitrary code execution.
pub struct DetectionRunner {
    rules: HashMap<String, Box<dyn DetectionRule>>,
}

/// What a rule reports when some of its event classes could not be read
/// (`failures` names each with its error; empty means all were read).
///
/// Matches found in the classes that were read still alert: a failing scan
/// must not be a way to silence a rule. The result keeps `triggered` and
/// carries the failure in `error`. A rule that did not trigger on part of
/// its events can't say that nothing happened, so it reports the error.
fn with_scan_failures(
    result: DetectionResult,
    rule_id: &str,
    rule_name: &str,
    failures: &[String],
) -> DetectionResult {
    if failures.is_empty() {
        return result;
    }
    let failed = failures.join("; ");
    if result.triggered {
        let mut result = result;
        result.error = Some(format!(
            "triggered on the event classes that were read; not read: {failed}"
        ));
        result
    } else {
        DetectionResult::error(rule_id, rule_name, &failed)
    }
}

/// The rows of one shared event-class scan and the milliseconds it took, or
/// why it failed.
type ClassScan = Result<(QueryResult, f64), String>;

impl DetectionRunner {
    /// Create an empty runner.
    #[must_use]
    pub fn new() -> Self {
        Self {
            rules: HashMap::new(),
        }
    }

    /// Register a detection rule.
    pub fn register_rule(&mut self, rule: Box<dyn DetectionRule>) {
        info!(
            rule_id = rule.id(),
            rule_name = rule.name(),
            "Registered detection rule"
        );
        self.rules.insert(rule.id().to_string(), rule);
    }

    /// Get a rule by ID.
    #[must_use]
    pub fn get_rule(&self, rule_id: &str) -> Option<&dyn DetectionRule> {
        self.rules.get(rule_id).map(AsRef::as_ref)
    }

    /// List all registered rules, optionally filtering to enabled only.
    #[must_use]
    pub fn list_rules(&self, enabled_only: bool) -> Vec<&dyn DetectionRule> {
        self.rules
            .values()
            .filter(|r| !enabled_only || r.metadata().enabled)
            .map(AsRef::as_ref)
            .collect()
    }

    /// Maximum time a detection query may run before being cancelled.
    const QUERY_TIMEOUT: StdDuration = StdDuration::from_secs(30);

    /// What a query that ran past `QUERY_TIMEOUT` reports.
    const TIMED_OUT: &'static str = "Query timed out after 30 seconds";

    /// Shared scans use a higher limit than individual per-rule scans.
    /// Per-rule scans apply pushdown filters that narrow to a tiny
    /// subset, so `limit=5000` is plenty. Shared scans have no pushdown,
    /// so the same limit truncates data before rare-pattern rules see
    /// their matching events. 100K is large enough for an hour of
    /// `CloudTrail` across multiple accounts while staying well within
    /// Lambda's 1 GB memory budget.
    const SHARED_SCAN_LIMIT: usize = 100_000;

    /// Read each event class of a rule, side by side, and join the rows.
    ///
    /// Each query has its own timeout, so a class that fails or hangs does
    /// not hide what the others hold: its failure is returned beside the
    /// rows that were read. `Err` means that no class could be read.
    async fn read_event_classes<C: SecurityLakeQueries>(
        connector: &C,
        event_classes: &[OCSFEventClass],
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: usize,
        filters: Option<&[ColumnFilter]>,
    ) -> Result<(QueryResult, Vec<String>), String> {
        let reads = futures::future::join_all(event_classes.iter().map(|event_class| {
            tokio::time::timeout(
                Self::QUERY_TIMEOUT,
                connector.query_by_event_class(*event_class, start, end, limit, filters),
            )
        }))
        .await;
        let mut failures: Vec<String> = Vec::new();
        let mut parts = Vec::with_capacity(event_classes.len());
        for (event_class, read) in event_classes.iter().zip(reads) {
            match read {
                Ok(Ok(part)) => parts.push(part),
                Ok(Err(e)) => failures.push(format!("{event_class}: {e}")),
                Err(_) => failures.push(format!("{event_class}: {}", Self::TIMED_OUT)),
            }
        }
        if parts.is_empty() {
            return Err(failures.join("; "));
        }
        Ok((QueryResult::concat(parts), failures))
    }

    /// Run a single detection rule.
    ///
    /// Dispatches to either `DataConnector::query` (SQL rules) or
    /// `SecurityLakeQueries::query_by_event_class` (OCSF rules), then
    /// applies any post-query filters in Rust before evaluation.
    ///
    /// Queries are subject to a 30-second timeout to prevent hung connections.
    pub async fn run_rule<C: DataConnector + SecurityLakeQueries>(
        &self,
        rule_id: &str,
        connector: &C,
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
        lookback_minutes: i64,
    ) -> DetectionResult {
        let Some(rule) = self.rules.get(rule_id) else {
            return DetectionResult::not_found(rule_id);
        };

        let end = end.unwrap_or_else(Utc::now);
        let start = start.unwrap_or_else(|| end - Duration::minutes(lookback_minutes));
        let timer = Instant::now();

        let detection_query = rule.build_query(start, end);

        // Split YAML filters: pushable ones become ColumnFilters for the connector,
        // non-pushable ones (Contains, NotEquals, Regex) remain as post-query filters.
        let (pushdown_filters, post_filters) = split_filters(rule.filters());

        let query_future = async {
            match &detection_query {
                DetectionQuery::Sql(sql) => {
                    // char-safe preview: `&sql[..N]` would panic if N landed
                    // mid-codepoint (e.g. a YAML-loaded rule with non-ASCII).
                    let preview: String = sql.chars().take(200).collect();
                    debug!(
                        rule_id,
                        query_preview = preview,
                        "Executing SQL detection query"
                    );
                    match tokio::time::timeout(Self::QUERY_TIMEOUT, connector.query(sql)).await {
                        Ok(Ok(rows)) => Ok((rows, Vec::new())),
                        Ok(Err(e)) => Err(e.to_string()),
                        Err(_) => Err(Self::TIMED_OUT.to_string()),
                    }
                }
                DetectionQuery::Ocsf {
                    event_classes,
                    limit,
                } => {
                    let cf = if pushdown_filters.is_empty() {
                        None
                    } else {
                        Some(pushdown_filters.as_slice())
                    };
                    debug!(
                        rule_id,
                        event_classes = event_classes.len(),
                        limit,
                        pushdown = pushdown_filters.len(),
                        post_filter = post_filters.len(),
                        "Executing OCSF detection query"
                    );
                    Self::read_event_classes(connector, event_classes, start, end, *limit, cf).await
                }
            }
        };

        let (qr, failures) = match query_future.await {
            Ok(read) => read,
            Err(e) => {
                warn!(rule_id, error = %e, "Detection query failed");
                return DetectionResult::error(rule_id, rule.name(), &e);
            }
        };

        // Apply remaining non-pushable filters post-query
        let filtered = apply_filters(&qr, &post_filters);
        let eval_qr = filtered.as_ref().unwrap_or(&qr);

        let mut result =
            with_scan_failures(rule.evaluate(eval_qr), rule_id, rule.name(), &failures);
        result.execution_time_ms = timer.elapsed().as_secs_f64() * 1000.0;

        // Log verbosity scales with interest: triggered rules and errors are
        // load-bearing events (info), while "did not trigger" is the 99%
        // case and belongs at debug. At 53 rules × 96 runs/day this is the
        // difference between ~5K info events/day and ~50.
        if result.triggered || result.error.is_some() {
            info!(
                rule_id,
                triggered = result.triggered,
                match_count = result.match_count,
                pre_filter_count = qr.len(),
                execution_time_ms = result.execution_time_ms,
                "Detection triggered"
            );
        } else {
            debug!(
                rule_id,
                match_count = result.match_count,
                pre_filter_count = qr.len(),
                execution_time_ms = result.execution_time_ms,
                "Detection completed (no match)"
            );
        }
        result
    }

    /// Run all enabled detection rules with a scan cache.
    ///
    /// Rules are filtered by `source_name`: only rules whose `data_sources`
    /// list includes the source (or is empty, meaning "any source") are executed.
    ///
    /// **Scan cache:** rules sharing the same OCSF `event_class` coalesce
    /// into a single Iceberg/Athena query. The raw query result is held in
    /// memory and each rule applies its own `FieldFilter`s post-scan to
    /// compute its own match count. This turns the old "N rules ⇒ N scans"
    /// pattern into "N rules ⇒ ~1 scan per `event_class`" — a 10-30×
    /// reduction in S3 GETs and wall time in practice. Added 2026-04-11
    /// after discovering that all 37 cloudtrail rules were reading the
    /// same 359-file partition independently for every run.
    ///
    /// Different event classes run as independent concurrent scans via
    /// `buffer_unordered`. SQL and dual-target rules don't fit the cache
    /// (they produce distinct queries) and fall through to per-rule
    /// execution via `run_rule`.
    #[tracing::instrument(
        skip(self, connector, start, end),
        fields(source = source_name.unwrap_or("all"), rules_run, triggered)
    )]
    pub async fn run_all<C: DataConnector + SecurityLakeQueries>(
        &self,
        connector: &C,
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
        lookback_minutes: i64,
        source_name: Option<&str>,
    ) -> Vec<DetectionResult> {
        // Bounded concurrency for non-groupable rules, and for parallel
        // scans across distinct event_classes within the cache path.
        const MAX_CONCURRENT: usize = 5;

        let rule_ids: Vec<_> = self
            .rules
            .iter()
            .filter(|(_, rule)| {
                let meta = rule.metadata();
                if !meta.enabled {
                    return false;
                }
                if let Some(source) = source_name {
                    meta.data_sources.is_empty() || meta.data_sources.iter().any(|ds| ds == source)
                } else {
                    true
                }
            })
            .map(|(id, _)| id.clone())
            .collect();

        if let Some(source) = source_name {
            info!(
                total_rules = self.rules.len(),
                matched_rules = rule_ids.len(),
                source,
                "filtered rules by data source"
            );
        }

        let wall_timer = Instant::now();
        let total = rule_ids.len();

        // Partition rules: OCSF rules are grouped by the event classes that
        // they read, for the scan cache. Non-OCSF rules run individually
        // through run_rule.
        let mut ocsf_groups: HashMap<Vec<OCSFEventClass>, Vec<String>> = HashMap::new();
        let mut individual_rule_ids: Vec<String> = Vec::new();

        for id in rule_ids {
            let Some(rule) = self.rules.get(&id) else {
                continue;
            };
            match rule.ocsf_group_key() {
                Some((event_classes, _per_rule_limit)) => {
                    ocsf_groups.entry(event_classes).or_default().push(id);
                }
                None => individual_rule_ids.push(id),
            }
        }

        // Each class is scanned once, however many groups read it.
        let mut scan_classes: Vec<OCSFEventClass> = ocsf_groups.keys().flatten().copied().collect();
        scan_classes.sort_by_key(|class| class.class_uid());
        scan_classes.dedup();

        info!(
            ocsf_groups = ocsf_groups.len(),
            scans = scan_classes.len(),
            individual = individual_rule_ids.len(),
            "partitioned rules for scan cache"
        );

        // Run the scans in parallel. Different event classes query
        // different partitions so they don't contend on the same
        // underlying data — buffer_unordered is safe here.
        let scans: HashMap<OCSFEventClass, ClassScan> = stream::iter(scan_classes)
            .map(|event_class| async move {
                let scan = self
                    .scan_event_class(
                        event_class,
                        Self::SHARED_SCAN_LIMIT,
                        connector,
                        start,
                        end,
                        lookback_minutes,
                    )
                    .await;
                (event_class, scan)
            })
            .buffer_unordered(MAX_CONCURRENT)
            .collect()
            .await;

        let group_results: Vec<DetectionResult> = ocsf_groups
            .into_iter()
            .flat_map(|(event_classes, ids)| self.evaluate_ocsf_group(&event_classes, ids, &scans))
            .collect();

        // Non-OCSF rules still go through the per-rule path with
        // buffer_unordered work-stealing.
        let individual_results: Vec<DetectionResult> = stream::iter(individual_rule_ids)
            .map(|id| async move {
                self.run_rule(&id, connector, start, end, lookback_minutes)
                    .await
            })
            .buffer_unordered(MAX_CONCURRENT)
            .collect()
            .await;

        let mut results = group_results;
        results.extend(individual_results);

        // Single aggregate summary at info level.
        let triggered = results.iter().filter(|r| r.triggered).count();
        let errored = results.iter().filter(|r| r.error.is_some()).count();

        // Backfill the span fields declared empty on #[instrument] so the
        // enclosing span — and any X-Ray segment derived from it — carries the
        // outcome, not just the inputs.
        let span = tracing::Span::current();
        span.record("rules_run", results.len());
        span.record("triggered", triggered);

        info!(
            total_rules = total,
            triggered,
            errored,
            wall_ms = wall_timer.elapsed().as_secs_f64() * 1000.0,
            "run_all completed"
        );

        results
    }

    /// Scan one OCSF event class for the rules that share it.
    ///
    /// The scan issues `query_by_event_class` with no rule-specific
    /// pushdown — just the `class_uid` and `time_dt` predicates that are
    /// always part of the OCSF query path. Each rule then applies its own
    /// `FieldFilter`s (including what would normally be pushdown filters)
    /// to the shared `QueryResult` in memory.
    async fn scan_event_class<C: DataConnector + SecurityLakeQueries>(
        &self,
        event_class: OCSFEventClass,
        limit: usize,
        connector: &C,
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
        lookback_minutes: i64,
    ) -> ClassScan {
        let end = end.unwrap_or_else(Utc::now);
        let start = start.unwrap_or_else(|| end - Duration::minutes(lookback_minutes));
        let scan_timer = Instant::now();

        debug!(
            event_class = %event_class,
            limit,
            "Executing shared OCSF scan"
        );

        let query_future = connector.query_by_event_class(event_class, start, end, limit, None);
        let rows = match tokio::time::timeout(Self::QUERY_TIMEOUT, query_future).await {
            Ok(Ok(qr)) => qr,
            Ok(Err(e)) => {
                let err_msg = e.to_string();
                warn!(
                    event_class = %event_class,
                    error = %err_msg,
                    "shared OCSF scan failed — erroring all rules that read it"
                );
                return Err(err_msg);
            }
            Err(_) => {
                warn!(
                    event_class = %event_class,
                    "shared OCSF scan timed out after 30s — erroring all rules that read it"
                );
                return Err(Self::TIMED_OUT.to_string());
            }
        };

        let scan_ms = scan_timer.elapsed().as_secs_f64() * 1000.0;
        info!(
            event_class = %event_class,
            scan_rows = rows.len(),
            scan_ms,
            "shared OCSF scan complete"
        );
        Ok((rows, scan_ms))
    }

    /// Evaluate the rules that read the same event classes against the
    /// cached scans of those classes. A rule that reads several classes
    /// sees the rows of all of them together. If one of its scans failed,
    /// the rule still alerts on what the others hold, with the failure
    /// attached, and otherwise reports the failure: see
    /// `with_scan_failures`.
    ///
    /// Timing attribution: every rule in the group reports a total
    /// `execution_time_ms` of `scan_time_ms + rule_filter_time_ms`, so
    /// per-rule metrics remain meaningful even though the scan is shared.
    /// The scans run in parallel, so the scan time of several classes is
    /// that of the slowest.
    fn evaluate_ocsf_group(
        &self,
        event_classes: &[OCSFEventClass],
        rule_ids: Vec<String>,
        scans: &HashMap<OCSFEventClass, ClassScan>,
    ) -> Vec<DetectionResult> {
        let mut parts: Vec<&QueryResult> = Vec::with_capacity(event_classes.len());
        let mut scan_ms: f64 = 0.0;
        let mut failures: Vec<String> = Vec::new();
        for event_class in event_classes {
            match scans.get(event_class) {
                Some(Ok((rows, ms))) => {
                    parts.push(rows);
                    scan_ms = scan_ms.max(*ms);
                }
                Some(Err(err_msg)) => failures.push(format!("{event_class}: {err_msg}")),
                None => failures.push(format!("{event_class}: not scanned")),
            }
        }
        if parts.is_empty() {
            let err_msg = failures.join("; ");
            return rule_ids
                .into_iter()
                .filter_map(|id| {
                    let rule = self.rules.get(&id)?;
                    Some(DetectionResult::error(&id, rule.name(), &err_msg))
                })
                .collect();
        }

        let scan_row_count: usize = parts.iter().map(|part| part.len()).sum();

        // For each rule in the group, apply its own filters against the
        // shared scans and evaluate independently. A rule that reads one
        // class reads the scan where it is. For several classes the rows
        // that pass in each are joined, so a scan is copied only for a
        // rule that has no filters.
        rule_ids
            .into_iter()
            .filter_map(|id| {
                let rule = self.rules.get(&id)?;
                let filter_timer = Instant::now();
                let result = if let [only] = parts.as_slice() {
                    let filtered = apply_filters(only, rule.filters());
                    rule.evaluate(filtered.as_ref().unwrap_or(only))
                } else {
                    let passing: Vec<QueryResult> = parts
                        .iter()
                        .map(|part| {
                            apply_filters(part, rule.filters()).unwrap_or_else(|| (*part).clone())
                        })
                        .collect();
                    rule.evaluate(&QueryResult::concat(passing))
                };
                let mut result = with_scan_failures(result, &id, rule.name(), &failures);
                let filter_ms = filter_timer.elapsed().as_secs_f64() * 1000.0;
                result.execution_time_ms = scan_ms + filter_ms;

                if result.triggered || result.error.is_some() {
                    info!(
                        rule_id = rule.id(),
                        triggered = result.triggered,
                        match_count = result.match_count,
                        pre_filter_count = scan_row_count,
                        scan_ms,
                        filter_ms,
                        "Detection triggered"
                    );
                } else {
                    debug!(
                        rule_id = rule.id(),
                        match_count = result.match_count,
                        pre_filter_count = scan_row_count,
                        scan_ms,
                        filter_ms,
                        "Detection completed (no match)"
                    );
                }

                Some(result)
            })
            .collect()
    }

    /// Load detection rules from YAML files in a directory.
    ///
    /// Returns the number of rules successfully loaded.
    pub fn load_rules_from_directory(&mut self, rules_dir: &Path) -> usize {
        let mut loaded = 0;

        let entries = match std::fs::read_dir(rules_dir) {
            Ok(entries) => entries,
            Err(e) => {
                warn!(dir = %rules_dir.display(), error = %e, "Failed to read rules directory");
                return 0;
            }
        };

        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
                continue;
            }

            match load_yaml_rules(&path) {
                Ok(rules) => {
                    for rule in rules {
                        self.register_rule(rule);
                        loaded += 1;
                    }
                }
                Err(e) => {
                    warn!(file = %path.display(), error = %e, "Failed to load rules from file");
                }
            }
        }

        loaded
    }

    /// Export all rules to a list of JSON maps.
    #[must_use]
    pub fn export_rules_to_dict(&self) -> Vec<serde_json::Map<String, serde_json::Value>> {
        self.rules.values().map(|r| r.to_dict()).collect()
    }
}

impl Default for DetectionRunner {
    fn default() -> Self {
        Self::new()
    }
}

/// Load detection rules from a YAML file.
///
/// Supports:
/// - `OCSFDetectionRule`: OCSF-native rules (has `event_class` field)
/// - `DualTargetDetectionRule`: Rules with `queries` dict or `log_type: cloudwatch_logs`
/// - `SQLDetectionRule`: Traditional SQL/Athena queries (has `query` field)
fn load_yaml_rules(
    file_path: &Path,
) -> Result<Vec<Box<dyn DetectionRule>>, Box<dyn std::error::Error>> {
    let content = std::fs::read_to_string(file_path)?;
    let data: serde_yaml::Value = serde_yaml::from_str(&content)?;

    let rule_defs: Vec<serde_yaml::Value> = match data {
        serde_yaml::Value::Sequence(seq) => seq,
        other => vec![other],
    };

    let mut rules: Vec<Box<dyn DetectionRule>> = Vec::new();

    for rule_def in rule_defs {
        let map = rule_def
            .as_mapping()
            .ok_or("Rule definition must be a mapping")?;

        // `event_class` is one class, or a list of them.
        let event_class_names: Option<Vec<&str>> = match map.get(yaml_key("event_class")) {
            Some(serde_yaml::Value::String(name)) => Some(vec![name.as_str()]),
            Some(serde_yaml::Value::Sequence(names)) => Some(
                names
                    .iter()
                    .map(|name| {
                        name.as_str()
                            .ok_or("event_class must be a class or a list of classes")
                    })
                    .collect::<Result<Vec<&str>, _>>()?,
            ),
            Some(_) => return Err("event_class must be a class or a list of classes".into()),
            None => None,
        };
        let has_queries = map.contains_key(yaml_key("queries"));
        let log_type = map
            .get(yaml_key("log_type"))
            .and_then(serde_yaml::Value::as_str)
            .unwrap_or("");

        let meta = parse_metadata(map)?;
        #[allow(clippy::cast_possible_truncation)]
        let threshold = map
            .get(yaml_key("threshold"))
            .and_then(serde_yaml::Value::as_u64)
            .unwrap_or(1) as usize;
        let group_by = map
            .get(yaml_key("group_by"))
            .and_then(serde_yaml::Value::as_sequence)
            .map_or_default(|seq| {
                seq.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            });

        if let Some(names) = event_class_names {
            // OCSF-native rule
            if names.is_empty() {
                return Err(format!("Rule '{}' names no event_class", meta.id).into());
            }
            let mut event_classes = Vec::with_capacity(names.len());
            for ec_str in names {
                let event_class = OCSFEventClass::from_yaml_str(ec_str).ok_or_else(|| {
                    format!("Unknown event_class '{}' in rule '{}'", ec_str, meta.id)
                })?;
                if !event_classes.contains(&event_class) {
                    event_classes.push(event_class);
                }
            }
            #[allow(clippy::cast_possible_truncation)]
            let limit = map
                .get(yaml_key("limit"))
                .and_then(serde_yaml::Value::as_u64)
                .unwrap_or(5000) as usize;
            let filters = parse_filters(map)?;
            let rule = OCSFDetectionRule {
                meta,
                event_classes,
                rule_filters: filters,
                threshold,
                limit,
                group_by_fields: group_by,
            };
            rules.push(Box::new(rule));
        } else if has_queries || log_type == "cloudwatch_logs" {
            let raw_queries = parse_queries(map, log_type);
            let rule = DualTargetDetectionRule::new(meta, raw_queries, threshold, group_by);
            rules.push(Box::new(rule));
        } else {
            let query = map
                .get(yaml_key("query"))
                .and_then(serde_yaml::Value::as_str)
                .unwrap_or("")
                .to_string();
            let rule = SQLDetectionRule {
                meta,
                query_template: query,
                threshold,
                group_by_fields: group_by,
            };
            rules.push(Box::new(rule));
        }
    }

    Ok(rules)
}

/// Create a YAML string key for map lookups.
fn yaml_key(key: &str) -> serde_yaml::Value {
    serde_yaml::Value::String(key.into())
}

fn parse_metadata(
    map: &serde_yaml::Mapping,
) -> Result<DetectionMetadata, Box<dyn std::error::Error>> {
    let get_str = |key: &str| -> String {
        map.get(yaml_key(key))
            .and_then(serde_yaml::Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let get_str_vec = |key: &str| -> Vec<String> {
        map.get(yaml_key(key))
            .and_then(serde_yaml::Value::as_sequence)
            .map_or_default(|seq| {
                seq.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
    };

    let id = get_str("id");
    if id.is_empty() {
        return Err("Rule must have an 'id' field".into());
    }
    let name = get_str("name");
    if name.is_empty() {
        return Err("Rule must have a 'name' field".into());
    }

    let severity_str = get_str("severity");
    let severity: Severity = if severity_str.is_empty() {
        Severity::Medium
    } else {
        serde_json::from_value(serde_json::Value::String(severity_str))?
    };

    let enabled = map
        .get(yaml_key("enabled"))
        .and_then(serde_yaml::Value::as_bool)
        .unwrap_or(true);

    Ok(DetectionMetadata {
        id,
        name,
        description: get_str("description"),
        author: get_str("author"),
        severity,
        tags: get_str_vec("tags"),
        mitre_attack: get_str_vec("mitre_attack"),
        references: get_str_vec("references"),
        data_sources: get_str_vec("data_sources"),
        schedule: {
            let s = get_str("schedule");
            if s.is_empty() {
                "rate(5 minutes)".into()
            } else {
                s
            }
        },
        enabled,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    })
}

fn parse_queries(map: &serde_yaml::Mapping, log_type: &str) -> HashMap<String, String> {
    // Try 'queries' dict first
    if let Some(queries_val) = map.get(yaml_key("queries"))
        && let Some(queries_map) = queries_val.as_mapping()
    {
        return queries_map
            .iter()
            .filter_map(|(k, v)| Some((k.as_str()?.to_string(), v.as_str()?.to_string())))
            .collect();
    }

    // Legacy: single 'query' field
    if let Some(query) = map
        .get(yaml_key("query"))
        .and_then(serde_yaml::Value::as_str)
    {
        let key = if log_type == "cloudwatch_logs" {
            "cloudwatch"
        } else {
            "athena"
        };
        let mut queries = HashMap::new();
        queries.insert(key.to_string(), query.to_string());
        return queries;
    }

    HashMap::new()
}

/// Parse the `filters` array from a YAML rule definition.
fn parse_filters(
    map: &serde_yaml::Mapping,
) -> Result<Vec<FieldFilter>, Box<dyn std::error::Error>> {
    let Some(filters_val) = map.get(yaml_key("filters")) else {
        return Ok(Vec::new());
    };
    let filters_seq = filters_val
        .as_sequence()
        .ok_or("'filters' must be a sequence")?;

    let mut filters = Vec::new();
    for filter_val in filters_seq {
        let fmap = filter_val
            .as_mapping()
            .ok_or("Each filter must be a mapping")?;

        let field = fmap
            .get(yaml_key("field"))
            .and_then(serde_yaml::Value::as_str)
            .ok_or("Filter must have a 'field'")?
            .to_string();

        let op = if let Some(v) = fmap
            .get(yaml_key("equals"))
            .and_then(serde_yaml::Value::as_str)
        {
            FilterOp::Equals(v.to_string())
        } else if let Some(v) = fmap
            .get(yaml_key("not_equals"))
            .and_then(serde_yaml::Value::as_str)
        {
            FilterOp::NotEquals(v.to_string())
        } else if let Some(v) = fmap
            .get(yaml_key("contains"))
            .and_then(serde_yaml::Value::as_str)
        {
            FilterOp::Contains(v.to_string())
        } else if let Some(seq) = fmap
            .get(yaml_key("in"))
            .and_then(serde_yaml::Value::as_sequence)
        {
            let values: Vec<String> = seq
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect();
            FilterOp::In(values)
        } else if let Some(v) = fmap
            .get(yaml_key("regex"))
            .and_then(serde_yaml::Value::as_str)
        {
            let re = Regex::new(v).map_err(|e| format!("Invalid regex '{v}' in filter: {e}"))?;
            FilterOp::Regex(re)
        } else if let Some(v) = fmap
            .get(yaml_key("not_regex"))
            .and_then(serde_yaml::Value::as_str)
        {
            // An exclusion that is not anchored at both ends lets an attacker
            // evade the rule by choosing a name that merely contains the
            // excluded text. rule-schema.json says the same, but only editors
            // read the schema — enforce it where rules are actually loaded.
            if !(v.starts_with('^') && v.ends_with('$')) {
                return Err(format!(
                    "not_regex '{v}' for field '{field}' must be anchored with ^...$"
                )
                .into());
            }
            let re =
                Regex::new(v).map_err(|e| format!("Invalid not_regex '{v}' in filter: {e}"))?;
            FilterOp::NotRegex(re)
        } else {
            return Err(format!("Filter for field '{field}' has no valid operator").into());
        };

        filters.push(FieldFilter { field, op });
    }

    Ok(filters)
}

/// Split `FieldFilter`s into pushdown `ColumnFilter`s and remaining post-query `FieldFilter`s.
///
/// All filter ops except `Regex` are now pushable to the Arrow layer.
/// `Equals` → `StringEquals`, `In` → `StringIn`, `Contains` → `StringContains`,
/// `NotEquals` → `StringNotEquals`. `Regex` and `NotRegex` stay post-query
/// filters.
fn split_filters(filters: &[FieldFilter]) -> (Vec<ColumnFilter>, Vec<FieldFilter>) {
    let mut pushdown = Vec::new();
    let mut post = Vec::new();
    for f in filters {
        match &f.op {
            FilterOp::Equals(val) => pushdown.push(ColumnFilter::StringEquals {
                path: f.field.clone(),
                value: val.clone(),
            }),
            FilterOp::In(vals) => pushdown.push(ColumnFilter::StringIn {
                path: f.field.clone(),
                values: vals.clone(),
            }),
            FilterOp::Contains(val) => pushdown.push(ColumnFilter::StringContains {
                path: f.field.clone(),
                value: val.clone(),
            }),
            FilterOp::NotEquals(val) => pushdown.push(ColumnFilter::StringNotEquals {
                path: f.field.clone(),
                value: val.clone(),
            }),
            FilterOp::Regex(_) | FilterOp::NotRegex(_) => post.push(f.clone()),
        }
    }
    (pushdown, post)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::connectors::ocsf::{OCSFEventClass, SecurityLakeError};
    use crate::connectors::result::QueryResult;
    use crate::json_row;

    /// A mock connector that returns preset results for both SQL and OCSF queries.
    struct MockConnector {
        result: QueryResult,
    }

    // Test stubs return canned values synchronously; the trait is async, so the
    // `async fn` is required by the signature, not a sign of a missing `.await`.
    #[allow(clippy::unused_async_trait_impl)]
    impl DataConnector for MockConnector {
        async fn query(
            &self,
            _sql: &str,
        ) -> Result<QueryResult, crate::connectors::base::ConnectorError> {
            Ok(self.result.clone())
        }
        async fn get_schema(
            &self,
        ) -> Result<HashMap<String, String>, crate::connectors::base::ConnectorError> {
            Ok(HashMap::new())
        }
        async fn check_health(
            &self,
        ) -> Result<
            crate::connectors::base::HealthCheckResult,
            crate::connectors::base::ConnectorError,
        > {
            Ok(crate::connectors::base::HealthCheckResult::new(
                "mock", true,
            ))
        }
    }

    // Test stubs return canned values synchronously; the trait is async, so the
    // `async fn` is required by the signature, not a sign of a missing `.await`.
    #[allow(clippy::unused_async_trait_impl)]
    impl SecurityLakeQueries for MockConnector {
        async fn query_by_event_class(
            &self,
            _event_class: OCSFEventClass,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
            _limit: usize,
            _filters: Option<&[crate::connectors::ocsf::ColumnFilter]>,
        ) -> Result<QueryResult, SecurityLakeError> {
            Ok(self.result.clone())
        }
        async fn query_authentication_events(
            &self,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
            _status: Option<&str>,
            _limit: usize,
        ) -> Result<QueryResult, SecurityLakeError> {
            Ok(self.result.clone())
        }
        async fn query_api_activity(
            &self,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
            _service: Option<&str>,
            _operation: Option<&str>,
            _limit: usize,
        ) -> Result<QueryResult, SecurityLakeError> {
            Ok(self.result.clone())
        }
        async fn query_network_activity(
            &self,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
            _src_ip: Option<&str>,
            _dst_ip: Option<&str>,
            _dst_port: Option<u16>,
            _limit: usize,
        ) -> Result<QueryResult, SecurityLakeError> {
            Ok(self.result.clone())
        }
        async fn query_security_findings(
            &self,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
            _severity: Option<&str>,
            _limit: usize,
        ) -> Result<QueryResult, SecurityLakeError> {
            Ok(self.result.clone())
        }
        async fn get_event_summary(
            &self,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
        ) -> Result<QueryResult, SecurityLakeError> {
            Ok(self.result.clone())
        }
    }

    fn sample_sql_rule() -> SQLDetectionRule {
        SQLDetectionRule {
            meta: DetectionMetadata {
                id: "test-rule".into(),
                name: "Test Rule".into(),
                severity: Severity::High,
                enabled: true,
                ..serde_json::from_str::<DetectionMetadata>(
                    r#"{"id":"test-rule","name":"Test Rule","severity":"high"}"#,
                )
                .unwrap()
            },
            query_template: "SELECT * FROM t WHERE time >= TIMESTAMP '{start_time}'".into(),
            threshold: 1,
            group_by_fields: Vec::new(),
        }
    }

    #[test]
    fn register_and_get_rule() {
        let mut runner = DetectionRunner::new();
        runner.register_rule(Box::new(sample_sql_rule()));
        assert!(runner.get_rule("test-rule").is_some());
        assert!(runner.get_rule("missing").is_none());
    }

    #[test]
    fn list_rules_enabled_only() {
        let mut runner = DetectionRunner::new();
        let mut rule = sample_sql_rule();
        runner.register_rule(Box::new(rule.clone()));

        rule.meta.id = "disabled-rule".into();
        rule.meta.name = "Disabled Rule".into();
        rule.meta.enabled = false;
        runner.register_rule(Box::new(rule));

        assert_eq!(runner.list_rules(true).len(), 1);
        assert_eq!(runner.list_rules(false).len(), 2);
    }

    #[tokio::test]
    async fn run_rule_not_found() {
        let runner = DetectionRunner::new();
        let connector = MockConnector {
            result: QueryResult::empty(),
        };
        let result = runner.run_rule("missing", &connector, None, None, 15).await;
        assert!(result.error.is_some());
    }

    #[tokio::test]
    async fn run_rule_triggers() {
        let mut runner = DetectionRunner::new();
        runner.register_rule(Box::new(sample_sql_rule()));

        let connector = MockConnector {
            result: QueryResult::from_maps(vec![
                json_row!("user" => "alice"),
                json_row!("user" => "bob"),
            ]),
        };
        let result = runner
            .run_rule("test-rule", &connector, None, None, 15)
            .await;
        assert!(result.triggered);
        assert_eq!(result.match_count, 2);
    }

    #[tokio::test]
    async fn run_ocsf_rule_with_pushdown_filters() {
        // Equals filters are pushed down as ColumnFilters to the connector.
        // The mock connector ignores them, so all 3 rows survive.
        let mut runner = DetectionRunner::new();
        let rule = OCSFDetectionRule {
            meta: DetectionMetadata {
                id: "ocsf-test".into(),
                name: "OCSF Test".into(),
                severity: Severity::High,
                enabled: true,
                ..serde_json::from_str::<DetectionMetadata>(
                    r#"{"id":"ocsf-test","name":"OCSF Test","severity":"high"}"#,
                )
                .unwrap()
            },
            event_classes: vec![OCSFEventClass::ApiActivity],
            rule_filters: vec![FieldFilter {
                field: "status_id".into(),
                op: FilterOp::Equals("1".into()),
            }],
            threshold: 1,
            limit: 5000,
            group_by_fields: Vec::new(),
        };
        runner.register_rule(Box::new(rule));

        let connector = MockConnector {
            result: QueryResult::from_maps(vec![
                json_row!("status_id" => "1", "op" => "AttachUserPolicy"),
                json_row!("status_id" => "2", "op" => "ListBuckets"),
                json_row!("status_id" => "1", "op" => "PutRolePolicy"),
            ]),
        };
        let result = runner
            .run_rule("ocsf-test", &connector, None, None, 15)
            .await;
        assert!(result.triggered);
        // Mock ignores ColumnFilter, so all 3 rows survive (real connector would filter)
        assert_eq!(result.match_count, 3);
    }

    #[tokio::test]
    async fn run_ocsf_rule_with_post_query_filters() {
        // Only Regex filters stay as post-query filters now (Contains/NotEquals
        // are pushed down to the connector as ColumnFilter variants).
        let mut runner = DetectionRunner::new();
        let rule = OCSFDetectionRule {
            meta: DetectionMetadata {
                id: "ocsf-post".into(),
                name: "OCSF Post".into(),
                severity: Severity::High,
                enabled: true,
                ..serde_json::from_str::<DetectionMetadata>(
                    r#"{"id":"ocsf-post","name":"OCSF Post","severity":"high"}"#,
                )
                .unwrap()
            },
            event_classes: vec![OCSFEventClass::ApiActivity],
            rule_filters: vec![FieldFilter {
                field: "op".into(),
                op: FilterOp::Regex(regex::Regex::new(".*Policy.*").unwrap()),
            }],
            threshold: 1,
            limit: 5000,
            group_by_fields: Vec::new(),
        };
        runner.register_rule(Box::new(rule));

        let connector = MockConnector {
            result: QueryResult::from_maps(vec![
                json_row!("status_id" => "1", "op" => "AttachUserPolicy"),
                json_row!("status_id" => "2", "op" => "ListBuckets"),
                json_row!("status_id" => "1", "op" => "PutRolePolicy"),
            ]),
        };
        let result = runner
            .run_rule("ocsf-post", &connector, None, None, 15)
            .await;
        assert!(result.triggered);
        assert_eq!(result.match_count, 2); // Regex(".*Policy.*") matches 2 of 3
    }

    #[test]
    fn parse_filters_rejects_unanchored_not_regex() {
        let parse = |pattern: &str| {
            let yaml =
                format!("filters:\n  - field: actor.session.issuer\n    not_regex: '{pattern}'\n");
            let map: serde_yaml::Mapping = serde_yaml::from_str(&yaml).unwrap();
            parse_filters(&map)
        };
        assert!(parse("irone-canary").is_err(), "bare substring rejected");
        assert!(
            parse("^arn:aws:iam::.*irone-canary").is_err(),
            "missing $ rejected"
        );
        assert!(parse("role/irone-canary$").is_err(), "missing ^ rejected");
        let ok = parse("^arn:aws:iam::123456789012:role/irone-canary-scheduler$").unwrap();
        assert!(matches!(ok[0].op, FilterOp::NotRegex(_)));
    }

    #[test]
    fn split_filters_separates_pushable_and_post() {
        let filters = vec![
            FieldFilter {
                field: "api.operation".into(),
                op: FilterOp::Equals("GetCallerIdentity".into()),
            },
            FieldFilter {
                field: "status".into(),
                op: FilterOp::Contains("Success".into()),
            },
            FieldFilter {
                field: "api.service.name".into(),
                op: FilterOp::In(vec!["sts".into(), "iam".into()]),
            },
            FieldFilter {
                field: "actor".into(),
                op: FilterOp::NotEquals("root".into()),
            },
        ];
        let (pushdown, post) = super::split_filters(&filters);
        assert_eq!(pushdown.len(), 4); // Equals + Contains + In + NotEquals
        assert_eq!(post.len(), 0); // Only Regex stays post-query
        assert!(
            matches!(&pushdown[0], ColumnFilter::StringEquals { path, .. } if path == "api.operation")
        );
        assert!(
            matches!(&pushdown[1], ColumnFilter::StringContains { path, .. } if path == "status")
        );
        assert!(
            matches!(&pushdown[2], ColumnFilter::StringIn { path, .. } if path == "api.service.name")
        );
        assert!(
            matches!(&pushdown[3], ColumnFilter::StringNotEquals { path, .. } if path == "actor")
        );
    }

    #[tokio::test]
    async fn run_all_runs_enabled_rules() {
        let mut runner = DetectionRunner::new();
        runner.register_rule(Box::new(sample_sql_rule()));

        let connector = MockConnector {
            result: QueryResult::from_maps(vec![json_row!("x" => 1)]),
        };
        let results = runner.run_all(&connector, None, None, 15, None).await;
        assert_eq!(results.len(), 1);
        assert!(results[0].triggered);
    }

    /// Exercises the `buffer_unordered` path with more rules than the
    /// concurrency cap — guards against regressions where a refactor
    /// reintroduces a synchronous chunk barrier or loses rules in flight.
    ///
    /// Result order is unspecified (work-stealing), so assertions index by
    /// rule id rather than by position.
    #[tokio::test]
    async fn run_all_processes_rules_beyond_concurrency_cap() {
        let mut runner = DetectionRunner::new();
        // 12 rules > MAX_CONCURRENT (5) — forces buffer_unordered to do
        // at least two "waves" of work-stealing.
        for i in 0..12 {
            let mut rule = sample_sql_rule();
            rule.meta.id = format!("rule-{i}");
            rule.meta.name = format!("Rule {i}");
            runner.register_rule(Box::new(rule));
        }

        let connector = MockConnector {
            result: QueryResult::from_maps(vec![json_row!("x" => 1)]),
        };
        let results = runner.run_all(&connector, None, None, 15, None).await;

        assert_eq!(results.len(), 12);
        let ids: std::collections::HashSet<_> = results.iter().map(|r| r.rule_id.clone()).collect();
        for i in 0..12 {
            assert!(ids.contains(&format!("rule-{i}")), "missing rule-{i}");
        }
        assert!(results.iter().all(|r| r.triggered));
    }

    // --- Scan cache tests (run_ocsf_group path) ---
    //
    // These exercise the 2026-04-11 scan cache refactor: rules sharing
    // an event_class must coalesce onto a single connector query, with
    // each rule still producing its own match_count via post-query
    // filters over the shared QueryResult.

    /// Build an OCSF rule inline with a specific set of filters.
    fn make_ocsf_rule(
        id: &str,
        event_class: OCSFEventClass,
        filters: Vec<FieldFilter>,
        threshold: usize,
    ) -> OCSFDetectionRule {
        make_ocsf_rule_over(id, vec![event_class], filters, threshold)
    }

    /// Build an OCSF rule that reads several event classes.
    fn make_ocsf_rule_over(
        id: &str,
        event_classes: Vec<OCSFEventClass>,
        filters: Vec<FieldFilter>,
        threshold: usize,
    ) -> OCSFDetectionRule {
        OCSFDetectionRule {
            meta: DetectionMetadata {
                id: id.into(),
                name: id.into(),
                severity: Severity::High,
                enabled: true,
                ..serde_json::from_str::<DetectionMetadata>(
                    r#"{"id":"x","name":"x","severity":"high"}"#,
                )
                .unwrap()
            },
            event_classes,
            rule_filters: filters,
            threshold,
            limit: 5000,
            group_by_fields: Vec::new(),
        }
    }

    /// A `MockConnector` variant that records how many times
    /// `query_by_event_class` is called, so tests can assert scan
    /// deduplication.
    struct CountingConnector {
        result: QueryResult,
        calls: std::sync::atomic::AtomicUsize,
    }

    // Test stubs return canned values synchronously; the trait is async, so the
    // `async fn` is required by the signature, not a sign of a missing `.await`.
    #[allow(clippy::unused_async_trait_impl)]
    impl DataConnector for CountingConnector {
        async fn query(
            &self,
            _sql: &str,
        ) -> Result<QueryResult, crate::connectors::base::ConnectorError> {
            Ok(self.result.clone())
        }
        async fn get_schema(
            &self,
        ) -> Result<HashMap<String, String>, crate::connectors::base::ConnectorError> {
            Ok(HashMap::new())
        }
        async fn check_health(
            &self,
        ) -> Result<
            crate::connectors::base::HealthCheckResult,
            crate::connectors::base::ConnectorError,
        > {
            Ok(crate::connectors::base::HealthCheckResult::new(
                "counting", true,
            ))
        }
    }

    // Test stubs return canned values synchronously; the trait is async, so the
    // `async fn` is required by the signature, not a sign of a missing `.await`.
    #[allow(clippy::unused_async_trait_impl)]
    impl SecurityLakeQueries for CountingConnector {
        async fn query_by_event_class(
            &self,
            _event_class: OCSFEventClass,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
            _limit: usize,
            _filters: Option<&[ColumnFilter]>,
        ) -> Result<QueryResult, crate::connectors::ocsf::SecurityLakeError> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(self.result.clone())
        }
        async fn query_authentication_events(
            &self,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
            _status: Option<&str>,
            _limit: usize,
        ) -> Result<QueryResult, crate::connectors::ocsf::SecurityLakeError> {
            Ok(self.result.clone())
        }
        async fn query_api_activity(
            &self,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
            _service: Option<&str>,
            _operation: Option<&str>,
            _limit: usize,
        ) -> Result<QueryResult, crate::connectors::ocsf::SecurityLakeError> {
            Ok(self.result.clone())
        }
        async fn query_network_activity(
            &self,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
            _src_ip: Option<&str>,
            _dst_ip: Option<&str>,
            _dst_port: Option<u16>,
            _limit: usize,
        ) -> Result<QueryResult, crate::connectors::ocsf::SecurityLakeError> {
            Ok(self.result.clone())
        }
        async fn query_security_findings(
            &self,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
            _severity: Option<&str>,
            _limit: usize,
        ) -> Result<QueryResult, crate::connectors::ocsf::SecurityLakeError> {
            Ok(self.result.clone())
        }
        async fn get_event_summary(
            &self,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
        ) -> Result<QueryResult, crate::connectors::ocsf::SecurityLakeError> {
            Ok(self.result.clone())
        }
    }

    /// A connector that answers each event class with its own rows, counts
    /// the scans, and can fail the scan of one class.
    struct ByClassConnector {
        result: QueryResult,
        by_class: HashMap<OCSFEventClass, QueryResult>,
        failing: Option<OCSFEventClass>,
        hanging: Option<OCSFEventClass>,
        calls: std::sync::atomic::AtomicUsize,
    }

    // Test stubs return canned values synchronously; the trait is async, so the
    // `async fn` is required by the signature, not a sign of a missing `.await`.
    #[allow(clippy::unused_async_trait_impl)]
    impl DataConnector for ByClassConnector {
        async fn query(
            &self,
            _sql: &str,
        ) -> Result<QueryResult, crate::connectors::base::ConnectorError> {
            Ok(self.result.clone())
        }
        async fn get_schema(
            &self,
        ) -> Result<HashMap<String, String>, crate::connectors::base::ConnectorError> {
            Ok(HashMap::new())
        }
        async fn check_health(
            &self,
        ) -> Result<
            crate::connectors::base::HealthCheckResult,
            crate::connectors::base::ConnectorError,
        > {
            Ok(crate::connectors::base::HealthCheckResult::new(
                "by-class", true,
            ))
        }
    }

    // Test stubs return canned values synchronously; the trait is async, so the
    // `async fn` is required by the signature, not a sign of a missing `.await`.
    #[allow(clippy::unused_async_trait_impl)]
    impl SecurityLakeQueries for ByClassConnector {
        async fn query_by_event_class(
            &self,
            event_class: OCSFEventClass,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
            _limit: usize,
            _filters: Option<&[ColumnFilter]>,
        ) -> Result<QueryResult, crate::connectors::ocsf::SecurityLakeError> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if self.hanging == Some(event_class) {
                std::future::pending::<()>().await;
            }
            if self.failing == Some(event_class) {
                return Err(crate::connectors::ocsf::SecurityLakeError::QueryFailed(
                    "scan failed".into(),
                ));
            }
            Ok(self
                .by_class
                .get(&event_class)
                .cloned()
                .unwrap_or_else(QueryResult::empty))
        }
        async fn query_authentication_events(
            &self,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
            _status: Option<&str>,
            _limit: usize,
        ) -> Result<QueryResult, crate::connectors::ocsf::SecurityLakeError> {
            Ok(self.result.clone())
        }
        async fn query_api_activity(
            &self,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
            _service: Option<&str>,
            _operation: Option<&str>,
            _limit: usize,
        ) -> Result<QueryResult, crate::connectors::ocsf::SecurityLakeError> {
            Ok(self.result.clone())
        }
        async fn query_network_activity(
            &self,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
            _src_ip: Option<&str>,
            _dst_ip: Option<&str>,
            _dst_port: Option<u16>,
            _limit: usize,
        ) -> Result<QueryResult, crate::connectors::ocsf::SecurityLakeError> {
            Ok(self.result.clone())
        }
        async fn query_security_findings(
            &self,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
            _severity: Option<&str>,
            _limit: usize,
        ) -> Result<QueryResult, crate::connectors::ocsf::SecurityLakeError> {
            Ok(self.result.clone())
        }
        async fn get_event_summary(
            &self,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
        ) -> Result<QueryResult, crate::connectors::ocsf::SecurityLakeError> {
            Ok(self.result.clone())
        }
    }

    fn op_is(name: &str) -> Vec<FieldFilter> {
        vec![FieldFilter {
            field: "op".into(),
            op: FilterOp::Equals(name.into()),
        }]
    }

    /// IAM writes are filed under Account Change, reads under API Activity.
    fn iam_lake(failing: Option<OCSFEventClass>) -> ByClassConnector {
        let mut by_class = HashMap::new();
        by_class.insert(
            OCSFEventClass::ApiActivity,
            QueryResult::from_maps(vec![
                json_row!("op" => "GetRole", "status" => "Success"),
                json_row!("op" => "ListRoles", "status" => "Success"),
            ]),
        );
        by_class.insert(
            OCSFEventClass::AccountChange,
            QueryResult::from_maps(vec![
                json_row!("op" => "CreateRole", "status" => "Success", "user" => "mallory"),
            ]),
        );
        ByClassConnector {
            result: QueryResult::empty(),
            by_class,
            failing,
            hanging: None,
            calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// The bug this guards against: a rule that named only API Activity
    /// never saw an IAM write, because Security Lake files those under
    /// Account Change. A rule that names both classes sees the rows of both.
    #[tokio::test]
    async fn a_rule_over_several_classes_sees_the_rows_of_each() {
        let mut runner = DetectionRunner::new();
        runner.register_rule(Box::new(make_ocsf_rule(
            "one-class",
            OCSFEventClass::ApiActivity,
            op_is("CreateRole"),
            1,
        )));
        runner.register_rule(Box::new(make_ocsf_rule_over(
            "two-classes",
            vec![OCSFEventClass::ApiActivity, OCSFEventClass::AccountChange],
            op_is("CreateRole"),
            1,
        )));
        runner.register_rule(Box::new(make_ocsf_rule_over(
            "two-classes-read",
            vec![OCSFEventClass::AccountChange, OCSFEventClass::ApiActivity],
            op_is("GetRole"),
            1,
        )));
        runner.register_rule(Box::new(make_ocsf_rule_over(
            "two-classes-every-row",
            vec![OCSFEventClass::ApiActivity, OCSFEventClass::AccountChange],
            vec![],
            1,
        )));

        let connector = iam_lake(None);
        let results = runner.run_all(&connector, None, None, 15, None).await;
        let by_id: HashMap<&str, &DetectionResult> =
            results.iter().map(|r| (r.rule_id.as_str(), r)).collect();

        assert_eq!(results.len(), 4);
        assert_eq!(by_id["one-class"].match_count, 0);
        assert!(!by_id["one-class"].triggered);
        assert_eq!(by_id["two-classes"].match_count, 1);
        assert!(by_id["two-classes"].triggered);
        assert_eq!(by_id["two-classes-read"].match_count, 1);
        assert_eq!(by_id["two-classes-every-row"].match_count, 3);
        assert!(results.iter().all(|r| r.error.is_none()));

        // Each class is scanned once, however the rules name them.
        assert_eq!(
            connector.calls.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "one scan for each class, shared by every rule that reads it"
        );
    }

    /// `run_rule` (one rule, run by itself) reads every class of the rule too.
    #[tokio::test]
    async fn a_rule_run_by_itself_reads_each_of_its_classes() {
        let mut runner = DetectionRunner::new();
        runner.register_rule(Box::new(make_ocsf_rule_over(
            "two-classes",
            vec![OCSFEventClass::ApiActivity, OCSFEventClass::AccountChange],
            // A regex stays a post-query filter. The mock ignores pushed-down ones.
            vec![FieldFilter {
                field: "op".into(),
                op: FilterOp::Regex(regex::Regex::new("^CreateRole$").unwrap()),
            }],
            1,
        )));
        let connector = iam_lake(None);
        let result = runner
            .run_rule("two-classes", &connector, None, None, 15)
            .await;
        assert!(result.error.is_none());
        assert_eq!(result.match_count, 1);
        assert!(result.triggered);
        assert_eq!(
            connector.calls.load(std::sync::atomic::Ordering::Relaxed),
            2
        );
    }

    /// When one class of a rule can't be read: matches in the classes that
    /// were read still alert, with the failure attached, and a rule with no
    /// match there reports the failure instead of "no matches". Rules that
    /// do not read the failed class are unaffected.
    #[tokio::test]
    async fn a_failed_scan_neither_hides_matches_nor_passes_as_quiet() {
        let found = || {
            vec![FieldFilter {
                field: "op".into(),
                op: FilterOp::Regex(regex::Regex::new("^GetRole$").unwrap()),
            }]
        };
        let absent = || {
            vec![FieldFilter {
                field: "op".into(),
                op: FilterOp::Regex(regex::Regex::new("^NeverSeen$").unwrap()),
            }]
        };
        let both = || vec![OCSFEventClass::ApiActivity, OCSFEventClass::AccountChange];
        let mut runner = DetectionRunner::new();
        runner.register_rule(Box::new(make_ocsf_rule(
            "api-only",
            OCSFEventClass::ApiActivity,
            found(),
            1,
        )));
        runner.register_rule(Box::new(make_ocsf_rule(
            "failed-only",
            OCSFEventClass::AccountChange,
            found(),
            1,
        )));
        runner.register_rule(Box::new(make_ocsf_rule_over(
            "both-found",
            both(),
            found(),
            1,
        )));
        runner.register_rule(Box::new(make_ocsf_rule_over(
            "both-absent",
            both(),
            absent(),
            1,
        )));
        // One match was read, and the threshold might have been met in the
        // class that was not.
        runner.register_rule(Box::new(make_ocsf_rule_over(
            "both-under-threshold",
            both(),
            found(),
            2,
        )));

        let connector = iam_lake(Some(OCSFEventClass::AccountChange));
        let results = runner.run_all(&connector, None, None, 15, None).await;
        assert_eq!(results.len(), 5);
        let mut all: Vec<DetectionResult> = results;
        for id in [
            "both-found",
            "both-absent",
            "both-under-threshold",
            "failed-only",
        ] {
            let mut alone = runner.run_rule(id, &connector, None, None, 15).await;
            alone.rule_id = format!("{id}/alone");
            all.push(alone);
        }
        let by_id: HashMap<&str, &DetectionResult> =
            all.iter().map(|r| (r.rule_id.as_str(), r)).collect();

        assert!(by_id["api-only"].error.is_none());
        assert_eq!(by_id["api-only"].match_count, 1);

        for id in ["both-found", "both-found/alone"] {
            assert!(by_id[id].triggered, "{id} must still alert");
            assert_eq!(by_id[id].match_count, 1, "{id}");
            let error = by_id[id].error.as_deref().unwrap_or_default();
            assert!(error.contains("Account Change"), "{id}: {error}");
        }
        for id in [
            "both-absent",
            "both-absent/alone",
            "both-under-threshold",
            "both-under-threshold/alone",
            "failed-only",
            "failed-only/alone",
        ] {
            assert!(!by_id[id].triggered, "{id}");
            assert!(by_id[id].error.is_some(), "{id} must not pass as quiet");
        }
    }

    /// A class whose scan never answers is a failed class, not a failed
    /// rule: the match in the class that was read still alerts.
    #[tokio::test(start_paused = true)]
    async fn a_scan_that_hangs_does_not_hide_matches_in_another_class() {
        let op = |pattern: &str| {
            vec![FieldFilter {
                field: "op".into(),
                op: FilterOp::Regex(regex::Regex::new(pattern).unwrap()),
            }]
        };
        let both = || vec![OCSFEventClass::ApiActivity, OCSFEventClass::AccountChange];
        let mut runner = DetectionRunner::new();
        runner.register_rule(Box::new(make_ocsf_rule_over(
            "found",
            both(),
            op("^GetRole$"),
            1,
        )));
        runner.register_rule(Box::new(make_ocsf_rule_over(
            "absent",
            both(),
            op("^Never$"),
            1,
        )));

        let mut connector = iam_lake(None);
        connector.hanging = Some(OCSFEventClass::AccountChange);

        let mut all = runner.run_all(&connector, None, None, 15, None).await;
        for id in ["found", "absent"] {
            let mut alone = runner.run_rule(id, &connector, None, None, 15).await;
            alone.rule_id = format!("{id}/alone");
            all.push(alone);
        }
        let by_id: HashMap<&str, &DetectionResult> =
            all.iter().map(|r| (r.rule_id.as_str(), r)).collect();

        for id in ["found", "found/alone"] {
            assert!(by_id[id].triggered, "{id} must still alert");
            let error = by_id[id].error.as_deref().unwrap_or_default();
            assert!(error.contains("timed out"), "{id}: {error}");
        }
        for id in ["absent", "absent/alone"] {
            assert!(!by_id[id].triggered, "{id}");
            assert!(by_id[id].error.is_some(), "{id} must not pass as quiet");
        }
    }

    fn load_one(yaml: &str) -> Result<Vec<Box<dyn DetectionRule>>, String> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rule.yaml");
        std::fs::write(&path, yaml).unwrap();
        load_yaml_rules(&path).map_err(|e| e.to_string())
    }

    #[test]
    fn load_yaml_rule_with_several_event_classes() {
        let rules = load_one(
            "id: detect-x\nname: X\nseverity: high\nevent_class:\n  - account_change\n  - api_activity\n  - account_change\nfilters:\n  - field: api.operation\n    equals: CreateRole\n",
        )
        .unwrap();
        assert_eq!(rules.len(), 1);
        let DetectionQuery::Ocsf { event_classes, .. } =
            rules[0].build_query(Utc::now(), Utc::now())
        else {
            panic!("Expected OCSF query");
        };
        // In the order written, each class once.
        assert_eq!(
            event_classes,
            vec![OCSFEventClass::AccountChange, OCSFEventClass::ApiActivity]
        );
        // The group key does not depend on the order written.
        assert_eq!(
            rules[0].ocsf_group_key().unwrap().0,
            vec![OCSFEventClass::AccountChange, OCSFEventClass::ApiActivity]
        );
        assert_eq!(
            rules[0].event_class_name().as_deref(),
            Some("Account Change, API Activity")
        );
    }

    #[test]
    fn load_yaml_rule_rejects_event_classes_it_cannot_read() {
        let head = "id: detect-x\nname: X\nseverity: high\n";
        for bad in [
            "event_class: []\n",
            "event_class:\n  - api_activity\n  - nonsense\n",
            "event_class:\n  - api_activity\n  - 3001\n",
            "event_class: 6003\n",
            "event_class: nonsense\n",
        ] {
            assert!(
                load_one(&format!("{head}{bad}")).is_err(),
                "should not load: {bad}"
            );
        }
    }

    /// Every IAM rule in the shipped rules reads Account Change, where
    /// Security Lake files IAM writes.
    #[test]
    fn shipped_iam_rules_read_account_change() {
        let mut runner = DetectionRunner::new();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
        assert!(runner.load_rules_from_directory(&dir) > 0);
        for id in [
            "canary-iam-trust-policy",
            "detect-iam-role-trust-policy-modified",
            "detect-iam-user-role-creation",
            "detect-iam-priv-esc",
            "detect-access-key-created",
        ] {
            let rule = runner
                .get_rule(id)
                .unwrap_or_else(|| panic!("no rule {id}"));
            let (classes, _) = rule.ocsf_group_key().unwrap();
            assert!(
                classes.contains(&OCSFEventClass::AccountChange),
                "{id} does not read Account Change"
            );
        }
    }

    /// Core scan-cache correctness: 5 OCSF rules sharing the same
    /// `event_class` should produce ONE underlying `query_by_event_class`
    /// call, and each rule should apply its own filters to compute its
    /// own distinct match count.
    #[tokio::test]
    async fn scan_cache_coalesces_rules_sharing_event_class() {
        let mut runner = DetectionRunner::new();

        // 5 rules, all api_activity, each with a different filter
        runner.register_rule(Box::new(make_ocsf_rule(
            "r-attach",
            OCSFEventClass::ApiActivity,
            vec![FieldFilter {
                field: "op".into(),
                op: FilterOp::Equals("AttachUserPolicy".into()),
            }],
            1,
        )));
        runner.register_rule(Box::new(make_ocsf_rule(
            "r-put-role",
            OCSFEventClass::ApiActivity,
            vec![FieldFilter {
                field: "op".into(),
                op: FilterOp::Equals("PutRolePolicy".into()),
            }],
            1,
        )));
        runner.register_rule(Box::new(make_ocsf_rule(
            "r-list",
            OCSFEventClass::ApiActivity,
            vec![FieldFilter {
                field: "op".into(),
                op: FilterOp::Equals("ListBuckets".into()),
            }],
            1,
        )));
        runner.register_rule(Box::new(make_ocsf_rule(
            "r-none",
            OCSFEventClass::ApiActivity,
            vec![FieldFilter {
                field: "op".into(),
                op: FilterOp::Equals("NeverMatches".into()),
            }],
            1,
        )));
        runner.register_rule(Box::new(make_ocsf_rule(
            "r-all-api",
            OCSFEventClass::ApiActivity,
            vec![], // no filter — matches every row
            1,
        )));

        let connector = CountingConnector {
            result: QueryResult::from_maps(vec![
                json_row!("op" => "AttachUserPolicy", "user" => "alice"),
                json_row!("op" => "ListBuckets", "user" => "alice"),
                json_row!("op" => "PutRolePolicy", "user" => "bob"),
                json_row!("op" => "ListBuckets", "user" => "charlie"),
            ]),
            calls: std::sync::atomic::AtomicUsize::new(0),
        };

        let results = runner.run_all(&connector, None, None, 15, None).await;

        // ASSERTION 1: exactly ONE scan, not 5 — that's the whole point
        assert_eq!(
            connector.calls.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "scan cache should coalesce 5 rules into 1 underlying query"
        );

        // ASSERTION 2: every rule produces the correct per-rule match count
        assert_eq!(results.len(), 5);
        let by_id: HashMap<&str, &DetectionResult> =
            results.iter().map(|r| (r.rule_id.as_str(), r)).collect();
        assert_eq!(by_id["r-attach"].match_count, 1);
        assert!(by_id["r-attach"].triggered);
        assert_eq!(by_id["r-put-role"].match_count, 1);
        assert_eq!(by_id["r-list"].match_count, 2); // two ListBuckets rows
        assert_eq!(by_id["r-none"].match_count, 0);
        assert!(!by_id["r-none"].triggered);
        assert_eq!(by_id["r-all-api"].match_count, 4); // all rows
    }

    /// Rules targeting different event classes should NOT share a scan.
    /// 3 distinct event classes ⇒ 3 distinct scans.
    #[tokio::test]
    async fn scan_cache_does_not_cross_event_class_boundaries() {
        let mut runner = DetectionRunner::new();

        runner.register_rule(Box::new(make_ocsf_rule(
            "r-api",
            OCSFEventClass::ApiActivity,
            vec![],
            1,
        )));
        runner.register_rule(Box::new(make_ocsf_rule(
            "r-auth",
            OCSFEventClass::Authentication,
            vec![],
            1,
        )));
        runner.register_rule(Box::new(make_ocsf_rule(
            "r-acct",
            OCSFEventClass::AccountChange,
            vec![],
            1,
        )));

        let connector = CountingConnector {
            result: QueryResult::from_maps(vec![json_row!("x" => "1")]),
            calls: std::sync::atomic::AtomicUsize::new(0),
        };

        let results = runner.run_all(&connector, None, None, 15, None).await;

        // 3 distinct event_classes ⇒ 3 distinct scans
        assert_eq!(
            connector.calls.load(std::sync::atomic::Ordering::Relaxed),
            3
        );
        assert_eq!(results.len(), 3);
    }

    /// Rules within a group must not leak filter state across each
    /// other — one rule with a narrow filter must not cause another
    /// rule in the same group to see an already-filtered `QueryResult`.
    /// The canonical regression: if someone rewrites the group loop to
    /// mutate the `shared_qr` in place, this test fails.
    #[tokio::test]
    async fn scan_cache_isolates_per_rule_filters() {
        let mut runner = DetectionRunner::new();

        // Two rules in same group. First filters to 1 row, second
        // filters to a different row. Both should see 1 match each.
        runner.register_rule(Box::new(make_ocsf_rule(
            "r-alice",
            OCSFEventClass::ApiActivity,
            vec![FieldFilter {
                field: "user".into(),
                op: FilterOp::Equals("alice".into()),
            }],
            1,
        )));
        runner.register_rule(Box::new(make_ocsf_rule(
            "r-bob",
            OCSFEventClass::ApiActivity,
            vec![FieldFilter {
                field: "user".into(),
                op: FilterOp::Equals("bob".into()),
            }],
            1,
        )));

        let connector = CountingConnector {
            result: QueryResult::from_maps(vec![
                json_row!("user" => "alice", "op" => "A"),
                json_row!("user" => "bob",   "op" => "B"),
                json_row!("user" => "carol", "op" => "C"),
            ]),
            calls: std::sync::atomic::AtomicUsize::new(0),
        };

        let results = runner.run_all(&connector, None, None, 15, None).await;
        assert_eq!(
            connector.calls.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        let by_id: HashMap<&str, &DetectionResult> =
            results.iter().map(|r| (r.rule_id.as_str(), r)).collect();
        assert_eq!(by_id["r-alice"].match_count, 1);
        assert_eq!(by_id["r-bob"].match_count, 1);
    }

    /// Mixed group: OCSF rules coalesce, SQL rules go through individual
    /// `run_rule`. Both must produce results; scan counts reflect the mix.
    #[tokio::test]
    async fn scan_cache_mixed_ocsf_and_sql_rules() {
        let mut runner = DetectionRunner::new();

        runner.register_rule(Box::new(make_ocsf_rule(
            "r-api-1",
            OCSFEventClass::ApiActivity,
            vec![],
            1,
        )));
        runner.register_rule(Box::new(make_ocsf_rule(
            "r-api-2",
            OCSFEventClass::ApiActivity,
            vec![],
            1,
        )));
        runner.register_rule(Box::new(sample_sql_rule())); // "test-rule"

        let connector = CountingConnector {
            result: QueryResult::from_maps(vec![json_row!("x" => "1")]),
            calls: std::sync::atomic::AtomicUsize::new(0),
        };

        let results = runner.run_all(&connector, None, None, 15, None).await;

        // 1 scan for the api_activity group of 2 rules + 0 OCSF scans
        // for the SQL rule (SQL goes through connector.query, not
        // query_by_event_class — so the calls counter doesn't increment
        // for it).
        assert_eq!(
            connector.calls.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "OCSF group should scan once; SQL rule uses separate connector.query path"
        );
        assert_eq!(results.len(), 3);
    }

    #[test]
    fn export_rules_to_dict() {
        let mut runner = DetectionRunner::new();
        runner.register_rule(Box::new(sample_sql_rule()));
        let dicts = runner.export_rules_to_dict();
        assert_eq!(dicts.len(), 1);
        assert_eq!(dicts[0]["id"], "test-rule");
    }

    #[test]
    fn load_yaml_rules_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("rules.yaml");
        let mut f = std::fs::File::create(&file_path).unwrap();
        writeln!(
            f,
            r#"- id: yaml-rule-1
  name: YAML Rule 1
  severity: high
  threshold: 1
  query: "SELECT * FROM t WHERE time >= TIMESTAMP '{{start_time}}'"
- id: yaml-rule-2
  name: YAML Rule 2
  severity: low
  threshold: 5
  query: "SELECT count(*) FROM t"
"#
        )
        .unwrap();

        let mut runner = DetectionRunner::new();
        let loaded = runner.load_rules_from_directory(dir.path());
        assert_eq!(loaded, 2);
        assert!(runner.get_rule("yaml-rule-1").is_some());
        assert!(runner.get_rule("yaml-rule-2").is_some());
    }

    #[test]
    fn load_yaml_dual_target_rule() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("dual.yaml");
        let mut f = std::fs::File::create(&file_path).unwrap();
        writeln!(
            f,
            r#"- id: dual-rule
  name: Dual Target Rule
  severity: medium
  queries:
    cloudwatch: "fields @timestamp | filter @message like /ERROR/"
    athena: "SELECT * FROM t WHERE severity >= 4"
"#
        )
        .unwrap();

        let mut runner = DetectionRunner::new();
        let loaded = runner.load_rules_from_directory(dir.path());
        assert_eq!(loaded, 1);

        let rule = runner.get_rule("dual-rule").unwrap();
        assert_eq!(rule.name(), "Dual Target Rule");
    }

    #[test]
    fn load_yaml_ocsf_rule() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("ocsf.yaml");
        let mut f = std::fs::File::create(&file_path).unwrap();
        writeln!(
            f,
            r#"id: detect-iam-priv-esc
name: IAM Privilege Escalation
severity: high
event_class: api_activity
limit: 5000
threshold: 1
filters:
  - field: api.operation
    in: [AttachUserPolicy, AttachRolePolicy, PutUserPolicy, PutRolePolicy]
  - field: status_id
    equals: "1"
"#
        )
        .unwrap();

        let mut runner = DetectionRunner::new();
        let loaded = runner.load_rules_from_directory(dir.path());
        assert_eq!(loaded, 1);

        let rule = runner.get_rule("detect-iam-priv-esc").unwrap();
        assert_eq!(rule.name(), "IAM Privilege Escalation");
        assert_eq!(rule.filters().len(), 2);

        let DetectionQuery::Ocsf {
            event_classes,
            limit,
        } = rule.build_query(Utc::now(), Utc::now())
        else {
            panic!("Expected OCSF query");
        };
        assert_eq!(event_classes, vec![OCSFEventClass::ApiActivity]);
        assert_eq!(limit, 5000);
    }

    #[test]
    fn load_yaml_ocsf_rule_with_regex_filter() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("regex.yaml");
        let mut f = std::fs::File::create(&file_path).unwrap();
        writeln!(
            f,
            r#"id: regex-rule
name: Regex Rule
severity: medium
event_class: authentication
threshold: 1
filters:
  - field: actor.user.name
    regex: "^admin-\\d+$"
"#
        )
        .unwrap();

        let mut runner = DetectionRunner::new();
        let loaded = runner.load_rules_from_directory(dir.path());
        assert_eq!(loaded, 1);
        assert_eq!(runner.get_rule("regex-rule").unwrap().filters().len(), 1);
    }
}
