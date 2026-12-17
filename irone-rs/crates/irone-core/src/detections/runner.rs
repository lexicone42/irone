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

    /// Shared scans use a higher limit than individual per-rule scans.
    /// Per-rule scans apply pushdown filters that narrow to a tiny
    /// subset, so `limit=5000` is plenty. Shared scans have no pushdown,
    /// so the same limit truncates data before rare-pattern rules see
    /// their matching events. 100K is large enough for an hour of
    /// `CloudTrail` across multiple accounts while staying well within
    /// Lambda's 1 GB memory budget.
    const SHARED_SCAN_LIMIT: usize = 100_000;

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
                    connector.query(sql).await.map_err(|e| e.to_string())
                }
                DetectionQuery::Ocsf { event_class, limit } => {
                    let cf = if pushdown_filters.is_empty() {
                        None
                    } else {
                        Some(pushdown_filters.as_slice())
                    };
                    debug!(
                        rule_id,
                        event_class = %event_class,
                        limit,
                        pushdown = pushdown_filters.len(),
                        post_filter = post_filters.len(),
                        "Executing OCSF detection query"
                    );
                    connector
                        .query_by_event_class(*event_class, start, end, *limit, cf)
                        .await
                        .map_err(|e| e.to_string())
                }
            }
        };

        let qr = match tokio::time::timeout(Self::QUERY_TIMEOUT, query_future).await {
            Ok(Ok(qr)) => qr,
            Ok(Err(e)) => {
                warn!(rule_id, error = %e, "Detection query failed");
                return DetectionResult::error(rule_id, rule.name(), &e);
            }
            Err(_) => {
                warn!(rule_id, "Detection query timed out after 30s");
                return DetectionResult::error(
                    rule_id,
                    rule.name(),
                    "Query timed out after 30 seconds",
                );
            }
        };

        // Apply remaining non-pushable filters post-query
        let filtered = apply_filters(&qr, &post_filters);
        let eval_qr = filtered.as_ref().unwrap_or(&qr);

        let mut result = rule.evaluate(eval_qr);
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

        // Partition rules: OCSF rules get grouped by event_class for the
        // scan cache, non-OCSF rules run individually through run_rule.
        // We need the max limit per group so every rule gets at least its
        let mut ocsf_groups: HashMap<OCSFEventClass, (usize, Vec<String>)> = HashMap::new();
        let mut individual_rule_ids: Vec<String> = Vec::new();

        for id in rule_ids {
            let Some(rule) = self.rules.get(&id) else {
                continue;
            };
            match rule.ocsf_group_key() {
                Some((event_class, _per_rule_limit)) => {
                    ocsf_groups
                        .entry(event_class)
                        .or_insert_with(|| (Self::SHARED_SCAN_LIMIT, Vec::new()))
                        .1
                        .push(id);
                }
                None => individual_rule_ids.push(id),
            }
        }

        info!(
            ocsf_groups = ocsf_groups.len(),
            individual = individual_rule_ids.len(),
            "partitioned rules for scan cache"
        );

        // Run OCSF groups in parallel. Different event_classes query
        // different partitions so they don't contend on the same
        // underlying data — buffer_unordered is safe here.
        let group_entries: Vec<_> = ocsf_groups.into_iter().collect();
        let group_results: Vec<DetectionResult> = stream::iter(group_entries)
            .map(|(event_class, (limit, ids))| async move {
                self.run_ocsf_group(
                    event_class,
                    limit,
                    ids,
                    connector,
                    start,
                    end,
                    lookback_minutes,
                )
                .await
            })
            .buffer_unordered(MAX_CONCURRENT)
            .collect::<Vec<Vec<DetectionResult>>>()
            .await
            .into_iter()
            .flatten()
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

    /// Execute all rules sharing an OCSF `event_class` against a single
    /// cached scan result.
    ///
    /// The scan issues `query_by_event_class` with no rule-specific
    /// pushdown — just the `class_uid` and `time_dt` predicates that are
    /// always part of the OCSF query path. Each rule then applies its own
    /// `FieldFilter`s (including what would normally be pushdown filters)
    /// to the shared `QueryResult` in memory.
    ///
    /// Timing attribution: every rule in the group reports a total
    /// `execution_time_ms` of `scan_time_ms + rule_filter_time_ms`, so
    /// per-rule metrics remain meaningful even though the scan is shared.
    #[allow(clippy::too_many_arguments)]
    async fn run_ocsf_group<C: DataConnector + SecurityLakeQueries>(
        &self,
        event_class: OCSFEventClass,
        limit: usize,
        rule_ids: Vec<String>,
        connector: &C,
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
        lookback_minutes: i64,
    ) -> Vec<DetectionResult> {
        let end = end.unwrap_or_else(Utc::now);
        let start = start.unwrap_or_else(|| end - Duration::minutes(lookback_minutes));
        let scan_timer = Instant::now();

        debug!(
            event_class = %event_class,
            group_size = rule_ids.len(),
            limit,
            "Executing shared OCSF scan"
        );

        let query_future = connector.query_by_event_class(event_class, start, end, limit, None);
        let shared_qr = match tokio::time::timeout(Self::QUERY_TIMEOUT, query_future).await {
            Ok(Ok(qr)) => qr,
            Ok(Err(e)) => {
                let err_msg = e.to_string();
                warn!(
                    event_class = %event_class,
                    error = %err_msg,
                    "shared OCSF scan failed — erroring all rules in group"
                );
                return rule_ids
                    .into_iter()
                    .filter_map(|id| {
                        let rule = self.rules.get(&id)?;
                        Some(DetectionResult::error(&id, rule.name(), &err_msg))
                    })
                    .collect();
            }
            Err(_) => {
                warn!(
                    event_class = %event_class,
                    "shared OCSF scan timed out after 30s — erroring all rules in group"
                );
                return rule_ids
                    .into_iter()
                    .filter_map(|id| {
                        let rule = self.rules.get(&id)?;
                        Some(DetectionResult::error(
                            &id,
                            rule.name(),
                            "Query timed out after 30 seconds",
                        ))
                    })
                    .collect();
            }
        };

        let scan_ms = scan_timer.elapsed().as_secs_f64() * 1000.0;
        let scan_row_count = shared_qr.len();
        info!(
            event_class = %event_class,
            group_size = rule_ids.len(),
            scan_rows = scan_row_count,
            scan_ms,
            "shared OCSF scan complete"
        );

        // For each rule in the group, apply its own filters against the
        // shared scan and evaluate independently.
        rule_ids
            .into_iter()
            .filter_map(|id| {
                let rule = self.rules.get(&id)?;
                let filter_timer = Instant::now();
                let filtered = apply_filters(&shared_qr, rule.filters());
                let eval_qr: &QueryResult = filtered.as_ref().unwrap_or(&shared_qr);

                let mut result = rule.evaluate(eval_qr);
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

        let event_class_str = map
            .get(yaml_key("event_class"))
            .and_then(serde_yaml::Value::as_str);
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

        if let Some(ec_str) = event_class_str {
            // OCSF-native rule
            let event_class = OCSFEventClass::from_yaml_str(ec_str)
                .ok_or_else(|| format!("Unknown event_class '{}' in rule '{}'", ec_str, meta.id))?;
            #[allow(clippy::cast_possible_truncation)]
            let limit = map
                .get(yaml_key("limit"))
                .and_then(serde_yaml::Value::as_u64)
                .unwrap_or(5000) as usize;
            let filters = parse_filters(map)?;
            let rule = OCSFDetectionRule {
                meta,
                event_class,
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
            event_class: OCSFEventClass::ApiActivity,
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
            event_class: OCSFEventClass::ApiActivity,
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
            event_class,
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

        let DetectionQuery::Ocsf { event_class, limit } = rule.build_query(Utc::now(), Utc::now())
        else {
            panic!("Expected OCSF query");
        };
        assert_eq!(event_class, OCSFEventClass::ApiActivity);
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
