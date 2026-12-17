use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use tracing::{debug, info};

use super::enrichment::{SecurityLakeEnricher, score_entity_anomalies};
use super::models::{
    APIOperationNode, EdgeType, GraphEdge, GraphNode, IPAddressNode, NodeType, PrincipalNode,
    ResourceNode, SecurityFindingNode, SecurityGraph,
};
use serde::{Deserialize, Serialize};

use crate::connectors::ocsf::{SecurityLakeQueries, get_nested_str, get_nested_value};
use crate::connectors::result::QueryResult;
use crate::detections::DetectionResult;

/// Summary of what happened during graph building — replaces silent void returns.
///
/// Callers can distinguish "enrichment found nothing" from "enrichment failed"
/// and surface warnings to the user or investigation log.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BuildStats {
    /// Number of enrichment queries executed.
    pub queries_executed: usize,
    /// Number of enrichment queries that returned results.
    pub queries_with_results: usize,
    /// Warnings encountered during building (non-fatal issues).
    pub warnings: Vec<String>,
    /// Whether enrichment was attempted at all.
    pub enrichment_attempted: bool,
}

/// Builds security investigation graphs from detection results.
///
/// Extracts entities (users, IPs, operations) from detection matches,
/// creates graph nodes and edges, and optionally enriches with
/// related events from Security Lake.
pub struct GraphBuilder {
    graph: SecurityGraph,
    last_identifiers: Option<ExtractedIdentifiers>,
}

impl Default for GraphBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl GraphBuilder {
    pub fn new() -> Self {
        Self {
            graph: SecurityGraph::new(),
            last_identifiers: None,
        }
    }

    /// Build a graph from a triggered detection, with optional enrichment.
    ///
    /// When `security_lake` is `Some`, enrichment queries are executed for
    /// each extracted user and IP (up to 10 each).
    #[tracing::instrument(
        skip(self, result, security_lake),
        fields(rule_id = %result.rule_id, enriched = security_lake.is_some())
    )]
    pub async fn build_from_detection<S: SecurityLakeQueries>(
        &mut self,
        result: &DetectionResult,
        security_lake: Option<&S>,
        enrichment_window_minutes: i64,
        max_related_events: usize,
        include_events: bool,
    ) -> BuildStats {
        self.reset();

        info!(
            rule_id = %result.rule_id,
            match_count = result.match_count,
            enrichment_window = enrichment_window_minutes,
            "building graph from detection"
        );

        // Create the security finding node
        let finding_id = SecurityFindingNode::create_id(&result.rule_id, result.executed_at);
        let mut finding_props = HashMap::with_capacity(4);
        if !result.mitre_attack.is_empty() {
            finding_props.insert(
                "mitre_attack".into(),
                serde_json::to_value(&result.mitre_attack).unwrap_or_default(),
            );
        }
        if !result.tags.is_empty() {
            finding_props.insert(
                "tags".into(),
                serde_json::to_value(&result.tags).unwrap_or_default(),
            );
        }
        let finding_node = GraphNode {
            id: finding_id.clone(),
            node_type: NodeType::SecurityFinding,
            label: result.rule_name.clone(),
            properties: finding_props,
            first_seen: Some(result.executed_at),
            last_seen: Some(result.executed_at),
            event_count: result.match_count as u64,
        };
        self.graph.add_node(finding_node);

        // Store metadata
        self.graph
            .metadata
            .insert("rule_id".into(), Value::String(result.rule_id.clone()));
        self.graph
            .metadata
            .insert("rule_name".into(), Value::String(result.rule_name.clone()));
        self.graph.metadata.insert(
            "severity".into(),
            Value::String(format!("{:?}", result.severity)),
        );
        self.graph.metadata.insert(
            "triggered_at".into(),
            Value::String(result.executed_at.to_rfc3339()),
        );
        self.graph.metadata.insert(
            "match_count".into(),
            Value::Number(result.match_count.into()),
        );

        // Extract identifiers from matches
        let identifiers = Self::extract_identifiers(&result.matches);
        debug!(
            users = identifiers.users.len(),
            ips = identifiers.ips.len(),
            operations = identifiers.operations.len(),
            resources = identifiers.resource_ids.len(),
            domains = identifiers.domains.len(),
            "extracted identifiers"
        );
        self.last_identifiers = Some(identifiers.clone());

        // Process the original matches
        self.process_matches(&result.matches, &finding_id, include_events);

        // Enrich if a connector is provided
        let mut stats = BuildStats::default();
        if let Some(sl) = security_lake {
            stats.enrichment_attempted = true;
            let enricher = SecurityLakeEnricher::new(sl);
            let end_time = result.executed_at;
            let start_time = end_time - Duration::minutes(enrichment_window_minutes);

            let enrichment_stats = self
                .run_enrichment(
                    &enricher,
                    &identifiers,
                    start_time,
                    end_time,
                    max_related_events,
                    include_events,
                )
                .await;
            stats.queries_executed = enrichment_stats.queries_executed;
            stats.queries_with_results = enrichment_stats.queries_with_results;
            stats.warnings = enrichment_stats.warnings;
        }

        info!(
            nodes = self.graph.node_count(),
            edges = self.graph.edge_count(),
            enrichment_queries = stats.queries_executed,
            enrichment_results = stats.queries_with_results,
            warnings = stats.warnings.len(),
            "graph build complete"
        );

        stats
    }

    /// Build a graph from specific identifiers without a detection.
    #[allow(clippy::too_many_arguments)]
    pub async fn build_from_identifiers<S: SecurityLakeQueries>(
        &mut self,
        security_lake: &S,
        users: &[String],
        ips: &[String],
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
        max_events: usize,
        include_events: bool,
    ) -> BuildStats {
        self.reset();

        let end_time = end.unwrap_or_else(Utc::now);
        let start_time = start.unwrap_or_else(|| end_time - Duration::hours(1));

        self.graph.metadata.insert(
            "investigation_type".into(),
            Value::String("identifier_search".into()),
        );

        let enricher = SecurityLakeEnricher::new(security_lake);

        let identifiers = ExtractedIdentifiers {
            users: users.iter().cloned().collect(),
            ips: ips.iter().cloned().collect(),
            ..Default::default()
        };

        let mut stats = self
            .run_enrichment(
                &enricher,
                &identifiers,
                start_time,
                end_time,
                max_events,
                include_events,
            )
            .await;
        stats.enrichment_attempted = true;
        stats
    }

    /// Return a reference to the built graph.
    pub fn get_graph(&self) -> &SecurityGraph {
        &self.graph
    }

    /// Get a mutable reference to the underlying graph for direct modification
    /// (e.g., injecting IAM context into node properties).
    pub fn graph_mut(&mut self) -> &mut SecurityGraph {
        &mut self.graph
    }

    /// Consume the builder and return the graph without cloning.
    pub fn into_graph(self) -> SecurityGraph {
        self.graph
    }

    /// Return the identifiers extracted during the last `build_from_detection` call.
    ///
    /// This is useful for driving cross-source enrichment: the caller can pass
    /// these identifiers to secondary connectors without re-extracting them.
    #[must_use]
    pub fn last_identifiers(&self) -> Option<&ExtractedIdentifiers> {
        self.last_identifiers.as_ref()
    }

    /// Run enrichment against additional Security Lake sources.
    ///
    /// For each secondary connector, queries for the same extracted identifiers
    /// (users, IPs, resource IDs, domains) and merges results into the graph. Skips
    /// sources that match `primary_source_name` (already enriched).
    pub async fn run_cross_source_enrichment<S: SecurityLakeQueries>(
        &mut self,
        connectors: &[(&str, &S)],
        identifiers: &ExtractedIdentifiers,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        per_source_limit: usize,
        include_events: bool,
    ) {
        let mut cross_source_names = Vec::new();

        for &(source_name, connector) in connectors {
            info!(source = source_name, "running cross-source enrichment");

            let enricher = SecurityLakeEnricher::new(connector);
            let results =
                Self::run_enrichment_parallel(&enricher, identifiers, start, end, per_source_limit)
                    .await;

            let mut event_count = 0_usize;
            for qr in &results {
                if !qr.is_empty() {
                    event_count += qr.len();
                    self.process_query_result_with_source(qr, include_events, source_name);
                }
            }

            if event_count > 0 {
                cross_source_names.push(source_name.to_string());
                info!(
                    source = source_name,
                    events = event_count,
                    "cross-source enrichment added events"
                );
            }
        }

        if !cross_source_names.is_empty() {
            self.graph.metadata.insert(
                "cross_source_names".into(),
                Value::Array(
                    cross_source_names
                        .iter()
                        .map(|s| Value::String(s.clone()))
                        .collect(),
                ),
            );
        }
    }

    /// Reset the builder for a new graph.
    pub fn reset(&mut self) {
        self.graph = SecurityGraph::new();
        self.last_identifiers = None;
    }

    // --- Internal methods ---

    /// Extract key identifiers from detection match rows.
    fn extract_identifiers(matches: &[serde_json::Map<String, Value>]) -> ExtractedIdentifiers {
        let mut ids = ExtractedIdentifiers::default();

        for m in matches {
            // Users — fall back to uid_alt for anonymous principals (e.g. Cognito)
            if let Some(val) = get_nested_value(m, "actor.user.name")
                .or_else(|| m.get("user_name"))
                .or_else(|| get_nested_value(m, "actor.user.uid_alt"))
                && let Some(s) = val.as_str()
                && !s.is_empty()
            {
                ids.users.insert(s.to_string());
            }

            // Source IP
            if let Some(val) = get_nested_value(m, "src_endpoint.ip")
                .or_else(|| m.get("source_ip"))
                .or_else(|| m.get("src_ip"))
                && let Some(s) = val.as_str()
            {
                ids.ips.insert(s.to_string());
            }

            // Destination IP
            if let Some(val) = get_nested_value(m, "dst_endpoint.ip")
                && let Some(s) = val.as_str()
            {
                ids.ips.insert(s.to_string());
            }

            // Operation
            if let Some(val) = get_nested_value(m, "api.operation").or_else(|| m.get("operation"))
                && let Some(s) = val.as_str()
            {
                ids.operations.insert(s.to_string());
            }

            // Service
            if let Some(val) = get_nested_value(m, "api.service.name").or_else(|| m.get("service"))
                && let Some(s) = val.as_str()
            {
                ids.services.insert(s.to_string());
            }

            // Resource IDs from resources[] array (AWS ARNs, GCP resource names, etc.)
            if let Some(resources) = crate::connectors::ocsf::get_nested_array(m, "resources") {
                for res in &resources {
                    if let Some(uid) = res.get("uid").and_then(|v| v.as_str())
                        && !uid.is_empty()
                    {
                        ids.resource_ids.insert(uid.to_string());
                    }
                }
            }

            // DNS hostnames
            if let Some(hostname) = get_nested_str(m, &["query.hostname", "dns.query.hostname"]) {
                ids.domains.insert(hostname);
            }
        }

        ids
    }

    /// Process detection matches, creating nodes and edges.
    fn process_matches(
        &mut self,
        matches: &[serde_json::Map<String, Value>],
        finding_id: &str,
        include_events: bool,
    ) {
        for m in matches {
            let event_time = parse_timestamp(m.get("time_dt"));

            // Principal node
            let principal_id = self.add_principal_from_ocsf(m, event_time);

            // Link principal to finding
            if let Some(pid) = &principal_id {
                self.add_edge(EdgeType::RelatedTo, pid, finding_id, event_time);
            }

            // IP node
            let ip_id = self.add_ip_from_ocsf(m, "src_endpoint.ip", event_time);

            // Link principal -> IP
            if let (Some(pid), Some(iid)) = (&principal_id, &ip_id) {
                self.add_edge(EdgeType::AuthenticatedFrom, pid, iid, event_time);
            }

            // API operation node
            let api_id = self.add_api_from_ocsf(m, event_time);

            // Link principal -> API
            if let (Some(pid), Some(aid)) = (&principal_id, &api_id) {
                self.add_edge(EdgeType::CalledApi, pid, aid, event_time);
            }

            // Resource nodes from resources[] array
            let resource_ids = self.add_resources_from_ocsf(m, event_time);
            for rid in &resource_ids {
                self.add_edge(EdgeType::RelatedTo, rid, finding_id, event_time);
                if let Some(aid) = &api_id {
                    self.add_edge(EdgeType::AccessedResource, aid, rid, event_time);
                }
            }

            // Event node — link to finding and source IP for context
            if include_events {
                let event_id = self.add_event_from_ocsf(m, event_time);
                self.add_edge(EdgeType::TriggeredBy, finding_id, &event_id, event_time);
                if let Some(iid) = &ip_id {
                    self.add_edge(EdgeType::OriginatedFrom, &event_id, iid, event_time);
                }
            }
        }
    }

    /// Process enrichment query results, creating nodes and edges.
    ///
    /// Routes events to appropriate extractors based on OCSF `class_uid`:
    /// - `4001` (`NetworkActivity`) → `add_network_flow_from_ocsf` for `CommunicatedWith` edges
    /// - `4003` (`DnsActivity`) → `add_dns_from_ocsf` for domain Resource nodes
    /// - All events → `add_resources_from_ocsf` for resource extraction
    fn process_query_result(&mut self, qr: &QueryResult, include_events: bool) {
        for record in qr.rows() {
            let event_time = parse_timestamp(record.get("time_dt"));

            #[allow(clippy::cast_possible_truncation)] // OCSF class_uid is always u16-range
            let class_uid = record.get("class_uid").and_then(Value::as_u64).unwrap_or(0) as u32;

            let principal_id = self.add_principal_from_ocsf(record, event_time);

            // Source IP
            let src_ip_id = self.add_ip_from_ocsf(record, "src_endpoint.ip", event_time);

            if let (Some(pid), Some(iid)) = (&principal_id, &src_ip_id) {
                self.add_edge(EdgeType::AuthenticatedFrom, pid, iid, event_time);
            }

            // Class-specific processing
            match class_uid {
                4001 => {
                    // NetworkActivity: create CommunicatedWith edge with flow metadata
                    self.add_network_flow_from_ocsf(record, event_time);
                }
                4003 => {
                    // DnsActivity: create domain Resource node
                    self.add_dns_from_ocsf(record, event_time);
                }
                _ => {
                    // Default: extract dst IP with generic RelatedTo
                    let dst_ip_id = self.add_ip_from_ocsf(record, "dst_endpoint.ip", event_time);
                    if let (Some(sid), Some(did)) = (&src_ip_id, &dst_ip_id)
                        && sid != did
                    {
                        self.add_edge(EdgeType::RelatedTo, sid, did, event_time);
                    }
                }
            }

            // API operation
            let api_id = self.add_api_from_ocsf(record, event_time);
            if let (Some(pid), Some(aid)) = (&principal_id, &api_id) {
                self.add_edge(EdgeType::CalledApi, pid, aid, event_time);
            }

            // Resource extraction for all events
            let resource_ids = self.add_resources_from_ocsf(record, event_time);
            for rid in &resource_ids {
                if let Some(aid) = &api_id {
                    self.add_edge(EdgeType::AccessedResource, aid, rid, event_time);
                }
            }

            // Event node
            if include_events {
                let event_id = self.add_event_from_ocsf(record, event_time);
                if let Some(iid) = &src_ip_id {
                    self.add_edge(EdgeType::OriginatedFrom, &event_id, iid, event_time);
                }
            }
        }
    }

    /// Process enrichment query results with a source name tag.
    ///
    /// Like [`process_query_result`] but attaches `source_name` to each Event
    /// node's properties, so the UI can show which Security Lake source
    /// contributed each event.
    fn process_query_result_with_source(
        &mut self,
        qr: &QueryResult,
        include_events: bool,
        source_name: &str,
    ) {
        for record in qr.rows() {
            let event_time = parse_timestamp(record.get("time_dt"));

            #[allow(clippy::cast_possible_truncation)]
            let class_uid = record.get("class_uid").and_then(Value::as_u64).unwrap_or(0) as u32;

            let principal_id = self.add_principal_from_ocsf(record, event_time);
            let src_ip_id = self.add_ip_from_ocsf(record, "src_endpoint.ip", event_time);

            if let (Some(pid), Some(iid)) = (&principal_id, &src_ip_id) {
                self.add_edge(EdgeType::AuthenticatedFrom, pid, iid, event_time);
            }

            match class_uid {
                4001 => self.add_network_flow_from_ocsf(record, event_time),
                4003 => {
                    self.add_dns_from_ocsf(record, event_time);
                }
                _ => {
                    let dst_ip_id = self.add_ip_from_ocsf(record, "dst_endpoint.ip", event_time);
                    if let (Some(sid), Some(did)) = (&src_ip_id, &dst_ip_id)
                        && sid != did
                    {
                        self.add_edge(EdgeType::RelatedTo, sid, did, event_time);
                    }
                }
            }

            let api_id = self.add_api_from_ocsf(record, event_time);
            if let (Some(pid), Some(aid)) = (&principal_id, &api_id) {
                self.add_edge(EdgeType::CalledApi, pid, aid, event_time);
            }

            let resource_ids = self.add_resources_from_ocsf(record, event_time);
            for rid in &resource_ids {
                if let Some(aid) = &api_id {
                    self.add_edge(EdgeType::AccessedResource, aid, rid, event_time);
                }
            }

            if include_events {
                let event_id = self.add_event_from_ocsf(record, event_time);
                // Tag event with source name
                if let Some(node) = self.graph.nodes.get_mut(&event_id) {
                    node.properties
                        .insert("source_name".into(), Value::String(source_name.to_string()));
                }
                if let Some(iid) = &src_ip_id {
                    self.add_edge(EdgeType::OriginatedFrom, &event_id, iid, event_time);
                }
            }
        }
    }

    /// Try to create a Principal node from OCSF data.
    fn add_principal_from_ocsf(
        &mut self,
        event: &serde_json::Map<String, Value>,
        event_time: DateTime<Utc>,
    ) -> Option<String> {
        let (mut node, _principal) = PrincipalNode::from_ocsf(event)?;
        node.update_timestamps(event_time);
        let id = node.id.clone();
        self.graph.add_node(node);
        Some(id)
    }

    /// Try to create an IP address node from OCSF data at the given field path.
    fn add_ip_from_ocsf(
        &mut self,
        event: &serde_json::Map<String, Value>,
        ip_field: &str,
        event_time: DateTime<Utc>,
    ) -> Option<String> {
        let ip = get_nested_value(event, ip_field)
            .and_then(|v| v.as_str().map(std::string::ToString::to_string))
            .filter(|s| !s.is_empty())?;

        let id = IPAddressNode::create_id(&ip);
        let mut node = GraphNode {
            id: id.clone(),
            node_type: NodeType::IPAddress,
            label: ip,
            properties: HashMap::with_capacity(8),
            first_seen: None,
            last_seen: None,
            event_count: 0,
        };
        node.update_timestamps(event_time);
        self.graph.add_node(node);
        Some(id)
    }

    /// Try to create an API operation node from OCSF data.
    fn add_api_from_ocsf(
        &mut self,
        event: &serde_json::Map<String, Value>,
        event_time: DateTime<Utc>,
    ) -> Option<String> {
        let (mut node, _api_op) = APIOperationNode::from_ocsf(event)?;
        node.update_timestamps(event_time);

        // Record status if available
        if let Some(status) = event.get("status").and_then(|v| v.as_str()) {
            node.properties
                .insert("last_status".into(), Value::String(status.to_string()));
        }

        let id = node.id.clone();
        self.graph.add_node(node);
        Some(id)
    }

    /// Create an Event node from OCSF data. Always succeeds (generates ID if missing).
    ///
    /// Stores selective OCSF fields as flat properties for narrative generation:
    /// `actor_user_name`, `actor_user_type`, `api_operation`, `api_service_name`,
    /// `src_endpoint_ip`, `dst_endpoint_ip`, `status`, `query_hostname`,
    /// `resource_id`, `protocol_name`, `bytes_in`, `bytes_out`.
    fn add_event_from_ocsf(
        &mut self,
        event: &serde_json::Map<String, Value>,
        event_time: DateTime<Utc>,
    ) -> String {
        let class_name = get_nested_value(event, "class_name")
            .and_then(|v| v.as_str().map(std::string::ToString::to_string))
            .unwrap_or_default();

        // Collapse identical events by signature: (class_uid, operation, status, src_ip).
        // Events with the same signature merge into a single node with accumulated
        // event_count, producing e.g. "InitiateAuth (x24)" instead of 24 star nodes.
        let class_uid = event.get("class_uid").and_then(Value::as_u64).unwrap_or(0);
        let operation = get_nested_value(event, "api.operation")
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        let status = event
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let src_ip = get_nested_value(event, "src_endpoint.ip")
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();

        let id = format!("Event:{class_uid}:{operation}:{status}:{src_ip}");

        // Descriptive label: prefer "Operation (Status)" over generic class name
        let label = if operation.is_empty() {
            class_name
        } else if status == "unknown" {
            operation.clone()
        } else {
            format!("{operation} ({status})")
        };

        let mut node = GraphNode {
            id: id.clone(),
            node_type: NodeType::Event,
            label,
            properties: HashMap::with_capacity(8),
            first_seen: Some(event_time),
            last_seen: Some(event_time),
            event_count: 1,
        };

        // Core classification
        if let Some(class_uid) = event.get("class_uid") {
            node.properties
                .insert("class_uid".into(), class_uid.clone());
        }

        // Store selective OCSF fields for narrative generation.
        for &(ocsf_path, prop_key) in &[
            ("actor.user.name", "actor_user_name"),
            ("actor.user.type", "actor_user_type"),
            ("api.operation", "api_operation"),
            ("api.service.name", "api_service_name"),
            ("src_endpoint.ip", "src_endpoint_ip"),
            ("dst_endpoint.ip", "dst_endpoint_ip"),
            ("traffic.bytes_in", "bytes_in"),
            ("traffic.bytes_out", "bytes_out"),
        ] {
            if let Some(val) = get_nested_value(event, ocsf_path) {
                node.properties.insert(prop_key.into(), val.clone());
            }
        }

        if let Some(status) = event.get("status") {
            node.properties.insert("status".into(), status.clone());
        }
        // DNS
        if let Some(hostname) = get_nested_str(event, &["query.hostname", "dns.query.hostname"]) {
            node.properties
                .insert("query_hostname".into(), Value::String(hostname));
        }
        // First resource ARN
        if let Some(resources) = crate::connectors::ocsf::get_nested_array(event, "resources")
            && let Some(uid) = resources
                .iter()
                .find_map(|r| r.get("uid").and_then(|v| v.as_str()))
        {
            node.properties
                .insert("resource_id".into(), Value::String(uid.to_string()));
        }
        // Network flow
        if let Some(protocol) = get_nested_value(event, "connection_info.protocol_name")
            .or_else(|| get_nested_value(event, "protocol_name"))
        {
            node.properties
                .insert("protocol_name".into(), protocol.clone());
        }

        self.graph.add_node(node);
        id
    }

    /// Extract resource nodes from an OCSF event's `resources[]` array.
    ///
    /// Returns the IDs of all created resource nodes.
    fn add_resources_from_ocsf(
        &mut self,
        event: &serde_json::Map<String, Value>,
        event_time: DateTime<Utc>,
    ) -> Vec<String> {
        let pairs = ResourceNode::from_ocsf(event);
        let mut ids = Vec::with_capacity(pairs.len());
        for (mut node, _resource) in pairs {
            node.update_timestamps(event_time);
            let id = node.id.clone();
            self.graph.add_node(node);
            ids.push(id);
        }
        ids
    }

    /// Create a `CommunicatedWith` edge from a network flow OCSF event.
    ///
    /// Extracts src/dst endpoints and creates a directional edge with
    /// port, protocol, and byte count properties.
    fn add_network_flow_from_ocsf(
        &mut self,
        event: &serde_json::Map<String, Value>,
        event_time: DateTime<Utc>,
    ) {
        let src_ip_id = self.add_ip_from_ocsf(event, "src_endpoint.ip", event_time);
        let dst_ip_id = self.add_ip_from_ocsf(event, "dst_endpoint.ip", event_time);

        if let (Some(sid), Some(did)) = (&src_ip_id, &dst_ip_id)
            && sid != did
        {
            let edge_id = GraphEdge::create_id(&EdgeType::CommunicatedWith, sid, did);
            let mut properties = HashMap::with_capacity(4);

            if let Some(port) = get_nested_value(event, "dst_endpoint.port") {
                properties.insert("dst_port".into(), port.clone());
            }
            if let Some(proto) = get_nested_value(event, "connection_info.protocol_name")
                .or_else(|| get_nested_value(event, "protocol_name"))
            {
                properties.insert("protocol".into(), proto.clone());
            }
            if let Some(bytes_in) = get_nested_value(event, "traffic.bytes_in") {
                properties.insert("bytes_in".into(), bytes_in.clone());
            }
            if let Some(bytes_out) = get_nested_value(event, "traffic.bytes_out") {
                properties.insert("bytes_out".into(), bytes_out.clone());
            }

            // Initial weight from bytes (log-scale)
            let total_bytes = properties
                .get("bytes_in")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
                + properties
                    .get("bytes_out")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
            #[allow(clippy::cast_precision_loss)] // log-scale weight, precision irrelevant
            let weight = if total_bytes > 0 {
                (total_bytes as f64).log2()
            } else {
                1.0
            };

            let edge = GraphEdge {
                id: edge_id,
                edge_type: EdgeType::CommunicatedWith,
                source_id: sid.clone(),
                target_id: did.clone(),
                properties,
                weight,
                first_seen: Some(event_time),
                last_seen: Some(event_time),
                event_count: 1,
            };
            self.graph.add_edge(edge);
        }
    }

    /// Extract a DNS domain from an OCSF DNS activity event.
    ///
    /// Creates a domain Resource node and links it to the source IP
    /// via a `ResolvedTo` edge.
    fn add_dns_from_ocsf(
        &mut self,
        event: &serde_json::Map<String, Value>,
        event_time: DateTime<Utc>,
    ) -> Option<String> {
        let hostname = get_nested_str(event, &["query.hostname", "dns.query.hostname"])?;

        let (mut node, _resource) = ResourceNode::from_domain(&hostname);
        node.update_timestamps(event_time);
        let domain_id = node.id.clone();
        self.graph.add_node(node);

        // Link source IP -> domain via ResolvedTo
        if let Some(src_ip_id) = self.add_ip_from_ocsf(event, "src_endpoint.ip", event_time) {
            self.add_edge(EdgeType::ResolvedTo, &src_ip_id, &domain_id, event_time);
        }

        Some(domain_id)
    }

    /// Add an edge to the graph.
    fn add_edge(
        &mut self,
        edge_type: EdgeType,
        source_id: &str,
        target_id: &str,
        event_time: DateTime<Utc>,
    ) {
        let id = GraphEdge::create_id(&edge_type, source_id, target_id);
        let edge = GraphEdge {
            id,
            edge_type,
            source_id: source_id.to_string(),
            target_id: target_id.to_string(),
            properties: HashMap::with_capacity(8),
            weight: 1.0,
            first_seen: Some(event_time),
            last_seen: Some(event_time),
            event_count: 1,
        };
        self.graph.add_edge(edge);
    }

    /// Run batched enrichment queries for users and IPs in parallel.
    ///
    /// Uses `IN (...)` clauses to batch multiple entities per query,
    /// reducing Athena round-trips from `(N_users + N_ips) × 3` to just 6
    /// (3 event classes × 2 entity types).
    async fn run_enrichment_parallel<S: SecurityLakeQueries>(
        enricher: &SecurityLakeEnricher<'_, S>,
        identifiers: &ExtractedIdentifiers,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: usize,
    ) -> Vec<QueryResult> {
        let users: Vec<String> = identifiers.users.iter().take(10).cloned().collect();
        let ips: Vec<String> = identifiers.ips.iter().take(10).cloned().collect();
        let arns: Vec<String> = identifiers.resource_ids.iter().take(10).cloned().collect();
        let domains: Vec<String> = identifiers.domains.iter().take(10).cloned().collect();

        debug!(
            users = users.len(),
            ips = ips.len(),
            arns = arns.len(),
            domains = domains.len(),
            "running batched enrichment"
        );

        let (user_result, ip_result, resource_result, domain_result) = futures::join!(
            enricher.enrich_users_batch(&users, start, end, None, limit),
            enricher.enrich_ips_batch(&ips, start, end, limit),
            enricher.enrich_resources_batch(&arns, start, end, limit),
            enricher.enrich_domains_batch(&domains, start, end, limit),
        );

        let mut results = Vec::new();
        if !user_result.is_empty() {
            debug!(
                events = user_result.len(),
                "batched user enrichment complete"
            );
            results.push(user_result);
        }
        if !ip_result.is_empty() {
            debug!(events = ip_result.len(), "batched IP enrichment complete");
            results.push(ip_result);
        }
        if !resource_result.is_empty() {
            debug!(
                events = resource_result.len(),
                "batched resource enrichment complete"
            );
            results.push(resource_result);
        }
        if !domain_result.is_empty() {
            debug!(
                events = domain_result.len(),
                "batched domain enrichment complete"
            );
            results.push(domain_result);
        }
        results
    }

    /// Run enrichment, lateral movement, and anomaly scoring for extracted identifiers.
    async fn run_enrichment<S: SecurityLakeQueries>(
        &mut self,
        enricher: &SecurityLakeEnricher<'_, S>,
        identifiers: &ExtractedIdentifiers,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        limit: usize,
        include_events: bool,
    ) -> BuildStats {
        let mut stats = BuildStats::default();
        let enrichment_results =
            Self::run_enrichment_parallel(enricher, identifiers, start, end, limit).await;

        stats.queries_executed = enrichment_results.len();
        for qr in &enrichment_results {
            if !qr.is_empty() {
                stats.queries_with_results += 1;
                self.process_query_result(qr, include_events);
            }
        }

        // Run lateral movement tracing only when time budget allows.
        // Each hop is a separate query (~5s for CloudTrail), so skip when
        // limit is low (indicating a tight time budget).
        if limit > 200 {
            let trace_ips: Vec<String> = identifiers.ips.iter().take(1).cloned().collect();
            for ip in &trace_ips {
                let trace = enricher
                    .trace_lateral_movement(ip, start, end, limit.min(200))
                    .await;
                for qr in &trace.hop_results {
                    if !qr.is_empty() {
                        self.process_query_result(qr, include_events);
                    }
                }
            }
        }

        // Compute anomaly scores from all enrichment data.
        // Threshold 2.0: MAD-based modified z-scores — catches entities with
        // activity >2σ-equivalent above the median. Lower than the conventional
        // 3.5 cutoff because we prefer sensitivity in investigation context.
        let anomalies = score_entity_anomalies(&enrichment_results, 2.0);
        if !anomalies.is_empty() {
            let scores: Vec<Value> = anomalies
                .iter()
                .map(|a| {
                    serde_json::json!({
                        "entity": a.entity,
                        "kind": a.kind,
                        "event_count": a.event_count,
                        "z_score": (a.z_score * 100.0).round() / 100.0,
                    })
                })
                .collect();
            self.graph
                .metadata
                .insert("anomaly_scores".into(), Value::Array(scores));
        }
        stats
    }
}

/// Identifiers extracted from detection match data.
///
/// Used to drive enrichment queries — each field represents a set of unique
/// entity values found in detection matches that can be correlated across
/// Security Lake sources.
#[derive(Debug, Default, Clone)]
pub struct ExtractedIdentifiers {
    pub users: HashSet<String>,
    pub ips: HashSet<String>,
    pub operations: HashSet<String>,
    pub services: HashSet<String>,
    /// Resource identifiers — AWS ARNs, GCP resource names, or any OCSF `resources[].uid`.
    pub resource_ids: HashSet<String>,
    pub domains: HashSet<String>,
}

/// Parse a timestamp from a JSON value (ISO-8601 string or epoch).
fn parse_timestamp(value: Option<&Value>) -> DateTime<Utc> {
    match value {
        Some(Value::String(s)) if !s.is_empty() => {
            // Try ISO-8601 (with optional Z suffix)
            let normalized = s.replace('Z', "+00:00");
            DateTime::parse_from_rfc3339(&normalized).map_or_else(
                |_| {
                    // Try chrono's flexible parsing
                    chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f")
                        .map_or_else(|_| Utc::now(), |ndt| ndt.and_utc())
                },
                |dt| dt.with_timezone(&Utc),
            )
        }
        Some(Value::Number(n)) => {
            // Epoch seconds
            if let Some(secs) = n.as_i64() {
                DateTime::from_timestamp(secs, 0).unwrap_or_else(Utc::now)
            } else {
                Utc::now()
            }
        }
        _ => Utc::now(),
    }
}

#[cfg(test)]
mod tests {
    use chrono::Datelike;
    use serde_json::json;

    use super::*;
    use crate::connectors::ocsf::SecurityLakeError;
    use crate::detections::Severity;
    use crate::json_row;

    /// Mock `SecurityLakeQueries` for testing `GraphBuilder`.
    struct MockSL {
        user_results: QueryResult,
        ip_results: QueryResult,
    }

    impl MockSL {
        fn empty() -> Self {
            Self {
                user_results: QueryResult::empty(),
                ip_results: QueryResult::empty(),
            }
        }

        fn with_user_events(mut self, qr: QueryResult) -> Self {
            self.user_results = qr;
            self
        }
    }

    // Test stubs return canned values synchronously; the trait is async, so the
    // `async fn` is required by the signature, not a sign of a missing `.await`.
    #[allow(clippy::unused_async_trait_impl)]
    impl SecurityLakeQueries for MockSL {
        async fn query_by_event_class(
            &self,
            event_class: crate::connectors::ocsf::OCSFEventClass,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
            _limit: usize,
            _filters: Option<&[crate::connectors::ocsf::ColumnFilter]>,
        ) -> Result<QueryResult, SecurityLakeError> {
            // Return user_results for auth/api classes, ip_results for network
            match event_class {
                crate::connectors::ocsf::OCSFEventClass::NetworkActivity => {
                    Ok(self.ip_results.clone())
                }
                _ => Ok(self.user_results.clone()),
            }
        }

        async fn query_authentication_events(
            &self,
            _: DateTime<Utc>,
            _: DateTime<Utc>,
            _: Option<&str>,
            _: usize,
        ) -> Result<QueryResult, SecurityLakeError> {
            Ok(QueryResult::empty())
        }

        async fn query_api_activity(
            &self,
            _: DateTime<Utc>,
            _: DateTime<Utc>,
            _: Option<&str>,
            _: Option<&str>,
            _: usize,
        ) -> Result<QueryResult, SecurityLakeError> {
            Ok(QueryResult::empty())
        }

        async fn query_network_activity(
            &self,
            _: DateTime<Utc>,
            _: DateTime<Utc>,
            _: Option<&str>,
            _: Option<&str>,
            _: Option<u16>,
            _: usize,
        ) -> Result<QueryResult, SecurityLakeError> {
            Ok(QueryResult::empty())
        }

        async fn query_security_findings(
            &self,
            _: DateTime<Utc>,
            _: DateTime<Utc>,
            _: Option<&str>,
            _: usize,
        ) -> Result<QueryResult, SecurityLakeError> {
            Ok(QueryResult::empty())
        }

        async fn get_event_summary(
            &self,
            _: DateTime<Utc>,
            _: DateTime<Utc>,
        ) -> Result<QueryResult, SecurityLakeError> {
            Ok(QueryResult::empty())
        }
    }

    fn sample_detection() -> DetectionResult {
        DetectionResult {
            rule_id: "RULE-001".into(),
            rule_name: "Test Detection".into(),
            triggered: true,
            severity: Severity::High,
            match_count: 2,
            matches: vec![
                json_row!(
                    "actor.user.name" => "alice",
                    "src_endpoint.ip" => "10.0.0.1",
                    "api.operation" => "GetObject",
                    "api.service.name" => "s3.amazonaws.com",
                    "time_dt" => "2024-01-15T10:30:00Z"
                ),
                json_row!(
                    "actor.user.name" => "alice",
                    "src_endpoint.ip" => "10.0.0.2",
                    "api.operation" => "PutObject",
                    "api.service.name" => "s3.amazonaws.com",
                    "time_dt" => "2024-01-15T10:31:00Z"
                ),
            ],
            message: "Suspicious S3 activity detected".into(),
            executed_at: chrono::DateTime::parse_from_rfc3339("2024-01-15T10:32:00Z")
                .unwrap()
                .with_timezone(&Utc),
            execution_time_ms: 150.0,
            error: None,
            mitre_attack: vec!["T1530".into()],
            tags: vec!["collection".into()],
        }
    }

    #[test]
    fn extract_identifiers_from_matches() {
        let det = sample_detection();
        let ids = GraphBuilder::extract_identifiers(&det.matches);
        assert!(ids.users.contains("alice"));
        assert!(ids.ips.contains("10.0.0.1"));
        assert!(ids.ips.contains("10.0.0.2"));
        assert!(ids.operations.contains("GetObject"));
        assert!(ids.operations.contains("PutObject"));
        assert!(ids.services.contains("s3.amazonaws.com"));
    }

    #[tokio::test]
    async fn build_from_detection_no_enrichment() {
        let mut builder = GraphBuilder::new();
        let det = sample_detection();

        let _stats = builder
            .build_from_detection::<MockSL>(&det, None, 60, 500, false)
            .await;
        let graph = builder.get_graph();

        // Should have: 1 finding + 1 principal (alice) + 2 IPs + 2 API ops = 6
        assert!(graph.node_count() >= 5, "got {} nodes", graph.node_count());

        // Finding node exists
        let finding_nodes = graph.get_nodes_by_type(&NodeType::SecurityFinding);
        assert_eq!(finding_nodes.len(), 1);

        // Principal node exists
        let principals = graph.get_nodes_by_type(&NodeType::Principal);
        assert_eq!(principals.len(), 1);

        // IP nodes exist
        let ips = graph.get_nodes_by_type(&NodeType::IPAddress);
        assert_eq!(ips.len(), 2);

        // API operation nodes
        let apis = graph.get_nodes_by_type(&NodeType::APIOperation);
        assert_eq!(apis.len(), 2);

        // Edges should exist
        assert!(graph.edge_count() > 0);
    }

    #[tokio::test]
    async fn build_from_detection_with_enrichment() {
        let enrichment_data = vec![json_row!(
            "actor.user.name" => "alice",
            "src_endpoint.ip" => "10.0.0.3",
            "api.operation" => "ListBuckets",
            "api.service.name" => "s3",
            "time_dt" => "2024-01-15T10:25:00Z"
        )];

        let mock_sl = MockSL::empty().with_user_events(QueryResult::from_maps(enrichment_data));

        let mut builder = GraphBuilder::new();
        let det = sample_detection();

        let _stats = builder
            .build_from_detection(&det, Some(&mock_sl), 60, 500, false)
            .await;
        let graph = builder.get_graph();

        // Should have more nodes due to enrichment
        let ips = graph.get_nodes_by_type(&NodeType::IPAddress);
        assert!(
            ips.len() >= 3,
            "expected enrichment IP, got {} IPs",
            ips.len()
        );
    }

    #[tokio::test]
    async fn build_with_event_nodes() {
        let mut builder = GraphBuilder::new();
        let det = sample_detection();

        let _stats = builder
            .build_from_detection::<MockSL>(&det, None, 60, 500, true)
            .await;
        let graph = builder.get_graph();

        let events = graph.get_nodes_by_type(&NodeType::Event);
        assert_eq!(events.len(), 2, "expected 2 event nodes");
    }

    #[tokio::test]
    async fn identical_events_collapse_into_one_node() {
        let det = DetectionResult {
            rule_id: "RULE-COLLAPSE".into(),
            rule_name: "Collapse Test".into(),
            triggered: true,
            severity: Severity::High,
            match_count: 5,
            matches: (0..5)
                .map(|_| {
                    json_row!(
                        "actor.user.name" => "anon",
                        "src_endpoint.ip" => "10.0.0.1",
                        "api.operation" => "InitiateAuth",
                        "api.service.name" => "cognito-idp.amazonaws.com",
                        "status" => "Failure",
                        "class_uid" => 6003,
                        "time_dt" => "2024-01-15T10:30:00Z"
                    )
                })
                .collect(),
            message: "Auth failures".into(),
            executed_at: Utc::now(),
            execution_time_ms: 0.0,
            error: None,
            mitre_attack: vec!["T1110".into()],
            tags: Vec::new(),
        };

        let mut builder = GraphBuilder::new();
        let _stats = builder
            .build_from_detection::<MockSL>(&det, None, 0, 0, true)
            .await;
        let graph = builder.get_graph();

        let events = graph.get_nodes_by_type(&NodeType::Event);
        assert_eq!(
            events.len(),
            1,
            "5 identical events should collapse to 1 node, got {}",
            events.len()
        );
        assert_eq!(
            events[0].event_count, 5,
            "collapsed node should have event_count=5"
        );
        assert!(
            events[0].label.contains("InitiateAuth"),
            "label should contain operation name: {}",
            events[0].label
        );
    }

    #[tokio::test]
    async fn finding_node_carries_mitre_tags() {
        let mut builder = GraphBuilder::new();
        let det = sample_detection();
        let _stats = builder
            .build_from_detection::<MockSL>(&det, None, 0, 0, false)
            .await;
        let graph = builder.get_graph();

        let findings = graph.get_nodes_by_type(&NodeType::SecurityFinding);
        assert_eq!(findings.len(), 1);
        let mitre = findings[0].properties.get("mitre_attack");
        assert!(mitre.is_some(), "finding should have mitre_attack property");
        let arr = mitre.unwrap().as_array().unwrap();
        assert_eq!(arr[0].as_str().unwrap(), "T1530");
    }

    #[test]
    fn parse_timestamp_iso() {
        let val = json!("2024-01-15T10:30:00Z");
        let ts = parse_timestamp(Some(&val));
        assert_eq!(ts.year(), 2024);
        assert_eq!(ts.month(), 1);
    }

    #[test]
    fn parse_timestamp_none_returns_now() {
        let ts = parse_timestamp(None);
        // Should be recent (within last second)
        let diff = Utc::now() - ts;
        assert!(diff.num_seconds() < 2);
    }

    #[test]
    fn extract_identifiers_finds_arns_and_domains() {
        let matches = vec![
            {
                let mut m = serde_json::Map::new();
                m.insert("actor.user.name".into(), json!("alice"));
                m.insert(
                    "resources".into(),
                    json!([{"uid": "arn:aws:s3:::my-bucket", "type": "AWS::S3::Bucket"}]),
                );
                m
            },
            {
                let mut m = serde_json::Map::new();
                m.insert("query.hostname".into(), json!("evil.example.com"));
                m
            },
        ];

        let ids = GraphBuilder::extract_identifiers(&matches);
        assert!(ids.resource_ids.contains("arn:aws:s3:::my-bucket"));
        assert!(ids.domains.contains("evil.example.com"));
    }

    #[test]
    fn process_matches_creates_resource_nodes() {
        let matches = vec![{
            let mut m = serde_json::Map::new();
            m.insert("actor.user.name".into(), json!("alice"));
            m.insert("api.operation".into(), json!("PutObject"));
            m.insert("api.service.name".into(), json!("s3"));
            m.insert(
                "resources".into(),
                json!([{"uid": "arn:aws:s3:::my-bucket", "type": "AWS::S3::Bucket"}]),
            );
            m.insert("time_dt".into(), json!("2024-01-15T10:30:00Z"));
            m
        }];

        let mut builder = GraphBuilder::new();
        // Create a finding node first
        let finding_id = "Finding:TEST:20240115103000";
        builder.graph.add_node(GraphNode {
            id: finding_id.into(),
            node_type: NodeType::SecurityFinding,
            label: "Test".into(),
            properties: HashMap::with_capacity(8),
            first_seen: None,
            last_seen: None,
            event_count: 0,
        });

        builder.process_matches(&matches, finding_id, false);

        let resources = builder.graph.get_nodes_by_type(&NodeType::Resource);
        assert_eq!(resources.len(), 1, "expected 1 resource node");

        // Check AccessedResource edge from API op to resource
        let accessed_edges: Vec<_> = builder
            .graph
            .edges
            .iter()
            .filter(|e| e.edge_type == EdgeType::AccessedResource)
            .collect();
        assert_eq!(accessed_edges.len(), 1);
    }

    #[test]
    fn process_query_result_network_activity_creates_communicated_with() {
        let mut builder = GraphBuilder::new();
        let records = vec![json_row!(
            "class_uid" => 4001_u64,
            "src_endpoint.ip" => "10.0.0.1",
            "dst_endpoint.ip" => "8.8.8.8",
            "dst_endpoint.port" => 443_u64,
            "connection_info.protocol_name" => "TCP",
            "time_dt" => "2024-01-15T10:30:00Z"
        )];

        let qr = QueryResult::from_maps(records);
        builder.process_query_result(&qr, false);

        // Should have CommunicatedWith edge, not RelatedTo
        let cw_edges: Vec<_> = builder
            .graph
            .edges
            .iter()
            .filter(|e| e.edge_type == EdgeType::CommunicatedWith)
            .collect();
        assert_eq!(cw_edges.len(), 1);
        assert_eq!(
            cw_edges[0].properties.get("dst_port"),
            Some(&json!(443_u64))
        );
        assert_eq!(cw_edges[0].properties.get("protocol"), Some(&json!("TCP")));

        // Should NOT have RelatedTo between the IPs
        let rt_edges: Vec<_> = builder
            .graph
            .edges
            .iter()
            .filter(|e| e.edge_type == EdgeType::RelatedTo)
            .collect();
        assert!(rt_edges.is_empty());
    }

    #[test]
    fn process_query_result_dns_activity_creates_domain_node() {
        let mut builder = GraphBuilder::new();
        let records = vec![json_row!(
            "class_uid" => 4003_u64,
            "query.hostname" => "evil.example.com",
            "src_endpoint.ip" => "10.0.0.5",
            "time_dt" => "2024-01-15T10:30:00Z"
        )];

        let qr = QueryResult::from_maps(records);
        builder.process_query_result(&qr, false);

        // Should have a domain Resource node
        let resources = builder.graph.get_nodes_by_type(&NodeType::Resource);
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0].label, "evil.example.com");

        // Should have ResolvedTo edge
        let rt_edges: Vec<_> = builder
            .graph
            .edges
            .iter()
            .filter(|e| e.edge_type == EdgeType::ResolvedTo)
            .collect();
        assert_eq!(rt_edges.len(), 1);
    }

    #[test]
    fn process_query_result_enrichment_resources() {
        let mut builder = GraphBuilder::new();
        let records = vec![json_row!(
            "class_uid" => 6003_u64,
            "actor.user.name" => "alice",
            "api.operation" => "GetObject",
            "api.service.name" => "s3",
            "resources" => json!([{"uid": "arn:aws:s3:::data-bucket", "type": "AWS::S3::Bucket"}]),
            "time_dt" => "2024-01-15T10:30:00Z"
        )];

        let qr = QueryResult::from_maps(records);
        builder.process_query_result(&qr, false);

        let resources = builder.graph.get_nodes_by_type(&NodeType::Resource);
        assert_eq!(resources.len(), 1);

        // Check AccessedResource edge
        let accessed: Vec<_> = builder
            .graph
            .edges
            .iter()
            .filter(|e| e.edge_type == EdgeType::AccessedResource)
            .collect();
        assert_eq!(accessed.len(), 1);
    }

    #[test]
    fn reset_clears_graph() {
        let mut builder = GraphBuilder::new();
        builder.graph.add_node(GraphNode {
            id: "test".into(),
            node_type: NodeType::Principal,
            label: "test".into(),
            properties: HashMap::with_capacity(8),
            first_seen: None,
            last_seen: None,
            event_count: 0,
        });
        assert_eq!(builder.get_graph().node_count(), 1);

        builder.reset();
        assert_eq!(builder.get_graph().node_count(), 0);
    }

    #[test]
    fn network_flows_aggregate_across_events() {
        let mut builder = GraphBuilder::new();
        // Two flow records between the same src/dst on different ports
        let records = vec![
            json_row!(
                "class_uid" => 4001_u64,
                "src_endpoint.ip" => "10.0.0.1",
                "dst_endpoint.ip" => "203.0.113.50",
                "dst_endpoint.port" => 443_u64,
                "connection_info.protocol_name" => "TCP",
                "traffic.bytes_in" => 1000_u64,
                "traffic.bytes_out" => 5000_u64,
                "time_dt" => "2024-01-15T10:00:00Z"
            ),
            json_row!(
                "class_uid" => 4001_u64,
                "src_endpoint.ip" => "10.0.0.1",
                "dst_endpoint.ip" => "203.0.113.50",
                "dst_endpoint.port" => 80_u64,
                "connection_info.protocol_name" => "TCP",
                "traffic.bytes_in" => 500_u64,
                "traffic.bytes_out" => 2000_u64,
                "time_dt" => "2024-01-15T10:05:00Z"
            ),
        ];

        let qr = QueryResult::from_maps(records);
        builder.process_query_result(&qr, false);

        let cw_edges: Vec<_> = builder
            .graph
            .edges
            .iter()
            .filter(|e| e.edge_type == EdgeType::CommunicatedWith)
            .collect();

        // Should be a single aggregated edge
        assert_eq!(cw_edges.len(), 1);
        let edge = cw_edges[0];
        assert_eq!(edge.event_count, 2);

        // Bytes accumulated
        assert_eq!(edge.properties["bytes_in"], json!(1500_u64));
        assert_eq!(edge.properties["bytes_out"], json!(7000_u64));

        // Ports collected
        let ports = edge.properties["dst_port"].as_array().unwrap();
        assert_eq!(ports.len(), 2);
        assert!(ports.contains(&json!(443_u64)));
        assert!(ports.contains(&json!(80_u64)));

        // Weight reflects total bytes (log2(1500+7000) = log2(8500) ≈ 13.05)
        assert!(edge.weight > 13.0);
    }

    // --- Cross-source enrichment tests ---

    #[tokio::test]
    async fn cross_source_enrichment_merges_results() {
        // Primary source has alice + IP 10.0.0.1
        // Secondary "vpc-flow" source has network activity from 10.0.0.1 -> 8.8.8.8
        // Secondary "route53" source has DNS query from 10.0.0.1 -> evil.com
        let mut builder = GraphBuilder::new();
        let det = sample_detection();

        // Build primary (no enrichment connector)
        builder
            .build_from_detection::<MockSL>(&det, None, 60, 500, true)
            .await;

        let node_count_before = builder.get_graph().node_count();
        let edge_count_before = builder.get_graph().edge_count();

        // Secondary connectors with different events
        let vpc_mock = MockSL::empty().with_user_events(QueryResult::from_maps(vec![json_row!(
            "class_uid" => 4001_u64,
            "src_endpoint.ip" => "10.0.0.1",
            "dst_endpoint.ip" => "8.8.8.8",
            "dst_endpoint.port" => 443_u64,
            "connection_info.protocol_name" => "TCP",
            "time_dt" => "2024-01-15T10:29:00Z"
        )]));
        let dns_mock = MockSL::empty().with_user_events(QueryResult::from_maps(vec![json_row!(
            "class_uid" => 4003_u64,
            "query.hostname" => "evil.example.com",
            "src_endpoint.ip" => "10.0.0.1",
            "time_dt" => "2024-01-15T10:28:00Z"
        )]));

        let identifiers = builder.last_identifiers().cloned().unwrap();
        let end_time = det.executed_at;
        let start_time = end_time - chrono::Duration::minutes(60);

        let connectors: Vec<(&str, &MockSL)> =
            vec![("vpc-flow", &vpc_mock), ("route53", &dns_mock)];

        builder
            .run_cross_source_enrichment(&connectors, &identifiers, start_time, end_time, 200, true)
            .await;

        let graph = builder.get_graph();

        // Should have more nodes from cross-source data
        assert!(
            graph.node_count() > node_count_before,
            "expected more nodes after cross-source, got {} (was {})",
            graph.node_count(),
            node_count_before
        );
        assert!(
            graph.edge_count() > edge_count_before,
            "expected more edges after cross-source, got {} (was {})",
            graph.edge_count(),
            edge_count_before
        );

        // Should have cross_source_names metadata
        let cross_names = graph.metadata.get("cross_source_names").unwrap();
        let names: Vec<&str> = cross_names
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(names.contains(&"vpc-flow"));
        assert!(names.contains(&"route53"));

        // Events from cross-source should have source_name property
        let events = graph.get_nodes_by_type(&NodeType::Event);
        let cross_events: Vec<_> = events
            .iter()
            .filter(|n| n.properties.contains_key("source_name"))
            .collect();
        assert!(
            !cross_events.is_empty(),
            "expected events with source_name tag"
        );
    }

    #[tokio::test]
    async fn cross_source_skips_empty_connectors() {
        let mut builder = GraphBuilder::new();
        let det = sample_detection();

        builder
            .build_from_detection::<MockSL>(&det, None, 60, 500, false)
            .await;

        let node_count_before = builder.get_graph().node_count();
        let identifiers = builder.last_identifiers().cloned().unwrap();

        // Empty connector returns no results
        let empty_mock = MockSL::empty();
        let connectors: Vec<(&str, &MockSL)> = vec![("vpc-flow", &empty_mock)];

        let end_time = det.executed_at;
        let start_time = end_time - chrono::Duration::minutes(60);

        builder
            .run_cross_source_enrichment(
                &connectors,
                &identifiers,
                start_time,
                end_time,
                200,
                false,
            )
            .await;

        // Node count should be unchanged (no new data)
        assert_eq!(builder.get_graph().node_count(), node_count_before);

        // No cross_source_names metadata (nothing contributed)
        assert!(
            !builder
                .get_graph()
                .metadata
                .contains_key("cross_source_names")
        );
    }
}
