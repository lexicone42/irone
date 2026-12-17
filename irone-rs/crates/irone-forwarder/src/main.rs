//! Forwards SNS alert notifications to a webhook.
//!
//! # Why this exists
//!
//! SNS email delivery to this account is broken in a way that cannot be fixed
//! from the AWS side: `Subscribe` returns `pending confirmation`, then SNS
//! silently reaps the subscription minutes later. No `Unsubscribe` appears in
//! `CloudTrail`, no `ConfirmSubscription` ever arrives, and no API exposes the
//! reason. Every `CloudWatch` alarm and every triggered detection was therefore
//! publishing into a topic with zero subscribers.
//!
//! This Lambda subscribes to those topics — an SNS-to-Lambda subscription is
//! auto-confirmed, with no email handshake to fail — and re-delivers over HTTP,
//! where failures are immediate and visible.
//!
//! # Two message shapes
//!
//! Both kinds of publisher share these topics, and they look nothing alike:
//!
//! - **`CloudWatch` alarms** post a fixed JSON envelope (`AlarmName`,
//!   `NewStateValue`, `NewStateReason`, ...).
//! - **irone detections** post a serialized [`SecurityAlert`].
//!
//! Anything unrecognised is forwarded as raw text rather than dropped. A
//! notification path that silently discards messages it does not understand is
//! the exact failure this Lambda was built to end.

use irone_core::detections::Severity;
use irone_core::notifications::webhook::WebhookNotifier;
use irone_core::notifications::{NotificationChannel, SecurityAlert};
use lambda_runtime::{Error, LambdaEvent, service_fn};
use serde::Deserialize;
use std::collections::HashMap;

/// Minimal SNS event envelope.
///
/// Hand-rolled rather than pulled from `aws_lambda_events`: only four fields
/// are needed and the crate is otherwise not a dependency of this workspace.
#[derive(Debug, Deserialize)]
struct SnsEvent {
    #[serde(rename = "Records", default)]
    records: Vec<SnsRecord>,
}

#[derive(Debug, Deserialize)]
struct SnsRecord {
    #[serde(rename = "Sns")]
    sns: SnsMessage,
}

#[derive(Debug, Deserialize)]
struct SnsMessage {
    #[serde(rename = "Message")]
    message: String,
    #[serde(rename = "Subject")]
    subject: Option<String>,
    #[serde(rename = "TopicArn", default)]
    topic_arn: String,
}

/// The subset of `CloudWatch`'s alarm notification we render.
#[derive(Debug, Deserialize)]
struct CloudWatchAlarm {
    #[serde(rename = "AlarmName")]
    alarm_name: String,
    #[serde(rename = "AlarmDescription")]
    alarm_description: Option<String>,
    #[serde(rename = "NewStateValue")]
    new_state_value: String,
    #[serde(rename = "NewStateReason")]
    new_state_reason: String,
    #[serde(rename = "Region")]
    region: Option<String>,
}

impl CloudWatchAlarm {
    /// Map an alarm into the common [`SecurityAlert`] shape.
    ///
    /// `OK` transitions map to `Info` so recoveries are visibly distinct from
    /// firings — the alarms are configured with `addOkAction`, so roughly half
    /// of all traffic here is good news.
    fn into_alert(self, topic_arn: &str) -> SecurityAlert {
        let firing = self.new_state_value == "ALARM";
        let severity = if firing {
            // Route by topic rather than by alarm: the critical topic is the
            // one wired to page-worthy conditions.
            if topic_arn.ends_with("critical-alerts") {
                Severity::Critical
            } else {
                Severity::High
            }
        } else {
            Severity::Info
        };

        let mut details = HashMap::new();
        details.insert("state".into(), serde_json::json!(self.new_state_value));
        if let Some(r) = self.region {
            details.insert("region".into(), serde_json::json!(r));
        }
        details.insert("reason".into(), serde_json::json!(self.new_state_reason));

        SecurityAlert {
            rule_id: self.alarm_name.clone(),
            rule_name: self
                .alarm_description
                .unwrap_or_else(|| self.alarm_name.clone()),
            severity,
            message: if firing {
                format!("Alarm {} entered ALARM", self.alarm_name)
            } else {
                format!(
                    "Alarm {} recovered to {}",
                    self.alarm_name, self.new_state_value
                )
            },
            match_count: 1,
            details,
        }
    }
}

/// Interpret one SNS message body.
///
/// Order matters: `SecurityAlert` is tried first because it is the stricter
/// shape. Falls back to a raw passthrough so nothing is ever dropped.
fn parse(message: &str, subject: Option<&str>, topic_arn: &str) -> SecurityAlert {
    if let Ok(alert) = serde_json::from_str::<SecurityAlert>(message) {
        return alert;
    }
    if let Ok(alarm) = serde_json::from_str::<CloudWatchAlarm>(message) {
        return alarm.into_alert(topic_arn);
    }

    let mut details = HashMap::new();
    details.insert("topic".into(), serde_json::json!(topic_arn));
    SecurityAlert {
        rule_id: "unrecognized".into(),
        rule_name: subject.unwrap_or("SNS notification").to_string(),
        severity: Severity::Medium,
        message: message.chars().take(2000).collect(),
        match_count: 1,
        details,
    }
}

async fn handler(event: LambdaEvent<SnsEvent>) -> Result<(), Error> {
    let (payload, _ctx) = event.into_parts();

    let Some(notifier) = WebhookNotifier::from_env() else {
        // Loud, because the whole point of this Lambda is delivery. Returning
        // Ok would let SNS consider the message delivered.
        tracing::error!("SECDASH_ALERT_WEBHOOK_URL is unset — cannot forward");
        return Err(Error::from("SECDASH_ALERT_WEBHOOK_URL is unset"));
    };

    let mut failed = 0_usize;
    let total = payload.records.len();

    for record in payload.records {
        let alert = parse(
            &record.sns.message,
            record.sns.subject.as_deref(),
            &record.sns.topic_arn,
        );
        match notifier.send_alert(&alert).await {
            Ok(()) => tracing::info!(
                rule_id = %alert.rule_id,
                severity = ?alert.severity,
                "forwarded alert to webhook"
            ),
            Err(e) => {
                failed += 1;
                tracing::error!(rule_id = %alert.rule_id, error = %e, "webhook delivery failed");
            }
        }
    }

    if failed > 0 {
        // Erroring lets SNS retry and, after retries, routes to the DLQ.
        // Silently succeeding here would rebuild the black hole.
        return Err(Error::from(format!(
            "{failed} of {total} alerts failed to forward"
        )));
    }
    tracing::info!(forwarded = total, "all alerts forwarded");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    tracing_subscriber::fmt().json().with_target(false).init();
    Box::pin(lambda_runtime::run(service_fn(handler))).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const CRITICAL_TOPIC: &str = "arn:aws:sns:us-west-2:651804262336:secdash-critical-alerts";
    const ALERTS_TOPIC: &str = "arn:aws:sns:us-west-2:651804262336:secdash-alerts";

    #[test]
    fn parses_a_cloudwatch_alarm() {
        let msg = r#"{"AlarmName":"irone-alerting-errors","AlarmDescription":"irone: alerting returned errors","NewStateValue":"ALARM","NewStateReason":"Threshold Crossed","Region":"US West (Oregon)"}"#;
        let a = parse(msg, None, CRITICAL_TOPIC);
        assert_eq!(a.rule_id, "irone-alerting-errors");
        assert_eq!(a.severity, Severity::Critical);
        assert!(a.message.contains("entered ALARM"));
        assert_eq!(a.details["reason"], "Threshold Crossed");
    }

    #[test]
    fn ok_transitions_are_informational() {
        // Half of all traffic is recoveries; they must not read as incidents.
        let msg = r#"{"AlarmName":"irone-alerting-errors","NewStateValue":"OK","NewStateReason":"back to normal"}"#;
        let a = parse(msg, None, CRITICAL_TOPIC);
        assert_eq!(a.severity, Severity::Info);
        assert!(a.message.contains("recovered"));
    }

    #[test]
    fn non_critical_topic_downgrades_to_high() {
        let msg = r#"{"AlarmName":"x","NewStateValue":"ALARM","NewStateReason":"r"}"#;
        assert_eq!(parse(msg, None, ALERTS_TOPIC).severity, Severity::High);
    }

    #[test]
    fn security_alert_round_trips_unchanged() {
        let original = SecurityAlert {
            rule_id: "aws-root-login".into(),
            rule_name: "Root login".into(),
            severity: Severity::Critical,
            message: "root used".into(),
            match_count: 4,
            details: HashMap::new(),
        };
        let json = serde_json::to_string(&original).unwrap();
        let parsed = parse(&json, None, CRITICAL_TOPIC);
        assert_eq!(parsed.rule_id, "aws-root-login");
        assert_eq!(parsed.match_count, 4);
        assert_eq!(parsed.severity, Severity::Critical);
    }

    #[test]
    fn unrecognized_payloads_are_forwarded_not_dropped() {
        // The entire point of this Lambda is that nothing disappears silently.
        let a = parse(
            "plain text, not JSON at all",
            Some("Heads up"),
            ALERTS_TOPIC,
        );
        assert_eq!(a.rule_id, "unrecognized");
        assert_eq!(a.rule_name, "Heads up");
        assert!(a.message.contains("plain text"));
    }

    #[test]
    fn oversized_payloads_are_truncated() {
        let huge = "x".repeat(10_000);
        let a = parse(&huge, None, ALERTS_TOPIC);
        assert_eq!(a.message.chars().count(), 2000);
    }

    #[test]
    fn empty_records_deserialize_cleanly() {
        let ev: SnsEvent = serde_json::from_str(r#"{"Records":[]}"#).unwrap();
        assert!(ev.records.is_empty());
    }

    #[test]
    fn full_sns_envelope_deserializes() {
        let raw = r#"{"Records":[{"Sns":{"Message":"hello","Subject":"subj","TopicArn":"arn:aws:sns:us-west-2:1:t"}}]}"#;
        let ev: SnsEvent = serde_json::from_str(raw).unwrap();
        assert_eq!(ev.records.len(), 1);
        assert_eq!(ev.records[0].sns.message, "hello");
        assert_eq!(ev.records[0].sns.subject.as_deref(), Some("subj"));
    }
}
