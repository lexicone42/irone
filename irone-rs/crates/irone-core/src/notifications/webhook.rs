//! Webhook delivery for security alerts.
//!
//! Exists because SNS email delivery to this account proved unreliable: SNS
//! accepts the subscription, returns `pending confirmation`, then silently
//! reaps it minutes later when the confirmation mail fails to arrive. Nothing
//! in `CloudTrail` records the deletion and no API surfaces the cause, so the
//! failure is invisible from both the AWS side and the recipient's.
//!
//! A webhook has no confirmation handshake to fail. The POST either returns a
//! success status or it does not, and that answer is available immediately.
//!
//! # Payload shape
//!
//! Posts `{"text": "..."}`, which Slack, Mattermost, Discord (via
//! `/slack` suffix), Google Chat, and most generic webhook receivers accept.
//! The full structured alert rides alongside under `"alert"` for receivers
//! that want to parse rather than display.

use std::fmt::Write as _;
use std::time::Duration;

use serde_json::json;

use super::{NotificationChannel, SecurityAlert};
use crate::detections::Severity;

/// How long to wait on the webhook endpoint before giving up.
///
/// Deliberately short: this runs inside a Lambda triggered by an alarm, and a
/// hung notification is worse than a fast failure — the Lambda's own error
/// metric is itself alarmed, so a timeout surfaces rather than disappears.
const TIMEOUT: Duration = Duration::from_secs(10);

/// Posts alerts to an HTTP endpoint.
pub struct WebhookNotifier {
    url: String,
    client: reqwest::Client,
}

impl WebhookNotifier {
    /// Build a notifier targeting `url`.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying HTTP client cannot be constructed.
    pub fn new(url: impl Into<String>) -> Result<Self, reqwest::Error> {
        Ok(Self {
            url: url.into(),
            client: reqwest::Client::builder().timeout(TIMEOUT).build()?,
        })
    }

    /// Build from `SECDASH_ALERT_WEBHOOK_URL`, or `None` when unset/empty.
    ///
    /// Returning `None` rather than erroring lets callers treat "no webhook
    /// configured" as a valid deployment rather than a startup failure.
    pub fn from_env() -> Option<Self> {
        let url = std::env::var("SECDASH_ALERT_WEBHOOK_URL").ok()?;
        if url.trim().is_empty() {
            return None;
        }
        Self::new(url).ok()
    }

    /// Render an alert as human-readable text.
    fn render(alert: &SecurityAlert) -> String {
        let icon = match alert.severity {
            Severity::Critical => "🔴",
            Severity::High => "🟠",
            Severity::Medium => "🟡",
            Severity::Low => "🔵",
            Severity::Info => "⚪",
        };
        let mut text = format!(
            "{icon} *{severity:?}* — {name}\n{message}\n`{rule_id}` · {count} match{plural}",
            severity = alert.severity,
            name = alert.rule_name,
            message = alert.message,
            rule_id = alert.rule_id,
            count = alert.match_count,
            plural = if alert.match_count == 1 { "" } else { "es" },
        );

        // Sort for stable output — HashMap iteration order would otherwise make
        // consecutive identical alerts render differently.
        let mut keys: Vec<&String> = alert.details.keys().collect();
        keys.sort();
        for k in keys {
            if let Some(v) = alert.details.get(k) {
                let rendered = v
                    .as_str()
                    .map_or_else(|| v.to_string(), ToString::to_string);
                // write! into the existing String rather than allocating a new
                // one per detail line.
                let _ = write!(text, "\n• {k}: {rendered}");
            }
        }
        text
    }
}

impl NotificationChannel for WebhookNotifier {
    async fn send_alert(
        &self,
        alert: &SecurityAlert,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let body = json!({
            "text": Self::render(alert),
            "alert": {
                "rule_id": alert.rule_id,
                "rule_name": alert.rule_name,
                "severity": format!("{:?}", alert.severity),
                "message": alert.message,
                "match_count": alert.match_count,
                "details": alert.details,
            }
        });

        let resp = self.client.post(&self.url).json(&body).send().await?;
        let status = resp.status();
        if !status.is_success() {
            // Include the body: webhook receivers put the actual reason there
            // (bad token, channel archived, rate limited) and the status alone
            // is rarely enough to act on.
            let detail = resp.text().await.unwrap_or_default();
            return Err(format!("webhook returned {status}: {}", detail.trim()).into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn alert(severity: Severity, match_count: usize) -> SecurityAlert {
        SecurityAlert {
            rule_id: "aws-root-login".into(),
            rule_name: "Root account login".into(),
            severity,
            message: "Root login from 203.0.113.9".into(),
            match_count,
            details: HashMap::new(),
        }
    }

    #[test]
    fn renders_severity_icon_and_rule() {
        let t = WebhookNotifier::render(&alert(Severity::Critical, 3));
        assert!(t.starts_with("🔴"));
        assert!(t.contains("Root account login"));
        assert!(t.contains("aws-root-login"));
        assert!(t.contains("3 matches"));
    }

    #[test]
    fn singular_match_is_not_pluralised() {
        let t = WebhookNotifier::render(&alert(Severity::Low, 1));
        assert!(t.contains("1 match"));
        assert!(!t.contains("1 matches"));
    }

    #[test]
    fn detail_order_is_stable_across_renders() {
        // HashMap iteration order varies per process; unsorted output would make
        // two identical alerts render differently and defeat dedup downstream.
        let mut a = alert(Severity::High, 1);
        for k in ["zebra", "alpha", "middle", "beta"] {
            a.details.insert(k.into(), serde_json::json!(k));
        }
        let first = WebhookNotifier::render(&a);
        assert_eq!(first, WebhookNotifier::render(&a));
        let alpha = first.find("alpha").expect("alpha present");
        let zebra = first.find("zebra").expect("zebra present");
        assert!(alpha < zebra, "details should be sorted by key");
    }

    #[test]
    fn string_details_render_without_json_quotes() {
        let mut a = alert(Severity::Medium, 1);
        a.details
            .insert("principal".into(), serde_json::json!("alice@example.com"));
        let t = WebhookNotifier::render(&a);
        assert!(t.contains("• principal: alice@example.com"));
        assert!(!t.contains("\"alice@example.com\""));
    }

    #[test]
    fn from_env_is_none_when_unset_or_blank() {
        // SAFETY: single-threaded test, no other thread reads this var.
        unsafe { std::env::remove_var("SECDASH_ALERT_WEBHOOK_URL") };
        assert!(WebhookNotifier::from_env().is_none());
        unsafe { std::env::set_var("SECDASH_ALERT_WEBHOOK_URL", "   ") };
        assert!(WebhookNotifier::from_env().is_none());
        unsafe { std::env::remove_var("SECDASH_ALERT_WEBHOOK_URL") };
    }
}
