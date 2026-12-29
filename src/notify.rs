use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tracing::warn;

use crate::alert::{Alert, AlertError, AlertSink, Severity};
use crate::config::AlertingConfig;

const DEFAULT_COOLDOWN_SECS: u64 = 60;
const DEFAULT_TIMEOUT_SECS: u64 = 10;
const DEFAULT_QUEUE_CAPACITY: usize = 256;
const MAX_COOLDOWN_ENTRIES: usize = 10_000;

/// Supported outbound webhook payload formats.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebhookFormat {
    #[default]
    Generic,
    Discord,
    Slack,
    Telegram,
}

impl WebhookFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            WebhookFormat::Generic => "generic",
            WebhookFormat::Discord => "discord",
            WebhookFormat::Slack => "slack",
            WebhookFormat::Telegram => "telegram",
        }
    }
}

impl fmt::Display for WebhookFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WebhookFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "generic" => Ok(WebhookFormat::Generic),
            "discord" => Ok(WebhookFormat::Discord),
            "slack" => Ok(WebhookFormat::Slack),
            "telegram" => Ok(WebhookFormat::Telegram),
            _ => Err(format!(
                "invalid webhook format '{s}': expected generic, discord, slack, or telegram"
            )),
        }
    }
}

/// Runtime configuration for outbound webhook notifications.
#[derive(Debug, Clone)]
pub struct WebhookConfig {
    pub url: String,
    pub format: WebhookFormat,
    pub min_severity: Severity,
    pub telegram_chat_id: Option<String>,
    pub cooldown_secs: u64,
    pub timeout_secs: u64,
    pub queue_capacity: usize,
}

impl WebhookConfig {
    pub fn new(url: impl Into<String>, format: WebhookFormat) -> Self {
        Self {
            url: url.into(),
            format,
            min_severity: Severity::High,
            telegram_chat_id: None,
            cooldown_secs: DEFAULT_COOLDOWN_SECS,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
        }
    }
}

fn severity_discord_color(severity: Severity) -> u32 {
    match severity {
        Severity::Low => 0x3B82F6,
        Severity::Medium => 0xF59E0B,
        Severity::High => 0xF97316,
        Severity::Critical => 0xEF4444,
    }
}

fn format_endpoint(ip: IpAddr, port: Option<u16>) -> String {
    match port {
        Some(p) => format!("{ip}:{p}"),
        None => ip.to_string(),
    }
}

fn format_summary(alert: &Alert) -> String {
    format!(
        "[{}] [{}] {} | {} -> {}:{} | {}",
        alert.severity,
        alert.detector,
        alert.title,
        format_endpoint(alert.src_ip, alert.src_port),
        alert.dst_ip,
        alert.dst_port,
        alert.description
    )
}

/// Formats an alert into the JSON payload expected by the configured webhook target.
pub fn format_webhook_payload(alert: &Alert, config: &WebhookConfig) -> Value {
    let summary = format_summary(alert);
    match config.format {
        WebhookFormat::Generic => json!({
            "summary": summary,
            "alert": alert,
        }),
        WebhookFormat::Discord => json!({
            "embeds": [{
                "title": format!("[{}] {}", alert.severity, alert.title),
                "description": alert.description,
                "color": severity_discord_color(alert.severity),
                "timestamp": alert.timestamp.to_rfc3339(),
                "fields": [
                    { "name": "Detector", "value": alert.detector, "inline": true },
                    { "name": "Severity", "value": alert.severity.to_string(), "inline": true },
                    { "name": "Source", "value": format_endpoint(alert.src_ip, alert.src_port), "inline": true },
                    { "name": "Destination", "value": format!("{}:{}", alert.dst_ip, alert.dst_port), "inline": true }
                ],
                "footer": { "text": "WireWarden" }
            }]
        }),
        WebhookFormat::Slack => json!({
            "text": format!(
                "[{}] *{}* (`{}`)\n{} -> {}:{}\n{}",
                alert.severity,
                alert.title,
                alert.detector,
                format_endpoint(alert.src_ip, alert.src_port),
                alert.dst_ip,
                alert.dst_port,
                alert.description
            )
        }),
        WebhookFormat::Telegram => {
            let chat_id = config.telegram_chat_id.as_deref().unwrap_or("");
            json!({
                "chat_id": chat_id,
                "text": format!(
                    "[{}] {} ({})\n{} -> {}:{}\n{}",
                    alert.severity,
                    alert.title,
                    alert.detector,
                    format_endpoint(alert.src_ip, alert.src_port),
                    alert.dst_ip,
                    alert.dst_port,
                    alert.description
                )
            })
        }
    }
}

/// Filters webhook alerts by minimum severity and per-(detector, src_ip, dst_ip) cooldown.
pub struct WebhookFilter {
    min_severity: Severity,
    cooldown: Duration,
    last_sent: HashMap<(String, IpAddr, IpAddr), Instant>,
}

impl WebhookFilter {
    pub fn new(min_severity: Severity, cooldown_secs: u64) -> Self {
        Self {
            min_severity,
            cooldown: Duration::from_secs(cooldown_secs),
            last_sent: HashMap::new(),
        }
    }

    pub fn should_send(&mut self, alert: &Alert, now: Instant) -> bool {
        self.should_send_with_options(alert, now, false)
    }

    pub fn should_send_ignoring_severity(&mut self, alert: &Alert, now: Instant) -> bool {
        self.should_send_with_options(alert, now, true)
    }

    fn should_send_with_options(
        &mut self,
        alert: &Alert,
        now: Instant,
        ignore_min_severity: bool,
    ) -> bool {
        if !ignore_min_severity && alert.severity < self.min_severity {
            return false;
        }
        let key = (alert.detector.clone(), alert.src_ip, alert.dst_ip);
        if let Some(&prev) = self.last_sent.get(&key) {
            if now.duration_since(prev) < self.cooldown {
                return false;
            }
        }
        if self.last_sent.len() >= MAX_COOLDOWN_ENTRIES && !self.last_sent.contains_key(&key) {
            self.last_sent
                .retain(|_, &mut ts| now.duration_since(ts) < self.cooldown);
            if self.last_sent.len() >= MAX_COOLDOWN_ENTRIES {
                if let Some(oldest) = self
                    .last_sent
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(k, _)| k.clone())
                {
                    self.last_sent.remove(&oldest);
                }
            }
        }
        self.last_sent.insert(key, now);
        true
    }
}

/// Aggregated weekly security digest payload for outbound webhook delivery.
#[derive(Debug, Clone, Serialize)]
pub struct WeeklyDigest {
    pub period_days: u32,
    pub total_alerts: usize,
    pub high_or_critical: usize,
    pub new_devices: usize,
    pub total_devices: usize,
    pub health_score: u8,
    pub top_sources: Vec<(String, usize)>,
    pub top_detectors: Vec<(String, usize)>,
    pub summary_text: String,
}

enum WebhookJob {
    Alert(Alert),
    AlertForce(Alert),
    Digest(WeeklyDigest),
}

fn health_discord_color(health_score: u8) -> u32 {
    if health_score >= 80 {
        0x22C55E
    } else if health_score >= 50 {
        0xF59E0B
    } else {
        0xEF4444
    }
}

fn format_top_list(items: &[(String, usize)]) -> String {
    if items.is_empty() {
        return "None".to_string();
    }
    items
        .iter()
        .map(|(label, count)| format!("{label} ({count})"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Formats a weekly security digest into the JSON payload expected by the configured webhook target.
pub fn format_weekly_digest_payload(digest: &WeeklyDigest, config: &WebhookConfig) -> Value {
    let top_sources = format_top_list(&digest.top_sources);
    let top_detectors = format_top_list(&digest.top_detectors);
    match config.format {
        WebhookFormat::Generic => json!({
            "type": "weekly_digest",
            "summary": digest.summary_text,
            "digest": digest,
        }),
        WebhookFormat::Discord => json!({
            "embeds": [{
                "title": format!("WireWarden Weekly Summary ({}d)", digest.period_days),
                "description": digest.summary_text,
                "color": health_discord_color(digest.health_score),
                "fields": [
                    { "name": "Health Score", "value": format!("{}/100", digest.health_score), "inline": true },
                    { "name": "Total Alerts", "value": digest.total_alerts.to_string(), "inline": true },
                    { "name": "High / Critical", "value": digest.high_or_critical.to_string(), "inline": true },
                    { "name": "New Devices", "value": digest.new_devices.to_string(), "inline": true },
                    { "name": "Total Devices", "value": digest.total_devices.to_string(), "inline": true },
                    { "name": "Top Sources", "value": top_sources, "inline": false },
                    { "name": "Top Detectors", "value": top_detectors, "inline": false }
                ],
                "footer": { "text": "WireWarden" }
            }]
        }),
        WebhookFormat::Slack => json!({
            "text": format!(
                "*WireWarden Weekly Summary ({}d)*\n{}\nHealth Score: *{}/100* | Alerts: {} (High/Critical: {}) | Devices: {} ({} new)\nTop Sources: {}\nTop Detectors: {}",
                digest.period_days,
                digest.summary_text,
                digest.health_score,
                digest.total_alerts,
                digest.high_or_critical,
                digest.total_devices,
                digest.new_devices,
                top_sources,
                top_detectors
            )
        }),
        WebhookFormat::Telegram => {
            let chat_id = config.telegram_chat_id.as_deref().unwrap_or("");
            json!({
                "chat_id": chat_id,
                "text": format!(
                    "WireWarden Weekly Summary ({}d)\n{}\nHealth Score: {}/100 | Alerts: {} (High/Critical: {}) | Devices: {} ({} new)\nTop Sources: {}\nTop Detectors: {}",
                    digest.period_days,
                    digest.summary_text,
                    digest.health_score,
                    digest.total_alerts,
                    digest.high_or_critical,
                    digest.total_devices,
                    digest.new_devices,
                    top_sources,
                    top_detectors
                )
            })
        }
    }
}

/// Non-blocking outbound webhook dispatcher backed by a bounded channel and a dedicated
/// background sender thread (safe to use from both sync CLI and async Tokio contexts).
pub struct WebhookNotifier {
    tx: SyncSender<WebhookJob>,
}

impl WebhookNotifier {
    /// Creates and starts a background webhook notifier with the given configuration.
    pub fn new(config: WebhookConfig) -> Result<Self, String> {
        let capacity = config.queue_capacity.max(1);
        let (tx, rx) = mpsc::sync_channel::<WebhookJob>(capacity);

        thread::Builder::new()
            .name("wirewarden-webhook".to_string())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        warn!(error = %err, "failed to create webhook Tokio runtime");
                        return;
                    }
                };

                let client = match reqwest::Client::builder()
                    .timeout(Duration::from_secs(config.timeout_secs.max(1)))
                    .build()
                {
                    Ok(c) => c,
                    Err(err) => {
                        warn!(error = %err, "failed to build webhook HTTP client");
                        return;
                    }
                };

                let mut filter = WebhookFilter::new(config.min_severity, config.cooldown_secs);

                while let Ok(job) = rx.recv() {
                    let (payload, label) = match job {
                        WebhookJob::Alert(alert) => {
                            if !filter.should_send(&alert, Instant::now()) {
                                continue;
                            }
                            (format_webhook_payload(&alert, &config), alert.detector)
                        }
                        WebhookJob::AlertForce(alert) => {
                            if !filter.should_send_ignoring_severity(&alert, Instant::now()) {
                                continue;
                            }
                            (format_webhook_payload(&alert, &config), alert.detector)
                        }
                        WebhookJob::Digest(digest) => (
                            format_weekly_digest_payload(&digest, &config),
                            "weekly_digest".to_string(),
                        ),
                    };
                    let res = runtime.block_on(client.post(&config.url).json(&payload).send());
                    match res {
                        Ok(resp) if resp.status().is_success() => {}
                        Ok(resp) => {
                            warn!(
                                status = %resp.status(),
                                detector = %label,
                                "webhook endpoint returned non-success status"
                            );
                        }
                        Err(err) => {
                            warn!(
                                error = %err,
                                detector = %label,
                                "failed to deliver webhook payload"
                            );
                        }
                    }
                }
            })
            .map_err(|err| format!("failed to spawn webhook sender thread: {err}"))?;

        Ok(Self { tx })
    }

    /// Builds a `WebhookNotifier` from `AlertingConfig`, returning `Ok(None)` when
    /// `webhook_url` is not configured.
    pub fn from_alerting_config(alerting: &AlertingConfig) -> Result<Option<Self>, String> {
        let Some(ref raw_url) = alerting.webhook_url else {
            return Ok(None);
        };
        let url = raw_url.trim();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(format!(
                "alerting.webhook_url must start with http:// or https:// (got '{raw_url}')"
            ));
        }
        let format = alerting.webhook_format.parse::<WebhookFormat>()?;
        if format == WebhookFormat::Telegram
            && alerting
                .telegram_chat_id
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return Err(
                "alerting.telegram_chat_id must be non-empty when webhook_format is 'telegram'"
                    .to_string(),
            );
        }

        let cfg = WebhookConfig {
            url: url.to_string(),
            format,
            min_severity: alerting.webhook_min_severity,
            telegram_chat_id: alerting
                .telegram_chat_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            cooldown_secs: DEFAULT_COOLDOWN_SECS,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
        };

        Self::new(cfg).map(Some)
    }

    /// Non-blockingly queues an alert for delivery. Returns `false` if the queue is full
    /// or the background worker has stopped.
    pub fn notify(&self, alert: Alert) -> bool {
        match self.tx.try_send(WebhookJob::Alert(alert)) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                warn!("webhook queue full; dropping alert");
                false
            }
            Err(TrySendError::Disconnected(_)) => false,
        }
    }

    /// Non-blockingly queues an alert for delivery, bypassing `min_severity` while still
    /// enforcing per-key cooldown. Returns `false` if the queue is full or the background
    /// worker has stopped.
    pub fn notify_force(&self, alert: Alert) -> bool {
        match self.tx.try_send(WebhookJob::AlertForce(alert)) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                warn!("webhook queue full; dropping alert");
                false
            }
            Err(TrySendError::Disconnected(_)) => false,
        }
    }

    /// Non-blockingly queues a weekly digest for delivery. Returns `false` if the queue is full
    /// or the background worker has stopped.
    pub fn notify_digest(&self, digest: WeeklyDigest) -> bool {
        match self.tx.try_send(WebhookJob::Digest(digest)) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                warn!("webhook queue full; dropping weekly digest");
                false
            }
            Err(TrySendError::Disconnected(_)) => false,
        }
    }

    /// Creates an `AlertSink` forwarding alerts non-blockingly to this notifier.
    pub fn sink(&self) -> WebhookAlertSink {
        WebhookAlertSink {
            tx: self.tx.clone(),
        }
    }
}

/// `AlertSink` adapter that forwards cloned alerts non-blockingly to a `WebhookNotifier`.
pub struct WebhookAlertSink {
    tx: SyncSender<WebhookJob>,
}

impl AlertSink for WebhookAlertSink {
    fn emit(&mut self, alert: &Alert) -> Result<(), AlertError> {
        if let Err(TrySendError::Full(_)) = self.tx.try_send(WebhookJob::Alert(alert.clone())) {
            warn!("webhook queue full; dropping alert");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sample_alert(severity: Severity, detector: &str, src: [u8; 4], dst: [u8; 4]) -> Alert {
        Alert::from_packet_time(
            1_700_000_000_000_000,
            severity,
            detector,
            "Test Alert",
            "Suspicious traffic detected",
            IpAddr::V4(Ipv4Addr::from(src)),
            IpAddr::V4(Ipv4Addr::from(dst)),
            443,
            json!({"count": 42}),
        )
        .with_src_port(51234)
    }

    #[test]
    fn formats_generic_payload() {
        let alert = sample_alert(Severity::High, "port_scan", [10, 0, 0, 1], [10, 0, 0, 2]);
        let cfg = WebhookConfig::new("https://example.com/hook", WebhookFormat::Generic);
        let payload = format_webhook_payload(&alert, &cfg);

        assert!(payload["summary"]
            .as_str()
            .unwrap()
            .contains("[HIGH] [port_scan] Test Alert"));
        assert_eq!(payload["alert"]["detector"], "port_scan");
        assert_eq!(payload["alert"]["severity"], "high");
        assert_eq!(payload["alert"]["src_port"], 51234);
    }

    #[test]
    fn formats_discord_embed_payload() {
        let alert = sample_alert(
            Severity::Critical,
            "syn_flood",
            [10, 0, 0, 1],
            [10, 0, 0, 2],
        );
        let cfg = WebhookConfig::new("https://discord.com/api/webhooks/x", WebhookFormat::Discord);
        let payload = format_webhook_payload(&alert, &cfg);

        let embed = &payload["embeds"][0];
        assert_eq!(embed["title"], "[CRITICAL] Test Alert");
        assert_eq!(embed["description"], "Suspicious traffic detected");
        assert_eq!(embed["color"], 0xEF4444);
        assert_eq!(embed["footer"]["text"], "WireWarden");
        assert_eq!(embed["fields"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn formats_slack_payload() {
        let alert = sample_alert(Severity::Medium, "dns_tunnel", [10, 0, 0, 1], [8, 8, 8, 8]);
        let cfg = WebhookConfig::new("https://hooks.slack.com/x", WebhookFormat::Slack);
        let payload = format_webhook_payload(&alert, &cfg);

        let text = payload["text"].as_str().unwrap();
        assert!(text.contains("[MEDIUM] *Test Alert* (`dns_tunnel`)"));
        assert!(text.contains("10.0.0.1:51234 -> 8.8.8.8:443"));
    }

    #[test]
    fn formats_telegram_payload() {
        let alert = sample_alert(Severity::High, "custom_rule", [10, 0, 0, 1], [1, 1, 1, 1]);
        let mut cfg = WebhookConfig::new(
            "https://api.telegram.org/bot123/sendMessage",
            WebhookFormat::Telegram,
        );
        cfg.telegram_chat_id = Some("-100999".into());
        let payload = format_webhook_payload(&alert, &cfg);

        assert_eq!(payload["chat_id"], "-100999");
        let text = payload["text"].as_str().unwrap();
        assert!(text.contains("[HIGH] Test Alert (custom_rule)"));
        assert!(text.contains("10.0.0.1:51234 -> 1.1.1.1:443"));
    }

    #[test]
    fn filter_enforces_min_severity_and_cooldown() {
        let mut filter = WebhookFilter::new(Severity::High, 60);
        let t0 = Instant::now();

        let low = sample_alert(Severity::Low, "port_scan", [10, 0, 0, 1], [10, 0, 0, 2]);
        let med = sample_alert(Severity::Medium, "port_scan", [10, 0, 0, 1], [10, 0, 0, 2]);
        let high = sample_alert(Severity::High, "port_scan", [10, 0, 0, 1], [10, 0, 0, 2]);
        let diff_dst = sample_alert(Severity::High, "port_scan", [10, 0, 0, 1], [10, 0, 0, 3]);
        let diff_det = sample_alert(
            Severity::Critical,
            "syn_flood",
            [10, 0, 0, 1],
            [10, 0, 0, 2],
        );

        assert!(!filter.should_send(&low, t0));
        assert!(!filter.should_send(&med, t0));
        assert!(filter.should_send(&high, t0));
        // Cooldown suppresses duplicate (detector, src_ip, dst_ip) within 60s
        assert!(!filter.should_send(&high, t0 + Duration::from_secs(59)));
        // Different dst_ip or detector is allowed immediately
        assert!(filter.should_send(&diff_dst, t0 + Duration::from_secs(10)));
        assert!(filter.should_send(&diff_det, t0 + Duration::from_secs(10)));
        // After cooldown expires, allowed again
        assert!(filter.should_send(&high, t0 + Duration::from_secs(60)));
    }

    #[test]
    fn filter_ignoring_severity_bypasses_min_severity_but_keeps_cooldown() {
        let mut filter = WebhookFilter::new(Severity::High, 60);
        let t0 = Instant::now();
        let new_dev = sample_alert(Severity::Medium, "new_device", [10, 0, 0, 9], [10, 0, 0, 9]);

        assert!(!filter.should_send(&new_dev, t0));
        assert!(filter.should_send_ignoring_severity(&new_dev, t0));
        assert!(!filter.should_send_ignoring_severity(&new_dev, t0 + Duration::from_secs(30)));
        assert!(filter.should_send_ignoring_severity(&new_dev, t0 + Duration::from_secs(60)));
    }

    #[test]
    fn from_alerting_config_returns_none_when_unset() {
        let cfg = AlertingConfig::default();
        assert!(WebhookNotifier::from_alerting_config(&cfg)
            .unwrap()
            .is_none());
    }

    fn sample_digest() -> WeeklyDigest {
        WeeklyDigest {
            period_days: 7,
            total_alerts: 12,
            high_or_critical: 3,
            new_devices: 2,
            total_devices: 15,
            health_score: 78,
            top_sources: vec![("192.168.1.10".into(), 5), ("192.168.1.20".into(), 3)],
            top_detectors: vec![("port_scan".into(), 7), ("dns_tunneling".into(), 5)],
            summary_text: "Network posture remained mostly steady over the past 7 days.".into(),
        }
    }

    #[test]
    fn formats_weekly_digest_generic_payload() {
        let digest = sample_digest();
        let cfg = WebhookConfig::new("https://example.com/hook", WebhookFormat::Generic);
        let payload = format_weekly_digest_payload(&digest, &cfg);

        assert_eq!(payload["type"], "weekly_digest");
        assert_eq!(payload["summary"], digest.summary_text);
        assert_eq!(payload["digest"]["period_days"], 7);
        assert_eq!(payload["digest"]["total_alerts"], 12);
        assert_eq!(payload["digest"]["high_or_critical"], 3);
        assert_eq!(payload["digest"]["new_devices"], 2);
        assert_eq!(payload["digest"]["total_devices"], 15);
        assert_eq!(payload["digest"]["health_score"], 78);
    }

    #[test]
    fn formats_weekly_digest_discord_payload() {
        let digest = sample_digest();
        let cfg = WebhookConfig::new("https://discord.com/api/webhooks/x", WebhookFormat::Discord);
        let payload = format_weekly_digest_payload(&digest, &cfg);

        let embed = &payload["embeds"][0];
        assert_eq!(embed["title"], "WireWarden Weekly Summary (7d)");
        assert_eq!(embed["description"], digest.summary_text);
        assert_eq!(embed["color"], 0xF59E0B);
        assert_eq!(embed["footer"]["text"], "WireWarden");
        let fields = embed["fields"].as_array().unwrap();
        assert_eq!(fields.len(), 7);
        assert!(fields
            .iter()
            .any(|f| f["name"] == "Health Score" && f["value"] == "78/100"));
        assert!(fields
            .iter()
            .any(|f| f["name"] == "Top Sources"
                && f["value"] == "192.168.1.10 (5), 192.168.1.20 (3)"));
    }

    #[test]
    fn formats_weekly_digest_slack_payload() {
        let digest = sample_digest();
        let cfg = WebhookConfig::new("https://hooks.slack.com/x", WebhookFormat::Slack);
        let payload = format_weekly_digest_payload(&digest, &cfg);

        let text = payload["text"].as_str().unwrap();
        assert!(text.contains("*WireWarden Weekly Summary (7d)*"));
        assert!(text.contains("Health Score: *78/100*"));
        assert!(text.contains("Alerts: 12 (High/Critical: 3)"));
        assert!(text.contains("Devices: 15 (2 new)"));
        assert!(text.contains("port_scan (7), dns_tunneling (5)"));
    }

    #[test]
    fn formats_weekly_digest_telegram_payload() {
        let digest = sample_digest();
        let mut cfg = WebhookConfig::new(
            "https://api.telegram.org/bot123/sendMessage",
            WebhookFormat::Telegram,
        );
        cfg.telegram_chat_id = Some("-100555".into());
        let payload = format_weekly_digest_payload(&digest, &cfg);

        assert_eq!(payload["chat_id"], "-100555");
        let text = payload["text"].as_str().unwrap();
        assert!(text.contains("WireWarden Weekly Summary (7d)"));
        assert!(text.contains("Health Score: 78/100"));
        assert!(text.contains("192.168.1.10 (5), 192.168.1.20 (3)"));
    }
}
