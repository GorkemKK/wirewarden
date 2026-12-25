use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn rank(self) -> i64 {
        match self {
            Severity::Low => 0,
            Severity::Medium => 1,
            Severity::High => 2,
            Severity::Critical => 3,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

#[derive(Debug, Error)]
#[error("invalid severity '{0}': expected low, medium, high, or critical")]
pub struct ParseSeverityError(pub String);

impl FromStr for Severity {
    type Err = ParseSeverityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Severity::Low),
            "medium" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" => Ok(Severity::Critical),
            _ => Err(ParseSeverityError(s.to_string())),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub timestamp: DateTime<Utc>,
    pub severity: Severity,
    pub detector: String,
    pub title: String,
    pub description: String,
    pub src_ip: IpAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<u16>,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub metadata: serde_json::Value,
}

impl Alert {
    #[allow(clippy::too_many_arguments)]
    pub fn from_packet_time(
        timestamp_us: u64,
        severity: Severity,
        detector: impl Into<String>,
        title: impl Into<String>,
        description: impl Into<String>,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: u16,
        metadata: serde_json::Value,
    ) -> Self {
        let secs = (timestamp_us / 1_000_000) as i64;
        let nanos = ((timestamp_us % 1_000_000) * 1_000) as u32;
        let timestamp = DateTime::<Utc>::from_timestamp(secs, nanos).unwrap_or_else(Utc::now);

        Self {
            timestamp,
            severity,
            detector: detector.into(),
            title: title.into(),
            description: description.into(),
            src_ip,
            src_port: None,
            dst_ip,
            dst_port,
            metadata,
        }
    }

    /// Attaches the observed source port to this alert.
    pub fn with_src_port(mut self, src_port: u16) -> Self {
        self.src_port = Some(src_port);
        self
    }
}

#[derive(Debug, Error)]
pub enum AlertError {
    #[error("I/O error writing alert: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("storage error writing alert: {0}")]
    Storage(String),
}

pub trait AlertSink {
    fn emit(&mut self, alert: &Alert) -> Result<(), AlertError>;

    /// Wraps this sink with a minimum severity filter.
    fn with_min_severity(self, min_severity: Severity) -> SeverityFilterSink<Self>
    where
        Self: Sized,
    {
        SeverityFilterSink::new(self, min_severity)
    }
}

/// Filters alerts below a configured minimum severity before forwarding to an inner sink.
pub struct SeverityFilterSink<S> {
    inner: S,
    min_severity: Severity,
}

impl<S> SeverityFilterSink<S> {
    pub fn new(inner: S, min_severity: Severity) -> Self {
        Self {
            inner,
            min_severity,
        }
    }

    pub fn min_severity(&self) -> Severity {
        self.min_severity
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AlertSink> AlertSink for SeverityFilterSink<S> {
    fn emit(&mut self, alert: &Alert) -> Result<(), AlertError> {
        if alert.severity < self.min_severity {
            return Ok(());
        }
        self.inner.emit(alert)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
}

/// Writes alerts to stdout in either human-readable text or newline-delimited JSON.
pub struct ConsoleSink {
    format: OutputFormat,
}

impl ConsoleSink {
    pub fn new(format: OutputFormat) -> Self {
        Self { format }
    }
}

impl AlertSink for ConsoleSink {
    fn emit(&mut self, alert: &Alert) -> Result<(), AlertError> {
        match self.format {
            OutputFormat::Text => {
                let src_port = alert
                    .src_port
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "*".to_string());
                println!(
                    "[{}] [{}] [{}] {} | {}:{} -> {}:{} | {}",
                    alert.timestamp.to_rfc3339(),
                    alert.severity,
                    alert.detector,
                    alert.title,
                    alert.src_ip,
                    src_port,
                    alert.dst_ip,
                    alert.dst_port,
                    alert.description
                );
            }
            OutputFormat::Json => {
                let line = serde_json::to_string(alert)?;
                println!("{line}");
            }
        }
        Ok(())
    }
}

/// Appends alerts as JSON lines (JSONL) to a file.
pub struct JsonlFileSink {
    writer: BufWriter<File>,
}

impl JsonlFileSink {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AlertError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            writer: BufWriter::new(file),
        })
    }
}

impl AlertSink for JsonlFileSink {
    fn emit(&mut self, alert: &Alert) -> Result<(), AlertError> {
        serde_json::to_writer(&mut self.writer, alert)?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()?;
        Ok(())
    }
}

/// Collects alerts in memory (useful for tests and embedding).
#[derive(Default)]
pub struct VecSink {
    pub alerts: Vec<Alert>,
}

impl VecSink {
    pub fn new() -> Self {
        Self::default()
    }
}

impl AlertSink for VecSink {
    fn emit(&mut self, alert: &Alert) -> Result<(), AlertError> {
        self.alerts.push(alert.clone());
        Ok(())
    }
}

/// Fans out each alert meeting `min_severity` to multiple downstream sinks.
#[derive(Default)]
pub struct MultiSink {
    sinks: Vec<Box<dyn AlertSink>>,
    min_severity: Severity,
}

impl MultiSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_min_severity(min_severity: Severity) -> Self {
        Self {
            sinks: Vec::new(),
            min_severity,
        }
    }

    pub fn set_min_severity(&mut self, min_severity: Severity) {
        self.min_severity = min_severity;
    }

    pub fn min_severity(&self) -> Severity {
        self.min_severity
    }

    pub fn push(&mut self, sink: Box<dyn AlertSink>) {
        self.sinks.push(sink);
    }
}

impl AlertSink for MultiSink {
    fn emit(&mut self, alert: &Alert) -> Result<(), AlertError> {
        if alert.severity < self.min_severity {
            return Ok(());
        }
        for sink in &mut self.sinks {
            sink.emit(alert)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sample_alert(severity: Severity, title: &str) -> Alert {
        Alert::from_packet_time(
            1_700_000_000_000_000,
            severity,
            "test_detector",
            title,
            "test description",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            80,
            serde_json::json!({"ok": true}),
        )
    }

    #[test]
    fn severity_parses_case_insensitively() {
        assert_eq!("low".parse::<Severity>().unwrap(), Severity::Low);
        assert_eq!("MEDIUM".parse::<Severity>().unwrap(), Severity::Medium);
        assert_eq!("High".parse::<Severity>().unwrap(), Severity::High);
        assert_eq!(
            " critical ".parse::<Severity>().unwrap(),
            Severity::Critical
        );
        assert!("urgent".parse::<Severity>().is_err());
    }

    #[test]
    fn severity_filter_sink_drops_lower_severities() {
        let mut sink = VecSink::new().with_min_severity(Severity::High);
        sink.emit(&sample_alert(Severity::Low, "low")).unwrap();
        sink.emit(&sample_alert(Severity::Medium, "med")).unwrap();
        sink.emit(&sample_alert(Severity::High, "high")).unwrap();
        sink.emit(&sample_alert(Severity::Critical, "crit"))
            .unwrap();

        let emitted = sink.into_inner().alerts;
        assert_eq!(emitted.len(), 2);
        assert_eq!(emitted[0].title, "high");
        assert_eq!(emitted[1].title, "crit");
    }

    #[test]
    fn multi_sink_filters_by_min_severity() {
        let mut sink = MultiSink::with_min_severity(Severity::Medium);
        // Use a shared inner VecSink via a wrapper to inspect fan-out.
        use std::cell::RefCell;
        use std::rc::Rc;

        struct SharedVecSink(Rc<RefCell<Vec<Alert>>>);
        impl AlertSink for SharedVecSink {
            fn emit(&mut self, alert: &Alert) -> Result<(), AlertError> {
                self.0.borrow_mut().push(alert.clone());
                Ok(())
            }
        }

        let captured_a = Rc::new(RefCell::new(Vec::new()));
        let captured_b = Rc::new(RefCell::new(Vec::new()));
        sink.push(Box::new(SharedVecSink(Rc::clone(&captured_a))));
        sink.push(Box::new(SharedVecSink(Rc::clone(&captured_b))));

        sink.emit(&sample_alert(Severity::Low, "drop")).unwrap();
        sink.emit(&sample_alert(Severity::Medium, "keep_m"))
            .unwrap();
        sink.emit(&sample_alert(Severity::Critical, "keep_c"))
            .unwrap();

        assert_eq!(captured_a.borrow().len(), 2);
        assert_eq!(captured_b.borrow().len(), 2);
        assert_eq!(captured_a.borrow()[0].title, "keep_m");
        assert_eq!(captured_a.borrow()[1].title, "keep_c");
    }

    #[test]
    fn src_port_serde_skips_none_and_defaults_missing() {
        let without = sample_alert(Severity::Low, "no_port");
        assert_eq!(without.src_port, None);
        let json_val = serde_json::to_value(&without).unwrap();
        assert!(json_val.get("src_port").is_none());

        let parsed_legacy: Alert = serde_json::from_value(json_val).unwrap();
        assert_eq!(parsed_legacy.src_port, None);

        let with = sample_alert(Severity::Medium, "with_port").with_src_port(54321);
        let json_with = serde_json::to_value(&with).unwrap();
        assert_eq!(json_with["src_port"], 54321);

        let parsed_with: Alert = serde_json::from_value(json_with).unwrap();
        assert_eq!(parsed_with.src_port, Some(54321));
    }
}
