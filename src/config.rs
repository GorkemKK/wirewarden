use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::alert::Severity;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to write config file {path}: {source}")]
    Write {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to parse TOML config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("failed to serialize TOML config: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error("invalid configuration: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub active_lan_discovery: bool,
    pub allowed_hosts: Vec<String>,
    pub flow: FlowConfig,
    pub port_scan: PortScanConfig,
    pub syn_flood: SynFloodConfig,
    pub data_exfiltration: DataExfiltrationConfig,
    pub dns_tunneling: DnsTunnelingConfig,
    pub alerting: AlertingConfig,
    pub ai: AiConfig,
    pub allowlist: AllowlistConfig,
    pub custom_rules: Vec<CustomRuleConfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AllowlistConfig {
    pub ips: Vec<String>,
    pub cidrs: Vec<String>,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CustomRuleConfig {
    pub name: String,
    pub enabled: bool,
    pub severity: Severity,
    pub dst_ports: Vec<u16>,
    pub dst_ips: Vec<String>,
    pub domains: Vec<String>,
    pub description: Option<String>,
}

impl Default for CustomRuleConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            severity: Severity::Medium,
            dst_ports: Vec::new(),
            dst_ips: Vec::new(),
            domains: Vec::new(),
            description: None,
        }
    }
}

/// Parses an IPv4 or IPv6 CIDR string into `(network_ip, prefix_len)`.
pub fn parse_cidr(raw: &str) -> Result<(IpAddr, u8), String> {
    let trimmed = raw.trim();
    let (addr_str, prefix_str) = trimmed
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR '{raw}': missing '/' prefix length"))?;
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid CIDR '{raw}': prefix length must be a non-negative integer"
        ));
    }
    let ip: IpAddr = addr_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid CIDR '{raw}': invalid IP address '{addr_str}'"))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| format!("invalid CIDR '{raw}': invalid prefix length '{prefix_str}'"))?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return Err(format!(
            "invalid CIDR '{raw}': prefix length {prefix} exceeds max {max_prefix}"
        ));
    }
    Ok((ip, prefix))
}

fn validate_webhook_url(raw: &str) -> Result<(), String> {
    let url = raw.trim();
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| {
            format!("alerting.webhook_url must start with http:// or https:// (got '{raw}')")
        })?;
    let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if rest[..host_end].trim().is_empty() {
        return Err(format!(
            "alerting.webhook_url must include a host (got '{raw}')"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FlowConfig {
    pub idle_timeout_secs: u64,
    pub max_flows: usize,
}

impl Default for FlowConfig {
    fn default() -> Self {
        Self {
            idle_timeout_secs: 60,
            max_flows: 100_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PortScanConfig {
    pub enabled: bool,
    pub unique_ports_threshold: usize,
    pub window_secs: u64,
}

impl Default for PortScanConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            unique_ports_threshold: 15,
            window_secs: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SynFloodConfig {
    pub enabled: bool,
    pub syn_threshold: usize,
    pub window_secs: u64,
}

impl Default for SynFloodConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            syn_threshold: 100,
            window_secs: 10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DataExfiltrationConfig {
    pub enabled: bool,
    pub bytes_threshold: u64,
    pub ratio_threshold: f64,
    pub baseline_multiplier: f64,
}

impl Default for DataExfiltrationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bytes_threshold: 26_214_400, // 25 MiB
            ratio_threshold: 5.0,
            baseline_multiplier: 3.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsTunnelingConfig {
    pub enabled: bool,
    pub min_query_len: usize,
    pub entropy_threshold: f64,
    pub min_unique_subdomains: usize,
    pub window_secs: u64,
}

impl Default for DnsTunnelingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_query_len: 45,
            entropy_threshold: 3.6,
            min_unique_subdomains: 5,
            window_secs: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AlertingConfig {
    pub console: bool,
    pub jsonl_path: Option<PathBuf>,
    pub min_severity: Severity,
    pub webhook_url: Option<String>,
    pub webhook_format: String,
    pub webhook_min_severity: Severity,
    pub telegram_chat_id: Option<String>,
    pub notify_new_devices: bool,
    pub weekly_summary: bool,
}

impl Default for AlertingConfig {
    fn default() -> Self {
        Self {
            console: true,
            jsonl_path: None,
            min_severity: Severity::Low,
            webhook_url: None,
            webhook_format: "generic".to_string(),
            webhook_min_severity: Severity::High,
            telegram_chat_id: None,
            notify_new_devices: true,
            weekly_summary: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AiConfig {
    pub enabled: bool,
    pub provider: String,
    pub model: Option<String>,
    pub base_url: Option<String>,
    pub enable_internet_lookup: bool,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            provider: "auto".to_string(),
            model: None,
            base_url: None,
            enable_internet_lookup: false,
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.flow.idle_timeout_secs == 0 {
            return Err(ConfigError::Validation(
                "flow.idle_timeout_secs must be > 0".into(),
            ));
        }
        if self.flow.max_flows == 0 {
            return Err(ConfigError::Validation("flow.max_flows must be > 0".into()));
        }
        if self.port_scan.unique_ports_threshold == 0 {
            return Err(ConfigError::Validation(
                "port_scan.unique_ports_threshold must be > 0".into(),
            ));
        }
        if self.port_scan.window_secs == 0 {
            return Err(ConfigError::Validation(
                "port_scan.window_secs must be > 0".into(),
            ));
        }
        if self.syn_flood.syn_threshold == 0 {
            return Err(ConfigError::Validation(
                "syn_flood.syn_threshold must be > 0".into(),
            ));
        }
        if self.syn_flood.window_secs == 0 {
            return Err(ConfigError::Validation(
                "syn_flood.window_secs must be > 0".into(),
            ));
        }
        if self.data_exfiltration.bytes_threshold == 0 {
            return Err(ConfigError::Validation(
                "data_exfiltration.bytes_threshold must be > 0".into(),
            ));
        }
        if !self.data_exfiltration.ratio_threshold.is_finite()
            || self.data_exfiltration.ratio_threshold <= 0.0
        {
            return Err(ConfigError::Validation(
                "data_exfiltration.ratio_threshold must be finite and > 0".into(),
            ));
        }
        if !self.data_exfiltration.baseline_multiplier.is_finite()
            || self.data_exfiltration.baseline_multiplier < 1.0
        {
            return Err(ConfigError::Validation(
                "data_exfiltration.baseline_multiplier must be finite and >= 1.0".into(),
            ));
        }
        if self.dns_tunneling.min_query_len == 0 {
            return Err(ConfigError::Validation(
                "dns_tunneling.min_query_len must be > 0".into(),
            ));
        }
        if !self.dns_tunneling.entropy_threshold.is_finite()
            || self.dns_tunneling.entropy_threshold <= 0.0
            || self.dns_tunneling.entropy_threshold > 8.0
        {
            return Err(ConfigError::Validation(
                "dns_tunneling.entropy_threshold must be in (0.0, 8.0]".into(),
            ));
        }
        if self.dns_tunneling.min_unique_subdomains == 0 {
            return Err(ConfigError::Validation(
                "dns_tunneling.min_unique_subdomains must be > 0".into(),
            ));
        }
        if self.dns_tunneling.window_secs == 0 {
            return Err(ConfigError::Validation(
                "dns_tunneling.window_secs must be > 0".into(),
            ));
        }

        // Allowed Host header validation
        for host in &self.allowed_hosts {
            let trimmed = host.trim();
            if trimmed.is_empty()
                || trimmed.contains("://")
                || trimmed.contains('/')
                || trimmed.chars().any(char::is_whitespace)
            {
                return Err(ConfigError::Validation(format!(
                    "allowed_hosts contains invalid hostname '{host}'"
                )));
            }
        }

        // Allowlist validation
        for ip in &self.allowlist.ips {
            if ip.trim().parse::<IpAddr>().is_err() {
                return Err(ConfigError::Validation(format!(
                    "allowlist.ips contains invalid IP address '{ip}'"
                )));
            }
        }
        for cidr in &self.allowlist.cidrs {
            if let Err(err) = parse_cidr(cidr) {
                return Err(ConfigError::Validation(format!(
                    "allowlist.cidrs contains {err}"
                )));
            }
        }
        for domain in &self.allowlist.domains {
            if domain.trim().trim_matches('.').is_empty() {
                return Err(ConfigError::Validation(
                    "allowlist.domains must not contain empty entries".into(),
                ));
            }
        }

        // Custom rules validation
        for (idx, rule) in self.custom_rules.iter().enumerate() {
            if rule.name.trim().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "custom_rules[{idx}].name must not be empty"
                )));
            }
            if rule.dst_ports.is_empty() && rule.dst_ips.is_empty() && rule.domains.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "custom_rules[{idx}] ('{}') must specify at least one of dst_ports, dst_ips, or domains",
                    rule.name
                )));
            }
            for ip in &rule.dst_ips {
                if ip.trim().parse::<IpAddr>().is_err() {
                    return Err(ConfigError::Validation(format!(
                        "custom_rules[{idx}].dst_ips contains invalid IP address '{ip}'"
                    )));
                }
            }
            for domain in &rule.domains {
                if domain.trim().trim_matches('.').is_empty() {
                    return Err(ConfigError::Validation(format!(
                        "custom_rules[{idx}].domains must not contain empty entries"
                    )));
                }
            }
        }

        // Webhook alerting validation
        let fmt_lower = self.alerting.webhook_format.trim().to_ascii_lowercase();
        if !matches!(
            fmt_lower.as_str(),
            "generic" | "discord" | "slack" | "telegram"
        ) {
            return Err(ConfigError::Validation(format!(
                "alerting.webhook_format must be one of generic, discord, slack, telegram (got '{}')",
                self.alerting.webhook_format
            )));
        }
        if let Some(ref url) = self.alerting.webhook_url {
            validate_webhook_url(url).map_err(ConfigError::Validation)?;
            if fmt_lower == "telegram"
                && self
                    .alerting
                    .telegram_chat_id
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
            {
                return Err(ConfigError::Validation(
                    "alerting.telegram_chat_id must be non-empty when webhook_format is 'telegram' and webhook_url is set"
                        .into(),
                ));
            }
        }

        Ok(())
    }

    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let contents = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let config: Self = toml::from_str(&contents)?;
        config.validate()?;
        Ok(config)
    }

    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<(), ConfigError> {
        let path = path.as_ref();
        let contents = toml::to_string_pretty(self)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|source| ConfigError::Write {
                    path: path.to_path_buf(),
                    source,
                })?;
            }
        }
        fs::write(path, contents).map_err(|source| ConfigError::Write {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_round_trips_toml() {
        let cfg = Config::default();
        let serialized = toml::to_string_pretty(&cfg).expect("serialize");
        let parsed: Config = toml::from_str(&serialized).expect("deserialize");
        assert!(!parsed.active_lan_discovery);
        assert_eq!(parsed.flow.idle_timeout_secs, 60);
        assert_eq!(parsed.port_scan.unique_ports_threshold, 15);
        assert_eq!(parsed.syn_flood.syn_threshold, 100);
        assert_eq!(parsed.data_exfiltration.bytes_threshold, 26_214_400);
        assert_eq!(parsed.data_exfiltration.baseline_multiplier, 3.0);
        assert_eq!(parsed.dns_tunneling.min_query_len, 45);
        assert_eq!(parsed.dns_tunneling.min_unique_subdomains, 5);
        assert_eq!(parsed.dns_tunneling.window_secs, 60);
        assert!(parsed.alerting.console);
        assert_eq!(parsed.alerting.min_severity, Severity::Low);
        assert!(parsed.alerting.notify_new_devices);
        assert!(!parsed.alerting.weekly_summary);
        assert!(parsed.ai.enabled);
        assert_eq!(parsed.ai.provider, "auto");
        assert!(!parsed.ai.enable_internet_lookup);

        let opt_in: Config =
            toml::from_str("active_lan_discovery = true\n[ai]\nenable_internet_lookup = true\n")
                .expect("deserialize opt-in");
        assert!(opt_in.active_lan_discovery);
        assert!(opt_in.ai.enable_internet_lookup);
    }

    #[test]
    fn alerting_config_parses_min_severity() {
        let parsed: Config =
            toml::from_str("[alerting]\nmin_severity = \"high\"\n").expect("deserialize");
        assert_eq!(parsed.alerting.min_severity, Severity::High);
        assert!(parsed.alerting.console);
        assert!(parsed.alerting.notify_new_devices);
        assert!(!parsed.alerting.weekly_summary);

        let custom: Config =
            toml::from_str("[alerting]\nnotify_new_devices = false\nweekly_summary = true\n")
                .expect("deserialize custom alerting flags");
        assert!(!custom.alerting.notify_new_devices);
        assert!(custom.alerting.weekly_summary);
        let serialized = toml::to_string_pretty(&custom).expect("serialize");
        let reparsed: Config = toml::from_str(&serialized).expect("reparse");
        assert!(!reparsed.alerting.notify_new_devices);
        assert!(reparsed.alerting.weekly_summary);
    }

    #[test]
    fn rejects_unknown_fields_and_invalid_values() {
        assert!(toml::from_str::<Config>("[flow]\nunknown_key = 1\n").is_err());

        let mut cfg = Config::default();
        assert!(cfg.validate().is_ok());

        cfg.data_exfiltration.ratio_threshold = f64::NAN;
        assert!(cfg.validate().is_err());

        cfg.data_exfiltration.ratio_threshold = 5.0;
        cfg.dns_tunneling.entropy_threshold = 8.5;
        assert!(cfg.validate().is_err());

        cfg.dns_tunneling.entropy_threshold = 3.6;
        cfg.syn_flood.syn_threshold = 0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn allowlist_and_custom_rules_round_trip_and_validate() {
        let toml_src = r#"
[alerting]
webhook_url = "https://example.com/hook"
webhook_format = "discord"
webhook_min_severity = "critical"

[allowlist]
ips = ["192.168.1.1", "fe80::1"]
cidrs = ["10.0.0.0/8", "2001:db8::/32"]
domains = ["trusted.example.com"]

[[custom_rules]]
name = "blocked-c2-port"
severity = "high"
dst_ports = [4444, 5555]
dst_ips = ["203.0.113.10"]
domains = ["evil.example"]
description = "Known C2 signature"
"#;
        let parsed: Config = toml::from_str(toml_src).expect("deserialize");
        assert!(parsed.validate().is_ok());
        assert_eq!(parsed.alerting.webhook_format, "discord");
        assert_eq!(parsed.alerting.webhook_min_severity, Severity::Critical);
        assert_eq!(parsed.allowlist.ips.len(), 2);
        assert_eq!(parsed.allowlist.cidrs.len(), 2);
        assert_eq!(parsed.allowlist.domains, vec!["trusted.example.com"]);
        assert_eq!(parsed.custom_rules.len(), 1);
        assert!(parsed.custom_rules[0].enabled);
        assert_eq!(parsed.custom_rules[0].severity, Severity::High);

        let reserialized = toml::to_string_pretty(&parsed).expect("reserialize");
        let reparsed: Config = toml::from_str(&reserialized).expect("reparse");
        assert_eq!(reparsed.allowlist, parsed.allowlist);
        assert_eq!(reparsed.custom_rules, parsed.custom_rules);
    }

    #[test]
    fn rejects_invalid_allowlist_custom_rules_and_webhook() {
        // Invalid allowlist IP
        let mut cfg = Config::default();
        cfg.allowlist.ips.push("not-an-ip".into());
        assert!(cfg.validate().is_err());

        // Invalid allowlist CIDR
        let mut cfg = Config::default();
        cfg.allowlist.cidrs.push("10.0.0.0/33".into());
        assert!(cfg.validate().is_err());
        cfg.allowlist.cidrs[0] = "2001:db8::/129".into();
        assert!(cfg.validate().is_err());
        cfg.allowlist.cidrs[0] = "10.0.0.0".into();
        assert!(cfg.validate().is_err());
        cfg.allowlist.cidrs[0] = "10.0.0.0/0".into();
        assert!(cfg.validate().is_ok());

        // Custom rule with empty name
        let mut cfg = Config::default();
        cfg.custom_rules.push(CustomRuleConfig {
            dst_ports: vec![4444],
            ..CustomRuleConfig::default()
        });
        assert!(cfg.validate().is_err());

        // Custom rule with no matchers
        let mut cfg = Config::default();
        cfg.custom_rules.push(CustomRuleConfig {
            name: "empty-rule".into(),
            ..CustomRuleConfig::default()
        });
        assert!(cfg.validate().is_err());

        // Custom rule with invalid dst_ip
        let mut cfg = Config::default();
        cfg.custom_rules.push(CustomRuleConfig {
            name: "bad-ip".into(),
            dst_ips: vec!["999.0.0.1".into()],
            ..CustomRuleConfig::default()
        });
        assert!(cfg.validate().is_err());

        // Invalid webhook URL scheme
        let mut cfg = Config::default();
        cfg.alerting.webhook_url = Some("ftp://example.com/hook".into());
        assert!(cfg.validate().is_err());

        // Invalid webhook format
        let mut cfg = Config::default();
        cfg.alerting.webhook_format = "pagerduty".into();
        assert!(cfg.validate().is_err());

        // Telegram requires chat_id when webhook_url is set
        let mut cfg = Config::default();
        cfg.alerting.webhook_url = Some("https://api.telegram.org/bot123/sendMessage".into());
        cfg.alerting.webhook_format = "telegram".into();
        assert!(cfg.validate().is_err());

        cfg.alerting.telegram_chat_id = Some("   ".into());
        assert!(cfg.validate().is_err());

        cfg.alerting.telegram_chat_id = Some("-100123456".into());
        assert!(cfg.validate().is_ok());
    }
}
