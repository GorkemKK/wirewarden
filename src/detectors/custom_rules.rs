use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use serde_json::json;

use crate::alert::{Alert, Severity};
use crate::config::CustomRuleConfig;
use crate::flow::FlowRecord;
use crate::parser::ParsedPacket;

use super::Detector;

const DEFAULT_COOLDOWN_SECS: u64 = 60;
const MAX_COOLDOWN_ENTRIES: usize = 10_000;

struct CompiledRule {
    name: String,
    severity: Severity,
    dst_ports: HashSet<u16>,
    dst_ips: HashSet<IpAddr>,
    domains: Vec<String>,
    description: Option<String>,
}

fn normalize_domain(raw: &str) -> String {
    raw.trim()
        .trim_end_matches('.')
        .trim_start_matches('.')
        .to_ascii_lowercase()
}

fn domain_suffix_matches(candidate: &str, pattern: &str) -> bool {
    let cand = normalize_domain(candidate);
    if cand.is_empty() || pattern.is_empty() {
        return false;
    }
    if cand == pattern {
        return true;
    }
    cand.len() > pattern.len()
        && cand.ends_with(pattern)
        && cand.as_bytes()[cand.len() - pattern.len() - 1] == b'.'
}

/// Evaluates user-defined signature rules against destination ports, destination IPs,
/// and DNS/TLS SNI domain suffixes.
pub struct CustomRulesDetector {
    rules: Vec<CompiledRule>,
    cooldown_us: u64,
    last_alert_us: HashMap<(String, IpAddr), u64>,
}

impl CustomRulesDetector {
    pub fn from_configs(configs: &[CustomRuleConfig]) -> Self {
        let mut rules = Vec::new();
        for cfg in configs {
            if !cfg.enabled {
                continue;
            }
            let name = cfg.name.trim().to_string();
            if name.is_empty() {
                continue;
            }
            let dst_ports: HashSet<u16> = cfg.dst_ports.iter().copied().collect();
            let dst_ips: HashSet<IpAddr> = cfg
                .dst_ips
                .iter()
                .filter_map(|ip| ip.trim().parse::<IpAddr>().ok())
                .collect();
            let domains: Vec<String> = cfg
                .domains
                .iter()
                .map(|d| normalize_domain(d))
                .filter(|d| !d.is_empty())
                .collect();

            if dst_ports.is_empty() && dst_ips.is_empty() && domains.is_empty() {
                continue;
            }

            let description = cfg
                .description
                .as_deref()
                .map(str::trim)
                .filter(|d| !d.is_empty())
                .map(str::to_string);

            rules.push(CompiledRule {
                name,
                severity: cfg.severity,
                dst_ports,
                dst_ips,
                domains,
                description,
            });
        }

        Self {
            rules,
            cooldown_us: DEFAULT_COOLDOWN_SECS * 1_000_000,
            last_alert_us: HashMap::new(),
        }
    }

    pub fn with_cooldown_secs(mut self, cooldown_secs: u64) -> Self {
        self.cooldown_us = cooldown_secs.saturating_mul(1_000_000);
        self
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    fn record_cooldown(&mut self, rule_name: &str, src_ip: IpAddr, now_us: u64) -> bool {
        let key = (rule_name.to_string(), src_ip);
        if let Some(&prev_us) = self.last_alert_us.get(&key) {
            if now_us.saturating_sub(prev_us) < self.cooldown_us {
                return false;
            }
        }

        if self.last_alert_us.len() >= MAX_COOLDOWN_ENTRIES
            && !self.last_alert_us.contains_key(&key)
        {
            self.last_alert_us
                .retain(|_, &mut ts| now_us.saturating_sub(ts) < self.cooldown_us);
            if self.last_alert_us.len() >= MAX_COOLDOWN_ENTRIES {
                if let Some(oldest_key) = self
                    .last_alert_us
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(k, _)| k.clone())
                {
                    self.last_alert_us.remove(&oldest_key);
                }
            }
        }

        self.last_alert_us.insert(key, now_us);
        true
    }
}

impl Detector for CustomRulesDetector {
    fn name(&self) -> &'static str {
        "custom_rule"
    }

    fn inspect(&mut self, pkt: &ParsedPacket, _flow: &FlowRecord) -> Option<Alert> {
        for rule_idx in 0..self.rules.len() {
            let (matched_by, matched_domain_key, matched_domain_val) = {
                let rule = &self.rules[rule_idx];
                if pkt.dst_port != 0 && rule.dst_ports.contains(&pkt.dst_port) {
                    ("dst_port", None, None)
                } else if rule.dst_ips.contains(&pkt.dst_ip) {
                    ("dst_ip", None, None)
                } else if let Some(ref query) = pkt.dns_query {
                    if rule
                        .domains
                        .iter()
                        .any(|pat| domain_suffix_matches(query, pat))
                    {
                        ("dns_query", Some("query"), Some(query.clone()))
                    } else {
                        continue;
                    }
                } else if let Some(ref sni) = pkt.tls_sni {
                    if rule
                        .domains
                        .iter()
                        .any(|pat| domain_suffix_matches(sni, pat))
                    {
                        ("tls_sni", Some("sni"), Some(sni.clone()))
                    } else {
                        continue;
                    }
                } else {
                    continue;
                }
            };

            let rule_name = self.rules[rule_idx].name.clone();
            if !self.record_cooldown(&rule_name, pkt.src_ip, pkt.timestamp_us) {
                continue;
            }

            let rule = &self.rules[rule_idx];
            let mut metadata = json!({
                "rule_name": rule.name,
                "matched_by": matched_by,
            });
            if let Some(ref desc) = rule.description {
                metadata["rule_description"] = json!(desc);
            }
            if let (Some(k), Some(v)) = (matched_domain_key, matched_domain_val.as_deref()) {
                metadata[k] = json!(v);
            }

            let description = rule
                .description
                .clone()
                .unwrap_or_else(|| format!("Matched custom rule '{}' via {matched_by}", rule.name));

            return Some(
                Alert::from_packet_time(
                    pkt.timestamp_us,
                    rule.severity,
                    self.name(),
                    format!("Custom rule: {}", rule.name),
                    description,
                    pkt.src_ip,
                    pkt.dst_ip,
                    pkt.dst_port,
                    metadata,
                )
                .with_src_port(pkt.src_port),
            );
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::FlowTracker;
    use crate::parser::Protocol;
    use std::net::Ipv4Addr;

    fn make_packet(
        ts_secs: u64,
        src: [u8; 4],
        dst: [u8; 4],
        src_port: u16,
        dst_port: u16,
    ) -> ParsedPacket {
        ParsedPacket {
            timestamp_us: ts_secs * 1_000_000,
            src_ip: IpAddr::V4(Ipv4Addr::from(src)),
            dst_ip: IpAddr::V4(Ipv4Addr::from(dst)),
            src_port,
            dst_port,
            protocol: Protocol::Tcp,
            ..ParsedPacket::default()
        }
    }

    #[test]
    fn matches_port_ip_and_domains_case_insensitively() {
        let rules = vec![
            CustomRuleConfig {
                name: "c2-port".into(),
                severity: Severity::High,
                dst_ports: vec![4444],
                description: Some("Blocked port".into()),
                ..CustomRuleConfig::default()
            },
            CustomRuleConfig {
                name: "c2-ip".into(),
                severity: Severity::Critical,
                dst_ips: vec!["203.0.113.5".into()],
                ..CustomRuleConfig::default()
            },
            CustomRuleConfig {
                name: "bad-domain".into(),
                severity: Severity::Medium,
                domains: vec!["Evil.Example.".into()],
                ..CustomRuleConfig::default()
            },
            CustomRuleConfig {
                name: "disabled-rule".into(),
                enabled: false,
                dst_ports: vec![9999],
                ..CustomRuleConfig::default()
            },
        ];

        let mut det = CustomRulesDetector::from_configs(&rules);
        assert_eq!(det.rule_count(), 3);
        let mut tracker = FlowTracker::new(60, 100);

        // Port match
        let pkt = make_packet(10, [192, 168, 1, 10], [1, 1, 1, 1], 51000, 4444);
        let flow = tracker.update(&pkt);
        let alert = det.inspect(&pkt, flow).expect("port alert");
        assert_eq!(alert.detector, "custom_rule");
        assert_eq!(alert.severity, Severity::High);
        assert_eq!(alert.src_port, Some(51000));
        assert_eq!(alert.metadata["rule_name"], "c2-port");
        assert_eq!(alert.metadata["rule_description"], "Blocked port");

        // IP match
        let pkt = make_packet(11, [192, 168, 1, 10], [203, 0, 113, 5], 51001, 443);
        let flow = tracker.update(&pkt);
        let alert = det.inspect(&pkt, flow).expect("ip alert");
        assert_eq!(alert.severity, Severity::Critical);
        assert_eq!(alert.metadata["rule_name"], "c2-ip");
        assert!(alert.metadata.get("rule_description").is_none());

        // DNS subdomain match (case-insensitive, trailing dot)
        let mut pkt = make_packet(12, [192, 168, 1, 10], [8, 8, 8, 8], 51002, 53);
        pkt.dns_query = Some("beacon.evil.example.".into());
        let flow = tracker.update(&pkt);
        let alert = det.inspect(&pkt, flow).expect("dns alert");
        assert_eq!(alert.metadata["rule_name"], "bad-domain");
        assert_eq!(alert.metadata["query"], "beacon.evil.example.");

        // Non-matching lookalike suffix must NOT trigger
        let mut pkt = make_packet(13, [192, 168, 1, 11], [8, 8, 8, 8], 51003, 53);
        pkt.dns_query = Some("not-evil.example".into());
        let flow = tracker.update(&pkt);
        assert!(det.inspect(&pkt, flow).is_none());

        // TLS SNI match on different src_ip
        let mut pkt = make_packet(14, [192, 168, 1, 11], [93, 184, 216, 34], 51004, 443);
        pkt.tls_sni = Some("EVIL.EXAMPLE".into());
        let flow = tracker.update(&pkt);
        let alert = det.inspect(&pkt, flow).expect("sni alert");
        assert_eq!(alert.metadata["rule_name"], "bad-domain");
        assert_eq!(alert.metadata["sni"], "EVIL.EXAMPLE");

        // Disabled rule must not trigger
        let pkt = make_packet(15, [192, 168, 1, 10], [1, 1, 1, 1], 51005, 9999);
        let flow = tracker.update(&pkt);
        assert!(det.inspect(&pkt, flow).is_none());
    }

    #[test]
    fn enforces_per_rule_and_src_ip_cooldown() {
        let rules = vec![CustomRuleConfig {
            name: "port-watch".into(),
            dst_ports: vec![4444],
            ..CustomRuleConfig::default()
        }];
        let mut det = CustomRulesDetector::from_configs(&rules).with_cooldown_secs(60);
        let mut tracker = FlowTracker::new(60, 100);

        let p1 = make_packet(100, [10, 0, 0, 1], [1, 1, 1, 1], 50000, 4444);
        assert!(det.inspect(&p1, tracker.update(&p1)).is_some());

        // Within 60s for same src_ip -> suppressed
        let p2 = make_packet(159, [10, 0, 0, 1], [1, 1, 1, 1], 50001, 4444);
        assert!(det.inspect(&p2, tracker.update(&p2)).is_none());

        // Different src_ip -> allowed
        let p3 = make_packet(120, [10, 0, 0, 2], [1, 1, 1, 1], 50002, 4444);
        assert!(det.inspect(&p3, tracker.update(&p3)).is_some());

        // After cooldown expires -> allowed
        let p4 = make_packet(160, [10, 0, 0, 1], [1, 1, 1, 1], 50003, 4444);
        assert!(det.inspect(&p4, tracker.update(&p4)).is_some());
    }
}
