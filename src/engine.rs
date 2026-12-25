use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use serde::Serialize;
use serde_json::json;
use thiserror::Error;

use crate::alert::{Alert, AlertError, AlertSink, Severity};
use crate::capture::{CaptureError, PacketSource};
use crate::config::{parse_cidr, AllowlistConfig};
use crate::detectors::Detector;
use crate::flow::FlowTracker;
use crate::intel::lookup_oui_vendor;
use crate::parser::parse_ethernet_packet;

const EVICTION_INTERVAL_PACKETS: u64 = 1_024;
const MAX_KNOWN_DEVICES: usize = 10_000;

fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            // RFC 4193 ULA (fc00::/7) or RFC 4291 link-local (fe80::/10)
            (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

#[derive(Debug, Default, Clone)]
struct DeviceHint {
    hostname: Option<String>,
    mac: Option<[u8; 6]>,
    last_seq: u64,
}

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("capture error: {0}")]
    Capture(#[from] CaptureError),
    #[error("alert sink error: {0}")]
    Alert(#[from] AlertError),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RunStats {
    pub packets_processed: u64,
    pub packets_skipped: u64,
    pub total_flows: u64,
    pub active_flows: usize,
    /// Number of alerts meeting the engine's `min_severity` emitted to the sink.
    pub alerts_triggered: u64,
}

/// Matches alert IPs (exact or CIDR, IPv4/IPv6) and domains (exact or subdomain suffix)
/// against a configured allowlist.
#[derive(Debug, Clone, Default)]
pub struct AllowlistMatcher {
    ips: HashSet<IpAddr>,
    v4_cidrs: Vec<(u32, u32)>,
    v6_cidrs: Vec<(u128, u128)>,
    domains: Vec<String>,
}

fn normalize_domain(raw: &str) -> String {
    raw.trim()
        .trim_end_matches('.')
        .trim_start_matches('.')
        .to_ascii_lowercase()
}

fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    }
}

fn ipv6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        !0u128 << (128 - prefix)
    }
}

impl AllowlistMatcher {
    pub fn from_config(config: &AllowlistConfig) -> Self {
        let mut ips = HashSet::new();
        for raw in &config.ips {
            if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                ips.insert(ip);
            }
        }

        let mut v4_cidrs = Vec::new();
        let mut v6_cidrs = Vec::new();
        for raw in &config.cidrs {
            if let Ok((ip, prefix)) = parse_cidr(raw) {
                match ip {
                    IpAddr::V4(v4) => {
                        let mask = ipv4_mask(prefix);
                        v4_cidrs.push((u32::from(v4) & mask, mask));
                    }
                    IpAddr::V6(v6) => {
                        let mask = ipv6_mask(prefix);
                        v6_cidrs.push((u128::from(v6) & mask, mask));
                    }
                }
            }
        }

        let domains: Vec<String> = config
            .domains
            .iter()
            .map(|d| normalize_domain(d))
            .filter(|d| !d.is_empty())
            .collect();

        Self {
            ips,
            v4_cidrs,
            v6_cidrs,
            domains,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.ips.is_empty()
            && self.v4_cidrs.is_empty()
            && self.v6_cidrs.is_empty()
            && self.domains.is_empty()
    }

    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        if self.ips.contains(&ip) {
            return true;
        }
        match ip {
            IpAddr::V4(v4) => {
                let val = u32::from(v4);
                self.v4_cidrs.iter().any(|&(net, mask)| (val & mask) == net)
            }
            IpAddr::V6(v6) => {
                let val = u128::from(v6);
                self.v6_cidrs.iter().any(|&(net, mask)| (val & mask) == net)
            }
        }
    }

    pub fn matches_domain(&self, domain: &str) -> bool {
        let cand = normalize_domain(domain);
        if cand.is_empty() {
            return false;
        }
        self.domains.iter().any(|pat| {
            cand == *pat
                || (cand.len() > pat.len()
                    && cand.ends_with(pat.as_str())
                    && cand.as_bytes()[cand.len() - pat.len() - 1] == b'.')
        })
    }

    pub fn matches_alert(&self, alert: &Alert) -> bool {
        if self.is_empty() {
            return false;
        }
        if self.matches_ip(alert.src_ip) || self.matches_ip(alert.dst_ip) {
            return true;
        }
        for key in ["query", "sni", "base_domain"] {
            if let Some(domain) = alert.metadata.get(key).and_then(|v| v.as_str()) {
                if self.matches_domain(domain) {
                    return true;
                }
            }
        }
        false
    }
}

/// Core passive inspection engine connecting capture source, flow tracker, detectors, and sinks.
pub struct Engine {
    flow_tracker: FlowTracker,
    detectors: Vec<Box<dyn Detector>>,
    sink: Box<dyn AlertSink>,
    min_severity: Severity,
    allowlist: AllowlistMatcher,
    known_devices: HashMap<IpAddr, DeviceHint>,
    known_devices_order: BTreeSet<(u64, IpAddr)>,
    device_seq: u64,
}

impl Engine {
    pub fn new(
        flow_tracker: FlowTracker,
        detectors: Vec<Box<dyn Detector>>,
        sink: Box<dyn AlertSink>,
    ) -> Self {
        Self {
            flow_tracker,
            detectors,
            sink,
            min_severity: Severity::Low,
            allowlist: AllowlistMatcher::default(),
            known_devices: HashMap::new(),
            known_devices_order: BTreeSet::new(),
            device_seq: 0,
        }
    }

    /// Sets the minimum severity emitted by the engine so `stats.alerts_triggered` matches
    /// the filtered alert stream.
    pub fn with_min_severity(mut self, min_severity: Severity) -> Self {
        self.min_severity = min_severity;
        self
    }

    /// Configures an allowlist that suppresses matching alerts before counting or emitting them.
    pub fn with_allowlist(mut self, allowlist: AllowlistConfig) -> Self {
        self.allowlist = AllowlistMatcher::from_config(&allowlist);
        self
    }

    fn record_device_hint(&mut self, ip: IpAddr, hostname: Option<&str>, mac: Option<[u8; 6]>) {
        if ip.is_unspecified() {
            return;
        }
        let lan_mac = mac.filter(|_| is_lan_ip(ip));
        if hostname.is_none() && lan_mac.is_none() {
            return;
        }

        if !self.known_devices.contains_key(&ip) && self.known_devices.len() >= MAX_KNOWN_DEVICES {
            if let Some((_, oldest_ip)) = self.known_devices_order.pop_first() {
                self.known_devices.remove(&oldest_ip);
            }
        }

        self.device_seq = self.device_seq.wrapping_add(1);
        let seq = self.device_seq;
        let hint = self.known_devices.entry(ip).or_default();
        if hint.last_seq != 0 {
            self.known_devices_order.remove(&(hint.last_seq, ip));
        }
        hint.last_seq = seq;
        self.known_devices_order.insert((seq, ip));
        if let Some(name) = hostname {
            hint.hostname = Some(name.to_string());
        }
        if let Some(m) = lan_mac {
            hint.mac = Some(m);
        }
    }

    pub fn run(&mut self, source: &mut dyn PacketSource) -> Result<RunStats, EngineError> {
        let mut stats = RunStats::default();
        let mut last_ts_us = 0u64;

        while let Some(raw) = source.next_packet()? {
            last_ts_us = last_ts_us.max(raw.timestamp_us);

            let Some(pkt) = parse_ethernet_packet(&raw) else {
                stats.packets_skipped += 1;
                continue;
            };

            self.record_device_hint(pkt.src_ip, pkt.device_hostname.as_deref(), pkt.src_mac);

            stats.packets_processed += 1;
            let flow = self.flow_tracker.update(&pkt);

            for detector in &mut self.detectors {
                if let Some(mut alert) = detector.inspect(&pkt, flow) {
                    if alert.severity < self.min_severity {
                        continue;
                    }
                    if self.allowlist.matches_alert(&alert) {
                        continue;
                    }
                    if let Some(hint) = self.known_devices.get(&alert.src_ip) {
                        if let Some(ref name) = hint.hostname {
                            alert.metadata["device_name"] = json!(name);
                        }
                        if let Some(mac) = hint.mac {
                            let mac_str = format_mac(mac);
                            if let Some(vendor) = lookup_oui_vendor(&mac_str) {
                                alert.metadata["vendor"] = json!(vendor);
                            }
                            alert.metadata["src_mac"] = json!(mac_str);
                        }
                    }
                    self.sink.emit(&alert)?;
                    stats.alerts_triggered += 1;
                }
            }

            if stats.packets_processed % EVICTION_INTERVAL_PACKETS == 0 {
                self.flow_tracker.evict_expired(last_ts_us);
            }
        }

        stats.total_flows = self.flow_tracker.total_flows_seen();
        stats.active_flows = self.flow_tracker.active_flows();
        Ok(stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::VecSink;

    #[test]
    fn records_mac_only_for_lan_ips_and_evicts_oldest() {
        let mut engine = Engine::new(
            FlowTracker::new(60, 10),
            Vec::new(),
            Box::new(VecSink::new()),
        );
        let mac = [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33];

        // Public IP must not store MAC.
        engine.record_device_hint(IpAddr::from([8, 8, 8, 8]), None, Some(mac));
        assert!(!engine
            .known_devices
            .contains_key(&IpAddr::from([8, 8, 8, 8])));

        // Unspecified IP must be ignored.
        engine.record_device_hint(IpAddr::from([0, 0, 0, 0]), Some("ghost"), Some(mac));
        assert!(!engine
            .known_devices
            .contains_key(&IpAddr::from([0, 0, 0, 0])));

        // Private LAN IP stores MAC.
        let lan = IpAddr::from([192, 168, 1, 10]);
        engine.record_device_hint(lan, Some("laptop"), Some(mac));
        assert_eq!(engine.known_devices[&lan].mac, Some(mac));

        // Exceed MAX_KNOWN_DEVICES and verify eviction + continued learning.
        for i in 0..MAX_KNOWN_DEVICES {
            let ip = IpAddr::from([10, ((i >> 8) & 0xFF) as u8, (i & 0xFF) as u8, 1]);
            engine.record_device_hint(ip, None, Some(mac));
        }
        assert_eq!(engine.known_devices.len(), MAX_KNOWN_DEVICES);
        assert!(!engine.known_devices.contains_key(&lan));
    }

    #[test]
    fn allowlist_matcher_handles_ips_cidrs_and_domains() {
        let cfg = AllowlistConfig {
            ips: vec!["192.168.1.50".into(), "fe80::1".into()],
            cidrs: vec!["10.20.0.0/16".into(), "2001:db8:abcd::/48".into()],
            domains: vec!["Trusted.Example.com.".into()],
        };
        let matcher = AllowlistMatcher::from_config(&cfg);
        assert!(!matcher.is_empty());

        // Exact IPv4 / IPv6
        assert!(matcher.matches_ip("192.168.1.50".parse().unwrap()));
        assert!(!matcher.matches_ip("192.168.1.51".parse().unwrap()));
        assert!(matcher.matches_ip("fe80::1".parse().unwrap()));
        assert!(!matcher.matches_ip("fe80::2".parse().unwrap()));

        // IPv4 / IPv6 CIDRs
        assert!(matcher.matches_ip("10.20.30.40".parse().unwrap()));
        assert!(!matcher.matches_ip("10.21.0.1".parse().unwrap()));
        assert!(matcher.matches_ip("2001:db8:abcd:1234::1".parse().unwrap()));
        assert!(!matcher.matches_ip("2001:db8:abce::1".parse().unwrap()));

        // Domains (case-insensitive, exact and subdomain, no partial suffix false positives)
        assert!(matcher.matches_domain("trusted.example.com"));
        assert!(matcher.matches_domain("API.TRUSTED.EXAMPLE.COM."));
        assert!(!matcher.matches_domain("untrusted.example.com"));

        let base_alert = |src: &str, dst: &str, meta: serde_json::Value| {
            Alert::from_packet_time(
                1_000_000,
                Severity::High,
                "test",
                "title",
                "desc",
                src.parse().unwrap(),
                dst.parse().unwrap(),
                443,
                meta,
            )
        };

        assert!(matcher.matches_alert(&base_alert("192.168.1.50", "8.8.8.8", json!({}))));
        assert!(matcher.matches_alert(&base_alert("8.8.8.8", "10.20.1.5", json!({}))));
        assert!(matcher.matches_alert(&base_alert(
            "8.8.8.8",
            "1.1.1.1",
            json!({"query": "a.trusted.example.com"})
        )));
        assert!(matcher.matches_alert(&base_alert(
            "8.8.8.8",
            "1.1.1.1",
            json!({"sni": "trusted.example.com"})
        )));
        assert!(matcher.matches_alert(&base_alert(
            "8.8.8.8",
            "1.1.1.1",
            json!({"base_domain": "TRUSTED.EXAMPLE.COM"})
        )));
        assert!(!matcher.matches_alert(&base_alert(
            "8.8.8.8",
            "1.1.1.1",
            json!({"query": "eviltrusted.example.com"})
        )));

        // /0 CIDR matches all addresses of matching family
        let zero_v4 = AllowlistMatcher::from_config(&AllowlistConfig {
            cidrs: vec!["0.0.0.0/0".into()],
            ..AllowlistConfig::default()
        });
        assert!(zero_v4.matches_ip("8.8.8.8".parse().unwrap()));
        assert!(!zero_v4.matches_ip("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn engine_with_allowlist_suppresses_matching_alerts() {
        use crate::capture::RawPacket;
        use crate::flow::FlowRecord;
        use crate::parser::ParsedPacket;
        use etherparse::PacketBuilder;

        struct StaticSource(Option<RawPacket>);
        impl PacketSource for StaticSource {
            fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
                Ok(self.0.take())
            }
        }

        struct FixedDetector(Option<Alert>);
        impl Detector for FixedDetector {
            fn name(&self) -> &'static str {
                "fixed"
            }
            fn inspect(&mut self, _pkt: &ParsedPacket, _flow: &FlowRecord) -> Option<Alert> {
                self.0.take()
            }
        }

        let builder = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .ipv4([10, 0, 0, 5], [8, 8, 8, 8], 64)
            .tcp(50000, 443, 1, 1024);
        let mut raw_bytes = Vec::new();
        builder.write(&mut raw_bytes, &[]).unwrap();

        let make_alert = || {
            Alert::from_packet_time(
                1_000_000,
                Severity::High,
                "fixed",
                "t",
                "d",
                "10.0.0.5".parse().unwrap(),
                "8.8.8.8".parse().unwrap(),
                443,
                json!({}),
            )
        };

        let mut engine = Engine::new(
            FlowTracker::new(60, 10),
            vec![Box::new(FixedDetector(Some(make_alert())))],
            Box::new(VecSink::new()),
        )
        .with_allowlist(AllowlistConfig {
            cidrs: vec!["10.0.0.0/24".into()],
            ..AllowlistConfig::default()
        });

        let mut src = StaticSource(Some(RawPacket {
            timestamp_us: 1_000_000,
            data: raw_bytes,
        }));
        let stats = engine.run(&mut src).unwrap();
        assert_eq!(stats.packets_processed, 1);
        assert_eq!(stats.alerts_triggered, 0);
    }
}
