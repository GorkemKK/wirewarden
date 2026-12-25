use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use serde_json::json;

use crate::alert::{Alert, Severity};
use crate::flow::FlowRecord;
use crate::parser::ParsedPacket;

use super::Detector;

const DEFAULT_MAX_ENTRIES: usize = 10_000;
const DEFAULT_MAX_SUBDOMAINS_PER_ENTRY: usize = 512;
const DEFAULT_WINDOW_SECS: u64 = 60;
const EVICT_INTERVAL_INSPECTS: u64 = 1_024;

const MULTI_PART_SUFFIXES: &[&str] = &[
    "co.uk",
    "ac.uk",
    "com.tr",
    "org.tr",
    "gov.tr",
    "edu.tr",
    "net.tr",
    "co.jp",
    "com.au",
    "com.br",
    "co.in",
    "cloudfront.net",
    "amazonaws.com",
];

const BENIGN_LABELS: &[&str] = &["_domainkey", "_dmarc", "_acme-challenge"];

const BENIGN_SUFFIXES: &[&str] = &[
    ".in-addr.arpa",
    ".ip6.arpa",
    ".cloudfront.net",
    ".akamaiedge.net",
    ".fastly.net",
];

type DomainKey = (IpAddr, Arc<str>);

struct TunnelState {
    // Maps lowercased unique high-entropy subdomain -> (last_seen_us, query_count)
    subdomains: HashMap<String, (u64, u64)>,
    query_count: u64,
    last_seen_us: u64,
    last_alert_us: Option<u64>,
}

fn is_benign_dns_query(query: &str) -> bool {
    let trimmed = query.trim_end_matches('.');
    let lower = trimmed.to_ascii_lowercase();
    if BENIGN_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix)) {
        return true;
    }
    lower.split('.').any(|label| BENIGN_LABELS.contains(&label))
}

fn shannon_entropy_filtered(input: &str, skip_dots: bool) -> f64 {
    if input.is_empty() {
        return 0.0;
    }

    let mut counts = [0usize; 256];
    let mut len = 0usize;
    for &b in input.as_bytes() {
        if skip_dots && b == b'.' {
            continue;
        }
        counts[b as usize] += 1;
        len += 1;
    }

    if len == 0 {
        return 0.0;
    }

    let len_f = len as f64;
    counts.iter().fold(0.0, |acc, &count| {
        if count == 0 {
            acc
        } else {
            let p = count as f64 / len_f;
            acc - p * p.log2()
        }
    })
}

/// Computes Shannon entropy (bits per byte) of a string slice without heap allocation.
pub fn shannon_entropy(input: &str) -> f64 {
    shannon_entropy_filtered(input, false)
}

fn unescaped_dot_positions(domain: &str) -> Vec<usize> {
    let bytes = domain.as_bytes();
    let mut positions = Vec::new();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'.' {
            let mut backslashes = 0usize;
            let mut j = i;
            while j > 0 && bytes[j - 1] == b'\\' {
                backslashes += 1;
                j -= 1;
            }
            if backslashes.is_multiple_of(2) {
                positions.push(i);
            }
        }
    }
    positions
}

/// Splits a domain into `(subdomain, base_domain)`, handling escaped `\.` in labels
/// and common multi-part public suffixes.
fn split_domain(domain: &str) -> (&str, &str) {
    let trimmed = domain.trim_end_matches('.');
    let dots = unescaped_dot_positions(trimmed);
    if dots.len() < 2 {
        return (trimmed, trimmed);
    }
    let two_label_dot = dots[dots.len() - 2];
    let candidate_suffix = &trimmed[two_label_dot + 1..];
    let is_multi_part = MULTI_PART_SUFFIXES
        .iter()
        .any(|s| candidate_suffix.eq_ignore_ascii_case(s));
    if is_multi_part && dots.len() >= 3 {
        let three_label_dot = dots[dots.len() - 3];
        (&trimmed[..three_label_dot], &trimmed[three_label_dot + 1..])
    } else {
        (&trimmed[..two_label_dot], candidate_suffix)
    }
}

/// Detects likely DNS tunneling via long, high-entropy subdomains.
/// Tracks unique lowercased subdomains within a sliding window and enforces per-domain cooldown
/// even when `min_unique_subdomains == 1`.
pub struct DnsTunnelingDetector {
    min_query_len: usize,
    entropy_threshold: f64,
    min_unique_subdomains: usize,
    max_subdomains_per_entry: usize,
    window_us: u64,
    max_entries: usize,
    inspect_count: u64,
    state: HashMap<DomainKey, TunnelState>,
    expiry_index: BTreeSet<(u64, DomainKey)>,
}

impl DnsTunnelingDetector {
    pub fn new(min_query_len: usize, entropy_threshold: f64) -> Self {
        Self {
            min_query_len,
            entropy_threshold,
            min_unique_subdomains: 1,
            max_subdomains_per_entry: DEFAULT_MAX_SUBDOMAINS_PER_ENTRY,
            window_us: DEFAULT_WINDOW_SECS.saturating_mul(1_000_000),
            max_entries: DEFAULT_MAX_ENTRIES,
            inspect_count: 0,
            state: HashMap::new(),
            expiry_index: BTreeSet::new(),
        }
    }

    pub fn with_burst_window(mut self, min_unique_subdomains: usize, window_secs: u64) -> Self {
        self.min_unique_subdomains = min_unique_subdomains.max(1);
        self.max_subdomains_per_entry =
            DEFAULT_MAX_SUBDOMAINS_PER_ENTRY.max(self.min_unique_subdomains);
        self.window_us = window_secs.saturating_mul(1_000_000);
        self
    }

    fn evict_expired(&mut self, now_us: u64) {
        let window = self.window_us;
        while let Some(&(ts, _)) = self.expiry_index.first() {
            if now_us.saturating_sub(ts) > window {
                let (_, key) = self.expiry_index.pop_first().expect("checked first");
                self.state.remove(&key);
            } else {
                break;
            }
        }
    }
}

impl Detector for DnsTunnelingDetector {
    fn name(&self) -> &'static str {
        "dns_tunneling"
    }

    fn inspect(&mut self, pkt: &ParsedPacket, _flow: &FlowRecord) -> Option<Alert> {
        let now = pkt.timestamp_us;
        self.inspect_count = self.inspect_count.wrapping_add(1);
        if self.inspect_count.is_multiple_of(EVICT_INTERVAL_INSPECTS) {
            self.evict_expired(now);
        }

        let query = pkt.dns_query.as_deref()?;
        if query.len() < self.min_query_len || is_benign_dns_query(query) {
            return None;
        }

        let (raw_subdomain, raw_base_domain) = split_domain(query);
        let subdomain = raw_subdomain.to_ascii_lowercase();
        let base_domain = raw_base_domain.to_ascii_lowercase();
        // Strip dots before computing Shannon entropy so label separators do not inflate it.
        let entropy = shannon_entropy_filtered(&subdomain, true);
        if self.entropy_threshold.is_nan() || entropy < self.entropy_threshold {
            return None;
        }

        let domain_arc: Arc<str> = Arc::from(base_domain.as_str());
        let key: DomainKey = (pkt.src_ip, domain_arc);
        if !self.state.contains_key(&key) {
            if self.state.len() >= self.max_entries {
                self.evict_expired(now);
                if self.state.len() >= self.max_entries {
                    if let Some((_, oldest_key)) = self.expiry_index.pop_first() {
                        self.state.remove(&oldest_key);
                    }
                }
            }
            self.expiry_index.insert((now, key.clone()));
            self.state.insert(
                key.clone(),
                TunnelState {
                    subdomains: HashMap::new(),
                    query_count: 0,
                    last_seen_us: now,
                    last_alert_us: None,
                },
            );
        }

        let window = self.window_us;
        let max_subs = self.max_subdomains_per_entry;
        let entry = self.state.get_mut(&key).expect("entry just inserted");
        let old_ts = entry.last_seen_us;
        let new_ts = old_ts.max(now);
        if new_ts != old_ts {
            entry.last_seen_us = new_ts;
            self.expiry_index.remove(&(old_ts, key.clone()));
            self.expiry_index.insert((new_ts, key));
        }

        let mut expired_queries = 0u64;
        entry.subdomains.retain(|_, &mut (ts, cnt)| {
            if now.saturating_sub(ts) <= window {
                true
            } else {
                expired_queries = expired_queries.saturating_add(cnt);
                false
            }
        });
        if entry.subdomains.is_empty() {
            entry.query_count = 0;
        } else {
            entry.query_count = entry
                .query_count
                .saturating_sub(expired_queries)
                .max(entry.subdomains.len() as u64);
        }
        entry.query_count = entry.query_count.saturating_add(1);

        if let Some((ts, cnt)) = entry.subdomains.get_mut(&subdomain) {
            *ts = (*ts).max(now);
            *cnt = cnt.saturating_add(1);
        } else if entry.subdomains.len() < max_subs {
            entry.subdomains.insert(subdomain.clone(), (now, 1));
        }

        let unique_count = entry.subdomains.len();
        if unique_count < self.min_unique_subdomains {
            return None;
        }

        if let Some(last) = entry.last_alert_us {
            if now.saturating_sub(last) <= window {
                return None;
            }
        }

        entry.last_alert_us = Some(now);
        let query_count = entry.query_count;
        let (title, description) = if self.min_unique_subdomains == 1 {
            (
                "High-entropy DNS query (possible tunneling)",
                format!(
                    "Query '{query}' under '{base_domain}' (len={}, subdomain entropy={entropy:.2})",
                    query.len()
                ),
            )
        } else {
            (
                "Repeated high-entropy DNS queries (possible tunneling)",
                format!(
                    "{} sent {} high-entropy queries ({} unique subdomains) to '{}' within {}s",
                    pkt.src_ip,
                    query_count,
                    unique_count,
                    base_domain,
                    window / 1_000_000
                ),
            )
        };
        Some(
            Alert::from_packet_time(
                now,
                Severity::High,
                self.name(),
                title,
                description,
                pkt.src_ip,
                pkt.dst_ip,
                pkt.dst_port,
                json!({
                    "query": query,
                    "base_domain": base_domain,
                    "query_len": query.len(),
                    "subdomain": subdomain,
                    "unique_subdomains": unique_count,
                    "query_count": query_count,
                    "entropy": (entropy * 100.0).round() / 100.0,
                    "window_secs": window / 1_000_000,
                }),
            )
            .with_src_port(pkt.src_port),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::FlowTracker;
    use crate::parser::Protocol;

    #[test]
    fn entropy_distinguishes_normal_vs_random_subdomain() {
        let normal = shannon_entropy("www");
        let random = shannon_entropy("a9f3k2m8x7q1p4z6w0v5b2n8c4r7t1y3u6i9o2l5");
        assert!(normal < 2.0);
        assert!(random > 4.0);
    }

    #[test]
    fn triggers_on_high_entropy_long_dns_query() {
        let mut detector = DnsTunnelingDetector::new(45, 3.6);
        let mut tracker = FlowTracker::new(60, 100);

        let benign = ParsedPacket {
            timestamp_us: 1_000_000,
            src_ip: IpAddr::from([192, 168, 1, 77]),
            dst_ip: IpAddr::from([8, 8, 8, 8]),
            src_port: 55000,
            dst_port: 53,
            protocol: Protocol::Udp,
            payload_len: 40,
            total_len: 82,
            dns_query: Some("www.example.com".to_string()),
            ..Default::default()
        };
        let flow = tracker.update(&benign);
        assert!(detector.inspect(&benign, flow).is_none());

        let suspect = ParsedPacket {
            timestamp_us: 2_000_000,
            src_ip: IpAddr::from([192, 168, 1, 77]),
            dst_ip: IpAddr::from([8, 8, 8, 8]),
            src_port: 55001,
            dst_port: 53,
            protocol: Protocol::Udp,
            payload_len: 80,
            total_len: 122,
            dns_query: Some(
                "a9f3k2m8x7q1p4z6w0v5b2n8c4r7t1y3u6i9o2l5.exfil.example.com".to_string(),
            ),
            ..Default::default()
        };
        let flow = tracker.update(&suspect);
        let alert = detector.inspect(&suspect, flow).expect("expected alert");
        assert_eq!(alert.detector, "dns_tunneling");
    }

    #[test]
    fn burst_window_ignores_single_query_and_alerts_on_multiple_unique_subdomains() {
        let mut detector = DnsTunnelingDetector::new(45, 3.6).with_burst_window(3, 60);
        let mut tracker = FlowTracker::new(60, 100);
        let samples = [
            "a9f3k2m8x7q1p4z6w0v5b2n8c4r7t1y3.exfil.example.com",
            "b8e4j1n9y6r2q5a7x1w4c3m9d5s8u2z6.exfil.example.com",
            "c7d5h0l2z5t3p6b8y2v3e4k0f6q9w1x4.exfil.example.com",
            "d6c9g1k3a4s5o7c9z3u2f5j1g7p0v2y8.exfil.example.com",
        ];

        let mut alerts = Vec::new();
        for (idx, q) in samples.iter().enumerate() {
            let pkt = ParsedPacket {
                timestamp_us: 1_000_000 + idx as u64 * 1_000_000,
                src_ip: IpAddr::from([192, 168, 1, 77]),
                dst_ip: IpAddr::from([8, 8, 8, 8]),
                src_port: 55000 + idx as u16,
                dst_port: 53,
                protocol: Protocol::Udp,
                payload_len: 80,
                total_len: 122,
                dns_query: Some((*q).to_string()),
                ..Default::default()
            };
            let flow = tracker.update(&pkt);
            if let Some(a) = detector.inspect(&pkt, flow) {
                alerts.push(a);
            }
        }

        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].metadata["base_domain"], "example.com");
        assert_eq!(alerts[0].metadata["unique_subdomains"], 3);
    }

    #[test]
    fn split_domain_handles_multi_part_suffixes_and_escaped_dots() {
        assert_eq!(
            split_domain("abc.exfil.example.com.tr"),
            ("abc.exfil", "example.com.tr")
        );
        assert_eq!(split_domain("a.b.co.uk"), ("a", "b.co.uk"));
        assert_eq!(
            split_domain("x.y.cloudfront.net"),
            ("x", "y.cloudfront.net")
        );
        assert_eq!(
            split_domain("sub\\.withdot.example.com"),
            ("sub\\.withdot", "example.com")
        );
    }

    #[test]
    fn single_query_mode_dedups_within_window_and_lowercases() {
        let mut detector = DnsTunnelingDetector::new(45, 3.6);
        let mut tracker = FlowTracker::new(60, 100);
        let q1 = "A9F3K2M8X7Q1P4Z6W0V5B2N8C4R7T1Y3U6I9O2L5.exfil.example.com";
        let q2 = "a9f3k2m8x7q1p4z6w0v5b2n8c4r7t1y3u6i9o2l5.exfil.example.com";

        let p1 = ParsedPacket {
            timestamp_us: 1_000_000,
            src_ip: IpAddr::from([192, 168, 1, 77]),
            dst_ip: IpAddr::from([8, 8, 8, 8]),
            src_port: 55000,
            dst_port: 53,
            protocol: Protocol::Udp,
            payload_len: 80,
            total_len: 122,
            dns_query: Some(q1.to_string()),
            ..Default::default()
        };
        let p2 = ParsedPacket {
            timestamp_us: 2_000_000,
            dns_query: Some(q2.to_string()),
            ..p1.clone()
        };
        let f1 = tracker.update(&p1);
        let alert = detector.inspect(&p1, f1).expect("first query alerts");
        assert_eq!(
            alert.metadata["subdomain"],
            "a9f3k2m8x7q1p4z6w0v5b2n8c4r7t1y3u6i9o2l5.exfil"
        );
        let f2 = tracker.update(&p2);
        assert!(detector.inspect(&p2, f2).is_none());
    }

    #[test]
    fn allowlist_ignores_benign_high_entropy_dns_records() {
        let mut detector = DnsTunnelingDetector::new(20, 3.0);
        let mut tracker = FlowTracker::new(60, 100);
        let benign_queries = [
            "s1a9f3k2m8._domainkey.example.com",
            "_dmarc.a9f3k2m8x7q1p4z6w0v5.example.com",
            "_acme-challenge.a9f3k2m8x7q1p4z6w0v5.example.com",
            "10.20.30.40.50.60.in-addr.arpa",
            "b.a.9.8.7.6.5.4.3.2.1.0.f.e.d.c.ip6.arpa",
            "d111111abcdef8x9z2k4m6p8q0.cloudfront.net",
            "a1234567890bcdefghijklmn.akamaiedge.net",
            "dualstack.a9f3k2m8x7q1p4z6w0.fastly.net",
        ];

        for (idx, q) in benign_queries.iter().enumerate() {
            let pkt = ParsedPacket {
                timestamp_us: 1_000_000 + idx as u64 * 1_000_000,
                src_ip: IpAddr::from([192, 168, 1, 77]),
                dst_ip: IpAddr::from([8, 8, 8, 8]),
                src_port: 55000 + idx as u16,
                dst_port: 53,
                protocol: Protocol::Udp,
                payload_len: 80,
                total_len: 100,
                dns_query: Some((*q).to_string()),
                ..Default::default()
            };
            let flow = tracker.update(&pkt);
            assert!(
                detector.inspect(&pkt, flow).is_none(),
                "expected allowlisted query to be ignored: {q}"
            );
        }
    }

    #[test]
    fn strips_dots_before_entropy_calculation() {
        let with_dots = shannon_entropy("a.b.c.d.a.b.c.d.a.b.c.d");
        let without_dots = shannon_entropy_filtered("a.b.c.d.a.b.c.d.a.b.c.d", true);
        let pure = shannon_entropy("abcdabcdabcd");
        assert!((without_dots - pure).abs() < 1e-12);
        assert!(without_dots < with_dots);
    }
}
