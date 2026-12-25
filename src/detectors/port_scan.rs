use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use serde_json::json;

use crate::alert::{Alert, Severity};
use crate::flow::FlowRecord;
use crate::parser::{ParsedPacket, Protocol};

use super::Detector;

const DEFAULT_MAX_ENTRIES: usize = 10_000;
const DEFAULT_MAX_PORTS_PER_PAIR: usize = 2_048;
const DEFAULT_MAX_HOSTS_PER_KEY: usize = 2_048;
const EVICT_INTERVAL_INSPECTS: u64 = 1_024;

type PairKey = (IpAddr, IpAddr);
type HorizKey = (IpAddr, u16);

/// Bounded sliding-window set supporting O(log N) expiry and oldest-item eviction.
struct WindowedSet<K> {
    items: HashMap<K, u64>,
    expiry: BTreeSet<(u64, K)>,
    max_items: usize,
}

impl<K: Eq + std::hash::Hash + Ord + Copy> WindowedSet<K> {
    fn new(max_items: usize) -> Self {
        Self {
            items: HashMap::new(),
            expiry: BTreeSet::new(),
            max_items: max_items.max(1),
        }
    }

    fn len(&self) -> usize {
        self.items.len()
    }

    fn evict_expired(&mut self, now_us: u64, window_us: u64) {
        while let Some(&(ts, _)) = self.expiry.first() {
            if now_us.saturating_sub(ts) > window_us {
                let (_, item) = self.expiry.pop_first().expect("checked first");
                self.items.remove(&item);
            } else {
                break;
            }
        }
    }

    fn insert(&mut self, item: K, ts_us: u64) {
        if let Some(prev_ts) = self.items.get_mut(&item) {
            if ts_us > *prev_ts {
                let old_ts = *prev_ts;
                *prev_ts = ts_us;
                self.expiry.remove(&(old_ts, item));
                self.expiry.insert((ts_us, item));
            }
            return;
        }
        if self.items.len() >= self.max_items {
            if let Some((_, oldest)) = self.expiry.pop_first() {
                self.items.remove(&oldest);
            }
        }
        self.items.insert(item, ts_us);
        self.expiry.insert((ts_us, item));
    }
}

struct ScanState<T> {
    targets: WindowedSet<T>,
    last_seen_us: u64,
    last_alert_us: Option<u64>,
}

fn evict_expired_map<K: Eq + std::hash::Hash + Ord + Copy, T>(
    state: &mut HashMap<K, ScanState<T>>,
    expiry_index: &mut BTreeSet<(u64, K)>,
    now_us: u64,
    window_us: u64,
) {
    while let Some(&(ts, _)) = expiry_index.first() {
        if now_us.saturating_sub(ts) > window_us {
            let (_, key) = expiry_index.pop_first().expect("checked first");
            state.remove(&key);
        } else {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn update_scan_state<K, T>(
    state: &mut HashMap<K, ScanState<T>>,
    expiry_index: &mut BTreeSet<(u64, K)>,
    key: K,
    target: T,
    now_us: u64,
    window_us: u64,
    max_entries: usize,
    max_targets: usize,
) -> (usize, bool)
where
    K: Eq + std::hash::Hash + Ord + Copy,
    T: Eq + std::hash::Hash + Ord + Copy,
{
    if !state.contains_key(&key) {
        if state.len() >= max_entries {
            evict_expired_map(state, expiry_index, now_us, window_us);
            if state.len() >= max_entries {
                if let Some((_, oldest_key)) = expiry_index.pop_first() {
                    state.remove(&oldest_key);
                }
            }
        }
        expiry_index.insert((now_us, key));
        state.insert(
            key,
            ScanState {
                targets: WindowedSet::new(max_targets),
                last_seen_us: now_us,
                last_alert_us: None,
            },
        );
    }

    let entry = state.get_mut(&key).expect("scan state inserted");
    let old_ts = entry.last_seen_us;
    let new_ts = old_ts.max(now_us);
    if new_ts != old_ts {
        entry.last_seen_us = new_ts;
        expiry_index.remove(&(old_ts, key));
        expiry_index.insert((new_ts, key));
    }

    entry.targets.evict_expired(now_us, window_us);
    entry.targets.insert(target, now_us);

    let count = entry.targets.len();
    let in_cooldown = entry
        .last_alert_us
        .map(|last| now_us.saturating_sub(last) <= window_us)
        .unwrap_or(false);
    (count, in_cooldown)
}

/// Detects both vertical port scanning (one source probing many distinct destination ports on a target)
/// and horizontal port scanning (one source probing the same destination port across many distinct hosts).
/// Enforces bounded memory via O(log N) sliding-window expiry and hard entry/target caps.
pub struct PortScanDetector {
    unique_ports_threshold: usize,
    window_us: u64,
    window_secs: u64,
    max_entries: usize,
    max_ports_per_pair: usize,
    max_hosts_per_key: usize,
    inspect_count: u64,
    state: HashMap<PairKey, ScanState<u16>>,
    expiry_index: BTreeSet<(u64, PairKey)>,
    horizontal_state: HashMap<HorizKey, ScanState<IpAddr>>,
    horizontal_expiry_index: BTreeSet<(u64, HorizKey)>,
}

impl PortScanDetector {
    pub fn new(unique_ports_threshold: usize, window_secs: u64) -> Self {
        let threshold = unique_ports_threshold.max(1);
        Self {
            unique_ports_threshold: threshold,
            window_us: window_secs.saturating_mul(1_000_000),
            window_secs,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_ports_per_pair: DEFAULT_MAX_PORTS_PER_PAIR.max(threshold),
            max_hosts_per_key: DEFAULT_MAX_HOSTS_PER_KEY.max(threshold),
            inspect_count: 0,
            state: HashMap::new(),
            expiry_index: BTreeSet::new(),
            horizontal_state: HashMap::new(),
            horizontal_expiry_index: BTreeSet::new(),
        }
    }

    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries.max(1);
        self
    }

    pub fn tracked_pairs(&self) -> usize {
        self.state.len()
    }

    pub fn tracked_ports_for(&self, src_ip: IpAddr, dst_ip: IpAddr) -> usize {
        self.state
            .get(&(src_ip, dst_ip))
            .map(|s| s.targets.len())
            .unwrap_or(0)
    }

    pub fn tracked_horizontal_keys(&self) -> usize {
        self.horizontal_state.len()
    }

    pub fn tracked_hosts_for(&self, src_ip: IpAddr, dst_port: u16) -> usize {
        self.horizontal_state
            .get(&(src_ip, dst_port))
            .map(|s| s.targets.len())
            .unwrap_or(0)
    }

    fn severity_for_count(&self, count: usize) -> Severity {
        if count >= self.unique_ports_threshold.saturating_mul(2) {
            Severity::High
        } else {
            Severity::Medium
        }
    }

    fn evict_expired(&mut self, now_us: u64) {
        evict_expired_map(
            &mut self.state,
            &mut self.expiry_index,
            now_us,
            self.window_us,
        );
        evict_expired_map(
            &mut self.horizontal_state,
            &mut self.horizontal_expiry_index,
            now_us,
            self.window_us,
        );
    }

    fn is_common_udp_server_port(port: u16) -> bool {
        // Excludes well-known (< 1024, incl. 53/123/443) plus STUN (3478) and mDNS (5353).
        port < 1024 || matches!(port, 3478 | 5353)
    }

    fn is_probe_packet(pkt: &ParsedPacket) -> bool {
        match pkt.protocol {
            Protocol::Tcp => pkt
                .tcp_flags
                .map(|f| {
                    let syn_scan = f.syn && !f.ack;
                    let fin_or_xmas_scan = f.fin && !f.ack;
                    let null_scan = !f.syn && !f.ack && !f.fin && !f.rst && !f.psh;
                    syn_scan || fin_or_xmas_scan || null_scan
                })
                .unwrap_or(false),
            Protocol::Udp => {
                !(Self::is_common_udp_server_port(pkt.src_port) && pkt.dst_port >= 1024)
            }
            _ => false,
        }
    }
}

impl Detector for PortScanDetector {
    fn name(&self) -> &'static str {
        "port_scan"
    }

    fn inspect(&mut self, pkt: &ParsedPacket, _flow: &FlowRecord) -> Option<Alert> {
        if !Self::is_probe_packet(pkt) {
            return None;
        }

        let window = self.window_us;
        let now = pkt.timestamp_us;

        self.inspect_count = self.inspect_count.wrapping_add(1);
        if self.inspect_count.is_multiple_of(EVICT_INTERVAL_INSPECTS) {
            self.evict_expired(now);
        }

        let v_key = (pkt.src_ip, pkt.dst_ip);
        let (unique_ports, v_cooldown) = update_scan_state(
            &mut self.state,
            &mut self.expiry_index,
            v_key,
            pkt.dst_port,
            now,
            window,
            self.max_entries,
            self.max_ports_per_pair,
        );

        let h_key = (pkt.src_ip, pkt.dst_port);
        let (unique_hosts, h_cooldown) = update_scan_state(
            &mut self.horizontal_state,
            &mut self.horizontal_expiry_index,
            h_key,
            pkt.dst_ip,
            now,
            window,
            self.max_entries,
            self.max_hosts_per_key,
        );

        if unique_ports >= self.unique_ports_threshold && !v_cooldown {
            if let Some(entry) = self.state.get_mut(&v_key) {
                entry.last_alert_us = Some(now);
            }
            let severity = self.severity_for_count(unique_ports);
            return Some(
                Alert::from_packet_time(
                    now,
                    severity,
                    self.name(),
                    "Vertical port scan detected",
                    format!(
                        "{} probed {} unique ports on {} within {}s",
                        pkt.src_ip, unique_ports, pkt.dst_ip, self.window_secs
                    ),
                    pkt.src_ip,
                    pkt.dst_ip,
                    pkt.dst_port,
                    json!({
                        "scan_type": "vertical",
                        "unique_ports": unique_ports,
                        "protocol": pkt.protocol,
                        "window_secs": self.window_secs,
                    }),
                )
                .with_src_port(pkt.src_port),
            );
        }

        if unique_hosts >= self.unique_ports_threshold && !h_cooldown {
            if let Some(entry) = self.horizontal_state.get_mut(&h_key) {
                entry.last_alert_us = Some(now);
            }
            let severity = self.severity_for_count(unique_hosts);
            return Some(
                Alert::from_packet_time(
                    now,
                    severity,
                    self.name(),
                    "Horizontal port scan detected",
                    format!(
                        "{} probed port {} on {} unique hosts within {}s",
                        pkt.src_ip, pkt.dst_port, unique_hosts, self.window_secs
                    ),
                    pkt.src_ip,
                    pkt.dst_ip,
                    pkt.dst_port,
                    json!({
                        "scan_type": "horizontal",
                        "unique_hosts": unique_hosts,
                        "protocol": pkt.protocol,
                        "window_secs": self.window_secs,
                    }),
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
    use crate::parser::TcpFlags;

    #[test]
    fn triggers_once_per_window_on_port_scan() {
        let mut detector = PortScanDetector::new(5, 30);
        let mut tracker = FlowTracker::new(60, 100);
        let mut alerts = Vec::new();

        for port in 1000..1010u16 {
            let pkt = ParsedPacket {
                timestamp_us: 1_000_000 + (port as u64 - 1000) * 100_000,
                src_ip: IpAddr::from([192, 168, 1, 50]),
                dst_ip: IpAddr::from([10, 0, 0, 10]),
                src_port: 40000 + port,
                dst_port: port,
                protocol: Protocol::Tcp,
                payload_len: 0,
                total_len: 54,
                tcp_flags: Some(TcpFlags {
                    syn: true,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let flow = tracker.update(&pkt);
            if let Some(alert) = detector.inspect(&pkt, flow) {
                alerts.push(alert);
            }
        }

        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].detector, "port_scan");
        assert_eq!(alerts[0].severity, Severity::Medium);
        assert_eq!(alerts[0].src_port, Some(41004));
        assert_eq!(alerts[0].metadata["scan_type"], "vertical");
    }

    #[test]
    fn detects_horizontal_scan_and_scales_severity() {
        let mut detector = PortScanDetector::new(3, 30);
        let mut tracker = FlowTracker::new(60, 100);
        let mut alerts = Vec::new();

        // First burst: 3 unique hosts on port 445 -> Medium.
        for host in 1..=5u8 {
            let pkt = ParsedPacket {
                timestamp_us: 1_000_000 + host as u64 * 100_000,
                src_ip: IpAddr::from([192, 168, 1, 60]),
                dst_ip: IpAddr::from([10, 0, 0, host]),
                src_port: 50000 + host as u16,
                dst_port: 445,
                protocol: Protocol::Tcp,
                payload_len: 0,
                total_len: 20,
                tcp_flags: Some(TcpFlags {
                    syn: true,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let flow = tracker.update(&pkt);
            if let Some(alert) = detector.inspect(&pkt, flow) {
                alerts.push(alert);
            }
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, Severity::Medium);
        assert_eq!(alerts[0].metadata["scan_type"], "horizontal");
        assert_eq!(alerts[0].metadata["unique_hosts"], 3);
        assert_eq!(alerts[0].src_port, Some(50003));

        // Second burst after cooldown: 6 unique hosts (>= 2 * 3) in same timestamp -> High.
        let mut high_alerts = Vec::new();
        // Reset detector with shorter window? Instead test with threshold=3, send 6 packets at once:
        // Wait until cooldown expires, then add 6 hosts rapidly. Actually WindowedSet tracks all 6
        // after a single expiry gap, so use a fresh detector with threshold=3 and burst all 6 at t=0
        // after pre-seeding 5 hosts at t=0.
        let mut det2 = PortScanDetector::new(3, 1);
        for host in 1..=3u8 {
            let pkt = ParsedPacket {
                timestamp_us: 1_000_000,
                src_ip: IpAddr::from([192, 168, 1, 61]),
                dst_ip: IpAddr::from([10, 0, 1, host]),
                src_port: 51000,
                dst_port: 22,
                protocol: Protocol::Tcp,
                payload_len: 0,
                total_len: 20,
                tcp_flags: Some(TcpFlags {
                    syn: true,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let flow = tracker.update(&pkt);
            let _ = det2.inspect(&pkt, flow);
        }
        // Advance 2s (past 1s cooldown? hosts expired too). Instead test vertical severity scaling
        // on a port scan that hits 6 hosts within window where cooldown is only per-window:
        // Send 3 hosts at t=1.0s (alerts Medium), then 3 more at t=1.5s (still in cooldown),
        // then 1 more at t=2.1s (1.1s > 1s cooldown, while t=1.5s hosts are still alive).
        let mut det3 = PortScanDetector::new(2, 1);
        for (idx, host) in [1u8, 2].iter().enumerate() {
            let pkt = ParsedPacket {
                timestamp_us: 1_000_000 + idx as u64 * 100_000,
                src_ip: IpAddr::from([192, 168, 1, 62]),
                dst_ip: IpAddr::from([10, 0, 2, *host]),
                src_port: 52000,
                dst_port: 3389,
                protocol: Protocol::Tcp,
                payload_len: 0,
                total_len: 20,
                tcp_flags: Some(TcpFlags {
                    syn: true,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let flow = tracker.update(&pkt);
            assert_eq!(
                det3.inspect(&pkt, flow).map(|a| a.severity),
                if idx == 1 {
                    Some(Severity::Medium)
                } else {
                    None
                }
            );
        }
        // Add hosts 3, 4, 5 at t=1.5s..1.7s (still in cooldown from t=1.1s).
        for (idx, host) in [3u8, 4, 5].iter().enumerate() {
            let pkt = ParsedPacket {
                timestamp_us: 1_500_000 + idx as u64 * 100_000,
                src_ip: IpAddr::from([192, 168, 1, 62]),
                dst_ip: IpAddr::from([10, 0, 2, *host]),
                src_port: 52000,
                dst_port: 3389,
                protocol: Protocol::Tcp,
                payload_len: 0,
                total_len: 20,
                tcp_flags: Some(TcpFlags {
                    syn: true,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let flow = tracker.update(&pkt);
            assert!(det3.inspect(&pkt, flow).is_none());
        }
        // Host 6 at t=2.2s (> 1s cooldown after 1.1s; hosts 3,4,5,6 are all inside [1.2s, 2.2s] -> 4 >= 2*2 -> High!).
        let pkt = ParsedPacket {
            timestamp_us: 2_200_000,
            src_ip: IpAddr::from([192, 168, 1, 62]),
            dst_ip: IpAddr::from([10, 0, 2, 6]),
            src_port: 52000,
            dst_port: 3389,
            protocol: Protocol::Tcp,
            payload_len: 0,
            total_len: 20,
            tcp_flags: Some(TcpFlags {
                syn: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let flow = tracker.update(&pkt);
        if let Some(a) = det3.inspect(&pkt, flow) {
            high_alerts.push(a);
        }
        assert_eq!(high_alerts.len(), 1);
        assert_eq!(high_alerts[0].severity, Severity::High);
        assert_eq!(high_alerts[0].metadata["unique_hosts"], 4);
    }

    #[test]
    fn ignores_udp_responses_from_common_server_ports() {
        let mut detector = PortScanDetector::new(3, 30);
        let mut tracker = FlowTracker::new(60, 100);

        for (idx, sport) in [53u16, 123, 443, 3478, 5353].iter().enumerate() {
            let pkt = ParsedPacket {
                timestamp_us: 1_000_000 + idx as u64 * 100_000,
                src_ip: IpAddr::from([8, 8, 8, 8]),
                dst_ip: IpAddr::from([192, 168, 1, 50]),
                src_port: *sport,
                dst_port: 50_000 + idx as u16,
                protocol: Protocol::Udp,
                payload_len: 64,
                total_len: 106,
                ..Default::default()
            };
            let flow = tracker.update(&pkt);
            assert!(detector.inspect(&pkt, flow).is_none());
        }
    }
}
