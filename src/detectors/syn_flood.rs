use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;

use serde_json::json;

use crate::alert::{Alert, Severity};
use crate::flow::FlowRecord;
use crate::parser::{ParsedPacket, Protocol};

use super::Detector;

const DEFAULT_MAX_TARGETS: usize = 10_000;
const EVICT_INTERVAL_INSPECTS: u64 = 1_024;
const RATE_BUCKETS: usize = 8;

struct FloodState {
    syn_timestamps_us: VecDeque<u64>,
    // Fixed-size bucket ring to track true SYN rate even when the timestamp deque is capped.
    bucket_counts: [u64; RATE_BUCKETS],
    bucket_index: usize,
    bucket_start_us: u64,
    last_seen_us: u64,
    last_alert_us: Option<u64>,
}

impl FloodState {
    fn new(now_us: u64) -> Self {
        Self {
            syn_timestamps_us: VecDeque::new(),
            bucket_counts: [0; RATE_BUCKETS],
            bucket_index: 0,
            bucket_start_us: now_us,
            last_seen_us: now_us,
            last_alert_us: None,
        }
    }

    fn advance_buckets(&mut self, now_us: u64, window_us: u64) {
        let bucket_width = (window_us / RATE_BUCKETS as u64).max(1);
        if now_us <= self.bucket_start_us {
            return;
        }
        let elapsed = now_us - self.bucket_start_us;
        let steps = elapsed / bucket_width;
        if steps >= RATE_BUCKETS as u64 {
            self.bucket_counts = [0; RATE_BUCKETS];
            self.bucket_start_us = now_us;
        } else if steps > 0 {
            for _ in 0..steps {
                self.bucket_index = (self.bucket_index + 1) % RATE_BUCKETS;
                self.bucket_counts[self.bucket_index] = 0;
            }
            self.bucket_start_us += steps * bucket_width;
        }
    }

    fn total_bucket_syns(&self) -> u64 {
        self.bucket_counts.iter().sum()
    }

    fn discount_one_syn(&mut self) {
        self.syn_timestamps_us.pop_front();
        // Decrement the oldest non-zero bucket to mirror popping the oldest pending SYN.
        for offset in 1..=RATE_BUCKETS {
            let idx = (self.bucket_index + offset) % RATE_BUCKETS;
            if self.bucket_counts[idx] > 0 {
                self.bucket_counts[idx] -= 1;
                break;
            }
        }
    }
}

/// Detects high-rate TCP SYN-without-ACK floods targeting a destination IP.
/// Enforces bounded memory via periodic sliding-window eviction, a target map cap
/// that preserves active high-count targets, and a per-target timestamp queue cap
/// with a fixed bucket ring for accurate high-rate tracking.
pub struct SynFloodDetector {
    syn_threshold: usize,
    window_us: u64,
    window_secs: u64,
    max_targets: usize,
    inspect_count: u64,
    state: HashMap<IpAddr, FloodState>,
    expiry_index: BTreeSet<(u64, IpAddr)>,
    // Ordered by (syn_count, last_seen_us, ip) so capacity eviction drops low-count/idle targets first.
    evict_index: BTreeSet<(usize, u64, IpAddr)>,
}

impl SynFloodDetector {
    pub fn new(syn_threshold: usize, window_secs: u64) -> Self {
        Self {
            syn_threshold: syn_threshold.max(1),
            window_us: window_secs.saturating_mul(1_000_000),
            window_secs,
            max_targets: DEFAULT_MAX_TARGETS,
            inspect_count: 0,
            state: HashMap::new(),
            expiry_index: BTreeSet::new(),
            evict_index: BTreeSet::new(),
        }
    }

    pub fn with_max_entries(mut self, max_targets: usize) -> Self {
        self.max_targets = max_targets.max(1);
        self
    }

    pub fn tracked_targets(&self) -> usize {
        self.state.len()
    }

    pub fn tracked_syns_for(&self, dst_ip: IpAddr) -> usize {
        self.state
            .get(&dst_ip)
            .map(|s| s.syn_timestamps_us.len())
            .unwrap_or(0)
    }

    fn remove_target(&mut self, ip: IpAddr) {
        if let Some(entry) = self.state.remove(&ip) {
            self.expiry_index.remove(&(entry.last_seen_us, ip));
            self.evict_index
                .remove(&(entry.syn_timestamps_us.len(), entry.last_seen_us, ip));
        }
    }

    fn evict_expired(&mut self, now_us: u64) {
        let window = self.window_us;
        while let Some(&(ts, _)) = self.expiry_index.first() {
            if now_us.saturating_sub(ts) > window {
                let (_, ip) = self.expiry_index.pop_first().expect("checked first");
                if let Some(entry) = self.state.remove(&ip) {
                    self.evict_index.remove(&(
                        entry.syn_timestamps_us.len(),
                        entry.last_seen_us,
                        ip,
                    ));
                }
            } else {
                break;
            }
        }
    }
}

impl Detector for SynFloodDetector {
    fn name(&self) -> &'static str {
        "syn_flood"
    }

    fn inspect(&mut self, pkt: &ParsedPacket, flow: &FlowRecord) -> Option<Alert> {
        if pkt.protocol != Protocol::Tcp {
            return None;
        }
        let flags = pkt.tcp_flags?;

        // Discount completed 3-way handshakes (final client -> server ACK after SYN + SYN-ACK).
        if flags.ack && !flags.syn && !flags.fin && !flags.rst {
            let from_initiator =
                pkt.src_ip == flow.initiator_ip && pkt.src_port == flow.initiator_port;
            if from_initiator && flow.syn_count >= 2 && flow.ack_count == 2 {
                if let Some(entry) = self.state.get_mut(&pkt.dst_ip) {
                    let old_len = entry.syn_timestamps_us.len();
                    if old_len > 0 {
                        let old_ts = entry.last_seen_us;
                        self.evict_index.remove(&(old_len, old_ts, pkt.dst_ip));
                        entry.discount_one_syn();
                        self.evict_index.insert((
                            entry.syn_timestamps_us.len(),
                            old_ts,
                            pkt.dst_ip,
                        ));
                    }
                }
            }
            return None;
        }

        if !(flags.syn && !flags.ack) {
            return None;
        }

        let now = pkt.timestamp_us;
        let window = self.window_us;

        self.inspect_count = self.inspect_count.wrapping_add(1);
        if self.inspect_count.is_multiple_of(EVICT_INTERVAL_INSPECTS) {
            self.evict_expired(now);
        }

        if !self.state.contains_key(&pkt.dst_ip) {
            if self.state.len() >= self.max_targets {
                self.evict_expired(now);
                if self.state.len() >= self.max_targets {
                    // Evict lowest-count (breaking ties by oldest last_seen_us) to protect active targets.
                    if let Some(&(_, _, victim_ip)) = self.evict_index.first() {
                        self.remove_target(victim_ip);
                    }
                }
            }
            self.expiry_index.insert((now, pkt.dst_ip));
            self.evict_index.insert((0, now, pkt.dst_ip));
            self.state.insert(pkt.dst_ip, FloodState::new(now));
        }

        let entry = self
            .state
            .get_mut(&pkt.dst_ip)
            .expect("flood state inserted");
        let old_ts = entry.last_seen_us;
        let old_len = entry.syn_timestamps_us.len();
        let out_of_order = now < old_ts;
        let new_ts = old_ts.max(now);

        self.evict_index.remove(&(old_len, old_ts, pkt.dst_ip));
        if new_ts != old_ts {
            entry.last_seen_us = new_ts;
            self.expiry_index.remove(&(old_ts, pkt.dst_ip));
            self.expiry_index.insert((new_ts, pkt.dst_ip));
        }

        if out_of_order {
            entry
                .syn_timestamps_us
                .retain(|&ts| new_ts.saturating_sub(ts) <= window);
            if new_ts.saturating_sub(now) <= window {
                if entry.syn_timestamps_us.len() >= self.syn_threshold {
                    entry.syn_timestamps_us.pop_front();
                }
                let insert_pos = entry.syn_timestamps_us.partition_point(|&ts| ts <= now);
                entry.syn_timestamps_us.insert(insert_pos, now);
                entry.bucket_counts[entry.bucket_index] =
                    entry.bucket_counts[entry.bucket_index].saturating_add(1);
            }
        } else {
            entry.advance_buckets(now, window);
            entry.bucket_counts[entry.bucket_index] =
                entry.bucket_counts[entry.bucket_index].saturating_add(1);
            while let Some(&front) = entry.syn_timestamps_us.front() {
                if now.saturating_sub(front) > window {
                    entry.syn_timestamps_us.pop_front();
                } else {
                    break;
                }
            }
            // Cap the timestamp queue so high-rate floods during cooldown use bounded memory.
            if entry.syn_timestamps_us.len() >= self.syn_threshold {
                entry.syn_timestamps_us.pop_front();
            }
            entry.syn_timestamps_us.push_back(now);
        }

        let syn_count = entry.syn_timestamps_us.len();
        self.evict_index.insert((syn_count, new_ts, pkt.dst_ip));
        if syn_count < self.syn_threshold {
            return None;
        }

        if let Some(last) = entry.last_alert_us {
            if now.saturating_sub(last) <= window {
                return None;
            }
        }

        entry.last_alert_us = Some(now);
        let reported_syn_count = (syn_count as u64).max(entry.total_bucket_syns());
        Some(Alert::from_packet_time(
            now,
            Severity::High,
            self.name(),
            "Potential TCP SYN flood",
            format!(
                "{} received {} SYN packets within {}s",
                pkt.dst_ip, reported_syn_count, self.window_secs
            ),
            pkt.src_ip,
            pkt.dst_ip,
            pkt.dst_port,
            json!({
                "syn_count": reported_syn_count,
                "window_secs": self.window_secs,
            }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::FlowTracker;
    use crate::parser::TcpFlags;

    #[test]
    fn triggers_when_syn_rate_exceeds_threshold() {
        let mut detector = SynFloodDetector::new(10, 5);
        let mut tracker = FlowTracker::new(60, 100);
        let mut alerts = Vec::new();

        for i in 0..15u16 {
            let pkt = ParsedPacket {
                timestamp_us: 2_000_000 + i as u64 * 100_000,
                src_ip: IpAddr::from([198, 51, 100, i as u8]),
                dst_ip: IpAddr::from([10, 0, 0, 20]),
                src_port: 30000 + i,
                dst_port: 80,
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
        assert_eq!(alerts[0].detector, "syn_flood");
    }

    #[test]
    fn spoofed_dst_flood_does_not_evict_active_high_count_target() {
        let mut detector = SynFloodDetector::new(10, 30).with_max_entries(5);
        let mut tracker = FlowTracker::new(60, 100);
        let victim = IpAddr::from([10, 0, 0, 99]);

        // Hit victim with 9 SYNs (one short of threshold).
        for i in 0..9u16 {
            let pkt = ParsedPacket {
                timestamp_us: 1_000_000 + i as u64 * 10_000,
                src_ip: IpAddr::from([198, 51, 100, i as u8]),
                dst_ip: victim,
                src_port: 30000 + i,
                dst_port: 80,
                protocol: Protocol::Tcp,
                total_len: 54,
                tcp_flags: Some(TcpFlags {
                    syn: true,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let flow = tracker.update(&pkt);
            assert!(detector.inspect(&pkt, flow).is_none());
        }

        // Spray 20 spoofed dst_ips with 1 SYN each.
        for i in 1..=20u8 {
            let pkt = ParsedPacket {
                timestamp_us: 2_000_000 + i as u64 * 10_000,
                src_ip: IpAddr::from([203, 0, 113, 1]),
                dst_ip: IpAddr::from([10, 1, 0, i]),
                src_port: 40000 + i as u16,
                dst_port: 80,
                protocol: Protocol::Tcp,
                total_len: 54,
                tcp_flags: Some(TcpFlags {
                    syn: true,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let flow = tracker.update(&pkt);
            assert!(detector.inspect(&pkt, flow).is_none());
        }

        // 10th SYN to victim must still trigger because victim wasn't evicted.
        let final_syn = ParsedPacket {
            timestamp_us: 3_000_000,
            src_ip: IpAddr::from([198, 51, 100, 99]),
            dst_ip: victim,
            src_port: 39999,
            dst_port: 80,
            protocol: Protocol::Tcp,
            total_len: 54,
            tcp_flags: Some(TcpFlags {
                syn: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let flow = tracker.update(&final_syn);
        let alert = detector
            .inspect(&final_syn, flow)
            .expect("victim should remain tracked and alert");
        assert_eq!(alert.dst_ip, victim);
    }

    #[test]
    fn discounts_completed_three_way_handshakes() {
        let mut detector = SynFloodDetector::new(5, 10);
        let mut tracker = FlowTracker::new(60, 100);
        let server = IpAddr::from([10, 0, 0, 50]);

        for i in 0..8u16 {
            let client = IpAddr::from([192, 168, 1, 10 + i as u8]);
            let base_ts = 1_000_000 + i as u64 * 100_000;
            let syn = ParsedPacket {
                timestamp_us: base_ts,
                src_ip: client,
                dst_ip: server,
                src_port: 40000 + i,
                dst_port: 443,
                protocol: Protocol::Tcp,
                total_len: 54,
                tcp_flags: Some(TcpFlags {
                    syn: true,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let f = tracker.update(&syn);
            assert!(detector.inspect(&syn, f).is_none());

            let syn_ack = ParsedPacket {
                timestamp_us: base_ts + 10_000,
                src_ip: server,
                dst_ip: client,
                src_port: 443,
                dst_port: 40000 + i,
                protocol: Protocol::Tcp,
                total_len: 54,
                tcp_flags: Some(TcpFlags {
                    syn: true,
                    ack: true,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let f = tracker.update(&syn_ack);
            assert!(detector.inspect(&syn_ack, f).is_none());

            let ack = ParsedPacket {
                timestamp_us: base_ts + 20_000,
                src_ip: client,
                dst_ip: server,
                src_port: 40000 + i,
                dst_port: 443,
                protocol: Protocol::Tcp,
                total_len: 54,
                tcp_flags: Some(TcpFlags {
                    ack: true,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let f = tracker.update(&ack);
            assert!(detector.inspect(&ack, f).is_none());
        }

        assert_eq!(detector.tracked_syns_for(server), 0);
    }
}
