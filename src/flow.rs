use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use crate::parser::{ParsedPacket, Protocol};

const DEFAULT_CLOSED_LINGER_SECS: u64 = 5;

/// Canonical bidirectional 5-tuple flow key.
/// Both directions of a conversation normalize to the exact same key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowKey {
    pub ip_a: IpAddr,
    pub port_a: u16,
    pub ip_b: IpAddr,
    pub port_b: u16,
    pub protocol: Protocol,
}

impl FlowKey {
    pub fn from_packet(pkt: &ParsedPacket) -> Self {
        let left = (pkt.src_ip, pkt.src_port);
        let right = (pkt.dst_ip, pkt.dst_port);
        if left <= right {
            Self {
                ip_a: pkt.src_ip,
                port_a: pkt.src_port,
                ip_b: pkt.dst_ip,
                port_b: pkt.dst_port,
                protocol: pkt.protocol,
            }
        } else {
            Self {
                ip_a: pkt.dst_ip,
                port_a: pkt.dst_port,
                ip_b: pkt.src_ip,
                port_b: pkt.src_port,
                protocol: pkt.protocol,
            }
        }
    }
}

/// Accumulated state for a single bidirectional network flow.
#[derive(Debug, Clone)]
pub struct FlowRecord {
    pub key: FlowKey,
    pub initiator_ip: IpAddr,
    pub initiator_port: u16,
    pub responder_ip: IpAddr,
    pub responder_port: u16,
    pub first_seen_us: u64,
    pub last_seen_us: u64,
    pub packets_out: u64,
    pub packets_in: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub syn_count: u64,
    pub ack_count: u64,
    pub fin_count: u64,
    pub rst_count: u64,
    pub src_mac: Option<[u8; 6]>,
    pub tls_sni: Option<String>,
    /// Timestamp (in microseconds) when the first TCP FIN or RST was observed.
    pub closed_at_us: Option<u64>,
    has_data: bool,
}

impl FlowRecord {
    fn new(key: FlowKey, pkt: &ParsedPacket) -> Self {
        // If the first seen packet of a TCP flow is a SYN-ACK, the peer is the initiator.
        let flip =
            pkt.protocol == Protocol::Tcp && pkt.tcp_flags.map(|f| f.syn && f.ack).unwrap_or(false);
        let (initiator_ip, initiator_port, responder_ip, responder_port, src_mac) = if flip {
            (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port, None)
        } else {
            (
                pkt.src_ip,
                pkt.src_port,
                pkt.dst_ip,
                pkt.dst_port,
                pkt.src_mac,
            )
        };
        Self {
            key,
            initiator_ip,
            initiator_port,
            responder_ip,
            responder_port,
            first_seen_us: pkt.timestamp_us,
            last_seen_us: pkt.timestamp_us,
            packets_out: 0,
            packets_in: 0,
            bytes_out: 0,
            bytes_in: 0,
            syn_count: 0,
            ack_count: 0,
            fin_count: 0,
            rst_count: 0,
            src_mac,
            tls_sni: pkt.tls_sni.clone(),
            closed_at_us: None,
            has_data: false,
        }
    }

    fn record_packet(&mut self, pkt: &ParsedPacket) {
        self.last_seen_us = self.last_seen_us.max(pkt.timestamp_us);
        let len = pkt.total_len as u64;

        // If a SYN (without ACK) arrives from the non-initiator before any payload data,
        // re-orient the flow so the true client is recorded as the initiator.
        if pkt.protocol == Protocol::Tcp {
            if let Some(flags) = pkt.tcp_flags {
                let from_initiator =
                    pkt.src_ip == self.initiator_ip && pkt.src_port == self.initiator_port;
                if flags.syn && !flags.ack && !from_initiator && !self.has_data {
                    std::mem::swap(&mut self.initiator_ip, &mut self.responder_ip);
                    std::mem::swap(&mut self.initiator_port, &mut self.responder_port);
                    std::mem::swap(&mut self.packets_out, &mut self.packets_in);
                    std::mem::swap(&mut self.bytes_out, &mut self.bytes_in);
                    self.src_mac = pkt.src_mac;
                }
            }
        }

        if pkt.src_ip == self.initiator_ip && pkt.src_port == self.initiator_port {
            self.packets_out += 1;
            self.bytes_out += len;
            if self.src_mac.is_none() && pkt.src_mac.is_some() {
                self.src_mac = pkt.src_mac;
            }
        } else {
            self.packets_in += 1;
            self.bytes_in += len;
        }
        if pkt.payload_len > 0 {
            self.has_data = true;
        }
        if self.tls_sni.is_none() && pkt.tls_sni.is_some() {
            self.tls_sni = pkt.tls_sni.clone();
        }

        if let Some(flags) = pkt.tcp_flags {
            if flags.syn {
                self.syn_count += 1;
            }
            if flags.ack {
                self.ack_count += 1;
            }
            if flags.fin {
                self.fin_count += 1;
            }
            if flags.rst {
                self.rst_count += 1;
            }
            if flags.fin || flags.rst {
                self.closed_at_us = Some(
                    self.closed_at_us
                        .map_or(pkt.timestamp_us, |t| t.min(pkt.timestamp_us)),
                );
            }
        }
    }

    fn expiry_deadline_us(&self, idle_timeout_us: u64, closed_linger_us: u64) -> u64 {
        let idle_deadline = self.last_seen_us.saturating_add(idle_timeout_us);
        match self.closed_at_us {
            Some(closed_at) => idle_deadline.min(closed_at.saturating_add(closed_linger_us)),
            None => idle_deadline,
        }
    }

    pub fn outbound_ratio(&self) -> f64 {
        self.bytes_out as f64 / self.bytes_in.max(1) as f64
    }
}

/// Tracks active bidirectional flows with idle timeout eviction, short linger expiry
/// for TCP FIN/RST-closed flows, and a hard capacity bound.
/// Uses an ordered expiry index keyed by deadline so eviction is O(log N) per flow.
pub struct FlowTracker {
    flows: HashMap<FlowKey, FlowRecord>,
    expiry_index: BTreeSet<(u64, FlowKey)>,
    idle_timeout_us: u64,
    closed_linger_us: u64,
    max_flows: usize,
    total_flows_seen: u64,
}

impl FlowTracker {
    pub fn new(idle_timeout_secs: u64, max_flows: usize) -> Self {
        let idle_timeout_us = idle_timeout_secs.saturating_mul(1_000_000);
        let closed_linger_us = idle_timeout_us.min(DEFAULT_CLOSED_LINGER_SECS * 1_000_000);
        Self {
            flows: HashMap::new(),
            expiry_index: BTreeSet::new(),
            idle_timeout_us,
            closed_linger_us,
            max_flows: max_flows.max(1),
            total_flows_seen: 0,
        }
    }

    pub fn with_closed_linger_secs(mut self, linger_secs: u64) -> Self {
        self.closed_linger_us = self
            .idle_timeout_us
            .min(linger_secs.saturating_mul(1_000_000));
        self
    }

    pub fn update(&mut self, pkt: &ParsedPacket) -> &FlowRecord {
        let key = FlowKey::from_packet(pkt);

        // Rotate a previously closed flow once its linger expires or a fresh SYN reuses the 5-tuple.
        let rotate_existing = self.flows.get(&key).and_then(|existing| {
            let closed_at = existing.closed_at_us?;
            let deadline = existing.expiry_deadline_us(self.idle_timeout_us, self.closed_linger_us);
            let is_fresh_syn = pkt.protocol == Protocol::Tcp
                && pkt.tcp_flags.map(|f| f.syn && !f.ack).unwrap_or(false)
                && pkt.timestamp_us > closed_at;
            if pkt.timestamp_us > deadline || is_fresh_syn {
                Some(deadline)
            } else {
                None
            }
        });
        if let Some(old_deadline) = rotate_existing {
            self.expiry_index.remove(&(old_deadline, key));
            self.flows.remove(&key);
        }

        if !self.flows.contains_key(&key) {
            if self.flows.len() >= self.max_flows {
                self.evict_expired(pkt.timestamp_us);
                if self.flows.len() >= self.max_flows {
                    // Evict the earliest-expiring flow in O(log N) to enforce bounded memory usage.
                    if let Some((_, oldest_key)) = self.expiry_index.pop_first() {
                        self.flows.remove(&oldest_key);
                    }
                }
            }

            self.total_flows_seen += 1;
            let mut record = FlowRecord::new(key, pkt);
            record.record_packet(pkt);
            let deadline = record.expiry_deadline_us(self.idle_timeout_us, self.closed_linger_us);
            self.expiry_index.insert((deadline, key));
            return self.flows.entry(key).or_insert(record);
        }

        let record = self.flows.get_mut(&key).expect("flow exists");
        let old_deadline = record.expiry_deadline_us(self.idle_timeout_us, self.closed_linger_us);
        record.record_packet(pkt);
        let new_deadline = record.expiry_deadline_us(self.idle_timeout_us, self.closed_linger_us);
        if new_deadline != old_deadline {
            self.expiry_index.remove(&(old_deadline, key));
            self.expiry_index.insert((new_deadline, key));
        }
        record
    }

    pub fn evict_expired(&mut self, now_us: u64) -> usize {
        let mut evicted = 0usize;
        while let Some(&(deadline, _)) = self.expiry_index.first() {
            if now_us > deadline {
                let (_, key) = self.expiry_index.pop_first().expect("checked first");
                if self.flows.remove(&key).is_some() {
                    evicted += 1;
                }
            } else {
                break;
            }
        }
        evicted
    }

    pub fn active_flows(&self) -> usize {
        self.flows.len()
    }

    pub fn total_flows_seen(&self) -> u64 {
        self.total_flows_seen
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::TcpFlags;

    fn make_pkt(
        ts_us: u64,
        src: [u8; 4],
        sport: u16,
        dst: [u8; 4],
        dport: u16,
        len: usize,
        syn: bool,
    ) -> ParsedPacket {
        ParsedPacket {
            timestamp_us: ts_us,
            src_ip: IpAddr::from(src),
            dst_ip: IpAddr::from(dst),
            src_port: sport,
            dst_port: dport,
            protocol: Protocol::Tcp,
            payload_len: len,
            total_len: len,
            tcp_flags: Some(TcpFlags {
                syn,
                ack: !syn,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn bidirectional_packets_share_flow_and_track_direction() {
        let mut tracker = FlowTracker::new(60, 100);
        let p1 = make_pkt(1_000, [10, 0, 0, 1], 50000, [10, 0, 0, 2], 443, 100, true);
        let p2 = make_pkt(2_000, [10, 0, 0, 2], 443, [10, 0, 0, 1], 50000, 250, false);

        tracker.update(&p1);
        let rec = tracker.update(&p2);
        assert_eq!(rec.packets_out, 1);
        assert_eq!(rec.bytes_out, 100);
        assert_eq!(rec.packets_in, 1);
        assert_eq!(rec.bytes_in, 250);
        assert_eq!(rec.syn_count, 1);
        assert_eq!(rec.ack_count, 1);

        assert_eq!(tracker.active_flows(), 1);
        assert_eq!(tracker.total_flows_seen(), 1);
    }

    #[test]
    fn evicts_expired_and_enforces_capacity() {
        let mut tracker = FlowTracker::new(10, 2);
        let p1 = make_pkt(1_000_000, [10, 0, 0, 1], 1000, [10, 0, 0, 2], 80, 60, true);
        let p2 = make_pkt(5_000_000, [10, 0, 0, 1], 1001, [10, 0, 0, 2], 80, 60, true);
        let p3 = make_pkt(6_000_000, [10, 0, 0, 1], 1002, [10, 0, 0, 2], 80, 60, true);

        tracker.update(&p1);
        tracker.update(&p2);
        assert_eq!(tracker.active_flows(), 2);

        // Capacity triggers eviction of oldest (p1).
        tracker.update(&p3);
        assert_eq!(tracker.active_flows(), 2);
        assert_eq!(tracker.total_flows_seen(), 3);

        // Advance time past idle timeout (10s).
        let evicted = tracker.evict_expired(20_000_000);
        assert_eq!(evicted, 2);
        assert_eq!(tracker.active_flows(), 0);
    }

    #[test]
    fn infers_initiator_on_syn_ack_first_and_late_syn() {
        let mut tracker = FlowTracker::new(60, 100);
        let syn_ack = ParsedPacket {
            timestamp_us: 1_000,
            src_ip: IpAddr::from([93, 184, 216, 34]),
            dst_ip: IpAddr::from([192, 168, 1, 10]),
            src_port: 443,
            dst_port: 50000,
            protocol: Protocol::Tcp,
            payload_len: 0,
            total_len: 54,
            tcp_flags: Some(TcpFlags {
                syn: true,
                ack: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let rec = tracker.update(&syn_ack);
        assert_eq!(rec.initiator_ip, IpAddr::from([192, 168, 1, 10]));
        assert_eq!(rec.responder_ip, IpAddr::from([93, 184, 216, 34]));
        assert_eq!(rec.bytes_in, 54);
        assert_eq!(rec.bytes_out, 0);

        let mut tracker2 = FlowTracker::new(60, 100);
        let early_ack = ParsedPacket {
            timestamp_us: 1_000,
            src_ip: IpAddr::from([93, 184, 216, 34]),
            dst_ip: IpAddr::from([192, 168, 1, 11]),
            src_port: 443,
            dst_port: 50001,
            protocol: Protocol::Tcp,
            payload_len: 0,
            total_len: 54,
            tcp_flags: Some(TcpFlags {
                ack: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        tracker2.update(&early_ack);
        let late_syn = ParsedPacket {
            timestamp_us: 2_000,
            src_ip: IpAddr::from([192, 168, 1, 11]),
            dst_ip: IpAddr::from([93, 184, 216, 34]),
            src_port: 50001,
            dst_port: 443,
            protocol: Protocol::Tcp,
            payload_len: 0,
            total_len: 60,
            tcp_flags: Some(TcpFlags {
                syn: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let rec2 = tracker2.update(&late_syn);
        assert_eq!(rec2.initiator_ip, IpAddr::from([192, 168, 1, 11]));
        assert_eq!(rec2.bytes_out, 60);
        assert_eq!(rec2.bytes_in, 54);
    }

    #[test]
    fn expires_and_rotates_closed_tcp_flows_after_linger() {
        let mut tracker = FlowTracker::new(60, 100);
        let syn = make_pkt(
            1_000_000,
            [10, 0, 0, 1],
            50000,
            [10, 0, 0, 2],
            443,
            100,
            true,
        );
        let fin = ParsedPacket {
            timestamp_us: 2_000_000,
            src_ip: IpAddr::from([10, 0, 0, 1]),
            dst_ip: IpAddr::from([10, 0, 0, 2]),
            src_port: 50000,
            dst_port: 443,
            protocol: Protocol::Tcp,
            payload_len: 0,
            total_len: 20,
            tcp_flags: Some(TcpFlags {
                fin: true,
                ack: true,
                ..Default::default()
            }),
            ..Default::default()
        };

        tracker.update(&syn);
        let closed = tracker.update(&fin);
        assert_eq!(closed.closed_at_us, Some(2_000_000));
        assert_eq!(closed.bytes_out, 120);

        // Still alive at exact 5s linger boundary.
        assert_eq!(tracker.evict_expired(7_000_000), 0);
        assert_eq!(tracker.active_flows(), 1);

        // Expired 1us after 5s linger even though idle timeout is 60s.
        assert_eq!(tracker.evict_expired(7_000_001), 1);
        assert_eq!(tracker.active_flows(), 0);

        // Also rotates immediately on 5-tuple reuse with a fresh SYN after close.
        let mut tracker2 = FlowTracker::new(60, 100);
        tracker2.update(&syn);
        tracker2.update(&fin);
        let reused_syn = make_pkt(
            3_000_000,
            [10, 0, 0, 1],
            50000,
            [10, 0, 0, 2],
            443,
            40,
            true,
        );
        let rec = tracker2.update(&reused_syn);
        assert_eq!(rec.bytes_out, 40);
        assert_eq!(rec.closed_at_us, None);
        assert_eq!(tracker2.total_flows_seen(), 2);

        // RST also sets closed_at_us and expires after linger.
        let rst = ParsedPacket {
            timestamp_us: 4_000_000,
            tcp_flags: Some(TcpFlags {
                rst: true,
                ..Default::default()
            }),
            total_len: 20,
            payload_len: 0,
            ..reused_syn
        };
        let rec_rst = tracker2.update(&rst);
        assert_eq!(rec_rst.closed_at_us, Some(4_000_000));
        assert_eq!(tracker2.evict_expired(9_000_001), 1);
    }
}
