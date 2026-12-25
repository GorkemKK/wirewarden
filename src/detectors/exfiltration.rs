use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use serde_json::json;

use crate::alert::{Alert, Severity};
use crate::flow::{FlowKey, FlowRecord};
use crate::parser::ParsedPacket;

use super::Detector;

const DEFAULT_MAX_ALERTED_FLOWS: usize = 50_000;
const DEFAULT_MAX_DEVICES: usize = 10_000;
const DEFAULT_MAX_PAIRS: usize = 10_000;
const DEFAULT_ALERT_TTL_SECS: u64 = 3_600;
const DEFAULT_BASELINE_IDLE_SECS: u64 = 120;
const DEFAULT_AGG_WINDOW_SECS: u64 = 120;
const DEFAULT_MIN_BASELINE_BYTES: u64 = 64 * 1024;
const DEFAULT_BASELINE_MULTIPLIER: f64 = 3.0;
const MIN_BASELINE_FLOWS: u64 = 3;
const BASELINE_ALPHA: f64 = 0.25;
const EVICT_INTERVAL_INSPECTS: u64 = 1_024;

type PairKey = (IpAddr, IpAddr);

#[derive(Debug, Clone, Copy)]
struct DeviceBaseline {
    flow_count: u64,
    ewma_bytes_out: f64,
    last_seen_us: u64,
}

#[derive(Debug, Clone, Copy)]
struct FlowSnapshot {
    initiator_ip: IpAddr,
    responder_ip: IpAddr,
    bytes_out: u64,
    bytes_in: u64,
    last_seen_us: u64,
    alerted: bool,
    folded: bool,
}

#[derive(Debug, Clone, Copy)]
struct PairAggregate {
    bytes_out: u64,
    bytes_in: u64,
    flow_count: usize,
    window_start_us: u64,
    last_seen_us: u64,
    last_alert_us: Option<u64>,
}

/// Detects suspiciously large, heavily asymmetric outbound data transfers within a flow
/// or split across multiple flows between the same `(src_ip, dst_ip)` pair within a window.
/// Maintains a bounded per-device outbound byte baseline (EWMA across prior non-alerted flows)
/// with O(log N) expiry indices for all tracked maps.
pub struct DataExfiltrationDetector {
    bytes_threshold: u64,
    ratio_threshold: f64,
    baseline_multiplier: f64,
    min_baseline_bytes: u64,
    max_alerted_flows: usize,
    alert_ttl_us: u64,
    baseline_idle_us: u64,
    agg_window_us: u64,
    inspect_count: u64,
    alerted_flows: HashMap<FlowKey, u64>,
    expiry_index: BTreeSet<(u64, FlowKey)>,
    device_baselines: HashMap<IpAddr, DeviceBaseline>,
    baseline_expiry: BTreeSet<(u64, IpAddr)>,
    observed_flows: HashMap<FlowKey, FlowSnapshot>,
    observed_expiry: BTreeSet<(u64, FlowKey)>,
    pair_aggregates: HashMap<PairKey, PairAggregate>,
    pair_expiry: BTreeSet<(u64, PairKey)>,
}

impl DataExfiltrationDetector {
    pub fn new(bytes_threshold: u64, ratio_threshold: f64) -> Self {
        let alert_ttl_us = DEFAULT_ALERT_TTL_SECS.saturating_mul(1_000_000);
        let baseline_idle_us =
            alert_ttl_us.min(DEFAULT_BASELINE_IDLE_SECS.saturating_mul(1_000_000));
        let agg_window_us = alert_ttl_us.min(DEFAULT_AGG_WINDOW_SECS.saturating_mul(1_000_000));
        Self {
            bytes_threshold,
            ratio_threshold,
            baseline_multiplier: DEFAULT_BASELINE_MULTIPLIER,
            min_baseline_bytes: bytes_threshold.min(DEFAULT_MIN_BASELINE_BYTES),
            max_alerted_flows: DEFAULT_MAX_ALERTED_FLOWS,
            alert_ttl_us,
            baseline_idle_us,
            agg_window_us,
            inspect_count: 0,
            alerted_flows: HashMap::new(),
            expiry_index: BTreeSet::new(),
            device_baselines: HashMap::new(),
            baseline_expiry: BTreeSet::new(),
            observed_flows: HashMap::new(),
            observed_expiry: BTreeSet::new(),
            pair_aggregates: HashMap::new(),
            pair_expiry: BTreeSet::new(),
        }
    }

    pub fn with_limits(mut self, max_alerted_flows: usize, alert_ttl_secs: u64) -> Self {
        self.max_alerted_flows = max_alerted_flows.max(1);
        self.alert_ttl_us = alert_ttl_secs.saturating_mul(1_000_000);
        self.baseline_idle_us = self
            .alert_ttl_us
            .min(DEFAULT_BASELINE_IDLE_SECS.saturating_mul(1_000_000));
        self.agg_window_us = self
            .alert_ttl_us
            .min(DEFAULT_AGG_WINDOW_SECS.saturating_mul(1_000_000));
        self
    }

    pub fn with_agg_window(mut self, window_secs: u64) -> Self {
        self.agg_window_us = window_secs.saturating_mul(1_000_000).max(1);
        self
    }

    pub fn with_baseline_multiplier(mut self, multiplier: f64) -> Self {
        if multiplier.is_finite() && multiplier >= 1.0 {
            self.baseline_multiplier = multiplier;
        }
        self
    }

    pub fn tracked_alerted_flows(&self) -> usize {
        self.alerted_flows.len()
    }

    pub fn tracked_baselines(&self) -> usize {
        self.device_baselines.len()
    }

    fn fold_into_baseline(&mut self, ip: IpAddr, bytes_out: u64, ts_us: u64) {
        if bytes_out == 0 || bytes_out < self.min_baseline_bytes {
            return;
        }
        if !self.device_baselines.contains_key(&ip)
            && self.device_baselines.len() >= DEFAULT_MAX_DEVICES
        {
            if let Some((_, oldest_ip)) = self.baseline_expiry.pop_first() {
                self.device_baselines.remove(&oldest_ip);
            }
        }
        if let Some(entry) = self.device_baselines.get_mut(&ip) {
            if entry.flow_count == 0 {
                entry.ewma_bytes_out = bytes_out as f64;
            } else {
                entry.ewma_bytes_out = BASELINE_ALPHA * (bytes_out as f64)
                    + (1.0 - BASELINE_ALPHA) * entry.ewma_bytes_out;
            }
            entry.flow_count += 1;
            let old_ts = entry.last_seen_us;
            let new_ts = old_ts.max(ts_us);
            if new_ts != old_ts {
                entry.last_seen_us = new_ts;
                self.baseline_expiry.remove(&(old_ts, ip));
                self.baseline_expiry.insert((new_ts, ip));
            }
        } else {
            self.device_baselines.insert(
                ip,
                DeviceBaseline {
                    flow_count: 1,
                    ewma_bytes_out: bytes_out as f64,
                    last_seen_us: ts_us,
                },
            );
            self.baseline_expiry.insert((ts_us, ip));
        }
    }

    fn record_flow_snapshot(
        &mut self,
        flow: &FlowRecord,
        now_us: u64,
    ) -> (u64, u64, bool, Option<(PairKey, u64, u64)>) {
        if let Some(prev) = self.observed_flows.get_mut(&flow.key) {
            self.observed_expiry.remove(&(prev.last_seen_us, flow.key));
            let (delta_out, delta_in, is_new_flow, flipped) =
                if prev.initiator_ip != flow.initiator_ip {
                    let old_pair = (prev.initiator_ip, prev.responder_ip);
                    let old_out = prev.bytes_out;
                    let old_in = prev.bytes_in;
                    prev.initiator_ip = flow.initiator_ip;
                    prev.responder_ip = flow.responder_ip;
                    prev.bytes_out = flow.bytes_out;
                    prev.bytes_in = flow.bytes_in;
                    (
                        flow.bytes_out,
                        flow.bytes_in,
                        true,
                        Some((old_pair, old_out, old_in)),
                    )
                } else {
                    let d_out = flow.bytes_out.saturating_sub(prev.bytes_out);
                    let d_in = flow.bytes_in.saturating_sub(prev.bytes_in);
                    prev.bytes_out = prev.bytes_out.max(flow.bytes_out);
                    prev.bytes_in = prev.bytes_in.max(flow.bytes_in);
                    (d_out, d_in, false, None)
                };
            prev.last_seen_us = prev.last_seen_us.max(now_us);
            self.observed_expiry.insert((prev.last_seen_us, flow.key));
            return (delta_out, delta_in, is_new_flow, flipped);
        }

        // Before inserting a new flow, fold any idle observed flows into the device baseline.
        self.flush_expired_observed(now_us);

        if self.observed_flows.len() >= self.max_alerted_flows {
            if let Some((_, oldest_key)) = self.observed_expiry.pop_first() {
                if let Some(snap) = self.observed_flows.remove(&oldest_key) {
                    if !snap.alerted
                        && !snap.folded
                        && !self.alerted_flows.contains_key(&oldest_key)
                    {
                        self.fold_into_baseline(
                            snap.initiator_ip,
                            snap.bytes_out,
                            snap.last_seen_us,
                        );
                    }
                }
            }
        }

        let already_alerted = self.alerted_flows.contains_key(&flow.key);
        self.observed_flows.insert(
            flow.key,
            FlowSnapshot {
                initiator_ip: flow.initiator_ip,
                responder_ip: flow.responder_ip,
                bytes_out: flow.bytes_out,
                bytes_in: flow.bytes_in,
                last_seen_us: now_us,
                alerted: already_alerted,
                folded: false,
            },
        );
        self.observed_expiry.insert((now_us, flow.key));
        (flow.bytes_out, flow.bytes_in, true, None)
    }

    fn update_pair_aggregate(
        &mut self,
        pair: PairKey,
        delta_out: u64,
        delta_in: u64,
        is_new_flow: bool,
        flipped: Option<(PairKey, u64, u64)>,
        now_us: u64,
    ) -> PairAggregate {
        if let Some((old_pair, old_out, old_in)) = flipped {
            if let Some(old_agg) = self.pair_aggregates.get_mut(&old_pair) {
                old_agg.bytes_out = old_agg.bytes_out.saturating_sub(old_out);
                old_agg.bytes_in = old_agg.bytes_in.saturating_sub(old_in);
                old_agg.flow_count = old_agg.flow_count.saturating_sub(1);
            }
        }

        let window = self.agg_window_us;
        if !self.pair_aggregates.contains_key(&pair) {
            if self.pair_aggregates.len() >= DEFAULT_MAX_PAIRS {
                self.flush_expired_pairs(now_us);
                if self.pair_aggregates.len() >= DEFAULT_MAX_PAIRS {
                    if let Some((_, oldest_pair)) = self.pair_expiry.pop_first() {
                        self.pair_aggregates.remove(&oldest_pair);
                    }
                }
            }
            self.pair_aggregates.insert(
                pair,
                PairAggregate {
                    bytes_out: 0,
                    bytes_in: 0,
                    flow_count: 0,
                    window_start_us: now_us,
                    last_seen_us: now_us,
                    last_alert_us: None,
                },
            );
            self.pair_expiry.insert((now_us, pair));
        }

        let agg = self.pair_aggregates.get_mut(&pair).expect("pair inserted");
        if now_us.saturating_sub(agg.window_start_us) > window {
            agg.bytes_out = 0;
            agg.bytes_in = 0;
            agg.flow_count = 0;
            agg.window_start_us = now_us;
        }
        agg.bytes_out = agg.bytes_out.saturating_add(delta_out);
        agg.bytes_in = agg.bytes_in.saturating_add(delta_in);
        if is_new_flow {
            agg.flow_count = agg.flow_count.saturating_add(1);
        } else if agg.flow_count == 0 && (delta_out > 0 || delta_in > 0) {
            agg.flow_count = 1;
        }

        let old_ts = agg.last_seen_us;
        let new_ts = old_ts.max(now_us);
        if new_ts != old_ts {
            agg.last_seen_us = new_ts;
            self.pair_expiry.remove(&(old_ts, pair));
            self.pair_expiry.insert((new_ts, pair));
        }

        *agg
    }

    fn flush_expired_pairs(&mut self, now_us: u64) {
        let window = self.agg_window_us;
        while let Some(&(ts, _)) = self.pair_expiry.first() {
            if now_us.saturating_sub(ts) > window {
                let (_, pair) = self.pair_expiry.pop_first().expect("checked first");
                self.pair_aggregates.remove(&pair);
            } else {
                break;
            }
        }
    }

    fn maybe_fold_completed(&mut self, flow: &FlowRecord, now_us: u64) {
        if self.alerted_flows.contains_key(&flow.key) {
            return;
        }
        let fold_args = self.observed_flows.get_mut(&flow.key).and_then(|snap| {
            if !snap.alerted && !snap.folded {
                snap.folded = true;
                Some((
                    snap.initiator_ip,
                    snap.bytes_out,
                    snap.last_seen_us.max(now_us),
                ))
            } else {
                None
            }
        });
        if let Some((ip, bytes_out, ts_us)) = fold_args {
            self.fold_into_baseline(ip, bytes_out, ts_us);
        }
    }

    fn flush_expired_observed(&mut self, now_us: u64) {
        let idle = self.baseline_idle_us;
        while let Some(&(ts, _)) = self.observed_expiry.first() {
            if now_us.saturating_sub(ts) > idle {
                let (_, key) = self.observed_expiry.pop_first().expect("checked first");
                if let Some(snap) = self.observed_flows.remove(&key) {
                    if !snap.alerted && !snap.folded && !self.alerted_flows.contains_key(&key) {
                        self.fold_into_baseline(
                            snap.initiator_ip,
                            snap.bytes_out,
                            snap.last_seen_us,
                        );
                    }
                }
            } else {
                break;
            }
        }
    }

    fn evict_expired(&mut self, now_us: u64) {
        // Flush observed flows first so alerted_flows still marks alerted entries.
        self.flush_expired_observed(now_us);
        self.flush_expired_pairs(now_us);
        let ttl = self.alert_ttl_us;
        while let Some(&(ts, _)) = self.expiry_index.first() {
            if now_us.saturating_sub(ts) > ttl {
                let (_, key) = self.expiry_index.pop_first().expect("checked first");
                self.alerted_flows.remove(&key);
            } else {
                break;
            }
        }
    }
}

impl Detector for DataExfiltrationDetector {
    fn name(&self) -> &'static str {
        "data_exfiltration"
    }

    fn inspect(&mut self, pkt: &ParsedPacket, flow: &FlowRecord) -> Option<Alert> {
        let now = pkt.timestamp_us;
        let flow_completed = pkt.tcp_flags.map(|f| f.fin || f.rst).unwrap_or(false);

        self.inspect_count = self.inspect_count.wrapping_add(1);
        if self.inspect_count.is_multiple_of(EVICT_INTERVAL_INSPECTS) {
            self.evict_expired(now);
        }

        let (delta_out, delta_in, is_new_flow, flipped) = self.record_flow_snapshot(flow, now);
        let pair = (flow.initiator_ip, flow.responder_ip);
        let agg = self.update_pair_aggregate(pair, delta_out, delta_in, is_new_flow, flipped, now);

        if let Some(&alerted_at) = self.alerted_flows.get(&flow.key) {
            if now.saturating_sub(alerted_at) <= self.alert_ttl_us {
                return None;
            }
            self.expiry_index.remove(&(alerted_at, flow.key));
            self.alerted_flows.remove(&flow.key);
        }

        if self.ratio_threshold.is_nan() {
            if flow_completed {
                self.maybe_fold_completed(flow, now);
            }
            return None;
        }

        // Check single-flow exfiltration first.
        let ratio = flow.outbound_ratio();
        let single_triggered = flow.bytes_out >= self.bytes_threshold
            && !ratio.is_nan()
            && ratio >= self.ratio_threshold;

        let baseline = self.device_baselines.get(&flow.initiator_ip).copied();
        let passes_baseline = |bytes: u64| -> bool {
            if let Some(b) = baseline {
                if b.flow_count >= MIN_BASELINE_FLOWS {
                    let limit = (b.ewma_bytes_out * self.baseline_multiplier) as u64;
                    return bytes >= limit;
                }
            }
            true
        };

        if single_triggered && passes_baseline(flow.bytes_out) {
            if self.alerted_flows.len() >= self.max_alerted_flows {
                self.evict_expired(now);
                if self.alerted_flows.len() >= self.max_alerted_flows {
                    if let Some((_, oldest_key)) = self.expiry_index.pop_first() {
                        self.alerted_flows.remove(&oldest_key);
                    }
                }
            }

            self.alerted_flows.insert(flow.key, now);
            self.expiry_index.insert((now, flow.key));
            if let Some(snap) = self.observed_flows.get_mut(&flow.key) {
                snap.alerted = true;
            }
            if let Some(pair_state) = self.pair_aggregates.get_mut(&pair) {
                pair_state.last_alert_us = Some(now);
            }

            let mut meta = json!({
                "bytes_out": flow.bytes_out,
                "bytes_in": flow.bytes_in,
                "outbound_ratio": (ratio * 100.0).round() / 100.0,
                "protocol": flow.key.protocol,
            });
            if let Some(ref sni) = flow.tls_sni {
                meta["sni"] = json!(sni);
                if let Some(svc) = crate::intel::identify_service(sni) {
                    meta["service_name"] = json!(svc);
                }
            }
            if let Some(b) = baseline {
                if b.flow_count >= MIN_BASELINE_FLOWS {
                    meta["baseline_bytes_out"] = json!(b.ewma_bytes_out.round() as u64);
                    meta["baseline_flows"] = json!(b.flow_count);
                }
            }

            return Some(
                Alert::from_packet_time(
                    now,
                    Severity::High,
                    self.name(),
                    "Potential outbound data exfiltration",
                    format!(
                        "{} sent {} bytes to {}:{} (outbound/inbound ratio {:.1}x)",
                        flow.initiator_ip,
                        flow.bytes_out,
                        flow.responder_ip,
                        flow.responder_port,
                        ratio
                    ),
                    flow.initiator_ip,
                    flow.responder_ip,
                    flow.responder_port,
                    meta,
                )
                .with_src_port(flow.initiator_port),
            );
        }

        // Check split multi-flow exfiltration aggregated per (src_ip, dst_ip) within window.
        let agg_ratio = agg.bytes_out as f64 / agg.bytes_in.max(1) as f64;
        let pair_in_cooldown = agg
            .last_alert_us
            .map(|t| now.saturating_sub(t) <= self.agg_window_us)
            .unwrap_or(false);
        if agg.flow_count >= 2
            && !pair_in_cooldown
            && agg.bytes_out >= self.bytes_threshold
            && !agg_ratio.is_nan()
            && agg_ratio >= self.ratio_threshold
            && passes_baseline(agg.bytes_out)
        {
            if let Some(pair_state) = self.pair_aggregates.get_mut(&pair) {
                pair_state.last_alert_us = Some(now);
            }
            if let Some(snap) = self.observed_flows.get_mut(&flow.key) {
                snap.alerted = true;
            }

            let window_secs = self.agg_window_us / 1_000_000;
            let mut meta = json!({
                "bytes_out": agg.bytes_out,
                "bytes_in": agg.bytes_in,
                "outbound_ratio": (agg_ratio * 100.0).round() / 100.0,
                "protocol": flow.key.protocol,
                "aggregated": true,
                "aggregated_flows": agg.flow_count,
                "window_secs": window_secs,
            });
            if let Some(ref sni) = flow.tls_sni {
                meta["sni"] = json!(sni);
                if let Some(svc) = crate::intel::identify_service(sni) {
                    meta["service_name"] = json!(svc);
                }
            }
            if let Some(b) = baseline {
                if b.flow_count >= MIN_BASELINE_FLOWS {
                    meta["baseline_bytes_out"] = json!(b.ewma_bytes_out.round() as u64);
                    meta["baseline_flows"] = json!(b.flow_count);
                }
            }

            return Some(
                Alert::from_packet_time(
                    now,
                    Severity::High,
                    self.name(),
                    "Potential split multi-flow outbound data exfiltration",
                    format!(
                        "{} sent {} bytes across {} flows to {} within {}s (outbound/inbound ratio {:.1}x)",
                        flow.initiator_ip,
                        agg.bytes_out,
                        agg.flow_count,
                        flow.responder_ip,
                        window_secs,
                        agg_ratio
                    ),
                    flow.initiator_ip,
                    flow.responder_ip,
                    flow.responder_port,
                    meta,
                )
                .with_src_port(flow.initiator_port),
            );
        }

        if flow_completed {
            self.maybe_fold_completed(flow, now);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::FlowTracker;
    use crate::parser::Protocol;

    #[test]
    fn detects_asymmetric_outbound_transfer_once() {
        let mut detector = DataExfiltrationDetector::new(10_000, 5.0);
        let mut tracker = FlowTracker::new(60, 100);
        let mut alerts = Vec::new();

        for i in 0..10u64 {
            let pkt = ParsedPacket {
                timestamp_us: 1_000_000 + i * 10_000,
                src_ip: IpAddr::from([192, 168, 1, 88]),
                dst_ip: IpAddr::from([203, 0, 113, 42]),
                src_port: 50000,
                dst_port: 443,
                protocol: Protocol::Tcp,
                payload_len: 1400,
                total_len: 1454,
                ..Default::default()
            };
            let flow = tracker.update(&pkt);
            if let Some(alert) = detector.inspect(&pkt, flow) {
                alerts.push(alert);
            }
        }

        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].detector, "data_exfiltration");
    }

    #[test]
    fn respects_per_device_baseline_and_alerts_on_spike() {
        let mut detector = DataExfiltrationDetector::new(10_000, 5.0)
            .with_limits(100, 10)
            .with_baseline_multiplier(3.0);
        let mut tracker = FlowTracker::new(60, 100);
        let mut ts = 1_000_000u64;

        // Seed 3 non-alerted bidirectional flows of 20 KB out / 5 KB in (ratio <= 4.0 < 5.0).
        // Send the outbound transfer in 5 KB chunks interleaved with replies so no intermediate
        // packet triggers an exfiltration alert.
        for port in 40_000..40_003u16 {
            let reply = ParsedPacket {
                timestamp_us: ts,
                src_ip: IpAddr::from([198, 51, 100, 10]),
                dst_ip: IpAddr::from([192, 168, 1, 90]),
                src_port: 443,
                dst_port: port,
                protocol: Protocol::Tcp,
                payload_len: 5_000,
                total_len: 5_000,
                ..Default::default()
            };
            let pkt = ParsedPacket {
                timestamp_us: ts + 1_000,
                src_ip: IpAddr::from([192, 168, 1, 90]),
                dst_ip: IpAddr::from([198, 51, 100, 10]),
                src_port: port,
                dst_port: 443,
                protocol: Protocol::Tcp,
                payload_len: 20_000,
                total_len: 20_000,
                ..Default::default()
            };
            // First packet establishes client as initiator (0 payload, no alert).
            let syn = ParsedPacket {
                timestamp_us: ts,
                src_ip: IpAddr::from([192, 168, 1, 90]),
                dst_ip: IpAddr::from([198, 51, 100, 10]),
                src_port: port,
                dst_port: 443,
                protocol: Protocol::Tcp,
                payload_len: 0,
                total_len: 54,
                ..Default::default()
            };
            let flow = tracker.update(&syn);
            assert!(detector.inspect(&syn, flow).is_none());
            let flow = tracker.update(&reply);
            assert!(detector.inspect(&reply, flow).is_none());
            let flow = tracker.update(&pkt);
            assert!(detector.inspect(&pkt, flow).is_none());
            // Advance past TTL so the next flow folds the previous into baseline.
            ts += 20_000_000;
        }

        // Flush the 3rd flow into baseline with a routine 25 KB upload (< 3x * 20 KB = 60 KB).
        let routine = ParsedPacket {
            timestamp_us: ts,
            src_ip: IpAddr::from([192, 168, 1, 90]),
            dst_ip: IpAddr::from([198, 51, 100, 11]),
            src_port: 40_010,
            dst_port: 443,
            protocol: Protocol::Tcp,
            payload_len: 25_000,
            total_len: 25_000,
            ..Default::default()
        };
        let flow = tracker.update(&routine);
        assert!(detector.inspect(&routine, flow).is_none());

        // Now send an anomalous 100 KB spike (> 3x baseline) -> must alert with baseline metadata.
        ts += 1_000_000;
        let spike = ParsedPacket {
            timestamp_us: ts,
            src_ip: IpAddr::from([192, 168, 1, 90]),
            dst_ip: IpAddr::from([198, 51, 100, 12]),
            src_port: 40_011,
            dst_port: 443,
            protocol: Protocol::Tcp,
            payload_len: 100_000,
            total_len: 100_000,
            ..Default::default()
        };
        let flow = tracker.update(&spike);
        let alert = detector.inspect(&spike, flow).expect("spike should alert");
        assert_eq!(alert.metadata["baseline_flows"], 3);
    }

    #[test]
    fn never_folds_alerted_exfil_flows_into_baseline() {
        let mut detector = DataExfiltrationDetector::new(10_000, 5.0).with_limits(100, 10);
        let mut tracker = FlowTracker::new(60, 100);
        let mut ts = 1_000_000u64;

        // Trigger 4 exfiltration alerts; none should be folded into device_baselines.
        for port in 41_000..41_004u16 {
            let pkt = ParsedPacket {
                timestamp_us: ts,
                src_ip: IpAddr::from([192, 168, 1, 91]),
                dst_ip: IpAddr::from([203, 0, 113, 50]),
                src_port: port,
                dst_port: 443,
                protocol: Protocol::Tcp,
                payload_len: 50_000,
                total_len: 50_000,
                ..Default::default()
            };
            let flow = tracker.update(&pkt);
            let alert = detector.inspect(&pkt, flow).expect("exfil should alert");
            assert!(alert.metadata.get("baseline_flows").is_none());
            ts += 20_000_000;
        }

        assert!(detector.device_baselines.is_empty());
    }

    #[test]
    fn out_of_order_timestamp_does_not_rewind_snapshot_last_seen() {
        let mut detector = DataExfiltrationDetector::new(100_000, 5.0).with_limits(100, 60);
        let mut tracker = FlowTracker::new(60, 100);

        let p1 = ParsedPacket {
            timestamp_us: 10_000_000,
            src_ip: IpAddr::from([10, 0, 0, 1]),
            dst_ip: IpAddr::from([198, 51, 100, 1]),
            src_port: 50_000,
            dst_port: 443,
            protocol: Protocol::Tcp,
            payload_len: 10_000,
            total_len: 10_000,
            ..Default::default()
        };
        let p2 = ParsedPacket {
            timestamp_us: 5_000_000, // out of order
            ..p1.clone()
        };

        let f1 = tracker.update(&p1);
        detector.inspect(&p1, f1);
        let f2 = tracker.update(&p2);
        detector.inspect(&p2, f2);

        let snap = detector
            .observed_flows
            .get(&f2.key)
            .expect("snapshot exists");
        assert_eq!(snap.last_seen_us, 10_000_000);
    }

    #[test]
    fn detects_split_multi_flow_exfiltration_per_pair() {
        let mut detector = DataExfiltrationDetector::new(10_000, 5.0).with_agg_window(60);
        let mut tracker = FlowTracker::new(60, 100);
        let mut alerts = Vec::new();

        // 4 flows of 3,000 bytes each (each < 10,000 threshold) from same src -> same dst within 4s.
        for (idx, port) in (50_000..50_004u16).enumerate() {
            let pkt = ParsedPacket {
                timestamp_us: 1_000_000 + idx as u64 * 1_000_000,
                src_ip: IpAddr::from([192, 168, 1, 88]),
                dst_ip: IpAddr::from([203, 0, 113, 99]),
                src_port: port,
                dst_port: 443,
                protocol: Protocol::Tcp,
                payload_len: 3_000,
                total_len: 3_000,
                ..Default::default()
            };
            let flow = tracker.update(&pkt);
            if let Some(alert) = detector.inspect(&pkt, flow) {
                alerts.push(alert);
            }
        }

        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].metadata["aggregated"], true);
        assert_eq!(alerts[0].metadata["aggregated_flows"], 4);
        assert_eq!(alerts[0].metadata["bytes_out"], 12_000);
        assert_eq!(alerts[0].src_port, Some(50_003));
    }

    #[test]
    fn baseline_expiry_index_evicts_oldest_at_capacity() {
        let mut detector = DataExfiltrationDetector::new(100, 5.0);
        let oldest = IpAddr::from([10, 0, 0, 1]);
        detector.fold_into_baseline(oldest, 1_000, 1);
        for i in 1..DEFAULT_MAX_DEVICES {
            let ip = IpAddr::from([10, ((i >> 8) & 0xFF) as u8, (i & 0xFF) as u8, 2]);
            detector.fold_into_baseline(ip, 1_000, 1 + i as u64);
        }
        assert_eq!(detector.tracked_baselines(), DEFAULT_MAX_DEVICES);
        assert_eq!(detector.baseline_expiry.len(), DEFAULT_MAX_DEVICES);

        let extra = IpAddr::from([10, 255, 255, 254]);
        detector.fold_into_baseline(extra, 1_000, 999_999);
        assert_eq!(detector.tracked_baselines(), DEFAULT_MAX_DEVICES);
        assert!(!detector.device_baselines.contains_key(&oldest));
        assert!(detector.device_baselines.contains_key(&extra));
    }
}
