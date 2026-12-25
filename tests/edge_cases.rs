use std::io::Cursor;
use std::net::IpAddr;

use etherparse::PacketBuilder;

use wirewarden::capture::pcap_file::{PcapFileReader, PcapFileWriter};
use wirewarden::capture::{CaptureError, PacketSource, RawPacket};
use wirewarden::detectors::dns_tunnel::{shannon_entropy, DnsTunnelingDetector};
use wirewarden::detectors::exfiltration::DataExfiltrationDetector;
use wirewarden::detectors::port_scan::PortScanDetector;
use wirewarden::detectors::syn_flood::SynFloodDetector;
use wirewarden::detectors::Detector;
use wirewarden::flow::FlowTracker;
use wirewarden::parser::{
    parse_dns_query_name, parse_ethernet_packet, parse_tcp_dns_query_name, ParsedPacket, Protocol,
    TcpFlags,
};

fn build_pcap_header(magic: u32, major: u16, minor: u16, link_type: u32, be: bool) -> Vec<u8> {
    let mut buf = Vec::with_capacity(24);
    buf.extend_from_slice(&magic.to_le_bytes());
    if be {
        buf.extend_from_slice(&major.to_be_bytes());
        buf.extend_from_slice(&minor.to_be_bytes());
        buf.extend_from_slice(&0i32.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&65_535u32.to_be_bytes());
        buf.extend_from_slice(&link_type.to_be_bytes());
    } else {
        buf.extend_from_slice(&major.to_le_bytes());
        buf.extend_from_slice(&minor.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&65_535u32.to_le_bytes());
        buf.extend_from_slice(&link_type.to_le_bytes());
    }
    buf
}

fn push_pcap_record(
    buf: &mut Vec<u8>,
    ts_sec: u32,
    ts_sub: u32,
    incl_len: u32,
    orig_len: u32,
    data: &[u8],
) {
    buf.extend_from_slice(&ts_sec.to_le_bytes());
    buf.extend_from_slice(&ts_sub.to_le_bytes());
    buf.extend_from_slice(&incl_len.to_le_bytes());
    buf.extend_from_slice(&orig_len.to_le_bytes());
    buf.extend_from_slice(data);
}

fn build_dns_query_raw(
    labels: &[&[u8]],
    flags: u16,
    qdcount: u16,
    include_question_tail: bool,
) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&0x1234u16.to_be_bytes());
    p.extend_from_slice(&flags.to_be_bytes());
    p.extend_from_slice(&qdcount.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    p.extend_from_slice(&0u16.to_be_bytes());
    for label in labels {
        p.push(label.len() as u8);
        p.extend_from_slice(label);
    }
    p.push(0);
    if include_question_tail {
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
    }
    p
}

fn tcp_pkt(
    ts_us: u64,
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    flags: TcpFlags,
    len: usize,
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
        tcp_flags: Some(flags),
        ..Default::default()
    }
}

// ---------- PCAP reader/writer edge cases ----------

#[test]
fn pcap_rejects_truncated_global_header() {
    let mut valid_magic_truncated = 0xa1b2_c3d4u32.to_le_bytes().to_vec();
    valid_magic_truncated.extend_from_slice(&[0u8; 6]);
    let err = PcapFileReader::new(Cursor::new(valid_magic_truncated))
        .err()
        .unwrap();
    assert!(matches!(err, CaptureError::Truncated));

    let err = PcapFileReader::new(Cursor::new(vec![0u8; 10]))
        .err()
        .unwrap();
    assert!(matches!(err, CaptureError::InvalidMagic(_)));
}

#[test]
fn pcap_rejects_unsupported_version_and_link_type() {
    let bad_ver = build_pcap_header(0xa1b2_c3d4, 9, 9, 1, false);
    assert!(PcapFileReader::new(Cursor::new(bad_ver)).is_err());

    let bad_link = build_pcap_header(0xa1b2_c3d4, 2, 4, 101, false);
    let err = PcapFileReader::new(Cursor::new(bad_link)).err().unwrap();
    assert!(matches!(err, CaptureError::UnsupportedLinkType(101)));
}

#[test]
fn pcap_rejects_truncated_record_and_payload() {
    let mut trunc_rec = build_pcap_header(0xa1b2_c3d4, 2, 4, 1, false);
    trunc_rec.extend_from_slice(&[0u8; 8]);
    let mut reader = PcapFileReader::new(Cursor::new(trunc_rec)).unwrap();
    assert!(matches!(
        reader.next_packet().unwrap_err(),
        CaptureError::Truncated
    ));

    let mut trunc_payload = build_pcap_header(0xa1b2_c3d4, 2, 4, 1, false);
    push_pcap_record(&mut trunc_payload, 1, 0, 10, 10, b"short");
    let mut reader = PcapFileReader::new(Cursor::new(trunc_payload)).unwrap();
    assert!(matches!(
        reader.next_packet().unwrap_err(),
        CaptureError::Truncated
    ));
}

#[test]
fn pcap_rejects_oversized_incl_len_orig_len_mismatch_and_invalid_subsec() {
    let mut oversized = build_pcap_header(0xa1b2_c3d4, 2, 4, 1, false);
    push_pcap_record(&mut oversized, 1, 0, 1_000_000, 1_000_000, &[]);
    let mut reader = PcapFileReader::new(Cursor::new(oversized)).unwrap();
    assert!(reader.next_packet().is_err());

    let mut bad_orig = build_pcap_header(0xa1b2_c3d4, 2, 4, 1, false);
    push_pcap_record(&mut bad_orig, 1, 0, 5, 4, b"hello");
    let mut reader = PcapFileReader::new(Cursor::new(bad_orig)).unwrap();
    assert!(reader.next_packet().is_err());

    let mut bad_us = build_pcap_header(0xa1b2_c3d4, 2, 4, 1, false);
    push_pcap_record(&mut bad_us, 1, 1_000_000, 1, 1, b"x");
    let mut reader = PcapFileReader::new(Cursor::new(bad_us)).unwrap();
    assert!(reader.next_packet().is_err());

    let mut bad_ns = build_pcap_header(0xa1b2_3c4d, 2, 4, 1, false);
    push_pcap_record(&mut bad_ns, 1, 1_000_000_000, 1, 1, b"x");
    let mut reader = PcapFileReader::new(Cursor::new(bad_ns)).unwrap();
    assert!(reader.next_packet().is_err());
}

#[test]
fn pcap_writer_rejects_timestamp_overflow() {
    let mut buf = Vec::new();
    let mut writer = PcapFileWriter::new(&mut buf).unwrap();
    let overflow_us = (u32::MAX as u64 + 1) * 1_000_000;
    assert!(writer.write_packet(overflow_us, b"abc").is_err());
}

// ---------- Parser edge cases ----------

#[test]
fn parser_handles_truncated_and_non_ip_frames_without_panic() {
    for len in 0..40 {
        let _ = parse_ethernet_packet(&RawPacket {
            timestamp_us: 1,
            data: vec![0x45u8; len],
        });
    }

    // ARP frame (ethertype 0x0806)
    let mut arp = vec![0u8; 42];
    arp[12] = 0x08;
    arp[13] = 0x06;
    assert!(parse_ethernet_packet(&RawPacket {
        timestamp_us: 1,
        data: arp,
    })
    .is_none());
}

#[test]
fn parser_preserves_other_ip_protocol_and_parses_tcp_dns() {
    // Non-TCP/UDP/ICMP IPv4 packet (GRE = 47)
    let payload = [0xAAu8; 24];
    let builder = PacketBuilder::ethernet2([1; 6], [2; 6]).ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64);
    let mut data = Vec::with_capacity(builder.size(payload.len()));
    builder
        .write(&mut data, etherparse::IpNumber::GRE, &payload)
        .unwrap();
    let parsed = parse_ethernet_packet(&RawPacket {
        timestamp_us: 100,
        data,
    })
    .expect("GRE packet parsed");
    assert_eq!(parsed.protocol, Protocol::Other(47));
    assert_eq!(parsed.payload_len, 24);

    // TCP DNS query (2-byte length prefix)
    let dns = build_dns_query_raw(&[b"tunnel", b"example", b"com"], 0x0100, 1, true);
    let mut tcp_dns = Vec::with_capacity(2 + dns.len());
    tcp_dns.extend_from_slice(&(dns.len() as u16).to_be_bytes());
    tcp_dns.extend_from_slice(&dns);
    let builder = PacketBuilder::ethernet2([1; 6], [2; 6])
        .ipv4([192, 168, 1, 5], [8, 8, 8, 8], 64)
        .tcp(54321, 53, 1, 64_240)
        .ack(1)
        .psh();
    let mut frame = Vec::with_capacity(builder.size(tcp_dns.len()));
    builder.write(&mut frame, &tcp_dns).unwrap();

    let parsed = parse_ethernet_packet(&RawPacket {
        timestamp_us: 200,
        data: frame,
    })
    .expect("TCP DNS parsed");
    assert_eq!(parsed.protocol, Protocol::Tcp);
    assert_eq!(parsed.dns_query.as_deref(), Some("tunnel.example.com"));
    assert!(parse_tcp_dns_query_name(&[0, 12, 0]).is_none());
}

#[test]
fn dns_parser_edge_cases() {
    assert!(parse_dns_query_name(&[]).is_none());
    assert!(parse_dns_query_name(&[0u8; 11]).is_none());
    // QR = 1 response
    assert!(parse_dns_query_name(&build_dns_query_raw(&[b"a", b"com"], 0x8100, 1, true)).is_none());
    // Non-zero OPCODE
    assert!(parse_dns_query_name(&build_dns_query_raw(&[b"a", b"com"], 0x0800, 1, true)).is_none());
    // QDCOUNT = 0
    assert!(parse_dns_query_name(&build_dns_query_raw(&[b"a", b"com"], 0x0100, 0, true)).is_none());
    // Missing QTYPE/QCLASS
    assert!(
        parse_dns_query_name(&build_dns_query_raw(&[b"a", b"com"], 0x0100, 1, false)).is_none()
    );

    // Reserved / compression label prefixes
    for prefix in [0x40u8, 0x80u8, 0xC0u8] {
        let mut p = build_dns_query_raw(&[b"example", b"com"], 0x0100, 1, true);
        p[12] = prefix;
        assert!(parse_dns_query_name(&p).is_none());
    }

    // Label length 63 valid, 64 rejected
    let ok_63 = vec![b'a'; 63];
    assert!(
        parse_dns_query_name(&build_dns_query_raw(&[&ok_63, b"com"], 0x0100, 1, true)).is_some()
    );
    let bad_64 = vec![b'a'; 64];
    assert!(
        parse_dns_query_name(&build_dns_query_raw(&[&bad_64, b"com"], 0x0100, 1, true)).is_none()
    );

    // Wire length boundary: total label+len = 254 (+1 root = 255) valid; 255 (+1 root = 256) rejected
    let l63 = vec![b'a'; 63];
    let l62 = vec![b'b'; 62];
    let l61 = vec![b'c'; 61];
    // (63+1)+(63+1)+(63+1)+(61+1) = 64+64+64+62 = 254
    assert!(parse_dns_query_name(&build_dns_query_raw(
        &[&l63, &l63, &l63, &l61],
        0x0100,
        1,
        true
    ))
    .is_some());
    // (63+1)+(63+1)+(63+1)+(62+1) = 64+64+64+63 = 255 -> exceeds 254
    assert!(parse_dns_query_name(&build_dns_query_raw(
        &[&l63, &l63, &l63, &l62],
        0x0100,
        1,
        true
    ))
    .is_none());

    // Non-UTF-8 label is preserved lossily (not silently dropped)
    let bin = [0xFFu8, 0xFE, b'x', b'y'];
    assert!(parse_dns_query_name(&build_dns_query_raw(&[&bin, b"com"], 0x0100, 1, true)).is_some());

    // Literal dot inside a label is escaped
    assert_eq!(
        parse_dns_query_name(&build_dns_query_raw(&[b"a.b", b"com"], 0x0100, 1, true)).as_deref(),
        Some("a\\.b.com")
    );
}

// ---------- FlowTracker edge cases ----------

#[test]
fn flow_tracker_boundaries_and_out_of_order() {
    let mut tracker = FlowTracker::new(10, 0); // max_flows clamped to 1
    let syn = TcpFlags {
        syn: true,
        ..Default::default()
    };

    let p1 = tcp_pkt(10_000_000, [10, 0, 0, 1], [10, 0, 0, 2], 1000, 80, syn, 100);
    let rec = tracker.update(&p1);
    assert!(rec.outbound_ratio() >= 100.0); // bytes_in == 0 safe
    assert_eq!(tracker.active_flows(), 1);

    // Out-of-order older packet does not regress last_seen_us
    let p_old = tcp_pkt(2_000_000, [10, 0, 0, 1], [10, 0, 0, 2], 1000, 80, syn, 50);
    let rec = tracker.update(&p_old);
    assert_eq!(rec.last_seen_us, 10_000_000);

    // Exact idle timeout boundary (== 10s) keeps flow alive
    assert_eq!(tracker.evict_expired(20_000_000), 0);
    // 1us past boundary evicts it
    assert_eq!(tracker.evict_expired(20_000_001), 1);
    assert_eq!(tracker.active_flows(), 0);

    // Capacity clamped to 1
    tracker.update(&p1);
    let p2 = tcp_pkt(11_000_000, [10, 0, 0, 3], [10, 0, 0, 4], 2000, 443, syn, 60);
    tracker.update(&p2);
    assert_eq!(tracker.active_flows(), 1);
    assert_eq!(tracker.total_flows_seen(), 3);
}

// ---------- Detector memory-bounds & edge-case tests ----------

#[test]
fn port_scan_bounds_memory_refires_and_detects_fin_null_scans() {
    let mut detector = PortScanDetector::new(3, 10).with_max_entries(5);
    let mut tracker = FlowTracker::new(60, 100);
    let syn = TcpFlags {
        syn: true,
        ..Default::default()
    };

    // Exceed max_entries with many unique (src, dst) pairs
    for i in 0..25u8 {
        let pkt = tcp_pkt(
            1_000_000 + i as u64 * 1_000,
            [10, 0, 0, i],
            [10, 0, 1, 1],
            40000,
            80,
            syn,
            54,
        );
        let flow = tracker.update(&pkt);
        let _ = detector.inspect(&pkt, flow);
    }
    assert!(detector.tracked_pairs() <= 5);

    // FIN scan triggers and re-fires after window expires
    let fin = TcpFlags {
        fin: true,
        ..Default::default()
    };
    let mut alerts = 0;
    for port in 1..=3u16 {
        let pkt = tcp_pkt(
            2_000_000,
            [192, 168, 1, 9],
            [10, 0, 2, 1],
            50000 + port,
            port,
            fin,
            54,
        );
        let flow = tracker.update(&pkt);
        if detector.inspect(&pkt, flow).is_some() {
            alerts += 1;
        }
    }
    assert_eq!(alerts, 1);

    // After window expires (10s + 1us), new scan re-fires
    let mut refired = 0;
    for port in 10..=12u16 {
        let pkt = tcp_pkt(
            13_000_001,
            [192, 168, 1, 9],
            [10, 0, 2, 1],
            50000 + port,
            port,
            TcpFlags::default(),
            54,
        );
        let flow = tracker.update(&pkt);
        if detector.inspect(&pkt, flow).is_some() {
            refired += 1;
        }
    }
    assert_eq!(refired, 1);
}

#[test]
fn syn_flood_bounds_targets_and_deque_and_handles_out_of_order() {
    let mut detector = SynFloodDetector::new(5, 10).with_max_entries(4);
    let mut tracker = FlowTracker::new(60, 100);
    let syn = TcpFlags {
        syn: true,
        ..Default::default()
    };

    // Many unique destination IPs stay bounded
    for i in 0..20u8 {
        let pkt = tcp_pkt(
            1_000_000 + i as u64 * 1_000,
            [198, 51, 100, 1],
            [10, 0, 0, i],
            40000,
            80,
            syn,
            54,
        );
        let flow = tracker.update(&pkt);
        let _ = detector.inspect(&pkt, flow);
    }
    assert!(detector.tracked_targets() <= 4);

    // High-rate flood during cooldown keeps per-target queue capped at syn_threshold (5)
    let target = IpAddr::from([10, 9, 9, 9]);
    let mut alerts = 0;
    for i in 0..500u64 {
        let pkt = tcp_pkt(
            5_000_000 + i * 1_000,
            [198, 51, 100, (i % 250) as u8],
            [10, 9, 9, 9],
            30000 + (i % 1000) as u16,
            80,
            syn,
            54,
        );
        let flow = tracker.update(&pkt);
        if detector.inspect(&pkt, flow).is_some() {
            alerts += 1;
        }
    }
    assert_eq!(alerts, 1);
    assert!(detector.tracked_syns_for(target) <= 5);

    // Out-of-order older packet inside window does not panic or inflate queue
    let ooo = tcp_pkt(
        5_100_000,
        [198, 51, 100, 77],
        [10, 9, 9, 9],
        31234,
        80,
        syn,
        54,
    );
    let flow = tracker.update(&ooo);
    assert!(detector.inspect(&ooo, flow).is_none());
    assert!(detector.tracked_syns_for(target) <= 5);

    // After cooldown expires (>10s after alert at 5_004_000), a new burst re-fires
    let mut refired = 0;
    for i in 0..5u64 {
        let pkt = tcp_pkt(
            20_000_000 + i * 1000,
            [198, 51, 100, 2],
            [10, 9, 9, 9],
            41000 + i as u16,
            80,
            syn,
            54,
        );
        let flow = tracker.update(&pkt);
        if detector.inspect(&pkt, flow).is_some() {
            refired += 1;
        }
    }
    assert_eq!(refired, 1);
}

#[test]
fn exfiltration_bounds_alerted_flows_supports_ttl_reuse_and_guards_nan() {
    let mut nan_det = DataExfiltrationDetector::new(100, f64::NAN);
    let mut tracker = FlowTracker::new(60, 100);
    let p = tcp_pkt(
        1_000_000,
        [10, 0, 0, 1],
        [203, 0, 113, 1],
        50000,
        443,
        TcpFlags::default(),
        500,
    );
    let flow = tracker.update(&p);
    assert!(nan_det.inspect(&p, flow).is_none());

    let mut detector = DataExfiltrationDetector::new(100, 2.0).with_limits(3, 5);
    // Trigger 10 distinct flows from distinct hosts -> tracked_alerted_flows capped at 3
    for i in 0..10u16 {
        let pkt = tcp_pkt(
            1_000_000 + i as u64 * 10_000,
            [10, 0, 0, (i + 1) as u8],
            [203, 0, 113, 1],
            50000 + i,
            443,
            TcpFlags::default(),
            200,
        );
        let flow = tracker.update(&pkt);
        assert!(detector.inspect(&pkt, flow).is_some());
    }
    assert!(detector.tracked_alerted_flows() <= 3);

    // Same 5-tuple suppressed within TTL (5s), re-alerts after TTL expires
    let last_pkt = tcp_pkt(
        1_200_000,
        [10, 0, 0, 10],
        [203, 0, 113, 1],
        50009,
        443,
        TcpFlags::default(),
        200,
    );
    let flow = tracker.update(&last_pkt);
    assert!(detector.inspect(&last_pkt, flow).is_none());

    let reused_pkt = tcp_pkt(
        7_000_000,
        [10, 0, 0, 10],
        [203, 0, 113, 1],
        50009,
        443,
        TcpFlags::default(),
        200,
    );
    let flow = tracker.update(&reused_pkt);
    assert!(detector.inspect(&reused_pkt, flow).is_some());
}

#[test]
fn dns_tunneling_edge_cases() {
    assert_eq!(shannon_entropy(""), 0.0);

    let mut nan_det = DnsTunnelingDetector::new(10, f64::NAN);
    let mut tracker = FlowTracker::new(60, 100);
    let pkt = ParsedPacket {
        timestamp_us: 1_000_000,
        src_ip: IpAddr::from([192, 168, 1, 10]),
        dst_ip: IpAddr::from([8, 8, 8, 8]),
        src_port: 55000,
        dst_port: 53,
        protocol: Protocol::Udp,
        payload_len: 60,
        total_len: 102,
        dns_query: Some("a9f3k2m8x7q1p4z6w0v5b2n8c4r7t1y3.com".to_string()),
        ..Default::default()
    };
    let flow = tracker.update(&pkt);
    assert!(nan_det.inspect(&pkt, flow).is_none());

    // 2-label domain works cleanly without panic
    let mut det = DnsTunnelingDetector::new(20, 3.5);
    assert!(det.inspect(&pkt, flow).is_some());
}

// ---------- PCAPNG edge cases ----------

const PCAPNG_SHB: u32 = 0x0a0d_0d0a;
const PCAPNG_IDB: u32 = 0x0000_0001;
const PCAPNG_SPB: u32 = 0x0000_0003;
const PCAPNG_EPB: u32 = 0x0000_0006;
const PCAPNG_BOM_LE: u32 = 0x1a2b_3c4d;
const PCAPNG_BOM_BE: u32 = 0x4d3c_2b1a;
const PCAPNG_OPT_TSRESOL: u16 = 9;
const PCAPNG_OPT_TSOFFSET: u16 = 14;

fn write_u16_end(buf: &mut Vec<u8>, v: u16, be: bool) {
    if be {
        buf.extend_from_slice(&v.to_be_bytes());
    } else {
        buf.extend_from_slice(&v.to_le_bytes());
    }
}

fn write_u32_end(buf: &mut Vec<u8>, v: u32, be: bool) {
    if be {
        buf.extend_from_slice(&v.to_be_bytes());
    } else {
        buf.extend_from_slice(&v.to_le_bytes());
    }
}

fn write_i64_end(buf: &mut Vec<u8>, v: i64, be: bool) {
    if be {
        buf.extend_from_slice(&v.to_be_bytes());
    } else {
        buf.extend_from_slice(&v.to_le_bytes());
    }
}

fn push_pcapng_shb(buf: &mut Vec<u8>, be: bool) {
    let total_len = 28u32;
    buf.extend_from_slice(&PCAPNG_SHB.to_le_bytes());
    write_u32_end(buf, total_len, be);
    buf.extend_from_slice(&(if be { PCAPNG_BOM_BE } else { PCAPNG_BOM_LE }).to_le_bytes());
    write_u16_end(buf, 1, be);
    write_u16_end(buf, 0, be);
    write_i64_end(buf, -1, be);
    write_u32_end(buf, total_len, be);
}

fn push_pcapng_idb(
    buf: &mut Vec<u8>,
    link_type: u16,
    snaplen: u32,
    opts: &[(u16, &[u8])],
    be: bool,
) {
    let mut opt_bytes = Vec::new();
    for (code, val) in opts {
        write_u16_end(&mut opt_bytes, *code, be);
        write_u16_end(&mut opt_bytes, val.len() as u16, be);
        opt_bytes.extend_from_slice(val);
        while opt_bytes.len() % 4 != 0 {
            opt_bytes.push(0);
        }
    }
    if !opts.is_empty() {
        write_u32_end(&mut opt_bytes, 0, be); // opt_endofopt
    }
    let total_len = (12 + 8 + opt_bytes.len()) as u32;
    write_u32_end(buf, PCAPNG_IDB, be);
    write_u32_end(buf, total_len, be);
    write_u16_end(buf, link_type, be);
    write_u16_end(buf, 0, be);
    write_u32_end(buf, snaplen, be);
    buf.extend_from_slice(&opt_bytes);
    write_u32_end(buf, total_len, be);
}

fn push_pcapng_epb(
    buf: &mut Vec<u8>,
    iface_id: u32,
    raw_ts: u64,
    cap_data: &[u8],
    orig_len: u32,
    be: bool,
) {
    let padded_len = (cap_data.len() + 3) & !3;
    let total_len = (12 + 20 + padded_len) as u32;
    write_u32_end(buf, PCAPNG_EPB, be);
    write_u32_end(buf, total_len, be);
    write_u32_end(buf, iface_id, be);
    write_u32_end(buf, (raw_ts >> 32) as u32, be);
    write_u32_end(buf, raw_ts as u32, be);
    write_u32_end(buf, cap_data.len() as u32, be);
    write_u32_end(buf, orig_len, be);
    buf.extend_from_slice(cap_data);
    buf.resize(buf.len() + (padded_len - cap_data.len()), 0);
    write_u32_end(buf, total_len, be);
}

fn push_pcapng_spb(buf: &mut Vec<u8>, data: &[u8], orig_len: u32, be: bool) {
    let padded_len = (data.len() + 3) & !3;
    let total_len = (12 + 4 + padded_len) as u32;
    write_u32_end(buf, PCAPNG_SPB, be);
    write_u32_end(buf, total_len, be);
    write_u32_end(buf, orig_len, be);
    buf.extend_from_slice(data);
    buf.resize(buf.len() + (padded_len - data.len()), 0);
    write_u32_end(buf, total_len, be);
}

#[test]
fn pcapng_reads_shb_idb_epb_and_spb_with_snaplen_and_padding() {
    let mut buf = Vec::new();
    push_pcapng_shb(&mut buf, false);
    push_pcapng_idb(&mut buf, 1, 6, &[], false);
    // EPB with 5-byte payload (padded to 8)
    push_pcapng_epb(&mut buf, 0, 12_345_678, b"hello", 5, false);
    // SPB with orig_len=10 > snaplen=6 -> captured bytes = 6 (padded to 8)
    push_pcapng_spb(&mut buf, b"abcdef", 10, false);

    let mut reader = PcapFileReader::new(Cursor::new(buf)).expect("pcapng reader");
    let p1 = reader.next_packet().unwrap().expect("epb");
    assert_eq!(p1.timestamp_us, 12_345_678);
    assert_eq!(p1.data, b"hello");

    let p2 = reader.next_packet().unwrap().expect("spb");
    assert_eq!(p2.timestamp_us, 0);
    assert_eq!(p2.data, b"abcdef");

    assert!(reader.next_packet().unwrap().is_none());
}

#[test]
fn pcapng_supports_be_base2_tsresol_and_le_tsoffset_across_sections() {
    let mut buf = Vec::new();
    // Section 1: Big-endian, base-2 tsresol = 1024 ticks/sec (0x80 | 10).
    push_pcapng_shb(&mut buf, true);
    push_pcapng_idb(
        &mut buf,
        1,
        65_535,
        &[(PCAPNG_OPT_TSRESOL, &[0x80 | 10])],
        true,
    );
    // 10.5 seconds = 10 * 1024 + 512 ticks -> 10_500_000 us.
    push_pcapng_epb(&mut buf, 0, 10 * 1024 + 512, b"be", 2, true);

    // Section 2: Little-endian, base-10 tsresol = 3 (ms), tsoffset = 42s.
    push_pcapng_shb(&mut buf, false);
    let offset_bytes = 42i64.to_le_bytes();
    push_pcapng_idb(
        &mut buf,
        1,
        65_535,
        &[
            (PCAPNG_OPT_TSRESOL, &[3]),
            (PCAPNG_OPT_TSOFFSET, &offset_bytes),
        ],
        false,
    );
    // 1_500 ms + 42 s = 43_500_000 us.
    push_pcapng_epb(&mut buf, 0, 1_500, b"le", 2, false);

    // Negative offset clamps safely at 0.
    let neg_offset = (-100i64).to_le_bytes();
    push_pcapng_idb(
        &mut buf,
        1,
        65_535,
        &[
            (PCAPNG_OPT_TSRESOL, &[3]),
            (PCAPNG_OPT_TSOFFSET, &neg_offset),
        ],
        false,
    );
    push_pcapng_epb(&mut buf, 1, 500, b"cl", 2, false);

    let mut reader = PcapFileReader::new(Cursor::new(buf)).expect("pcapng reader");
    let p1 = reader.next_packet().unwrap().expect("p1");
    assert_eq!(p1.timestamp_us, 10_500_000);
    assert_eq!(p1.data, b"be");

    let p2 = reader.next_packet().unwrap().expect("p2");
    assert_eq!(p2.timestamp_us, 43_500_000);
    assert_eq!(p2.data, b"le");

    let p3 = reader.next_packet().unwrap().expect("p3");
    assert_eq!(p3.timestamp_us, 0);
    assert_eq!(p3.data, b"cl");

    assert!(reader.next_packet().unwrap().is_none());
}

#[test]
fn pcapng_rejects_bad_bom_truncated_blocks_and_trailing_length_mismatch() {
    // Bad BOM in SHB.
    let mut bad_bom = Vec::new();
    bad_bom.extend_from_slice(&PCAPNG_SHB.to_le_bytes());
    bad_bom.extend_from_slice(&28u32.to_le_bytes());
    bad_bom.extend_from_slice(&0xdead_beefu32.to_le_bytes());
    let err = PcapFileReader::new(Cursor::new(bad_bom)).err().unwrap();
    assert!(matches!(err, CaptureError::InvalidMagic(0xdead_beef)));

    // Truncated SHB.
    let mut trunc_shb = Vec::new();
    push_pcapng_shb(&mut trunc_shb, false);
    trunc_shb.truncate(20);
    let err = PcapFileReader::new(Cursor::new(trunc_shb)).err().unwrap();
    assert!(matches!(err, CaptureError::Truncated));

    // SHB trailing length mismatch.
    let mut bad_shb_tail = Vec::new();
    push_pcapng_shb(&mut bad_shb_tail, false);
    let len = bad_shb_tail.len();
    bad_shb_tail[len - 4..].copy_from_slice(&32u32.to_le_bytes());
    assert!(PcapFileReader::new(Cursor::new(bad_shb_tail)).is_err());

    // Truncated EPB body.
    let mut trunc_epb = Vec::new();
    push_pcapng_shb(&mut trunc_epb, false);
    push_pcapng_idb(&mut trunc_epb, 1, 65_535, &[], false);
    let epb_start = trunc_epb.len();
    push_pcapng_epb(&mut trunc_epb, 0, 1_000, b"hello", 5, false);
    trunc_epb.truncate(epb_start + 16);
    let mut reader = PcapFileReader::new(Cursor::new(trunc_epb)).unwrap();
    assert!(matches!(
        reader.next_packet().unwrap_err(),
        CaptureError::Truncated
    ));

    // EPB trailing length mismatch.
    let mut bad_epb_tail = Vec::new();
    push_pcapng_shb(&mut bad_epb_tail, false);
    push_pcapng_idb(&mut bad_epb_tail, 1, 65_535, &[], false);
    push_pcapng_epb(&mut bad_epb_tail, 0, 1_000, b"hello", 5, false);
    let len = bad_epb_tail.len();
    bad_epb_tail[len - 4..].copy_from_slice(&12u32.to_le_bytes());
    let mut reader = PcapFileReader::new(Cursor::new(bad_epb_tail)).unwrap();
    assert!(reader.next_packet().is_err());

    // EPB orig_len < cap_len.
    let mut bad_orig = Vec::new();
    push_pcapng_shb(&mut bad_orig, false);
    push_pcapng_idb(&mut bad_orig, 1, 65_535, &[], false);
    push_pcapng_epb(&mut bad_orig, 0, 1_000, b"hello", 2, false);
    let mut reader = PcapFileReader::new(Cursor::new(bad_orig)).unwrap();
    assert!(reader.next_packet().is_err());

    // Invalid tsresol length (!= 1) and out-of-range base-10 (> 18).
    let mut bad_tsresol = Vec::new();
    push_pcapng_shb(&mut bad_tsresol, false);
    push_pcapng_idb(
        &mut bad_tsresol,
        1,
        65_535,
        &[(PCAPNG_OPT_TSRESOL, &[9, 9])],
        false,
    );
    let mut reader = PcapFileReader::new(Cursor::new(bad_tsresol)).unwrap();
    assert!(reader.next_packet().is_err());

    let mut bad_tsoffset = Vec::new();
    push_pcapng_shb(&mut bad_tsoffset, false);
    push_pcapng_idb(
        &mut bad_tsoffset,
        1,
        65_535,
        &[(PCAPNG_OPT_TSOFFSET, &[0, 0, 0, 0])],
        false,
    );
    let mut reader = PcapFileReader::new(Cursor::new(bad_tsoffset)).unwrap();
    assert!(reader.next_packet().is_err());

    // Non-multiple-of-4 block length.
    let mut unaligned = Vec::new();
    push_pcapng_shb(&mut unaligned, false);
    unaligned.extend_from_slice(&PCAPNG_EPB.to_le_bytes());
    unaligned.extend_from_slice(&37u32.to_le_bytes());
    let mut reader = PcapFileReader::new(Cursor::new(unaligned)).unwrap();
    assert!(reader.next_packet().is_err());
}

#[test]
fn pcapng_skips_non_ethernet_packets_and_counts_them() {
    let mut buf = Vec::new();
    push_pcapng_shb(&mut buf, false);
    push_pcapng_idb(&mut buf, 101, 65_535, &[], false); // Raw IP
    push_pcapng_epb(&mut buf, 0, 1_000, b"rawip", 5, false);
    push_pcapng_spb(&mut buf, b"raw2", 4, false);

    let mut reader = PcapFileReader::new(Cursor::new(buf)).unwrap();
    assert!(reader.next_packet().unwrap().is_none());
    assert_eq!(reader.skipped_non_ethernet(), 2);
}
