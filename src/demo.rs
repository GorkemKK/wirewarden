use std::path::Path;

use etherparse::PacketBuilder;

use crate::capture::pcap_file::PcapFileWriter;
use crate::capture::{CaptureError, PacketSource, RawPacket};

const SRC_MAC: [u8; 6] = [0xA4, 0x5E, 0x60, 0x11, 0x22, 0x33]; // Apple OUI (demo)
const DST_MAC: [u8; 6] = [0x50, 0xC7, 0xBF, 0x44, 0x55, 0x66]; // TP-Link OUI (demo)

const BENIGN_DOMAINS: [&str; 3] = ["www.rust-lang.org", "github.com", "docs.rs"];
const DNS_TUNNEL_SAMPLES: [&str; 6] = [
    "a9f3k2m8x7q1p4z6w0v5b2n8c4r7t1y3u6i9o2l5.exfil.example.com",
    "b8e4j1n9y6r2q5a7x1w4c3m9d5s8u2z6t0k3p7l4.exfil.example.com",
    "c7d5h0l2z5t3p6b8y2v3e4k0f6q9w1x4a8m2n5r9.exfil.example.com",
    "d6c9g1k3a4s5o7c9z3u2f5j1g7p0v2y8b4l6q3w1.exfil.example.com",
    "e5b8f2j4b3r6n8d0a4t1g6h2h8o9u3z7c5k1p4x2.exfil.example.com",
    "f4a7e3i5c2q7m9e1b5s0h7i3i9n8t4a6d2j0o5y3.exfil.example.com",
];
const EXFIL_CHUNK_COUNT: usize = 460;
const EXFIL_CHUNK_LEN: usize = 60_000;

fn build_dhcp_request(hostname: &str) -> Vec<u8> {
    let mut payload = vec![0u8; 236];
    payload[0] = 1; // BOOTREQUEST
    payload.extend_from_slice(&[99, 130, 83, 99]); // magic cookie
    payload.extend_from_slice(&[53, 1, 3]); // DHCPREQUEST
    payload.push(12); // Host Name
    payload.push(hostname.len() as u8);
    payload.extend_from_slice(hostname.as_bytes());
    payload.push(255); // End
    payload
}

fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let host = sni.as_bytes();
    let mut sni_ext = Vec::new();
    let list_len = (1 + 2 + host.len()) as u16;
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00); // host_name
    sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(host);

    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name
    exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext);

    let mut ch_body = Vec::new();
    ch_body.extend_from_slice(&[0x03, 0x03]);
    ch_body.extend_from_slice(&[0x22; 32]);
    ch_body.push(0);
    ch_body.extend_from_slice(&2u16.to_be_bytes());
    ch_body.extend_from_slice(&[0x13, 0x01]);
    ch_body.push(1);
    ch_body.push(0);
    ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&exts);

    let mut hs = Vec::new();
    hs.push(0x01);
    let ch_len = ch_body.len() as u32;
    hs.push(((ch_len >> 16) & 0xFF) as u8);
    hs.push(((ch_len >> 8) & 0xFF) as u8);
    hs.push((ch_len & 0xFF) as u8);
    hs.extend_from_slice(&ch_body);

    let mut rec = Vec::new();
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn build_udp_dhcp_frame(src_ip: [u8; 4], hostname: &str) -> Result<Vec<u8>, CaptureError> {
    let dhcp = build_dhcp_request(hostname);
    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ipv4(src_ip, [255, 255, 255, 255], 64)
        .udp(68, 67);
    let mut frame = Vec::with_capacity(builder.size(dhcp.len()));
    builder
        .write(&mut frame, &dhcp)
        .map_err(|e| CaptureError::Live(e.to_string()))?;
    Ok(frame)
}

fn build_dns_query(domain: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&0xCAFEu16.to_be_bytes()); // TXID
    payload.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query
    payload.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    payload.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    payload.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    payload.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in domain.split('.') {
        payload.push(label.len() as u8);
        payload.extend_from_slice(label.as_bytes());
    }
    payload.push(0);
    payload.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    payload.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    payload
}

fn build_tcp_syn_frame(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
) -> Result<Vec<u8>, CaptureError> {
    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ipv4(src_ip, dst_ip, 64)
        .tcp(src_port, dst_port, 1_000, 64_240)
        .syn();
    let mut frame = Vec::with_capacity(builder.size(0));
    builder
        .write(&mut frame, &[])
        .map_err(|e| CaptureError::Live(e.to_string()))?;
    Ok(frame)
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_data_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    payload: &[u8],
) -> Result<Vec<u8>, CaptureError> {
    let builder = PacketBuilder::ethernet2(src_mac, dst_mac)
        .ipv4(src_ip, dst_ip, 64)
        .tcp(src_port, dst_port, seq, 64_240)
        .ack(ack)
        .psh();
    let mut frame = Vec::with_capacity(builder.size(payload.len()));
    builder
        .write(&mut frame, payload)
        .map_err(|e| CaptureError::Live(e.to_string()))?;
    Ok(frame)
}

fn build_udp_dns_frame(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    domain: &str,
) -> Result<Vec<u8>, CaptureError> {
    let dns = build_dns_query(domain);
    let builder = PacketBuilder::ethernet2(SRC_MAC, DST_MAC)
        .ipv4(src_ip, dst_ip, 64)
        .udp(src_port, 53);
    let mut frame = Vec::with_capacity(builder.size(dns.len()));
    builder
        .write(&mut frame, &dns)
        .map_err(|e| CaptureError::Live(e.to_string()))?;
    Ok(frame)
}

#[derive(Debug, Clone, Copy)]
enum DemoStep {
    BenignDns(usize),
    HttpsSyn,
    HttpsReq,
    HttpsResp(usize),
    PortScan(u16),
    DnsTunnel(usize),
    ExfilDhcp,
    ExfilSyn,
    ExfilClientHello,
    ExfilServerAck,
    ExfilData(usize),
    Done,
}

/// Streaming synthetic demo packet source implementing [`PacketSource`].
/// Yields the exact same packets as [`generate_demo_pcap`] without buffering
/// the entire ~26.3 MiB capture in memory or writing to disk.
pub struct DemoPacketSource {
    ts: u64,
    step: DemoStep,
    emitted: usize,
    https_cseq: u32,
    https_sseq: u32,
    exfil_cseq: u32,
    exfil_sseq: u32,
    exfil_chunk: Vec<u8>,
}

impl Default for DemoPacketSource {
    fn default() -> Self {
        Self::new()
    }
}

impl DemoPacketSource {
    pub fn new() -> Self {
        let start_ts = chrono::Utc::now()
            .timestamp_micros()
            .max(1_700_000_000_000_000) as u64;
        Self::with_start_timestamp_us(start_ts)
    }

    pub fn with_start_timestamp_us(start_ts_us: u64) -> Self {
        Self {
            ts: start_ts_us,
            step: DemoStep::BenignDns(0),
            emitted: 0,
            https_cseq: 1_000,
            https_sseq: 1_000,
            exfil_cseq: 1_000,
            exfil_sseq: 1_000,
            exfil_chunk: vec![0xAAu8; EXFIL_CHUNK_LEN],
        }
    }
}

impl PacketSource for DemoPacketSource {
    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        let timestamp_us = self.ts;
        let data = match self.step {
            DemoStep::BenignDns(idx) => {
                let frame = build_udp_dns_frame(
                    [192, 168, 1, 10],
                    [8, 8, 8, 8],
                    51_000 + self.emitted as u16,
                    BENIGN_DOMAINS[idx],
                )?;
                self.ts += 50_000;
                self.step = if idx + 1 < BENIGN_DOMAINS.len() {
                    DemoStep::BenignDns(idx + 1)
                } else {
                    DemoStep::HttpsSyn
                };
                frame
            }
            DemoStep::HttpsSyn => {
                let frame =
                    build_tcp_syn_frame([192, 168, 1, 10], [93, 184, 216, 34], 52_000, 443)?;
                self.https_cseq = self.https_cseq.wrapping_add(1);
                self.ts += 10_000;
                self.step = DemoStep::HttpsReq;
                frame
            }
            DemoStep::HttpsReq => {
                let req = [0x17u8; 300];
                let frame = build_tcp_data_frame(
                    SRC_MAC,
                    DST_MAC,
                    [192, 168, 1, 10],
                    [93, 184, 216, 34],
                    52_000,
                    443,
                    self.https_cseq,
                    self.https_sseq,
                    &req,
                )?;
                self.https_cseq = self.https_cseq.wrapping_add(req.len() as u32);
                self.ts += 10_000;
                self.step = DemoStep::HttpsResp(0);
                frame
            }
            DemoStep::HttpsResp(idx) => {
                let resp_chunk = [0x42u8; 1200];
                let frame = build_tcp_data_frame(
                    DST_MAC,
                    SRC_MAC,
                    [93, 184, 216, 34],
                    [192, 168, 1, 10],
                    443,
                    52_000,
                    self.https_sseq,
                    self.https_cseq,
                    &resp_chunk,
                )?;
                self.https_sseq = self.https_sseq.wrapping_add(resp_chunk.len() as u32);
                self.ts += 10_000;
                self.step = if idx + 1 < 4 {
                    DemoStep::HttpsResp(idx + 1)
                } else {
                    DemoStep::PortScan(0)
                };
                frame
            }
            DemoStep::PortScan(i) => {
                let frame = build_tcp_syn_frame(
                    [192, 168, 1, 50],
                    [10, 0, 0, 10],
                    45_000 + i,
                    20 + i,
                )?;
                self.ts += 40_000;
                self.step = if i + 1 < 25 {
                    DemoStep::PortScan(i + 1)
                } else {
                    DemoStep::DnsTunnel(0)
                };
                frame
            }
            DemoStep::DnsTunnel(idx) => {
                let frame = build_udp_dns_frame(
                    [192, 168, 1, 77],
                    [8, 8, 8, 8],
                    55_555 + idx as u16,
                    DNS_TUNNEL_SAMPLES[idx],
                )?;
                self.ts += 250_000;
                self.step = if idx + 1 < DNS_TUNNEL_SAMPLES.len() {
                    DemoStep::DnsTunnel(idx + 1)
                } else {
                    DemoStep::ExfilDhcp
                };
                frame
            }
            DemoStep::ExfilDhcp => {
                let frame = build_udp_dhcp_frame([192, 168, 1, 88], "Office-Laptop")?;
                self.ts += 10_000;
                self.step = DemoStep::ExfilSyn;
                frame
            }
            DemoStep::ExfilSyn => {
                let frame =
                    build_tcp_syn_frame([192, 168, 1, 88], [203, 0, 113, 42], 60_001, 443)?;
                self.exfil_cseq = self.exfil_cseq.wrapping_add(1);
                self.ts += 10_000;
                self.step = DemoStep::ExfilClientHello;
                frame
            }
            DemoStep::ExfilClientHello => {
                let client_hello = build_tls_client_hello("drive.google.com");
                let frame = build_tcp_data_frame(
                    SRC_MAC,
                    DST_MAC,
                    [192, 168, 1, 88],
                    [203, 0, 113, 42],
                    60_001,
                    443,
                    self.exfil_cseq,
                    self.exfil_sseq,
                    &client_hello,
                )?;
                self.exfil_cseq = self.exfil_cseq.wrapping_add(client_hello.len() as u32);
                self.ts += 10_000;
                self.step = DemoStep::ExfilServerAck;
                frame
            }
            DemoStep::ExfilServerAck => {
                let server_ack = b"OK";
                let frame = build_tcp_data_frame(
                    DST_MAC,
                    SRC_MAC,
                    [203, 0, 113, 42],
                    [192, 168, 1, 88],
                    443,
                    60_001,
                    self.exfil_sseq,
                    self.exfil_cseq,
                    server_ack,
                )?;
                self.exfil_sseq = self.exfil_sseq.wrapping_add(server_ack.len() as u32);
                self.ts += 10_000;
                self.step = DemoStep::ExfilData(0);
                frame
            }
            DemoStep::ExfilData(idx) => {
                let frame = build_tcp_data_frame(
                    SRC_MAC,
                    DST_MAC,
                    [192, 168, 1, 88],
                    [203, 0, 113, 42],
                    60_001,
                    443,
                    self.exfil_cseq,
                    self.exfil_sseq,
                    &self.exfil_chunk,
                )?;
                self.exfil_cseq = self.exfil_cseq.wrapping_add(self.exfil_chunk.len() as u32);
                self.ts += 1_000;
                self.step = if idx + 1 < EXFIL_CHUNK_COUNT {
                    DemoStep::ExfilData(idx + 1)
                } else {
                    DemoStep::Done
                };
                frame
            }
            DemoStep::Done => return Ok(None),
        };

        self.emitted += 1;
        Ok(Some(RawPacket { timestamp_us, data }))
    }
}

/// Generates a synthetic demo `.pcap` (timestamped from `Utc::now()`) containing benign traffic and three distinct attack scenarios:
/// 1. Vertical TCP SYN port scan (25 unique ports)
/// 2. Repeated high-entropy DNS tunneling queries (6 unique subdomains)
/// 3. Large asymmetric outbound data transfer (~26.3 MiB)
pub fn generate_demo_pcap(output: impl AsRef<Path>) -> Result<usize, CaptureError> {
    let mut writer = PcapFileWriter::create(output)?;
    write_demo_packets(&mut writer)
}

/// Generates the same synthetic demo `.pcap` entirely in memory for web API quick tests.
pub fn generate_demo_pcap_bytes() -> Result<(Vec<u8>, usize), CaptureError> {
    let mut bytes = Vec::new();
    let count = {
        let mut writer = PcapFileWriter::new(&mut bytes)?;
        write_demo_packets(&mut writer)?
    };
    Ok((bytes, count))
}

fn write_demo_packets<W: std::io::Write>(
    writer: &mut PcapFileWriter<W>,
) -> Result<usize, CaptureError> {
    let mut source = DemoPacketSource::new();
    let mut count = 0usize;
    while let Some(pkt) = source.next_packet()? {
        writer.write_packet(pkt.timestamp_us, &pkt.data)?;
        count += 1;
    }
    writer.flush()?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_packet_source_matches_generated_pcap_count() {
        let mut source = DemoPacketSource::with_start_timestamp_us(1_700_000_000_000_000);
        let mut streamed = 0usize;
        while let Some(pkt) = source.next_packet().unwrap() {
            assert!(!pkt.data.is_empty());
            streamed += 1;
        }
        let (_bytes, written) = generate_demo_pcap_bytes().unwrap();
        assert_eq!(streamed, written);
        assert_eq!(streamed, 3 + 1 + 1 + 4 + 25 + 6 + 1 + 1 + 1 + 1 + EXFIL_CHUNK_COUNT);
    }
}
