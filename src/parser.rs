use std::net::{IpAddr, Ipv4Addr};

use etherparse::{LinkSlice, NetSlice, SlicedPacket, TransportSlice};
use serde::{Deserialize, Serialize};

use crate::capture::RawPacket;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Protocol::Tcp => write!(f, "TCP"),
            Protocol::Udp => write!(f, "UDP"),
            Protocol::Icmp => write!(f, "ICMP"),
            Protocol::Other(n) => write!(f, "PROTO({n})"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpFlags {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub psh: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPacket {
    pub timestamp_us: u64,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: Protocol,
    pub payload_len: usize,
    pub total_len: usize,
    pub tcp_flags: Option<TcpFlags>,
    pub dns_query: Option<String>,
    pub src_mac: Option<[u8; 6]>,
    pub dst_mac: Option<[u8; 6]>,
    pub tls_sni: Option<String>,
    pub device_hostname: Option<String>,
}

impl Default for ParsedPacket {
    fn default() -> Self {
        Self {
            timestamp_us: 0,
            src_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            dst_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            src_port: 0,
            dst_port: 0,
            protocol: Protocol::Tcp,
            payload_len: 0,
            total_len: 0,
            tcp_flags: None,
            dns_query: None,
            src_mac: None,
            dst_mac: None,
            tls_sni: None,
            device_hostname: None,
        }
    }
}

/// Parses a raw Ethernet frame into a normalized `ParsedPacket`.
/// Returns `None` for non-IP or malformed frames.
pub fn parse_ethernet_packet(raw: &RawPacket) -> Option<ParsedPacket> {
    let sliced = SlicedPacket::from_ethernet(&raw.data).ok()?;

    let (src_mac, dst_mac) = match sliced.link {
        Some(LinkSlice::Ethernet2(eth)) => (Some(eth.source()), Some(eth.destination())),
        _ => (None, None),
    };

    let (src_ip, dst_ip, net_proto, net_payload_len) = match sliced.net? {
        NetSlice::Ipv4(ipv4) => {
            let hdr = ipv4.header();
            (
                IpAddr::V4(hdr.source_addr()),
                IpAddr::V4(hdr.destination_addr()),
                hdr.protocol().0,
                ipv4.payload().payload.len(),
            )
        }
        NetSlice::Ipv6(ipv6) => {
            let hdr = ipv6.header();
            (
                IpAddr::V6(hdr.source_addr()),
                IpAddr::V6(hdr.destination_addr()),
                hdr.next_header().0,
                ipv6.payload().payload.len(),
            )
        }
    };

    let (src_port, dst_port, protocol, payload_len, tcp_flags, dns_query, tls_sni, device_hostname) =
        match sliced.transport {
            Some(TransportSlice::Tcp(tcp)) => {
                let flags = TcpFlags {
                    syn: tcp.syn(),
                    ack: tcp.ack(),
                    fin: tcp.fin(),
                    rst: tcp.rst(),
                    psh: tcp.psh(),
                };
                let dst_port = tcp.destination_port();
                let payload = tcp.payload();
                let dns_query = if dst_port == 53 {
                    parse_tcp_dns_query_name(payload)
                } else {
                    None
                };
                let tls_sni = if !payload.is_empty() && (dst_port == 443 || payload[0] == 0x16) {
                    parse_tls_sni(payload)
                } else {
                    None
                };
                (
                    tcp.source_port(),
                    dst_port,
                    Protocol::Tcp,
                    payload.len(),
                    Some(flags),
                    dns_query,
                    tls_sni,
                    None,
                )
            }
            Some(TransportSlice::Udp(udp)) => {
                let src_port = udp.source_port();
                let dst_port = udp.destination_port();
                let payload = udp.payload();
                let dns_query = if dst_port == 53 {
                    parse_dns_query_name(payload)
                } else {
                    None
                };
                let device_hostname =
                    if src_port == 68 && dst_port == 67 && !src_ip.is_unspecified() {
                        parse_dhcp_hostname(payload)
                    } else if dst_port == 5353 || src_port == 5353 {
                        parse_mdns_hostname(payload)
                    } else {
                        None
                    };
                (
                    src_port,
                    dst_port,
                    Protocol::Udp,
                    payload.len(),
                    None,
                    dns_query,
                    None,
                    device_hostname,
                )
            }
            Some(TransportSlice::Icmpv4(icmp)) => (
                0,
                0,
                Protocol::Icmp,
                icmp.payload().len(),
                None,
                None,
                None,
                None,
            ),
            Some(TransportSlice::Icmpv6(icmp)) => (
                0,
                0,
                Protocol::Icmp,
                icmp.payload().len(),
                None,
                None,
                None,
                None,
            ),
            None => (
                0,
                0,
                Protocol::Other(net_proto),
                net_payload_len,
                None,
                None,
                None,
                None,
            ),
        };

    Some(ParsedPacket {
        timestamp_us: raw.timestamp_us,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        payload_len,
        // Use IP payload length (excludes L2 Ethernet header and trailer padding) for flow byte accounting.
        total_len: net_payload_len,
        tcp_flags,
        dns_query,
        src_mac,
        dst_mac,
        tls_sni,
        device_hostname,
    })
}

/// Parses the first question QNAME from a length-prefixed TCP DNS query payload (RFC 1035 §4.2.2).
pub fn parse_tcp_dns_query_name(payload: &[u8]) -> Option<String> {
    if payload.len() < 14 {
        return None;
    }
    let msg_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    if msg_len < 12 || payload.len() < 2 + msg_len {
        return None;
    }
    parse_dns_query_name(&payload[2..2 + msg_len])
}

/// Safely parses the first question QNAME from a DNS query UDP payload.
/// Rejects malformed headers, responses (QR=1), non-zero OPCODE, compression pointers, or out-of-bounds lengths.
pub fn parse_dns_query_name(payload: &[u8]) -> Option<String> {
    if payload.len() < 12 {
        return None;
    }

    // QR bit (bit 15) and OPCODE (bits 14..11) must be 0 for a standard query.
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    if (flags & 0xF800) != 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut offset = 12;
    let mut labels = Vec::new();
    let mut total_len = 0usize;

    loop {
        if offset >= payload.len() {
            return None;
        }
        let len = payload[offset] as usize;
        offset += 1;

        if len == 0 {
            break;
        }

        // Reject compression pointers / reserved label types (top 2 bits set) and labels > 63 bytes per RFC 1035.
        if (len & 0xC0) != 0 || len > 63 {
            return None;
        }

        if offset + len > payload.len() {
            return None;
        }

        // RFC 1035 max wire length is 255 bytes including the terminating root 0x00 byte.
        total_len += len + 1;
        if total_len > 254 {
            return None;
        }

        let raw_label = &payload[offset..offset + len];
        if raw_label.iter().any(|&b| b < 0x20 || b == 0x7f) {
            return None;
        }
        let decoded = String::from_utf8_lossy(raw_label);
        if decoded.contains('.') {
            labels.push(decoded.replace('.', "\\."));
        } else {
            labels.push(decoded.into_owned());
        }
        offset += len;
    }

    // Ensure QTYPE (2 bytes) and QCLASS (2 bytes) exist.
    if offset + 4 > payload.len() || labels.is_empty() {
        return None;
    }

    Some(labels.join("."))
}

/// Safely extracts the Server Name Indication (SNI) hostname from a TLS ClientHello payload.
pub fn parse_tls_sni(payload: &[u8]) -> Option<String> {
    // TLS record header: type(1)=0x16, version(2), length(2)
    if payload.len() < 5 || payload[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let rec_end = (5 + rec_len).min(payload.len());
    let hs = payload.get(5..rec_end)?;

    // Handshake header: msg_type(1)=0x01 (ClientHello), length(3)
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let mut off: usize = 4;
    // client_version(2) + random(32)
    off = off.checked_add(34)?;
    if off >= hs.len() {
        return None;
    }

    // session_id
    let sid_len = hs[off] as usize;
    off = off.checked_add(1 + sid_len)?;
    if off + 2 > hs.len() {
        return None;
    }

    // cipher_suites
    let cs_len = u16::from_be_bytes([hs[off], hs[off + 1]]) as usize;
    off = off.checked_add(2 + cs_len)?;
    if off >= hs.len() {
        return None;
    }

    // compression_methods
    let comp_len = hs[off] as usize;
    off = off.checked_add(1 + comp_len)?;
    if off + 2 > hs.len() {
        return None;
    }

    // extensions
    let ext_total = u16::from_be_bytes([hs[off], hs[off + 1]]) as usize;
    off += 2;
    let ext_end = off.checked_add(ext_total)?.min(hs.len());

    while off + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[off], hs[off + 1]]);
        let ext_len = u16::from_be_bytes([hs[off + 2], hs[off + 3]]) as usize;
        off += 4;
        if off + ext_len > ext_end {
            return None;
        }

        if ext_type == 0x0000 {
            let sni = &hs[off..off + ext_len];
            if sni.len() < 5 {
                return None;
            }
            let list_len = u16::from_be_bytes([sni[0], sni[1]]) as usize;
            let list_end = (2 + list_len).min(sni.len());
            let mut pos = 2;
            while pos + 3 <= list_end {
                let name_type = sni[pos];
                let name_len = u16::from_be_bytes([sni[pos + 1], sni[pos + 2]]) as usize;
                pos += 3;
                if pos + name_len > list_end {
                    return None;
                }
                if name_type == 0x00 && name_len > 0 && name_len <= 253 {
                    let raw = &sni[pos..pos + name_len];
                    if raw.iter().any(|&b| b < 0x20 || b == 0x7f) {
                        return None;
                    }
                    let host = std::str::from_utf8(raw).ok()?;
                    let trimmed = host.trim().to_ascii_lowercase();
                    if !trimmed.is_empty() && trimmed.is_ascii() {
                        return Some(trimmed);
                    }
                }
                pos += name_len;
            }
            return None;
        }

        off += ext_len;
    }
    None
}

/// Extracts Option 12 (Host Name) from a DHCPv4 BOOTREQUEST UDP payload (client -> server port 67).
pub fn parse_dhcp_hostname(payload: &[u8]) -> Option<String> {
    // DHCP fixed header (236 bytes) + magic cookie (4 bytes)
    if payload.len() < 240 {
        return None;
    }
    // Require op == 1 (BOOTREQUEST) so server replies never misattribute hostnames.
    if payload[0] != 1 {
        return None;
    }
    if payload[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let mut off = 240;
    while off < payload.len() {
        let opt = payload[off];
        off += 1;
        if opt == 255 {
            break; // End option
        }
        if opt == 0 {
            continue; // Pad option
        }
        if off >= payload.len() {
            return None;
        }
        let len = payload[off] as usize;
        off += 1;
        if off + len > payload.len() {
            return None;
        }
        if opt == 12 && len > 0 {
            let raw = std::str::from_utf8(&payload[off..off + len]).ok()?;
            let cleaned: String = raw
                .trim()
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
                .collect();
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
        off += len;
    }
    None
}

/// Reads a DNS name starting at `offset`, safely following RFC 1035 compression pointers
/// with bounded jump depth to prevent loops. Sets `end_offset` to the byte immediately after
/// the name on the wire.
fn read_dns_name_with_compression(payload: &[u8], start: usize) -> Option<(String, usize)> {
    const MAX_POINTER_JUMPS: usize = 16;

    let mut offset = start;
    let mut end_offset = None;
    let mut jumps = 0usize;
    let mut labels = Vec::new();
    let mut total_len = 0usize;

    loop {
        if offset >= payload.len() {
            return None;
        }
        let len = payload[offset] as usize;
        if len == 0 {
            if end_offset.is_none() {
                end_offset = Some(offset + 1);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= payload.len() || jumps >= MAX_POINTER_JUMPS {
                return None;
            }
            if end_offset.is_none() {
                end_offset = Some(offset + 2);
            }
            let ptr = ((len & 0x3F) << 8) | (payload[offset + 1] as usize);
            if ptr >= payload.len() {
                return None;
            }
            offset = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xC0) != 0 || len > 63 || offset + 1 + len > payload.len() {
            return None;
        }
        total_len += len + 1;
        if total_len > 254 {
            return None;
        }
        let raw_label = &payload[offset + 1..offset + 1 + len];
        if raw_label.iter().any(|&b| b < 0x20 || b == 0x7f) {
            return None;
        }
        labels.push(String::from_utf8_lossy(raw_label).into_owned());
        offset += 1 + len;
    }

    if labels.is_empty() {
        return None;
    }
    Some((labels.join("."), end_offset?))
}

/// Extracts a device hostname from an mDNS `.local` response (QR == 1, A/AAAA Answer RR),
/// ignoring queries (QR == 0) and `_service` labels.
pub fn parse_mdns_hostname(payload: &[u8]) -> Option<String> {
    if payload.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    // Require QR == 1 (response) and OPCODE == 0 (standard query response).
    if (flags & 0x8000) == 0 || (flags & 0x7800) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    let ancount = u16::from_be_bytes([payload[6], payload[7]]) as usize;
    if ancount == 0 {
        return None;
    }

    let mut off = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_dns_name_with_compression(payload, off)?;
        off = next.checked_add(4)?; // QTYPE + QCLASS
        if off > payload.len() {
            return None;
        }
    }

    for _ in 0..ancount {
        let (name, next) = read_dns_name_with_compression(payload, off)?;
        if next + 10 > payload.len() {
            return None;
        }
        let rr_type = u16::from_be_bytes([payload[next], payload[next + 1]]);
        let rdlength = u16::from_be_bytes([payload[next + 8], payload[next + 9]]) as usize;
        off = next.checked_add(10)?.checked_add(rdlength)?;
        if off > payload.len() {
            return None;
        }
        // Only attribute from A (1) or AAAA (28) answer records.
        if rr_type == 1 || rr_type == 28 {
            let lower = name.to_ascii_lowercase();
            if let Some(base) = lower.strip_suffix(".local") {
                if !base.is_empty() && !base.starts_with('_') && !base.contains("._") {
                    return Some(base.to_string());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;

    fn build_dns_query_payload(domain: &str) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&0x1234u16.to_be_bytes()); // TXID
        p.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query
        p.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        p.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
        p.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        p.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        for label in domain.split('.') {
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0); // root label
        p.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
        p.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
        p
    }

    #[test]
    fn parses_dns_query_name_valid() {
        let payload = build_dns_query_payload("sub.example.com");
        assert_eq!(
            parse_dns_query_name(&payload).as_deref(),
            Some("sub.example.com")
        );
    }

    #[test]
    fn rejects_dns_response_and_compression_pointer() {
        let mut response = build_dns_query_payload("example.com");
        response[2] |= 0x80; // QR = 1
        assert!(parse_dns_query_name(&response).is_none());

        let mut compressed = build_dns_query_payload("example.com");
        compressed[12] = 0xC0; // pointer
        assert!(parse_dns_query_name(&compressed).is_none());

        assert!(parse_dns_query_name(&[0u8; 5]).is_none());
    }

    #[test]
    fn parses_ethernet_tcp_syn() {
        let builder = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12])
            .ipv4([192, 168, 1, 10], [10, 0, 0, 5], 64)
            .tcp(54321, 443, 1, 64_240)
            .syn();
        let mut data = Vec::with_capacity(builder.size(0));
        builder.write(&mut data, &[]).unwrap();

        let parsed = parse_ethernet_packet(&RawPacket {
            timestamp_us: 42_000,
            data,
        })
        .expect("parsed");

        assert_eq!(parsed.timestamp_us, 42_000);
        assert_eq!(parsed.src_ip, IpAddr::from([192, 168, 1, 10]));
        assert_eq!(parsed.dst_ip, IpAddr::from([10, 0, 0, 5]));
        assert_eq!(parsed.src_port, 54321);
        assert_eq!(parsed.dst_port, 443);
        assert_eq!(parsed.protocol, Protocol::Tcp);
        assert!(parsed.tcp_flags.unwrap().syn);
        assert!(!parsed.tcp_flags.unwrap().ack);
        // IPv4 payload length equals TCP header length (20 bytes), excluding 14B Ethernet + 20B IPv4 headers.
        assert_eq!(parsed.total_len, 20);
        assert_eq!(parsed.payload_len, 0);
    }

    #[test]
    fn total_len_excludes_ethernet_header_and_trailer_padding() {
        let builder = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12])
            .ipv4([192, 168, 1, 10], [10, 0, 0, 5], 64)
            .tcp(54321, 443, 1, 64_240)
            .syn();
        let mut data = Vec::with_capacity(64);
        builder.write(&mut data, &[]).unwrap();
        assert_eq!(data.len(), 54);
        // Pad to minimum 60-byte Ethernet frame.
        data.resize(60, 0);

        let parsed = parse_ethernet_packet(&RawPacket {
            timestamp_us: 1_000,
            data,
        })
        .expect("parsed");

        assert_eq!(parsed.total_len, 20);
        assert_eq!(parsed.payload_len, 0);
    }

    #[test]
    fn parses_ethernet_udp_dns() {
        let dns = build_dns_query_payload("www.rust-lang.org");
        let builder = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12])
            .ipv4([192, 168, 1, 20], [8, 8, 8, 8], 64)
            .udp(55555, 53);
        let mut data = Vec::with_capacity(builder.size(dns.len()));
        builder.write(&mut data, &dns).unwrap();

        let parsed = parse_ethernet_packet(&RawPacket {
            timestamp_us: 99_000,
            data,
        })
        .expect("parsed");

        assert_eq!(parsed.protocol, Protocol::Udp);
        assert_eq!(parsed.dns_query.as_deref(), Some("www.rust-lang.org"));
        assert_eq!(parsed.src_mac, Some([1, 2, 3, 4, 5, 6]));
        assert_eq!(parsed.dst_mac, Some([7, 8, 9, 10, 11, 12]));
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
        ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        ch_body.extend_from_slice(&[0x11; 32]); // random
        ch_body.push(0); // session id len
        ch_body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        ch_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        ch_body.push(1); // compression len
        ch_body.push(0); // null compression
        ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let ch_len = ch_body.len() as u32;
        hs.push(((ch_len >> 16) & 0xFF) as u8);
        hs.push(((ch_len >> 8) & 0xFF) as u8);
        hs.push((ch_len & 0xFF) as u8);
        hs.extend_from_slice(&ch_body);

        let mut rec = Vec::new();
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn parses_tls_sni_from_client_hello() {
        let hello = build_tls_client_hello("Drive.Google.Com");
        assert_eq!(parse_tls_sni(&hello).as_deref(), Some("drive.google.com"));
        assert!(parse_tls_sni(&hello[..10]).is_none());
        assert!(parse_tls_sni(&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00]).is_none());
    }

    #[test]
    fn parses_dhcp_option_12_hostname() {
        let mut pkt = vec![0u8; 236];
        pkt[0] = 1; // BOOTREQUEST
        pkt.extend_from_slice(&[99, 130, 83, 99]); // magic cookie
        pkt.push(53); // DHCP message type
        pkt.push(1);
        pkt.push(3); // Request
        pkt.push(12); // Host Name
        let ascii_name = b"Ofis-Laptop";
        pkt.push(ascii_name.len() as u8);
        pkt.extend_from_slice(ascii_name);
        pkt.push(255); // End
        assert_eq!(parse_dhcp_hostname(&pkt).as_deref(), Some("Ofis-Laptop"));
        pkt[0] = 2; // BOOTREPLY must be ignored
        assert!(parse_dhcp_hostname(&pkt).is_none());
        assert!(parse_dhcp_hostname(&[0u8; 100]).is_none());
    }

    fn build_mdns_response_payload(domain: &str, rr_type: u16, rdata: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&0x0000u16.to_be_bytes()); // TXID
        p.extend_from_slice(&0x8400u16.to_be_bytes()); // QR=1, AA=1 response
        p.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT
        p.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
        p.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        p.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        for label in domain.split('.') {
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&rr_type.to_be_bytes());
        p.extend_from_slice(&0x8001u16.to_be_bytes()); // IN + cache flush
        p.extend_from_slice(&120u32.to_be_bytes()); // TTL
        p.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        p.extend_from_slice(rdata);
        p
    }

    #[test]
    fn parses_mdns_local_hostname_from_responses_only_and_skips_services() {
        let query = build_dns_query_payload("MacBook-Pro.local");
        assert!(parse_mdns_hostname(&query).is_none());

        let resp = build_mdns_response_payload("MacBook-Pro.local", 1, &[192, 168, 1, 25]);
        assert_eq!(parse_mdns_hostname(&resp).as_deref(), Some("macbook-pro"));

        let svc = build_mdns_response_payload("_http._tcp.local", 1, &[192, 168, 1, 25]);
        assert!(parse_mdns_hostname(&svc).is_none());
    }

    #[test]
    fn rejects_control_chars_in_dns_and_sni() {
        let dns = build_dns_query_payload("evil\x1b[31m.example.com");
        assert!(parse_dns_query_name(&dns).is_none());

        let sni = build_tls_client_hello("evil\n.example.com");
        assert!(parse_tls_sni(&sni).is_none());
    }
}
