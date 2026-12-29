use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

const MAX_STORE_ENTRIES: usize = 2_048;
const MAX_SERVICES_PER_DEVICE: usize = 12;
const MAX_DNS_JUMPS: usize = 16;
const MAX_DNS_NAME_LEN: usize = 253;
const MAX_DNS_RECORDS: usize = 128;
const MAX_HOSTNAME_LEN: usize = 128;
const MAX_SERVICE_LEN: usize = 96;
const RECV_BUFFER_LEN: usize = 4_096;
const RECV_TIMEOUT: Duration = Duration::from_millis(500);

const MDNS_PORT: u16 = 5353;
const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const SSDP_PORT: u16 = 1900;
const SSDP_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

/// Metadata passively observed from mDNS or SSDP traffic for a LAN IP address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PassiveDeviceHint {
    pub hostname: Option<String>,
    pub vendor_hint: Option<String>,
    pub device_type_hint: Option<String>,
    pub services: Vec<String>,
    pub last_seen_unix: u64,
}

/// Thread-safe, bounded in-memory store for passively discovered device hints.
#[derive(Clone, Default)]
pub struct PassiveDiscoveryStore {
    inner: Arc<RwLock<HashMap<IpAddr, PassiveDeviceHint>>>,
}

impl PassiveDiscoveryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Merges `hint` into the entry for `ip`.
    ///
    /// Keeps existing non-`None` fields when the incoming hint has `None`,
    /// deduplicates `services` (capped at 12), and evicts the oldest entry by
    /// `last_seen_unix` when inserting into a full store (capacity 2,048).
    pub fn merge(&self, ip: IpAddr, hint: PassiveDeviceHint) {
        let mut map = self.inner.write().unwrap_or_else(|e| e.into_inner());

        if let Some(existing) = map.get_mut(&ip) {
            if let Some(hostname) = hint.hostname {
                existing.hostname = Some(hostname);
            }
            if let Some(vendor) = hint.vendor_hint {
                existing.vendor_hint = Some(vendor);
            }
            if let Some(device_type) = hint.device_type_hint {
                existing.device_type_hint = Some(device_type);
            }
            for service in hint.services {
                push_unique_service(&mut existing.services, service);
            }
            existing.last_seen_unix = existing.last_seen_unix.max(hint.last_seen_unix);
            return;
        }

        if map.len() >= MAX_STORE_ENTRIES {
            if let Some(oldest_ip) = map
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen_unix)
                .map(|(entry_ip, _)| *entry_ip)
            {
                map.remove(&oldest_ip);
            }
        }

        let mut deduped_services = Vec::new();
        for service in hint.services {
            push_unique_service(&mut deduped_services, service);
        }

        map.insert(
            ip,
            PassiveDeviceHint {
                hostname: hint.hostname,
                vendor_hint: hint.vendor_hint,
                device_type_hint: hint.device_type_hint,
                services: deduped_services,
                last_seen_unix: hint.last_seen_unix,
            },
        );
    }

    pub fn get(&self, ip: &IpAddr) -> Option<PassiveDeviceHint> {
        let map = self.inner.read().unwrap_or_else(|e| e.into_inner());
        map.get(ip).cloned()
    }

    pub fn snapshot(&self) -> HashMap<IpAddr, PassiveDeviceHint> {
        let map = self.inner.read().unwrap_or_else(|e| e.into_inner());
        map.clone()
    }
}

/// Parses a DNS/mDNS response packet (`QR == 1`, `OPCODE == 0`) for passive
/// device hints. Never panics or loops infinitely on malformed input.
pub fn parse_mdns_hint(packet: &[u8]) -> Option<PassiveDeviceHint> {
    if packet.len() < 12 {
        return None;
    }

    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let is_response = (flags & 0x8000) != 0;
    let opcode = (flags >> 11) & 0x0f;
    if !is_response || opcode != 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let nscount = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let arcount = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    let total_rrs = ancount.saturating_add(nscount).saturating_add(arcount);
    if total_rrs == 0 {
        return None;
    }

    let mut cursor = 12usize;
    for _ in 0..qdcount.min(MAX_DNS_RECORDS) {
        let (_, next) = read_dns_name(packet, cursor)?;
        cursor = next.checked_add(4)?;
        if cursor > packet.len() {
            return None;
        }
    }

    let mut hostname: Option<String> = None;
    let mut vendor_hint: Option<String> = None;
    let mut device_type_hint: Option<String> = None;
    let mut services: Vec<String> = Vec::new();

    for _ in 0..total_rrs.min(MAX_DNS_RECORDS) {
        let (owner, next) = match read_dns_name(packet, cursor) {
            Some(result) => result,
            None => break,
        };
        let header_end = match next.checked_add(10) {
            Some(end) if end <= packet.len() => end,
            _ => break,
        };

        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rdlength = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rdata_start = header_end;
        let rdata_end = match rdata_start.checked_add(rdlength) {
            Some(end) if end <= packet.len() => end,
            _ => break,
        };

        inspect_mdns_name(
            &owner,
            &mut hostname,
            &mut vendor_hint,
            &mut device_type_hint,
            &mut services,
        );

        match rtype {
            12 => {
                // PTR: often contains service name and/or instance name.
                if let Some((target, _)) = read_dns_name(packet, rdata_start) {
                    inspect_mdns_name(
                        &target,
                        &mut hostname,
                        &mut vendor_hint,
                        &mut device_type_hint,
                        &mut services,
                    );
                }
            }
            33 => {
                // SRV: priority(2) + weight(2) + port(2) + target name.
                if rdlength > 6 {
                    if let Some((target, _)) = read_dns_name(packet, rdata_start + 6) {
                        inspect_mdns_name(
                            &target,
                            &mut hostname,
                            &mut vendor_hint,
                            &mut device_type_hint,
                            &mut services,
                        );
                    }
                }
            }
            _ => {}
        }

        cursor = rdata_end;
    }

    build_hint(hostname, vendor_hint, device_type_hint, services)
}

/// Parses an SSDP payload (NOTIFY / M-SEARCH / HTTP 200 response) using
/// case-insensitive `SERVER:`, `USN:`, `ST:`, and optional friendly-name headers.
pub fn parse_ssdp_hint(payload: &str) -> Option<PassiveDeviceHint> {
    if payload.trim().is_empty() {
        return None;
    }

    let mut server: Option<String> = None;
    let mut usn: Option<String> = None;
    let mut st: Option<String> = None;
    let mut friendly: Option<String> = None;

    for raw_line in payload.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key_lower = key.trim().to_ascii_lowercase();
        let cleaned = sanitize_text(value, MAX_SERVICE_LEN);
        if cleaned.is_empty() {
            continue;
        }

        match key_lower.as_str() {
            "server" => server = Some(cleaned),
            "usn" => usn = Some(cleaned),
            "st" => st = Some(cleaned),
            "friendlyname" | "friendly-name" | "x-friendly-name" => {
                friendly = Some(truncate_chars(&cleaned, MAX_HOSTNAME_LEN));
            }
            _ => {}
        }
    }

    if server.is_none() && usn.is_none() && st.is_none() && friendly.is_none() {
        return None;
    }

    let mut combined = String::new();
    for field in [&server, &usn, &st, &friendly].into_iter().flatten() {
        combined.push(' ');
        combined.push_str(&field.to_ascii_lowercase());
    }

    let (vendor_hint, mut device_type_hint) = infer_ssdp_vendor_and_type(&combined);

    if device_type_hint.is_none() {
        device_type_hint = infer_ssdp_generic_type(&combined);
    }

    let mut services = Vec::new();
    if let Some(ref st_val) = st {
        if let Some(svc) = normalize_ssdp_service(st_val) {
            push_unique_service(&mut services, svc);
        }
    }
    if let Some(ref usn_val) = usn {
        if let Some((_, suffix)) = usn_val.split_once("::") {
            if let Some(svc) = normalize_ssdp_service(suffix) {
                push_unique_service(&mut services, svc);
            }
        }
    }

    let hostname = friendly.filter(|name| is_safe_friendly_name(name));

    build_hint(hostname, vendor_hint, device_type_hint, services)
}

type ListenerSpec = (
    &'static str,
    u16,
    Ipv4Addr,
    fn(&[u8]) -> Option<PassiveDeviceHint>,
);

/// Spawns two receive-only passive listener threads (`wirewarden-mdns` and
/// `wirewarden-ssdp`). Never sends any packet and never panics if binding or
/// multicast group join fails.
pub fn spawn_passive_listeners(
    store: PassiveDiscoveryStore,
    stop_flag: Arc<AtomicBool>,
) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::with_capacity(2);

    let specs: [ListenerSpec; 2] = [
        (
            "wirewarden-mdns",
            MDNS_PORT,
            MDNS_MULTICAST_V4,
            parse_mdns_hint,
        ),
        (
            "wirewarden-ssdp",
            SSDP_PORT,
            SSDP_MULTICAST_V4,
            parse_ssdp_from_bytes,
        ),
    ];

    for (name, port, multicast_addr, parser) in specs {
        let store_clone = store.clone();
        let stop_clone = Arc::clone(&stop_flag);
        match std::thread::Builder::new()
            .name(name.to_string())
            .spawn(move || {
                run_udp_listener(name, port, multicast_addr, parser, store_clone, stop_clone)
            }) {
            Ok(handle) => handles.push(handle),
            Err(err) => {
                tracing::warn!(
                    listener = name,
                    error = %err,
                    "failed to spawn passive discovery listener thread"
                );
            }
        }
    }

    handles
}

fn parse_ssdp_from_bytes(packet: &[u8]) -> Option<PassiveDeviceHint> {
    let payload = std::str::from_utf8(packet).ok()?;
    parse_ssdp_hint(payload)
}

fn run_udp_listener(
    name: &'static str,
    port: u16,
    multicast_addr: Ipv4Addr,
    parser: fn(&[u8]) -> Option<PassiveDeviceHint>,
    store: PassiveDiscoveryStore,
    stop_flag: Arc<AtomicBool>,
) {
    let socket = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)) {
        Ok(sock) => sock,
        Err(err) => {
            tracing::warn!(
                listener = name,
                port,
                error = %err,
                "passive discovery listener failed to bind; continuing without it"
            );
            return;
        }
    };

    if let Err(err) = socket.set_read_timeout(Some(RECV_TIMEOUT)) {
        tracing::warn!(
            listener = name,
            error = %err,
            "passive discovery listener failed to set read timeout; stopping listener"
        );
        return;
    }

    if let Err(err) = socket.join_multicast_v4(&multicast_addr, &Ipv4Addr::UNSPECIFIED) {
        tracing::warn!(
            listener = name,
            group = %multicast_addr,
            error = %err,
            "passive discovery listener failed to join multicast group"
        );
    }

    let mut buf = [0u8; RECV_BUFFER_LEN];
    while !stop_flag.load(Ordering::Relaxed) {
        match socket.recv_from(&mut buf) {
            Ok((len, addr)) => {
                if len == 0 {
                    continue;
                }
                if let Some(hint) = parser(&buf[..len]) {
                    store.merge(addr.ip(), hint);
                }
            }
            Err(err)
                if err.kind() == ErrorKind::WouldBlock
                    || err.kind() == ErrorKind::TimedOut
                    || err.kind() == ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(err) => {
                tracing::warn!(
                    listener = name,
                    error = %err,
                    "passive discovery receive error; stopping listener"
                );
                break;
            }
        }
    }
}

fn read_dns_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut next_pos: Option<usize> = None;
    let mut jumps = 0usize;
    let mut total_len = 0usize;
    let mut labels = Vec::new();

    loop {
        if pos >= packet.len() {
            return None;
        }

        let len = packet[pos] as usize;
        if len == 0 {
            let end = next_pos.unwrap_or(pos + 1);
            return Some((labels.join("."), end));
        }

        match len & 0xC0 {
            0xC0 => {
                if pos + 1 >= packet.len() {
                    return None;
                }
                jumps += 1;
                if jumps > MAX_DNS_JUMPS {
                    return None;
                }
                let ptr = ((len & 0x3F) << 8) | (packet[pos + 1] as usize);
                if ptr >= packet.len() || ptr == pos {
                    return None;
                }
                if next_pos.is_none() {
                    next_pos = Some(pos + 2);
                }
                pos = ptr;
            }
            0x00 => {
                let label_start = pos + 1;
                let label_end = label_start.checked_add(len)?;
                if label_end > packet.len() {
                    return None;
                }
                let raw = String::from_utf8_lossy(&packet[label_start..label_end]);
                let clean = sanitize_text(&raw, MAX_DNS_NAME_LEN);
                if !clean.is_empty() {
                    let added = clean.len() + usize::from(!labels.is_empty());
                    if total_len + added > MAX_DNS_NAME_LEN {
                        return None;
                    }
                    total_len += added;
                    labels.push(clean);
                }
                pos = label_end;
            }
            _ => return None,
        }
    }
}

fn inspect_mdns_name(
    raw_name: &str,
    hostname: &mut Option<String>,
    vendor_hint: &mut Option<String>,
    device_type_hint: &mut Option<String>,
    services: &mut Vec<String>,
) {
    let trimmed = raw_name.trim_end_matches('.');
    if trimmed.is_empty() {
        return;
    }

    let lower = trimmed.to_ascii_lowercase();

    for (service_key, vendor, device_type) in MDNS_SERVICE_RULES {
        if lower.contains(service_key) {
            push_unique_service(services, (*service_key).to_string());
            if vendor_hint.is_none() {
                if let Some(v) = vendor {
                    *vendor_hint = Some((*v).to_string());
                }
            }
            if device_type_hint.is_none() {
                *device_type_hint = Some((*device_type).to_string());
            }
        }
    }

    if hostname.is_none() {
        if let Some(clean_host) = extract_local_hostname(&lower) {
            *hostname = Some(clean_host);
        }
    }
}

const MDNS_SERVICE_RULES: &[(&str, Option<&str>, &str)] = &[
    ("_apple-mobdev2._tcp", Some("Apple"), "phone"),
    ("_companion-link._tcp", Some("Apple"), "phone"),
    ("_airplay._tcp", Some("Apple"), "tv"),
    ("_raop._tcp", Some("Apple"), "tv"),
    ("_hap._tcp", Some("Apple"), "iot"),
    ("_googlecast._tcp", Some("Google"), "tv"),
    ("_androidtvremote2._tcp", Some("Google"), "tv"),
    ("_amzn-wplay._tcp", Some("Amazon"), "tv"),
    ("_ipp._tcp", None, "printer"),
    ("_printer._tcp", None, "printer"),
    ("_pdl-datastream._tcp", None, "printer"),
    ("_smb._tcp", None, "nas"),
    ("_afpovertcp._tcp", None, "nas"),
    ("_nfs._tcp", None, "nas"),
    ("_spotify-connect._tcp", None, "iot"),
    ("_sonos._tcp", Some("Sonos"), "iot"),
];

fn extract_local_hostname(lower_name: &str) -> Option<String> {
    if !lower_name.ends_with(".local") || lower_name == ".local" {
        return None;
    }
    if lower_name
        .split('.')
        .any(|label| label.is_empty() || label.starts_with('_'))
    {
        return None;
    }
    if !lower_name.chars().any(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(truncate_chars(lower_name, MAX_HOSTNAME_LEN))
}

fn infer_ssdp_vendor_and_type(text: &str) -> (Option<String>, Option<String>) {
    let rules: &[(&[&str], &str, Option<&str>)] = &[
        (&["playstation", "ps4", "ps5"], "Sony", Some("console")),
        (&["xbox"], "Microsoft", Some("console")),
        (&["sonos"], "Sonos", Some("iot")),
        (&["philips", "ipbridge"], "Philips Hue", Some("iot")),
        (&["roku"], "Roku", Some("tv")),
        (&["synology", "diskstation"], "Synology", Some("nas")),
        (&["qnap"], "QNAP", Some("nas")),
        (&["samsung", "tizen"], "Samsung", Some("tv")),
        (&["webos", "lg electronics", "lge"], "LG", Some("tv")),
        (&["sony", "bravia"], "Sony", Some("tv")),
        (&["kasa", "tapo"], "TP-Link", Some("iot")),
        (&["tp-link", "tplink"], "TP-Link", Some("router")),
        (&["asuswrt", "asus"], "Asus", Some("router")),
        (&["chromecast", "eureka"], "Google", Some("tv")),
        (&["nest"], "Google", Some("iot")),
        (&["google"], "Google", Some("tv")),
        (&["firetv", "fire tv"], "Amazon", Some("tv")),
        (&["alexa", "echo"], "Amazon", Some("iot")),
        (&["amazon"], "Amazon", Some("tv")),
        (&["apple", "airplay", "darwin"], "Apple", None),
        (
            &["officejet", "laserjet", "deskjet", "hewlett"],
            "HP",
            Some("printer"),
        ),
        (&["epson"], "Epson", Some("printer")),
        (&["canon"], "Canon", Some("printer")),
        (&["brother"], "Brother", Some("printer")),
    ];

    for (patterns, vendor, device_type) in rules {
        if patterns.iter().any(|pat| match *pat {
            "lge" | "nest" | "echo" => contains_word(text, pat),
            _ => text.contains(pat),
        }) {
            return (Some((*vendor).to_string()), device_type.map(str::to_string));
        }
    }

    if contains_word(text, "hue") {
        return (Some("Philips Hue".to_string()), Some("iot".to_string()));
    }
    if contains_word(text, "lg") {
        return (Some("LG".to_string()), Some("tv".to_string()));
    }
    if contains_word(text, "hp") {
        return (Some("HP".to_string()), Some("printer".to_string()));
    }

    (None, None)
}

fn infer_ssdp_generic_type(text: &str) -> Option<String> {
    if text.contains("printer") || text.contains("printservice") || contains_word(text, "ipp") {
        return Some("printer".to_string());
    }
    if text.contains("internetgatewaydevice")
        || text.contains("wanipconnection")
        || text.contains("wanpppconnection")
    {
        return Some("router".to_string());
    }
    if text.contains("mediaserver") {
        return Some("nas".to_string());
    }
    if text.contains("mediarenderer")
        || text.contains("dial-multiscreen-org")
        || text.contains("smarttv")
    {
        return Some("tv".to_string());
    }
    None
}

fn normalize_ssdp_service(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.to_ascii_lowercase().starts_with("uuid:") {
        return None;
    }
    Some(truncate_chars(trimmed, MAX_SERVICE_LEN))
}

fn is_safe_friendly_name(name: &str) -> bool {
    !name.is_empty() && name.chars().any(|c| c.is_alphanumeric())
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(rel_idx) = haystack[start..].find(needle) {
        let idx = start + rel_idx;
        let end = idx + needle.len();
        let before_ok = idx == 0
            || !haystack[..idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        let after_ok = end == haystack.len()
            || !haystack[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        if before_ok && after_ok {
            return true;
        }
        start = idx + needle.len();
    }
    false
}

fn is_forbidden_text_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{061C}'
        )
}

fn sanitize_text(input: &str, max_len: usize) -> String {
    let cleaned: String = input
        .chars()
        .filter(|c| !is_forbidden_text_char(*c))
        .collect();
    truncate_chars(cleaned.trim(), max_len)
}

fn truncate_chars(input: &str, max_len: usize) -> String {
    if input.chars().count() <= max_len {
        return input.to_string();
    }
    input.chars().take(max_len).collect()
}

fn push_unique_service(services: &mut Vec<String>, candidate: String) {
    if candidate.is_empty() || services.len() >= MAX_SERVICES_PER_DEVICE {
        return;
    }
    if !services.iter().any(|existing| existing == &candidate) {
        services.push(candidate);
    }
}

fn build_hint(
    hostname: Option<String>,
    vendor_hint: Option<String>,
    device_type_hint: Option<String>,
    services: Vec<String>,
) -> Option<PassiveDeviceHint> {
    if hostname.is_none()
        && vendor_hint.is_none()
        && device_type_hint.is_none()
        && services.is_empty()
    {
        return None;
    }

    Some(PassiveDeviceHint {
        hostname,
        vendor_hint,
        device_type_hint,
        services,
        last_seen_unix: current_unix_secs(),
    })
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_dns_name(buf: &mut Vec<u8>, name: &str) {
        for label in name.split('.') {
            if label.is_empty() {
                continue;
            }
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0);
    }

    fn build_mdns_response(records: &[(Vec<u8>, u16, Vec<u8>)]) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0u16.to_be_bytes()); // id
        pkt.extend_from_slice(&0x8400u16.to_be_bytes()); // QR=1, AA=1, OPCODE=0
        pkt.extend_from_slice(&0u16.to_be_bytes()); // qdcount
        pkt.extend_from_slice(&(records.len() as u16).to_be_bytes()); // ancount
        pkt.extend_from_slice(&0u16.to_be_bytes()); // nscount
        pkt.extend_from_slice(&0u16.to_be_bytes()); // arcount

        for (owner, rtype, rdata) in records {
            pkt.extend_from_slice(owner);
            pkt.extend_from_slice(&rtype.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes()); // class IN
            pkt.extend_from_slice(&120u32.to_be_bytes()); // TTL
            pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            pkt.extend_from_slice(rdata);
        }
        pkt
    }

    #[test]
    fn mdns_ignores_queries_and_non_zero_opcode() {
        let mut query = vec![0u8; 12];
        query[2] = 0x00; // QR=0
        query[7] = 0x01;
        assert!(parse_mdns_hint(&query).is_none());

        let mut iquery = vec![0u8; 12];
        iquery[2] = 0x88; // QR=1, OPCODE=1
        iquery[7] = 0x01;
        assert!(parse_mdns_hint(&iquery).is_none());

        assert!(parse_mdns_hint(&[0u8; 4]).is_none());
    }

    #[test]
    fn mdns_extracts_hostname_and_service_hints() {
        let mut a_owner = Vec::new();
        encode_dns_name(&mut a_owner, "LivingRoom-AppleTV.local");

        let mut ptr_owner = Vec::new();
        encode_dns_name(&mut ptr_owner, "_airplay._tcp.local");
        let mut ptr_rdata = Vec::new();
        encode_dns_name(&mut ptr_rdata, "Living Room._airplay._tcp.local");

        let pkt = build_mdns_response(&[
            (a_owner, 1, vec![192, 168, 1, 20]),
            (ptr_owner, 12, ptr_rdata),
        ]);

        let hint = parse_mdns_hint(&pkt).expect("expected mDNS hint");
        assert_eq!(hint.hostname.as_deref(), Some("livingroom-appletv.local"));
        assert_eq!(hint.vendor_hint.as_deref(), Some("Apple"));
        assert_eq!(hint.device_type_hint.as_deref(), Some("tv"));
        assert_eq!(hint.services, vec!["_airplay._tcp"]);
        assert!(hint.last_seen_unix > 0);
    }

    #[test]
    fn mdns_extracts_srv_target_and_skips_service_prefix_hostnames() {
        let mut ptr_owner = Vec::new();
        encode_dns_name(&mut ptr_owner, "_googlecast._tcp.local");
        let mut ptr_rdata = Vec::new();
        encode_dns_name(&mut ptr_rdata, "Chromecast._googlecast._tcp.local");

        let mut srv_owner = Vec::new();
        encode_dns_name(&mut srv_owner, "Chromecast._googlecast._tcp.local");
        let mut srv_rdata = vec![0, 0, 0, 0, 0x1f, 0x49]; // prio/weight/port
        encode_dns_name(&mut srv_rdata, "chromecast-hd.local");

        let pkt = build_mdns_response(&[(ptr_owner, 12, ptr_rdata), (srv_owner, 33, srv_rdata)]);

        let hint = parse_mdns_hint(&pkt).expect("expected Google Cast hint");
        assert_eq!(hint.hostname.as_deref(), Some("chromecast-hd.local"));
        assert_eq!(hint.vendor_hint.as_deref(), Some("Google"));
        assert_eq!(hint.device_type_hint.as_deref(), Some("tv"));
        assert_eq!(hint.services, vec!["_googlecast._tcp"]);
    }

    #[test]
    fn mdns_detects_all_common_service_categories() {
        let cases = [
            ("_apple-mobdev2._tcp.local", Some("Apple"), Some("phone")),
            ("_companion-link._tcp.local", Some("Apple"), Some("phone")),
            ("_raop._tcp.local", Some("Apple"), Some("tv")),
            ("_hap._tcp.local", Some("Apple"), Some("iot")),
            ("_androidtvremote2._tcp.local", Some("Google"), Some("tv")),
            ("_amzn-wplay._tcp.local", Some("Amazon"), Some("tv")),
            ("_ipp._tcp.local", None, Some("printer")),
            ("_printer._tcp.local", None, Some("printer")),
            ("_pdl-datastream._tcp.local", None, Some("printer")),
            ("_smb._tcp.local", None, Some("nas")),
            ("_afpovertcp._tcp.local", None, Some("nas")),
            ("_nfs._tcp.local", None, Some("nas")),
            ("_spotify-connect._tcp.local", None, Some("iot")),
            ("_sonos._tcp.local", Some("Sonos"), Some("iot")),
        ];

        for (svc, expected_vendor, expected_type) in cases {
            let mut owner = Vec::new();
            encode_dns_name(&mut owner, svc);
            let pkt = build_mdns_response(&[(owner, 12, vec![0])]);
            let hint = parse_mdns_hint(&pkt).expect("expected hint for service");
            assert_eq!(
                hint.hostname, None,
                "service name must not become hostname for {svc}"
            );
            assert_eq!(
                hint.vendor_hint.as_deref(),
                expected_vendor,
                "vendor mismatch for {svc}"
            );
            assert_eq!(
                hint.device_type_hint.as_deref(),
                expected_type,
                "type mismatch for {svc}"
            );
        }
    }

    #[test]
    fn mdns_handles_compression_pointer_loop_and_truncation_safely() {
        // Self-referencing compression pointer at offset 12 -> 0xC00C.
        let mut loop_pkt = vec![
            0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0, // header
            0xC0, 0x0C, // pointer to itself
        ];
        assert!(parse_mdns_hint(&loop_pkt).is_none());

        // Two-node compression pointer cycle: 12 -> 14 -> 12.
        loop_pkt = vec![
            0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0, // header
            0xC0, 0x0E, // pointer to 14
            0xC0, 0x0C, // pointer to 12
        ];
        assert!(parse_mdns_hint(&loop_pkt).is_none());

        // Label claiming 200 bytes inside a tiny packet.
        let truncated = vec![0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0, 200, b'a'];
        assert!(parse_mdns_hint(&truncated).is_none());

        // Valid compression pointer pointing back to a hostname defined earlier.
        let mut valid_compressed = vec![0, 0, 0x84, 0x00, 0, 0, 0, 2, 0, 0, 0, 0];
        let name_offset = valid_compressed.len() as u16;
        encode_dns_name(&mut valid_compressed, "nas-box.local");
        valid_compressed.extend_from_slice(&1u16.to_be_bytes());
        valid_compressed.extend_from_slice(&1u16.to_be_bytes());
        valid_compressed.extend_from_slice(&60u32.to_be_bytes());
        valid_compressed.extend_from_slice(&4u16.to_be_bytes());
        valid_compressed.extend_from_slice(&[192, 168, 1, 50]);
        // Second record uses compression pointer to name_offset.
        valid_compressed.extend_from_slice(&(0xC000 | name_offset).to_be_bytes());
        valid_compressed.extend_from_slice(&1u16.to_be_bytes());
        valid_compressed.extend_from_slice(&1u16.to_be_bytes());
        valid_compressed.extend_from_slice(&60u32.to_be_bytes());
        valid_compressed.extend_from_slice(&4u16.to_be_bytes());
        valid_compressed.extend_from_slice(&[192, 168, 1, 50]);

        let hint = parse_mdns_hint(&valid_compressed).expect("compressed name should parse");
        assert_eq!(hint.hostname.as_deref(), Some("nas-box.local"));
    }

    #[test]
    fn mdns_strips_control_chars_from_hostname() {
        let mut owner = Vec::new();
        let bad_label = b"my\x07\x1b-mac";
        owner.push(bad_label.len() as u8);
        owner.extend_from_slice(bad_label);
        owner.push(5);
        owner.extend_from_slice(b"local");
        owner.push(0);

        let pkt = build_mdns_response(&[(owner, 1, vec![10, 0, 0, 5])]);
        let hint = parse_mdns_hint(&pkt).expect("sanitized hostname should parse");
        assert_eq!(hint.hostname.as_deref(), Some("my-mac.local"));
    }

    #[test]
    fn sanitize_text_strips_bidi_formatting_chars() {
        let raw = "Living\u{200E} \u{202E}TV\u{202C} \u{2066}Room\u{2069}\u{200F}\u{061C}";
        assert_eq!(sanitize_text(raw, MAX_HOSTNAME_LEN), "Living TV Room");

        let ssdp = "SERVER: Roku/12.0\r\nX-Friendly-Name: \u{202E}Spoofed\u{202C} Roku\u{2066}\r\n";
        let hint = parse_ssdp_hint(ssdp).expect("expected SSDP hint");
        assert_eq!(hint.hostname.as_deref(), Some("Spoofed Roku"));
    }

    #[test]
    fn ssdp_parses_headers_case_insensitively_and_infers_vendors() {
        let samsung = "\
HTTP/1.1 200 OK\r\n\
server: Samsung-Tizen/6.0 UPnP/1.0\r\n\
st: urn:dial-multiscreen-org:service:dial:1\r\n\
usn: uuid:1234-5678::urn:dial-multiscreen-org:service:dial:1\r\n\
X-Friendly-Name: Living Room\x07 TV\r\n\r\n";

        let hint = parse_ssdp_hint(samsung).expect("expected Samsung SSDP hint");
        assert_eq!(hint.vendor_hint.as_deref(), Some("Samsung"));
        assert_eq!(hint.device_type_hint.as_deref(), Some("tv"));
        assert_eq!(hint.hostname.as_deref(), Some("Living Room TV"));
        assert_eq!(
            hint.services,
            vec!["urn:dial-multiscreen-org:service:dial:1"]
        );

        let cases = [
            (
                "SERVER: Linux UPnP/1.0 Sonos/70.0\r\nST: upnp:rootdevice",
                "Sonos",
                "iot",
            ),
            ("SERVER: Hue/1.0 IpBridge/1.56\r\n", "Philips Hue", "iot"),
            ("SERVER: Roku/12.0 UPnP/1.0\r\n", "Roku", "tv"),
            ("SERVER: PlayStation/5.0\r\n", "Sony", "console"),
            ("SERVER: Xbox-OS/10.0\r\n", "Microsoft", "console"),
            ("SERVER: Synology/DSM UPnP/1.0\r\n", "Synology", "nas"),
            ("SERVER: QNAP/QTS UPnP/1.0\r\n", "QNAP", "nas"),
            ("SERVER: WebOS/7.0 LG Electronics\r\n", "LG", "tv"),
            ("SERVER: TP-Link Archer UPnP/1.0\r\n", "TP-Link", "router"),
            ("SERVER: AsusWRT/386 UPnP/1.0\r\n", "Asus", "router"),
            ("SERVER: HP OfficeJet Pro\r\n", "HP", "printer"),
            ("SERVER: Epson/UPnP/1.0\r\n", "Epson", "printer"),
            ("SERVER: Canon/IJ\r\n", "Canon", "printer"),
            ("SERVER: Brother/HL\r\n", "Brother", "printer"),
            ("SERVER: Chromecast/1.68\r\n", "Google", "tv"),
            ("SERVER: Amazon FireTV/7.0\r\n", "Amazon", "tv"),
        ];

        for (payload, expected_vendor, expected_type) in cases {
            let parsed = parse_ssdp_hint(payload).expect("expected SSDP hint");
            assert_eq!(
                parsed.vendor_hint.as_deref(),
                Some(expected_vendor),
                "for {payload}"
            );
            assert_eq!(
                parsed.device_type_hint.as_deref(),
                Some(expected_type),
                "for {payload}"
            );
        }

        // Avoid false positives on substrings like "php", "algorithm", "plugin".
        let unrelated = "SERVER: Apache/2.4 PHP/8.2 plugin-algorithm/1.0\r\n";
        assert!(parse_ssdp_hint(unrelated).is_none());

        // Avoid false positives on short tokens ("lge", "nest", "echo").
        let short_token_fp = "SERVER: bulge-nested/1.0 honest-echoes/2.0\r\n";
        assert!(parse_ssdp_hint(short_token_fp).is_none());

        let lge = parse_ssdp_hint("SERVER: LGE/2.0 SmartTV\r\n").expect("expected LGE hint");
        assert_eq!(lge.vendor_hint.as_deref(), Some("LG"));
        assert_eq!(lge.device_type_hint.as_deref(), Some("tv"));

        let nest = parse_ssdp_hint("SERVER: Google Nest Hub/1.0\r\n").expect("expected Nest hint");
        assert_eq!(nest.vendor_hint.as_deref(), Some("Google"));
        assert_eq!(nest.device_type_hint.as_deref(), Some("iot"));

        let echo = parse_ssdp_hint("SERVER: Amazon Echo Dot/4.0\r\n").expect("expected Echo hint");
        assert_eq!(echo.vendor_hint.as_deref(), Some("Amazon"));
        assert_eq!(echo.device_type_hint.as_deref(), Some("iot"));

        // Generic SSDP device type fallbacks.
        let igd = "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n";
        let igd_hint = parse_ssdp_hint(igd).expect("expected router fallback hint");
        assert_eq!(igd_hint.vendor_hint, None);
        assert_eq!(igd_hint.device_type_hint.as_deref(), Some("router"));
        assert_eq!(
            igd_hint.services,
            vec!["urn:schemas-upnp-org:device:InternetGatewayDevice:1"]
        );

        let apple = "SERVER: Darwin/23.0 AirPlay/2.0\r\n";
        let apple_hint = parse_ssdp_hint(apple).expect("expected Apple SSDP hint");
        assert_eq!(apple_hint.vendor_hint.as_deref(), Some("Apple"));
        assert_eq!(apple_hint.device_type_hint, None);

        // Word-boundary vendor matches (hue, lg, hp).
        let hue = parse_ssdp_hint("SERVER: Linux Hue/1.0\r\n").expect("expected Hue hint");
        assert_eq!(hue.vendor_hint.as_deref(), Some("Philips Hue"));
        assert_eq!(hue.device_type_hint.as_deref(), Some("iot"));

        let lg = parse_ssdp_hint("SERVER: LG/2.0 TV\r\n").expect("expected LG hint");
        assert_eq!(lg.vendor_hint.as_deref(), Some("LG"));
        assert_eq!(lg.device_type_hint.as_deref(), Some("tv"));

        let hp = parse_ssdp_hint("SERVER: HP/1.0\r\n").expect("expected HP hint");
        assert_eq!(hp.vendor_hint.as_deref(), Some("HP"));
        assert_eq!(hp.device_type_hint.as_deref(), Some("printer"));
    }

    #[test]
    fn spawn_listeners_stops_cleanly_without_panicking() {
        let store = PassiveDiscoveryStore::new();
        let stop_flag = Arc::new(AtomicBool::new(true));
        let handles = spawn_passive_listeners(store, stop_flag);
        for handle in handles {
            handle.join().expect("listener thread should exit cleanly");
        }
    }

    #[test]
    fn ssdp_returns_none_for_empty_or_unrecognized_text() {
        assert!(parse_ssdp_hint("").is_none());
        assert!(parse_ssdp_hint("   \r\n  ").is_none());
        assert!(parse_ssdp_hint("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\n").is_none());
    }

    #[test]
    fn store_merges_preserves_existing_dedupes_and_caps_services() {
        let store = PassiveDiscoveryStore::new();
        let ip: IpAddr = "192.168.1.10".parse().unwrap();

        store.merge(
            ip,
            PassiveDeviceHint {
                hostname: Some("tv.local".to_string()),
                vendor_hint: None,
                device_type_hint: Some("tv".to_string()),
                services: (0..8).map(|i| format!("svc-{i}")).collect(),
                last_seen_unix: 100,
            },
        );

        store.merge(
            ip,
            PassiveDeviceHint {
                hostname: None,
                vendor_hint: Some("Apple".to_string()),
                device_type_hint: None,
                services: vec!["svc-0".to_string(), "svc-1".to_string()]
                    .into_iter()
                    .chain((8..20).map(|i| format!("svc-{i}")))
                    .collect(),
                last_seen_unix: 200,
            },
        );

        let entry = store.get(&ip).expect("entry should exist");
        assert_eq!(entry.hostname.as_deref(), Some("tv.local"));
        assert_eq!(entry.vendor_hint.as_deref(), Some("Apple"));
        assert_eq!(entry.device_type_hint.as_deref(), Some("tv"));
        assert_eq!(entry.last_seen_unix, 200);
        assert_eq!(entry.services.len(), MAX_SERVICES_PER_DEVICE);
        assert_eq!(entry.services[0], "svc-0");
        assert_eq!(entry.services[11], "svc-11");
    }

    #[test]
    fn store_evicts_oldest_when_at_capacity() {
        let store = PassiveDiscoveryStore::new();

        for i in 0..MAX_STORE_ENTRIES {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8));
            store.merge(
                ip,
                PassiveDeviceHint {
                    hostname: Some(format!("host-{i}.local")),
                    last_seen_unix: (i + 1) as u64,
                    ..Default::default()
                },
            );
        }

        let oldest_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0));
        let newest_ip = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1));
        assert!(store.get(&oldest_ip).is_some());

        store.merge(
            newest_ip,
            PassiveDeviceHint {
                hostname: Some("newcomer.local".to_string()),
                last_seen_unix: 99_999,
                ..Default::default()
            },
        );

        let snap = store.snapshot();
        assert_eq!(snap.len(), MAX_STORE_ENTRIES);
        assert!(!snap.contains_key(&oldest_ip));
        assert!(snap.contains_key(&newest_ip));
    }
}
