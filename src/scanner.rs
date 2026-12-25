use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use serde_json::json;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

use crate::advisor::Lang;
use crate::alert::{Alert, Severity};
use crate::intel::{classify_ip, lookup_oui_vendor_lang, normalize_mac, IpScope};

const ARP_SETTLE_DELAY_MS: u64 = 350;
const PROBE_PORT: u16 = 9; // discard port — triggers OS ARP resolution without admin rights
const TCP_PROBE_TIMEOUT_MS: u64 = 180;
const MAX_CONCURRENT_PROBES: usize = 16;

/// A device discovered on the local network segment via ARP, OUI lookup, and lightweight fingerprinting.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DiscoveredDevice {
    pub ip: String,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    pub role: String,
    pub device_type: Option<String>,
    pub online: bool,
}

/// Detects this machine's primary outbound IPv4 address using the OS routing table.
/// No packets are transmitted.
pub fn detect_local_ipv4() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

/// Returns `true` when the MAC has the IEEE 802 locally-administered bit set (0x02),
/// which modern iOS 14+ and Android 10+ devices use for randomized private Wi-Fi addresses.
pub fn is_locally_administered_mac(mac: &str) -> bool {
    let Some(first_hex) = mac.split([':', '-']).next() else {
        return false;
    };
    match u8::from_str_radix(first_hex, 16) {
        Ok(b) => (b & 0x02) != 0,
        Err(_) => false,
    }
}

/// Shortens verbose IEEE OUI company strings into clean brand names.
pub fn shorten_vendor_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    for (needle, brand) in [
        ("apple", "Apple"),
        ("samsung", "Samsung"),
        ("xiaomi", "Xiaomi"),
        ("huawei", "Huawei"),
        ("honor", "Honor"),
        ("oneplus", "OnePlus"),
        ("oppo", "OPPO"),
        ("realme", "Realme"),
        ("vivo", "Vivo"),
        ("motorola", "Motorola"),
        ("google", "Google"),
        ("intel", "Intel"),
        ("realtek", "Realtek"),
        ("tp-link", "TP-Link"),
        ("tplink", "TP-Link"),
        ("asustek", "ASUS"),
        ("asus ", "ASUS"),
        ("lenovo", "Lenovo"),
        ("dell", "Dell"),
        ("hewlett", "HP"),
        ("lg electronics", "LG"),
        ("lg innotek", "LG"),
        ("sony", "Sony"),
        ("zte", "ZTE"),
        ("arcadyan", "Arcadyan"),
        ("zyxel", "Zyxel"),
        ("tenda", "Tenda"),
        ("mercusys", "Mercusys"),
        ("ubiquiti", "Ubiquiti"),
        ("cisco", "Cisco"),
        ("espressif", "Espressif (IoT)"),
        ("raspberry pi", "Raspberry Pi"),
        ("amazon", "Amazon"),
        ("microsoft", "Microsoft"),
        ("vmware", "VMware"),
        ("nintendo", "Nintendo"),
    ] {
        if lower.contains(needle) {
            return brand.to_string();
        }
    }

    let cleaned = trimmed.split([',', ';']).next().unwrap_or(trimmed).trim();
    if cleaned.len() > 26 {
        cleaned
            .chars()
            .take(26)
            .collect::<String>()
            .trim()
            .to_string()
    } else {
        cleaned.to_string()
    }
}

fn is_valid_lan_unicast(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    if v4.is_loopback()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_link_local()
    {
        return false;
    }
    if octets[3] == 255 || octets[3] == 0 {
        return false;
    }
    v4.is_private()
}

/// Parses all valid unicast private LAN `(IP, MAC)` pairs from `arp -a` output.
pub fn parse_arp_table(output: &str) -> Vec<(IpAddr, String)> {
    let mut results = Vec::new();
    for line in output.lines() {
        let mut found_ip: Option<Ipv4Addr> = None;
        let mut found_mac: Option<String> = None;

        for token in line.split_whitespace() {
            let cleaned = token.trim_matches(|c| c == '(' || c == ')' || c == ',');
            if found_ip.is_none() {
                if let Ok(v4) = cleaned.parse::<Ipv4Addr>() {
                    if is_valid_lan_unicast(v4) {
                        found_ip = Some(v4);
                    }
                    continue;
                }
            }
            if found_mac.is_none() {
                if let Some(mac) = normalize_mac(cleaned) {
                    found_mac = Some(mac);
                }
            }
        }

        if let (Some(ip), Some(mac)) = (found_ip, found_mac) {
            results.push((IpAddr::V4(ip), mac));
        }
    }
    results
}

/// Parses `/proc/net/arp` contents into valid unicast private LAN `(IP, MAC)` pairs.
pub fn parse_proc_net_arp(output: &str) -> Vec<(IpAddr, String)> {
    let mut results = Vec::new();
    for line in output.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let Ok(v4) = cols[0].parse::<Ipv4Addr>() else {
            continue;
        };
        if !is_valid_lan_unicast(v4) {
            continue;
        }
        if let Some(mac) = normalize_mac(cols[3]) {
            results.push((IpAddr::V4(v4), mac));
        }
    }
    results
}

fn read_arp_entries() -> Vec<(IpAddr, String)> {
    #[cfg(not(windows))]
    {
        if let Ok(contents) = std::fs::read_to_string("/proc/net/arp") {
            let parsed = parse_proc_net_arp(&contents);
            if !parsed.is_empty() {
                return parsed;
            }
        }
        if let Some(output) = Command::new("arp")
            .arg("-an")
            .output()
            .ok()
            .filter(|o| o.status.success())
        {
            let parsed = parse_arp_table(&String::from_utf8_lossy(&output.stdout));
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }
    let Ok(output) = Command::new("arp").arg("-a").output() else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_arp_table(&text)
}

/// Parses default gateway IPv4 address from Windows `route print 0.0.0.0` output.
pub fn parse_windows_default_gateway(output: &str) -> Option<Ipv4Addr> {
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && cols[0] == "0.0.0.0" && cols[1] == "0.0.0.0" {
            if let Ok(gw) = cols[2].parse::<Ipv4Addr>() {
                if !gw.is_unspecified() && !gw.is_loopback() {
                    return Some(gw);
                }
            }
        }
    }
    None
}

/// Parses default gateway IPv4 address from Linux `ip route show default` or macOS `route -n get default`.
pub fn parse_unix_default_gateway(output: &str) -> Option<Ipv4Addr> {
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[0] == "default" && cols[1] == "via" {
            if let Ok(gw) = cols[2].parse::<Ipv4Addr>() {
                if !gw.is_unspecified() && !gw.is_loopback() {
                    return Some(gw);
                }
            }
        }
        if let Some(rest) = line.trim().strip_prefix("gateway:") {
            if let Ok(gw) = rest.trim().parse::<Ipv4Addr>() {
                if !gw.is_unspecified() && !gw.is_loopback() {
                    return Some(gw);
                }
            }
        }
    }
    None
}

fn detect_default_gateway() -> Option<Ipv4Addr> {
    #[cfg(windows)]
    {
        let output = Command::new("route")
            .args(["print", "0.0.0.0"])
            .output()
            .ok()?;
        if output.status.success() {
            return parse_windows_default_gateway(&String::from_utf8_lossy(&output.stdout));
        }
        None
    }
    #[cfg(not(windows))]
    {
        if let Some(gw) = Command::new("ip")
            .args(["route", "show", "default"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| parse_unix_default_gateway(&String::from_utf8_lossy(&o.stdout)))
        {
            return Some(gw);
        }
        if let Some(output) = Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .ok()
            .filter(|o| o.status.success())
        {
            return parse_unix_default_gateway(&String::from_utf8_lossy(&output.stdout));
        }
        None
    }
}

async fn nudge_subnet_arp(local_ip: Ipv4Addr) {
    let [a, b, c, self_last] = local_ip.octets();
    let Ok(socket) = tokio::net::UdpSocket::bind((local_ip, 0)).await else {
        return;
    };

    for host in 1..=254u8 {
        if host == self_last {
            continue;
        }
        let target = SocketAddr::from((Ipv4Addr::new(a, b, c, host), PROBE_PORT));
        let _ = socket.send_to(&[], target).await;
    }

    tokio::time::sleep(Duration::from_millis(ARP_SETTLE_DELAY_MS)).await;
}

async fn tcp_port_open(ip: Ipv4Addr, port: u16) -> bool {
    let addr = SocketAddr::from((ip, port));
    matches!(
        tokio::time::timeout(
            Duration::from_millis(TCP_PROBE_TIMEOUT_MS),
            TcpStream::connect(addr)
        )
        .await,
        Ok(Ok(_))
    )
}

async fn probe_device_type(ip: Ipv4Addr) -> Option<&'static str> {
    let (ios, smb, rpc, cast_a, cast_b) = tokio::join!(
        tcp_port_open(ip, 62078), // iOS/iPadOS lockdownd
        tcp_port_open(ip, 445),   // Windows SMB
        tcp_port_open(ip, 135),   // Windows RPC
        tcp_port_open(ip, 8008),  // Chromecast / Android TV
        tcp_port_open(ip, 8009),  // Chromecast TLS
    );
    if ios {
        Some("phone_ios")
    } else if smb || rpc {
        Some("windows_pc")
    } else if cast_a || cast_b {
        Some("smart_tv")
    } else {
        None
    }
}

fn has_token(lower: &str, token: &str) -> bool {
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| part == token)
}

/// Classifies a device offline into a normalized category key without any active port probing.
/// Returned keys are one of: `"router"`, `"this_pc"`, `"phone"`, `"pc"`, `"iot"`, `"nas"`,
/// `"console"`, `"printer"`, `"vm"`, `"tv"`, `"network"`.
pub fn infer_device_type_offline(
    vendor: Option<&str>,
    hostname: Option<&str>,
    mac: Option<&str>,
    role: &str,
) -> Option<String> {
    if role == "this_pc" {
        return Some("this_pc".to_string());
    }
    if role == "router" {
        return Some("router".to_string());
    }

    if let Some(h_raw) = hostname {
        let h = h_raw.trim().to_ascii_lowercase();
        if !h.is_empty() {
            if [
                "router", "gateway", "modem", "openwrt", "pfsense", "opnsense", "fritz",
                "keenetic", "rt-",
            ]
            .iter()
            .any(|p| h.contains(p))
            {
                return Some("router".to_string());
            }
            if ["unifi", "access-point", "repeater", "extender", "mikrotik"]
                .iter()
                .any(|p| h.contains(p))
                || has_token(&h, "mesh")
                || has_token(&h, "ap")
                || (has_token(&h, "switch") && !h.contains("nintendo"))
            {
                return Some("network".to_string());
            }
            if [
                "printer",
                "laserjet",
                "officejet",
                "deskjet",
                "epson",
                "canon",
                "brother",
                "hp-print",
                "npi",
            ]
            .iter()
            .any(|p| h.contains(p))
                || h.starts_with("brw")
            {
                return Some("printer".to_string());
            }
            if [
                "synology",
                "diskstation",
                "qnap",
                "truenas",
                "freenas",
                "unraid",
                "mycloud",
                "wdmycloud",
            ]
            .iter()
            .any(|p| h.contains(p))
                || has_token(&h, "nas")
                || has_token(&h, "omv")
            {
                return Some("nas".to_string());
            }
            if [
                "playstation",
                "xbox",
                "nintendo",
                "steamdeck",
                "switch-lite",
            ]
            .iter()
            .any(|p| h.contains(p))
                || has_token(&h, "ps4")
                || has_token(&h, "ps5")
            {
                return Some("console".to_string());
            }
            if [
                "smarttv",
                "smart-tv",
                "appletv",
                "apple-tv",
                "chromecast",
                "firetv",
                "fire-tv",
                "roku",
                "bravia",
                "webos",
                "tizen",
            ]
            .iter()
            .any(|p| h.contains(p))
                || has_token(&h, "tv")
                || has_token(&h, "shield")
            {
                return Some("tv".to_string());
            }
            if [
                "iphone", "ipad", "android", "pixel", "galaxy", "redmi", "xiaomi", "poco",
                "oneplus", "oppo", "realme", "vivo", "honor", "huawei", "phone", "mobile",
                "tablet",
            ]
            .iter()
            .any(|p| h.contains(p))
                || h.starts_with("sm-")
            {
                return Some("phone".to_string());
            }
            if [
                "vmware",
                "virtualbox",
                "vbox",
                "qemu",
                "proxmox",
                "hyper-v",
                "docker",
            ]
            .iter()
            .any(|p| h.contains(p))
                || has_token(&h, "vm")
                || has_token(&h, "kvm")
                || has_token(&h, "wsl")
            {
                return Some("vm".to_string());
            }
            if [
                "espressif",
                "tasmota",
                "shelly",
                "tuya",
                "sonoff",
                "zigbee",
                "alexa",
                "roborock",
                "roomba",
                "ipcam",
                "camera",
                "thermostat",
                "homeassistant",
                "raspberrypi",
                "octopi",
                "sonos",
                "blink",
                "wyze",
            ]
            .iter()
            .any(|p| h.contains(p))
                || has_token(&h, "esp")
                || h.starts_with("esp-")
                || h.starts_with("esp_")
                || has_token(&h, "iot")
                || has_token(&h, "hue")
                || has_token(&h, "echo")
                || has_token(&h, "nest")
                || has_token(&h, "ring")
                || has_token(&h, "cam")
                || has_token(&h, "plug")
                || has_token(&h, "bulb")
                || has_token(&h, "sensor")
                || has_token(&h, "hass")
                || has_token(&h, "rpi")
            {
                return Some("iot".to_string());
            }
            if [
                "macbook",
                "imac",
                "mac-mini",
                "macmini",
                "mac-pro",
                "macpro",
                "mac-studio",
                "desktop",
                "laptop",
                "notebook",
                "thinkpad",
                "latitude",
                "inspiron",
                "workstation",
                "surface",
                "windows",
                "ubuntu",
                "fedora",
                "debian",
                "homelab",
                "minisforum",
            ]
            .iter()
            .any(|p| h.contains(p))
                || has_token(&h, "pc")
                || has_token(&h, "xps")
                || has_token(&h, "arch")
                || has_token(&h, "linux")
                || has_token(&h, "server")
                || has_token(&h, "nuc")
            {
                return Some("pc".to_string());
            }
        }
    }

    if let Some(v_raw) = vendor {
        let v = v_raw.trim().to_ascii_lowercase();
        if !v.is_empty() {
            if ["vmware", "virtualbox", "qemu", "kvm"]
                .iter()
                .any(|p| v.contains(p))
            {
                return Some("vm".to_string());
            }
            if ["synology", "qnap"].iter().any(|p| v.contains(p)) {
                return Some("nas".to_string());
            }
            if v.contains("nintendo") {
                return Some("console".to_string());
            }
            if [
                "epson", "canon", "brother", "xerox", "lexmark", "ricoh", "kyocera",
            ]
            .iter()
            .any(|p| v.contains(p))
            {
                return Some("printer".to_string());
            }
            if [
                "espressif",
                "raspberry pi",
                "philips hue",
                "roborock",
                "ring",
                "sonos",
                "amazon",
                "google",
            ]
            .iter()
            .any(|p| v.contains(p))
            {
                return Some("iot".to_string());
            }
            if [
                "tp-link", "tplink", "netgear", "d-link", "dlink", "zyxel", "keenetic", "ubiquiti",
                "mikrotik", "cisco", "aruba", "tenda", "zte", "mercusys", "arcadyan",
            ]
            .iter()
            .any(|p| v.contains(p))
            {
                return Some("network".to_string());
            }
            if v.contains("lg") || v.contains("sony") {
                return Some("tv".to_string());
            }
            if [
                "apple", "samsung", "xiaomi", "huawei", "honor", "oneplus", "oppo", "realme",
                "vivo", "motorola",
            ]
            .iter()
            .any(|p| v.contains(p))
            {
                return Some("phone".to_string());
            }
            if [
                "intel",
                "realtek",
                "broadcom",
                "qualcomm",
                "mediatek",
                "asus",
                "asustek",
                "lenovo",
                "dell",
                "hewlett",
                "acer",
                "microsoft",
            ]
            .iter()
            .any(|p| v.contains(p))
                || has_token(&v, "hp")
            {
                return Some("pc".to_string());
            }
        }
    }

    if let Some(m) = mac {
        if is_locally_administered_mac(m) {
            return Some("phone".to_string());
        }
    }

    None
}

pub fn parse_ping_hostname(text: &str, ip_str: &str) -> Option<String> {
    // Windows output: "Pinging DESKTOP-XYZ [192.168.1.5] with 32 bytes..."
    // Turkish Windows: "DESKTOP-XYZ [192.168.1.5] yoklanıyor..."
    let first_line = text.lines().find(|l| l.contains(&format!("[{ip_str}]")))?;
    let before = first_line.split('[').next()?.trim();
    let candidate = before.split_whitespace().last()?.trim_end_matches('.');
    let lower = candidate.to_lowercase();
    if candidate.is_empty()
        || candidate == ip_str
        || candidate.eq_ignore_ascii_case("pinging")
        || candidate.eq_ignore_ascii_case("ping")
        || candidate.eq_ignore_ascii_case("yoklaniyor")
        || lower == "yoklanıyor"
        || lower.starts_with("yoklanıyor")
        || lower.starts_with("yoklaniyor")
    {
        return None;
    }
    Some(candidate.to_string())
}

fn resolve_local_hostname(ip: Ipv4Addr) -> Option<String> {
    let ip_str = ip.to_string();
    #[cfg(windows)]
    {
        let output = Command::new("ping")
            .args(["-a", "-n", "1", "-w", "220", &ip_str])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        parse_ping_hostname(&text, &ip_str)
    }
    #[cfg(not(windows))]
    {
        if let Some(output) = Command::new("getent")
            .args(["hosts", &ip_str])
            .output()
            .ok()
            .filter(|o| o.status.success())
        {
            let text = String::from_utf8_lossy(&output.stdout);
            if let Some(host) = text
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .map(|h| h.trim_end_matches('.'))
                .filter(|h| !h.is_empty() && *h != ip_str)
            {
                return Some(host.to_string());
            }
        }
        None
    }
}

fn role_rank(role: &str) -> u8 {
    match role {
        "this_pc" => 0,
        "router" => 1,
        _ => 2,
    }
}

/// A live outbound TCP connection collected directly from the OS without PCAP or admin rights.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LiveConnection {
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: String,
    pub pid: u32,
    pub process_name: Option<String>,
}

/// Outbound internet connections grouped by local application name.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AppTrafficSummary {
    pub process_name: String,
    pub pid: u32,
    pub connection_count: usize,
    pub remote_hosts: Vec<String>,
}

const RISKY_EXTERNAL_PORTS: &[u16] = &[23, 445, 3389, 4444, 5555, 6667, 1337, 31337, 9001, 9050];

fn parse_ipv4_port(token: &str) -> Option<(Ipv4Addr, u16)> {
    let (ip_str, port_str) = token.rsplit_once(':')?;
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let port: u16 = port_str.parse().ok()?;
    Some((ip, port))
}

/// Parses `tasklist /FO CSV /NH` output into a `PID -> image_name` map.
pub fn parse_tasklist_csv(output: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('"') {
            continue;
        }
        let mut cols = trimmed.split("\",\"");
        let Some(name_raw) = cols.next() else {
            continue;
        };
        let Some(pid_raw) = cols.next() else {
            continue;
        };
        let name = name_raw.trim_start_matches('"').trim();
        let pid_str = pid_raw.trim_end_matches('"').trim();
        if let Ok(pid) = pid_str.parse::<u32>() {
            if pid > 0 && !name.is_empty() {
                map.insert(pid, name.to_string());
            }
        }
    }
    map
}

/// Parses `netstat -ano` output into active non-loopback IPv4 TCP connections.
pub fn parse_netstat_output(output: &str, pid_map: &HashMap<u32, String>) -> Vec<LiveConnection> {
    let mut conns = Vec::new();
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 || !cols[0].eq_ignore_ascii_case("TCP") {
            continue;
        }
        let state = cols[3].to_ascii_uppercase();
        if state != "ESTABLISHED" && state != "SYN_SENT" {
            continue;
        }
        let Some((local_ip, local_port)) = parse_ipv4_port(cols[1]) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_ipv4_port(cols[2]) else {
            continue;
        };
        if remote_ip.is_loopback() || remote_ip.is_unspecified() || remote_ip.is_multicast() {
            continue;
        }
        let Ok(pid) = cols[4].parse::<u32>() else {
            continue;
        };
        conns.push(LiveConnection {
            local_ip: local_ip.to_string(),
            local_port,
            remote_ip: remote_ip.to_string(),
            remote_port,
            state,
            pid,
            process_name: pid_map.get(&pid).cloned(),
        });
    }
    conns
}

/// Parses Linux `ss -tupn` output into active non-loopback IPv4 TCP connections.
pub fn parse_ss_output(output: &str) -> Vec<LiveConnection> {
    let mut conns = Vec::new();
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 || !cols[0].eq_ignore_ascii_case("tcp") {
            continue;
        }
        let state = match cols[1].to_ascii_uppercase().as_str() {
            "ESTAB" | "ESTABLISHED" => "ESTABLISHED",
            "SYN-SENT" | "SYN_SENT" => "SYN_SENT",
            _ => continue,
        };
        let Some((local_ip, local_port)) = parse_ipv4_port(cols[4]) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_ipv4_port(cols[5]) else {
            continue;
        };
        if remote_ip.is_loopback() || remote_ip.is_unspecified() || remote_ip.is_multicast() {
            continue;
        }
        let mut pid = 0u32;
        let mut process_name = None;
        if let Some(users_col) = cols.get(6) {
            if let Some(start) = users_col.find('"') {
                if let Some(end_rel) = users_col[start + 1..].find('"') {
                    let name = &users_col[start + 1..start + 1 + end_rel];
                    if !name.is_empty() {
                        process_name = Some(name.to_string());
                    }
                }
            }
            if let Some(pid_pos) = users_col.find("pid=") {
                let digits: String = users_col[pid_pos + 4..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(parsed) = digits.parse::<u32>() {
                    pid = parsed;
                }
            }
        }
        conns.push(LiveConnection {
            local_ip: local_ip.to_string(),
            local_port,
            remote_ip: remote_ip.to_string(),
            remote_port,
            state: state.to_string(),
            pid,
            process_name,
        });
    }
    conns
}

/// Collects live outbound TCP connections and owning process names without PCAP or admin rights.
pub fn scan_live_connections() -> Vec<LiveConnection> {
    #[cfg(windows)]
    {
        let pid_map = Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_tasklist_csv(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default();

        let Some(netstat) = Command::new("netstat")
            .args(["-ano", "-p", "TCP"])
            .output()
            .ok()
            .filter(|o| o.status.success())
        else {
            return Vec::new();
        };
        parse_netstat_output(&String::from_utf8_lossy(&netstat.stdout), &pid_map)
    }
    #[cfg(not(windows))]
    {
        if let Some(ss) = Command::new("ss")
            .args(["-tupn"])
            .output()
            .ok()
            .filter(|o| o.status.success())
        {
            return parse_ss_output(&String::from_utf8_lossy(&ss.stdout));
        }
        if let Some(netstat) = Command::new("netstat")
            .args(["-anp", "-t"])
            .output()
            .ok()
            .filter(|o| o.status.success())
        {
            return parse_netstat_output(
                &String::from_utf8_lossy(&netstat.stdout),
                &HashMap::new(),
            );
        }
        Vec::new()
    }
}

/// Groups live outbound connections by application name (top 12 most active).
pub fn summarize_live_apps(conns: &[LiveConnection]) -> Vec<AppTrafficSummary> {
    let mut grouped: BTreeMap<String, (u32, usize, HashSet<String>)> = BTreeMap::new();
    for c in conns {
        let name = c
            .process_name
            .clone()
            .unwrap_or_else(|| format!("PID {}", c.pid));
        let entry = grouped
            .entry(name)
            .or_insert_with(|| (c.pid, 0, HashSet::new()));
        entry.1 += 1;
        if entry.2.len() < 4 {
            entry.2.insert(format!("{}:{}", c.remote_ip, c.remote_port));
        }
    }
    let mut apps: Vec<AppTrafficSummary> = grouped
        .into_iter()
        .map(|(process_name, (pid, connection_count, hosts))| {
            let mut remote_hosts: Vec<String> = hosts.into_iter().collect();
            remote_hosts.sort();
            AppTrafficSummary {
                process_name,
                pid,
                connection_count,
                remote_hosts,
            }
        })
        .collect();
    apps.sort_by(|a, b| {
        b.connection_count
            .cmp(&a.connection_count)
            .then_with(|| a.process_name.cmp(&b.process_name))
    });
    apps.truncate(12);
    apps
}

/// Evaluates live OS connections for risky external ports or rapid single-process port probing.
pub fn inspect_live_connections(conns: &[LiveConnection]) -> Vec<Alert> {
    let mut alerts = Vec::new();
    let now_us = chrono::Utc::now().timestamp_micros().max(0) as u64;
    let mut scan_ports: HashMap<(u32, String), HashSet<u16>> = HashMap::new();

    for c in conns {
        let Ok(src_ip) = c.local_ip.parse::<IpAddr>() else {
            continue;
        };
        let Ok(dst_ip) = c.remote_ip.parse::<IpAddr>() else {
            continue;
        };
        let proc_label = c
            .process_name
            .clone()
            .unwrap_or_else(|| format!("PID {}", c.pid));

        scan_ports
            .entry((c.pid, c.remote_ip.clone()))
            .or_default()
            .insert(c.remote_port);

        if classify_ip(dst_ip) == IpScope::PublicInternet
            && RISKY_EXTERNAL_PORTS.contains(&c.remote_port)
        {
            alerts.push(Alert::from_packet_time(
                now_us,
                Severity::High,
                "live_connection",
                format!("Risky outbound connection ({proc_label})"),
                format!(
                    "{proc_label} connected to {}:{} (risky port)",
                    c.remote_ip, c.remote_port
                ),
                src_ip,
                dst_ip,
                c.remote_port,
                json!({
                    "source": "live_scan",
                    "device_name": proc_label,
                    "process_name": proc_label,
                    "pid": c.pid,
                    "state": c.state,
                }),
            ));
        }
    }

    for ((pid, remote_str), ports) in scan_ports {
        if ports.len() < 15 {
            continue;
        }
        let sample = conns
            .iter()
            .find(|c| c.pid == pid && c.remote_ip == remote_str);
        let Some(c) = sample else {
            continue;
        };
        let (Ok(src_ip), Ok(dst_ip)) =
            (c.local_ip.parse::<IpAddr>(), c.remote_ip.parse::<IpAddr>())
        else {
            continue;
        };
        let proc_label = c
            .process_name
            .clone()
            .unwrap_or_else(|| format!("PID {}", pid));
        alerts.push(Alert::from_packet_time(
            now_us,
            Severity::Medium,
            "port_scan",
            "Live multi-port probing detected",
            format!(
                "{proc_label} opened connections to {} distinct ports on {}",
                ports.len(),
                remote_str
            ),
            src_ip,
            dst_ip,
            c.remote_port,
            json!({
                "source": "live_scan",
                "device_name": proc_label,
                "process_name": proc_label,
                "pid": pid,
                "unique_ports": ports.len(),
            }),
        ));
    }

    alerts
}

/// Scans the local `/24` LAN passively without admin privileges (reads OS ARP cache,
/// resolves vendors using the embedded offline OUI table, infers device type, and resolves hostnames).
/// `cached_vendors` should be keyed by normalized uppercase colon-separated MAC address.
pub async fn scan_local_network(cached_vendors: &HashMap<String, String>) -> Vec<DiscoveredDevice> {
    scan_local_network_with_client(cached_vendors, false, false, None).await
}

/// Scans the local `/24` LAN using the embedded offline OUI table.
/// `_enable_internet_lookup` is retained for backwards compatibility; OUI lookups are always offline.
/// `cached_vendors` should be keyed by normalized uppercase colon-separated MAC address.
pub async fn scan_local_network_with_options(
    cached_vendors: &HashMap<String, String>,
    enable_internet_lookup: bool,
) -> Vec<DiscoveredDevice> {
    scan_local_network_with_client(cached_vendors, enable_internet_lookup, false, None).await
}

/// Scans the local `/24` LAN with optional active LAN probing (UDP port-9 ARP sweep + TCP port
/// fingerprinting). OUI vendor lookups always use the embedded offline table (zero external HTTP calls).
/// `_enable_internet_lookup` and `_shared_client` are retained for backwards compatibility.
/// `cached_vendors` should be keyed by normalized uppercase colon-separated MAC address.
pub async fn scan_local_network_with_client(
    cached_vendors: &HashMap<String, String>,
    _enable_internet_lookup: bool,
    active_lan_discovery: bool,
    _shared_client: Option<&reqwest::Client>,
) -> Vec<DiscoveredDevice> {
    scan_local_network_ex(cached_vendors, active_lan_discovery, active_lan_discovery).await
}

/// Scans the local `/24` LAN with independent control over the UDP port-9 `/24` ARP nudge
/// (`nudge_arp`) and TCP port fingerprinting (`probe_ports`).
/// OUI vendor lookups always use the embedded offline table (zero external HTTP calls).
/// `cached_vendors` should be keyed by normalized uppercase colon-separated MAC address.
pub async fn scan_local_network_ex(
    cached_vendors: &HashMap<String, String>,
    nudge_arp: bool,
    probe_ports: bool,
) -> Vec<DiscoveredDevice> {
    let local_ip = detect_local_ipv4();
    let gateway_ip = tokio::task::spawn_blocking(detect_default_gateway)
        .await
        .ok()
        .flatten();
    if nudge_arp {
        if let Some(ip) = local_ip {
            nudge_subnet_arp(ip).await;
        }
    }

    let entries = tokio::task::spawn_blocking(read_arp_entries)
        .await
        .unwrap_or_default();

    // Normalize caller-provided vendor cache keys so case/separator differences never miss.
    let normalized_vendors: HashMap<String, String> = cached_vendors
        .iter()
        .filter_map(|(k, v)| normalize_mac(k).map(|m| (m, v.clone())))
        .collect();

    let mut by_ip: BTreeMap<Ipv4Addr, DiscoveredDevice> = BTreeMap::new();
    let local_prefix = local_ip.map(|ip| {
        let [a, b, c, _] = ip.octets();
        (a, b, c)
    });

    for (ip, mac) in entries {
        let IpAddr::V4(v4) = ip else {
            continue;
        };
        let octets = v4.octets();
        if let Some((a, b, c)) = local_prefix {
            if (octets[0], octets[1], octets[2]) != (a, b, c) {
                continue;
            }
        }
        let is_gateway = match gateway_ip {
            Some(gw) => v4 == gw,
            None => octets[3] == 1,
        };
        let role = if Some(v4) == local_ip {
            "this_pc"
        } else if is_gateway {
            "router"
        } else {
            "device"
        };
        let vendor = lookup_oui_vendor_lang(&mac, Lang::En)
            .map(str::to_string)
            .or_else(|| normalized_vendors.get(&mac).cloned());
        by_ip.insert(
            v4,
            DiscoveredDevice {
                ip: v4.to_string(),
                mac: Some(mac),
                vendor,
                hostname: None,
                role: role.to_string(),
                device_type: None,
                online: true,
            },
        );
    }

    if let Some(ip) = local_ip {
        by_ip.entry(ip).or_insert_with(|| DiscoveredDevice {
            ip: ip.to_string(),
            mac: None,
            vendor: None,
            hostname: None,
            role: "this_pc".to_string(),
            device_type: Some("this_pc".to_string()),
            online: true,
        });
    }

    // Enrich online devices with a bounded semaphore (optional TCP fingerprint + local hostname).
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));

    let mut handles = Vec::new();
    for (v4, dev) in by_ip {
        let sem = Arc::clone(&semaphore);
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            let mut dev = dev;
            if dev.role == "this_pc" {
                dev.device_type = Some("this_pc".to_string());
                return Some(dev);
            }
            if dev.role == "router" {
                dev.device_type = Some("router".to_string());
                return Some(dev);
            }

            let (probed_type, host) = tokio::join!(
                async {
                    if probe_ports {
                        probe_device_type(v4).await
                    } else {
                        None
                    }
                },
                tokio::task::spawn_blocking(move || resolve_local_hostname(v4))
            );

            dev.hostname = host.ok().flatten();
            dev.device_type = probed_type.map(str::to_string).or_else(|| {
                infer_device_type_offline(
                    dev.vendor.as_deref(),
                    dev.hostname.as_deref(),
                    dev.mac.as_deref(),
                    &dev.role,
                )
            });
            Some(dev)
        }));
    }

    let mut devices = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(Some(d)) = h.await {
            devices.push(d);
        }
    }

    devices.sort_by(|a, b| {
        role_rank(&a.role).cmp(&role_rank(&b.role)).then_with(|| {
            let ip_a = a.ip.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED);
            let ip_b = b.ip.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED);
            ip_a.cmp(&ip_b)
        })
    });
    devices
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_and_unix_arp_tables_and_filters_special() {
        let sample = "\
Interface: 192.168.1.42 --- 0x7
  Internet Address      Physical Address      Type
  192.168.1.1           50-c7-bf-11-22-33     dynamic
  192.168.1.50          a4-5e-60-44-55-66     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  239.255.255.250       01-00-5e-7f-ff-fa     static
  255.255.255.255       ff-ff-ff-ff-ff-ff     static
  192.168.1.99          00-00-00-00-00-00     static
? (192.168.1.77) at dc:a6:32:aa:bb:cc [ether] on eth0
";
        let entries = parse_arp_table(sample);
        assert_eq!(entries.len(), 3);
        assert_eq!(
            entries[0],
            (
                IpAddr::from([192, 168, 1, 1]),
                "50:C7:BF:11:22:33".to_string()
            )
        );
        assert_eq!(
            entries[1],
            (
                IpAddr::from([192, 168, 1, 50]),
                "A4:5E:60:44:55:66".to_string()
            )
        );
        assert_eq!(
            entries[2],
            (
                IpAddr::from([192, 168, 1, 77]),
                "DC:A6:32:AA:BB:CC".to_string()
            )
        );
    }

    #[test]
    fn detects_locally_administered_randomized_macs() {
        assert!(is_locally_administered_mac("0A:09:3A:3A:65:C9"));
        assert!(is_locally_administered_mac("B6:F5:81:25:1D:C0"));
        assert!(is_locally_administered_mac("42:4B:2E:4E:DB:66"));
        assert!(!is_locally_administered_mac("68:27:37:96:23:05"));
        assert!(!is_locally_administered_mac("CC:64:1A:6B:4E:DF"));
    }

    #[test]
    fn shortens_verbose_vendor_names() {
        assert_eq!(
            shorten_vendor_name("Samsung Electronics Co.,Ltd"),
            "Samsung"
        );
        assert_eq!(shorten_vendor_name("Apple, Inc."), "Apple");
        assert_eq!(
            shorten_vendor_name("Xiaomi Communications Co Ltd"),
            "Xiaomi"
        );
        assert_eq!(shorten_vendor_name("ZTE Corporation"), "ZTE");
    }

    #[test]
    fn parses_tasklist_netstat_and_detects_risky_live_connection() {
        let tasklist = "\"chrome.exe\",\"1234\",\"Console\",\"1\",\"150,000 K\"\n\"nc.exe\",\"9999\",\"Console\",\"1\",\"5,000 K\"";
        let pids = parse_tasklist_csv(tasklist);
        assert_eq!(pids.get(&1234).map(String::as_str), Some("chrome.exe"));
        assert_eq!(pids.get(&9999).map(String::as_str), Some("nc.exe"));

        let netstat = "\
Active Connections
  Proto  Local Address          Foreign Address        State           PID
  TCP    192.168.1.6:51234      142.250.187.142:443    ESTABLISHED     1234
  TCP    192.168.1.6:51235      127.0.0.1:8080         ESTABLISHED     1234
  TCP    192.168.1.6:51236      45.33.32.156:4444      ESTABLISHED     9999
";
        let conns = parse_netstat_output(netstat, &pids);
        assert_eq!(conns.len(), 2);

        let apps = summarize_live_apps(&conns);
        assert_eq!(apps.len(), 2);

        let alerts = inspect_live_connections(&conns);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].detector, "live_connection");
        assert_eq!(alerts[0].metadata["process_name"], "nc.exe");
    }

    #[test]
    fn parses_turkish_and_english_ping_hostname() {
        assert_eq!(
            parse_ping_hostname(
                "Pinging DESKTOP-ABC [192.168.1.5] with 32 bytes of data:",
                "192.168.1.5"
            )
            .as_deref(),
            Some("DESKTOP-ABC")
        );
        assert_eq!(
            parse_ping_hostname(
                "192.168.1.5 yoklanıyor [192.168.1.5] 32 bayt veri:",
                "192.168.1.5"
            ),
            None
        );
        assert_eq!(
            parse_ping_hostname("yoklaniyor [192.168.1.5] 32 bayt veri:", "192.168.1.5"),
            None
        );
        assert_eq!(
            parse_ping_hostname("LAPTOP-TR [192.168.1.5] yoklanıyor:", "192.168.1.5").as_deref(),
            Some("LAPTOP-TR")
        );
    }

    #[test]
    fn parses_non_dot_one_gateways_and_linux_fallbacks() {
        let win_route = "\
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.254    192.168.1.10     25
";
        assert_eq!(
            parse_windows_default_gateway(win_route),
            Some(Ipv4Addr::new(192, 168, 1, 254))
        );
        assert_eq!(
            parse_unix_default_gateway("default via 10.0.0.254 dev eth0 proto dhcp"),
            Some(Ipv4Addr::new(10, 0, 0, 254))
        );
        assert_eq!(
            parse_unix_default_gateway("   gateway: 172.16.0.254\n"),
            Some(Ipv4Addr::new(172, 16, 0, 254))
        );

        let proc_arp = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.254    0x1         0x2         50:c7:bf:11:22:33     *        eth0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0
";
        let entries = parse_proc_net_arp(proc_arp);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, IpAddr::from([192, 168, 1, 254]));

        let ss_out_proto = "\
Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   ESTAB 0      0      192.168.1.10:51234 45.33.32.156:4444 users:((\"nc\",pid=4242,fd=3))
tcp   ESTAB 0      0      127.0.0.1:8080     127.0.0.1:50000   users:((\"app\",pid=100,fd=4))
udp   UNCONN 0     0      0.0.0.0:5353       0.0.0.0:*
";
        let ss_conns = parse_ss_output(ss_out_proto);
        assert_eq!(ss_conns.len(), 1);
        assert_eq!(ss_conns[0].pid, 4242);
        assert_eq!(ss_conns[0].process_name.as_deref(), Some("nc"));
    }

    #[test]
    fn offline_oui_resolution_uses_embedded_table() {
        assert_eq!(
            lookup_oui_vendor_lang("50:C7:BF:11:22:33", Lang::En),
            Some("TP-Link")
        );
        assert_eq!(
            lookup_oui_vendor_lang("08:00:27:AA:BB:CC", Lang::En),
            Some("VirtualBox (Virtual Machine)")
        );
        assert_eq!(lookup_oui_vendor_lang("02:FF:99:11:22:33", Lang::En), None);
        assert_eq!(
            infer_device_type_offline(
                lookup_oui_vendor_lang("A4:5E:60:11:22:33", Lang::En),
                None,
                None,
                "device"
            )
            .as_deref(),
            Some("phone")
        );
    }

    #[test]
    fn infer_device_type_offline_covers_all_categories() {
        assert_eq!(
            infer_device_type_offline(None, None, None, "this_pc").as_deref(),
            Some("this_pc")
        );
        assert_eq!(
            infer_device_type_offline(None, None, None, "router").as_deref(),
            Some("router")
        );
        assert_eq!(
            infer_device_type_offline(Some("Apple"), Some("Office-Laptop"), None, "device")
                .as_deref(),
            Some("pc")
        );
        assert_eq!(
            infer_device_type_offline(Some("Apple"), None, None, "device").as_deref(),
            Some("phone")
        );
        assert_eq!(
            infer_device_type_offline(None, None, Some("0A:09:3A:3A:65:C9"), "device").as_deref(),
            Some("phone")
        );
        assert_eq!(
            infer_device_type_offline(Some("Intel"), None, None, "device").as_deref(),
            Some("pc")
        );
        assert_eq!(
            infer_device_type_offline(Some("Espressif (IoT)"), None, None, "device").as_deref(),
            Some("iot")
        );
        assert_eq!(
            infer_device_type_offline(Some("Synology"), None, None, "device").as_deref(),
            Some("nas")
        );
        assert_eq!(
            infer_device_type_offline(None, Some("PS5-LivingRoom"), None, "device").as_deref(),
            Some("console")
        );
        assert_eq!(
            infer_device_type_offline(None, Some("HP-LaserJet-Pro"), None, "device").as_deref(),
            Some("printer")
        );
        assert_eq!(
            infer_device_type_offline(Some("VMware (Virtual Machine)"), None, None, "device")
                .as_deref(),
            Some("vm")
        );
        assert_eq!(
            infer_device_type_offline(Some("LG"), Some("LivingRoom-TV"), None, "device").as_deref(),
            Some("tv")
        );
        assert_eq!(
            infer_device_type_offline(Some("Ubiquiti"), None, None, "device").as_deref(),
            Some("network")
        );
        assert_eq!(
            infer_device_type_offline(None, Some("Switch-Floor2"), None, "device").as_deref(),
            Some("network")
        );
        assert_eq!(
            infer_device_type_offline(None, None, Some("68:27:37:96:23:05"), "device"),
            None
        );
    }
}
