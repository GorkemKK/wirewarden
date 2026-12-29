use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use etherparse::PacketBuilder;
use tokio::net::TcpListener;
use wirewarden::config::Config;
use wirewarden::demo::generate_demo_pcap_bytes;
use wirewarden::scanner::DiscoveredDevice;
use wirewarden::storage::SqliteAlertStore;
use wirewarden::web::{build_router, AppState};

async fn send_http(port: u16, method: &str, path: &str) -> (u16, String) {
    send_http_json(port, method, path, "").await
}

async fn send_http_json(port: u16, method: &str, path: &str, body: &str) -> (u16, String) {
    let extra = if body.is_empty() {
        vec![]
    } else {
        vec![("Content-Type", "application/json")]
    };
    let (status, _headers, resp_body) =
        send_http_raw(port, method, path, &extra, body.as_bytes()).await;
    (status, resp_body)
}

async fn send_http_raw(
    port: u16,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, BTreeMap<String, String>, String) {
    let method = method.to_string();
    let path = path.to_string();
    let headers_owned: Vec<(String, String)> = extra_headers
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    let body = body.to_vec();
    tokio::task::spawn_blocking(move || {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to test server");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in headers_owned {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).expect("write request head");
        if !body.is_empty() {
            stream.write_all(&body).expect("write request body");
        }

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).expect("read response");
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, resp_body) = text.split_once("\r\n\r\n").expect("valid HTTP response");
        let mut lines = head.lines();
        let status_code: u16 = lines
            .next()
            .expect("status line")
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("numeric status code");

        let mut resp_headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        (status_code, resp_headers, resp_body.to_string())
    })
    .await
    .expect("spawn_blocking join")
}

fn build_minimal_pcapng() -> Vec<u8> {
    let mut out = Vec::new();

    // Section Header Block (little-endian)
    let shb_len: u32 = 28;
    out.extend_from_slice(&0x0A0D_0D0Au32.to_le_bytes()); // block type
    out.extend_from_slice(&shb_len.to_le_bytes());
    out.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes()); // byte-order magic
    out.extend_from_slice(&1u16.to_le_bytes()); // version major
    out.extend_from_slice(&0u16.to_le_bytes()); // version minor
    out.extend_from_slice(&(-1i64).to_le_bytes()); // section length unspecified
    out.extend_from_slice(&shb_len.to_le_bytes());

    // Interface Description Block (Ethernet linktype = 1)
    let idb_len: u32 = 20;
    out.extend_from_slice(&0x0000_0001u32.to_le_bytes());
    out.extend_from_slice(&idb_len.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // LinkType Ethernet
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&65_535u32.to_le_bytes()); // snaplen
    out.extend_from_slice(&idb_len.to_le_bytes());

    // Enhanced Packet Block with a valid Ethernet/IPv4/TCP frame
    let builder = PacketBuilder::ethernet2(
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB],
    )
    .ipv4([192, 168, 1, 10], [93, 184, 216, 34], 64)
    .tcp(50_000, 443, 1, 64_240)
    .syn();
    let mut frame = Vec::with_capacity(builder.size(0));
    builder.write(&mut frame, &[]).expect("build tcp frame");

    let cap_len = frame.len() as u32;
    let pad_len = (4 - (frame.len() % 4)) % 4;
    let epb_len: u32 = 32 + cap_len + pad_len as u32;
    let ts: u64 = 1_700_000_000_000_000;
    out.extend_from_slice(&0x0000_0006u32.to_le_bytes()); // EPB
    out.extend_from_slice(&epb_len.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // interface_id
    out.extend_from_slice(&((ts >> 32) as u32).to_le_bytes()); // ts_high
    out.extend_from_slice(&(ts as u32).to_le_bytes()); // ts_low
    out.extend_from_slice(&cap_len.to_le_bytes()); // captured_len
    out.extend_from_slice(&cap_len.to_le_bytes()); // original_len
    out.extend_from_slice(&frame);
    out.resize(out.len() + pad_len, 0);
    out.extend_from_slice(&epb_len.to_le_bytes());

    out
}

fn extract_js_object_keys(
    src: &str,
    open_brace_idx: usize,
) -> (BTreeMap<String, Option<BTreeSet<String>>>, usize) {
    let bytes = src.as_bytes();
    assert_eq!(bytes[open_brace_idx], b'{');
    let mut keys = BTreeMap::new();
    let mut i = open_brace_idx + 1;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            panic!("unterminated JS object");
        }
        if bytes[i] == b'}' {
            return (keys, i + 1);
        }
        // Skip comments if any
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let key_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let key = src[key_start..i].to_string();
        assert!(!key.is_empty(), "expected JS key near offset {key_start}");
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        assert_eq!(bytes[i], b':', "expected ':' after key '{key}'");
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes[i] == b'{' {
            let (nested, next_i) = extract_js_object_keys(src, i);
            let nested_keys: BTreeSet<String> = nested.into_keys().collect();
            keys.insert(key, Some(nested_keys));
            i = next_i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b',' {
                i += 1;
            }
        } else {
            // Advance through value expression at depth 0 until ',' or '}'
            let mut depth = 0i32;
            let mut quote: Option<u8> = None;
            let mut escaped = false;
            while i < bytes.len() {
                let b = bytes[i];
                if let Some(q) = quote {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == q {
                        quote = None;
                    }
                    i += 1;
                    continue;
                }
                match b {
                    b'"' | b'\'' | b'`' => quote = Some(b),
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' => depth -= 1,
                    b'}' if depth == 0 => break,
                    b'}' => depth -= 1,
                    b',' if depth == 0 => {
                        i += 1;
                        break;
                    }
                    _ => {}
                }
                i += 1;
            }
            keys.insert(key, None);
        }
    }
    panic!("unterminated JS object");
}

static TEST_DB_COUNTER: AtomicU64 = AtomicU64::new(0);

fn spawn_test_server() -> (tokio::task::JoinHandle<()>, u16, std::path::PathBuf) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = TEST_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
    let db_path = std::env::temp_dir().join(format!(
        "wirewarden_web_test_{}_{}_{}.db",
        std::process::id(),
        nanos,
        seq
    ));
    SqliteAlertStore::open(&db_path).expect("init temp db");

    let mut config = Config::default();
    config.ai.enabled = false;
    config.ai.enable_internet_lookup = false;

    let state = Arc::new(AppState::new(db_path.clone(), config));
    let app = build_router(state);
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    std_listener
        .set_nonblocking(true)
        .expect("set nonblocking listener");
    let listener = TcpListener::from_std(std_listener).expect("tokio TcpListener");
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (server, port, db_path)
}

fn cleanup_db(db_path: &std::path::Path) {
    let _ = fs::remove_file(db_path);
    let _ = fs::remove_file(db_path.with_extension("db-wal"));
    let _ = fs::remove_file(db_path.with_extension("db-shm"));
}

#[tokio::test]
async fn web_dashboard_and_api_end_to_end() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = TEST_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
    let db_path = std::env::temp_dir().join(format!(
        "wirewarden_web_test_{}_{}_{}.db",
        std::process::id(),
        nanos,
        seq
    ));
    SqliteAlertStore::open(&db_path).expect("init temp db");

    let mut config = Config::default();
    config.ai.enabled = false;
    config.ai.enable_internet_lookup = false;

    let state = Arc::new(AppState::new(db_path.clone(), config));
    *state.live_devices.write().await = vec![
        DiscoveredDevice {
            ip: "192.168.1.10".to_string(),
            mac: None,
            vendor: None,
            hostname: None,
            role: "this_pc".to_string(),
            device_type: None,
            online: true,
        },
        DiscoveredDevice {
            ip: "192.168.1.1".to_string(),
            mac: None,
            vendor: None,
            hostname: None,
            role: "router".to_string(),
            device_type: None,
            online: true,
        },
        DiscoveredDevice {
            ip: "192.168.1.99".to_string(),
            mac: None,
            vendor: None,
            hostname: None,
            role: "device".to_string(),
            device_type: None,
            online: true,
        },
    ];
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Dashboard HTML
    let (status, html) = send_http(port, "GET", "/").await;
    assert_eq!(status, 200);
    assert!(html.contains("Wirewarden"));

    // 1b. Embedded static assets (CSS / JS)
    let (status, css_headers, css_body) =
        send_http_raw(port, "GET", "/assets/app.css", &[], b"").await;
    assert_eq!(status, 200);
    let css_ct = css_headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("");
    assert!(
        css_ct.contains("text/css"),
        "expected text/css content-type for /assets/app.css, got '{css_ct}'"
    );
    assert!(!css_body.is_empty());

    let (status, js_headers, js_body) =
        send_http_raw(port, "GET", "/assets/app.js", &[], b"").await;
    assert_eq!(status, 200);
    let js_ct = js_headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("");
    assert!(
        js_ct.contains("javascript"),
        "expected javascript content-type for /assets/app.js, got '{js_ct}'"
    );
    assert!(!js_body.is_empty());

    // 2. Demo analysis
    let (status, body) = send_http(port, "POST", "/api/analyze/demo").await;
    assert_eq!(status, 200);
    let demo_json: serde_json::Value = serde_json::from_str(&body).expect("valid demo JSON");
    assert_eq!(demo_json["stats"]["alerts_triggered"], 3);

    // 3. Summary endpoint
    let (status, body) = send_http(port, "GET", "/api/summary").await;
    assert_eq!(status, 200);
    let summary: serde_json::Value = serde_json::from_str(&body).expect("valid summary JSON");
    assert_eq!(summary["total_alerts"], 3);
    assert!(summary["health_score"].as_u64().unwrap() < 100);

    // 4. Alerts filtered by severity=high
    let (status, body) = send_http(port, "GET", "/api/alerts?min_severity=high").await;
    assert_eq!(status, 200);
    let alerts: serde_json::Value = serde_json::from_str(&body).expect("valid alerts JSON");
    let arr = alerts.as_array().expect("alerts array");
    assert_eq!(arr.len(), 2);
    for item in arr {
        assert!(!item["advice"]["plain_explanation"]
            .as_str()
            .unwrap()
            .is_empty());
        assert!(!item["advice"]["recommended_action"]
            .as_str()
            .unwrap()
            .is_empty());
    }

    // 4b. AI status & IP profile endpoints (strictly offline by default)
    assert!(!Config::default().ai.enable_internet_lookup);
    let (status, body) = send_http(port, "GET", "/api/ai/status").await;
    assert_eq!(status, 200);
    let ai_st: serde_json::Value = serde_json::from_str(&body).expect("valid AI status JSON");
    assert_eq!(ai_st["mode"], "smart");
    assert_eq!(ai_st["internet_lookup"], false);

    let (status, body) = send_http(port, "GET", "/api/ip/192.168.1.50").await;
    assert_eq!(status, 200);
    let ip_prof: serde_json::Value = serde_json::from_str(&body).expect("valid IP profile JSON");
    assert_eq!(ip_prof["scope"], "private_lan");
    assert!(!ip_prof["how_to_find"].as_array().unwrap().is_empty());

    let (status, body) = send_http(port, "GET", "/api/devices").await;
    assert_eq!(status, 200);
    let devs: serde_json::Value = serde_json::from_str(&body).expect("valid devices JSON");
    assert!(devs["devices"].is_array());

    // 4c. Alert investigation endpoint
    let first_id = arr[0]["id"].as_i64().expect("alert id");
    let (status, body) =
        send_http(port, "POST", &format!("/api/alerts/{first_id}/investigate")).await;
    assert_eq!(status, 200);
    let report: serde_json::Value = serde_json::from_str(&body).expect("valid investigation JSON");
    assert_eq!(report["alert_id"], first_id);
    assert!(!report["verdict"].as_str().unwrap().is_empty());
    assert!(matches!(
        report["confidence_level"].as_str().unwrap(),
        "dusuk" | "orta" | "yuksek"
    ));
    assert!(!report["evidence"].as_array().unwrap().is_empty());
    assert!(!report["possible_causes"].as_array().unwrap().is_empty());
    assert!(!report["recommended_steps"].as_array().unwrap().is_empty());

    // 4c-en. English i18n API checks (?lang=en)
    let (status, body) = send_http(port, "GET", "/api/summary?lang=en").await;
    assert_eq!(status, 200);
    let summary_en: serde_json::Value = serde_json::from_str(&body).expect("valid EN summary JSON");
    assert!(matches!(
        summary_en["status_label"].as_str().unwrap(),
        "Safe" | "Needs Attention" | "Risky" | "Critical Threat"
    ));
    assert!(summary_en["headline"]
        .as_str()
        .unwrap()
        .contains("alerts found"));

    let (status, body) = send_http(port, "GET", "/api/alerts?min_severity=high&lang=en").await;
    assert_eq!(status, 200);
    let alerts_en: serde_json::Value = serde_json::from_str(&body).expect("valid EN alerts JSON");
    let arr_en = alerts_en.as_array().expect("EN alerts array");
    assert_eq!(arr_en.len(), 2);
    for item in arr_en {
        assert_eq!(item["advice"]["friendly_title"], "Sample / Test Alert");
        let dev_label = item["device_label"].as_str().unwrap();
        assert!(!dev_label.is_empty());
        assert!(!dev_label.contains("cihazı") && !dev_label.starts_with("cihaz "));
        assert!(!item["short_headline"].as_str().unwrap().is_empty());
        assert!(!item["short_verdict"].as_str().unwrap().is_empty());
        assert!(!item["question_prompt"].as_str().unwrap().is_empty());
    }

    let (status, body) = send_http(port, "GET", "/api/ip/192.168.1.50?lang=en").await;
    assert_eq!(status, 200);
    let ip_en: serde_json::Value = serde_json::from_str(&body).expect("valid EN IP JSON");
    assert_eq!(ip_en["scope_label"], "Local Network Device (LAN)");
    assert!(ip_en["how_to_find"][0]
        .as_str()
        .unwrap()
        .contains("Connected Devices"));

    let (status, body) = send_http(
        port,
        "POST",
        &format!("/api/alerts/{first_id}/investigate?lang=en"),
    )
    .await;
    assert_eq!(status, 200);
    let report_en: serde_json::Value = serde_json::from_str(&body).expect("valid EN report JSON");
    assert_eq!(report_en["verdict_label"], "Suspicious");
    assert_eq!(report_en["confidence_label"], "Low confidence");
    assert!(report_en["summary"].as_str().unwrap().contains("demo"));
    assert_eq!(
        report_en["src_profile"]["scope_label"],
        "Local Network Device (LAN)"
    );
    assert!(report_en["recommended_steps"][0]
        .as_str()
        .unwrap()
        .contains("No action is required"));

    // Devices endpoint defaults to English (This PC / Router / Modem / Unknown device)
    let (status, body) = send_http(port, "GET", "/api/devices").await;
    assert_eq!(status, 200);
    let devs_en: serde_json::Value = serde_json::from_str(&body).expect("valid EN devices JSON");
    let dev_arr_en = devs_en["devices"].as_array().expect("EN devices array");
    assert_eq!(dev_arr_en[0]["display_name"], "This PC");
    assert_eq!(dev_arr_en[0]["role_label"], "This PC");
    assert_eq!(dev_arr_en[1]["display_name"], "Router / Modem");
    assert_eq!(dev_arr_en[1]["role_label"], "Router / Modem");
    assert_eq!(dev_arr_en[2]["display_name"], "Unknown device (.99)");
    assert_eq!(dev_arr_en[2]["role_label"], "Network Device");

    // Default IP profile endpoint returns English
    let (status, body) = send_http(port, "GET", "/api/ip/192.168.1.50").await;
    assert_eq!(status, 200);
    let ip_default_en: serde_json::Value = serde_json::from_str(&body).expect("valid EN IP JSON");
    assert_eq!(ip_default_en["scope_label"], "Local Network Device (LAN)");

    // Explicit Turkish override (?lang=tr)
    let (status, body) = send_http(port, "GET", "/api/devices?lang=tr").await;
    assert_eq!(status, 200);
    let devs_tr: serde_json::Value = serde_json::from_str(&body).expect("valid TR devices JSON");
    let dev_arr_tr = devs_tr["devices"].as_array().expect("TR devices array");
    assert_eq!(dev_arr_tr[0]["display_name"], "Bu Bilgisayar");
    assert_eq!(dev_arr_tr[1]["display_name"], "Modem / Router");
    assert_eq!(dev_arr_tr[2]["display_name"], "Bilinmeyen cihaz (.99)");

    let (status, body) = send_http(port, "GET", "/api/ip/192.168.1.50?lang=tr").await;
    assert_eq!(status, 200);
    let ip_tr: serde_json::Value = serde_json::from_str(&body).expect("valid TR IP JSON");
    assert_eq!(ip_tr["scope_label"], "Yerel Ağ Cihazı (LAN)");

    let (status, _) = send_http(port, "POST", "/api/alerts/999999/investigate").await;
    assert_eq!(status, 404);

    // 4d. Device naming ("Bu cihaz kimin?") & feedback suppression ("[Evet, normal]")
    let (status, body) = send_http_json(
        port,
        "POST",
        "/api/devices/192.168.1.88/name",
        r#"{"name":"Ayşe'nin Telefonu"}"#,
    )
    .await;
    assert_eq!(status, 200);
    let named: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(named["name"], "Ayşe'nin Telefonu");

    // Delete existing device -> 200 { deleted: true }
    let (status, body) = send_http(port, "DELETE", "/api/devices/192.168.1.88").await;
    assert_eq!(status, 200);
    let deleted: serde_json::Value = serde_json::from_str(&body).expect("valid delete JSON");
    assert_eq!(deleted["deleted"], true);
    assert_eq!(deleted["ip"], "192.168.1.88");

    // Delete missing device -> 404
    let (status, _) = send_http(port, "DELETE", "/api/devices/192.168.1.88").await;
    assert_eq!(status, 404);

    // Delete invalid IP -> 400
    let (status, _) = send_http(port, "DELETE", "/api/devices/not-an-ip").await;
    assert_eq!(status, 400);

    let (status, body) = send_http_json(
        port,
        "POST",
        &format!("/api/alerts/{first_id}/feedback"),
        r#"{"verdict":"normal"}"#,
    )
    .await;
    assert_eq!(status, 200);
    let fb: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(fb["trusted"], true);

    let (status, body) = send_http(port, "GET", "/api/alerts?min_severity=high").await;
    assert_eq!(status, 200);
    let filtered: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(filtered.as_array().unwrap().len(), 1);

    // 5. Clear alerts
    let (status, body) = send_http(port, "DELETE", "/api/alerts").await;
    assert_eq!(status, 200);
    let cleared: serde_json::Value = serde_json::from_str(&body).expect("valid clear JSON");
    assert_eq!(cleared["cleared"], 3);
    assert_eq!(cleared["summary"]["total_alerts"], 0);

    server.abort();
    cleanup_db(&db_path);
}

#[tokio::test]
async fn pcap_upload_validation_and_pcapng() {
    let (server, port, db_path) = spawn_test_server();

    // Empty upload -> 400
    let (status, _hdrs, _body) = send_http_raw(
        port,
        "POST",
        "/api/analyze/pcap",
        &[("Content-Type", "application/octet-stream")],
        b"",
    )
    .await;
    assert_eq!(status, 400);

    // Corrupt upload -> 400
    let (status, _hdrs, _body) = send_http_raw(
        port,
        "POST",
        "/api/analyze/pcap",
        &[("Content-Type", "application/octet-stream")],
        b"definitely-not-a-pcap-file-header-0123456789",
    )
    .await;
    assert_eq!(status, 400);

    // Valid classic PCAP -> 200 with 3 alerts
    let (demo_pcap, _) = generate_demo_pcap_bytes().expect("generate demo pcap bytes");
    let (status, _hdrs, body) = send_http_raw(
        port,
        "POST",
        "/api/analyze/pcap",
        &[("Content-Type", "application/octet-stream")],
        &demo_pcap,
    )
    .await;
    assert_eq!(status, 200);
    let classic_json: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
    assert_eq!(classic_json["stats"]["alerts_triggered"], 3);

    // Valid PCAPNG -> 200 with 1 processed packet
    let pcapng = build_minimal_pcapng();
    let (status, _hdrs, body) = send_http_raw(
        port,
        "POST",
        "/api/analyze/pcap",
        &[("Content-Type", "application/octet-stream")],
        &pcapng,
    )
    .await;
    assert_eq!(status, 200);
    let ng_json: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
    assert_eq!(ng_json["stats"]["packets_processed"], 1);

    server.abort();
    cleanup_db(&db_path);
}

#[tokio::test]
async fn filters_trusted_rules_and_live_endpoints() {
    let (server, port, db_path) = spawn_test_server();

    // Seed demo alerts
    let (status, _) = send_http(port, "POST", "/api/analyze/demo").await;
    assert_eq!(status, 200);

    // Filter by detector
    let (status, body) = send_http(port, "GET", "/api/alerts?detector=dns_tunneling").await;
    assert_eq!(status, 200);
    let dns_alerts: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
    let dns_arr = dns_alerts.as_array().expect("array");
    assert_eq!(dns_arr.len(), 1);
    assert_eq!(dns_arr[0]["detector"], "dns_tunneling");

    // Filter by q (search)
    let (status, body) = send_http(port, "GET", "/api/alerts?q=dns_tunneling").await;
    assert_eq!(status, 200);
    let q_alerts: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
    assert_eq!(q_alerts.as_array().unwrap().len(), 1);

    let (status, body) = send_http(port, "GET", "/api/alerts?q=no-match-zzz-999").await;
    assert_eq!(status, 200);
    let q_empty: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
    assert_eq!(q_empty.as_array().unwrap().len(), 0);

    // Mark dns_tunneling alert normal (suppressed)
    let dns_id = dns_arr[0]["id"].as_i64().expect("dns alert id");
    let (status, _) = send_http_json(
        port,
        "POST",
        &format!("/api/alerts/{dns_id}/feedback"),
        r#"{"verdict":"normal"}"#,
    )
    .await;
    assert_eq!(status, 200);

    // Default hides suppressed alert
    let (status, body) = send_http(port, "GET", "/api/alerts?detector=dns_tunneling").await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // include_trusted=true shows suppressed alert
    let (status, body) = send_http(
        port,
        "GET",
        "/api/alerts?detector=dns_tunneling&include_trusted=true",
    )
    .await;
    assert_eq!(status, 200);
    let inc: serde_json::Value = serde_json::from_str(&body).unwrap();
    let inc_arr = inc.as_array().unwrap();
    assert_eq!(inc_arr.len(), 1);
    assert_eq!(inc_arr[0]["is_trusted"], true);

    // DELETE /api/trusted-rules restores visibility
    let (status, body) = send_http(port, "DELETE", "/api/trusted-rules").await;
    assert_eq!(status, 200);
    let cleared: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(cleared["cleared"], 1);

    let (status, body) = send_http(port, "GET", "/api/alerts?detector=dns_tunneling").await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // GET /api/live-connections & POST /api/scan
    let (status, body) = send_http(port, "GET", "/api/live-connections").await;
    assert_eq!(status, 200);
    let live: serde_json::Value = serde_json::from_str(&body).expect("valid live JSON");
    assert!(live["apps"].is_array());
    assert!(live["total_connections"].is_u64());

    let (status, body) = send_http(port, "POST", "/api/scan").await;
    assert_eq!(status, 200);
    let scan: serde_json::Value = serde_json::from_str(&body).expect("valid scan JSON");
    assert!(scan["devices"].is_array());
    assert!(scan["total_count"].is_u64());

    server.abort();
    cleanup_db(&db_path);
}

#[tokio::test]
async fn validation_errors_csrf_and_security_headers() {
    let (server, port, db_path) = spawn_test_server();

    // Seed 1 demo run for feedback test
    let (status, _) = send_http(port, "POST", "/api/analyze/demo").await;
    assert_eq!(status, 200);
    let (_, body) = send_http(port, "GET", "/api/alerts?limit=1").await;
    let first_id = serde_json::from_str::<serde_json::Value>(&body).unwrap()[0]["id"]
        .as_i64()
        .unwrap();

    // 400 validation paths
    let (status, _) = send_http(port, "GET", "/api/alerts?min_severity=extreme").await;
    assert_eq!(status, 400);

    let (status, _) = send_http(port, "GET", "/api/ip/not-an-ip").await;
    assert_eq!(status, 400);

    let (status, _) = send_http_json(
        port,
        "POST",
        "/api/devices/not-an-ip/name",
        r#"{"name":"Phone"}"#,
    )
    .await;
    assert_eq!(status, 400);

    let (status, _) = send_http_json(
        port,
        "POST",
        "/api/devices/192.168.1.55/name",
        r#"{"name":"   "}"#,
    )
    .await;
    assert_eq!(status, 400);

    let long_name = "a".repeat(81);
    let long_payload = serde_json::json!({ "name": long_name }).to_string();
    let (status, _) = send_http_json(
        port,
        "POST",
        "/api/devices/192.168.1.55/name",
        &long_payload,
    )
    .await;
    assert_eq!(status, 400);

    let (status, _) = send_http_json(
        port,
        "POST",
        &format!("/api/alerts/{first_id}/feedback"),
        r#"{"verdict":"malicious"}"#,
    )
    .await;
    assert_eq!(status, 400);

    // CSRF protection -> 403
    let (status, _, _) = send_http_raw(
        port,
        "POST",
        "/api/analyze/demo",
        &[("Sec-Fetch-Site", "cross-site")],
        b"",
    )
    .await;
    assert_eq!(status, 403);

    let (status, _, _) = send_http_raw(
        port,
        "POST",
        "/api/analyze/demo",
        &[("Origin", "http://evil.example")],
        b"",
    )
    .await;
    assert_eq!(status, 403);

    let (status, _, _) =
        send_http_raw(port, "DELETE", "/api/alerts", &[("Origin", "null")], b"").await;
    assert_eq!(status, 403);

    // Security headers on HTML dashboard
    let (status, headers, _html) = send_http_raw(port, "GET", "/", &[], b"").await;
    assert_eq!(status, 200);
    assert_eq!(
        headers.get("x-frame-options").map(String::as_str),
        Some("DENY")
    );
    assert_eq!(
        headers.get("x-content-type-options").map(String::as_str),
        Some("nosniff")
    );
    let csp = headers
        .get("content-security-policy")
        .expect("CSP header on HTML response");
    assert!(csp.contains("frame-ancestors 'none'"));

    server.abort();
    cleanup_db(&db_path);
}

#[test]
fn dashboard_i18n_tr_en_key_parity() {
    let js = include_str!("../src/web/static/app.js");
    let marker = "const I18N = {";
    let start = js.find(marker).expect("I18N object in app.js") + marker.len() - 1;
    let (locales, _) = extract_js_object_keys(js, start);
    assert!(locales.contains_key("tr"), "missing I18N.tr");
    assert!(locales.contains_key("en"), "missing I18N.en");

    let tr_pos = js[start..].find("tr: {").expect("tr object") + start + 4;
    let (tr_keys, after_tr) = extract_js_object_keys(js, tr_pos);
    let en_pos = js[after_tr..].find("en: {").expect("en object") + after_tr + 4;
    let (en_keys, _) = extract_js_object_keys(js, en_pos);

    let tr_set: BTreeSet<&String> = tr_keys.keys().collect();
    let en_set: BTreeSet<&String> = en_keys.keys().collect();
    let missing_in_en: Vec<&&String> = tr_set.difference(&en_set).collect();
    let missing_in_tr: Vec<&&String> = en_set.difference(&tr_set).collect();
    assert!(
        missing_in_en.is_empty() && missing_in_tr.is_empty(),
        "I18N top-level key mismatch: missing_in_en={missing_in_en:?}, missing_in_tr={missing_in_tr:?}"
    );

    for (k, tr_nested) in &tr_keys {
        let en_nested = en_keys.get(k).unwrap();
        assert_eq!(
            tr_nested, en_nested,
            "I18N nested key mismatch for '{k}': tr={tr_nested:?}, en={en_nested:?}"
        );
    }
}

async fn send_http_with_host(
    port: u16,
    method: &str,
    path: &str,
    host: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, BTreeMap<String, String>, String) {
    let method = method.to_string();
    let path = path.to_string();
    let host = host.to_string();
    let headers_owned: Vec<(String, String)> = extra_headers
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    let body = body.to_vec();
    tokio::task::spawn_blocking(move || {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to test server");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in headers_owned {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).expect("write request head");
        if !body.is_empty() {
            stream.write_all(&body).expect("write request body");
        }
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).expect("read response");
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, resp_body) = text.split_once("\r\n\r\n").expect("valid HTTP response");
        let mut lines = head.lines();
        let status_code: u16 = lines
            .next()
            .expect("status line")
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("numeric status code");
        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        (status_code, headers, resp_body.to_string())
    })
    .await
    .expect("spawn_blocking join")
}

#[tokio::test]
async fn non_loopback_enforces_host_header_and_auth_token() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = TEST_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
    let db_path = std::env::temp_dir().join(format!(
        "wirewarden_non_loopback_sec_{}_{}_{}.db",
        std::process::id(),
        nanos,
        seq
    ));
    SqliteAlertStore::open(&db_path).expect("init temp db");

    let mut config = Config::default();
    config.ai.enabled = false;
    config.ai.enable_internet_lookup = false;
    config.allowed_hosts = vec!["homelab.local".to_string()];

    let state = Arc::new(
        AppState::new(db_path.clone(), config)
            .with_loopback_only(false)
            .with_auth_token(Some("test-secret-token".to_string())),
    );
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Disallowed Host header must be rejected with 403 on GET, POST, and DELETE
    for (method, path) in [
        ("GET", "/api/alerts"),
        ("POST", "/api/analyze/demo"),
        ("DELETE", "/api/alerts"),
    ] {
        let (status, _hdrs, _body) =
            send_http_with_host(port, method, path, "evil.example", &[], b"").await;
        assert_eq!(
            status, 403,
            "expected 403 for {method} {path} with Host: evil.example"
        );
    }

    let host_ip = format!("127.0.0.1:{port}");
    // Valid IP Host without token -> 401
    for (method, path) in [
        ("GET", "/api/alerts"),
        ("GET", "/api/devices/192.168.1.10/history"),
        ("GET", "/api/report/weekly"),
        ("POST", "/api/report/weekly/send"),
    ] {
        let (status, _hdrs, _body) =
            send_http_with_host(port, method, path, &host_ip, &[], b"").await;
        assert_eq!(status, 401, "expected 401 without token on {method} {path}");
    }

    // Valid IP Host with Bearer token -> 200
    let (status, _hdrs, _body) = send_http_with_host(
        port,
        "GET",
        "/api/alerts",
        &host_ip,
        &[("Authorization", "Bearer test-secret-token")],
        b"",
    )
    .await;
    assert_eq!(status, 200);

    // Configured allowed_hosts entry with token -> 200
    let host_allowed = format!("homelab.local:{port}");
    let (status, _hdrs, _body) = send_http_with_host(
        port,
        "GET",
        "/api/alerts",
        &host_allowed,
        &[("Authorization", "Bearer test-secret-token")],
        b"",
    )
    .await;
    assert_eq!(status, 200);

    // POST /api/auth with wrong token -> 401
    let (status, _hdrs, _body) = send_http_with_host(
        port,
        "POST",
        "/api/auth",
        &host_ip,
        &[("Content-Type", "application/json")],
        br#"{"token":"wrong"}"#,
    )
    .await;
    assert_eq!(status, 401);

    // POST /api/auth with valid token -> 200 + HttpOnly cookie
    let (status, hdrs, _body) = send_http_with_host(
        port,
        "POST",
        "/api/auth",
        &host_ip,
        &[("Content-Type", "application/json")],
        br#"{"token":"test-secret-token"}"#,
    )
    .await;
    assert_eq!(status, 200);
    let set_cookie = hdrs.get("set-cookie").expect("Set-Cookie header");
    assert!(set_cookie.contains("ww_token=test-secret-token"));
    assert!(set_cookie.contains("HttpOnly"));

    // Cookie authentication -> 200
    let (status, _hdrs, _body) = send_http_with_host(
        port,
        "GET",
        "/api/alerts",
        &host_ip,
        &[("Cookie", "ww_token=test-secret-token")],
        b"",
    )
    .await;
    assert_eq!(status, 200);

    server.abort();
    cleanup_db(&db_path);
}

#[tokio::test]
async fn device_history_weekly_report_and_new_device_alert_endpoints() {
    use std::net::{IpAddr, Ipv4Addr};
    use wirewarden::alert::{Alert, Severity};

    let (server, port, db_path) = spawn_test_server();

    // Seed a device with a presence event and a new_device alert directly into SQLite
    {
        let store = SqliteAlertStore::open(&db_path).expect("reopen temp db");
        store
            .upsert_device_auto_with_status(
                "192.168.1.42",
                Some("Guest-Phone"),
                Some("AA:BB:CC:DD:EE:42"),
                Some("Apple"),
            )
            .expect("upsert device");
        store
            .record_device_event("192.168.1.42", Some("AA:BB:CC:DD:EE:42"), "first_seen")
            .expect("record first_seen event");
        store
            .record_device_event("192.168.1.42", Some("AA:BB:CC:DD:EE:42"), "offline")
            .expect("record offline event");

        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42));
        let alert = Alert {
            timestamp: chrono::Utc::now(),
            severity: Severity::Medium,
            detector: "new_device".to_string(),
            title: "New device joined: Guest-Phone".to_string(),
            description: "New device 'Guest-Phone' (192.168.1.42) joined.".to_string(),
            src_ip: ip,
            src_port: None,
            dst_ip: ip,
            dst_port: 0,
            metadata: serde_json::json!({
                "device_name": "Guest-Phone",
                "vendor": "Apple",
                "src_mac": "AA:BB:CC:DD:EE:42",
                "hostname": "Guest-Phone",
                "device_type": "phone_ios",
            }),
        };
        store.insert(&alert).expect("insert new_device alert");
    }

    // GET /api/devices/{ip}/history -> 400 on invalid IP
    let (status, _) = send_http(port, "GET", "/api/devices/not-an-ip/history").await;
    assert_eq!(status, 400);

    // GET /api/devices/{ip}/history -> 404 on unknown device
    let (status, _) = send_http(port, "GET", "/api/devices/192.168.1.250/history").await;
    assert_eq!(status, 404);

    // GET /api/devices/{ip}/history -> 200 with first_seen, last_seen, events
    let (status, body) = send_http(port, "GET", "/api/devices/192.168.1.42/history").await;
    assert_eq!(status, 200);
    let hist: serde_json::Value = serde_json::from_str(&body).expect("valid history JSON");
    assert_eq!(hist["ip"], "192.168.1.42");
    assert!(hist["first_seen"].as_str().is_some());
    assert!(hist["last_seen"].as_str().is_some());
    let events = hist["events"].as_array().expect("events array");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["event_type"], "offline");
    assert_eq!(events[1]["event_type"], "first_seen");

    // GET /api/devices includes first_seen
    let (status, body) = send_http(port, "GET", "/api/devices").await;
    assert_eq!(status, 200);
    let devs: serde_json::Value = serde_json::from_str(&body).expect("valid devices JSON");
    let dev = devs["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["ip"] == "192.168.1.42")
        .expect("seeded device in /api/devices");
    assert!(dev["first_seen"].as_str().is_some());

    // GET /api/report/weekly -> valid WeeklyDigest JSON
    let (status, body) = send_http(port, "GET", "/api/report/weekly?lang=en").await;
    assert_eq!(status, 200);
    let digest: serde_json::Value = serde_json::from_str(&body).expect("valid digest JSON");
    assert_eq!(digest["period_days"], 7);
    assert_eq!(digest["total_alerts"], 1);
    assert_eq!(digest["high_or_critical"], 0);
    assert_eq!(digest["new_devices"], 1);
    assert_eq!(digest["total_devices"], 1);
    assert!(digest["health_score"].is_u64());
    assert!(digest["top_sources"].is_array());
    assert!(digest["top_detectors"].is_array());
    assert!(digest["summary_text"]
        .as_str()
        .unwrap()
        .contains("Last 7 days"));

    // POST /api/report/weekly/send -> 400 when no webhook configured
    let (status, _) = send_http(port, "POST", "/api/report/weekly/send").await;
    assert_eq!(status, 400);

    // GET /api/alerts?detector=new_device localized EN and TR
    let (status, body) = send_http(port, "GET", "/api/alerts?detector=new_device&lang=en").await;
    assert_eq!(status, 200);
    let alerts_en: serde_json::Value = serde_json::from_str(&body).expect("valid EN alerts JSON");
    let arr_en = alerts_en.as_array().unwrap();
    assert_eq!(arr_en.len(), 1);
    assert_eq!(arr_en[0]["question_prompt"], "Is this your device?");
    assert!(arr_en[0]["short_headline"]
        .as_str()
        .unwrap()
        .contains("New device joined"));

    let (status, body) = send_http(port, "GET", "/api/alerts?detector=new_device&lang=tr").await;
    assert_eq!(status, 200);
    let alerts_tr: serde_json::Value = serde_json::from_str(&body).expect("valid TR alerts JSON");
    let arr_tr = alerts_tr.as_array().unwrap();
    assert_eq!(arr_tr.len(), 1);
    assert_eq!(arr_tr[0]["question_prompt"], "Bu cihaz sizin mi?");
    assert!(arr_tr[0]["short_headline"]
        .as_str()
        .unwrap()
        .contains("Ağa yeni cihaz katıldı"));

    // Marking a new_device alert as normal suppresses it in both /api/alerts and /api/summary
    let new_dev_alert_id = arr_en[0]["id"].as_i64().expect("new_device alert id");
    let (status, body) = send_http_json(
        port,
        "POST",
        &format!("/api/alerts/{new_dev_alert_id}/feedback"),
        r#"{"verdict":"normal"}"#,
    )
    .await;
    assert_eq!(status, 200);
    let fb: serde_json::Value = serde_json::from_str(&body).expect("valid feedback JSON");
    assert_eq!(fb["target"], "AA:BB:CC:DD:EE:42");
    assert_eq!(fb["trusted"], true);

    let (status, body) = send_http(port, "GET", "/api/alerts?detector=new_device").await;
    assert_eq!(status, 200);
    let suppressed_alerts: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
    assert_eq!(suppressed_alerts.as_array().unwrap().len(), 0);

    let (status, body) = send_http(port, "GET", "/api/summary").await;
    assert_eq!(status, 200);
    let summary: serde_json::Value = serde_json::from_str(&body).expect("valid summary JSON");
    assert_eq!(summary["total_alerts"], 0);
    assert_eq!(summary["suppressed_count"], 1);

    // Weekly report agrees with /api/summary after trusted suppression
    let (status, body) = send_http(port, "GET", "/api/report/weekly?lang=en").await;
    assert_eq!(status, 200);
    let digest_after: serde_json::Value = serde_json::from_str(&body).expect("valid digest JSON");
    assert_eq!(digest_after["total_alerts"], 0);
    assert_eq!(digest_after["health_score"], 100);

    // Forgetting a device removes its presence events so history returns 404
    let (status, _) = send_http(port, "DELETE", "/api/devices/192.168.1.42").await;
    assert_eq!(status, 200);
    let (status, _) = send_http(port, "GET", "/api/devices/192.168.1.42/history").await;
    assert_eq!(status, 404);

    server.abort();
    cleanup_db(&db_path);
}
