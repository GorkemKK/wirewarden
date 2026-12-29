use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock, Semaphore};

use crate::advisor::{
    explain_alert_lang, summarize_alerts_lang, AlertAdvice, Lang, SecuritySummary,
};
use crate::alert::{Alert, AlertError, AlertSink, Severity};
use crate::capture::pcap_file::PcapFileReader;
use crate::capture::PacketSource;
use crate::config::Config;
use crate::demo::DemoPacketSource;
use crate::detectors::build_detectors;
use crate::discovery::{spawn_passive_listeners, PassiveDeviceHint, PassiveDiscoveryStore};
use crate::engine::{AllowlistMatcher, Engine, RunStats};
use crate::flow::FlowTracker;
use crate::intel::{
    ai_status_lang_with_client, identify_service, investigate_alert_lang_with_client,
    is_demo_or_test_alert, normalize_mac, profile_ip_lang_with_client, AiStatus,
    InvestigationReport, IpProfile, OllamaProbeCache,
};
use crate::notify::{WebhookNotifier, WeeklyDigest};
use crate::scanner::{
    infer_device_type_offline, inspect_live_connections, scan_live_connections,
    scan_local_network_ex, summarize_live_apps, AppTrafficSummary, DiscoveredDevice,
};
use crate::storage::{AlertFilter, DeviceEvent, DeviceInfo, SqliteAlertStore, TrustedRule};

const AUTO_SCAN_INTERVAL_SECS: u64 = 60;
const MAX_CONCURRENT_PCAP_ANALYSES: usize = 2;
const MAX_LIVE_ALERTED_KEYS: usize = 2_000;
const MAX_STORED_ALERTS: usize = 50_000;
const MAX_STORED_DEVICE_EVENTS: usize = 20_000;
const WEEKLY_DIGEST_INTERVAL_SECS: u64 = 7 * 24 * 60 * 60;
const DEFAULT_DEVICE_HISTORY_LIMIT: usize = 100;
const HTTP_CLIENT_TIMEOUT_SECS: u64 = 12;
const CSP_HEADER_VALUE: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

const MAX_UPLOAD_BYTES: usize = 100 * 1024 * 1024;
const MAX_SUMMARY_ALERTS: usize = 10_000;
const DEFAULT_ALERT_LIMIT: usize = 50;
const MAX_ALERT_LIMIT: usize = 500;
const INDEX_HTML: &str = include_str!("static/index.html");
const APP_CSS: &str = include_str!("static/app.css");
const APP_JS: &str = include_str!("static/app.js");

#[derive(Debug, Error)]
pub enum WebError {
    #[error("failed to initialize alert store: {0}")]
    Storage(#[from] crate::storage::StorageError),
    #[error("failed to bind TCP listener on {addr}: {source}")]
    Bind {
        addr: String,
        source: std::io::Error,
    },
    #[error("live capture error: {0}")]
    LiveCapture(String),
    #[error("invalid auth token: {0}")]
    InvalidAuthToken(String),
    #[error("HTTP server error: {0}")]
    Serve(std::io::Error),
}

/// Bounded FIFO deduplication set that evicts oldest entries instead of clearing all keys at once.
#[derive(Debug, Default)]
pub struct BoundedKeySet {
    set: HashSet<String>,
    order: VecDeque<String>,
    max_len: usize,
}

impl BoundedKeySet {
    pub fn new(max_len: usize) -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            max_len: max_len.max(1),
        }
    }

    /// Inserts `key` and returns `true` if it was not already present.
    pub fn insert(&mut self, key: String) -> bool {
        if self.set.contains(&key) {
            return false;
        }
        while self.order.len() >= self.max_len {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
        self.order.push_back(key.clone());
        self.set.insert(key)
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    pub fn contains(&self, key: &str) -> bool {
        self.set.contains(key)
    }
}

/// Shared state passed to Axum route handlers.
pub struct AppState {
    pub db_path: PathBuf,
    pub store: Arc<std::sync::Mutex<SqliteAlertStore>>,
    pub http_client: reqwest::Client,
    pub ollama_cache: Arc<OllamaProbeCache>,
    pub config: Config,
    pub webhook: Option<Arc<WebhookNotifier>>,
    pub loopback_only: bool,
    pub auth_token: Option<String>,
    pub pcap_semaphore: Arc<Semaphore>,
    pub scan_lock: Arc<Mutex<()>>,
    pub live_devices: RwLock<Vec<DiscoveredDevice>>,
    pub live_apps: RwLock<Vec<AppTrafficSummary>>,
    pub live_total_connections: RwLock<usize>,
    pub live_alerted_keys: RwLock<BoundedKeySet>,
    pub last_scan_at: RwLock<Option<DateTime<Utc>>>,
    pub passive_discovery: PassiveDiscoveryStore,
}

fn build_shared_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(HTTP_CLIENT_TIMEOUT_SECS))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

fn lock_store(
    store: &std::sync::Mutex<SqliteAlertStore>,
) -> Result<std::sync::MutexGuard<'_, SqliteAlertStore>, String> {
    store
        .lock()
        .map_err(|_| "alert store mutex poisoned".to_string())
}

impl AppState {
    pub fn new(db_path: PathBuf, config: Config) -> Self {
        let store = SqliteAlertStore::open(&db_path).expect("failed to open SQLite alert store");
        Self::from_store(db_path, config, store)
    }

    fn from_store(db_path: PathBuf, config: Config, store: SqliteAlertStore) -> Self {
        let webhook = match WebhookNotifier::from_alerting_config(&config.alerting) {
            Ok(notifier) => notifier.map(Arc::new),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "failed to initialize webhook notifier; continuing without webhooks"
                );
                None
            }
        };
        Self {
            db_path,
            store: Arc::new(std::sync::Mutex::new(store)),
            http_client: build_shared_http_client(),
            ollama_cache: Arc::new(OllamaProbeCache::default()),
            config,
            webhook,
            loopback_only: true,
            auth_token: None,
            pcap_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_PCAP_ANALYSES)),
            scan_lock: Arc::new(Mutex::new(())),
            live_devices: RwLock::new(Vec::new()),
            live_apps: RwLock::new(Vec::new()),
            live_total_connections: RwLock::new(0),
            live_alerted_keys: RwLock::new(BoundedKeySet::new(MAX_LIVE_ALERTED_KEYS)),
            last_scan_at: RwLock::new(None),
            passive_discovery: PassiveDiscoveryStore::new(),
        }
    }

    pub fn with_loopback_only(mut self, loopback_only: bool) -> Self {
        self.loopback_only = loopback_only;
        self
    }

    pub fn with_auth_token(mut self, auth_token: Option<String>) -> Self {
        self.auth_token = auth_token.and_then(|t| {
            let trimmed = t.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        });
        self
    }
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: message.into(),
        }
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: message.into(),
        }
    }

    fn too_many_requests(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: message.into(),
        }
    }

    fn internal(detail: impl Into<String>) -> Self {
        let detail = detail.into();
        tracing::error!(error = %detail, "internal web API error");
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "Internal server error".to_string(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorBody {
                error: self.message,
            }),
        )
            .into_response()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EnrichedAlert {
    pub id: i64,
    pub timestamp: DateTime<Utc>,
    pub severity: Severity,
    pub detector: String,
    pub title: String,
    pub description: String,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub metadata: serde_json::Value,
    pub device_label: String,
    pub device_named: bool,
    pub custom_name: Option<String>,
    pub service_name: Option<String>,
    pub is_demo: bool,
    pub is_trusted: bool,
    pub short_headline: String,
    pub short_verdict: String,
    pub question_prompt: String,
    pub advice: AlertAdvice,
}

#[derive(Debug, Deserialize, Default)]
struct LangQuery {
    lang: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AlertsQuery {
    limit: Option<usize>,
    min_severity: Option<String>,
    detector: Option<String>,
    q: Option<String>,
    include_trusted: Option<bool>,
    lang: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DeviceNamePayload {
    name: String,
}

#[derive(Debug, Deserialize)]
struct FeedbackPayload {
    verdict: String,
}

#[derive(Debug, Serialize)]
struct LabeledSource {
    ip: String,
    label: String,
    count: usize,
}

#[derive(Debug, Serialize)]
struct SummaryResponse {
    #[serde(flatten)]
    summary: SecuritySummary,
    suppressed_count: usize,
    all_demo: bool,
    top_source_labels: Vec<LabeledSource>,
}

#[derive(Debug, Serialize)]
struct AnalyzeResponse {
    stats: RunStats,
    summary: SummaryResponse,
}

#[derive(Debug, Serialize)]
struct ClearResponse {
    cleared: usize,
    summary: SummaryResponse,
}

#[derive(Debug, Serialize)]
struct DeleteTrustedRuleResponse {
    id: i64,
    deleted: bool,
    summary: SummaryResponse,
}

#[derive(Debug, Serialize)]
struct FeedbackResponse {
    alert_id: i64,
    target: String,
    trusted: bool,
}

#[derive(Debug, Serialize)]
struct DeviceNameResponse {
    ip: String,
    name: String,
}

#[derive(Debug, Serialize)]
struct DeleteDeviceResponse {
    ip: String,
    deleted: bool,
}

#[derive(Debug, Clone, Serialize)]
struct DeviceView {
    ip: String,
    display_name: String,
    custom_name: Option<String>,
    mac: Option<String>,
    vendor: Option<String>,
    role: String,
    role_label: String,
    #[serde(default)]
    device_type: Option<String>,
    online: bool,
    #[serde(default)]
    is_unknown: bool,
    #[serde(default)]
    last_seen: Option<String>,
    #[serde(default)]
    first_seen: Option<String>,
}

#[derive(Debug, Serialize)]
struct DeviceHistoryResponse {
    ip: String,
    first_seen: Option<String>,
    last_seen: Option<String>,
    events: Vec<DeviceEvent>,
}

#[derive(Debug, Serialize)]
struct WeeklyDigestSendResponse {
    sent: bool,
    digest: WeeklyDigest,
}

#[derive(Debug, Serialize)]
struct DevicesResponse {
    last_scan_at: Option<DateTime<Utc>>,
    online_count: usize,
    total_count: usize,
    devices: Vec<DeviceView>,
}

#[derive(Debug, Serialize)]
struct LiveConnectionsResponse {
    last_scan_at: Option<DateTime<Utc>>,
    total_connections: usize,
    apps: Vec<AppTrafficSummary>,
}

fn format_bind_addr(host: &str, port: u16) -> String {
    let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
    if trimmed.contains(':') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

fn is_loopback_host_name(host: &str) -> bool {
    let bare = host.trim().trim_matches(|c| c == '[' || c == ']');
    bare.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

fn extract_host_without_port(authority: &str) -> &str {
    let trimmed = authority.trim();
    if let Some(after_bracket) = trimmed.strip_prefix('[') {
        after_bracket.split(']').next().unwrap_or("")
    } else if let Some((h, _)) = trimmed.rsplit_once(':') {
        h
    } else {
        trimmed
    }
}

fn is_valid_origin_for_host(origin: &str, host: &str) -> bool {
    let origin_trimmed = origin.trim();
    if origin_trimmed.eq_ignore_ascii_case("null") {
        return false;
    }
    let lower = origin_trimmed.to_ascii_lowercase();
    let authority = if let Some(rest) = origin_trimmed
        .get(8..)
        .filter(|_| lower.starts_with("https://"))
    {
        rest
    } else if let Some(rest) = origin_trimmed
        .get(7..)
        .filter(|_| lower.starts_with("http://"))
    {
        rest
    } else {
        return false;
    };
    let origin_authority = authority.split('/').next().unwrap_or("").trim();
    !origin_authority.is_empty() && origin_authority.eq_ignore_ascii_case(host.trim())
}

fn is_ip_literal(host: &str) -> bool {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    bare.parse::<IpAddr>().is_ok()
}

fn is_allowed_host(bare: &str, loopback_only: bool, allowed_hosts: &[String]) -> bool {
    if is_loopback_host_name(bare) {
        return true;
    }
    if !loopback_only && is_ip_literal(bare) {
        return true;
    }
    allowed_hosts
        .iter()
        .any(|h| h.trim().eq_ignore_ascii_case(bare))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Validates a user-supplied dashboard auth token.
/// Trims surrounding whitespace, requires at least 16 characters, and allows only ASCII
/// alphanumeric characters, `-`, and `_`.
pub fn validate_auth_token(token: &str) -> Result<String, String> {
    let trimmed = token.trim();
    if trimmed.len() < 16 {
        return Err("must be at least 16 characters long".to_string());
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("may only contain ASCII letters, digits, '-', and '_'".to_string());
    }
    Ok(trimmed.to_string())
}

fn generate_auth_token() -> Result<String, WebError> {
    let mut buf = [0u8; 16];
    getrandom::getrandom(&mut buf)
        .map_err(|e| WebError::LiveCapture(format!("failed to generate auth token: {e}")))?;
    let mut hex = String::with_capacity(32);
    for byte in buf {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

fn extract_token_from_request(req: &Request) -> Option<String> {
    if let Some(auth) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(rest) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Some(tok) = req
        .headers()
        .get("x-wirewarden-token")
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Some(cookie_hdr) = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
    {
        for part in cookie_hdr.split(';') {
            if let Some(val) = part.trim().strip_prefix("ww_token=") {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

async fn host_origin_protection(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let host_header = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);

    let Some(host_val) = host_header else {
        return ApiError::forbidden("Forbidden: missing Host header").into_response();
    };
    let bare = extract_host_without_port(host_val);
    if !is_allowed_host(bare, state.loopback_only, &state.config.allowed_hosts) {
        tracing::warn!(host = %host_val, "rejected disallowed Host header");
        return ApiError::forbidden("Forbidden: invalid Host header").into_response();
    }

    let method = req.method();
    if matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        if let Some(sfs) = req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
        {
            if sfs.trim().eq_ignore_ascii_case("cross-site") {
                return ApiError::forbidden("Forbidden: cross-site request blocked")
                    .into_response();
            }
        }
        if let Some(origin) = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
        {
            let Some(host_val) = host_header else {
                return ApiError::forbidden("Forbidden: Origin without Host header")
                    .into_response();
            };
            if !is_valid_origin_for_host(origin, host_val) {
                tracing::warn!(origin = %origin, host = %host_val, "rejected mismatched Origin header");
                return ApiError::forbidden("Forbidden: Origin mismatch").into_response();
            }
        }
    }

    next.run(req).await
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    let is_html = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.to_ascii_lowercase().starts_with("text/html"))
        .unwrap_or(false);
    if is_html {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CSP_HEADER_VALUE),
        );
    }
    resp
}

async fn auth_protection(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let Some(ref expected) = state.auth_token else {
        return next.run(req).await;
    };
    let path = req.uri().path();
    let is_public = matches!(
        path,
        "/" | "/assets/app.css" | "/assets/app.js" | "/api/auth"
    );
    if is_public {
        return next.run(req).await;
    }
    let provided = extract_token_from_request(&req);
    let ok = provided
        .as_deref()
        .map(|p| constant_time_eq(p.as_bytes(), expected.as_bytes()))
        .unwrap_or(false);
    if !ok {
        return ApiError::unauthorized("Unauthorized: valid access token required").into_response();
    }
    next.run(req).await
}

#[derive(Debug, Deserialize)]
struct AuthPayload {
    token: String,
}

async fn auth_handler(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<AuthPayload>,
) -> Response {
    let Some(ref expected) = state.auth_token else {
        return (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response();
    };
    let provided = payload.token.trim();
    if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        return ApiError::unauthorized("Unauthorized: invalid access token").into_response();
    }
    let cookie = format!("ww_token={expected}; HttpOnly; SameSite=Strict; Path=/");
    let mut resp = (StatusCode::OK, Json(serde_json::json!({ "ok": true }))).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

/// Builds the Axum router serving the embedded dashboard and JSON REST API.
pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/assets/app.css", get(app_css_handler))
        .route("/assets/app.js", get(app_js_handler))
        .route("/api/auth", post(auth_handler))
        .route("/api/summary", get(summary_handler))
        .route("/api/alerts", get(alerts_handler))
        .route("/api/alerts", delete(clear_alerts_handler))
        .route(
            "/api/alerts/{id}/investigate",
            post(investigate_alert_handler),
        )
        .route("/api/alerts/{id}/feedback", post(feedback_alert_handler))
        .route(
            "/api/trusted-rules",
            get(list_trusted_rules_handler).delete(clear_trusted_rules_handler),
        )
        .route(
            "/api/trusted-rules/{id}",
            delete(delete_trusted_rule_handler),
        )
        .route("/api/devices", get(list_devices_handler))
        .route("/api/devices/{ip}", delete(delete_device_handler))
        .route("/api/devices/{ip}/name", post(set_device_name_handler))
        .route("/api/devices/{ip}/history", get(device_history_handler))
        .route("/api/report/weekly", get(weekly_report_handler))
        .route("/api/report/weekly/send", post(weekly_report_send_handler))
        .route("/api/live-connections", get(live_connections_handler))
        .route("/api/scan", post(scan_now_handler))
        .route("/api/ai/status", get(ai_status_handler))
        .route("/api/ip/{ip}", get(ip_profile_handler))
        .route("/api/analyze/demo", post(analyze_demo_handler))
        .route(
            "/api/analyze/pcap",
            post(analyze_pcap_handler).layer(DefaultBodyLimit::max(MAX_UPLOAD_BYTES)),
        )
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth_protection,
        ))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            host_origin_protection,
        ))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    let spawn_res = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(target_os = "macos")]
    let spawn_res = std::process::Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let spawn_res = std::process::Command::new("xdg-open").arg(url).spawn();
    if let Err(err) = spawn_res {
        tracing::warn!(url = %url, error = %err, "failed to open browser automatically");
    }
}

/// Initializes SQLite, binds the TCP listener, and runs the web dashboard until Ctrl+C / SIGTERM.
pub async fn serve(
    host: &str,
    port: u16,
    db_path: PathBuf,
    config: Config,
) -> Result<(), WebError> {
    serve_with_options(host, port, db_path, config, None, true).await
}

/// Initializes SQLite, optionally attaches live packet capture on `interface`, binds the TCP
/// listener, and runs the web dashboard until Ctrl+C / SIGTERM.
pub async fn serve_with_options(
    host: &str,
    port: u16,
    db_path: PathBuf,
    config: Config,
    interface: Option<&str>,
    promisc: bool,
) -> Result<(), WebError> {
    serve_with_browser_option(host, port, db_path, config, interface, promisc, false).await
}

/// Like [`serve_with_options`], optionally opening the dashboard URL in the user's default browser
/// right after binding the listener.
pub async fn serve_with_browser_option(
    host: &str,
    port: u16,
    db_path: PathBuf,
    config: Config,
    interface: Option<&str>,
    promisc: bool,
    open_browser: bool,
) -> Result<(), WebError> {
    serve_with_full_options(
        host,
        port,
        db_path,
        config,
        interface,
        promisc,
        open_browser,
        None,
    )
    .await
}

/// Full server entry point supporting live capture, browser auto-open, and access tokens.
#[allow(clippy::too_many_arguments)]
pub async fn serve_with_full_options(
    host: &str,
    port: u16,
    db_path: PathBuf,
    config: Config,
    interface: Option<&str>,
    promisc: bool,
    open_browser: bool,
    auth_token: Option<String>,
) -> Result<(), WebError> {
    #[cfg(not(feature = "live-capture"))]
    if interface.is_some() {
        let _ = promisc;
        return Err(WebError::LiveCapture(
            "live capture via --interface requires rebuilding with `--features live-capture` (libpcap on Linux/macOS or Npcap SDK on Windows)."
                .to_string(),
        ));
    }

    let loopback_only = is_loopback_host_name(host);
    let effective_token = match auth_token
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
    {
        Some(t) => Some(validate_auth_token(&t).map_err(WebError::InvalidAuthToken)?),
        None if !loopback_only => Some(generate_auth_token()?),
        None => None,
    };

    let store = SqliteAlertStore::open(&db_path)?;
    if !loopback_only {
        tracing::warn!(
            host = %host,
            port = port,
            "binding Wirewarden web dashboard to a non-loopback address; token authentication enabled"
        );
    }

    let addr = format_bind_addr(host, port);
    let listener = TcpListener::bind(&addr)
        .await
        .map_err(|source| WebError::Bind {
            addr: addr.clone(),
            source,
        })?;

    let url = format!("http://{addr}");
    println!("Wirewarden Web Dashboard: {url}");
    println!("SQLite DB: {}", db_path.display());
    if let Some(ref token) = effective_token {
        println!("Auth Token (required for non-loopback access): {token}");
    }
    println!("Press Ctrl+C to stop.");
    if open_browser {
        open_in_browser(&url);
    }

    let state = Arc::new(
        AppState::from_store(db_path, config, store)
            .with_loopback_only(loopback_only)
            .with_auth_token(effective_token),
    );

    let passive_stop_flag = Arc::new(AtomicBool::new(false));
    let passive_handles = spawn_passive_listeners(
        state.passive_discovery.clone(),
        Arc::clone(&passive_stop_flag),
    );

    #[cfg(feature = "live-capture")]
    let live_capture_handle: Option<(
        Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<()>,
    )> = if let Some(iface) = interface {
        use crate::alert::MultiSink;

        struct SharedStoreSink {
            store: Arc<std::sync::Mutex<SqliteAlertStore>>,
        }

        impl AlertSink for SharedStoreSink {
            fn emit(&mut self, alert: &Alert) -> Result<(), AlertError> {
                let guard = lock_store(&self.store).map_err(AlertError::Storage)?;
                guard
                    .insert(alert)
                    .map(|_| ())
                    .map_err(|e| AlertError::Storage(e.to_string()))
            }
        }

        let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut capture = crate::capture::live::LiveCapture::open_with_options(
            iface,
            promisc,
            Arc::clone(&stop_flag),
        )
        .map_err(|e| WebError::LiveCapture(e.to_string()))?;

        let cfg = state.config.clone();
        let store_ref = Arc::clone(&state.store);
        let webhook_ref = state.webhook.clone();
        let iface_name = iface.to_string();

        println!("Live capture: {iface_name} (promisc={promisc})");

        let handle = std::thread::Builder::new()
            .name("wirewarden-live-capture".to_string())
            .spawn(move || {
                let min_sev = cfg.alerting.min_severity;
                let mut sink = MultiSink::with_min_severity(min_sev);
                sink.push(Box::new(SharedStoreSink { store: store_ref }));
                if let Some(ref notifier) = webhook_ref {
                    sink.push(Box::new(notifier.sink()));
                }
                let tracker = FlowTracker::new(cfg.flow.idle_timeout_secs, cfg.flow.max_flows);
                let detectors = build_detectors(&cfg);
                let mut engine = Engine::new(tracker, detectors, Box::new(sink))
                    .with_allowlist(cfg.allowlist.clone())
                    .with_min_severity(min_sev);
                match engine.run(&mut capture) {
                    Ok(stats) => {
                        tracing::info!(
                            interface = %iface_name,
                            packets_processed = stats.packets_processed,
                            packets_skipped = stats.packets_skipped,
                            total_flows = stats.total_flows,
                            active_flows = stats.active_flows,
                            alerts = stats.alerts_triggered,
                            "live capture stopped"
                        );
                    }
                    Err(err) => {
                        tracing::error!(interface = %iface_name, error = %err, "live capture error");
                        eprintln!("error: live capture on '{iface_name}' stopped: {err}");
                    }
                }
            })
            .map_err(|e| WebError::LiveCapture(format!("failed to spawn live capture thread: {e}")))?;

        Some((stop_flag, handle))
    } else {
        None
    };

    // Automatically scan the local network and prune old alerts/events on startup and every 60 seconds.
    let bg_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(AUTO_SCAN_INTERVAL_SECS));
        let mut last_digest_at = Instant::now();
        loop {
            interval.tick().await;
            let store_prune = Arc::clone(&bg_state.store);
            match tokio::task::spawn_blocking(move || {
                let guard = lock_store(&store_prune)?;
                let pruned_alerts = guard
                    .prune_old_alerts(MAX_STORED_ALERTS)
                    .map_err(|e| e.to_string())?;
                let pruned_events = guard
                    .prune_old_device_events(MAX_STORED_DEVICE_EVENTS)
                    .map_err(|e| e.to_string())?;
                Ok::<(usize, usize), String>((pruned_alerts, pruned_events))
            })
            .await
            {
                Ok(Ok((pruned_alerts, pruned_events))) => {
                    if pruned_alerts > 0 {
                        tracing::info!(
                            pruned = pruned_alerts,
                            max_rows = MAX_STORED_ALERTS,
                            "pruned old alerts"
                        );
                    }
                    if pruned_events > 0 {
                        tracing::info!(
                            pruned = pruned_events,
                            max_rows = MAX_STORED_DEVICE_EVENTS,
                            "pruned old device events"
                        );
                    }
                }
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "failed to prune old alerts/device events");
                }
                Err(e) => {
                    tracing::warn!(error = %e, "alert/event prune task failed");
                }
            }

            if bg_state.config.alerting.weekly_summary
                && last_digest_at.elapsed() >= Duration::from_secs(WEEKLY_DIGEST_INTERVAL_SECS)
            {
                if let Some(ref notifier) = bg_state.webhook {
                    let store_digest = Arc::clone(&bg_state.store);
                    let cfg_digest = bg_state.config.clone();
                    let notifier = Arc::clone(notifier);
                    match tokio::task::spawn_blocking(move || {
                        let guard = lock_store(&store_digest)?;
                        build_weekly_digest(&guard, &cfg_digest, Lang::En)
                    })
                    .await
                    {
                        Ok(Ok(digest)) => {
                            if notifier.notify_digest(digest) {
                                last_digest_at = Instant::now();
                            } else {
                                tracing::warn!(
                                    "weekly digest webhook queue was full or unavailable"
                                );
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::warn!(error = %e, "failed to build weekly digest");
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "weekly digest task failed");
                        }
                    }
                }
            }

            let Ok(_guard) = bg_state.scan_lock.try_lock() else {
                continue;
            };
            if let Err(e) = scan_and_persist_devices_unlocked(
                &bg_state,
                Lang::En,
                bg_state.config.active_lan_discovery,
                bg_state.config.active_lan_discovery,
            )
            .await
            {
                tracing::warn!(error = %e.message, "background LAN scan failed");
            }
        }
    });

    let app = build_router(state);

    let serve_result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(WebError::Serve);

    passive_stop_flag.store(true, Ordering::Relaxed);
    for handle in passive_handles {
        let _ = handle.join();
    }

    #[cfg(feature = "live-capture")]
    if let Some((stop_flag, handle)) = live_capture_handle {
        stop_flag.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = handle.join();
    }

    serve_result
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %e, "failed to install Ctrl+C handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

async fn index_handler() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn app_css_handler() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], APP_CSS)
}

async fn app_js_handler() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        APP_JS,
    )
}

fn alert_target_key(alert: &Alert) -> String {
    if alert.detector == "live_connection" {
        let proc_name = alert
            .metadata
            .get("process_name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        return format!("{}:{}:{proc_name}", alert.dst_ip, alert.dst_port);
    }
    if alert.detector == "new_device" {
        if let Some(mac) = alert
            .metadata
            .get("src_mac")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return mac.to_ascii_uppercase();
        }
        return alert.src_ip.to_string();
    }
    if let Some(base) = alert.metadata.get("base_domain").and_then(|v| v.as_str()) {
        return base.to_ascii_lowercase();
    }
    if let Some(sni) = alert.metadata.get("sni").and_then(|v| v.as_str()) {
        return sni.to_ascii_lowercase();
    }
    if let Some(q) = alert.metadata.get("query").and_then(|v| v.as_str()) {
        return q.to_ascii_lowercase();
    }
    alert.dst_ip.to_string()
}

fn is_forbidden_device_name_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{061C}'
        )
}

fn format_bytes_short(bytes: u64) -> String {
    if bytes >= 1_048_576 {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    } else if bytes >= 1_024 {
        format!("{:.0} KB", bytes as f64 / 1_024.0)
    } else {
        format!("{bytes} B")
    }
}

fn resolve_device_label(alert: &Alert, dev: Option<&DeviceInfo>, lang: Lang) -> (String, bool) {
    if let Some(name) = dev.and_then(|d| d.display_name()) {
        return (localize_auto_device_name(name, lang), true);
    }
    if let Some(name) = alert.metadata.get("device_name").and_then(|v| v.as_str()) {
        if !name.trim().is_empty() {
            return (localize_auto_device_name(name, lang), true);
        }
    }
    if let Some(vendor) = dev
        .and_then(|d| d.vendor.as_deref())
        .or_else(|| alert.metadata.get("vendor").and_then(|v| v.as_str()))
    {
        return if lang == Lang::En {
            (format!("{vendor} device ({})", alert.src_ip), false)
        } else {
            (format!("{vendor} cihazı ({})", alert.src_ip), false)
        };
    }
    if lang == Lang::En {
        (format!("device {}", alert.src_ip), false)
    } else {
        (format!("cihaz {}", alert.src_ip), false)
    }
}

fn localize_auto_device_name(name: &str, lang: Lang) -> String {
    if lang == Lang::En {
        match name {
            "Bu Bilgisayar" => "This PC".to_string(),
            "Modem / Router" => "Router / Modem".to_string(),
            other => other.to_string(),
        }
    } else {
        match name {
            "This PC" => "Bu Bilgisayar".to_string(),
            "Router / Modem" => "Modem / Router".to_string(),
            other => other.to_string(),
        }
    }
}

fn resolve_service_name(alert: &Alert) -> Option<String> {
    if let Some(s) = alert.metadata.get("service_name").and_then(|v| v.as_str()) {
        return Some(s.to_string());
    }
    for key in ["sni", "base_domain", "query"] {
        if let Some(val) = alert.metadata.get(key).and_then(|v| v.as_str()) {
            if let Some(svc) = identify_service(val) {
                return Some(svc.to_string());
            }
        }
    }
    None
}

fn short_ip_suffix(ip: &str) -> String {
    if let Some(last) = ip.rsplit('.').next() {
        format!(".{last}")
    } else {
        ip.to_string()
    }
}

fn compact_device_label(ip: &str, dev: Option<&DeviceInfo>, lang: Lang) -> String {
    if let Some(name) = dev.and_then(|d| d.display_name()) {
        return localize_auto_device_name(name, lang);
    }
    if let Some(vendor) = dev.and_then(|d| d.vendor.as_deref()) {
        return if lang == Lang::En {
            format!("{vendor} device ({})", short_ip_suffix(ip))
        } else {
            format!("{vendor} cihazı ({})", short_ip_suffix(ip))
        };
    }
    ip.to_string()
}

fn question_prompt_for(detector: &str, lang: Lang) -> &'static str {
    if lang == Lang::En {
        return match detector {
            "data_exfiltration" => "Did you start this upload?",
            "dns_tunneling" => "Do you recognize an app on this device using this domain?",
            "port_scan" => "Did you run a network scanner tool?",
            "syn_flood" => "Did an expected app start this high connection burst?",
            "live_connection" => "Do you recognize this application and destination?",
            "new_device" => "Is this your device?",
            "custom_rule" => "Is this traffic matching your custom rule expected?",
            _ => "Did you initiate this activity?",
        };
    }
    match detector {
        "data_exfiltration" => "Bu yüklemeyi siz mi yaptınız?",
        "dns_tunneling" => "Bu cihazda bu alan adını kullanan bir uygulama biliyor musunuz?",
        "port_scan" => "Ağ tarama aracı çalıştırdınız mı?",
        "syn_flood" => "Bu yoğun bağlantıyı beklediğiniz bir uygulama mı başlattı?",
        "live_connection" => "Bu uygulamayı ve hedefi tanıyor musunuz?",
        "new_device" => "Bu cihaz sizin mi?",
        "custom_rule" => "Özel kuralınızla eşleşen bu trafik beklenen bir işlem mi?",
        _ => "Bu hareketi siz mi başlattınız?",
    }
}

fn build_short_copy(
    alert: &Alert,
    device_label: &str,
    service_name: Option<&str>,
    lang: Lang,
) -> (String, String, String) {
    let is_en = lang == Lang::En;
    let headline = match alert.detector.as_str() {
        "data_exfiltration" => {
            let bytes = alert
                .metadata
                .get("bytes_out")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let target = service_name.map(str::to_string).or_else(|| {
                alert
                    .metadata
                    .get("sni")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            });
            let size = format_bytes_short(bytes);
            if is_en {
                match target {
                    Some(t) => format!("Large upload: {device_label} sent {size} to {t}"),
                    None => format!("Large upload: {device_label} sent {size} externally"),
                }
            } else {
                match target {
                    Some(t) => {
                        format!("Büyük yükleme: {device_label}, {t} hedefine {size} gönderdi")
                    }
                    None => format!("Büyük yükleme: {device_label} dışarıya {size} gönderdi"),
                }
            }
        }
        "dns_tunneling" => {
            let dom = alert
                .metadata
                .get("base_domain")
                .or_else(|| alert.metadata.get("query"))
                .and_then(|v| v.as_str())
                .unwrap_or(if is_en {
                    "unknown domain"
                } else {
                    "bilinmeyen alan adı"
                });
            let subs = alert
                .metadata
                .get("unique_subdomains")
                .and_then(|v| v.as_u64())
                .unwrap_or(1);
            if is_en {
                format!(
                    "Suspicious DNS: {device_label} sent {subs} distinct long queries to '{dom}'"
                )
            } else {
                format!(
                    "Şüpheli DNS: {device_label}, '{dom}' için {subs} farklı uzun sorgu gönderdi"
                )
            }
        }
        "port_scan" => {
            let uniq = alert
                .metadata
                .get("unique_ports")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            if is_en {
                format!(
                    "Port scan: {device_label} probed {uniq} ports on {}",
                    alert.dst_ip
                )
            } else {
                format!(
                    "Port taraması: {device_label}, {} üzerinde {uniq} portu yokladı",
                    alert.dst_ip
                )
            }
        }
        "syn_flood" => {
            let cnt = alert
                .metadata
                .get("syn_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            if is_en {
                format!(
                    "High traffic burst: {device_label} sent {cnt} requests to {}:{}",
                    alert.dst_ip, alert.dst_port
                )
            } else {
                format!(
                    "Yoğun bağlantı: {device_label}, {}:{} hedefine {cnt} istek gönderdi",
                    alert.dst_ip, alert.dst_port
                )
            }
        }
        "live_connection" => {
            let proc_name = alert
                .metadata
                .get("process_name")
                .and_then(|v| v.as_str())
                .unwrap_or(device_label);
            if is_en {
                format!(
                    "Risky live connection: '{proc_name}' connected to {}:{}",
                    alert.dst_ip, alert.dst_port
                )
            } else {
                format!(
                    "Riskli canlı bağlantı: '{proc_name}', {}:{} adresine bağlandı",
                    alert.dst_ip, alert.dst_port
                )
            }
        }
        "new_device" => {
            let name = alert
                .metadata
                .get("device_name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(device_label);
            let vendor = alert
                .metadata
                .get("vendor")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if is_en {
                match vendor {
                    Some(v) => format!("New device joined: {name} ({v}, {})", alert.src_ip),
                    None => format!("New device joined: {name} ({})", alert.src_ip),
                }
            } else {
                match vendor {
                    Some(v) => format!("Ağa yeni cihaz katıldı: {name} ({v}, {})", alert.src_ip),
                    None => format!("Ağa yeni cihaz katıldı: {name} ({})", alert.src_ip),
                }
            }
        }
        "custom_rule" => {
            let rule_name = alert
                .metadata
                .get("rule_name")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(if is_en { "custom rule" } else { "özel kural" });
            let matched_by = alert
                .metadata
                .get("matched_by")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(if is_en {
                    "rule condition"
                } else {
                    "kural koşulu"
                });
            if is_en {
                format!("Custom rule '{rule_name}': {device_label} matched {matched_by}")
            } else {
                format!("Özel kural '{rule_name}': {device_label}, {matched_by} ile eşleşti")
            }
        }
        _ => format!("{device_label}: {}", alert.title),
    };

    // Always show the realistic decision message even on demo rows so users see how real traffic behaves.
    let verdict = if is_en {
        if alert.detector == "data_exfiltration" && alert.metadata.get("baseline_flows").is_none() {
            "Not sure yet — I don't know this device's normal behavior."
        } else if alert.detector == "port_scan" {
            "If you don't recognize this device, you should investigate."
        } else if alert.detector == "dns_tunneling" {
            "Investigate if this domain belongs to an unfamiliar service."
        } else if alert.detector == "new_device" {
            "Confirm whether you recognize this device on your network."
        } else if alert.detector == "custom_rule" {
            alert
                .metadata
                .get("rule_description")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Matched a custom rule from your wirewarden.toml configuration.")
        } else {
            "Needs attention; check the details."
        }
    } else if alert.detector == "data_exfiltration"
        && alert.metadata.get("baseline_flows").is_none()
    {
        "Henüz emin değilim, bu cihazın normalini bilmiyorum."
    } else if alert.detector == "port_scan" {
        "Bu cihazı tanımıyorsanız incelemeniz gerekir."
    } else if alert.detector == "dns_tunneling" {
        "Bu alan adı bilmediğiniz bir servise aitse inceleyin."
    } else if alert.detector == "new_device" {
        "Bu cihazın ağınızda tanıyıp tanımadığınız bir cihaz olduğunu doğrulayın."
    } else if alert.detector == "custom_rule" {
        alert
            .metadata
            .get("rule_description")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("wirewarden.toml dosyanızdaki bir özel kuralla eşleşti.")
    } else {
        "Dikkat gerektiriyor; ayrıntıları kontrol edin."
    }
    .to_string();

    let question = question_prompt_for(&alert.detector, lang).to_string();
    (headline, verdict, question)
}

fn compute_summary(store: &SqliteAlertStore, lang: Lang) -> Result<SummaryResponse, String> {
    let trusted = store.list_trusted_rules().map_err(|e| e.to_string())?;
    let devices = store.list_devices().map_err(|e| e.to_string())?;
    let all = store
        .query_recent(MAX_SUMMARY_ALERTS, None)
        .map_err(|e| e.to_string())?;
    let mut visible = Vec::with_capacity(all.len());
    let mut suppressed_count = 0usize;
    for s in all {
        let target = alert_target_key(&s.alert);
        if trusted.contains(&(s.alert.src_ip.to_string(), s.alert.detector.clone(), target)) {
            suppressed_count += 1;
        } else {
            visible.push(s);
        }
    }
    let all_demo = !visible.is_empty() && visible.iter().all(|s| is_demo_or_test_alert(&s.alert));
    let summary = summarize_alerts_lang(&visible, lang);
    let top_source_labels = summary
        .top_sources
        .iter()
        .map(|src| LabeledSource {
            ip: src.ip.clone(),
            label: compact_device_label(&src.ip, devices.get(&src.ip), lang),
            count: src.count,
        })
        .collect();
    Ok(SummaryResponse {
        summary,
        suppressed_count,
        all_demo,
        top_source_labels,
    })
}

async fn summary_handler(
    State(state): State<Arc<AppState>>,
    Query(lq): Query<LangQuery>,
) -> Result<Json<SummaryResponse>, ApiError> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    let store = Arc::clone(&state.store);
    let summary = tokio::task::spawn_blocking(move || -> Result<SummaryResponse, String> {
        let guard = lock_store(&store)?;
        compute_summary(&guard, lang)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)?;

    Ok(Json(summary))
}

async fn alerts_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<AlertsQuery>,
) -> Result<Json<Vec<EnrichedAlert>>, ApiError> {
    let lang = Lang::from_opt(query.lang.as_deref());
    let min_severity = match query
        .min_severity
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => Some(Severity::from_str(s).map_err(|_| {
            if lang == Lang::En {
                ApiError::bad_request(format!("invalid min_severity value: '{s}'"))
            } else {
                ApiError::bad_request(format!("geçersiz min_severity değeri: '{s}'"))
            }
        })?),
        None => None,
    };

    let limit = query
        .limit
        .unwrap_or(DEFAULT_ALERT_LIMIT)
        .clamp(1, MAX_ALERT_LIMIT);
    let include_trusted = query.include_trusted.unwrap_or(false);
    let detector_filter = query
        .detector
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let text_filter = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let store = Arc::clone(&state.store);
    let enriched = tokio::task::spawn_blocking(move || -> Result<Vec<EnrichedAlert>, String> {
        let guard = lock_store(&store)?;
        let devices = guard.list_devices().map_err(|e| e.to_string())?;
        let trusted = if include_trusted {
            guard.list_trusted_rules().map_err(|e| e.to_string())?
        } else {
            HashSet::new()
        };
        let rows = guard
            .query_filtered(&AlertFilter {
                limit,
                min_severity,
                detector: detector_filter,
                query: text_filter,
                include_trusted,
            })
            .map_err(|e| e.to_string())?;

        let mut out = Vec::with_capacity(rows.len());
        for stored in rows {
            let a = stored.alert;
            let is_trusted = if include_trusted {
                let target = alert_target_key(&a);
                trusted.contains(&(a.src_ip.to_string(), a.detector.clone(), target))
            } else {
                false
            };

            let dev_info = devices.get(&a.src_ip.to_string());
            let custom_name = dev_info
                .and_then(|d| d.custom_name.clone())
                .filter(|s| !s.trim().is_empty());
            let (device_label, device_named) = resolve_device_label(&a, dev_info, lang);
            let service_name = resolve_service_name(&a);
            let is_demo = is_demo_or_test_alert(&a);
            let (short_headline, short_verdict, question_prompt) =
                build_short_copy(&a, &device_label, service_name.as_deref(), lang);
            let mut advice_alert = a.clone();
            if device_named || advice_alert.metadata.get("device_name").is_none() {
                advice_alert.metadata["device_name"] = serde_json::json!(device_label.clone());
            }
            if let Some(ref svc) = service_name {
                advice_alert.metadata["service_name"] = serde_json::json!(svc);
            }
            let advice = explain_alert_lang(&advice_alert, lang);

            out.push(EnrichedAlert {
                id: stored.id,
                timestamp: a.timestamp,
                severity: a.severity,
                detector: a.detector,
                title: a.title,
                description: a.description,
                src_ip: a.src_ip,
                dst_ip: a.dst_ip,
                dst_port: a.dst_port,
                metadata: a.metadata,
                device_label,
                device_named,
                custom_name,
                service_name,
                is_demo,
                is_trusted,
                short_headline,
                short_verdict,
                question_prompt,
                advice,
            });
        }

        Ok(out)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)?;

    Ok(Json(enriched))
}

async fn set_device_name_handler(
    State(state): State<Arc<AppState>>,
    AxumPath(ip_raw): AxumPath<String>,
    Query(lq): Query<LangQuery>,
    Json(payload): Json<DeviceNamePayload>,
) -> Result<Json<DeviceNameResponse>, ApiError> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    let is_en = lang == Lang::En;
    let ip = IpAddr::from_str(ip_raw.trim()).map_err(|_| {
        if is_en {
            ApiError::bad_request(format!("Invalid IP address: '{ip_raw}'"))
        } else {
            ApiError::bad_request(format!("Geçersiz IP adresi: '{ip_raw}'"))
        }
    })?;
    let name = payload.name.trim().to_string();
    let char_count = name.chars().count();
    if char_count == 0 || char_count > 80 {
        return Err(ApiError::bad_request(if is_en {
            "Device name must be 1-80 characters."
        } else {
            "Cihaz adı 1-80 karakter olmalıdır."
        }));
    }
    if name.chars().any(is_forbidden_device_name_char) {
        return Err(ApiError::bad_request(if is_en {
            "Device name cannot contain control or bidirectional formatting characters."
        } else {
            "Cihaz adı kontrol veya yönlendirme (bidi) karakterleri içeremez."
        }));
    }

    let store = Arc::clone(&state.store);
    let ip_str = ip.to_string();
    let ip_save = ip_str.clone();
    let name_save = name.clone();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let guard = lock_store(&store)?;
        guard
            .set_device_name(&ip_save, &name_save)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)?;

    Ok(Json(DeviceNameResponse { ip: ip_str, name }))
}

fn role_label(role: &str, lang: Lang) -> &'static str {
    match (role, lang) {
        ("this_pc", Lang::Tr) => "Bu Bilgisayar",
        ("this_pc", Lang::En) => "This PC",
        ("router", Lang::Tr) => "Modem / Router",
        ("router", Lang::En) => "Router / Modem",
        (_, Lang::Tr) => "Ağ Cihazı",
        (_, Lang::En) => "Network Device",
    }
}

fn role_sort_rank(role: &str) -> u8 {
    match role {
        "this_pc" => 0,
        "router" => 1,
        _ => 2,
    }
}

fn device_type_label(device_type: &str, lang: Lang) -> &'static str {
    match (device_type, lang) {
        ("this_pc", Lang::Tr) => "Bu Bilgisayar",
        ("this_pc", Lang::En) => "This PC",
        ("router", Lang::Tr) => "Modem / Router",
        ("router", Lang::En) => "Router / Modem",
        ("phone" | "phone_android", Lang::Tr) => "Telefon / Mobil",
        ("phone" | "phone_android", Lang::En) => "Phone / Mobile",
        ("phone_ios", _) => "iPhone / Apple",
        ("mobile_private", Lang::Tr) => "Telefon (Gizli MAC)",
        ("mobile_private", Lang::En) => "Phone (Private MAC)",
        ("pc", Lang::Tr) => "Bilgisayar / Laptop",
        ("pc", Lang::En) => "PC / Laptop",
        ("windows_pc", _) => "Windows PC",
        ("iot", Lang::Tr) => "Akıllı Ev / IoT",
        ("iot", Lang::En) => "Smart Home / IoT",
        ("nas", _) => "NAS / Storage",
        ("console", Lang::Tr) => "Oyun Konsolu",
        ("console", Lang::En) => "Game Console",
        ("printer", Lang::Tr) => "Yazıcı",
        ("printer", Lang::En) => "Printer",
        ("vm", Lang::Tr) => "Sanal Makine",
        ("vm", Lang::En) => "Virtual Machine",
        ("tv" | "smart_tv", Lang::Tr) => "Akıllı TV",
        ("tv" | "smart_tv", Lang::En) => "Smart TV",
        ("network", Lang::Tr) => "Ağ Ekipmanı",
        ("network", Lang::En) => "Network Gear",
        (_, Lang::Tr) => "Ağ Cihazı",
        (_, Lang::En) => "Network Device",
    }
}

fn friendly_auto_name(
    role: &str,
    device_type: Option<&str>,
    vendor: Option<&str>,
    hostname: Option<&str>,
    ip: &str,
    lang: Lang,
) -> String {
    let is_en = lang == Lang::En;
    if role == "this_pc" {
        return if is_en { "This PC" } else { "Bu Bilgisayar" }.to_string();
    }
    if role == "router" {
        return match (vendor, is_en) {
            (Some(v), true) => format!("Router / Modem ({v})"),
            (Some(v), false) => format!("Modem / Router ({v})"),
            (None, true) => "Router / Modem".to_string(),
            (None, false) => "Modem / Router".to_string(),
        };
    }
    if let Some(h) = hostname.filter(|s| !s.trim().is_empty()) {
        return localize_auto_device_name(h, lang);
    }
    match (vendor, device_type, is_en) {
        (Some(v), Some("phone" | "phone_android"), true) => format!("{v} · Phone"),
        (Some(v), Some("phone" | "phone_android"), false) => format!("{v} · Telefon"),
        (Some(v), Some("phone_ios"), _) => format!("{v} / iPhone"),
        (Some(v), Some("pc"), _) => format!("{v} · PC"),
        (Some(v), Some("windows_pc"), _) => format!("{v} · Windows PC"),
        (Some(v), Some("tv" | "smart_tv"), true) => format!("{v} · Smart TV"),
        (Some(v), Some("tv" | "smart_tv"), false) => format!("{v} · Akıllı TV"),
        (Some(v), Some("iot"), _) => format!("{v} · IoT"),
        (Some(v), Some("nas"), _) => format!("{v} · NAS"),
        (Some(v), Some("console"), true) => format!("{v} · Console"),
        (Some(v), Some("console"), false) => format!("{v} · Konsol"),
        (Some(v), Some("printer"), true) => format!("{v} · Printer"),
        (Some(v), Some("printer"), false) => format!("{v} · Yazıcı"),
        (Some(v), Some("vm"), _) => format!("{v} · VM"),
        (Some(v), _, true) => format!("{v} device"),
        (Some(v), _, false) => format!("{v} cihazı"),
        (None, Some("phone_ios"), _) => "iPhone / Apple".to_string(),
        (None, Some("windows_pc"), _) => "Windows PC".to_string(),
        (None, Some("tv" | "smart_tv"), true) => "Smart TV".to_string(),
        (None, Some("tv" | "smart_tv"), false) => "Akıllı TV".to_string(),
        (None, Some("phone" | "mobile_private"), true) => {
            format!("Phone / Mobile ({})", short_ip_suffix(ip))
        }
        (None, Some("phone" | "mobile_private"), false) => {
            format!("Telefon / Mobil ({})", short_ip_suffix(ip))
        }
        (None, _, true) => format!("Unknown device ({})", short_ip_suffix(ip)),
        (None, _, false) => format!("Bilinmeyen cihaz ({})", short_ip_suffix(ip)),
    }
}

fn merge_passive_hint(
    hostname: &mut Option<String>,
    vendor: &mut Option<String>,
    device_type: &mut Option<String>,
    hint: &PassiveDeviceHint,
) {
    if hostname.as_deref().map(str::trim).unwrap_or("").is_empty() {
        if let Some(ref h) = hint.hostname {
            let trimmed = h.trim();
            if !trimmed.is_empty() {
                *hostname = Some(trimmed.to_string());
            }
        }
    }
    if vendor.as_deref().map(str::trim).unwrap_or("").is_empty() {
        if let Some(ref v) = hint.vendor_hint {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                *vendor = Some(trimmed.to_string());
            }
        }
    }
    if device_type
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        if let Some(ref dt) = hint.device_type_hint {
            let trimmed = dt.trim();
            if !trimmed.is_empty() {
                *device_type = Some(trimmed.to_string());
            }
        }
    }
}

async fn build_devices_response(state: &AppState, lang: Lang) -> Result<DevicesResponse, ApiError> {
    let live = state.live_devices.read().await.clone();
    let passive_hints = state.passive_discovery.snapshot();
    let last_scan_at = *state.last_scan_at.read().await;
    let last_scan_iso =
        last_scan_at.map(|ts| ts.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    let store = Arc::clone(&state.store);
    let is_en = lang == Lang::En;

    let saved: HashMap<String, DeviceInfo> = tokio::task::spawn_blocking(move || {
        let guard = lock_store(&store)?;
        guard.list_devices().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)?;

    let mut merged: BTreeMap<String, DeviceView> = BTreeMap::new();

    for d in live {
        let info = saved.get(&d.ip);
        let custom_name = info
            .and_then(|i| i.custom_name.clone())
            .filter(|s| !s.trim().is_empty());
        let mac = d.mac.or_else(|| info.and_then(|i| i.mac.clone()));
        let mut vendor = d.vendor.or_else(|| info.and_then(|i| i.vendor.clone()));
        let mut auto_name = d
            .hostname
            .clone()
            .or_else(|| info.and_then(|i| i.auto_name.clone()))
            .filter(|s| !s.trim().is_empty());
        let mut device_type = d.device_type;
        if let Ok(ip_addr) = d.ip.parse::<IpAddr>() {
            if let Some(hint) = passive_hints.get(&ip_addr) {
                merge_passive_hint(&mut auto_name, &mut vendor, &mut device_type, hint);
            }
        }
        let device_type = device_type.or_else(|| {
            infer_device_type_offline(
                vendor.as_deref(),
                auto_name.as_deref(),
                mac.as_deref(),
                &d.role,
            )
        });
        let display_name = if let Some(ref c) = custom_name {
            c.clone()
        } else {
            friendly_auto_name(
                &d.role,
                device_type.as_deref(),
                vendor.as_deref(),
                auto_name.as_deref(),
                &d.ip,
                lang,
            )
        };
        let label = match device_type.as_deref() {
            Some(dt) => device_type_label(dt, lang),
            None => role_label(&d.role, lang),
        };
        let is_unknown =
            d.online && custom_name.is_none() && d.role != "this_pc" && d.role != "router";
        let last_seen = last_scan_iso
            .clone()
            .or_else(|| info.and_then(|i| i.updated_at.clone()));
        let first_seen = info.and_then(|i| i.first_seen.clone());

        merged.insert(
            d.ip.clone(),
            DeviceView {
                ip: d.ip,
                display_name,
                custom_name,
                mac,
                vendor,
                role_label: label.to_string(),
                role: d.role,
                device_type,
                online: d.online,
                is_unknown,
                last_seen,
                first_seen,
            },
        );
    }

    for (ip, info) in saved {
        if merged.contains_key(&ip) {
            continue;
        }
        let custom_name = info.custom_name.clone().filter(|s| !s.trim().is_empty());
        let mut auto_name = info.auto_name.clone().filter(|s| !s.trim().is_empty());
        let mut vendor = info.vendor;
        let mut passive_device_type: Option<String> = None;
        if let Ok(ip_addr) = ip.parse::<IpAddr>() {
            if let Some(hint) = passive_hints.get(&ip_addr) {
                merge_passive_hint(&mut auto_name, &mut vendor, &mut passive_device_type, hint);
            }
        }
        let device_type = passive_device_type.or_else(|| {
            infer_device_type_offline(
                vendor.as_deref(),
                auto_name.as_deref(),
                info.mac.as_deref(),
                "device",
            )
        });
        let display_name = custom_name
            .clone()
            .or_else(|| {
                auto_name
                    .as_deref()
                    .map(|a| localize_auto_device_name(a, lang))
            })
            .or_else(|| {
                vendor.as_ref().map(|v| {
                    if is_en {
                        format!("{v} device")
                    } else {
                        format!("{v} cihazı")
                    }
                })
            })
            .unwrap_or_else(|| {
                if is_en {
                    format!("Unknown device ({})", short_ip_suffix(&ip))
                } else {
                    format!("Bilinmeyen cihaz ({})", short_ip_suffix(&ip))
                }
            });
        let label = match device_type.as_deref() {
            Some(dt) => device_type_label(dt, lang),
            None if is_en => "Saved Device",
            None => "Kayıtlı Cihaz",
        };
        merged.insert(
            ip.clone(),
            DeviceView {
                ip,
                display_name,
                custom_name,
                mac: info.mac,
                vendor,
                role: "device".to_string(),
                role_label: label.to_string(),
                device_type,
                online: false,
                is_unknown: false,
                last_seen: info.updated_at,
                first_seen: info.first_seen,
            },
        );
    }

    let mut devices: Vec<DeviceView> = merged.into_values().collect();
    devices.sort_by(|a, b| {
        b.online
            .cmp(&a.online)
            .then_with(|| role_sort_rank(&a.role).cmp(&role_sort_rank(&b.role)))
            .then_with(|| {
                let ip_a = a.ip.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED);
                let ip_b = b.ip.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED);
                ip_a.cmp(&ip_b)
            })
    });

    let online_count = devices.iter().filter(|d| d.online).count();
    let total_count = devices.len();
    Ok(DevicesResponse {
        last_scan_at,
        online_count,
        total_count,
        devices,
    })
}

async fn scan_and_persist_devices_lang(
    state: &AppState,
    lang: Lang,
    nudge_arp: bool,
    probe_ports: bool,
) -> Result<DevicesResponse, ApiError> {
    let _guard = state.scan_lock.lock().await;
    scan_and_persist_devices_unlocked(state, lang, nudge_arp, probe_ports).await
}

async fn scan_and_persist_devices_unlocked(
    state: &AppState,
    lang: Lang,
    nudge_arp: bool,
    probe_ports: bool,
) -> Result<DevicesResponse, ApiError> {
    let store_read = Arc::clone(&state.store);
    type ScanCache = (HashMap<String, String>, HashSet<(String, String, String)>);
    let (cached_vendors, trusted_rules): ScanCache = tokio::task::spawn_blocking(move || {
        let mut vendors = HashMap::new();
        let mut trusted = HashSet::new();
        match lock_store(&store_read) {
            Ok(store) => {
                match store.list_devices() {
                    Ok(devs) => {
                        for info in devs.into_values() {
                            if let (Some(mac), Some(v)) = (
                                info.mac.as_deref().and_then(normalize_mac),
                                info.vendor.filter(|s| !s.trim().is_empty()),
                            ) {
                                vendors.insert(mac, v);
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to load cached device vendors");
                    }
                }
                match store.list_trusted_rules() {
                    Ok(rules) => trusted = rules,
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to load trusted rules before live scan");
                    }
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to lock alert store before LAN scan");
            }
        }
        (vendors, trusted)
    })
    .await
    .unwrap_or_default();

    let mut discovered = scan_local_network_ex(&cached_vendors, nudge_arp, probe_ports).await;
    let passive_hints = state.passive_discovery.snapshot();
    for d in &mut discovered {
        if let Ok(ip_addr) = d.ip.parse::<IpAddr>() {
            if let Some(hint) = passive_hints.get(&ip_addr) {
                merge_passive_hint(&mut d.hostname, &mut d.vendor, &mut d.device_type, hint);
            }
        }
    }

    let had_prev_scan = state.last_scan_at.read().await.is_some();
    let prev_online_macs: HashMap<String, Option<String>> = {
        let prev = state.live_devices.read().await;
        prev.iter()
            .filter(|d| d.online)
            .map(|d| (d.ip.clone(), d.mac.clone()))
            .collect()
    };
    let curr_online: HashSet<String> = discovered
        .iter()
        .filter(|d| d.online)
        .map(|d| d.ip.clone())
        .collect();

    let store_save = Arc::clone(&state.store);
    let to_save = discovered.clone();
    let allowlist = AllowlistMatcher::from_config(&state.config.allowlist);
    let min_severity = state.config.alerting.min_severity;
    let trusted_for_new = trusted_rules.clone();

    let new_device_alerts = match tokio::task::spawn_blocking(move || -> Result<Vec<Alert>, String> {
        let store = lock_store(&store_save)?;
        let had_baseline = store.count_devices().map_err(|e| e.to_string())? > 0;
        let mut alerts = Vec::new();

        for d in &to_save {
            let auto_name = match d.role.as_str() {
                "this_pc" => Some("This PC"),
                "router" => Some("Router / Modem"),
                _ => d.hostname.as_deref(),
            };
            let is_new = match store.upsert_device_auto_with_status(
                &d.ip,
                auto_name,
                d.mac.as_deref(),
                d.vendor.as_deref(),
            ) {
                Ok(is_new) => is_new,
                Err(err) => {
                    tracing::warn!(ip = %d.ip, error = %err, "failed to persist discovered device");
                    continue;
                }
            };

            if is_new && d.online {
                if let Err(err) = store.record_device_event(&d.ip, d.mac.as_deref(), "first_seen") {
                    tracing::warn!(ip = %d.ip, error = %err, "failed to record first_seen event");
                }
                if had_baseline && d.role != "this_pc" && d.role != "router" {
                    if let Ok(src_ip) = d.ip.parse::<IpAddr>() {
                        let device_name = friendly_auto_name(
                            &d.role,
                            d.device_type.as_deref(),
                            d.vendor.as_deref(),
                            d.hostname.as_deref(),
                            &d.ip,
                            Lang::En,
                        );
                        let mut metadata = serde_json::json!({
                            "device_name": device_name,
                        });
                        if let Some(ref v) = d.vendor {
                            metadata["vendor"] = serde_json::json!(v);
                        }
                        if let Some(ref m) = d.mac {
                            metadata["src_mac"] = serde_json::json!(m);
                        }
                        if let Some(ref h) = d.hostname {
                            metadata["hostname"] = serde_json::json!(h);
                        }
                        if let Some(ref dt) = d.device_type {
                            metadata["device_type"] = serde_json::json!(dt);
                        }
                        let alert = Alert {
                            timestamp: Utc::now(),
                            severity: Severity::Medium,
                            detector: "new_device".to_string(),
                            title: format!("New device joined: {device_name}"),
                            description: format!(
                                "New device '{device_name}' ({}) was discovered on the local network.",
                                d.ip
                            ),
                            src_ip,
                            src_port: None,
                            dst_ip: src_ip,
                            dst_port: 0,
                            metadata,
                        };
                        let target = alert_target_key(&alert);
                        let is_trusted = trusted_for_new.contains(&(
                            d.ip.clone(),
                            "new_device".to_string(),
                            target,
                        ));
                        if alert.severity >= min_severity
                            && !is_trusted
                            && !allowlist.matches_alert(&alert)
                        {
                            if let Err(err) = store.insert(&alert) {
                                tracing::warn!(ip = %d.ip, error = %err, "failed to persist new_device alert");
                            } else {
                                alerts.push(alert);
                            }
                        }
                    }
                }
            } else if had_prev_scan && d.online && !prev_online_macs.contains_key(&d.ip) {
                if let Err(err) = store.record_device_event(&d.ip, d.mac.as_deref(), "online") {
                    tracing::warn!(ip = %d.ip, error = %err, "failed to record online event");
                }
            }
        }

        if had_prev_scan {
            for (ip, mac) in &prev_online_macs {
                if !curr_online.contains(ip) {
                    if let Err(err) = store.record_device_event(ip, mac.as_deref(), "offline") {
                        tracing::warn!(ip = %ip, error = %err, "failed to record offline event");
                    }
                }
            }
        }

        Ok(alerts)
    })
    .await
    {
        Ok(Ok(alerts)) => alerts,
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "failed to lock alert store to persist discovered devices");
            Vec::new()
        }
        Err(e) => {
            tracing::warn!(error = %e, "device persistence task failed");
            Vec::new()
        }
    };

    if state.config.alerting.notify_new_devices {
        if let Some(ref notifier) = state.webhook {
            for alert in new_device_alerts {
                notifier.notify_force(alert);
            }
        }
    }

    *state.live_devices.write().await = discovered;
    *state.last_scan_at.write().await = Some(Utc::now());

    // PCAP-free live outbound connection & app scan (zero admin rights required).
    let live_conns = tokio::task::spawn_blocking(scan_live_connections)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "live connection scan task failed");
            Vec::new()
        });
    let total_conns = live_conns.len();
    let apps = summarize_live_apps(&live_conns);
    let live_alerts = inspect_live_connections(&live_conns);

    *state.live_total_connections.write().await = total_conns;
    *state.live_apps.write().await = apps;

    if !live_alerts.is_empty() {
        let allowlist = AllowlistMatcher::from_config(&state.config.allowlist);
        let mut to_insert = Vec::new();
        {
            let mut seen = state.live_alerted_keys.write().await;
            for alert in live_alerts {
                if allowlist.matches_alert(&alert) {
                    continue;
                }
                let target = alert_target_key(&alert);
                if trusted_rules.contains(&(
                    alert.src_ip.to_string(),
                    alert.detector.clone(),
                    target,
                )) {
                    continue;
                }
                let proc_name = alert
                    .metadata
                    .get("process_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let pid = alert
                    .metadata
                    .get("pid")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let key = format!(
                    "{}|{}|{}|{}|{}",
                    alert.detector, pid, proc_name, alert.dst_ip, alert.dst_port
                );
                if seen.insert(key) {
                    to_insert.push(alert);
                }
            }
        }
        if !to_insert.is_empty() {
            if let Some(ref notifier) = state.webhook {
                for alert in &to_insert {
                    notifier.notify(alert.clone());
                }
            }
            let store_alert = Arc::clone(&state.store);
            if let Err(e) = tokio::task::spawn_blocking(move || match lock_store(&store_alert) {
                Ok(mut store) => {
                    if let Err(err) = store.insert_batch(&to_insert) {
                        tracing::warn!(error = %err, "failed to persist live connection alerts");
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to lock alert store for live connection alerts");
                }
            })
            .await
            {
                tracing::warn!(error = %e, "live alert persistence task failed");
            }
        }
    }

    build_devices_response(state, lang).await
}

async fn live_connections_handler(
    State(state): State<Arc<AppState>>,
) -> Json<LiveConnectionsResponse> {
    let last_scan_at = *state.last_scan_at.read().await;
    let total_connections = *state.live_total_connections.read().await;
    let apps = state.live_apps.read().await.clone();
    Json(LiveConnectionsResponse {
        last_scan_at,
        total_connections,
        apps,
    })
}

async fn list_devices_handler(
    State(state): State<Arc<AppState>>,
    Query(lq): Query<LangQuery>,
) -> Result<Json<DevicesResponse>, ApiError> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    Ok(Json(build_devices_response(&state, lang).await?))
}

async fn delete_device_handler(
    State(state): State<Arc<AppState>>,
    AxumPath(ip_raw): AxumPath<String>,
    Query(lq): Query<LangQuery>,
) -> Result<Json<DeleteDeviceResponse>, ApiError> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    let is_en = lang == Lang::En;
    let ip = IpAddr::from_str(ip_raw.trim()).map_err(|_| {
        if is_en {
            ApiError::bad_request(format!("Invalid IP address: '{ip_raw}'"))
        } else {
            ApiError::bad_request(format!("Geçersiz IP adresi: '{ip_raw}'"))
        }
    })?;
    let ip_str = ip.to_string();
    let ip_del = ip_str.clone();
    let store = Arc::clone(&state.store);
    let deleted_db = tokio::task::spawn_blocking(move || -> Result<bool, String> {
        let guard = lock_store(&store)?;
        guard.delete_device(&ip_del).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)?;

    let removed_live = {
        let mut live = state.live_devices.write().await;
        let before = live.len();
        live.retain(|d| d.ip != ip_str);
        live.len() < before
    };

    if !deleted_db && !removed_live {
        return Err(ApiError::not_found(if is_en {
            format!("Device not found: {ip_str}")
        } else {
            format!("Cihaz bulunamadı: {ip_str}")
        }));
    }

    Ok(Json(DeleteDeviceResponse {
        ip: ip_str,
        deleted: true,
    }))
}

async fn device_history_handler(
    State(state): State<Arc<AppState>>,
    AxumPath(ip_raw): AxumPath<String>,
    Query(lq): Query<LangQuery>,
) -> Result<Json<DeviceHistoryResponse>, ApiError> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    let is_en = lang == Lang::En;
    let ip = IpAddr::from_str(ip_raw.trim()).map_err(|_| {
        if is_en {
            ApiError::bad_request(format!("Invalid IP address: '{ip_raw}'"))
        } else {
            ApiError::bad_request(format!("Geçersiz IP adresi: '{ip_raw}'"))
        }
    })?;
    let ip_str = ip.to_string();
    let ip_lookup = ip_str.clone();
    let store = Arc::clone(&state.store);
    let result =
        tokio::task::spawn_blocking(move || -> Result<Option<DeviceHistoryResponse>, String> {
            let guard = lock_store(&store)?;
            let devices = guard.list_devices().map_err(|e| e.to_string())?;
            let dev = devices.get(&ip_lookup);
            let events = guard
                .list_device_events(&ip_lookup, DEFAULT_DEVICE_HISTORY_LIMIT)
                .map_err(|e| e.to_string())?;
            if dev.is_none() && events.is_empty() {
                return Ok(None);
            }
            Ok(Some(DeviceHistoryResponse {
                ip: ip_lookup,
                first_seen: dev.and_then(|d| d.first_seen.clone()),
                last_seen: dev.and_then(|d| d.updated_at.clone()),
                events,
            }))
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(ApiError::internal)?
        .ok_or_else(|| {
            if is_en {
                ApiError::not_found(format!("Device not found: {ip_str}"))
            } else {
                ApiError::not_found(format!("Cihaz bulunamadı: {ip_str}"))
            }
        })?;

    Ok(Json(result))
}

/// Aggregates the last 7 days of alerts and device activity into a localized [`WeeklyDigest`].
pub fn build_weekly_digest(
    store: &SqliteAlertStore,
    _config: &Config,
    lang: Lang,
) -> Result<WeeklyDigest, String> {
    const PERIOD_DAYS: u32 = 7;
    let since_iso = (Utc::now() - chrono::Duration::days(i64::from(PERIOD_DAYS)))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let trusted = store.list_trusted_rules().map_err(|e| e.to_string())?;
    let all_alerts = store
        .query_alerts_since(&since_iso, MAX_SUMMARY_ALERTS)
        .map_err(|e| e.to_string())?;
    let alerts: Vec<_> = all_alerts
        .into_iter()
        .filter(|s| {
            let target = alert_target_key(&s.alert);
            !trusted.contains(&(s.alert.src_ip.to_string(), s.alert.detector.clone(), target))
        })
        .collect();
    let new_devices = store
        .count_new_devices_since(&since_iso)
        .map_err(|e| e.to_string())?;
    let total_devices = store.count_devices().map_err(|e| e.to_string())?;
    let summary = summarize_alerts_lang(&alerts, lang);
    let high_or_critical = summary.by_severity.high + summary.by_severity.critical;
    let top_sources: Vec<(String, usize)> = summary
        .top_sources
        .iter()
        .take(5)
        .map(|s| (s.ip.clone(), s.count))
        .collect();
    let mut top_detectors: Vec<(String, usize)> = summary
        .by_detector
        .iter()
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    top_detectors.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_detectors.truncate(5);

    let summary_text = if lang == Lang::En {
        format!(
            "Last {PERIOD_DAYS} days: {} alerts ({high_or_critical} high/critical), {new_devices} new devices ({total_devices} total). Health score: {}/100 ({}).",
            summary.total_alerts, summary.health_score, summary.status_label
        )
    } else {
        format!(
            "Son {PERIOD_DAYS} gün: {} uyarı ({high_or_critical} yüksek/kritik), {new_devices} yeni cihaz (toplam {total_devices}). Sağlık puanı: {}/100 ({}).",
            summary.total_alerts, summary.health_score, summary.status_label
        )
    };

    Ok(WeeklyDigest {
        period_days: PERIOD_DAYS,
        total_alerts: summary.total_alerts,
        high_or_critical,
        new_devices,
        total_devices,
        health_score: summary.health_score,
        top_sources,
        top_detectors,
        summary_text,
    })
}

async fn weekly_report_handler(
    State(state): State<Arc<AppState>>,
    Query(lq): Query<LangQuery>,
) -> Result<Json<WeeklyDigest>, ApiError> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    let store = Arc::clone(&state.store);
    let cfg = state.config.clone();
    let digest = tokio::task::spawn_blocking(move || -> Result<WeeklyDigest, String> {
        let guard = lock_store(&store)?;
        build_weekly_digest(&guard, &cfg, lang)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)?;

    Ok(Json(digest))
}

async fn weekly_report_send_handler(
    State(state): State<Arc<AppState>>,
    Query(lq): Query<LangQuery>,
) -> Result<Json<WeeklyDigestSendResponse>, ApiError> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    let is_en = lang == Lang::En;
    let Some(ref notifier) = state.webhook else {
        return Err(ApiError::bad_request(if is_en {
            "No webhook is configured. Set alerting.webhook_url in wirewarden.toml first."
        } else {
            "Tanımlı bir webhook yok. Önce wirewarden.toml içinde alerting.webhook_url ayarlayın."
        }));
    };
    let store = Arc::clone(&state.store);
    let cfg = state.config.clone();
    let digest = tokio::task::spawn_blocking(move || -> Result<WeeklyDigest, String> {
        let guard = lock_store(&store)?;
        build_weekly_digest(&guard, &cfg, lang)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)?;
    let sent = notifier.notify_digest(digest.clone());
    Ok(Json(WeeklyDigestSendResponse { sent, digest }))
}

async fn scan_now_handler(
    State(state): State<Arc<AppState>>,
    Query(lq): Query<LangQuery>,
) -> Result<Json<DevicesResponse>, ApiError> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    let probe_ports = state.config.active_lan_discovery;
    Ok(Json(
        scan_and_persist_devices_lang(&state, lang, true, probe_ports).await?,
    ))
}

async fn feedback_alert_handler(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<i64>,
    Query(lq): Query<LangQuery>,
    Json(payload): Json<FeedbackPayload>,
) -> Result<Json<FeedbackResponse>, ApiError> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    let is_en = lang == Lang::En;
    if !payload.verdict.trim().eq_ignore_ascii_case("normal") {
        return Err(ApiError::bad_request(if is_en {
            "Invalid feedback value (expected: 'normal')."
        } else {
            "Geçersiz feedback değeri (beklenen: 'normal')."
        }));
    }

    let store = Arc::clone(&state.store);
    let resp = tokio::task::spawn_blocking(move || -> Result<Option<FeedbackResponse>, String> {
        let guard = lock_store(&store)?;
        let Some(stored) = guard.get_by_id(id).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let target = alert_target_key(&stored.alert);
        guard
            .add_trusted_rule(
                &stored.alert.src_ip.to_string(),
                &stored.alert.detector,
                &target,
            )
            .map_err(|e| e.to_string())?;
        Ok(Some(FeedbackResponse {
            alert_id: id,
            target,
            trusted: true,
        }))
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)?
    .ok_or_else(|| {
        if is_en {
            ApiError::not_found(format!("Alert not found: #{id}"))
        } else {
            ApiError::not_found(format!("Alarm bulunamadı: #{id}"))
        }
    })?;

    Ok(Json(resp))
}

async fn ai_status_handler(
    State(state): State<Arc<AppState>>,
    Query(lq): Query<LangQuery>,
) -> Json<AiStatus> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    Json(
        ai_status_lang_with_client(
            &state.http_client,
            &state.ollama_cache,
            &state.config.ai,
            lang,
        )
        .await,
    )
}

async fn ip_profile_handler(
    State(state): State<Arc<AppState>>,
    AxumPath(ip_raw): AxumPath<String>,
    Query(lq): Query<LangQuery>,
) -> Result<Json<IpProfile>, ApiError> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    let ip = IpAddr::from_str(ip_raw.trim()).map_err(|_| {
        if lang == Lang::En {
            ApiError::bad_request(format!("Invalid IP address: '{ip_raw}'"))
        } else {
            ApiError::bad_request(format!("Geçersiz IP adresi: '{ip_raw}'"))
        }
    })?;
    let profile = profile_ip_lang_with_client(
        &state.http_client,
        ip,
        state.config.ai.enable_internet_lookup,
        lang,
    )
    .await;
    Ok(Json(profile))
}

async fn investigate_alert_handler(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<i64>,
    Query(lq): Query<LangQuery>,
) -> Result<Json<InvestigationReport>, ApiError> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    let store = Arc::clone(&state.store);
    let stored = tokio::task::spawn_blocking(
        move || -> Result<Option<crate::storage::StoredAlert>, String> {
            let guard = lock_store(&store)?;
            guard.get_by_id(id).map_err(|e| e.to_string())
        },
    )
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)?
    .ok_or_else(|| {
        if lang == Lang::En {
            ApiError::not_found(format!("Alert not found: #{id}"))
        } else {
            ApiError::not_found(format!("Alarm bulunamadı: #{id}"))
        }
    })?;

    let report = investigate_alert_lang_with_client(
        &state.http_client,
        &state.ollama_cache,
        &stored,
        &state.config.ai,
        lang,
    )
    .await;
    Ok(Json(report))
}

async fn analyze_demo_handler(
    State(state): State<Arc<AppState>>,
    Query(lq): Query<LangQuery>,
) -> Result<Json<AnalyzeResponse>, ApiError> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    let store = Arc::clone(&state.store);
    let cfg = state.config.clone();

    let resp = tokio::task::spawn_blocking(move || -> Result<AnalyzeResponse, ApiError> {
        match lock_store(&store) {
            Ok(guard) => {
                if let Err(e) = guard.clear_demo_alerts() {
                    tracing::warn!(error = %e, "failed to clear prior demo alerts");
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to lock alert store to clear prior demo alerts");
            }
        }
        let mut demo_source = DemoPacketSource::new();
        run_source_analysis(&mut demo_source, &store, &cfg, true, lang)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))??;

    Ok(Json(resp))
}

async fn analyze_pcap_handler(
    State(state): State<Arc<AppState>>,
    Query(lq): Query<LangQuery>,
    body: Bytes,
) -> Result<Json<AnalyzeResponse>, ApiError> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    let is_en = lang == Lang::En;
    let _permit = state
        .pcap_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            ApiError::too_many_requests(if is_en {
                "Too many concurrent PCAP analyses. Please retry shortly."
            } else {
                "Çok fazla eşzamanlı PCAP analizi çalışıyor. Lütfen kısa süre sonra tekrar deneyin."
            })
        })?;

    if body.is_empty() {
        return Err(ApiError::bad_request(if is_en {
            "Uploaded file is empty. Please choose a valid .pcap file."
        } else {
            "Yüklenen dosya boş. Geçerli bir .pcap dosyası seçin."
        }));
    }

    let store = Arc::clone(&state.store);
    let cfg = state.config.clone();

    let resp = tokio::task::spawn_blocking(move || -> Result<AnalyzeResponse, ApiError> {
        run_pcap_analysis(&body, &store, &cfg, false, lang)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))??;

    Ok(Json(resp))
}

async fn clear_alerts_handler(
    State(state): State<Arc<AppState>>,
    Query(lq): Query<LangQuery>,
) -> Result<Json<ClearResponse>, ApiError> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    let store = Arc::clone(&state.store);
    let resp = tokio::task::spawn_blocking(move || -> Result<ClearResponse, String> {
        let guard = lock_store(&store)?;
        let cleared = guard.clear_all().map_err(|e| e.to_string())?;
        Ok(ClearResponse {
            cleared,
            summary: compute_summary(&guard, lang)?,
        })
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)?;

    Ok(Json(resp))
}

async fn list_trusted_rules_handler(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<TrustedRule>>, ApiError> {
    let store = Arc::clone(&state.store);
    let rules = tokio::task::spawn_blocking(move || -> Result<Vec<TrustedRule>, String> {
        let guard = lock_store(&store)?;
        guard
            .list_trusted_rules_detailed()
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)?;

    Ok(Json(rules))
}

async fn delete_trusted_rule_handler(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<i64>,
    Query(lq): Query<LangQuery>,
) -> Result<Json<DeleteTrustedRuleResponse>, ApiError> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    let store = Arc::clone(&state.store);
    let resp = tokio::task::spawn_blocking(
        move || -> Result<Option<DeleteTrustedRuleResponse>, String> {
            let guard = lock_store(&store)?;
            let deleted = guard.delete_trusted_rule(id).map_err(|e| e.to_string())?;
            if !deleted {
                return Ok(None);
            }
            Ok(Some(DeleteTrustedRuleResponse {
                id,
                deleted: true,
                summary: compute_summary(&guard, lang)?,
            }))
        },
    )
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)?
    .ok_or_else(|| {
        if lang == Lang::En {
            ApiError::not_found(format!("Trusted rule not found: #{id}"))
        } else {
            ApiError::not_found(format!("Güvenilir kural bulunamadı: #{id}"))
        }
    })?;

    Ok(Json(resp))
}

async fn clear_trusted_rules_handler(
    State(state): State<Arc<AppState>>,
    Query(lq): Query<LangQuery>,
) -> Result<Json<ClearResponse>, ApiError> {
    let lang = Lang::from_opt(lq.lang.as_deref());
    let store = Arc::clone(&state.store);
    let resp = tokio::task::spawn_blocking(move || -> Result<ClearResponse, String> {
        let guard = lock_store(&store)?;
        let cleared = guard.clear_trusted_rules().map_err(|e| e.to_string())?;
        Ok(ClearResponse {
            cleared,
            summary: compute_summary(&guard, lang)?,
        })
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)?;

    Ok(Json(resp))
}

fn run_pcap_analysis(
    bytes: &[u8],
    store: &std::sync::Mutex<SqliteAlertStore>,
    cfg: &Config,
    is_demo_source: bool,
    lang: Lang,
) -> Result<AnalyzeResponse, ApiError> {
    let mut reader = PcapFileReader::new(Cursor::new(bytes)).map_err(|e| {
        if lang == Lang::En {
            ApiError::bad_request(format!("Invalid .pcap file: {e}"))
        } else {
            ApiError::bad_request(format!("Geçersiz .pcap dosyası: {e}"))
        }
    })?;
    run_source_analysis(&mut reader, store, cfg, is_demo_source, lang)
}

fn run_source_analysis(
    source: &mut dyn PacketSource,
    store: &std::sync::Mutex<SqliteAlertStore>,
    cfg: &Config,
    is_demo_source: bool,
    lang: Lang,
) -> Result<AnalyzeResponse, ApiError> {
    let collected = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Alert>::new()));
    struct SharedBufferSink {
        buf: std::sync::Arc<std::sync::Mutex<Vec<Alert>>>,
        is_demo_source: bool,
    }
    impl AlertSink for SharedBufferSink {
        fn emit(&mut self, alert: &Alert) -> Result<(), AlertError> {
            let mut owned = alert.clone();
            if self.is_demo_source {
                owned.metadata["source"] = serde_json::json!("demo");
            }
            self.buf
                .lock()
                .map_err(|_| AlertError::Storage("alert buffer poisoned".to_string()))?
                .push(owned);
            Ok(())
        }
    }

    let sink = SharedBufferSink {
        buf: std::sync::Arc::clone(&collected),
        is_demo_source,
    };
    let tracker = FlowTracker::new(cfg.flow.idle_timeout_secs, cfg.flow.max_flows);
    let detectors = build_detectors(cfg);
    let mut engine = Engine::new(tracker, detectors, Box::new(sink));
    if !is_demo_source {
        engine = engine.with_allowlist(cfg.allowlist.clone());
    }

    let stats = engine.run(source).map_err(|e| {
        if lang == Lang::En {
            ApiError::bad_request(format!("PCAP analysis failed: {e}"))
        } else {
            ApiError::bad_request(format!("PCAP analizi başarısız: {e}"))
        }
    })?;

    let alerts = collected
        .lock()
        .map_err(|_| ApiError::internal("alert buffer poisoned"))?
        .drain(..)
        .collect::<Vec<_>>();

    let mut store_guard = lock_store(store).map_err(ApiError::internal)?;
    store_guard
        .insert_batch(&alerts)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let summary = compute_summary(&store_guard, lang).map_err(ApiError::internal)?;

    Ok(AnalyzeResponse { stats, summary })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_ipv4_and_ipv6_bind_addresses() {
        assert_eq!(format_bind_addr("127.0.0.1", 8080), "127.0.0.1:8080");
        assert_eq!(format_bind_addr("::1", 8080), "[::1]:8080");
        assert_eq!(format_bind_addr("[::1]", 8080), "[::1]:8080");
        assert!(is_loopback_host_name("127.0.0.1"));
        assert!(is_loopback_host_name("::1"));
        assert!(is_loopback_host_name("localhost"));
        assert!(!is_loopback_host_name("0.0.0.0"));
        assert!(!is_loopback_host_name("192.168.1.10"));
    }

    #[test]
    fn validates_origin_against_host() {
        assert!(is_valid_origin_for_host(
            "http://127.0.0.1:8080",
            "127.0.0.1:8080"
        ));
        assert!(is_valid_origin_for_host(
            "https://localhost:8080",
            "localhost:8080"
        ));
        assert!(!is_valid_origin_for_host("null", "127.0.0.1:8080"));
        assert!(!is_valid_origin_for_host(
            "http://evil.com",
            "127.0.0.1:8080"
        ));
        assert!(!is_valid_origin_for_host(
            "http://127.0.0.1:9999",
            "127.0.0.1:8080"
        ));
    }

    #[test]
    fn bounded_key_set_evicts_oldest_entries() {
        let mut set = BoundedKeySet::new(2);
        assert!(set.insert("a".to_string()));
        assert!(set.insert("b".to_string()));
        assert!(!set.insert("a".to_string()));
        assert!(set.insert("c".to_string()));
        assert!(!set.contains("a"));
        assert!(set.contains("b"));
        assert!(set.contains("c"));
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn alert_target_key_includes_port_and_process_for_live_connection() {
        let alert = Alert::from_packet_time(
            1_700_000_000_000_000,
            Severity::High,
            "live_connection",
            "Risky",
            "desc",
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            IpAddr::V4(Ipv4Addr::new(45, 33, 32, 156)),
            4444,
            serde_json::json!({ "process_name": "nc.exe" }),
        );
        assert_eq!(alert_target_key(&alert), "45.33.32.156:4444:nc.exe");
    }

    #[test]
    fn rejects_bidi_and_control_chars_in_device_name() {
        assert!(is_forbidden_device_name_char('\u{202E}'));
        assert!(is_forbidden_device_name_char('\u{2066}'));
        assert!(is_forbidden_device_name_char('\n'));
        assert!(is_forbidden_device_name_char('\x07'));
        assert!(!is_forbidden_device_name_char('Ş'));
        assert!(!is_forbidden_device_name_char('A'));
    }

    #[test]
    fn normalizes_mac_keys() {
        assert_eq!(
            normalize_mac("aa-bb-cc-11-22-33").as_deref(),
            Some("AA:BB:CC:11:22:33")
        );
        assert_eq!(
            normalize_mac("dc:a6:32:aa:bb:cc").as_deref(),
            Some("DC:A6:32:AA:BB:CC")
        );
        assert!(normalize_mac("not-a-mac").is_none());
    }

    #[tokio::test]
    async fn delete_device_route_handles_delete_missing_and_invalid_ip() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let db_path = std::env::temp_dir().join(format!(
            "wirewarden_device_delete_test_{}_{}.db",
            std::process::id(),
            nanos
        ));
        let state = Arc::new(AppState::new(db_path.clone(), Config::default()));
        {
            let guard = lock_store(&state.store).unwrap();
            guard
                .upsert_device_auto(
                    "192.168.1.77",
                    Some("PS5-LivingRoom"),
                    Some("00:04:1F:11:22:33"),
                    Some("Sony"),
                )
                .unwrap();
        }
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
                ip: "192.168.1.99".to_string(),
                mac: None,
                vendor: None,
                hostname: None,
                role: "device".to_string(),
                device_type: None,
                online: true,
            },
        ];

        // Verify derived device_type, is_unknown, and last_seen before deletion
        let Json(list) =
            list_devices_handler(State(Arc::clone(&state)), Query(LangQuery::default()))
                .await
                .expect("list devices");
        assert_eq!(list.devices.len(), 3);
        let this_pc = list
            .devices
            .iter()
            .find(|d| d.ip == "192.168.1.10")
            .unwrap();
        assert_eq!(this_pc.device_type.as_deref(), Some("this_pc"));
        assert!(!this_pc.is_unknown);
        let unknown_live = list
            .devices
            .iter()
            .find(|d| d.ip == "192.168.1.99")
            .unwrap();
        assert!(unknown_live.is_unknown);
        let saved_ps5 = list
            .devices
            .iter()
            .find(|d| d.ip == "192.168.1.77")
            .unwrap();
        assert!(!saved_ps5.online);
        assert!(!saved_ps5.is_unknown);
        assert_eq!(saved_ps5.device_type.as_deref(), Some("console"));
        assert!(saved_ps5.last_seen.is_some());

        // Bad IP -> 400
        let bad = delete_device_handler(
            State(Arc::clone(&state)),
            AxumPath("not-an-ip".to_string()),
            Query(LangQuery::default()),
        )
        .await;
        assert_eq!(bad.unwrap_err().status, StatusCode::BAD_REQUEST);

        // Delete persisted offline device -> 200 { ip, deleted: true }
        let Json(del_db) = delete_device_handler(
            State(Arc::clone(&state)),
            AxumPath("192.168.1.77".to_string()),
            Query(LangQuery::default()),
        )
        .await
        .expect("delete saved device");
        assert_eq!(del_db.ip, "192.168.1.77");
        assert!(del_db.deleted);

        // Repeat delete -> 404
        let missing = delete_device_handler(
            State(Arc::clone(&state)),
            AxumPath("192.168.1.77".to_string()),
            Query(LangQuery {
                lang: Some("tr".to_string()),
            }),
        )
        .await;
        let err = missing.unwrap_err();
        assert_eq!(err.status, StatusCode::NOT_FOUND);
        assert!(err.message.contains("Cihaz bulunamadı"));

        // Delete live-only device also removes from state.live_devices
        let Json(del_live) = delete_device_handler(
            State(Arc::clone(&state)),
            AxumPath("192.168.1.99".to_string()),
            Query(LangQuery::default()),
        )
        .await
        .expect("delete live device");
        assert!(del_live.deleted);
        assert!(state
            .live_devices
            .read()
            .await
            .iter()
            .all(|d| d.ip != "192.168.1.99"));

        drop(state);
        let _ = std::fs::remove_file(&db_path);
        let mut wal = db_path.as_os_str().to_os_string();
        wal.push("-wal");
        let _ = std::fs::remove_file(wal);
        let mut shm = db_path.as_os_str().to_os_string();
        shm.push("-shm");
        let _ = std::fs::remove_file(shm);
    }

    #[tokio::test]
    async fn trusted_rules_get_and_delete_by_id_routes() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let db_path = std::env::temp_dir().join(format!(
            "wirewarden_trusted_route_test_{}_{}.db",
            std::process::id(),
            nanos
        ));
        let state = Arc::new(AppState::new(db_path.clone(), Config::default()));
        {
            let guard = lock_store(&state.store).unwrap();
            guard
                .add_trusted_rule("192.168.1.50", "port_scan", "10.0.0.1")
                .unwrap();
            guard
                .add_trusted_rule("192.168.1.77", "dns_tunneling", "example.org")
                .unwrap();
        }

        let Json(rules) = list_trusted_rules_handler(State(Arc::clone(&state)))
            .await
            .expect("list trusted rules");
        assert_eq!(rules.len(), 2);

        let target_id = rules[0].id;
        let Json(deleted) = delete_trusted_rule_handler(
            State(Arc::clone(&state)),
            AxumPath(target_id),
            Query(LangQuery {
                lang: Some("en".to_string()),
            }),
        )
        .await
        .expect("delete trusted rule by id");
        assert_eq!(deleted.id, target_id);
        assert!(deleted.deleted);

        let missing = delete_trusted_rule_handler(
            State(Arc::clone(&state)),
            AxumPath(target_id),
            Query(LangQuery {
                lang: Some("en".to_string()),
            }),
        )
        .await;
        assert!(missing.is_err());

        let Json(remaining) = list_trusted_rules_handler(State(Arc::clone(&state)))
            .await
            .expect("list remaining trusted rules");
        assert_eq!(remaining.len(), 1);

        drop(state);
        let _ = std::fs::remove_file(&db_path);
        let mut wal = db_path.as_os_str().to_os_string();
        wal.push("-wal");
        let _ = std::fs::remove_file(wal);
        let mut shm = db_path.as_os_str().to_os_string();
        shm.push("-shm");
        let _ = std::fs::remove_file(shm);
    }

    #[test]
    fn validate_auth_token_enforces_length_and_charset() {
        assert!(validate_auth_token("123").is_err());
        assert!(validate_auth_token("   ").is_err());
        assert!(validate_auth_token("123456789012345").is_err()); // 15 chars
        assert!(validate_auth_token("valid_prefix;injected").is_err());
        assert!(validate_auth_token("valid prefix with spaces").is_err());
        assert!(validate_auth_token("valid\"prefix-12345").is_err());

        assert_eq!(
            validate_auth_token("1234567890123456").as_deref(),
            Ok("1234567890123456")
        );
        assert_eq!(
            validate_auth_token("  AbCd-EfGh_0123456789  ").as_deref(),
            Ok("AbCd-EfGh_0123456789")
        );
    }

    #[tokio::test]
    async fn serve_with_full_options_rejects_invalid_auth_token() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let db_path = std::env::temp_dir().join(format!(
            "wirewarden_invalid_token_test_{}_{}.db",
            std::process::id(),
            nanos
        ));
        let err = serve_with_full_options(
            "127.0.0.1",
            0,
            db_path.clone(),
            Config::default(),
            None,
            false,
            false,
            Some("short;bad".to_string()),
        )
        .await
        .expect_err("expected InvalidAuthToken error");
        assert!(
            matches!(err, WebError::InvalidAuthToken(_)),
            "unexpected error: {err:?}"
        );
        assert!(!db_path.exists());
    }
}
