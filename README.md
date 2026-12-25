<p align="center">
  <img src="assets/wirewarden-logo.svg" alt="Wirewarden Logo" width="128" />
</p>

<h1 align="center">Wirewarden</h1>

<p align="center">
  <strong>Single-binary Homelab &amp; Small Office NDR</strong> (Network Detection &amp; Response) with plain-language alerts, written in Rust.
</p>

<p align="center">
  <a href="https://github.com/GorkemKK/wirewarden/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/GorkemKK/wirewarden/ci.yml?branch=main&label=CI" alt="CI Status" /></a>
  <a href="https://github.com/GorkemKK/wirewarden/releases"><img src="https://img.shields.io/github/v/release/GorkemKK/wirewarden?include_prereleases&label=Release" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Rust-1.78%2B-orange?logo=rust" alt="Rust 1.78+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
</p>

Wirewarden runs as a single self-contained binary with an embedded English/Turkish (`EN` / `TR`) Web Dashboard, SQLite (WAL) persistence, deterministic flow & threat detection, allowlisting, custom rules, outbound webhook alerting, and optional live interface capture. It opens in **Light theme** and **English** by default (with persistent Dark/Light and EN/TR toggles) and makes **zero outbound network requests** out of the box. On Windows or desktops without Npcap, a zero-C-dependency PCAP-free local scan mode lets you inspect active LAN devices and outbound app connections right away.

## Dashboard Preview

### Light Theme (Default)

![Wirewarden Dashboard — Light Theme](assets/dashboard-light.png)

### Dark Theme

![Wirewarden Dashboard — Dark Theme](assets/dashboard-dark.png)

<sub>All IP addresses, MAC addresses, and alerts shown above are synthetic sample data.</sub>

## Privacy & Zero Telemetry

Wirewarden is **offline-first by design**. You can monitor your network without accounts, cloud relays, or unexpected outbound calls.

| Mode | Behavior |
| ---- | -------- |
| **Default (100% offline)** | Zero telemetry, zero analytics, zero outbound calls. Uses the built-in analysis engine, the embedded **250-prefix offline IEEE OUI table**, local SQLite (WAL) storage with owner-only (`0600`) permissions on Unix, passive-by-default LAN discovery (`active_lan_discovery = false`), and `enable_internet_lookup = false`. |
| **Opt-in: Public IP Intel** | Queries IP geolocation/ASN/ISP (`ipwho.is`) and reverse-DNS PTR (`dns.google`) **only** when `enable_internet_lookup = true` in `wirewarden.toml`. |
| **Opt-in: Webhooks** | Sends alert payloads (Generic JSON, Discord, Slack, or Telegram) **only** when `webhook_url` is configured. Demo alerts are never sent to webhooks. |
| **Opt-in: AI Investigation** | Auto-detects local **Ollama** at `127.0.0.1:11434`. Remote OpenAI-compatible endpoints (LM Studio, vLLM, OpenAI, etc.) are contacted **only** when explicitly configured, and automatically redact private LAN IP last octets, local process names, and raw DNS subdomain labels before sending prompts. |

## Installation & Quickstart

### 1. Windows (Easiest — Double-Click)

1. Download the latest Windows `.zip` from **GitHub Releases**.
2. Extract it anywhere you like.
3. Double-click **`wirewarden.exe`** — Wirewarden starts locally on a free loopback port (`127.0.0.1:8080–8095`), saves data to `wirewarden.db`, and **automatically opens the dashboard in your browser** (zero install, zero Npcap/SDK needed).
4. Close the console window or press `Ctrl+C` to stop.

### 2. Linux / Homelab (Live Interface Capture)

Download the Linux `.tar.gz` from **GitHub Releases** (compiled with `--features live-capture`):

```bash
tar -xzf wirewarden-x86_64-unknown-linux-gnu.tar.gz
./wirewarden serve --interface eth0 --db wirewarden.db --port 8080 --config wirewarden.toml --open
```

Pass `--no-promisc` to disable promiscuous mode, or install `deploy/wirewarden.service` for persistent systemd monitoring.

### 3. Docker

```bash
docker build -t wirewarden .
docker run -d --name wirewarden \
  -p 127.0.0.1:8080:8080 \
  -v wirewarden-data:/data \
  wirewarden
```

### 4. Build From Source

```bash
# Default (Windows / Linux / macOS, zero C/libpcap dependencies)
cargo build --release
./target/release/wirewarden serve --open   # or just double-click wirewarden.exe on Windows

# With live packet capture (requires libpcap-dev on Linux/macOS or Npcap SDK on Windows)
cargo build --release --features live-capture
./target/release/wirewarden serve --interface eth0 --db wirewarden.db --port 8080 --config wirewarden.toml
```

### 5. CLI / Offline Capture Analysis

Analyze an offline `.pcap` or `.pcapng` capture (from Wireshark, tcpdump, or Windows `pktmon`):

```bash
wirewarden analyze --pcap capture.pcapng --db wirewarden.db --min-severity medium
wirewarden analyze --pcap capture.pcapng --format json --alerts-file alerts.jsonl
wirewarden alerts --db wirewarden.db --limit 20 --min-severity high
```

Run headless live capture without the web UI:

```bash
wirewarden live --interface eth0 --db wirewarden.db --min-severity medium
```

## Key Features

- **Unified Single-Binary NDR:** `wirewarden serve --interface eth0` runs passive live packet capture, flow tracking, detectors, webhooks, SQLite storage, and the web dashboard in one process.
- **Plain-Language Bilingual Alerts (`EN` / `TR`):** Defaults to English and translates technical findings (port scans, SYN floods, asymmetric uploads, DNS tunneling, risky live connections, custom rules) into actionable guidance with a 0–100 health score.
- **Serro Light & Dark Themes:** Opens in **Light theme** by default with a persisted Light/Dark toggle, accessible modal dialogs, alert filtering, drag-and-drop `.pcap` / `.pcapng` analysis (up to 100 MB), and one-click suppression rules ("Yes, normal").
- **Upgraded Connected Devices View:**
  - Compact filter pills (`All`, `Online`, `Unknown`) and instant search across name, IP, MAC, vendor, hostname, and category.
  - Predictable sorting: **This PC** first, then **Router / Modem**, then online devices, then offline devices (tie-broken by label/IP).
  - Offline device category inference (`router`, `this_pc`, `phone`, `pc`, `iot`, `nas`, `console`, `printer`, `vm`, `tv`, `network`) plus an **Unknown** badge for unrecognized online devices.
  - **Forget** button on offline devices calling `DELETE /api/devices/{ip}` after confirmation.
- **250-Prefix Offline IEEE OUI Table:** Identifies device vendors locally across 46 brands (Apple, Samsung, Xiaomi, TP-Link, Ubiquiti, MikroTik, Raspberry Pi, Synology, VMware, VirtualBox, QEMU, and more) with zero external MAC-lookup API calls.
- **PCAP-Free Local Scan Mode:** Discovers local devices and lists active external TCP connections grouped by app/PID every 60 seconds with zero admin rights required.
- **Webhook Alerting:** Non-blocking, cooldown-protected alerts delivered to Discord, Slack, Telegram, or any generic JSON webhook endpoint.
- **Allowlist & Custom Rules:** Suppress known-good IPs/CIDRs/domains and define custom port, IP, or domain detection rules directly in `wirewarden.toml`.
- **Split Embedded Static Assets:** Frontend lives cleanly in `src/web/static/index.html`, `app.css`, and `app.js` and is embedded at compile time via `include_str!` with strict CSP (`style-src 'self'`).

## Built-In Smart Analysis & Optional OpenAI-Compatible AI

Works out of the box with **zero API key, zero billing, and zero outbound calls**:

- **Wirewarden Smart Engine (default)** — deterministic multi-factor risk scoring (`Risky / Suspicious / Likely Safe`), confidence level, evidence breakdown, port context, and plain-language guidance.
- **Optional Public IP Intel (`enable_internet_lookup = true`)** — off by default; when enabled, queries public IP ISP/ASN/country (`ipwho.is`) and reverse-DNS PTR (`dns.google`). Device vendor lookups are always **100% offline** via the embedded 250-prefix IEEE OUI table.
- **Automatic Local AI (Ollama)** — automatically detects [Ollama](https://ollama.com) running on `127.0.0.1:11434` (or any `:11434` `[ai].base_url`).
- **Single OpenAI-Compatible Endpoint** — supports Ollama (`/v1`), LM Studio, vLLM, or OpenAI via `[ai].provider = "openai-compatible"` (or `auto`) with `[ai].base_url`, `[ai].model`, and optional `OPENAI_API_KEY`. Loopback endpoints require no API key; non-loopback cloud endpoints redact private LAN IP last octets, local process names, and raw DNS subdomain labels before sending prompts.

## Configuration (`wirewarden.toml`)

Generate a default configuration file:

```bash
cargo run -- init-config --output wirewarden.toml
cargo run -- serve --interface eth0 --config wirewarden.toml
```

Unknown configuration keys are rejected (`deny_unknown_fields`), and all thresholds, CIDRs, URLs, and rules are validated at startup.

### Example: Webhooks, Allowlist, Custom Rules & AI

```toml
# Passive by default (false). Set true to opt into active UDP/TCP LAN discovery probes.
active_lan_discovery = false

[alerting]
console = true
min_severity = "low"

# Optional outbound webhook alerting: "generic" | "discord" | "slack" | "telegram"
webhook_url = "https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN"
webhook_format = "discord"
webhook_min_severity = "high"
# Required only when webhook_format = "telegram":
# telegram_chat_id = "123456789"

[ai]
enabled = true
provider = "auto" # "auto" | "ollama" | "openai-compatible" | "openai" | "lmstudio" | "vllm"
# base_url = "http://127.0.0.1:1234/v1" # e.g. LM Studio or vLLM
# model = "llama3.1"
# Strictly opt-in (false by default). Set true to query ipwho.is & dns.google for public IPs.
enable_internet_lookup = false

[allowlist]
ips = ["192.168.1.5"]
cidrs = ["10.10.0.0/24"]
domains = ["internal.home.arpa", "updates.example.com"]

[[custom_rules]]
name = "legacy_telnet"
enabled = true
severity = "high"
dst_ports = [23]
description = "Plaintext Telnet traffic detected on the network"

[[custom_rules]]
name = "blocked_c2_watch"
enabled = true
severity = "critical"
dst_ips = ["203.0.113.10"]
domains = ["suspicious.example"]
description = "Watchlist IP or domain match"
```

## REST API Endpoints

All endpoints default to English (`en`) and accept an optional `?lang=en|tr` query parameter where localized text is returned.

| Method | Endpoint | Description |
| ------ | -------- | ----------- |
| `GET` | `/` | Embedded HTML dashboard (`src/web/static/index.html`) |
| `GET` | `/assets/app.css` | Embedded stylesheet (`src/web/static/app.css`) |
| `GET` | `/assets/app.js` | Embedded client script (`src/web/static/app.js`) |
| `GET` | `/api/summary` | Network health score (0–100), severity/detector counts, top sources, suppressed count |
| `GET` | `/api/alerts` | List alerts (`limit`, `min_severity`, `detector`, `q`, `include_trusted`) |
| `DELETE` | `/api/alerts` | Clear all persisted alerts |
| `POST` | `/api/alerts/{id}/investigate` | Run smart/local/OpenAI-compatible investigation on a specific alert |
| `POST` | `/api/alerts/{id}/feedback` | Mark alert as normal (`{"verdict":"normal"}`) and create a suppression rule |
| `GET` | `/api/trusted-rules` | List active suppression rules |
| `DELETE` | `/api/trusted-rules` | Clear all suppression rules |
| `DELETE` | `/api/trusted-rules/{id}` | Delete a single suppression rule |
| `GET` | `/api/devices` | List discovered/saved LAN devices (with offline `device_type`, `is_unknown`, `last_seen`) |
| `POST` | `/api/devices/{ip}/name` | Assign a custom device name (`1–80` chars, control/bidi chars rejected) |
| `DELETE` | `/api/devices/{ip}` | Forget/remove a saved device by IP (`200 { ip, deleted: true }`, `404` if missing, `400` on invalid IP) |
| `GET` | `/api/live-connections` | List active external TCP connections grouped by app/PID (PCAP-free) |
| `POST` | `/api/scan` | Trigger an immediate LAN & live-connection scan |
| `GET` | `/api/ip/{ip}` | Inspect IP scope, hostname, offline OUI vendor, known service, and guidance |
| `GET` | `/api/ai/status` | Active analysis engine status (Smart / Ollama / OpenAI-compatible) |
| `POST` | `/api/analyze/demo` | Run synthetic demo PCAP analysis (`Office-Laptop` scenario; never sent to webhooks) |
| `POST` | `/api/analyze/pcap` | Upload and analyze raw `.pcap` / `.pcapng` bytes (max 100 MB) |

## Security Features

- **Loopback-only by default:** `wirewarden serve` binds to `127.0.0.1` without authentication and warns on non-loopback binds.
- **Host / Origin / CSRF protection:** Loopback mode enforces loopback `Host` headers (`403`); mutating methods reject `Sec-Fetch-Site: cross-site` and null/mismatched `Origin` headers (`403`).
- **Hardened HTTP headers:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and CSP (`default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`) on HTML responses.
- **Bounded concurrency & memory:** Semaphore-limited PCAP uploads (`429` when saturated), bounded webhook channel with cooldowns, capped detector/flow maps, and FIFO-bounded live-alert deduplication.
- **Database privacy:** Owner-only (`0600`) SQLite file permissions on Unix.
- **Passive by default:** `active_lan_discovery = false` and `enable_internet_lookup = false` unless explicitly opted in.

See [SECURITY.md](SECURITY.md) for the full security policy and vulnerability reporting process.

## Architecture

- `src/capture/` — `PacketSource` trait unifying offline `.pcap` / `.pcapng` replay (`PcapFileReader`, pure Rust) and optional live capture (`--features live-capture`, backed by `libpcap`/`Npcap`).
- `src/parser.rs` — Zero-copy Ethernet/IP/TCP/UDP/ICMP parsing via `etherparse`, plus bounds-checked DNS QNAME, TLS SNI, mDNS response, and DHCP hostname extraction.
- `src/flow.rs` — Canonical bidirectional 5-tuple `FlowTracker` with idle timeout eviction, closed-flow linger, and bounded capacity (`max_flows`).
- `src/detectors/` — Deterministic packet-timestamp detectors:
  - `port_scan` — vertical & horizontal TCP/UDP port scans within a sliding window with severity scaling.
  - `syn_flood` — high-rate SYN-without-ACK bursts targeting a destination host.
  - `data_exfiltration` — large, heavily asymmetric outbound flows and per-device baselines / split-flow aggregation.
  - `dns_tunneling` — long, high-entropy DNS subdomains (Shannon entropy) with benign-domain allowlisting.
  - `custom_rules` — user-defined port, destination IP, and domain rules from `[[custom_rules]]`.
- `src/alert.rs` — `AlertSink` implementations (`ConsoleSink` text/JSON, `JsonlFileSink`, `MultiSink`, `VecSink`, `SeverityFilterSink`) with `min_severity` filtering.
- `src/notify.rs` — Non-blocking `WebhookNotifier` / `WebhookAlertSink` supporting Generic JSON, Discord, Slack, and Telegram with severity filtering and cooldowns.
- `src/storage.rs` — `SqliteAlertStore` (WAL mode, indexed `alerts`, `devices`, and `trusted_rules` tables, SQL-level filtering, retention pruning, device deletion) and `SqliteAlertSink` adapter.
- `src/scanner.rs` — Passive-by-default LAN discovery (opt-in `active_lan_discovery`), offline OUI & device-category inference, and PCAP-free live outbound connection scanning.
- `src/advisor.rs` — Bilingual (`EN`/`TR`, English default) plain-language alert explanations, actionable recommendations, and 0–100 health score summary (`SecuritySummary`).
- `src/intel.rs` — 250-prefix offline IEEE OUI table, opt-in public IP/PTR lookup, built-in smart engine, local Ollama auto-detection, and privacy-redacted OpenAI-compatible investigation.
- `src/web/` — Embedded `axum` REST API and split static assets (`static/index.html`, `static/app.css`, `static/app.js`).
- `src/engine.rs` — Ties capture, flow tracking, detectors, `AllowlistMatcher`, and alerting together.

## Live Capture Requirements

- **Linux:** install `libpcap-dev` and build with `--features live-capture`
- **Windows:** install Npcap + Npcap SDK to build with `--features live-capture` (default build needs zero SDKs and supports PCAP upload + PCAP-free local scan)

## Deployment (Docker & systemd)

### Docker

Build and run with a persistent volume (published on loopback for safety):

```bash
docker build -t wirewarden .
docker run --rm -p 127.0.0.1:8080:8080 -v wirewarden-data:/data wirewarden
```

### systemd

A hardened unit file is provided at [deploy/wirewarden.service](deploy/wirewarden.service). Copy the release binary to `/usr/local/bin/wirewarden`, create the `wirewarden` system user, install the unit file, and enable it:

```bash
sudo install -m 0755 target/release/wirewarden /usr/local/bin/wirewarden
sudo useradd --system --home-dir /var/lib/wirewarden --shell /usr/sbin/nologin wirewarden
sudo install -m 0644 deploy/wirewarden.service /etc/systemd/system/wirewarden.service
sudo systemctl daemon-reload
sudo systemctl enable --now wirewarden
```

To enable `serve --interface eth0` under systemd, add a drop-in override granting `CAP_NET_RAW` and `CAP_NET_ADMIN` as documented in `deploy/wirewarden.service`.

## Releases

Tagged pushes (`v*`) automatically run [`.github/workflows/release.yml`](.github/workflows/release.yml) to build and publish:

- `x86_64-unknown-linux-gnu` (`.tar.gz`, built with `--features live-capture`, includes `deploy/wirewarden.service`)
- `x86_64-pc-windows-msvc` (`.zip`, zero-C-dependency default build)
- `SHA256SUMS.txt` checksum file

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, test commands, and dashboard guidelines.

## Roadmap

- **Completed:** Offline `.pcap` & `.pcapng` parsing, bidirectional flow tracking, heuristic detectors (port scan, SYN flood, data exfiltration, DNS tunneling, custom rules), allowlist matching, webhook alerting (Discord/Slack/Telegram/Generic JSON), SQLite (WAL) persistence & retention, unified `serve --interface` live capture, PCAP-free LAN & live-apps scanner, 250-prefix offline OUI table & device category inference, Connected Devices filtering/search/forget, split static assets, English-default Light/Dark Serro dashboard (`EN`/`TR`), strictly offline defaults & Privacy/Zero Telemetry design, OpenAI-compatible AI & local Ollama support, security hardening, `Dockerfile`, `systemd` unit, GitHub Actions CI & Release workflow.
- **Next:** YAML/Sigma rule engine & `yara-x` signature matching, optional authentication/OIDC mode for multi-user deployments, and multi-arch Linux (`aarch64`) release builds.
