<div align="center">
  <img src="assets/wirewarden-logo.svg" alt="Wirewarden Logo" width="110" />

  # Wirewarden

  A lightweight single-binary network monitor and passive IDS with plain-language alerts for home labs and small offices.

  [Download Latest Release](https://github.com/GorkemKK/wirewarden/releases/latest) · [Report a Bug](https://github.com/GorkemKK/wirewarden/issues)

  <br />

  <p align="center">
    <a href="https://github.com/GorkemKK/wirewarden/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/GorkemKK/wirewarden/actions/workflows/ci.yml/badge.svg?branch=main"></a>
    <img alt="Rust" src="https://img.shields.io/badge/Rust-000000?logo=rust&logoColor=white">
    <img alt="Axum" src="https://img.shields.io/badge/Axum-20232A?logo=rust&logoColor=white">
    <img alt="SQLite" src="https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white">
    <br>
    <img alt="Windows" src="https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows&logoColor=white">
    <img alt="Linux" src="https://img.shields.io/badge/Platform-Linux-FCC624?logo=linux&logoColor=black">
    <a href="LICENSE"><img alt="License MIT" src="https://img.shields.io/badge/License-MIT-brightgreen"></a>
  </p>
</div>

### Why?

Tools like Suricata and Zeek are great for big networks, but setting them up just to keep an eye on a home network or small office is overkill. Even when they alert, most logs are raw IP addresses and protocol flags that take time to read.

I wanted a single binary you can drop on a Windows PC or a small Linux box, open in a browser, and immediately see which devices are online and what looks unusual in plain English or Turkish.

### What it does

**Device discovery:** Scans your local network every 60 seconds using the system ARP table and receive-only mDNS/SSDP multicast listeners (zero packets sent, zero admin rights). Lists online and offline devices with first-seen and last-seen timestamps, per-device presence history timelines, device categories (PC, phone, router, IoT, NAS, TV, printer, VM), custom names, and an embedded 250-prefix offline IEEE OUI vendor table covering 46 brands. Because background scanning is passive, devices your machine has not communicated with recently may not appear until you click **Scan Network Now** or enable `active_lan_discovery`.

**Live connection monitoring:** Shows which local apps currently have open outbound connections and alerts on risky live connections and newly joined devices (after your initial baseline scan).

**Offline PCAP analysis:** Drag and drop `.pcap` or `.pcapng` files (from Wireshark, tcpdump, or Windows `pktmon`, up to 100 MB) right into the dashboard for instant offline analysis.

**Threat detection:** Built-in detectors look for vertical and horizontal port scans, SYN floods, asymmetric large uploads (with per-device baselines and split-flow tracking), DNS tunneling (with allowlisting for benign CDN/DKIM/ACME traffic), and any custom rules you define. Live packet capture for these detectors requires Linux or macOS built with `--features live-capture` (`wirewarden serve --interface eth0`).

**Dashboard and alerting:** Includes Light and Dark themes (Light by default), EN/TR language toggle (EN by default), opt-in browser desktop notifications for high, critical, and new-device alerts, one-click "Yes, normal" suppression rules, SQLite WAL storage, optional webhook alerts (Discord, Slack, Telegram, generic JSON), and an optional weekly summary report (`/api/report/weekly` and `POST /api/report/weekly/send`).

| Capability | Windows release | Linux release (`--features live-capture`) |
| :--- | :---: | :---: |
| Passive LAN, mDNS, and SSDP device discovery | Yes | Yes |
| Live outbound process connection monitoring | Yes | Yes |
| New-device and risky-connection alerts | Yes | Yes |
| Offline `.pcap` and `.pcapng` analysis (all detectors) | Yes | Yes |
| Live packet capture (port scan, SYN flood, data exfiltration, DNS tunneling) | No (offline PCAP only) | Yes (`serve --interface <iface>`) |

### Screenshots

<div align="center">
  <img src="assets/dashboard-light.png" alt="Wirewarden Light Theme" width="880" />
</div>

<br />

<div align="center">
  <img src="assets/dashboard-dark.png" alt="Wirewarden Dark Theme" width="880" />
</div>

<p align="center"><sub>All IP addresses, MAC addresses, and alerts shown above are synthetic sample data.</sub></p>

### Privacy

Out of the box, Wirewarden makes zero outbound network requests. There is no telemetry, no analytics, and no account required. Everything stays in your local SQLite database (created with `0600` permissions on Unix).

| Feature | Default | When enabled |
| :--- | :---: | :--- |
| Built-in analysis and 250-prefix OUI table | Offline | Never sends data out |
| Passive mDNS/SSDP multicast discovery | Receive-only | Listens on local multicast (224.0.0.251:5353, 239.255.255.250:1900); zero packets sent, zero admin rights |
| Public IP geolocation and PTR (`ipwho.is`, `dns.google`) | Off | Only if `enable_internet_lookup = true` |
| Active UDP/TCP LAN discovery probes | Off | Only if `active_lan_discovery = true` |
| Manual "Scan Network Now" button | Off in background | Sends empty UDP packets on your /24 subnet to refresh the ARP table; does not probe device ports |
| Browser desktop notifications | Off | Opt-in via the Desktop Alerts toggle; uses local browser Notification API only |
| Webhooks (Discord, Slack, Telegram, generic JSON) | Off | Only if `webhook_url` is set (`notify_new_devices = true`, `weekly_summary = false`) |
| Local AI (Ollama) and OpenAI-compatible endpoints | Localhost only | Remote endpoints redact private IP octets, process names, and DNS subdomains |

### Download

Grab the latest archive from the [Releases page](https://github.com/GorkemKK/wirewarden/releases/latest).

On **Windows**, extract `wirewarden-v0.2.0-x86_64-pc-windows-msvc.zip` and double-click `wirewarden.exe`. It picks a free local port (`127.0.0.1:8080-8095`), creates `wirewarden.db`, and opens the dashboard in your browser automatically. No installer or Npcap needed. To launch Wirewarden automatically at sign-in without admin rights, run `powershell -ExecutionPolicy Bypass -File deploy/install-windows-startup.ps1` (pass `-Uninstall` to remove the shortcut).

Note on Windows SmartScreen: because this is an open-source project without a paid code-signing certificate, Windows might show a "Windows protected your PC" warning on the first launch. Click **More info** and then **Run anyway**.

On **Linux**, install the runtime `libpcap` library on Debian/Ubuntu, extract the release tarball (built with `--features live-capture`), and run it directly or use `deploy/install-linux.sh` to create the `wirewarden` system user, install the binary to `/usr/local/bin/wirewarden`, and set up `deploy/wirewarden.service`:

```bash
sudo apt install libpcap0.8
tar -xzf wirewarden-v0.2.0-x86_64-unknown-linux-gnu.tar.gz
cd wirewarden-v0.2.0-x86_64-unknown-linux-gnu
sudo ./deploy/install-linux.sh --bin ./wirewarden
sudo systemctl enable --now wirewarden
```

By default, `wirewarden.service` runs in passive mode without packet capture privileges. To enable live packet capture on an interface (replace `eth0` with your interface name), create a drop-in override with `sudo systemctl edit wirewarden` and add:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/wirewarden serve --interface eth0 --host 127.0.0.1 --port 8080 --db /var/lib/wirewarden/wirewarden.db
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
RestrictAddressFamilies=AF_PACKET AF_NETLINK
```

Then restart the service with `sudo systemctl restart wirewarden`.

On a headless Linux server, the dashboard binds to `127.0.0.1:8080` only. Access it from another machine over SSH port forwarding:

```bash
ssh -L 8080:127.0.0.1:8080 user@server
```

Then open `http://127.0.0.1:8080` in your local browser.

With **Docker**:

The Docker image is intended mainly for offline `.pcap`/`.pcapng` analysis. For live packet capture, run the Linux release binary directly.

```bash
docker build -t wirewarden .
docker run -d --name wirewarden -p 127.0.0.1:8080:8080 -e WIREWARDEN_AUTH_TOKEN=replace-with-a-random-16-plus-char-token -v wirewarden-data:/data wirewarden
```

When binding to a non-loopback address (like `0.0.0.0` in Docker), Wirewarden enforces both `Host` header validation (`localhost`, direct IP literals, and `allowed_hosts`) and mandatory token authentication. Setting `WIREWARDEN_AUTH_TOKEN` (or `--auth-token`) keeps the same token across container restarts. Custom tokens must be at least 16 characters and use only `A-Z`, `a-z`, `0-9`, `-`, and `_`; omit the variable to auto-generate a random token printed to the logs (`docker logs wirewarden`).

Do not expose the dashboard directly outside your local network. Because it serves plain HTTP, place it behind an HTTPS reverse proxy such as Caddy, Nginx, or Traefik if remote access is needed.

### Configuration

Generate a default `wirewarden.toml` with `wirewarden init-config --output wirewarden.toml`. When launching `wirewarden.exe` by double-clicking on Windows or running `wirewarden serve` without `--config`, Wirewarden automatically loads `wirewarden.toml` from its current working directory if present.

Under the Linux systemd service (`WorkingDirectory=/var/lib/wirewarden`), place your config at `/var/lib/wirewarden/wirewarden.toml` (readable by the `wirewarden` user), or pass an explicit path such as `--config /etc/wirewarden/wirewarden.toml` in a `sudo systemctl edit wirewarden` drop-in.

```toml
active_lan_discovery = false
allowed_hosts = [] # e.g. ["homelab.local"] if accessing behind a hostname

[alerting]
console = true
min_severity = "low"
notify_new_devices = true
weekly_summary = false
# webhook_url = "https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN"
# webhook_format = "discord" # generic | discord | slack | telegram
# webhook_min_severity = "high"

[ai]
enabled = true
provider = "auto" # auto | ollama | openai-compatible | lmstudio | vllm | openai
enable_internet_lookup = false

[allowlist]
ips = ["192.168.1.5"]
cidrs = []
domains = ["internal.local"]

[[custom_rules]]
name = "Unexpected SSH"
enabled = true
severity = "medium"
dst_ports = [22]
```

### Building from source

You need Rust (`rustup`, 1.88+). On Linux with live capture, also install `libpcap-dev`.

```bash
git clone https://github.com/GorkemKK/wirewarden.git
cd wirewarden
cargo test
```

Build the standalone binary (zero C dependencies):

```bash
cargo build --release
```

Build with live packet capture enabled:

```bash
cargo build --release --features live-capture
```

The built binary will be at `target/release/wirewarden` (or `target/release/wirewarden.exe` on Windows).

### License

MIT License. See [LICENSE](LICENSE) for details.
