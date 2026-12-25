# Security Policy

## Supported Versions

Wirewarden is currently in pre-1.0 development. Security fixes are applied to the latest commit on the default branch.

| Version | Supported |
| ------- | --------- |
| `0.1.x` | Yes       |

## Security Architecture & Defaults

Wirewarden is designed to be **local-first, private, and safe by default**:

- **Loopback-only web server:** `wirewarden serve` binds to `127.0.0.1:8080` by default and has **no built-in user authentication**. When binding to a non-loopback address (e.g., inside a container), it logs a startup warning; always place it behind a reverse proxy with authentication or publish only to `127.0.0.1`.
- **Host, Origin, and CSRF protection:** When bound to loopback, requests with missing or non-loopback `Host` headers are rejected (`403`). Mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) reject `Sec-Fetch-Site: cross-site` and null or mismatched `Origin` headers (`403`).
- **Hardened HTTP headers:** Responses set `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`. The HTML dashboard serves a strict `Content-Security-Policy` (`frame-ancestors 'none'`, `base-uri 'none'`, `form-action 'self'`).
- **Upload & concurrency limits:** Uploaded `.pcap`/`.pcapng` files are capped at 100 MB and concurrent analyses are bounded via semaphore (`429` on saturation).
- **Input validation & XSS safety:** IP addresses, severity filters, feedback verdicts, and device names (1–80 Unicode characters, control and bidi formatting characters rejected) are validated server-side. Dashboard links restrict external URLs to `http:`/`https:` schemes.
- **SQLite file privacy:** On Unix systems, the SQLite database files are restricted to owner-only permissions (`0600`).
- **Passive-by-default LAN discovery:** Active probing (`active_lan_discovery`) is disabled by default and must be explicitly enabled in `wirewarden.toml`.
- **Cloud AI privacy:** When optional cloud AI providers (`GEMINI_API_KEY` or `OPENAI_API_KEY`) are configured, private LAN source IP last octets, local process names, and raw DNS subdomain labels are redacted before leaving the host. Local Ollama keeps full context on-device. Internet lookups and AI can be completely disabled via `[ai] enabled = false` and `[ai] enable_internet_lookup = false`.
- **No `unsafe` packet parsing:** Packet decoding uses `etherparse` and bounds-checked readers with finite memory caps in detectors and flow tracking.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories (**Security → Report a vulnerability**) on the repository, or contact the maintainers directly with:

1. A clear description of the issue and its potential impact.
2. Steps to reproduce (a minimal `.pcap`/`.pcapng` sample, HTTP request, or config snippet if applicable).
3. Your operating system, Rust version, and build flags (default vs. `--features live-capture`).

We aim to acknowledge reports promptly and coordinate a fix before public disclosure.
