# Contributing to Wirewarden

Thank you for your interest in contributing to Wirewarden!

## Prerequisites

- **Rust toolchain:** stable (MSRV `1.78+`, Rust 2021 edition).
- **Optional (live capture):** `libpcap-dev` on Linux/macOS, or Npcap + Npcap SDK on Windows.
- **Optional (dashboard JS syntax checks):** Node.js (for `node --check`).

The default build bundles SQLite (`rusqlite` with `bundled`) and uses `rustls-tls`, so no external OpenSSL or SQLite installation is required.

## Development Workflow

1. Format your code:
   ```bash
   cargo fmt --all
   ```
2. Run lints:
   ```bash
   cargo clippy --all-targets -- -D warnings
   ```
3. Run the test suite:
   ```bash
   cargo test
   ```
4. If you have `libpcap-dev` / Npcap SDK installed and touched capture code, also verify:
   ```bash
   cargo test --features live-capture
   ```
5. Generate and analyze demo traffic manually:
   ```bash
   cargo run -- generate-demo --output examples/demo.pcap
   cargo run -- analyze --pcap examples/demo.pcap --db examples/wirewarden.db
   cargo run -- alerts --db examples/wirewarden.db --limit 10
   ```

## Frontend / Dashboard Guidelines

The web dashboard lives in a single self-contained file: `src/web/dashboard.html`.

- **No external CDN dependencies:** Keep all CSS, JS, and SVG assets inline so the CSP (`default-src 'self'`) remains strict and the dashboard works completely offline.
- **Theme support:** Use CSS variables (`--bg`, `--surface`, `--text`, `--accent`, etc.) so both Serro Dark and Serro Light themes remain accessible and high-contrast.
- **Bilingual parity (`TR` / `EN`):** Any new UI string must be added to both `I18N.tr` and `I18N.en`. `tests/web_api.rs` automatically verifies key parity between both locales.
- **Accessibility:** Avoid native `alert()`/`confirm()`/`prompt()` dialogs; use the built-in accessible modal helpers (`openConfirmModal` / `openPromptModal`). Maintain `aria-*` attributes, keyboard navigation (`Escape`, `Tab` trap), and visible focus indicators.
- **Security:** Escape all dynamic data with `esc(...)` and validate any external URL with `safeHttpUrl(...)`.

## Submitting Changes

- Keep pull requests focused and include unit or integration tests for bug fixes and new behavior.
- Avoid committing generated files (`*.db*`, `*.pcap*`, `*.jsonl`, `wirewarden.toml`).
- Ensure `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` pass before opening a PR.
