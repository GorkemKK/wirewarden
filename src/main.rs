use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;

use wirewarden::alert::{ConsoleSink, JsonlFileSink, MultiSink, OutputFormat, Severity};
use wirewarden::capture::pcap_file::PcapFileReader;
use wirewarden::config::Config;
use wirewarden::demo::generate_demo_pcap;
use wirewarden::detectors::build_detectors;
use wirewarden::engine::Engine;
use wirewarden::flow::FlowTracker;
use wirewarden::notify::WebhookNotifier;
use wirewarden::storage::{SqliteAlertSink, SqliteAlertStore};

#[derive(Debug, Parser)]
#[command(
    name = "wirewarden",
    version,
    about = "Lightweight passive NIDS and flow analyzer written in Rust"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Analyze an offline `.pcap` or `.pcapng` file for suspicious network activity.
    Analyze {
        /// Path to the input `.pcap` or `.pcapng` file.
        #[arg(long)]
        pcap: PathBuf,
        /// Optional path to a TOML configuration file.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Console alert output format.
        #[arg(long, value_enum, default_value_t = CliFormat::Text)]
        format: CliFormat,
        /// Optional path to append alerts as JSON lines (JSONL).
        #[arg(long)]
        alerts_file: Option<PathBuf>,
        /// Optional path to a SQLite database (WAL mode) for alert persistence.
        #[arg(long)]
        db: Option<PathBuf>,
        /// Minimum alert severity to emit (overrides config alerting.min_severity).
        #[arg(long, value_enum)]
        min_severity: Option<CliSeverity>,
    },
    /// Query persisted alerts from a SQLite database.
    Alerts {
        /// Path to the SQLite database file.
        #[arg(long)]
        db: PathBuf,
        /// Maximum number of recent alerts to display.
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Only display alerts at or above this severity level.
        #[arg(long, value_enum)]
        min_severity: Option<CliSeverity>,
    },
    /// Generate a synthetic demo `.pcap` containing benign traffic and sample attacks.
    GenerateDemo {
        /// Destination path for the generated `.pcap` file.
        #[arg(long, default_value = "examples/demo.pcap")]
        output: PathBuf,
    },
    /// Write a default TOML configuration file.
    InitConfig {
        /// Destination path for the configuration file.
        #[arg(long, default_value = "wirewarden.toml")]
        output: PathBuf,
    },
    /// Launch the embedded Web Dashboard and REST API (EN/TR)
    Serve {
        /// Path to the SQLite database file (created automatically if missing).
        #[arg(long, default_value = "wirewarden.db")]
        db: PathBuf,
        /// Host address to bind the web server to.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// TCP port to listen on.
        #[arg(long, default_value_t = 8080)]
        port: u16,
        /// Optional path to a TOML configuration file.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Optional network interface for integrated live capture (requires `--features live-capture`).
        #[arg(long)]
        interface: Option<String>,
        /// Disable promiscuous mode when capturing with `--interface`.
        #[arg(long, default_value_t = false)]
        no_promisc: bool,
        /// Open the dashboard automatically in your default browser.
        #[arg(long, default_value_t = false)]
        open: bool,
        /// Access token required for API calls (falls back to `WIREWARDEN_AUTH_TOKEN` env var; auto-generated on non-loopback binds).
        #[arg(long)]
        auth_token: Option<String>,
    },
    /// Monitor a live network interface (requires `--features live-capture`).
    Live {
        /// Network interface name (e.g. `eth0`).
        #[arg(long)]
        interface: String,
        /// Optional path to a TOML configuration file.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Console alert output format.
        #[arg(long, value_enum, default_value_t = CliFormat::Text)]
        format: CliFormat,
        /// Optional path to append alerts as JSON lines (JSONL).
        #[arg(long)]
        alerts_file: Option<PathBuf>,
        /// Optional path to a SQLite database (WAL mode) for alert persistence.
        #[arg(long)]
        db: Option<PathBuf>,
        /// Minimum alert severity to emit (overrides config alerting.min_severity).
        #[arg(long, value_enum)]
        min_severity: Option<CliSeverity>,
        /// Disable promiscuous mode on the network interface.
        #[arg(long, default_value_t = false)]
        no_promisc: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliFormat {
    Text,
    Json,
}

impl From<CliFormat> for OutputFormat {
    fn from(value: CliFormat) -> Self {
        match value {
            CliFormat::Text => OutputFormat::Text,
            CliFormat::Json => OutputFormat::Json,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl From<CliSeverity> for Severity {
    fn from(value: CliSeverity) -> Self {
        match value {
            CliSeverity::Low => Severity::Low,
            CliSeverity::Medium => Severity::Medium,
            CliSeverity::High => Severity::High,
            CliSeverity::Critical => Severity::Critical,
        }
    }
}

fn load_config(path: Option<&PathBuf>) -> Result<Config, Box<dyn std::error::Error>> {
    match path {
        Some(p) => Ok(Config::load_from_file(p)?),
        None => Ok(Config::default()),
    }
}

fn resolve_serve_config_path(explicit: Option<&Path>, cwd: &Path) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path.to_path_buf());
    }
    let candidate = cwd.join("wirewarden.toml");
    if candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

fn build_sink(
    config: &Config,
    format: OutputFormat,
    alerts_file_override: Option<PathBuf>,
    db_path: Option<PathBuf>,
    min_severity: Severity,
) -> Result<(Box<MultiSink>, Option<WebhookNotifier>), Box<dyn std::error::Error>> {
    let mut sink = MultiSink::with_min_severity(min_severity);
    let mut count = 0usize;
    if config.alerting.console {
        sink.push(Box::new(ConsoleSink::new(format)));
        count += 1;
    }
    if let Some(path) = alerts_file_override.or_else(|| config.alerting.jsonl_path.clone()) {
        sink.push(Box::new(JsonlFileSink::open(path)?));
        count += 1;
    }
    if let Some(path) = db_path {
        sink.push(Box::new(SqliteAlertSink::open(path)?));
        count += 1;
    }
    let webhook = WebhookNotifier::from_alerting_config(&config.alerting)?;
    if let Some(ref notifier) = webhook {
        sink.push(Box::new(notifier.sink()));
        count += 1;
    }
    if count == 0 {
        return Err(
            "no alert sink configured (enable alerting.console, alerting.webhook_url, or pass --alerts-file / --db)"
                .into(),
        );
    }
    Ok((Box::new(sink), webhook))
}

fn find_free_loopback_port(start: u16, end: u16) -> u16 {
    for port in start..=end {
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    start
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let command = match cli.command {
        Some(cmd) => cmd,
        None => {
            let port = find_free_loopback_port(8080, 8095);
            Command::Serve {
                db: PathBuf::from("wirewarden.db"),
                host: "127.0.0.1".to_string(),
                port,
                config: None,
                interface: None,
                no_promisc: false,
                open: true,
                auth_token: None,
            }
        }
    };

    match command {
        Command::Analyze {
            pcap,
            config,
            format,
            alerts_file,
            db,
            min_severity,
        } => {
            let cfg = load_config(config.as_ref())?;
            let min_sev = min_severity
                .map(Into::into)
                .unwrap_or(cfg.alerting.min_severity);
            let mut reader = PcapFileReader::open(&pcap)?;
            let tracker = FlowTracker::new(cfg.flow.idle_timeout_secs, cfg.flow.max_flows);
            let detectors = build_detectors(&cfg);
            let (sink, _webhook) = build_sink(&cfg, format.into(), alerts_file, db, min_sev)?;

            let mut engine = Engine::new(tracker, detectors, sink)
                .with_allowlist(cfg.allowlist.clone())
                .with_min_severity(min_sev);
            let stats = engine.run(&mut reader)?;

            let skipped_non_eth = reader.skipped_non_ethernet();
            if skipped_non_eth > 0 {
                eprintln!("warning: skipped {skipped_non_eth} packets from non-Ethernet PCAPNG interface(s)");
            }
            eprintln!(
                "Summary: packets_processed={} packets_skipped={} total_flows={} active_flows={} alerts={}",
                stats.packets_processed,
                stats.packets_skipped,
                stats.total_flows,
                stats.active_flows,
                stats.alerts_triggered
            );
        }
        Command::Alerts {
            db,
            limit,
            min_severity,
        } => {
            if !db.exists() {
                return Err(format!("alert database not found: {}", db.display()).into());
            }
            let store = SqliteAlertStore::open(&db)?;
            let rows = store.query_recent(limit, min_severity.map(Into::into))?;
            if rows.is_empty() {
                println!("No alerts found.");
            } else {
                for stored in rows {
                    let a = stored.alert;
                    let src_port = a
                        .src_port
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "*".to_string());
                    println!(
                        "#{} [{}] [{}] [{}] {} | {}:{} -> {}:{} | {}",
                        stored.id,
                        a.timestamp.to_rfc3339(),
                        a.severity,
                        a.detector,
                        a.title,
                        a.src_ip,
                        src_port,
                        a.dst_ip,
                        a.dst_port,
                        a.description
                    );
                }
            }
        }
        Command::GenerateDemo { output } => {
            let count = generate_demo_pcap(&output)?;
            println!(
                "Generated demo PCAP with {count} packets at {}",
                output.display()
            );
        }
        Command::InitConfig { output } => {
            Config::default().save_to_file(&output)?;
            println!("Wrote default config to {}", output.display());
        }
        Command::Serve {
            db,
            host,
            port,
            config,
            interface,
            no_promisc,
            open,
            auth_token,
        } => {
            #[cfg(not(feature = "live-capture"))]
            if interface.is_some() {
                let _ = (db, host, port, config, no_promisc, open, auth_token);
                return Err(
                    "serve --interface requires compiling with `--features live-capture` (requires libpcap on Linux/macOS or Npcap SDK on Windows)."
                        .into(),
                );
            }
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let effective_config = resolve_serve_config_path(config.as_deref(), &cwd);
            let cfg = load_config(effective_config.as_ref())?;
            let effective_auth_token =
                auth_token.or_else(|| std::env::var("WIREWARDEN_AUTH_TOKEN").ok());
            let runtime = tokio::runtime::Runtime::new()?;
            runtime.block_on(wirewarden::web::serve_with_full_options(
                &host,
                port,
                db,
                cfg,
                interface.as_deref(),
                !no_promisc,
                open,
                effective_auth_token,
            ))?;
        }
        Command::Live {
            interface,
            config,
            format,
            alerts_file,
            db,
            min_severity,
            no_promisc,
        } => {
            #[cfg(feature = "live-capture")]
            {
                let cfg = load_config(config.as_ref())?;
                let min_sev = min_severity
                    .map(Into::into)
                    .unwrap_or(cfg.alerting.min_severity);
                let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let stop_for_signal = std::sync::Arc::clone(&stop_flag);
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    std::thread::spawn(move || {
                        rt.block_on(async move {
                            if tokio::signal::ctrl_c().await.is_ok() {
                                stop_for_signal.store(true, std::sync::atomic::Ordering::Relaxed);
                            }
                        });
                    });
                }
                let mut capture = wirewarden::capture::live::LiveCapture::open_with_options(
                    &interface,
                    !no_promisc,
                    stop_flag,
                )?;
                let tracker = FlowTracker::new(cfg.flow.idle_timeout_secs, cfg.flow.max_flows);
                let detectors = build_detectors(&cfg);
                let (sink, _webhook) = build_sink(&cfg, format.into(), alerts_file, db, min_sev)?;

                eprintln!("Listening on interface '{interface}' (Ctrl+C to stop)...");
                let mut engine = Engine::new(tracker, detectors, sink)
                    .with_allowlist(cfg.allowlist.clone())
                    .with_min_severity(min_sev);
                let stats = engine.run(&mut capture)?;
                eprintln!(
                    "Summary: packets_processed={} packets_skipped={} total_flows={} active_flows={} alerts={}",
                    stats.packets_processed,
                    stats.packets_skipped,
                    stats.total_flows,
                    stats.active_flows,
                    stats.alerts_triggered
                );
            }
            #[cfg(not(feature = "live-capture"))]
            {
                let _ = (
                    interface,
                    config,
                    format,
                    alerts_file,
                    db,
                    min_severity,
                    no_promisc,
                );
                return Err(
                    "live capture is not enabled in this build. Rebuild with `--features live-capture` (requires libpcap on Linux/macOS or Npcap SDK on Windows)."
                        .into(),
                );
            }
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wirewarden-main-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn resolve_serve_config_prefers_explicit_path() {
        let dir = make_temp_dir("explicit");
        let cwd_cfg = dir.join("wirewarden.toml");
        fs::write(&cwd_cfg, "").expect("write cwd config");

        let explicit = dir.join("custom.toml");
        let resolved = resolve_serve_config_path(Some(&explicit), &dir);
        assert_eq!(resolved, Some(explicit));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_serve_config_autoloads_cwd_wirewarden_toml() {
        let dir = make_temp_dir("autoload");
        assert_eq!(resolve_serve_config_path(None, &dir), None);

        let cwd_cfg = dir.join("wirewarden.toml");
        fs::write(&cwd_cfg, "").expect("write cwd config");
        assert_eq!(resolve_serve_config_path(None, &dir), Some(cwd_cfg));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_serve_config_ignores_directory_named_wirewarden_toml() {
        let dir = make_temp_dir("dir-only");
        fs::create_dir(dir.join("wirewarden.toml")).expect("create dir");
        assert_eq!(resolve_serve_config_path(None, &dir), None);

        let _ = fs::remove_dir_all(&dir);
    }
}
