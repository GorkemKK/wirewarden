use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

use wirewarden::alert::{Alert, AlertError, AlertSink};
use wirewarden::capture::pcap_file::PcapFileReader;
use wirewarden::config::Config;
use wirewarden::demo::{generate_demo_pcap, DemoPacketSource};
use wirewarden::detectors::build_detectors;
use wirewarden::engine::Engine;
use wirewarden::flow::FlowTracker;

struct SharedVecSink(Rc<RefCell<Vec<Alert>>>);

impl AlertSink for SharedVecSink {
    fn emit(&mut self, alert: &Alert) -> Result<(), AlertError> {
        self.0.borrow_mut().push(alert.clone());
        Ok(())
    }
}

fn assert_expected_demo_alerts(alerts: &[Alert]) {
    let triggered: HashSet<&str> = alerts.iter().map(|a| a.detector.as_str()).collect();
    assert_eq!(triggered.len(), 3);
    assert!(triggered.contains("port_scan"));
    assert!(triggered.contains("dns_tunneling"));
    assert!(triggered.contains("data_exfiltration"));

    // Verify normal hosts never triggered an alert and src_port is populated.
    for alert in alerts {
        assert_ne!(alert.src_ip.to_string(), "192.168.1.10");
        assert_ne!(alert.src_ip.to_string(), "93.184.216.34");
        assert!(alert.src_port.is_some());
    }
}

#[test]
fn demo_pcap_triggers_expected_three_alerts_without_false_positives() {
    let mut pcap_path = std::env::temp_dir();
    pcap_path.push(format!("wirewarden_demo_{}.pcap", std::process::id()));

    let written = generate_demo_pcap(&pcap_path).expect("generate demo pcap");
    assert!(written > 490);

    let cfg = Config::default();
    let mut reader = PcapFileReader::open(&pcap_path).expect("open demo pcap");
    let tracker = FlowTracker::new(cfg.flow.idle_timeout_secs, cfg.flow.max_flows);
    let detectors = build_detectors(&cfg);
    let captured = Rc::new(RefCell::new(Vec::new()));
    let sink = Box::new(SharedVecSink(Rc::clone(&captured)));

    let mut engine = Engine::new(tracker, detectors, sink);
    let stats = engine.run(&mut reader).expect("run engine");

    let _ = std::fs::remove_file(&pcap_path);

    assert_eq!(stats.packets_skipped, 0);
    assert_eq!(stats.packets_processed, written as u64);
    assert_eq!(stats.alerts_triggered, 3);
    assert_expected_demo_alerts(&captured.borrow());
}

#[test]
fn demo_packet_source_streams_expected_three_alerts() {
    let cfg = Config::default();
    let mut source = DemoPacketSource::new();
    let tracker = FlowTracker::new(cfg.flow.idle_timeout_secs, cfg.flow.max_flows);
    let detectors = build_detectors(&cfg);
    let captured = Rc::new(RefCell::new(Vec::new()));
    let sink = Box::new(SharedVecSink(Rc::clone(&captured)));

    let mut engine = Engine::new(tracker, detectors, sink);
    let stats = engine.run(&mut source).expect("run streaming engine");

    assert_eq!(stats.packets_skipped, 0);
    assert!(stats.packets_processed > 490);
    assert_eq!(stats.alerts_triggered, 3);
    assert_expected_demo_alerts(&captured.borrow());
}
