pub mod custom_rules;
pub mod dns_tunnel;
pub mod exfiltration;
pub mod port_scan;
pub mod syn_flood;

use crate::alert::Alert;
use crate::config::Config;
use crate::flow::FlowRecord;
use crate::parser::ParsedPacket;

/// Trait implemented by every heuristic or signature-based threat detector.
pub trait Detector {
    fn name(&self) -> &'static str;
    fn inspect(&mut self, pkt: &ParsedPacket, flow: &FlowRecord) -> Option<Alert>;
}

/// Builds the list of enabled detectors from the runtime configuration.
pub fn build_detectors(config: &Config) -> Vec<Box<dyn Detector>> {
    let mut detectors: Vec<Box<dyn Detector>> = Vec::new();

    if config.port_scan.enabled {
        detectors.push(Box::new(port_scan::PortScanDetector::new(
            config.port_scan.unique_ports_threshold,
            config.port_scan.window_secs,
        )));
    }

    if config.syn_flood.enabled {
        detectors.push(Box::new(syn_flood::SynFloodDetector::new(
            config.syn_flood.syn_threshold,
            config.syn_flood.window_secs,
        )));
    }

    if config.data_exfiltration.enabled {
        detectors.push(Box::new(
            exfiltration::DataExfiltrationDetector::new(
                config.data_exfiltration.bytes_threshold,
                config.data_exfiltration.ratio_threshold,
            )
            .with_baseline_multiplier(config.data_exfiltration.baseline_multiplier),
        ));
    }

    if config.dns_tunneling.enabled {
        detectors.push(Box::new(
            dns_tunnel::DnsTunnelingDetector::new(
                config.dns_tunneling.min_query_len,
                config.dns_tunneling.entropy_threshold,
            )
            .with_burst_window(
                config.dns_tunneling.min_unique_subdomains,
                config.dns_tunneling.window_secs,
            ),
        ));
    }

    if config.custom_rules.iter().any(|r| r.enabled) {
        detectors.push(Box::new(custom_rules::CustomRulesDetector::from_configs(
            &config.custom_rules,
        )));
    }

    detectors
}
