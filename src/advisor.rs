use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

use crate::alert::{Alert, Severity};
use crate::storage::StoredAlert;

/// Supported UI / API response language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    Tr,
    #[default]
    En,
}

impl Lang {
    /// Parses an optional query parameter (`tr`, `tr-TR`, `tr_*` -> `Lang::Tr`; default `Lang::En`).
    pub fn from_opt(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("tr") => Lang::Tr,
            Some(s) if s.starts_with("tr-") || s.starts_with("tr_") => Lang::Tr,
            _ => Lang::En,
        }
    }
}

/// Human-friendly explanation and recommended next steps for an alert.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AlertAdvice {
    pub friendly_title: String,
    pub plain_explanation: String,
    pub recommended_action: String,
    pub risk_category: String,
}

/// Counts of alerts grouped by severity level.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

/// Source IP ranked by how many alerts it generated.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TopSource {
    pub ip: String,
    pub count: usize,
}

/// High-level security posture summary tailored for non-technical users.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SecuritySummary {
    pub health_score: u8,
    pub status: String,
    pub status_label: String,
    pub headline: String,
    pub total_alerts: usize,
    pub by_severity: SeverityCounts,
    pub by_detector: BTreeMap<String, usize>,
    pub top_sources: Vec<TopSource>,
}

/// Translates a technical alert into plain English so anyone can understand what happened
/// and what to do next.
pub fn explain_alert(alert: &Alert) -> AlertAdvice {
    explain_alert_lang(alert, Lang::En)
}

/// Translates a technical alert into plain Turkish or English.
pub fn explain_alert_lang(alert: &Alert, lang: Lang) -> AlertAdvice {
    let device = alert
        .metadata
        .get("device_name")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| alert.src_ip.to_string());
    let service = alert.metadata.get("service_name").and_then(|v| v.as_str());
    let src = device.as_str();
    let dst = alert.dst_ip;
    let dst_port = alert.dst_port;
    let is_en = lang == Lang::En;

    if crate::intel::is_demo_or_test_alert(alert) {
        return if is_en {
            AlertAdvice {
                friendly_title: "Sample / Test Alert".to_string(),
                plain_explanation: format!(
                    "This record was generated from sample (demo) data ({src} → {dst}). It is not a real attack."
                ),
                recommended_action:
                    "No action is required. You can upload a .pcap file captured from your own network for real analysis."
                        .to_string(),
                risk_category: "Sample data".to_string(),
            }
        } else {
            AlertAdvice {
                friendly_title: "Örnek / Test Uyarısı".to_string(),
                plain_explanation: format!(
                    "Bu kayıt örnek (demo) verisinden üretildi ({src} → {dst}). Gerçek bir saldırı değildir."
                ),
                recommended_action:
                    "Herhangi bir işlem yapmanız gerekmez. Kendi ağınızdan alınan bir .pcap dosyası yükleyerek gerçek analiz yapabilirsiniz."
                        .to_string(),
                risk_category: "Örnek veri".to_string(),
            }
        };
    }

    match alert.detector.as_str() {
        "port_scan" => {
            let unique_ports = alert
                .metadata
                .get("unique_ports")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            if is_en {
                let port_detail = if unique_ports > 0 {
                    format!("{unique_ports} different ports")
                } else {
                    "many different ports".to_string()
                };
                AlertAdvice {
                    friendly_title: "Port Scanning (Reconnaissance)".to_string(),
                    plain_explanation: format!(
                        "Device {src} probed {port_detail} on {dst} in a short time to see which services are open."
                    ),
                    recommended_action: format!(
                        "Check whether you recognize device {src}. If you don't, block it from your network."
                    ),
                    risk_category: "Discovery / Scan".to_string(),
                }
            } else {
                let port_detail = if unique_ports > 0 {
                    format!("{unique_ports} farklı kapıyı (portu)")
                } else {
                    "çok sayıda farklı kapıyı (portu)".to_string()
                };
                AlertAdvice {
                    friendly_title: "Ağda Kapı Yoklama (Port Taraması)".to_string(),
                    plain_explanation: format!(
                        "{src} cihazı, {dst} cihazında hangi servislerin açık olduğunu öğrenmek için {port_detail} kısa sürede yokladı."
                    ),
                    recommended_action: format!(
                        "{src} cihazını tanıyıp tanımadığınızı kontrol edin. Tanımıyorsanız ağdan engelleyin."
                    ),
                    risk_category: "Keşif / Tarama".to_string(),
                }
            }
        }
        "syn_flood" => {
            let syn_count = alert
                .metadata
                .get("syn_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            if is_en {
                let detail = if syn_count > 0 {
                    format!("{syn_count} connection requests in a short time")
                } else {
                    "an excessive number of connection requests in a short time".to_string()
                };
                AlertAdvice {
                    friendly_title: "High Connection Request Flood (SYN Flood)".to_string(),
                    plain_explanation: format!(
                        "Device {dst} (target port {dst_port}) received {detail}."
                    ),
                    recommended_action:
                        "If you notice slowdowns, enable rate-limiting or SYN cookie protection on your firewall."
                            .to_string(),
                    risk_category: "Denial of Service (DoS)".to_string(),
                }
            } else {
                let detail = if syn_count > 0 {
                    format!("kısa sürede {syn_count} bağlantı isteği")
                } else {
                    "kısa sürede aşırı sayıda bağlantı isteği".to_string()
                };
                AlertAdvice {
                    friendly_title: "Yoğun Bağlantı İsteği Saldırısı (SYN Flood)".to_string(),
                    plain_explanation: format!(
                        "{dst} cihazına (hedef port {dst_port}) {detail} gönderildi."
                    ),
                    recommended_action:
                        "Yavaşlama varsa güvenlik duvarınızda hız sınırlaması (rate-limit) veya SYN cookie korumasını açın."
                            .to_string(),
                    risk_category: "Hizmet Engelleme (DoS)".to_string(),
                }
            }
        }
        "data_exfiltration" => {
            let bytes_out = alert
                .metadata
                .get("bytes_out")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let size_label = format_bytes_human(bytes_out, lang);
            let target_label = service
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("{dst}:{dst_port}"));
            if is_en {
                AlertAdvice {
                    friendly_title: "Large Upload / High Outbound Data".to_string(),
                    plain_explanation: format!(
                        "Device {src} sent {size_label} one-way to {target_label}."
                    ),
                    recommended_action:
                        "If you started this upload, mark it as 'Yes, normal'; otherwise investigate it."
                            .to_string(),
                    risk_category: "High Outbound Data".to_string(),
                }
            } else {
                AlertAdvice {
                    friendly_title: "Büyük Yükleme / Yüksek Veri Çıkışı".to_string(),
                    plain_explanation: format!(
                        "{src} cihazı {target_label} hedefine tek yönlü {size_label} gönderdi."
                    ),
                    recommended_action: "Bu yüklemeyi siz yaptıysanız 'Evet, normal' olarak işaretleyin; bilginiz dışındaysa inceleyin.".to_string(),
                    risk_category: "Yüksek Veri Çıkışı".to_string(),
                }
            }
        }
        "dns_tunneling" => {
            let query = alert
                .metadata
                .get("query")
                .and_then(|v| v.as_str())
                .unwrap_or(if is_en {
                    "unknown domain"
                } else {
                    "bilinmeyen alan adı"
                });
            let base_domain = alert
                .metadata
                .get("base_domain")
                .and_then(|v| v.as_str())
                .unwrap_or(query);
            let unique_subs = alert
                .metadata
                .get("unique_subdomains")
                .and_then(|v| v.as_u64())
                .unwrap_or(1);
            if is_en {
                let explanation = if unique_subs > 1 {
                    format!(
                        "Device {src} queried {unique_subs} different long, random-looking subdomains under '{base_domain}' (example: '{query}'). This repeated pattern matches malware hiding data inside DNS queries (tunneling)."
                    )
                } else {
                    format!(
                        "Device {src} queried an unusually long, random-looking domain name such as '{query}'. Malware sometimes hides secret data inside DNS queries to bypass firewalls and exfiltrate information."
                    )
                };
                AlertAdvice {
                    friendly_title: "Suspicious DNS Query (Covert Channel / Tunneling)".to_string(),
                    plain_explanation: explanation,
                    recommended_action: format!(
                        "Review running apps and browser extensions on {src}. Run a malware scan, and block '{base_domain}' in your DNS/firewall if it is unfamiliar."
                    ),
                    risk_category: "Covert Channel / Tunneling".to_string(),
                }
            } else {
                let explanation = if unique_subs > 1 {
                    format!(
                        "{src} cihazı '{base_domain}' alan adına bağlı {unique_subs} farklı uzun ve rastgele alt alan adı sorguladı (örnek: '{query}'). Bu tekrar eden desen, zararlı yazılımların DNS üzerinden gizli veri kaçırma (tünelleme) tekniğiyle örtüşür."
                    )
                } else {
                    format!(
                        "{src} cihazı '{query}' gibi alışılmadık derecede uzun ve rastgele görünen bir alan adını sordu. Zararlı yazılımlar bazen güvenlik duvarlarını aşmak ve dışarıya veri kaçırmak için DNS sorgularının içine gizli veri saklar."
                    )
                };
                AlertAdvice {
                    friendly_title: "Şüpheli DNS Sorgusu (Gizli Kanal / Tünelleme)".to_string(),
                    plain_explanation: explanation,
                    recommended_action: format!(
                        "{src} cihazında çalışan uygulamaları ve tarayıcı eklentilerini gözden geçirin. Zararlı yazılım taraması yapın ve '{base_domain}' alan adı size yabancıysa DNS/güvenlik duvarı üzerinden engelleyin."
                    ),
                    risk_category: "Gizli İletişim / Tünelleme".to_string(),
                }
            }
        }
        "live_connection" => {
            let proc_name = alert
                .metadata
                .get("process_name")
                .and_then(|v| v.as_str())
                .unwrap_or(src);
            if is_en {
                AlertAdvice {
                    friendly_title: "Risky Outbound App Connection".to_string(),
                    plain_explanation: format!(
                        "Application '{proc_name}' opened a live connection to {dst}:{dst_port} (a port commonly abused by remote-access tools or malware)."
                    ),
                    recommended_action: format!(
                        "Check if you recognize '{proc_name}'. If not, close it in your system process manager (e.g., Task Manager / Activity Monitor / System Monitor) and run a malware scan."
                    ),
                    risk_category: "Live Connection".to_string(),
                }
            } else {
                AlertAdvice {
                    friendly_title: "Riskli Canlı Uygulama Bağlantısı".to_string(),
                    plain_explanation: format!(
                        "'{proc_name}' uygulaması {dst}:{dst_port} adresine (uzaktan erişim veya zararlı yazılımların sık kullandığı bir porta) canlı bağlantı açtı."
                    ),
                    recommended_action: format!(
                        "'{proc_name}' uygulamasını tanımıyorsanız sistem görev yöneticinizden (Task Manager / Etkinlik Monitörü / Sistem İzleyici) kapatıp güvenlik taraması yapın."
                    ),
                    risk_category: "Canlı Bağlantı".to_string(),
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
            let rule_description = alert
                .metadata
                .get("rule_description")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if is_en {
                let desc_suffix = rule_description
                    .map(|d| format!(" Rule note: {d}"))
                    .unwrap_or_default();
                AlertAdvice {
                    friendly_title: format!("Custom Rule Matched: {rule_name}"),
                    plain_explanation: format!(
                        "Traffic from {src} to {dst}:{dst_port} matched your custom rule '{rule_name}' (matched by: {matched_by}).{desc_suffix}"
                    ),
                    recommended_action: format!(
                        "Verify whether this traffic from {src} is expected. If it is benign, adjust the '[[custom_rules]]' entry for '{rule_name}' or add an allowlist entry in wirewarden.toml."
                    ),
                    risk_category: "Custom Rule".to_string(),
                }
            } else {
                let desc_suffix = rule_description
                    .map(|d| format!(" Kural notu: {d}"))
                    .unwrap_or_default();
                AlertAdvice {
                    friendly_title: format!("Özel Kural Eşleşti: {rule_name}"),
                    plain_explanation: format!(
                        "{src} cihazından {dst}:{dst_port} hedefine giden trafik '{rule_name}' adlı özel kuralınızla eşleşti (eşleşme: {matched_by}).{desc_suffix}"
                    ),
                    recommended_action: format!(
                        "{src} cihazından gelen bu trafiğin beklenen bir işlem olup olmadığını kontrol edin. Güvenliyse wirewarden.toml içinde '{rule_name}' kuralını güncelleyin veya allowlist'e ekleyin."
                    ),
                    risk_category: "Özel Kural".to_string(),
                }
            }
        }
        "new_device" => {
            let meta_str = |key: &str| {
                alert
                    .metadata
                    .get(key)
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            };
            let ip_str = alert.src_ip.to_string();
            let device_label = match meta_str("device_name") {
                Some(name) if name != ip_str => format!("{name} ({ip_str})"),
                _ => ip_str,
            };
            let vendor = meta_str("vendor");
            let src_mac = meta_str("src_mac");
            let hostname = meta_str("hostname");
            let device_type = meta_str("device_type");

            let mut details = Vec::new();
            if is_en {
                if let Some(v) = vendor {
                    details.push(format!("vendor: {v}"));
                }
                if let Some(m) = src_mac {
                    details.push(format!("MAC: {m}"));
                }
                if let Some(h) = hostname {
                    details.push(format!("hostname: {h}"));
                }
                if let Some(t) = device_type {
                    details.push(format!("type: {t}"));
                }
                let detail_suffix = if details.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", details.join(", "))
                };
                AlertAdvice {
                    friendly_title: "New Device Joined Network".to_string(),
                    plain_explanation: format!(
                        "A previously unseen device, {device_label}, joined your local network{detail_suffix}."
                    ),
                    recommended_action:
                        "Confirm whether this device belongs to you using 'Yes, normal', or investigate if unrecognized."
                            .to_string(),
                    risk_category: "Device Discovery".to_string(),
                }
            } else {
                if let Some(v) = vendor {
                    details.push(format!("üretici: {v}"));
                }
                if let Some(m) = src_mac {
                    details.push(format!("MAC: {m}"));
                }
                if let Some(h) = hostname {
                    details.push(format!("ana bilgisayar adı: {h}"));
                }
                if let Some(t) = device_type {
                    details.push(format!("tür: {t}"));
                }
                let detail_suffix = if details.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", details.join(", "))
                };
                AlertAdvice {
                    friendly_title: "Ağa Yeni Cihaz Katıldı".to_string(),
                    plain_explanation: format!(
                        "Daha önce görülmemiş {device_label} cihazı yerel ağınıza katıldı{detail_suffix}."
                    ),
                    recommended_action:
                        "Bu cihaz size aitse 'Evet, normal' olarak işaretleyin; tanımıyorsanız inceleyin."
                            .to_string(),
                    risk_category: "Cihaz Keşfi".to_string(),
                }
            }
        }
        other => {
            if is_en {
                AlertAdvice {
                    friendly_title: format!("Suspicious Network Activity ({other})"),
                    plain_explanation: format!(
                        "Network activity requiring attention was detected between {src} and {dst}:{dst_port}: {}",
                        alert.description
                    ),
                    recommended_action: format!(
                        "Check whether {src} is performing an expected task. If suspicion remains, share the technical details with a network/security specialist."
                    ),
                    risk_category: "General Alert".to_string(),
                }
            } else {
                AlertAdvice {
                    friendly_title: format!("Şüpheli Ağ Hareketi ({other})"),
                    plain_explanation: format!(
                        "{src} ile {dst}:{dst_port} arasında dikkat gerektiren bir ağ etkinliği tespit edildi: {}",
                        alert.description
                    ),
                    recommended_action: format!(
                        "{src} cihazının beklenen bir işlem yapıp yapmadığını kontrol edin. Şüphe devam ederse teknik detayları bir ağ/güvenlik uzmanıyla paylaşın."
                    ),
                    risk_category: "Genel Uyarı".to_string(),
                }
            }
        }
    }
}

/// Builds a 0–100 health score and English summary from a list of stored alerts.
pub fn summarize_alerts(alerts: &[StoredAlert]) -> SecuritySummary {
    summarize_alerts_lang(alerts, Lang::En)
}

/// Builds a 0–100 health score and localized summary from a list of stored alerts.
pub fn summarize_alerts_lang(alerts: &[StoredAlert], lang: Lang) -> SecuritySummary {
    let mut by_severity = SeverityCounts::default();
    let mut by_detector: BTreeMap<String, usize> = BTreeMap::new();
    let mut source_counts: HashMap<String, usize> = HashMap::new();
    let mut penalty: u64 = 0;
    let mut demo_penalty: u64 = 0;
    let is_en = lang == Lang::En;

    for stored in alerts {
        let alert = &stored.alert;
        let is_demo = crate::intel::is_demo_or_test_alert(alert);
        let weight = match alert.severity {
            Severity::Critical => {
                by_severity.critical += 1;
                35
            }
            Severity::High => {
                by_severity.high += 1;
                20
            }
            Severity::Medium => {
                by_severity.medium += 1;
                10
            }
            Severity::Low => {
                by_severity.low += 1;
                3
            }
        };
        if is_demo {
            demo_penalty = demo_penalty.saturating_add(weight);
        } else {
            penalty = penalty.saturating_add(weight);
        }

        *by_detector.entry(alert.detector.clone()).or_insert(0) += 1;
        *source_counts.entry(alert.src_ip.to_string()).or_insert(0) += 1;
    }

    // Cap synthetic/demo alert penalty so test data never shows "0 / 100 Kritik Tehdit".
    let total_penalty = penalty.saturating_add(demo_penalty.min(20));
    let health_score = 100u8.saturating_sub(total_penalty.min(100) as u8);
    let (status, status_label) = match health_score {
        85..=100 => ("guvenli", if is_en { "Safe" } else { "Güvenli" }),
        60..=84 => (
            "dikkat",
            if is_en {
                "Needs Attention"
            } else {
                "Dikkat Gerektiriyor"
            },
        ),
        35..=59 => ("riskli", if is_en { "Risky" } else { "Riskli" }),
        _ => (
            "kritik",
            if is_en {
                "Critical Threat"
            } else {
                "Kritik Tehdit"
            },
        ),
    };

    let mut top_sources: Vec<TopSource> = source_counts
        .into_iter()
        .map(|(ip, count)| TopSource { ip, count })
        .collect();
    top_sources.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.ip.cmp(&b.ip)));
    top_sources.truncate(5);

    let total_alerts = alerts.len();
    let all_demo = total_alerts > 0
        && alerts
            .iter()
            .all(|s| crate::intel::is_demo_or_test_alert(&s.alert));
    let headline = if is_en {
        if total_alerts == 0 {
            "No suspicious network activity has been detected so far. Drop a .pcap / .pcapng capture or monitor live local connections.".to_string()
        } else if all_demo {
            format!(
                "{total_alerts} sample/demo alerts found. These are not real threats, so their impact on the health score is capped."
            )
        } else if by_severity.critical > 0 {
            format!(
                "{total_alerts} alerts found; {} of them are critical. Use 'Yes, normal' or 'No, investigate' on the cards below.",
                by_severity.critical
            )
        } else if by_severity.high > 0 {
            format!(
                "{total_alerts} alerts found; {} of them are high risk. Use 'Yes, normal' or 'No, investigate' on the cards below.",
                by_severity.high
            )
        } else if by_severity.medium > 0 {
            format!(
                "{total_alerts} alerts found; the highest risk level is medium. Use 'Yes, normal' or 'No, investigate' on the cards below."
            )
        } else {
            format!(
                "{total_alerts} low-severity informational alerts recorded. No immediate threat detected."
            )
        }
    } else if total_alerts == 0 {
        "Şu ana kadar şüpheli bir ağ hareketi tespit edilmedi. Bir .pcap / .pcapng kaydı yükleyebilir veya yerel bağlantıları izleyebilirsiniz.".to_string()
    } else if all_demo {
        format!(
            "Toplam {total_alerts} örnek (demo) uyarı bulundu. Bunlar gerçek tehdit değildir; sağlık puanına etkileri sınırlandırılmıştır."
        )
    } else if by_severity.critical > 0 {
        format!(
            "Toplam {total_alerts} uyarı bulundu; bunların {} tanesi kritik seviyede. Aşağıdaki kartlarda 'Evet, normal' veya 'Hayır, incele' seçeneklerini kullanın.",
            by_severity.critical
        )
    } else if by_severity.high > 0 {
        format!(
            "Toplam {total_alerts} uyarı bulundu; {} tanesi yüksek riskli. Aşağıdaki kartlarda 'Evet, normal' veya 'Hayır, incele' seçeneklerini kullanın.",
            by_severity.high
        )
    } else if by_severity.medium > 0 {
        format!(
            "Toplam {total_alerts} uyarı bulundu; en yüksek risk seviyesi orta. Aşağıdaki kartlarda 'Evet, normal' veya 'Hayır, incele' seçeneklerini kullanın."
        )
    } else {
        format!(
            "Toplam {total_alerts} düşük seviyeli bilgilendirme uyarısı kaydedildi. Acil bir tehdit görünmüyor."
        )
    };

    SecuritySummary {
        health_score,
        status: status.to_string(),
        status_label: status_label.to_string(),
        headline,
        total_alerts,
        by_severity,
        by_detector,
        top_sources,
    }
}

fn format_bytes_human(bytes: u64, lang: Lang) -> String {
    if bytes == 0 {
        if lang == Lang::En {
            "a large amount".to_string()
        } else {
            "yüksek miktarda".to_string()
        }
    } else if bytes >= 1_048_576 {
        format!("{:.2} MB", bytes as f64 / 1_048_576.0)
    } else if bytes >= 1_024 {
        format!("{:.1} KB", bytes as f64 / 1_024.0)
    } else if lang == Lang::En {
        format!("{bytes} bytes")
    } else {
        format!("{bytes} bayt")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn sample_alert(
        detector: &str,
        severity: Severity,
        src: [u8; 4],
        metadata: serde_json::Value,
    ) -> Alert {
        Alert::from_packet_time(
            1_700_000_000_000_000,
            severity,
            detector,
            "Sample",
            "Sample desc",
            IpAddr::V4(Ipv4Addr::from(src)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
            443,
            metadata,
        )
    }

    #[test]
    fn explains_all_four_known_detectors_in_turkish() {
        let cases = [
            (
                "port_scan",
                Severity::Medium,
                serde_json::json!({ "unique_ports": 25 }),
                "25 farklı kapıyı",
            ),
            (
                "syn_flood",
                Severity::High,
                serde_json::json!({ "syn_count": 150 }),
                "150 bağlantı isteği",
            ),
            (
                "data_exfiltration",
                Severity::High,
                serde_json::json!({ "bytes_out": 2_097_152 }),
                "2.00 MB",
            ),
            (
                "dns_tunneling",
                Severity::High,
                serde_json::json!({ "query": "abc123.exfil.customdomain.net" }),
                "abc123.exfil.customdomain.net",
            ),
        ];

        for (detector, severity, meta, needle) in cases {
            let alert = sample_alert(detector, severity, [192, 168, 1, 50], meta);
            let advice = explain_alert_lang(&alert, Lang::Tr);
            assert!(!advice.friendly_title.is_empty());
            assert!(advice.plain_explanation.contains(needle));
            assert!(!advice.recommended_action.is_empty());
            assert!(!advice.risk_category.is_empty());
        }
    }

    #[test]
    fn summarize_empty_alerts_returns_perfect_score() {
        let summary = summarize_alerts(&[]);
        assert_eq!(summary.health_score, 100);
        assert_eq!(summary.status, "guvenli");
        assert_eq!(summary.total_alerts, 0);
        assert!(summary.top_sources.is_empty());
    }

    #[test]
    fn summarize_mixed_alerts_computes_score_and_top_sources() {
        let stored = vec![
            StoredAlert {
                id: 1,
                alert: sample_alert(
                    "port_scan",
                    Severity::Medium,
                    [192, 168, 1, 50],
                    serde_json::json!({}),
                ),
            },
            StoredAlert {
                id: 2,
                alert: sample_alert(
                    "dns_tunneling",
                    Severity::High,
                    [192, 168, 1, 50],
                    serde_json::json!({}),
                ),
            },
            StoredAlert {
                id: 3,
                alert: sample_alert(
                    "data_exfiltration",
                    Severity::High,
                    [192, 168, 1, 88],
                    serde_json::json!({}),
                ),
            },
        ];

        let summary = summarize_alerts(&stored);
        // 100 - (10 + 20 + 20) = 50
        assert_eq!(summary.health_score, 50);
        assert_eq!(summary.status, "riskli");
        assert_eq!(summary.total_alerts, 3);
        assert_eq!(summary.by_severity.high, 2);
        assert_eq!(summary.by_severity.medium, 1);
        assert_eq!(summary.by_detector["port_scan"], 1);
        assert_eq!(summary.top_sources[0].ip, "192.168.1.50");
        assert_eq!(summary.top_sources[0].count, 2);
    }

    #[test]
    fn lang_from_opt_defaults_to_en_and_matches_tr_prefixes() {
        assert_eq!(Lang::default(), Lang::En);
        assert_eq!(Lang::from_opt(None), Lang::En);
        assert_eq!(Lang::from_opt(Some("en")), Lang::En);
        assert_eq!(Lang::from_opt(Some("en-US")), Lang::En);
        assert_eq!(Lang::from_opt(Some("en-AU")), Lang::En);
        assert_eq!(Lang::from_opt(Some("EN_CA")), Lang::En);
        assert_eq!(Lang::from_opt(Some("de")), Lang::En);
        assert_eq!(Lang::from_opt(Some("tr")), Lang::Tr);
        assert_eq!(Lang::from_opt(Some("tr-TR")), Lang::Tr);
        assert_eq!(Lang::from_opt(Some("TR_CY")), Lang::Tr);
    }

    #[test]
    fn demo_only_summary_headline_matches_capped_score() {
        let stored = vec![
            StoredAlert {
                id: 1,
                alert: sample_alert(
                    "port_scan",
                    Severity::Critical,
                    [192, 168, 1, 50],
                    serde_json::json!({ "source": "demo" }),
                ),
            },
            StoredAlert {
                id: 2,
                alert: sample_alert(
                    "data_exfiltration",
                    Severity::High,
                    [192, 168, 1, 88],
                    serde_json::json!({ "source": "demo" }),
                ),
            },
        ];

        let en = summarize_alerts_lang(&stored, Lang::En);
        assert_eq!(en.health_score, 80);
        assert!(en.headline.contains("sample/demo"));
        assert!(en.headline.contains("capped"));
        assert!(!en.headline.contains("critical"));

        let tr = summarize_alerts_lang(&stored, Lang::Tr);
        assert_eq!(tr.health_score, 80);
        assert!(tr.headline.contains("demo"));
        assert!(tr.headline.contains("sınırlandırılmıştır"));
    }

    #[test]
    fn live_connection_advice_is_os_neutral() {
        let alert = sample_alert(
            "live_connection",
            Severity::High,
            [192, 168, 1, 10],
            serde_json::json!({ "process_name": "nc.exe" }),
        );
        let en = explain_alert_lang(&alert, Lang::En);
        assert!(en.recommended_action.contains("Activity Monitor"));
        assert!(en.recommended_action.contains("System Monitor"));
        let tr = explain_alert_lang(&alert, Lang::Tr);
        assert!(tr.recommended_action.contains("Etkinlik Monitörü"));
        assert!(tr.recommended_action.contains("Sistem İzleyici"));
    }

    #[test]
    fn explains_custom_rule_in_turkish_and_english() {
        let alert = sample_alert(
            "custom_rule",
            Severity::High,
            [192, 168, 1, 22],
            serde_json::json!({
                "rule_name": "block_telnet",
                "matched_by": "dst_port:23",
                "rule_description": "Legacy plaintext remote admin"
            }),
        );
        let en = explain_alert_lang(&alert, Lang::En);
        assert!(en.friendly_title.contains("block_telnet"));
        assert!(en.plain_explanation.contains("block_telnet"));
        assert!(en.plain_explanation.contains("dst_port:23"));
        assert!(en
            .plain_explanation
            .contains("Legacy plaintext remote admin"));
        assert_eq!(en.risk_category, "Custom Rule");

        let tr = explain_alert_lang(&alert, Lang::Tr);
        assert!(tr.friendly_title.contains("block_telnet"));
        assert!(tr.plain_explanation.contains("block_telnet"));
        assert!(tr.plain_explanation.contains("dst_port:23"));
        assert!(tr
            .plain_explanation
            .contains("Legacy plaintext remote admin"));
        assert_eq!(tr.risk_category, "Özel Kural");
    }

    #[test]
    fn explains_new_device_in_english_and_turkish() {
        let alert = sample_alert(
            "new_device",
            Severity::Low,
            [192, 168, 1, 120],
            serde_json::json!({
                "device_name": "Guest-iPhone",
                "vendor": "Apple",
                "src_mac": "A4:5E:60:11:22:33",
                "hostname": "guest-iphone.local",
                "device_type": "phone"
            }),
        );

        let en = explain_alert_lang(&alert, Lang::En);
        assert_eq!(en.friendly_title, "New Device Joined Network");
        assert_eq!(en.risk_category, "Device Discovery");
        assert!(en.plain_explanation.contains("Guest-iPhone"));
        assert!(en.plain_explanation.contains("192.168.1.120"));
        assert!(en.plain_explanation.contains("Apple"));
        assert!(en.plain_explanation.contains("A4:5E:60:11:22:33"));
        assert!(en.plain_explanation.contains("guest-iphone.local"));
        assert!(en.plain_explanation.contains("phone"));
        assert_eq!(
            en.recommended_action,
            "Confirm whether this device belongs to you using 'Yes, normal', or investigate if unrecognized."
        );

        let tr = explain_alert_lang(&alert, Lang::Tr);
        assert_eq!(tr.friendly_title, "Ağa Yeni Cihaz Katıldı");
        assert_eq!(tr.risk_category, "Cihaz Keşfi");
        assert!(tr.plain_explanation.contains("Guest-iPhone"));
        assert!(tr.plain_explanation.contains("192.168.1.120"));
        assert!(tr.plain_explanation.contains("Apple"));
        assert!(tr.plain_explanation.contains("A4:5E:60:11:22:33"));
        assert!(tr.plain_explanation.contains("guest-iphone.local"));
        assert!(tr.plain_explanation.contains("phone"));
        assert_eq!(
            tr.recommended_action,
            "Bu cihaz size aitse 'Evet, normal' olarak işaretleyin; tanımıyorsanız inceleyin."
        );

        // Minimal metadata fallback still mentions IP cleanly.
        let minimal = sample_alert(
            "new_device",
            Severity::Medium,
            [192, 168, 1, 200],
            serde_json::json!({}),
        );
        let min_en = explain_alert_lang(&minimal, Lang::En);
        assert!(min_en.plain_explanation.contains("192.168.1.200"));
        assert!(!min_en.plain_explanation.contains("()"));
    }
}
