    const I18N = {
      tr: {
        page_title: "Wirewarden — Ağ Güvenlik Paneli",
        brand_title: "Wirewarden Ağ Güvenlik Paneli",
        brand_subtitle: "Sade anlatımlı ağ analizi ve tehdit tespiti — tek dosyada, yerel ve güvenli",
        auto_scan: "Otomatik tarama: Açık (60s)",
        auto_scan_title: "Arka planda her 60 saniyede bir yerel ağ otomatik taranır",
        lang_toggle_aria: "Dil seçimi",
        ai_title: "Analiz motoru",
        ai_builtin: "Yerleşik analiz",
        ai_builtin_web: "Yerleşik analiz + İnternet",
        ai_ollama: (m) => `Ollama (Yerel AI): ${m}`,
        ai_model: (m) => `AI: ${m}`,
        btn_scan: "Ağı Şimdi Tara",
        btn_scanning: "Taranıyor...",
        btn_scan_inline: "Şimdi Yeniden Tara",
        btn_refresh: "Yenile",
        btn_clear: "Temizle",
        btn_close: "Kapat",
        theme_to_light: "Açık temaya geç",
        theme_to_dark: "Koyu temaya geç",
        score_heading: "Ağ Güvenlik Skoru",
        score_heading_demo: "Test Skoru",
        status_safe_default: "Güvenli",
        sample_prefix: "Örnek",
        loading: "Yükleniyor...",
        dropzone_title: ".pcap / .pcapng Dosyasını Buraya Sürükleyin veya Seçin",
        dropzone_hint: "Wireshark, tcpdump veya Windows pktmon ile alınan kayıtlar anında analiz edilir (en fazla 100 MB).",
        devices_title: "Ağdaki Bağlı Cihazlar",
        devices_scan_hint: "Elle tarama, yakındaki cihazları bulmak için yerel ağınıza kısa bir sinyal (/24 ARP uyandırma) gönderir. İş yeri ağlarında izinsiz tarama sayılabilir; uykudaki telefonlar, misafir ağı veya istemci yalıtımlı cihazlar görünmeyebilir.",
        devices_scanning: "Taranıyor...",
        devices_scanning_body: "Ağdaki cihazlar taranıyor...",
        devices_first_scan: "İlk tarama hazırlanıyor...",
        devices_last_scan: (t) => `Son tarama: ${t}`,
        devices_meta: (on, total, scan) => `${on} çevrimiçi / ${total} toplam cihaz · ${scan}`,
        devices_meta_filtered: (shown, on, total, scan) => `${shown} gösteriliyor · ${on} çevrimiçi / ${total} toplam cihaz · ${scan}`,
        devices_empty: "Henüz cihaz bulunamadı. <strong>Ağı Şimdi Tara</strong> butonuna basabilirsiniz.",
        devices_filter_empty: "Filtreyle eşleşen cihaz bulunamadı.",
        device_filter_aria: "Bağlı cihazları filtrele",
        device_filter_all: "Tümü",
        device_filter_online: "Çevrimiçi",
        device_filter_unknown: "Bilinmeyen",
        device_search_placeholder: "Ad, IP, MAC veya üretici ara...",
        device_search_aria: "Bağlı cihazlarda ara",
        device_unknown_badge: "Bilinmeyen",
        device_types: {
          router: "Modem / Router",
          this_pc: "Bu Bilgisayar",
          phone: "Telefon / Tablet",
          pc: "Bilgisayar",
          iot: "IoT / Akıllı Ev",
          nas: "NAS / Depolama",
          console: "Oyun Konsolu",
          printer: "Yazıcı",
          vm: "Sanal Makine",
          tv: "Akıllı TV",
          network: "Ağ Cihazı"
        },
        live_apps_summary: "İnternete Bağlanan Uygulamalar (Canlı · PCAP'sız)",
        live_apps_summary_counts: (a, c) => `İnternete Bağlanan Uygulamalar (Canlı · PCAP'sız) · ${a} uygulama · ${c} bağlantı`,
        live_apps_scanning: "Canlı bağlantılar taranıyor...",
        live_apps_empty: "Henüz aktif dış TCP bağlantısı yok. Ağı Şimdi Tara butonuna basabilirsiniz.",
        live_apps_conn: (n) => `${n} bağlantı`,
        device_online: "Çevrimiçi",
        device_offline: "Çevrimdışı",
        device_mac: "MAC",
        device_vendor: "Üretici",
        device_first_seen: "İlk görülme",
        device_last_seen: "Son görülme",
        btn_history: "Geçmiş",
        history_title: (name) => `Cihaz Geçmişi: ${name}`,
        history_loading: "Cihaz geçmişi yükleniyor...",
        history_empty: "Bu cihaz için henüz kayıtlı etkinlik yok.",
        history_err: "Cihaz geçmişi alınamadı",
        history_mac: "MAC",
        history_events: {
          first_seen: "İlk kez görüldü",
          online: "Çevrimiçi oldu",
          offline: "Çevrimdışı oldu"
        },
        btn_desktop_notify: "Masaüstü Bildirimi",
        btn_desktop_notify_on: "Masaüstü Bildirimi: Açık",
        btn_desktop_notify_title: "Yüksek, kritik ve yeni cihaz uyarılarında tarayıcı bildirimi al",
        notify_unsupported: "Bu tarayıcı masaüstü bildirimlerini desteklemiyor.",
        notify_denied: "Masaüstü bildirim izni engellenmiş. Tarayıcı site ayarlarından izin verebilirsiniz.",
        notify_enabled: "Masaüstü bildirimleri açıldı.",
        notify_disabled: "Masaüstü bildirimleri kapatıldı.",
        notify_alert_title: (sev) => `Wirewarden (${sev})`,
        notify_alert_fallback: "Yeni güvenlik uyarısı tespit edildi.",
        rename_change: "Adı değiştir",
        rename_add: "Ad ver",
        rename_who: "Bu cihaz kimin?",
        rename_prompt: (ip) => `Bu cihaz kimin? (${ip})`,
        btn_forget: "Unut",
        forget_title: "Cihazı Unut",
        forget_confirm: (name, ip) => `'${name}' (${ip}) cihazı kayıtlı listeden silinsin mi?`,
        toast_forgotten: (ip) => `'${ip}' cihazı listeden silindi.`,
        err_forget: "Cihaz silinemedi",
        stats_label: "İstatistikler",
        stats_summary: (t, h, m, l) => `İstatistikler · Toplam: ${t} · Yüksek/Kritik: ${h} · Orta: ${m} · Düşük: ${l}`,
        kpi_total: "Toplam Alarm",
        kpi_high: "Kritik / Yüksek Risk",
        kpi_med: "Orta Seviye",
        kpi_low: "Düşük Seviye",
        chart_detector: "Tehdit Türleri Dağılımı",
        chart_source: "En Çok Uyarı Üreten Kaynak Cihazlar",
        no_data: "Henüz veri yok.",
        no_alerts_mini: "Henüz kayıtlı alarm yok.",
        pill_all: "Tümü",
        pill_critical: "Kritik",
        pill_high: "Yüksek+",
        pill_medium: "Orta+",
        pill_low: "Düşük+",
        detector_aria: "Tehdit türü filtresi",
        detector_all: "Tüm Tehdit Türleri",
        detector_labels: {
          port_scan: "Port Taraması",
          syn_flood: "SYN Flood (DoS)",
          data_exfiltration: "Yüksek Veri Çıkışı",
          dns_tunneling: "DNS Tünelleme",
          live_connection: "Riskli Canlı Bağlantı",
          new_device: "Yeni Cihaz"
        },
        detector_options: {
          port_scan: "Port Taraması",
          syn_flood: "SYN Flood",
          data_exfiltration: "Veri Çıkışı / Sızdırma",
          dns_tunneling: "DNS Tünelleme",
          live_connection: "Canlı Bağlantı",
          new_device: "Yeni Cihaz"
        },
        severity_labels: {
          critical: "Kritik",
          high: "Yüksek",
          medium: "Orta",
          low: "Düşük"
        },
        toggle_trusted_title: "Daha önce 'Evet, normal' işaretlenen uyarıları göster/gizle",
        toggle_trusted_show: (s) => `Susturulanları göster${s}`,
        toggle_trusted_hide: (s) => `Susturulanları gizle${s}`,
        search_placeholder: "IP adresi veya kelime ara...",
        suppressed_title: (n) => `${n} uyarı susturulmuş`,
        suppressed_desc: 'Bu uyarılar daha önce <strong>"Evet, normal"</strong> olarak işaretlendiği için gizlendi.',
        btn_show_suppressed: "Susturulanları Göster",
        btn_reset_trusted: "Susturma Kurallarını Sıfırla",
        empty_title: "Gösterilecek alarm bulunamadı",
        empty_desc: "Ağınız temiz görünüyor veya filtreleriniz sonuçlarla eşleşmedi. Yukarıya bir <code>.pcap</code> / <code>.pcapng</code> dosyası bırakabilir veya yerel bağlantı izlemeyi kullanabilirsiniz.",
        badge_demo: "Örnek veri",
        badge_trusted: "Normal işaretlendi",
        verdict_label: "Karar:",
        default_question: "Siz mi yaptınız?",
        btn_yes_normal: "Evet, normal",
        btn_unsure: "Bilmiyorum",
        btn_no_investigate: "Hayır, incele",
        btn_investigating: "Araştırılıyor...",
        details_summary: "Detaylar",
        route_src: "Kaynak",
        route_dst: "Hedef",
        route_domain: "Alan Adı",
        route_ports: (u) => `(${u} farklı port tarandı)`,
        route_ports_multi: "çoklu",
        route_subdomains: (n) => ` · ${n} alt alan adı`,
        ip_drawer_title: (ip) => `Cihaz / IP İnceleme: ${ip}`,
        ip_searching: (ip) => `<strong>${ip}</strong> araştırılıyor...`,
        ip_profile_heading: "IP Profili",
        ip_src_heading: "Kaynak Cihaz",
        ip_dst_heading: "Hedef Cihaz",
        ip_type: "Tür",
        ip_known_service: "Bilinen Hizmet",
        ip_hostname: "Ters DNS (Hostname)",
        ip_mac: "MAC Adresi",
        ip_vendor: "Üretici (OUI)",
        ip_org: "Kuruluş / ISS",
        ip_location: "Konum",
        ip_how_to_find: "Bu cihazı nasıl bulurum?",
        ip_bar_title: (ip) => `IP: ${ip} — cihaz detayını gör`,
        inv_loading: "Cihaz bilgileri ve risk analizi hazırlanıyor...",
        inv_engine: "Motor",
        inv_evidence: "Karar Kanıtları (Neden Bu Sonuç?)",
        inv_causes: "Olası Nedenler",
        inv_steps: "Önerilen Adımlar",
        inv_sources: "Kaynaklar:",
        err_prefix: "Hata: ",
        err_summary: "Özet alınamadı",
        err_alerts: "Alarmlar alınamadı",
        err_devices: "Cihazlar alınamadı",
        err_scan: "Tarama başarısız",
        err_pcap: "Dosya analiz edilemedi",
        err_pcap_size: "Dosya çok büyük (en fazla 100 MB desteklenir).",
        err_clear: "Silme başarısız",
        err_save: "Kaydedilemedi",
        err_reset: "Sıfırlanamadı",
        err_ip: "IP sorgulanamadı",
        err_inv: "Araştırma başarısız",
        toast_scan_done: (n) => `Ağ taraması tamamlandı: ${n} çevrimiçi cihaz bulundu.`,
        toast_pcap_busy: (name) => `'${name}' analiz ediliyor...`,
        toast_pcap_done: (name, p, s, f, a) => `'${name}' analiz edildi: ${p} paket işlendi (${s} atlandı), ${f} akış, ${a} uyarı.`,
        toast_cleared: (n) => `${n} alarm temizlendi.`,
        toast_normal: "Normal olarak işaretlendi; bu cihaz ve hedef için benzer uyarılar susturulacak.",
        toast_renamed: (ip, name) => `'${ip}' cihazı '${name}' olarak kaydedildi.`,
        toast_reset_rules: (n) => `${n} susturma kuralı sıfırlandı.`,
        confirm_clear: "Kayıtlı tüm alarmlar silinsin mi?",
        confirm_clear_title: "Alarmları Temizle",
        btn_cancel: "İptal",
        btn_confirm_delete: "Tümünü Sil",
        btn_save: "Kaydet",
        rename_modal_title: "Cihazı Adlandır",
        rename_placeholder: "Örn: Salon TV, Ayşe'nin Telefonu",
        err_device_name_len: "Cihaz adı 1-80 karakter olmalıdır.",
        err_device_name_chars: "Cihaz adı kontrol veya yönlendirme karakterleri içeremez.",
        auth_modal_title: "Erişim Token'ı Gerekli",
        auth_modal_message: "Wirewarden yerel dışındaki bir adrese bağlı. Başlangıç loglarında yazan erişim token'ını girin:",
        auth_modal_placeholder: "Erişim token'ı",
        auth_modal_submit: "Giriş Yap",
        auth_err_empty: "Token boş olamaz.",
        auth_err_invalid: "Geçersiz erişim token'ı.",
        locale: "tr-TR"
      },
      en: {
        page_title: "Wirewarden — Network Security Dashboard",
        brand_title: "Wirewarden Network Security Dashboard",
        brand_subtitle: "Plain-language network analysis & threat detection — local, private, single-binary",
        auto_scan: "Auto-scan: On (60s)",
        auto_scan_title: "Local network is automatically scanned every 60 seconds",
        lang_toggle_aria: "Language selection",
        ai_title: "Analysis engine",
        ai_builtin: "Built-in analysis",
        ai_builtin_web: "Built-in analysis + Web",
        ai_ollama: (m) => `Ollama (Local AI): ${m}`,
        ai_model: (m) => `AI: ${m}`,
        btn_scan: "Scan Network Now",
        btn_scanning: "Scanning...",
        btn_scan_inline: "Rescan Now",
        btn_refresh: "Refresh",
        btn_clear: "Clear",
        btn_close: "Close",
        theme_to_light: "Switch to light theme",
        theme_to_dark: "Switch to dark theme",
        score_heading: "Network Security Score",
        score_heading_demo: "Test Score",
        status_safe_default: "Secure",
        sample_prefix: "Sample",
        loading: "Loading...",
        dropzone_title: "Drop a .pcap / .pcapng File Here or Click to Browse",
        dropzone_hint: "Captures from Wireshark, tcpdump, or Windows pktmon are analyzed instantly (max 100 MB).",
        devices_title: "Connected Devices",
        devices_scan_hint: "Manual scan sends a brief local-network signal (/24 ARP nudge) to wake nearby devices. On work networks this may be flagged as scanning; sleeping phones, guest Wi-Fi, or AP-isolated devices may not appear.",
        devices_scanning: "Scanning...",
        devices_scanning_body: "Scanning devices on your network...",
        devices_first_scan: "Preparing initial scan...",
        devices_last_scan: (t) => `Last scan: ${t}`,
        devices_meta: (on, total, scan) => `${on} online / ${total} total devices · ${scan}`,
        devices_meta_filtered: (shown, on, total, scan) => `${shown} shown · ${on} online / ${total} total devices · ${scan}`,
        devices_empty: "No devices discovered yet. Click <strong>Scan Network Now</strong> to start.",
        devices_filter_empty: "No devices match the current filter.",
        device_filter_aria: "Filter connected devices",
        device_filter_all: "All",
        device_filter_online: "Online",
        device_filter_unknown: "Unknown",
        device_search_placeholder: "Search name, IP, MAC, or vendor...",
        device_search_aria: "Search connected devices",
        device_unknown_badge: "Unknown",
        device_types: {
          router: "Router / Modem",
          this_pc: "This PC",
          phone: "Phone / Tablet",
          pc: "Computer",
          iot: "IoT / Smart Home",
          nas: "NAS / Storage",
          console: "Game Console",
          printer: "Printer",
          vm: "Virtual Machine",
          tv: "Smart TV",
          network: "Network Device"
        },
        live_apps_summary: "Apps Connected to Internet (Live · No PCAP)",
        live_apps_summary_counts: (a, c) => `Apps Connected to Internet (Live · No PCAP) · ${a} apps · ${c} connections`,
        live_apps_scanning: "Scanning live connections...",
        live_apps_empty: "No active external TCP connections yet. Click Scan Network Now.",
        live_apps_conn: (n) => `${n} conn`,
        device_online: "Online",
        device_offline: "Offline",
        device_mac: "MAC",
        device_vendor: "Vendor",
        device_first_seen: "First seen",
        device_last_seen: "Last seen",
        btn_history: "History",
        history_title: (name) => `Device History: ${name}`,
        history_loading: "Loading device history...",
        history_empty: "No presence events recorded for this device yet.",
        history_err: "Failed to load device history",
        history_mac: "MAC",
        history_events: {
          first_seen: "First seen",
          online: "Came online",
          offline: "Went offline"
        },
        btn_desktop_notify: "Desktop Alerts",
        btn_desktop_notify_on: "Desktop Alerts: On",
        btn_desktop_notify_title: "Receive browser notifications for high, critical, and new device alerts",
        notify_unsupported: "This browser does not support desktop notifications.",
        notify_denied: "Desktop notification permission is blocked. You can enable it in your browser site settings.",
        notify_enabled: "Desktop notifications enabled.",
        notify_disabled: "Desktop notifications disabled.",
        notify_alert_title: (sev) => `Wirewarden (${sev})`,
        notify_alert_fallback: "New security alert detected.",
        rename_change: "Rename",
        rename_add: "Name device",
        rename_who: "Who owns this device?",
        rename_prompt: (ip) => `Who owns this device? (${ip})`,
        btn_forget: "Forget",
        forget_title: "Forget Device",
        forget_confirm: (name, ip) => `Remove '${name}' (${ip}) from saved devices?`,
        toast_forgotten: (ip) => `Removed '${ip}' from saved devices.`,
        err_forget: "Failed to forget device",
        stats_label: "Statistics",
        stats_summary: (t, h, m, l) => `Statistics · Total: ${t} · High/Critical: ${h} · Medium: ${m} · Low: ${l}`,
        kpi_total: "Total Alerts",
        kpi_high: "Critical / High Risk",
        kpi_med: "Medium Severity",
        kpi_low: "Low Severity",
        chart_detector: "Threat Breakdown",
        chart_source: "Top Alerting Source Devices",
        no_data: "No data yet.",
        no_alerts_mini: "No alerts recorded yet.",
        pill_all: "All",
        pill_critical: "Critical",
        pill_high: "High+",
        pill_medium: "Medium+",
        pill_low: "Low+",
        detector_aria: "Filter by threat type",
        detector_all: "All Threat Types",
        detector_labels: {
          port_scan: "Port Scan",
          syn_flood: "SYN Flood (DoS)",
          data_exfiltration: "Data Exfiltration",
          dns_tunneling: "DNS Tunneling",
          live_connection: "Risky Live Connection",
          new_device: "New Device"
        },
        detector_options: {
          port_scan: "Port Scan",
          syn_flood: "SYN Flood",
          data_exfiltration: "Data Exfiltration",
          dns_tunneling: "DNS Tunneling",
          live_connection: "Live Connection",
          new_device: "New Device"
        },
        severity_labels: {
          critical: "Critical",
          high: "High",
          medium: "Medium",
          low: "Low"
        },
        toggle_trusted_title: "Show or hide alerts previously marked 'Yes, normal'",
        toggle_trusted_show: (s) => `Show suppressed${s}`,
        toggle_trusted_hide: (s) => `Hide suppressed${s}`,
        search_placeholder: "Search IP address or keyword...",
        suppressed_title: (n) => `${n} alert${n === 1 ? "" : "s"} suppressed`,
        suppressed_desc: 'These alerts were hidden because they were previously marked <strong>"Yes, normal"</strong>.',
        btn_show_suppressed: "Show Suppressed",
        btn_reset_trusted: "Reset Suppression Rules",
        empty_title: "No alerts to display",
        empty_desc: "Your network looks clean or no alerts match your filters. Drop a <code>.pcap</code> / <code>.pcapng</code> file above or let Wirewarden monitor your local connections.",
        badge_demo: "Sample data",
        badge_trusted: "Marked normal",
        verdict_label: "Verdict:",
        default_question: "Was this you?",
        btn_yes_normal: "Yes, normal",
        btn_unsure: "Not sure",
        btn_no_investigate: "No, investigate",
        btn_investigating: "Investigating...",
        details_summary: "Details",
        route_src: "Source",
        route_dst: "Destination",
        route_domain: "Domain",
        route_ports: (u) => `(${u} distinct ports scanned)`,
        route_ports_multi: "multiple",
        route_subdomains: (n) => ` · ${n} subdomains`,
        ip_drawer_title: (ip) => `Device / IP Inspector: ${ip}`,
        ip_searching: (ip) => `Looking up <strong>${ip}</strong>...`,
        ip_profile_heading: "IP Profile",
        ip_src_heading: "Source Device",
        ip_dst_heading: "Destination Device",
        ip_type: "Type",
        ip_known_service: "Known Service",
        ip_hostname: "Reverse DNS (Hostname)",
        ip_mac: "MAC Address",
        ip_vendor: "Vendor (OUI)",
        ip_org: "Organization / ISP",
        ip_location: "Location",
        ip_how_to_find: "How do I find this device?",
        ip_bar_title: (ip) => `IP: ${ip} — inspect device details`,
        inv_loading: "Gathering device intelligence and risk assessment...",
        inv_engine: "Engine",
        inv_evidence: "Evidence (Why This Verdict?)",
        inv_causes: "Possible Causes",
        inv_steps: "Recommended Steps",
        inv_sources: "Sources:",
        err_prefix: "Error: ",
        err_summary: "Failed to load summary",
        err_alerts: "Failed to load alerts",
        err_devices: "Failed to load devices",
        err_scan: "Scan failed",
        err_pcap: "Failed to analyze file",
        err_pcap_size: "File is too large (maximum supported size is 100 MB).",
        err_clear: "Failed to clear alerts",
        err_save: "Failed to save",
        err_reset: "Failed to reset rules",
        err_ip: "IP lookup failed",
        err_inv: "Investigation failed",
        toast_scan_done: (n) => `Network scan complete: ${n} online device${n === 1 ? "" : "s"} found.`,
        toast_pcap_busy: (name) => `Analyzing '${name}'...`,
        toast_pcap_done: (name, p, s, f, a) => `'${name}' analyzed: ${p} packets processed (${s} skipped), ${f} flows, ${a} alert${a === 1 ? "" : "s"}.`,
        toast_cleared: (n) => `Cleared ${n} alert${n === 1 ? "" : "s"}.`,
        toast_normal: "Marked as normal; similar alerts for this device and target will be suppressed.",
        toast_renamed: (ip, name) => `Saved '${ip}' as '${name}'.`,
        toast_reset_rules: (n) => `Reset ${n} suppression rule${n === 1 ? "" : "s"}.`,
        confirm_clear: "Delete all saved alerts?",
        confirm_clear_title: "Clear Alerts",
        btn_cancel: "Cancel",
        btn_confirm_delete: "Delete All",
        btn_save: "Save",
        rename_modal_title: "Name Device",
        rename_placeholder: "e.g. Living Room TV, Alice's Phone",
        err_device_name_len: "Device name must be 1-80 characters.",
        err_device_name_chars: "Device name cannot contain control or bidirectional formatting characters.",
        auth_modal_title: "Access Token Required",
        auth_modal_message: "Wirewarden is bound to a non-loopback address. Enter the access token printed in the startup logs:",
        auth_modal_placeholder: "Access token",
        auth_modal_submit: "Sign In",
        auth_err_empty: "Token cannot be empty.",
        auth_err_invalid: "Invalid access token.",
        locale: "en-US"
      }
    };

    const STATUS_COLORS = {
      guvenli: "var(--safe)",
      dikkat: "var(--warn)",
      riskli: "var(--risk)",
      kritik: "var(--crit)"
    };

    const initialLang = (() => {
      try {
        return localStorage.getItem("ww_lang") === "tr" ? "tr" : "en";
      } catch {
        return "en";
      }
    })();

    const initialDesktopNotify = (() => {
      try {
        return localStorage.getItem("ww_desktop_notify") === "on";
      } catch {
        return false;
      }
    })();

    const state = {
      lang: initialLang,
      desktopNotify: initialDesktopNotify,
      seenAlertIds: new Set(),
      maxSeenAlertId: 0,
      alertsSeeded: false,
      minSeverity: "",
      detector: "",
      q: "",
      deviceFilter: "all",
      deviceSearch: "",
      lastDevicesData: null,
      includeTrusted: false,
      suppressedCount: 0,
      searchTimer: null,
      aiStatus: null,
      activeIp: null,
      scanning: false,
      uploading: false,
      hasSummary: false,
      hasDevices: false,
      hasLiveApps: false,
      investigations: {},
      investigatingIds: {}
    };

    const modalState = {
      resolver: null,
      mode: null,
      previousFocus: null,
      validate: null,
      historyToken: 0
    };

    const $ = (id) => document.getElementById(id);
    const dict = () => I18N[state.lang] || I18N.en;
    const t = (key, ...args) => {
      const val = dict()[key];
      return typeof val === "function" ? val(...args) : val;
    };

    function withLang(url) {
      const sep = url.includes("?") ? "&" : "?";
      return `${url}${sep}lang=${encodeURIComponent(state.lang)}`;
    }

    function esc(str) {
      return String(str ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }

    function safeHttpUrl(u) {
      try {
        const parsed = new URL(String(u));
        return (parsed.protocol === "http:" || parsed.protocol === "https:") ? parsed.href : null;
      } catch {
        return null;
      }
    }

    function isValidIpv4(s) {
      const parts = s.split(".");
      if (parts.length !== 4) return false;
      return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
    }

    function isValidIpv6(s) {
      if (!s.includes(":") || s.length > 45) return false;
      if (!/^[0-9a-fA-F:.]+$/.test(s)) return false;
      const doubleColons = s.split("::").length - 1;
      if (doubleColons > 1) return false;
      if (doubleColons === 0) {
        const parts = s.split(":");
        return parts.length === 8 && parts.every((p) => /^[0-9a-fA-F]{1,4}$/.test(p));
      }
      return s.length >= 2;
    }

    function extractIpFromHost(raw) {
      const s = String(raw || "").trim();
      if (!s) return null;
      if (s.startsWith("[")) {
        const end = s.indexOf("]");
        if (end > 1) {
          const inner = s.slice(1, end);
          return isValidIpv6(inner) ? inner : null;
        }
        return null;
      }
      if (isValidIpv4(s)) return s;
      const lastColon = s.lastIndexOf(":");
      if (lastColon > 0 && s.indexOf(":") === lastColon) {
        const host = s.slice(0, lastColon);
        const port = s.slice(lastColon + 1);
        if (/^\d{1,5}$/.test(port) && isValidIpv4(host)) return host;
      }
      if (isValidIpv6(s)) return s;
      return null;
    }

    function hasForbiddenDeviceNameChar(str) {
      for (const ch of String(str)) {
        const cp = ch.codePointAt(0);
        if (
          cp <= 0x1F || cp === 0x7F || (cp >= 0x80 && cp <= 0x9F) ||
          (cp >= 0x202A && cp <= 0x202E) ||
          (cp >= 0x2066 && cp <= 0x2069) ||
          cp === 0x200E || cp === 0x200F || cp === 0x061C
        ) {
          return true;
        }
      }
      return false;
    }

    function updateModalCounter() {
      const input = $("modalInput");
      const counter = $("modalCounter");
      if (!input || !counter) return;
      const len = Array.from(input.value.trim()).length;
      counter.textContent = `${len} / 80`;
      counter.classList.toggle("text-err", len > 80);
    }

    function closeModal(result) {
      const backdrop = $("modalBackdrop");
      if (!backdrop || !modalState.resolver) return;
      const resolve = modalState.resolver;
      const prev = modalState.previousFocus;
      modalState.resolver = null;
      modalState.mode = null;
      modalState.validate = null;
      modalState.previousFocus = null;
      modalState.historyToken += 1;
      backdrop.classList.remove("show");
      backdrop.setAttribute("aria-hidden", "true");
      const dialog = $("modalDialog");
      if (dialog) {
        dialog.classList.remove("modal-wide");
        dialog.setAttribute("aria-describedby", "modalMessage");
      }
      const bodyEl = $("modalBody");
      if (bodyEl) {
        bodyEl.textContent = "";
        bodyEl.hidden = true;
      }
      const cancelBtn = $("modalCancel");
      if (cancelBtn) cancelBtn.hidden = false;
      const msgEl = $("modalMessage");
      if (msgEl) msgEl.hidden = false;
      if (prev && typeof prev.focus === "function" && document.contains(prev)) {
        prev.focus();
      }
      resolve(result);
    }

    function setModalError(msg) {
      const errEl = $("modalError");
      const input = $("modalInput");
      if (msg) {
        errEl.textContent = msg;
        errEl.hidden = false;
        input.setAttribute("aria-invalid", "true");
      } else {
        errEl.textContent = "";
        errEl.hidden = true;
        input.removeAttribute("aria-invalid");
      }
    }

    function submitModal() {
      if (!modalState.resolver) return;
      if (modalState.mode === "confirm" || modalState.mode === "info") {
        closeModal(true);
        return;
      }
      const val = $("modalInput").value.trim();
      if (modalState.validate) {
        const err = modalState.validate(val);
        if (err) {
          setModalError(err);
          $("modalInput").focus();
          return;
        }
      }
      closeModal(val);
    }

    function openConfirmModal({ title, message, confirmText, cancelText, danger = false }) {
      if (modalState.resolver) closeModal(false);
      return new Promise((resolve) => {
        modalState.resolver = resolve;
        modalState.mode = "confirm";
        modalState.validate = null;
        modalState.previousFocus = document.activeElement;
        $("modalTitle").textContent = title || "";
        $("modalMessage").textContent = message || "";
        $("modalMessage").hidden = false;
        const bodyEl = $("modalBody");
        if (bodyEl) {
          bodyEl.textContent = "";
          bodyEl.hidden = true;
        }
        const confirmDialog = $("modalDialog");
        confirmDialog.classList.remove("modal-wide");
        confirmDialog.setAttribute("aria-describedby", "modalMessage");
        $("modalInputWrap").hidden = true;
        setModalError("");
        const cancelBtn = $("modalCancel");
        cancelBtn.hidden = false;
        cancelBtn.textContent = cancelText || t("btn_cancel");
        const confirmBtn = $("modalConfirm");
        confirmBtn.textContent = confirmText || t("btn_save");
        confirmBtn.className = danger ? "btn-sm btn-danger" : "btn-sm btn-primary";
        const backdrop = $("modalBackdrop");
        backdrop.classList.add("show");
        backdrop.setAttribute("aria-hidden", "false");
        cancelBtn.focus();
      });
    }

    function openInfoModal({ title, message = "", confirmText, wide = false }) {
      if (modalState.resolver) closeModal(false);
      return new Promise((resolve) => {
        modalState.resolver = resolve;
        modalState.mode = "info";
        modalState.validate = null;
        modalState.previousFocus = document.activeElement;
        $("modalTitle").textContent = title || "";
        const msgEl = $("modalMessage");
        msgEl.textContent = message;
        msgEl.hidden = !message;
        const bodyEl = $("modalBody");
        if (bodyEl) {
          bodyEl.textContent = "";
          bodyEl.hidden = false;
        }
        const dialog = $("modalDialog");
        if (dialog) {
          dialog.classList.toggle("modal-wide", Boolean(wide));
          if (message) {
            dialog.setAttribute("aria-describedby", "modalMessage");
          } else {
            dialog.removeAttribute("aria-describedby");
          }
        }
        $("modalInputWrap").hidden = true;
        setModalError("");
        const cancelBtn = $("modalCancel");
        if (cancelBtn) cancelBtn.hidden = true;
        const confirmBtn = $("modalConfirm");
        confirmBtn.textContent = confirmText || t("btn_close");
        confirmBtn.className = "btn-sm btn-primary";
        const backdrop = $("modalBackdrop");
        backdrop.classList.add("show");
        backdrop.setAttribute("aria-hidden", "false");
        confirmBtn.focus();
      });
    }

    function openPromptModal({ title, message, defaultValue = "", placeholder = "", confirmText, cancelText, validate }) {
      if (modalState.resolver) closeModal(null);
      return new Promise((resolve) => {
        modalState.resolver = resolve;
        modalState.mode = "prompt";
        modalState.validate = validate || null;
        modalState.previousFocus = document.activeElement;
        $("modalTitle").textContent = title || "";
        $("modalMessage").textContent = message || "";
        $("modalMessage").hidden = false;
        const bodyEl = $("modalBody");
        if (bodyEl) {
          bodyEl.textContent = "";
          bodyEl.hidden = true;
        }
        const promptDialog = $("modalDialog");
        promptDialog.classList.remove("modal-wide");
        promptDialog.setAttribute("aria-describedby", "modalMessage");
        $("modalInputWrap").hidden = false;
        const input = $("modalInput");
        input.value = defaultValue;
        input.placeholder = placeholder;
        setModalError("");
        updateModalCounter();
        const cancelBtn = $("modalCancel");
        cancelBtn.hidden = false;
        cancelBtn.textContent = cancelText || t("btn_cancel");
        const confirmBtn = $("modalConfirm");
        confirmBtn.textContent = confirmText || t("btn_save");
        confirmBtn.className = "btn-sm btn-primary";
        const backdrop = $("modalBackdrop");
        backdrop.classList.add("show");
        backdrop.setAttribute("aria-hidden", "false");
        input.focus();
        input.select();
      });
    }

    function getModalFocusables() {
      const dialog = $("modalDialog");
      if (!dialog) return [];
      return Array.from(
        dialog.querySelectorAll("button:not(:disabled), input:not(:disabled), [tabindex='0']:not([hidden])")
      ).filter((el) => el.offsetParent !== null);
    }

    let authPromptOpen = false;
    async function promptForAuthToken() {
      if (authPromptOpen) return false;
      authPromptOpen = true;
      try {
        const token = await openPromptModal({
          title: t("auth_modal_title"),
          message: t("auth_modal_message"),
          placeholder: t("auth_modal_placeholder"),
          confirmText: t("auth_modal_submit"),
          validate: (val) => (val.trim() ? "" : t("auth_err_empty"))
        });
        if (!token) return false;
        const res = await fetch("/api/auth", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: token.trim() })
        });
        if (!res.ok) {
          showBanner(t("auth_err_invalid"), "err");
          return false;
        }
        await refreshAll();
        return true;
      } finally {
        authPromptOpen = false;
      }
    }

    async function safeJson(res) {
      if (res.status === 401 && !authPromptOpen) {
        setTimeout(() => { promptForAuthToken(); }, 0);
      }
      const text = await res.text();
      if (!text) return {};
      try {
        return JSON.parse(text);
      } catch {
        const trimmed = text.trim();
        const msg = (trimmed && !trimmed.startsWith("<"))
          ? trimmed.slice(0, 200)
          : (res.statusText || `HTTP ${res.status}`);
        return { error: msg };
      }
    }

    function formatDate(iso) {
      if (!iso) return "";
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return String(iso);
      try {
        return d.toLocaleString(t("locale"));
      } catch {
        return String(iso);
      }
    }

    function formatTime(iso) {
      if (!iso) return "";
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return String(iso);
      try {
        return d.toLocaleTimeString(t("locale"));
      } catch {
        return String(iso);
      }
    }

    function showBanner(text, kind = "ok") {
      const el = $("banner");
      el.setAttribute("role", kind === "err" ? "alert" : "status");
      el.className = "banner show " + kind;
      $("bannerText").textContent = text;
    }

    function hideBanner() {
      $("banner").className = "banner";
    }

    function currentTheme() {
      return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
    }

    function updateThemeButton() {
      const btn = $("btnTheme");
      if (!btn) return;
      const lbl = currentTheme() === "dark" ? t("theme_to_light") : t("theme_to_dark");
      btn.setAttribute("aria-label", lbl);
      btn.setAttribute("title", lbl);
    }

    function toggleTheme() {
      const next = currentTheme() === "light" ? "dark" : "light";
      const root = document.documentElement;
      root.classList.add("theme-anim");
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("ww_theme", next); } catch {}
      updateThemeButton();
      window.setTimeout(() => root.classList.remove("theme-anim"), 260);
    }

    function renderAiBadge() {
      const badge = $("aiBadge");
      if (!badge) return;
      badge.setAttribute("title", t("ai_title"));
      const st = state.aiStatus;
      if (!st) {
        badge.className = "ai-badge";
        badge.textContent = t("ai_builtin");
        return;
      }
      if (st.mode === "ai") {
        badge.className = "ai-badge active";
        badge.textContent = t("ai_model", st.model);
      } else if (st.mode === "ollama") {
        badge.className = "ai-badge active";
        badge.textContent = t("ai_ollama", st.model);
      } else {
        badge.className = "ai-badge";
        badge.textContent = st.internet_lookup ? t("ai_builtin_web") : t("ai_builtin");
      }
    }

    function isDesktopNotifySupported() {
      return typeof window !== "undefined" && "Notification" in window;
    }

    function isDesktopNotifyActive() {
      return Boolean(state.desktopNotify && isDesktopNotifySupported() && Notification.permission === "granted");
    }

    function persistDesktopNotify(enabled) {
      state.desktopNotify = Boolean(enabled);
      try { localStorage.setItem("ww_desktop_notify", state.desktopNotify ? "on" : "off"); } catch {}
    }

    function updateDesktopNotifyButton() {
      const btn = $("btnDesktopNotify");
      if (!btn) return;
      const active = isDesktopNotifyActive();
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", String(active));
      btn.setAttribute("title", t("btn_desktop_notify_title"));
      btn.textContent = active ? t("btn_desktop_notify_on") : t("btn_desktop_notify");
    }

    async function toggleDesktopNotify() {
      if (!isDesktopNotifySupported()) {
        persistDesktopNotify(false);
        updateDesktopNotifyButton();
        showBanner(t("notify_unsupported"), "err");
        return;
      }
      if (state.desktopNotify && Notification.permission === "granted") {
        persistDesktopNotify(false);
        updateDesktopNotifyButton();
        showBanner(t("notify_disabled"), "ok");
        return;
      }
      if (Notification.permission === "denied") {
        persistDesktopNotify(false);
        updateDesktopNotifyButton();
        showBanner(t("notify_denied"), "err");
        return;
      }
      if (Notification.permission === "granted") {
        persistDesktopNotify(true);
        updateDesktopNotifyButton();
        showBanner(t("notify_enabled"), "ok");
        return;
      }
      try {
        const permission = await Notification.requestPermission();
        if (permission === "granted") {
          persistDesktopNotify(true);
          updateDesktopNotifyButton();
          showBanner(t("notify_enabled"), "ok");
        } else {
          persistDesktopNotify(false);
          updateDesktopNotifyButton();
          showBanner(t("notify_denied"), "err");
        }
      } catch {
        persistDesktopNotify(false);
        updateDesktopNotifyButton();
        showBanner(t("notify_unsupported"), "err");
      }
    }

    function processAlertNotifications(alerts) {
      const list = Array.isArray(alerts) ? alerts : [];
      const unfiltered = !state.minSeverity && !state.detector && !state.q;
      if (!state.alertsSeeded) {
        if (!unfiltered) return;
        list.forEach((a) => {
          if (a && a.id != null) {
            state.seenAlertIds.add(a.id);
            const numId = Number(a.id);
            if (Number.isFinite(numId) && numId > state.maxSeenAlertId) {
              state.maxSeenAlertId = numId;
            }
          }
        });
        state.alertsSeeded = true;
        return;
      }

      const fresh = [];
      list.forEach((a) => {
        if (!a || a.id == null) return;
        if (state.seenAlertIds.has(a.id)) return;
        state.seenAlertIds.add(a.id);
        const numId = Number(a.id);
        const isStrictlyNew = Number.isFinite(numId) ? numId > state.maxSeenAlertId : true;
        if (Number.isFinite(numId) && numId > state.maxSeenAlertId) {
          state.maxSeenAlertId = numId;
        }
        if (isStrictlyNew) fresh.push(a);
      });

      if (!isDesktopNotifyActive() || !fresh.length) return;
      const sevLabels = t("severity_labels") || {};
      fresh.forEach((a) => {
        if (a.is_trusted || a.is_demo) return;
        const shouldNotify = a.severity === "high" || a.severity === "critical" || a.detector === "new_device";
        if (!shouldNotify) return;
        const sevLabel = sevLabels[a.severity] || a.severity || "";
        const title = t("notify_alert_title", sevLabel);
        const body = a.short_headline || a.short_verdict || t("notify_alert_fallback");
        try {
          new Notification(title, { body: String(body), tag: `ww-alert-${a.id}` });
        } catch {}
      });
    }

    function applyStaticI18n() {
      document.documentElement.setAttribute("lang", state.lang);
      document.title = t("page_title");

      const langToggle = document.querySelector(".seg-toggle");
      if (langToggle) langToggle.setAttribute("aria-label", t("lang_toggle_aria"));
      $("langTr").classList.toggle("active", state.lang === "tr");
      $("langEn").classList.toggle("active", state.lang === "en");
      $("langTr").setAttribute("aria-pressed", String(state.lang === "tr"));
      $("langEn").setAttribute("aria-pressed", String(state.lang === "en"));

      $("brandTitle").textContent = t("brand_title");
      $("brandSubtitle").textContent = t("brand_subtitle");

      const autoBadge = $("autoScanBadge");
      autoBadge.textContent = t("auto_scan");
      autoBadge.setAttribute("title", t("auto_scan_title"));

      renderAiBadge();
      updateThemeButton();
      updateDesktopNotifyButton();

      $("btnScan").textContent = state.scanning ? t("btn_scanning") : t("btn_scan");
      $("btnScanInline").textContent = state.scanning ? t("btn_scanning") : t("btn_scan_inline");
      $("btnRefresh").textContent = t("btn_refresh");
      $("btnClear").textContent = t("btn_clear");
      $("bannerClose").textContent = t("btn_close");

      if (!state.hasSummary) {
        $("scoreHeading").textContent = t("score_heading");
        $("statusBadge").textContent = t("status_safe_default");
        $("headline").textContent = t("loading");
        $("statsSummary").textContent = t("stats_label");
        $("detectorBars").innerHTML = `<p class="empty-mini">${esc(t("no_alerts_mini"))}</p>`;
        $("sourceBars").innerHTML = `<p class="empty-mini">${esc(t("no_alerts_mini"))}</p>`;
      }

      $("dropzoneTitle").textContent = t("dropzone_title");
      $("dropzoneHint").textContent = t("dropzone_hint");
      $("devicesTitle").textContent = t("devices_title");
      const scanHint = $("devicesScanHint");
      if (scanHint) scanHint.textContent = t("devices_scan_hint");
      updateDeviceFilterPills();
      const devSearch = $("deviceSearchInput");
      if (devSearch) {
        devSearch.setAttribute("placeholder", t("device_search_placeholder"));
        devSearch.setAttribute("aria-label", t("device_search_aria"));
      }
      if (!state.hasDevices) {
        $("devicesMeta").textContent = t("devices_scanning");
        $("devicesGrid").innerHTML = `<p class="empty-mini">${esc(t("devices_scanning_body"))}</p>`;
      }
      if (!state.hasLiveApps) {
        $("liveAppsSummary").textContent = t("live_apps_summary");
        $("liveAppsGrid").innerHTML = `<p class="empty-mini">${esc(t("live_apps_scanning"))}</p>`;
      }

      $("kpiTotalLabel").textContent = t("kpi_total");
      $("kpiHighLabel").textContent = t("kpi_high");
      $("kpiMedLabel").textContent = t("kpi_med");
      $("kpiLowLabel").textContent = t("kpi_low");
      $("detectorChartTitle").textContent = t("chart_detector");
      $("sourceChartTitle").textContent = t("chart_source");

      const pillMap = {
        "": t("pill_all"),
        critical: t("pill_critical"),
        high: t("pill_high"),
        medium: t("pill_medium"),
        low: t("pill_low")
      };
      $("severityPills").querySelectorAll(".pill").forEach((el) => {
        const key = el.dataset.sev || "";
        if (pillMap[key] !== undefined) el.textContent = pillMap[key];
        el.setAttribute("aria-pressed", String(el.classList.contains("active")));
      });

      const detSel = $("detectorSelect");
      detSel.setAttribute("aria-label", t("detector_aria"));
      const detOpts = t("detector_options");
      Array.from(detSel.options).forEach((opt) => {
        if (!opt.value) opt.textContent = t("detector_all");
        else if (detOpts[opt.value]) opt.textContent = detOpts[opt.value];
      });

      updateTrustedToggleText();
      $("searchInput").setAttribute("placeholder", t("search_placeholder"));
    }

    function updateTrustedToggleText() {
      const tBtn = $("btnToggleTrusted");
      if (!tBtn) return;
      tBtn.classList.toggle("active", state.includeTrusted);
      tBtn.setAttribute("aria-pressed", String(state.includeTrusted));
      tBtn.setAttribute("title", t("toggle_trusted_title"));
      const suffix = state.suppressedCount > 0 ? ` (${state.suppressedCount})` : "";
      tBtn.textContent = state.includeTrusted
        ? t("toggle_trusted_hide", suffix)
        : t("toggle_trusted_show", suffix);
    }

    function setLanguage(nextLang) {
      const normalized = nextLang === "tr" ? "tr" : "en";
      if (state.lang === normalized) return;
      state.lang = normalized;
      try { localStorage.setItem("ww_lang", normalized); } catch {}
      applyStaticI18n();
      refreshAll();
      if (state.activeIp && $("ipDrawer").classList.contains("show")) {
        lookupIp(state.activeIp, false);
      }
    }

    function renderBars(containerId, items, labelFn) {
      const container = $(containerId);
      if (!items.length) {
        container.innerHTML = `<p class="empty-mini">${esc(t("no_data"))}</p>`;
        return;
      }
      const max = Math.max(...items.map((x) => x.count), 1);
      container.innerHTML = items.map((item) => {
        const pct = Math.max(6, Math.round((item.count / max) * 100));
        return `
          <div class="bar-row">
            <span class="bar-label" title="${esc(labelFn(item.key))}">${esc(labelFn(item.key))}</span>
            <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
            <span class="bar-count">${item.count}</span>
          </div>
        `;
      }).join("");
    }

    function renderSummary(s) {
      state.hasSummary = true;
      const gauge = $("scoreGauge");
      gauge.style.setProperty("--pct", s.health_score);
      gauge.style.setProperty("--color", STATUS_COLORS[s.status] || "var(--accent)");
      gauge.setAttribute("aria-valuenow", String(s.health_score));
      $("scoreNum").textContent = s.health_score;
      $("scoreHeading").textContent = s.all_demo ? t("score_heading_demo") : t("score_heading");

      const badge = $("statusBadge");
      badge.className = "status-badge status-" + s.status;
      badge.textContent = s.all_demo ? `${t("sample_prefix")} · ${s.status_label}` : s.status_label;
      $("headline").textContent = s.headline;

      const highTotal = (s.by_severity.critical || 0) + (s.by_severity.high || 0);
      const medTotal = s.by_severity.medium || 0;
      const lowTotal = s.by_severity.low || 0;
      $("kpiTotal").textContent = s.total_alerts;
      $("kpiHigh").textContent = highTotal;
      $("kpiMed").textContent = medTotal;
      $("kpiLow").textContent = lowTotal;
      $("statsSummary").textContent = t("stats_summary", s.total_alerts, highTotal, medTotal, lowTotal);

      const detLabels = t("detector_labels");
      const detItems = Object.entries(s.by_detector || {})
        .map(([key, count]) => ({ key, count }))
        .sort((a, b) => b.count - a.count);
      renderBars("detectorBars", detItems, (k) => detLabels[k] || k);

      const srcItems = (s.top_source_labels && s.top_source_labels.length)
        ? s.top_source_labels
        : (s.top_sources || []).map((x) => ({ ip: x.ip, label: x.ip, count: x.count }));

      state.suppressedCount = s.suppressed_count || 0;
      updateTrustedToggleText();

      const srcContainer = $("sourceBars");
      if (!srcItems.length) {
        srcContainer.innerHTML = `<p class="empty-mini">${esc(t("no_data"))}</p>`;
      } else {
        const max = Math.max(...srcItems.map((x) => x.count), 1);
        srcContainer.innerHTML = srcItems.map((item) => {
          const pct = Math.max(6, Math.round((item.count / max) * 100));
          return `
            <div class="bar-row">
              <button class="ip-link bar-label" data-ip="${esc(item.ip)}" title="${esc(t("ip_bar_title", item.ip))}">${esc(item.label)}</button>
              <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
              <span class="bar-count">${item.count}</span>
            </div>
          `;
        }).join("");
      }
    }

    function renderAlerts(alerts) {
      const list = $("alertsList");
      if (!alerts.length) {
        if (!state.includeTrusted && state.suppressedCount > 0) {
          list.innerHTML = `
            <div class="empty-state">
              <h3>${esc(t("suppressed_title", state.suppressedCount))}</h3>
              <p>${t("suppressed_desc")}</p>
              <div class="empty-actions">
                <button id="btnShowSuppressed" type="button" class="btn-primary">${esc(t("btn_show_suppressed"))}</button>
                <button id="btnResetTrusted" type="button" class="btn-danger">${esc(t("btn_reset_trusted"))}</button>
              </div>
            </div>
          `;
        } else {
          list.innerHTML = `
            <div class="empty-state">
              <h3>${esc(t("empty_title"))}</h3>
              <p>${t("empty_desc")}</p>
            </div>
          `;
        }
        return;
      }

      const sevLabels = t("severity_labels");
      list.innerHTML = alerts.map((a) => {
        const sev = a.severity;
        const sevLabel = sevLabels[sev] || sev;
        const metaJson = JSON.stringify({
          id: a.id,
          detector: a.detector,
          title: a.title,
          description: a.description,
          metadata: a.metadata
        }, null, 2);

        const demoBadge = a.is_demo ? `<span class="demo-tag">${esc(t("badge_demo"))}</span>` : "";
        const trustedBadge = a.is_trusted ? `<span class="demo-tag trusted">${esc(t("badge_trusted"))}</span>` : "";
        const renameText = a.device_named ? t("rename_change") : t("rename_who");

        let techRoute = `${esc(t("route_src"))}: <button class="ip-link" data-ip="${esc(a.src_ip)}">${esc(a.src_ip)}</button> → ${esc(t("route_dst"))}: <button class="ip-link" data-ip="${esc(a.dst_ip)}">${esc(a.dst_ip)}</button>:${a.dst_port}`;
        if (a.detector === "port_scan") {
          const uniq = (a.metadata && a.metadata.unique_ports) ? a.metadata.unique_ports : t("route_ports_multi");
          techRoute = `${esc(t("route_src"))}: <button class="ip-link" data-ip="${esc(a.src_ip)}">${esc(a.src_ip)}</button> → ${esc(t("route_dst"))}: <button class="ip-link" data-ip="${esc(a.dst_ip)}">${esc(a.dst_ip)}</button> ${esc(t("route_ports", uniq))}`;
        } else if (a.detector === "dns_tunneling") {
          const dom = (a.metadata && (a.metadata.base_domain || a.metadata.query)) ? (a.metadata.base_domain || a.metadata.query) : a.dst_ip;
          const subs = (a.metadata && a.metadata.unique_subdomains) ? t("route_subdomains", a.metadata.unique_subdomains) : "";
          techRoute = `${esc(t("route_src"))}: <button class="ip-link" data-ip="${esc(a.src_ip)}">${esc(a.src_ip)}</button> → ${esc(t("route_domain"))}: <strong>${esc(dom)}</strong>${esc(subs)} (DNS: <button class="ip-link" data-ip="${esc(a.dst_ip)}">${esc(a.dst_ip)}</button>:${a.dst_port})`;
        }

        const invKey = String(a.id);
        let invHtml = "";
        if (state.investigatingIds[invKey]) {
          invHtml = `<div class="inv-panel"><p class="empty-mini">${esc(t("inv_loading"))}</p></div>`;
        } else if (state.investigations[invKey]) {
          invHtml = renderInvestigationHtml(a.id, state.investigations[invKey]);
        }

        return `
          <article class="alert-card sev-${esc(sev)}">
            <div class="alert-head">
              <div class="alert-title-row">
                <span class="sev-tag ${esc(sev)}">${esc(sevLabel)}</span>
                ${demoBadge}
                ${trustedBadge}
                <h3 class="alert-title">${esc(a.short_headline)}</h3>
              </div>
              <span class="alert-time">#${a.id} · ${esc(formatDate(a.timestamp))}</span>
            </div>
            <p class="short-verdict"><strong>${esc(t("verdict_label"))}</strong> ${esc(a.short_verdict)}</p>
            <div class="alert-actions">
              <div class="alert-actions-left">
                <span class="alert-prompt">${esc(a.question_prompt || t("default_question"))}</span>
                <button type="button" class="btn-yes" data-feedback-normal="${a.id}">${esc(t("btn_yes_normal"))}</button>
                <button type="button" class="btn-unsure" data-investigate="${a.id}">${esc(t("btn_unsure"))}</button>
                <button type="button" class="btn-no" data-investigate="${a.id}">${esc(t("btn_no_investigate"))}</button>
                <button type="button" class="rename-link" data-rename-ip="${esc(a.src_ip)}" data-current-name="${esc(a.custom_name || "")}">${esc(renameText)}</button>
              </div>
              <details class="tech">
                <summary>${esc(t("details_summary"))}</summary>
                <div class="alert-route alert-route-spaced">${techRoute}</div>
                <pre>${esc(metaJson)}</pre>
              </details>
            </div>
            <div id="inv-${a.id}">${invHtml}</div>
          </article>
        `;
      }).join("");
    }

    async function loadSummary() {
      const res = await fetch(withLang("/api/summary"));
      const data = await safeJson(res);
      if (!res.ok) throw new Error(data.error || t("err_summary"));
      renderSummary(data);
    }

    async function loadAlerts() {
      const params = new URLSearchParams({ limit: "100", lang: state.lang });
      if (state.minSeverity) params.set("min_severity", state.minSeverity);
      if (state.detector) params.set("detector", state.detector);
      if (state.q) params.set("q", state.q);
      if (state.includeTrusted) params.set("include_trusted", "true");
      const res = await fetch("/api/alerts?" + params.toString());
      const data = await safeJson(res);
      if (!res.ok) throw new Error(data.error || t("err_alerts"));
      processAlertNotifications(data);
      renderAlerts(data);
    }

    function renderIpProfileCard(heading, p) {
      if (!p) return "";
      const details = [];
      details.push(`<div><strong>${esc(t("ip_type"))}:</strong> ${esc(p.scope_label || "-")}</div>`);
      if (p.known_service) details.push(`<div><strong>${esc(t("ip_known_service"))}:</strong> ${esc(p.known_service)}</div>`);
      if (p.hostname) details.push(`<div><strong>${esc(t("ip_hostname"))}:</strong> ${esc(p.hostname)}</div>`);
      if (p.mac_address) details.push(`<div><strong>${esc(t("ip_mac"))}:</strong> ${esc(p.mac_address)}</div>`);
      if (p.vendor) details.push(`<div><strong>${esc(t("ip_vendor"))}:</strong> ${esc(p.vendor)}</div>`);
      if (p.org_isp) details.push(`<div><strong>${esc(t("ip_org"))}:</strong> ${esc(p.org_isp)}${p.asn ? ` (${esc(p.asn)})` : ""}</div>`);
      if (p.country || p.city) details.push(`<div><strong>${esc(t("ip_location"))}:</strong> ${esc([p.city, p.country].filter(Boolean).join(", "))}</div>`);
      const steps = (p.how_to_find || []).map((s) => `<li>${esc(s)}</li>`).join("");
      return `
        <div class="profile-card">
          <h4>${esc(heading)}: ${esc(p.ip)}</h4>
          <div class="profile-meta">${details.join("")}</div>
          ${steps ? `<details class="lookup-details"><summary>${esc(t("ip_how_to_find"))}</summary><ol>${steps}</ol></details>` : ""}
        </div>
      `;
    }

    async function loadAiStatus() {
      try {
        const res = await fetch("/api/ai/status");
        if (!res.ok) return;
        const data = await safeJson(res);
        if (data.error) return;
        state.aiStatus = data;
        renderAiBadge();
      } catch {}
    }

    async function lookupIp(ip, shouldScroll = true) {
      state.activeIp = ip;
      const drawer = $("ipDrawer");
      drawer.className = "ip-drawer show";
      drawer.innerHTML = `<p class="empty-mini">${t("ip_searching", esc(ip))}</p>`;
      try {
        const res = await fetch(withLang("/api/ip/" + encodeURIComponent(ip)));
        const data = await safeJson(res);
        if (!res.ok) throw new Error(data.error || t("err_ip"));
        drawer.innerHTML = `
          <div class="drawer-header">
            <h3 class="card-title card-title-flush">${esc(t("ip_drawer_title", data.ip))}</h3>
            <button id="closeIpDrawer" type="button" class="btn-sm btn-compact">${esc(t("btn_close"))}</button>
          </div>
          ${renderIpProfileCard(t("ip_profile_heading"), data)}
        `;
        $("closeIpDrawer").addEventListener("click", () => {
          state.activeIp = null;
          drawer.className = "ip-drawer";
        });
        if (shouldScroll) drawer.scrollIntoView({ behavior: "smooth", block: "nearest" });
      } catch (err) {
        drawer.innerHTML = `<p class="empty-mini text-err">${esc(t("err_prefix") + err.message)}</p>`;
      }
    }

    function renderInvestigationHtml(id, r) {
      const evidence = (r.evidence || []).map((e) => `<li>${esc(e)}</li>`).join("");
      const evidenceBlock = evidence
        ? `<div class="inv-list inv-evidence-block"><strong>${esc(t("inv_evidence"))}</strong><ul>${evidence}</ul></div>`
        : "";
      const causes = (r.possible_causes || []).map((c) => `<li>${esc(c)}</li>`).join("");
      const steps = (r.recommended_steps || []).map((s) => `<li>${esc(s)}</li>`).join("");
      const safeSources = (r.web_sources || []).map(safeHttpUrl).filter(Boolean);
      const sources = safeSources.length
        ? `<div class="inv-sources"><strong>${esc(t("inv_sources"))}</strong> ${safeSources.map((u, i) => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">[${i + 1}]</a>`).join("")}</div>`
        : "";
      const note = r.note ? `<p class="inv-note">${esc(r.note)}</p>` : "";
      return `
        <div class="inv-panel">
          <div class="inv-head">
            <div class="inv-verdict-row">
              <span class="verdict-badge verdict-${esc(r.verdict)}">${esc(r.verdict_label)} · ${esc(r.confidence_label)}</span>
            </div>
            <div class="inv-head-actions">
              <span class="inv-engine">${esc(t("inv_engine"))}: ${esc(r.engine)}</span>
              <button type="button" class="btn-sm btn-xs" data-close-inv="${esc(id)}">${esc(t("btn_close"))}</button>
            </div>
          </div>
          <p class="inv-summary">${esc(r.summary)}</p>
          ${evidenceBlock}
          <div class="profile-grid">
            ${renderIpProfileCard(t("ip_src_heading"), r.src_profile)}
            ${renderIpProfileCard(t("ip_dst_heading"), r.dst_profile)}
          </div>
          <div class="inv-lists">
            <div class="inv-list"><strong>${esc(t("inv_causes"))}</strong><ul>${causes}</ul></div>
            <div class="inv-list"><strong>${esc(t("inv_steps"))}</strong><ul>${steps}</ul></div>
          </div>
          ${sources}
          ${note}
        </div>
      `;
    }

    async function investigateAlert(id, btn) {
      const invKey = String(id);
      const slot = $("inv-" + id);
      if (!slot) return;
      const card = btn.closest(".alert-card");
      const pairBtns = card ? Array.from(card.querySelectorAll("[data-investigate]")) : [btn];
      pairBtns.forEach((b) => { b.disabled = true; });
      const oldText = btn.textContent;
      btn.textContent = t("btn_investigating");
      state.investigatingIds[invKey] = true;
      slot.innerHTML = `<div class="inv-panel"><p class="empty-mini">${esc(t("inv_loading"))}</p></div>`;
      try {
        const res = await fetch(withLang(`/api/alerts/${id}/investigate`), { method: "POST" });
        const r = await safeJson(res);
        if (!res.ok) throw new Error(r.error || t("err_inv"));
        state.investigations[invKey] = r;
        const currentSlot = $("inv-" + id);
        if (currentSlot) currentSlot.innerHTML = renderInvestigationHtml(id, r);
      } catch (err) {
        const currentSlot = $("inv-" + id);
        if (currentSlot) {
          currentSlot.innerHTML = `<div class="inv-panel"><p class="empty-mini text-err">${esc(t("err_prefix") + err.message)}</p></div>`;
        }
      } finally {
        delete state.investigatingIds[invKey];
        pairBtns.forEach((b) => { b.disabled = false; });
        btn.textContent = oldText;
      }
    }

    function isUnknownDevice(d) {
      if (typeof d.is_unknown === "boolean") return d.is_unknown;
      return Boolean(d.online && !d.custom_name && d.role !== "this_pc" && d.role !== "router");
    }

    function deviceSortRank(d) {
      if (d.role === "this_pc") return 0;
      if (d.role === "router") return 1;
      if (d.online) return 2;
      return 3;
    }

    function compareDevices(a, b) {
      const ra = deviceSortRank(a);
      const rb = deviceSortRank(b);
      if (ra !== rb) return ra - rb;
      const la = String(a.display_name || a.ip || "");
      const lb = String(b.display_name || b.ip || "");
      const cmp = la.localeCompare(lb, t("locale"), { sensitivity: "base", numeric: true });
      if (cmp !== 0) return cmp;
      return String(a.ip || "").localeCompare(String(b.ip || ""), "en", { numeric: true });
    }

    function deviceCategoryLabel(d) {
      const types = t("device_types") || {};
      const key = d.device_type || d.role;
      return types[key] || d.role_label || "";
    }

    function updateDeviceFilterPills(counts) {
      const container = $("deviceFilterPills");
      if (!container) return;
      container.setAttribute("aria-label", t("device_filter_aria"));
      const labelMap = {
        all: counts ? `${t("device_filter_all")} (${counts.all})` : t("device_filter_all"),
        online: counts ? `${t("device_filter_online")} (${counts.online})` : t("device_filter_online"),
        unknown: counts ? `${t("device_filter_unknown")} (${counts.unknown})` : t("device_filter_unknown")
      };
      container.querySelectorAll(".pill").forEach((el) => {
        const key = el.dataset.devFilter || "all";
        if (labelMap[key] !== undefined) el.textContent = labelMap[key];
        const isActive = state.deviceFilter === key;
        el.classList.toggle("active", isActive);
        el.setAttribute("aria-pressed", String(isActive));
      });
    }

    function renderDevices(data) {
      state.hasDevices = true;
      state.lastDevicesData = data;
      const grid = $("devicesGrid");
      const meta = $("devicesMeta");
      const scanTime = data.last_scan_at
        ? t("devices_last_scan", formatTime(data.last_scan_at))
        : t("devices_first_scan");

      const allList = (data.devices || []).slice().sort(compareDevices);
      const onlineCount = allList.filter((d) => Boolean(d.online)).length;
      const unknownCount = allList.filter((d) => isUnknownDevice(d)).length;
      updateDeviceFilterPills({ all: allList.length, online: onlineCount, unknown: unknownCount });

      const query = state.deviceSearch.trim().toLowerCase();
      const filtered = allList.filter((d) => {
        if (state.deviceFilter === "online" && !d.online) return false;
        if (state.deviceFilter === "unknown" && !isUnknownDevice(d)) return false;
        if (query) {
          const hay = [
            d.display_name,
            d.custom_name,
            d.ip,
            d.mac,
            d.vendor,
            d.device_type,
            deviceCategoryLabel(d),
            d.role_label
          ].filter(Boolean).join(" ").toLowerCase();
          if (!hay.includes(query)) return false;
        }
        return true;
      });

      const isFiltered = state.deviceFilter !== "all" || Boolean(query);
      meta.textContent = isFiltered
        ? t("devices_meta_filtered", filtered.length, data.online_count, data.total_count, scanTime)
        : t("devices_meta", data.online_count, data.total_count, scanTime);

      if (!allList.length) {
        grid.innerHTML = `<p class="empty-mini">${t("devices_empty")}</p>`;
        return;
      }
      if (!filtered.length) {
        grid.innerHTML = `<p class="empty-mini">${esc(t("devices_filter_empty"))}</p>`;
        return;
      }

      grid.innerHTML = filtered.map((d) => {
        const dotCls = d.online ? "status-dot online" : "status-dot";
        const statusTxt = d.online ? t("device_online") : t("device_offline");
        const roleCls = `device-role ${esc(d.role)}`;
        const catLabel = deviceCategoryLabel(d);
        const unknownBadge = isUnknownDevice(d)
          ? `<span class="device-badge-unknown">${esc(t("device_unknown_badge"))}</span>`
          : "";
        const macLine = d.mac ? `<div>${esc(t("device_mac"))}: ${esc(d.mac)}</div>` : "";
        const vendorLine = d.vendor ? `<div>${esc(t("device_vendor"))}: ${esc(d.vendor)}</div>` : "";
        const firstSeenLine = d.first_seen ? `<div>${esc(t("device_first_seen"))}: ${esc(formatDate(d.first_seen))}</div>` : "";
        const lastSeenLine = d.last_seen ? `<div>${esc(t("device_last_seen"))}: ${esc(formatDate(d.last_seen))}</div>` : "";
        const seenBlock = (firstSeenLine || lastSeenLine)
          ? `<div class="device-seen">${firstSeenLine}${lastSeenLine}</div>`
          : "";
        const renameLbl = d.custom_name ? t("rename_change") : t("rename_add");
        const historyBtn = `<button type="button" class="history-link" data-history-ip="${esc(d.ip)}" data-history-name="${esc(d.display_name)}">${esc(t("btn_history"))}</button>`;
        const forgetBtn = !d.online
          ? `<button type="button" class="forget-link" data-forget-ip="${esc(d.ip)}" data-forget-name="${esc(d.display_name)}">${esc(t("btn_forget"))}</button>`
          : "";
        return `
          <div class="device-card ${d.online ? "" : "offline"}">
            <div class="device-top">
              <div class="device-name-row">
                <span class="${dotCls}" title="${esc(statusTxt)}"></span>
                <span class="device-name" title="${esc(d.display_name)}">${esc(d.display_name)}</span>
              </div>
              <div class="device-badges">
                ${unknownBadge}
                <span class="${roleCls}">${esc(catLabel)}</span>
              </div>
            </div>
            <div class="device-details">
              <div>IP: <button class="ip-link" data-ip="${esc(d.ip)}">${esc(d.ip)}</button></div>
              ${macLine}
              ${vendorLine}
            </div>
            ${seenBlock}
            <div class="device-foot">
              <span>${esc(statusTxt)}</span>
              <div class="device-foot-actions">
                ${historyBtn}
                ${forgetBtn}
                <button type="button" class="rename-link" data-rename-ip="${esc(d.ip)}" data-current-name="${esc(d.custom_name || "")}">${esc(renameLbl)}</button>
              </div>
            </div>
          </div>
        `;
      }).join("");
    }

    function renderLiveConnections(data) {
      state.hasLiveApps = true;
      const summaryEl = $("liveAppsSummary");
      const grid = $("liveAppsGrid");
      if (!summaryEl || !grid) return;
      const apps = data.apps || [];
      const total = data.total_connections || 0;
      summaryEl.textContent = t("live_apps_summary_counts", apps.length, total);

      if (!apps.length) {
        grid.innerHTML = `<p class="empty-mini">${esc(t("live_apps_empty"))}</p>`;
        return;
      }

      grid.innerHTML = apps.map((app) => {
        const hosts = (app.remote_hosts || []).map((h) => {
          const ip = extractIpFromHost(h);
          if (ip) {
            return `<button type="button" class="ip-link mono" data-ip="${esc(ip)}" title="${esc(t("ip_bar_title", ip))}">${esc(h)}</button>`;
          }
          return `<span class="mono">${esc(h)}</span>`;
        }).join(", ");
        const connLabel = t("live_apps_conn", app.connection_count);
        return `
          <div class="device-card">
            <div class="device-top">
              <div class="device-name-row">
                <span class="status-dot online"></span>
                <span class="device-name" title="${esc(app.process_name)}">${esc(app.process_name)}</span>
              </div>
              <span class="device-role">${esc(connLabel)}</span>
            </div>
            <div class="device-details">
              <div>PID: ${app.pid}</div>
              <div>${hosts}</div>
            </div>
          </div>
        `;
      }).join("");
    }

    async function loadLiveConnections() {
      const res = await fetch("/api/live-connections");
      if (!res.ok) return;
      const data = await safeJson(res);
      if (data.error) return;
      renderLiveConnections(data);
    }

    async function loadDevices() {
      const res = await fetch(withLang("/api/devices"));
      const data = await safeJson(res);
      if (!res.ok) throw new Error(data.error || t("err_devices"));
      renderDevices(data);
    }

    async function scanNetworkNow() {
      state.scanning = true;
      const b1 = $("btnScan");
      const b2 = $("btnScanInline");
      if (b1) { b1.disabled = true; b1.textContent = t("btn_scanning"); }
      if (b2) { b2.disabled = true; b2.textContent = t("btn_scanning"); }
      try {
        const res = await fetch(withLang("/api/scan"), { method: "POST" });
        const data = await safeJson(res);
        if (!res.ok) throw new Error(data.error || t("err_scan"));
        renderDevices(data);
        await Promise.all([loadLiveConnections(), loadSummary(), loadAlerts()]);
        showBanner(t("toast_scan_done", data.online_count), "ok");
      } catch (err) {
        showBanner(t("err_prefix") + err.message, "err");
      } finally {
        state.scanning = false;
        if (b1) { b1.disabled = false; b1.textContent = t("btn_scan"); }
        if (b2) { b2.disabled = false; b2.textContent = t("btn_scan_inline"); }
      }
    }

    async function refreshAll() {
      try {
        await Promise.all([loadDevices(), loadLiveConnections(), loadSummary(), loadAlerts(), loadAiStatus()]);
      } catch (err) {
        showBanner(t("err_prefix") + err.message, "err");
      }
    }

    async function uploadPcap(file) {
      if (!file || state.uploading) return;
      if (file.size > 100 * 1024 * 1024) {
        showBanner(t("err_pcap_size"), "err");
        return;
      }
      const dz = $("dropzone");
      const fi = $("fileInput");
      state.uploading = true;
      if (dz) {
        dz.classList.add("busy");
        dz.setAttribute("aria-disabled", "true");
      }
      if (fi) fi.disabled = true;
      showBanner(t("toast_pcap_busy", file.name), "ok");
      try {
        const res = await fetch(withLang("/api/analyze/pcap"), {
          method: "POST",
          headers: { "Content-Type": "application/octet-stream" },
          body: file
        });
        const data = await safeJson(res);
        if (!res.ok) throw new Error(data.error || t("err_pcap"));
        await Promise.all([loadSummary(), loadAlerts()]);
        showBanner(
          t("toast_pcap_done", file.name, data.stats.packets_processed, data.stats.packets_skipped, data.stats.total_flows, data.stats.alerts_triggered),
          "ok"
        );
      } catch (err) {
        showBanner(t("err_prefix") + err.message, "err");
      } finally {
        state.uploading = false;
        if (dz) {
          dz.classList.remove("busy");
          dz.setAttribute("aria-disabled", "false");
        }
        if (fi) fi.disabled = false;
      }
    }

    async function clearAlerts() {
      const ok = await openConfirmModal({
        title: t("confirm_clear_title"),
        message: t("confirm_clear"),
        confirmText: t("btn_confirm_delete"),
        cancelText: t("btn_cancel"),
        danger: true
      });
      if (!ok) return;
      try {
        const res = await fetch(withLang("/api/alerts"), { method: "DELETE" });
        const data = await safeJson(res);
        if (!res.ok) throw new Error(data.error || t("err_clear"));
        state.investigations = {};
        state.investigatingIds = {};
        state.seenAlertIds.clear();
        state.maxSeenAlertId = 0;
        state.alertsSeeded = true;
        await Promise.all([loadSummary(), loadAlerts()]);
        showBanner(t("toast_cleared", data.cleared), "ok");
      } catch (err) {
        showBanner(t("err_prefix") + err.message, "err");
      }
    }

    async function markNormal(id, btn) {
      btn.disabled = true;
      try {
        const res = await fetch(`/api/alerts/${id}/feedback`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ verdict: "normal" })
        });
        const data = await safeJson(res);
        if (!res.ok) throw new Error(data.error || t("err_save"));
        showBanner(t("toast_normal"), "ok");
        await refreshAll();
      } catch (err) {
        btn.disabled = false;
        showBanner(t("err_prefix") + err.message, "err");
      }
    }

    async function renameDevice(ip, currentName) {
      const next = await openPromptModal({
        title: t("rename_modal_title"),
        message: t("rename_prompt", ip),
        defaultValue: currentName || "",
        placeholder: t("rename_placeholder"),
        confirmText: t("btn_save"),
        cancelText: t("btn_cancel"),
        validate: (val) => {
          const len = Array.from(val).length;
          if (len < 1 || len > 80) return t("err_device_name_len");
          if (hasForbiddenDeviceNameChar(val)) return t("err_device_name_chars");
          return null;
        }
      });
      if (next === null) return;
      const trimmed = next.trim();
      try {
        const res = await fetch(withLang(`/api/devices/${encodeURIComponent(ip)}/name`), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ name: trimmed })
        });
        const data = await safeJson(res);
        if (!res.ok) throw new Error(data.error || t("err_save"));
        showBanner(t("toast_renamed", ip, data.name), "ok");
        await refreshAll();
      } catch (err) {
        showBanner(t("err_prefix") + err.message, "err");
      }
    }

    async function forgetDevice(ip, displayName) {
      const ok = await openConfirmModal({
        title: t("forget_title"),
        message: t("forget_confirm", displayName || ip, ip),
        confirmText: t("btn_forget"),
        cancelText: t("btn_cancel"),
        danger: true
      });
      if (!ok) return;
      try {
        const res = await fetch(withLang(`/api/devices/${encodeURIComponent(ip)}`), {
          method: "DELETE"
        });
        const data = await safeJson(res);
        if (!res.ok) throw new Error(data.error || t("err_forget"));
        showBanner(t("toast_forgotten", ip), "ok");
        await refreshAll();
      } catch (err) {
        showBanner(t("err_prefix") + err.message, "err");
      }
    }

    async function resetTrustedRules() {
      try {
        const res = await fetch("/api/trusted-rules", { method: "DELETE" });
        const data = await safeJson(res);
        if (!res.ok) throw new Error(data.error || t("err_reset"));
        state.includeTrusted = false;
        showBanner(t("toast_reset_rules", data.cleared), "ok");
        await refreshAll();
      } catch (err) {
        showBanner(t("err_prefix") + err.message, "err");
      }
    }

    async function showDeviceHistory(ip, displayName) {
      const label = displayName && displayName !== ip ? `${displayName} (${ip})` : ip;
      const reqToken = modalState.historyToken + 1;
      openInfoModal({
        title: t("history_title", label),
        message: "",
        confirmText: t("btn_close"),
        wide: true
      });
      modalState.historyToken = reqToken;

      const bodyEl = $("modalBody");
      if (bodyEl) {
        bodyEl.textContent = "";
        const loadingP = document.createElement("p");
        loadingP.className = "empty-mini";
        loadingP.textContent = t("history_loading");
        bodyEl.appendChild(loadingP);
      }

      try {
        const res = await fetch(`/api/devices/${encodeURIComponent(ip)}/history?lang=${encodeURIComponent(state.lang)}`);
        const data = await safeJson(res);
        if (!modalState.resolver || modalState.mode !== "info" || modalState.historyToken !== reqToken) return;
        if (!res.ok) throw new Error(data.error || t("history_err"));

        if (!bodyEl) return;
        bodyEl.textContent = "";

        if (data.first_seen || data.last_seen) {
          const metaDiv = document.createElement("div");
          metaDiv.className = "history-meta";
          if (data.first_seen) {
            const s = document.createElement("span");
            s.textContent = `${t("device_first_seen")}: ${formatDate(data.first_seen)}`;
            metaDiv.appendChild(s);
          }
          if (data.last_seen) {
            const s = document.createElement("span");
            s.textContent = `${t("device_last_seen")}: ${formatDate(data.last_seen)}`;
            metaDiv.appendChild(s);
          }
          bodyEl.appendChild(metaDiv);
        }

        const events = Array.isArray(data.events) ? data.events : [];
        if (!events.length) {
          const emptyP = document.createElement("p");
          emptyP.className = "empty-mini";
          emptyP.textContent = t("history_empty");
          bodyEl.appendChild(emptyP);
          return;
        }

        const eventLabels = t("history_events") || {};
        const ul = document.createElement("ul");
        ul.className = "history-timeline";
        events.forEach((ev) => {
          const li = document.createElement("li");
          li.className = "history-item";

          const dot = document.createElement("span");
          const evType = String(ev && ev.event_type ? ev.event_type : "unknown");
          const allowedTypes = ["first_seen", "online", "offline"];
          dot.className = `history-dot${allowedTypes.includes(evType) ? ` event-${evType}` : ""}`;
          dot.setAttribute("aria-hidden", "true");
          li.appendChild(dot);

          const content = document.createElement("div");
          content.className = "history-item-content";

          const head = document.createElement("div");
          head.className = "history-item-head";

          const lbl = document.createElement("span");
          lbl.className = "history-label";
          lbl.textContent = eventLabels[evType] || evType;
          head.appendChild(lbl);

          if (ev && ev.timestamp) {
            const ts = document.createElement("span");
            ts.className = "history-time";
            ts.textContent = formatDate(ev.timestamp);
            head.appendChild(ts);
          }
          content.appendChild(head);

          if (ev && ev.mac) {
            const mac = document.createElement("div");
            mac.className = "history-mac";
            mac.textContent = `${t("history_mac")}: ${ev.mac}`;
            content.appendChild(mac);
          }

          li.appendChild(content);
          ul.appendChild(li);
        });
        bodyEl.appendChild(ul);
      } catch (err) {
        if (!modalState.resolver || modalState.mode !== "info" || modalState.historyToken !== reqToken) return;
        if (!bodyEl) return;
        bodyEl.textContent = "";
        const errP = document.createElement("p");
        errP.className = "empty-mini text-err";
        errP.textContent = `${t("history_err")}: ${err.message}`;
        bodyEl.appendChild(errP);
      }
    }

    // Wire events
    $("btnTheme").addEventListener("click", toggleTheme);
    $("langTr").addEventListener("click", () => setLanguage("tr"));
    $("langEn").addEventListener("click", () => setLanguage("en"));

    $("btnScan").addEventListener("click", scanNetworkNow);
    $("btnScanInline").addEventListener("click", scanNetworkNow);
    $("btnRefresh").addEventListener("click", refreshAll);
    const desktopNotifyBtn = $("btnDesktopNotify");
    if (desktopNotifyBtn) desktopNotifyBtn.addEventListener("click", toggleDesktopNotify);
    $("btnClear").addEventListener("click", clearAlerts);
    $("bannerClose").addEventListener("click", hideBanner);

    $("modalCancel").addEventListener("click", () => {
      closeModal(modalState.mode === "confirm" ? false : null);
    });
    $("modalConfirm").addEventListener("click", submitModal);
    $("modalBackdrop").addEventListener("click", (e) => {
      if (e.target === $("modalBackdrop")) {
        closeModal(modalState.mode === "confirm" ? false : null);
      }
    });
    $("modalInput").addEventListener("input", () => {
      updateModalCounter();
      setModalError("");
    });
    $("modalInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        submitModal();
      }
    });
    document.addEventListener("keydown", (e) => {
      if (!modalState.resolver) return;
      if (e.key === "Escape") {
        e.preventDefault();
        closeModal(modalState.mode === "confirm" ? false : null);
        return;
      }
      if (e.key === "Tab") {
        const focusables = getModalFocusables();
        if (!focusables.length) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    });

    document.addEventListener("click", (e) => {
      const closeInvBtn = e.target.closest("[data-close-inv]");
      if (closeInvBtn) {
        const id = closeInvBtn.dataset.closeInv;
        delete state.investigations[String(id)];
        const slot = $("inv-" + id);
        if (slot) slot.innerHTML = "";
        return;
      }
      if (e.target.closest("#btnToggleTrusted")) {
        state.includeTrusted = !state.includeTrusted;
        refreshAll();
        return;
      }
      if (e.target.closest("#btnShowSuppressed")) {
        state.includeTrusted = true;
        refreshAll();
        return;
      }
      if (e.target.closest("#btnResetTrusted")) {
        resetTrustedRules();
        return;
      }
      const ipBtn = e.target.closest("[data-ip]");
      if (ipBtn) {
        lookupIp(ipBtn.dataset.ip);
        return;
      }
      const normBtn = e.target.closest("[data-feedback-normal]");
      if (normBtn) {
        markNormal(normBtn.dataset.feedbackNormal, normBtn);
        return;
      }
      const historyBtn = e.target.closest("[data-history-ip]");
      if (historyBtn) {
        showDeviceHistory(historyBtn.dataset.historyIp, historyBtn.dataset.historyName);
        return;
      }
      const renameBtn = e.target.closest("[data-rename-ip]");
      if (renameBtn) {
        renameDevice(renameBtn.dataset.renameIp, renameBtn.dataset.currentName);
        return;
      }
      const forgetBtn = e.target.closest("[data-forget-ip]");
      if (forgetBtn) {
        forgetDevice(forgetBtn.dataset.forgetIp, forgetBtn.dataset.forgetName);
        return;
      }
      const invBtn = e.target.closest("[data-investigate]");
      if (invBtn) {
        investigateAlert(invBtn.dataset.investigate, invBtn);
      }
    });

    const devFilterPills = $("deviceFilterPills");
    if (devFilterPills) {
      devFilterPills.addEventListener("click", (e) => {
        const btn = e.target.closest(".pill");
        if (!btn) return;
        state.deviceFilter = btn.dataset.devFilter || "all";
        if (state.lastDevicesData) renderDevices(state.lastDevicesData);
        else updateDeviceFilterPills();
      });
    }

    const devSearchInput = $("deviceSearchInput");
    if (devSearchInput) {
      devSearchInput.addEventListener("input", (e) => {
        state.deviceSearch = e.target.value;
        if (state.lastDevicesData) renderDevices(state.lastDevicesData);
      });
    }

    $("severityPills").addEventListener("click", (e) => {
      const btn = e.target.closest(".pill");
      if (!btn) return;
      $("severityPills").querySelectorAll(".pill").forEach((p) => {
        p.classList.remove("active");
        p.setAttribute("aria-pressed", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-pressed", "true");
      state.minSeverity = btn.dataset.sev;
      loadAlerts().catch((err) => showBanner(t("err_prefix") + err.message, "err"));
    });

    $("detectorSelect").addEventListener("change", (e) => {
      state.detector = e.target.value;
      loadAlerts().catch((err) => showBanner(t("err_prefix") + err.message, "err"));
    });

    $("searchInput").addEventListener("input", (e) => {
      clearTimeout(state.searchTimer);
      state.searchTimer = setTimeout(() => {
        state.q = e.target.value.trim();
        loadAlerts().catch((err) => showBanner(t("err_prefix") + err.message, "err"));
      }, 200);
    });

    const dz = $("dropzone");
    const fi = $("fileInput");
    dz.addEventListener("click", () => { if (!state.uploading) fi.click(); });
    dz.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        if (!state.uploading) fi.click();
      }
    });
    fi.addEventListener("change", () => {
      uploadPcap(fi.files[0]);
      fi.value = "";
    });
    ["dragenter", "dragover"].forEach((evt) => {
      dz.addEventListener(evt, (e) => {
        e.preventDefault();
        if (!state.uploading) dz.classList.add("dragover");
      });
    });
    ["dragleave", "drop"].forEach((evt) => {
      dz.addEventListener(evt, (e) => {
        e.preventDefault();
        dz.classList.remove("dragover");
      });
    });
    dz.addEventListener("drop", (e) => {
      if (!state.uploading && e.dataTransfer.files.length) uploadPcap(e.dataTransfer.files[0]);
    });

    applyStaticI18n();
    refreshAll();
    setInterval(() => {
      loadDevices().catch(() => {});
      loadLiveConnections().catch(() => {});
      loadSummary().catch(() => {});
      loadAlerts().catch(() => {});
    }, 30000);
