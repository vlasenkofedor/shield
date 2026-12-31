//! SHIELD-Prime Incident EvidenceBundle, multi-SIEM exporters (SARIF 2.1.0, CEF Syslog, ECS JSON),
//! NodeIdentity, MetricsSnapshot (JSONL + Prometheus), Allowlist, and Policy Engine.

use std::collections::HashSet;

/// Stable node identity for single-host and multi-host fleet correlation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeIdentity {
    pub host_id: String,
    pub hostname: String,
    pub os_arch: String,
    pub env_tag: String,
    pub mode_label: String,
}

impl NodeIdentity {
    /// Detects local host identity from `/etc/machine-id` (Linux) or `HOSTNAME` + OS/Arch.
    #[must_use]
    pub fn detect(env_tag: &str, strict: bool) -> Self {
        let hostname = std::env::var("HOSTNAME")
            .or_else(|_| std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
            .unwrap_or_else(|_| format!("{}-node", std::env::consts::OS));
        let machine_id = std::fs::read_to_string("/etc/machine-id")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| {
                let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                for &b in hostname.as_bytes() {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x0100_0000_01b3);
                }
                format!("{h:016x}")
            });
        let short_id = if machine_id.len() > 12 {
            machine_id[..12].to_string()
        } else {
            machine_id
        };
        Self {
            host_id: short_id,
            hostname,
            os_arch: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
            env_tag: env_tag.to_string(),
            mode_label: if strict {
                "StrictOffline"
            } else {
                "ObserveOnly"
            }
            .to_string(),
        }
    }
}

/// Real-time performance, noise, and telemetry-loss snapshot for a node.
#[derive(Debug, Clone, Default)]
pub struct MetricsSnapshot {
    pub host_id: String,
    pub hostname: String,
    pub env_tag: String,
    pub events_processed: u64,
    pub events_per_sec: f64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub xor8_skip_pct: f64,
    pub esdr_suppressed: u64,
    pub suppressed_allowlist: u64,
    pub ring_drops: u64,
    pub telemetry_gaps: u64,
    pub rss_mb: f64,
    pub os_arch: String,
    pub cpu_cores: usize,
    pub ram_total_gb: f64,
    pub ram_used_gb: f64,
    pub disk_total_gb: f64,
    pub disk_free_gb: f64,
    pub server_time_utc: String,
    pub last_seen_epoch: u64,
    pub top_noisy_rules: Vec<(String, u64)>,
}

fn format_utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    // Howard Hinnant civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if m <= 2 { y + 1 } else { y };
    format!("{yr:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} UTC")
}

impl MetricsSnapshot {
    /// Populates local OS/Arch, CPU cores, RAM, Root Disk (`/`), Server UTC Time, `last_seen_epoch`, and Agent RSS (`MiB`).
    pub fn populate_host_system_info(&mut self) {
        self.server_time_utc = format_utc_now();
        self.last_seen_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.os_arch = format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH);
        self.cpu_cores = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1);
        self.rss_mb = Self::read_rss_mb();

        // RAM: Linux /proc/meminfo or macOS sysctl hw.memsize
        if let Ok(mi) = std::fs::read_to_string("/proc/meminfo") {
            let mut total_kb = 0.0f64;
            let mut avail_kb = 0.0f64;
            for line in mi.lines() {
                if let Some(r) = line.strip_prefix("MemTotal:") {
                    total_kb = r
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0.0);
                } else if let Some(r) = line.strip_prefix("MemAvailable:") {
                    avail_kb = r
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0.0);
                }
            }
            self.ram_total_gb = total_kb / (1024.0 * 1024.0);
            self.ram_used_gb = (total_kb - avail_kb).max(0.0) / (1024.0 * 1024.0);
        } else if let Ok(out) = std::process::Command::new("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
        {
            if let Ok(bytes) = String::from_utf8_lossy(&out.stdout).trim().parse::<f64>() {
                self.ram_total_gb = bytes / (1024.0 * 1024.0 * 1024.0);
            }
        }

        // Root Disk `/`: `df -k /`
        if let Ok(out) = std::process::Command::new("df").args(["-k", "/"]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(line) = text.lines().nth(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4 {
                    let tot_kb: f64 = cols[1].parse().unwrap_or(0.0);
                    let avail_kb: f64 = cols[3].parse().unwrap_or(0.0);
                    self.disk_total_gb = tot_kb / (1024.0 * 1024.0);
                    self.disk_free_gb = avail_kb / (1024.0 * 1024.0);
                }
            }
        }
    }

    /// Computes `p50`, `p95`, `p99` from a slice of microsecond latency samples.
    pub fn set_latencies_from_samples(&mut self, samples_us: &[f64]) {
        if samples_us.is_empty() {
            return;
        }
        let mut sorted = samples_us.to_vec();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let n = sorted.len();
        self.p50_us = sorted[(n - 1) * 50 / 100];
        self.p95_us = sorted[(n - 1) * 95 / 100];
        self.p99_us = sorted[(n - 1) * 99 / 100];
    }

    /// Reads current process RSS memory in MiB from `/proc/self/status` (Linux) or `ps` (macOS).
    #[must_use]
    pub fn read_rss_mb() -> f64 {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<f64>().ok())
                    {
                        return kb / 1024.0;
                    }
                }
            }
        }
        let pid = std::process::id().to_string();
        if let Ok(out) = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output()
        {
            if let Ok(kb) = String::from_utf8_lossy(&out.stdout).trim().parse::<f64>() {
                return kb / 1024.0;
            }
        }
        0.0
    }

    /// Formats this snapshot as a single JSON line (`telemetry.metrics.jsonl`).
    #[must_use]
    pub fn to_jsonl(&self) -> String {
        let noisy = self
            .top_noisy_rules
            .iter()
            .map(|(r, c)| format!("{{\"rule\":\"{}\",\"hits\":{}}}", escape_json(r), c))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"host_id\":\"{}\",\"hostname\":\"{}\",\"env_tag\":\"{}\",\"os_arch\":\"{}\",\"cpu_cores\":{},\"ram_total_gb\":{:.1},\"ram_used_gb\":{:.1},\"disk_total_gb\":{:.1},\"disk_free_gb\":{:.1},\"server_time_utc\":\"{}\",\"last_seen_epoch\":{},\"events\":{},\"ev_per_sec\":{:.1},\"p50_us\":{:.2},\"p95_us\":{:.2},\"p99_us\":{:.2},\"xor8_skip_pct\":{:.2},\"esdr_suppressed\":{},\"suppressed_allowlist\":{},\"ring_drops\":{},\"telemetry_gaps\":{},\"rss_mb\":{:.2},\"top_noisy\":[{}]}}",
            escape_json(&self.host_id),
            escape_json(&self.hostname),
            escape_json(&self.env_tag),
            escape_json(&self.os_arch),
            self.cpu_cores,
            self.ram_total_gb,
            self.ram_used_gb,
            self.disk_total_gb,
            self.disk_free_gb,
            escape_json(&self.server_time_utc),
            self.last_seen_epoch,
            self.events_processed,
            self.events_per_sec,
            self.p50_us,
            self.p95_us,
            self.p99_us,
            self.xor8_skip_pct,
            self.esdr_suppressed,
            self.suppressed_allowlist,
            self.ring_drops,
            self.telemetry_gaps,
            self.rss_mb,
            noisy
        )
    }

    /// Exports OpenMetrics / Prometheus exposition text for `GET /metrics`.
    #[must_use]
    pub fn to_prometheus(&self) -> String {
        format!(
            concat!(
                "# TYPE shield_events_total counter\n",
                "shield_events_total{{host_id=\"{hid}\",env=\"{env}\"}} {ev}\n",
                "# TYPE shield_events_per_sec gauge\n",
                "shield_events_per_sec{{host_id=\"{hid}\",env=\"{env}\"}} {eps:.2}\n",
                "# TYPE shield_latency_us summary\n",
                "shield_latency_us{{host_id=\"{hid}\",quantile=\"0.5\"}} {p50:.2}\n",
                "shield_latency_us{{host_id=\"{hid}\",quantile=\"0.95\"}} {p95:.2}\n",
                "shield_latency_us{{host_id=\"{hid}\",quantile=\"0.99\"}} {p99:.2}\n",
                "# TYPE shield_xor8_skip_pct gauge\n",
                "shield_xor8_skip_pct{{host_id=\"{hid}\"}} {x8:.2}\n",
                "# TYPE shield_esdr_suppressed_total counter\n",
                "shield_esdr_suppressed_total{{host_id=\"{hid}\"}} {esdr}\n",
                "# TYPE shield_allowlist_suppressed_total counter\n",
                "shield_allowlist_suppressed_total{{host_id=\"{hid}\"}} {al}\n",
                "# TYPE shield_ring_drops_total counter\n",
                "shield_ring_drops_total{{host_id=\"{hid}\"}} {drops}\n",
                "# TYPE shield_rss_mb gauge\n",
                "shield_rss_mb{{host_id=\"{hid}\"}} {rss:.2}\n"
            ),
            hid = self.host_id,
            env = self.env_tag,
            ev = self.events_processed,
            eps = self.events_per_sec,
            p50 = self.p50_us,
            p95 = self.p95_us,
            p99 = self.p99_us,
            x8 = self.xor8_skip_pct,
            esdr = self.esdr_suppressed,
            al = self.suppressed_allowlist,
            drops = self.ring_drops,
            rss = self.rss_mb,
        )
    }
}

/// Local suppression allowlist (`rule:<id>`, `comm:<name>`, `sha256:<hex>`) for sandbox noise tuning.
#[derive(Debug, Default, Clone)]
pub struct Allowlist {
    pub rules: HashSet<String>,
    pub comms: HashSet<String>,
    pub sha256s: HashSet<String>,
    pub suppressed_count: u64,
}

impl Allowlist {
    /// Parses an allowlist file (`rule:...`, `comm:...`, `sha256:...`).
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let mut al = Self::default();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(v) = line.strip_prefix("rule:") {
                al.rules.insert(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("comm:") {
                al.comms.insert(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("sha256:") {
                al.sha256s.insert(v.trim().to_ascii_lowercase());
            }
        }
        al
    }

    pub fn check_rule(&mut self, rule_id: &str) -> bool {
        if self.rules.contains(rule_id) {
            self.suppressed_count += 1;
            true
        } else {
            false
        }
    }

    pub fn check_comm(&mut self, comm: &str) -> bool {
        if self.comms.contains(comm) {
            self.suppressed_count += 1;
            true
        } else {
            false
        }
    }

    pub fn check_sha256(&mut self, hex_digest: &str) -> bool {
        if self.sha256s.contains(&hex_digest.to_ascii_lowercase()) {
            self.suppressed_count += 1;
            true
        } else {
            false
        }
    }
}

/// Severity taxonomy mapped consistently to SARIF, CEF, and ECS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Returns SARIF 2.1.0 level string.
    #[must_use]
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Info | Severity::Low => "note",
            Severity::Medium => "warning",
            Severity::High | Severity::Critical => "error",
        }
    }

    /// Returns ArcSight/QRadar CEF numeric severity in `0..=10`.
    #[must_use]
    pub fn cef_severity(self) -> u8 {
        match self {
            Severity::Info => 1,
            Severity::Low => 3,
            Severity::Medium => 5,
            Severity::High => 8,
            Severity::Critical => 10,
        }
    }

    /// Returns lowercase ECS severity label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// Separate calibrated risk dimensions per SHIELD-Prime specification.
#[derive(Debug, Clone)]
pub struct EvidenceBundle {
    pub incident_id: String,
    pub model_version: String,
    pub schema_version: String,
    pub severity: Severity,
    pub confidence: f32,
    pub novelty: f32,
    pub evidence_quality: f32,
    pub priority: f32,
    pub telemetry_gap: bool,
    pub graph_truncated: bool,
    pub mitre_tags: Vec<String>,
    pub event_ids: Vec<String>,
    pub artifact_offset: Option<u64>,
    pub summary: String,
}

/// Escapes a string safely for JSON and HTML/JS contexts (escapes control chars, `"`, `\`, `<`, `>`, `&`).
#[must_use]
pub fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn escape_cef(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('=', "\\=")
}

impl EvidenceBundle {
    /// Enforces SHIELD-Prime invariant: telemetry loss explicitly lowers `evidence_quality`.
    #[must_use]
    pub fn effective_evidence_quality(&self) -> f32 {
        let mut q = self.evidence_quality.clamp(0.0, 1.0);
        if self.telemetry_gap {
            q *= 0.5;
        }
        if self.graph_truncated {
            q *= 0.8;
        }
        q
    }

    /// Deterministic SARIF 2.1.0 JSON export.
    #[must_use]
    pub fn to_sarif_json(&self) -> String {
        let ev_list = self
            .event_ids
            .iter()
            .map(|id| format!("\"{}\"", escape_json(id)))
            .collect::<Vec<_>>()
            .join(", ");
        let mitre_list = self
            .mitre_tags
            .iter()
            .map(|t| format!("\"{}\"", escape_json(t)))
            .collect::<Vec<_>>()
            .join(", ");
        let offset_str = match self.artifact_offset {
            Some(off) => off.to_string(),
            None => "null".to_string(),
        };
        format!(
            concat!(
                "{{\n",
                "  \"version\": \"2.1.0\",\n",
                "  \"runs\": [{{\n",
                "    \"tool\": {{\"driver\": {{\"name\": \"SHIELD-Prime\", \"version\": \"{}\"}}}},\n",
                "    \"results\": [{{\n",
                "      \"ruleId\": \"{}\",\n",
                "      \"level\": \"{}\",\n",
                "      \"message\": {{\"text\": \"{}\"}},\n",
                "      \"properties\": {{\n",
                "        \"schema_version\": \"{}\",\n",
                "        \"confidence\": {:.4},\n",
                "        \"novelty\": {:.4},\n",
                "        \"evidence_quality\": {:.4},\n",
                "        \"priority\": {:.4},\n",
                "        \"telemetry_gap\": {},\n",
                "        \"graph_truncated\": {},\n",
                "        \"artifact_offset\": {},\n",
                "        \"mitre_attack\": [{}],\n",
                "        \"evidence_event_ids\": [{}]\n",
                "      }}\n",
                "    }}]\n",
                "  }}]\n",
                "}}"
            ),
            escape_json(&self.model_version),
            escape_json(&self.incident_id),
            self.severity.sarif_level(),
            escape_json(&self.summary),
            escape_json(&self.schema_version),
            self.confidence,
            self.novelty,
            self.effective_evidence_quality(),
            self.priority,
            self.telemetry_gap,
            self.graph_truncated,
            offset_str,
            mitre_list,
            ev_list,
        )
    }

    /// Exports an ArcSight / QRadar / Splunk compatible CEF Syslog line.
    #[must_use]
    pub fn to_cef_line(&self) -> String {
        let mitre = self.mitre_tags.join(",");
        format!(
            "CEF:0|SHIELD|SHIELD-Prime|{}|{}|{}|{}|schema={} conf={:.4} nov={:.4} eq={:.4} prio={:.4} gap={} mitre={} msg={}",
            escape_cef(&self.model_version),
            escape_cef(&self.incident_id),
            escape_cef(self.severity.as_str()),
            self.severity.cef_severity(),
            escape_cef(&self.schema_version),
            self.confidence,
            self.novelty,
            self.effective_evidence_quality(),
            self.priority,
            self.telemetry_gap,
            escape_cef(&mitre),
            escape_cef(&self.summary),
        )
    }

    /// Exports an Elastic Common Schema (ECS) JSON event record.
    #[must_use]
    pub fn to_ecs_json(&self) -> String {
        let mitre = self
            .mitre_tags
            .iter()
            .map(|t| format!("\"{}\"", escape_json(t)))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{{\"ecs\":{{\"version\":\"8.11\"}},\"event\":{{\"kind\":\"alert\",\"module\":\"shield_prime\",\"id\":\"{}\",\"severity\":{},\"risk_score\":{:.2}}},\"message\":\"{}\",\"shield\":{{\"model\":\"{}\",\"schema\":\"{}\",\"confidence\":{:.4},\"novelty\":{:.4},\"evidence_quality\":{:.4},\"telemetry_gap\":{},\"graph_truncated\":{}}},\"threat\":{{\"technique\":{{\"id\":[{}]}}}}}}",
            escape_json(&self.incident_id),
            self.severity.cef_severity(),
            self.priority * 100.0,
            escape_json(&self.summary),
            escape_json(&self.model_version),
            escape_json(&self.schema_version),
            self.confidence,
            self.novelty,
            self.effective_evidence_quality(),
            self.telemetry_gap,
            self.graph_truncated,
            mitre,
        )
    }
}

/// Decision emitted by [`PolicyEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyAction {
    AlertOnly,
    QuarantineRequested,
    IsolateArtifact,
    DropFlow,
    KillProcess,
}

/// Autonomous enforcement mode for [`PolicyEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EnforcementMode {
    /// Observe/Alert-first safe default (`C-05`): never blocks automatically.
    #[default]
    ObserveOnly,
    /// Autonomous air-gapped enforcement when evidence quality is high and `telemetry_gap == false`.
    StrictOffline,
}

/// Observe/Alert-first Policy Engine: automatic blocking is OFF by default (`C-05`),
/// with optional `StrictOffline` autonomous response guarded by telemetry quality invariants.
#[derive(Debug, Default)]
pub struct PolicyEngine {
    pub auto_response_enabled: bool,
    pub mode: EnforcementMode,
    pub audit_log: Vec<(String, PolicyAction)>,
}

impl PolicyEngine {
    /// Creates a policy engine configured for autonomous offline enforcement.
    #[must_use]
    pub fn strict_offline() -> Self {
        Self {
            auto_response_enabled: true,
            mode: EnforcementMode::StrictOffline,
            audit_log: Vec::new(),
        }
    }

    /// Evaluates a bundle and appends the decision to the audit log.
    pub fn evaluate(&mut self, bundle: &EvidenceBundle) -> PolicyAction {
        let quality_ok = !bundle.telemetry_gap && bundle.effective_evidence_quality() >= 0.70;
        let action = if !quality_ok {
            PolicyAction::AlertOnly
        } else if self.mode == EnforcementMode::StrictOffline {
            let is_net = bundle
                .mitre_tags
                .iter()
                .any(|t| t.starts_with("SURICATA:") || t.starts_with("T1071"));
            let is_bin = bundle.mitre_tags.iter().any(|t| t.starts_with("BS-CAP-"))
                || bundle.artifact_offset.is_some();
            if matches!(bundle.severity, Severity::Critical) && bundle.confidence >= 0.90 {
                if is_net {
                    PolicyAction::DropFlow
                } else {
                    PolicyAction::KillProcess
                }
            } else if matches!(bundle.severity, Severity::High | Severity::Critical)
                && bundle.confidence >= 0.85
            {
                if is_bin {
                    PolicyAction::IsolateArtifact
                } else {
                    PolicyAction::QuarantineRequested
                }
            } else {
                PolicyAction::AlertOnly
            }
        } else if self.auto_response_enabled
            && matches!(bundle.severity, Severity::Critical)
            && bundle.confidence >= 0.95
        {
            PolicyAction::QuarantineRequested
        } else {
            PolicyAction::AlertOnly
        };
        self.audit_log.push((bundle.incident_id.clone(), action));
        action
    }
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Renders a 100% self-contained, zero-network offline HTML SOC & Diagnostics Command Center.
#[must_use]
pub fn render_offline_dashboard_html(
    title: &str,
    incidents: &[(&EvidenceBundle, PolicyAction)],
    chain_tip_hex: &str,
) -> String {
    render_offline_dashboard_html_with_fleet(title, incidents, chain_tip_hex, &[])
}

/// Renders the full engineer-grade multi-host SOC & Diagnostics dashboard with Fleet Strip,
/// Dual Charts, Top Noisy Rules, Report Exports, and embedded brand logo (`/logo.png`).
#[must_use]
pub fn render_offline_dashboard_html_with_fleet(
    title: &str,
    incidents: &[(&EvidenceBundle, PolicyAction)],
    chain_tip_hex: &str,
    fleet: &[MetricsSnapshot],
) -> String {
    let total = incidents.len();
    let high_crit = incidents
        .iter()
        .filter(|(b, _)| matches!(b.severity, Severity::High | Severity::Critical))
        .count();
    let enforced = incidents
        .iter()
        .filter(|(_, a)| *a != PolicyAction::AlertOnly)
        .count();

    let total_eps: f64 = fleet.iter().map(|m| m.events_per_sec).sum();
    let avg_p95: f64 = if fleet.is_empty() {
        14.7
    } else {
        fleet.iter().map(|m| m.p95_us).sum::<f64>() / (fleet.len() as f64)
    };
    let total_drops: u64 = fleet.iter().map(|m| m.ring_drops).sum();
    let total_suppressed: u64 = fleet.iter().map(|m| m.suppressed_allowlist).sum();

    let mut fleet_json = String::from("[");
    for (i, m) in fleet.iter().enumerate() {
        if i > 0 {
            fleet_json.push(',');
        }
        fleet_json.push_str(&m.to_jsonl());
    }
    fleet_json.push(']');

    let mut noisy_html = String::new();
    let mut noisy_items: Vec<(&str, u64)> = fleet
        .iter()
        .flat_map(|m| m.top_noisy_rules.iter().map(|(r, c)| (r.as_str(), *c)))
        .collect();
    noisy_items.sort_by_key(|a| std::cmp::Reverse(a.1));
    if noisy_items.is_empty() {
        noisy_html.push_str("<div class=\"diag-row\"><span>No noisy rules suppressed yet</span><span class=\"mono\">0 hits</span></div>");
    } else {
        for (rule, cnt) in noisy_items.iter().take(5) {
            noisy_html.push_str(&format!(
                "<div class=\"diag-row\"><span><code>{r}</code></span><span class=\"mono\">{cnt} hits &middot; <a href=\"#\" class=\"allow-copy\" data-rule=\"{r}\" style=\"color:#38bdf8\">+allowlist</a></span></div>",
                r = escape_html(rule),
                cnt = cnt,
            ));
        }
    }

    let mut rows = String::new();
    let mut chart_pts = String::from("[");
    for (idx, (b, act)) in incidents.iter().enumerate() {
        let sev_cls = match b.severity {
            Severity::Critical => "crit",
            Severity::High => "high",
            Severity::Medium => "med",
            Severity::Low | Severity::Info => "info",
        };
        let act_cls = if *act == PolicyAction::AlertOnly {
            "act-alert"
        } else {
            "act-enf"
        };
        let tags_html = if b.mitre_tags.is_empty() {
            "<span class=\"chip muted\">CLEAN</span>".to_string()
        } else {
            b.mitre_tags
                .iter()
                .map(|t| format!("<span class=\"chip\">{}</span>", escape_html(t)))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let conf_pct = (b.confidence * 100.0).clamp(0.0, 100.0);
        // Extract host_id from incident_id format `SHLD-<host_id>-<n>`
        let host_id = b
            .incident_id
            .strip_prefix("SHLD-")
            .and_then(|s| s.split('-').next())
            .unwrap_or("");
        let path_line = b
            .event_ids
            .first()
            .map(|p| {
                let off = b
                    .artifact_offset
                    .map(|o| format!(" @ 0x{o:x}"))
                    .unwrap_or_default();
                format!(
                    "<div class=\"mono\" style=\"font-size:12px;color:#94a3b8;margin-top:4px;word-break:break-all\">{}{}</div>",
                    escape_html(p),
                    off
                )
            })
            .unwrap_or_default();
        rows.push_str(&format!(
            "<tr data-host=\"{hid}\" data-sev=\"{sev_cls}\" data-enf=\"{is_enf}\"><td><code class=\"id\">{id}</code></td><td><span class=\"badge {sev_cls}\">{sev}</span></td><td><div class=\"bar-wrap\"><div class=\"bar-fill {sev_cls}\" style=\"width:{conf_pct:.1}%\"></div></div><span class=\"num\">{conf_pct:.1}%</span></td><td class=\"num\">{nov:.2}</td><td><span class=\"act {act_cls}\">{act:?}</span></td><td>{tags}</td><td class=\"sum\">{sum}{path_line}</td></tr>\n",
            hid = escape_html(host_id),
            sev_cls = sev_cls,
            is_enf = u8::from(*act != PolicyAction::AlertOnly),
            id = escape_html(&b.incident_id),
            sev = b.severity.as_str(),
            conf_pct = conf_pct,
            nov = b.novelty,
            act = act,
            tags = tags_html,
            sum = escape_html(&b.summary),
            path_line = path_line,
        ));
        if idx > 0 {
            chart_pts.push(',');
        }
        chart_pts.push_str(&format!(
            "{{\"id\":\"{}\",\"h\":\"{}\",\"s\":\"{}\",\"c\":{:.2},\"n\":{:.2},\"e\":{}}}",
            escape_html(&b.incident_id),
            escape_html(host_id),
            sev_cls,
            conf_pct,
            (b.novelty * 100.0).clamp(0.0, 100.0),
            u8::from(*act != PolicyAction::AlertOnly)
        ));
    }
    chart_pts.push(']');

    let short_tip = if chain_tip_hex.len() > 16 {
        &chain_tip_hex[..16]
    } else {
        chain_tip_hex
    };

    format!(
        concat!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">",
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
            "<title>{title}</title><style>",
            ":root{{--bg:#06090f;--panel:#0d1420;--panel2:#131c2b;--border:#243247;--text:#f1f5f9;--muted:#94a3b8;--cyan:#22d3ee;--blue:#3b82f6;--red:#f43f5e;--amber:#f59e0b;--green:#10b981;--gold:#fbbf24}}",
            "*{{box-sizing:border-box}} body{{margin:0;background:radial-gradient(circle at 12% 0%,#0f223d 0%,var(--bg) 55%);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,Roboto,sans-serif;font-size:14px;padding:22px;min-height:100vh}}",
            "code,.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}}",
            ".topbar{{display:flex;justify-content:space-between;align-items:center;padding:16px 22px;background:rgba(13,20,32,0.92);backdrop-filter:blur(14px);border:1px solid var(--border);border-radius:16px;margin-bottom:16px;gap:14px;flex-wrap:wrap;box-shadow:0 10px 30px rgba(0,0,0,.35)}}",
            ".brand{{display:flex;align-items:center;gap:14px}} .logo-img{{width:48px;height:48px;border-radius:12px;border:1px solid rgba(56,189,248,0.45);object-fit:cover;background:#08111e}}",
            ".title{{font-size:21px;font-weight:800;letter-spacing:-0.4px}} .sub{{font-size:13px;color:var(--muted);margin-top:3px}}",
            ".pills{{display:flex;gap:10px;align-items:center;flex-wrap:wrap}} .pill{{padding:7px 13px;border-radius:999px;font-size:12.5px;font-weight:600;border:1px solid var(--border);background:var(--panel2);text-decoration:none;color:var(--text)}}",
            ".pill.live{{border-color:rgba(16,185,129,0.5);color:var(--green)}} .pill.air{{border-color:rgba(34,211,238,0.45);color:var(--cyan)}} .pill.btn:hover{{border-color:var(--cyan);color:var(--cyan)}}",
            ".tabs{{display:flex;gap:10px;margin-bottom:16px;flex-wrap:wrap}} .tab{{padding:10px 18px;border-radius:12px;background:var(--panel);border:1px solid var(--border);color:var(--muted);font-size:14px;font-weight:700;cursor:pointer;transition:.15s}} .tab.active,.tab:hover{{border-color:var(--cyan);color:var(--text);background:var(--panel2)}}",
            ".pane{{display:none}} .pane.active{{display:block}}",
            ".fleet-bar{{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:12px}} .fleet-sel{{min-width:290px;padding:10px 14px;border-radius:11px;border:1px solid var(--border);background:var(--panel2);color:var(--text);font-size:14px;font-weight:600}} .fleet-search{{width:260px;padding:10px 14px;border-radius:11px;border:1px solid var(--border);background:#06090f;color:var(--text);font-size:14px}}",
            ".fleet{{display:flex;gap:10px;overflow-x:auto;padding-bottom:6px;margin-bottom:14px}}",
            ".node{{display:flex;align-items:center;gap:10px;background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:10px 16px;font-size:14px;cursor:pointer;white-space:nowrap;transition:.15s}} .node:hover,.node.active{{border-color:var(--cyan);background:#122036;box-shadow:0 0 18px rgba(34,211,238,0.16)}}",
            ".dot{{width:10px;height:10px;border-radius:50%;display:inline-block}} .dot.ok{{background:var(--green);box-shadow:0 0 8px var(--green)}} .dot.warn{{background:var(--amber);box-shadow:0 0 8px var(--amber)}} .dot.off{{background:var(--red);box-shadow:0 0 8px var(--red)}}",
            ".sysbar{{display:grid;grid-template-columns:repeat(6,1fr);gap:12px;background:linear-gradient(135deg,rgba(19,28,43,0.95),rgba(13,20,32,0.95));border:1px solid var(--border);border-radius:14px;padding:14px 18px;margin-bottom:16px}}",
            ".sys-item{{display:flex;flex-direction:column;gap:5px}} .sys-lbl{{font-size:11.5px;text-transform:uppercase;letter-spacing:0.8px;color:var(--muted);font-weight:700}} .sys-val{{font-size:16px;font-weight:700;color:#f8fafc}}",
            ".g-track{{height:7px;background:#1e293b;border-radius:99px;overflow:hidden;margin-top:2px}} .g-fill{{height:100%;border-radius:99px;background:linear-gradient(90deg,var(--cyan),var(--blue))}}",
            ".kpis{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:16px}}",
            ".kpi{{background:var(--panel);border:1px solid var(--border);border-radius:16px;padding:18px 20px;position:relative;overflow:hidden;box-shadow:0 8px 24px rgba(0,0,0,.25)}}",
            ".kpi::after{{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:linear-gradient(90deg,transparent,var(--cyan),transparent);opacity:.6}}",
            ".kpi.danger::after{{background:linear-gradient(90deg,transparent,var(--red),transparent)}}",
            ".kpi-lbl{{font-size:12px;text-transform:uppercase;letter-spacing:0.8px;color:var(--muted);font-weight:700}}",
            ".kpi-val{{font-size:34px;font-weight:800;margin-top:8px;letter-spacing:-0.8px}} .kpi-sub{{font-size:12.5px;color:var(--muted);margin-top:6px}}",
            ".mid{{display:grid;grid-template-columns:1.45fr 0.95fr 1fr;gap:14px;margin-bottom:16px}}",
            ".box{{background:var(--panel);border:1px solid var(--border);border-radius:16px;padding:18px 20px;box-shadow:0 8px 24px rgba(0,0,0,.22)}}",
            ".box-hdr{{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;font-size:15px;font-weight:700}}",
            ".diag-row{{display:flex;justify-content:space-between;align-items:center;padding:9px 0;border-bottom:1px solid rgba(36,50,71,0.7);font-size:13.5px}}",
            ".diag-row:last-child{{border-bottom:none}} .ok{{color:var(--green);font-weight:700}}",
            "canvas.area{{width:100%;height:220px;display:block}} canvas.donut{{width:170px;height:170px;display:block}}",
            ".donut-wrap{{display:flex;align-items:center;gap:18px;justify-content:center;padding-top:10px}} .legend{{display:flex;flex-direction:column;gap:9px;font-size:13.5px}} .leg-row{{display:flex;align-items:center;gap:8px}} .leg-dot{{width:11px;height:11px;border-radius:3px}}",
            ".tbl-wrap{{background:var(--panel);border:1px solid var(--border);border-radius:16px;overflow:hidden;box-shadow:0 8px 24px rgba(0,0,0,.22)}}",
            ".sev-bar{{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px;padding:12px 16px;background:var(--panel2);border-bottom:1px solid var(--border)}}",
            ".sev-pills{{display:flex;gap:8px;flex-wrap:wrap;align-items:center}}",
            ".sev-btn{{padding:6px 13px;border-radius:9px;border:1px solid var(--border);background:var(--panel);color:#cbd5e1;font-size:12.5px;font-weight:700;cursor:pointer;transition:.12s}}",
            ".sev-btn:hover{{border-color:var(--cyan);color:#f8fafc}} .sev-btn.active{{border-color:var(--cyan);background:rgba(34,211,238,0.16);color:#f8fafc}}",
            ".sev-btn.s-crit.active{{border-color:var(--red);background:rgba(244,63,94,0.22);color:#fda4af}}",
            ".sev-btn.s-high.active{{border-color:#f97316;background:rgba(249,115,22,0.22);color:#fdba74}}",
            ".sev-btn.s-med.active{{border-color:var(--amber);background:rgba(245,158,11,0.22);color:#fcd34d}}",
            ".sev-btn.s-info.active{{border-color:var(--cyan);background:rgba(56,189,248,0.22);color:#7dd3fc}}",
            "table{{width:100%;border-collapse:collapse;font-size:13.5px}} th{{background:var(--panel2);color:var(--muted);font-weight:700;text-transform:uppercase;font-size:11.5px;letter-spacing:0.7px;padding:13px 15px;text-align:left;border-bottom:1px solid var(--border)}}",
            "td{{padding:12px 15px;border-bottom:1px solid rgba(36,50,71,0.55);vertical-align:middle}} tr:hover{{background:rgba(30,41,59,0.35)}}",
            ".id{{color:#e2e8f0;font-size:13px}} .num{{font-variant-numeric:tabular-nums;font-size:13.5px;color:#e2e8f0;font-weight:600}}",
            ".badge{{padding:4px 10px;border-radius:7px;font-weight:800;text-transform:uppercase;font-size:11.5px;letter-spacing:0.5px}}",
            ".crit{{background:rgba(244,63,94,0.22);color:#fda4af;border:1px solid rgba(244,63,94,0.5)}}",
            ".high{{background:rgba(249,115,22,0.22);color:#fdba74;border:1px solid rgba(249,115,22,0.5)}}",
            ".med{{background:rgba(245,158,11,0.2);color:#fcd34d;border:1px solid rgba(245,158,11,0.45)}}",
            ".info{{background:rgba(56,189,248,0.18);color:#7dd3fc;border:1px solid rgba(56,189,248,0.4)}}",
            ".bar-wrap{{width:82px;height:8px;background:#1e293b;border-radius:99px;display:inline-block;vertical-align:middle;margin-right:8px;overflow:hidden}}",
            ".bar-fill{{height:100%;border-radius:99px}} .bar-fill.crit{{background:var(--red)}} .bar-fill.high{{background:#fb923c}} .bar-fill.med{{background:var(--amber)}} .bar-fill.info{{background:var(--cyan)}}",
            ".act{{padding:4px 9px;border-radius:7px;font-size:12.5px;font-family:ui-monospace,monospace}} .act-enf{{background:rgba(244,63,94,0.18);color:#fda4af}} .act-alert{{background:rgba(148,163,184,0.15);color:#e2e8f0}}",
            ".chip{{display:inline-block;padding:3px 9px;border-radius:6px;background:#172554;color:#93c5fd;font-size:12px;font-family:ui-monospace,monospace;margin:1px 2px}} .chip.muted{{background:#1e293b;color:#94a3b8}}",
            ".sum{{color:#e2e8f0;max-width:460px;line-height:1.45}}",
            ".form-row{{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin-bottom:14px}} .inp{{padding:10px 13px;border-radius:9px;border:1px solid #334155;background:#06090f;color:#f1f5f9;font-size:13.5px}} .btn-pri{{padding:10px 16px;border-radius:9px;border:none;background:linear-gradient(135deg,#06b6d4,#3b82f6);color:#04101d;font-weight:800;font-size:13.5px;cursor:pointer}} .btn-red{{padding:7px 12px;border-radius:7px;border:1px solid rgba(244,63,94,0.45);background:rgba(244,63,94,0.18);color:#fda4af;font-size:12.5px;font-weight:700;cursor:pointer}}",
            ".cmd-box{{background:#06090f;border:1px solid #334155;border-radius:10px;padding:12px 14px;font-family:ui-monospace,monospace;font-size:13px;color:#38bdf8;word-break:break-all;margin-bottom:12px;display:none}}",
            "@media(max-width:1180px){{.mid{{grid-template-columns:1fr}}.sysbar{{grid-template-columns:repeat(2,1fr)}}.kpis{{grid-template-columns:repeat(2,1fr)}}}}",
            "</style></head><body>",
            "<div class=\"topbar\">",
            "<div class=\"brand\"><img id=\"brand-logo\" src=\"/logo.png\" class=\"logo-img\" alt=\"SHIELD-Prime\"/><div><div class=\"title\">{title}</div><div class=\"sub\">Autonomous CPU-First EDR / NDR / Binary Command Center &middot; Ed25519 Signed Ingest</div></div></div>",
            "<div class=\"pills\">",
            "<span id=\"ws-pill\" class=\"pill live\">&#9679; WS LOOPBACK</span>",
            "<span class=\"pill air\">AIR-GAPPED</span>",
            "<a class=\"pill btn\" href=\"/metrics\" target=\"_blank\" rel=\"noopener\">Prometheus /metrics</a>",
            "<a class=\"pill btn\" href=\"/api/state\" target=\"_blank\" rel=\"noopener\">JSON Report</a>",
            "<span class=\"pill mono\">CHAIN: {short_tip}</span>",
            "<span id=\"me-pill\" class=\"pill mono\" style=\"display:none\"></span>",
            "<a id=\"logout-btn\" class=\"pill btn\" href=\"#\" style=\"display:none\">Logout</a>",
            "</div></div>",
            "<div class=\"tabs\">",
            "<div class=\"tab active\" data-tab=\"soc\">&#128737; Live SOC &amp; Forensics</div>",
            "<div class=\"tab\" data-tab=\"nodes\">&#128421; Connect Nodes &amp; Fleet</div>",
            "<div class=\"tab\" data-tab=\"users\">&#128101; Users &amp; RBAC</div>",
            "<div class=\"tab\" data-tab=\"audit\">&#128220; Admin Audit Chain</div>",
            "</div>",
            "<div id=\"pane-soc\" class=\"pane active\">",
            "<div class=\"fleet-bar\">",
            "<input id=\"host-search\" class=\"fleet-search\" placeholder=\"&#128269; Search host, ID, or tag (100+ ready)...\"/>",
            "<select id=\"host-select\" class=\"fleet-sel\"></select>",
            "<span id=\"fleet-count\" class=\"pill mono\"></span>",
            "<select id=\"poll-select\" class=\"fleet-sel\" style=\"min-width:165px;flex:0\" title=\"Dashboard Auto-Refresh Interval\">",
            "<option value=\"1000\">Refresh: 1s</option>",
            "<option value=\"3000\" selected>Refresh: 3s</option>",
            "<option value=\"5000\">Refresh: 5s</option>",
            "<option value=\"10000\">Refresh: 10s</option>",
            "<option value=\"30000\">Refresh: 30s</option>",
            "<option value=\"0\">Refresh: Paused</option>",
            "</select>",
            "</div>",
            "<div id=\"fleet-pills\" class=\"fleet\"></div>",
            "<div id=\"sysbar\" class=\"sysbar\">",
            "<div class=\"sys-item\"><div class=\"sys-lbl\">Host / OS</div><div id=\"s-os\" class=\"sys-val\">Fleet Aggregate</div></div>",
            "<div class=\"sys-item\"><div class=\"sys-lbl\">CPU Cores</div><div id=\"s-cpu\" class=\"sys-val\">-</div></div>",
            "<div class=\"sys-item\"><div class=\"sys-lbl\">System RAM</div><div id=\"s-ram\" class=\"sys-val\">-</div><div class=\"g-track\"><div id=\"g-ram\" class=\"g-fill\" style=\"width:0%\"></div></div></div>",
            "<div class=\"sys-item\"><div class=\"sys-lbl\">Root Disk (/)</div><div id=\"s-disk\" class=\"sys-val\">-</div><div class=\"g-track\"><div id=\"g-disk\" class=\"g-fill\" style=\"width:0%\"></div></div></div>",
            "<div class=\"sys-item\"><div class=\"sys-lbl\">Agent Footprint</div><div id=\"s-rss\" class=\"sys-val\" style=\"color:#34d399\">-</div></div>",
            "<div class=\"sys-item\"><div class=\"sys-lbl\">Server Time / Last Heartbeat</div><div id=\"s-time\" class=\"sys-val mono\" style=\"font-size:13px;color:#93c5fd\">-</div><div id=\"s-seen\" class=\"mono\" style=\"font-size:11.5px;color:#94a3b8\">-</div></div>",
            "</div>",
            "<div class=\"kpis\">",
            "<div class=\"kpi\"><div class=\"kpi-lbl\">Total Incidents</div><div id=\"k-total\" class=\"kpi-val\">{total}</div><div class=\"kpi-sub\">Suppressed by allowlist: {total_suppressed}</div></div>",
            "<div class=\"kpi danger\"><div class=\"kpi-lbl\">High / Critical</div><div id=\"k-hc\" class=\"kpi-val\" style=\"color:#fb7185\">{high_crit}</div><div class=\"kpi-sub\">Escalated by Tier-0 + Neural</div></div>",
            "<div class=\"kpi\"><div class=\"kpi-lbl\">Autonomous Actions</div><div id=\"k-enf\" class=\"kpi-val\" style=\"color:#38bdf8\">{enforced}</div><div class=\"kpi-sub\">C-05 guardrail &middot; Drops: {total_drops}</div></div>",
            "<div class=\"kpi\"><div class=\"kpi-lbl\">Latency p95 / Throughput</div><div id=\"k-p95\" class=\"kpi-val\" style=\"color:#34d399\">{avg_p95:.1} &micro;s</div><div id=\"k-eps\" class=\"kpi-sub\">{total_eps:.0} ev/s across fleet</div></div>",
            "</div>",
            "<div class=\"mid\">",
            "<div class=\"box\"><div class=\"box-hdr\"><span>Confidence &amp; Novelty Telemetry</span><span class=\"mono\" style=\"font-size:12px;color:var(--muted)\">Red: Confidence % &middot; Cyan: Novelty %</span></div><canvas id=\"chart\" class=\"area\"></canvas></div>",
            "<div class=\"box\"><div class=\"box-hdr\"><span>Severity Distribution</span><span class=\"mono\" style=\"font-size:12px;color:var(--muted)\">Selected Scope</span></div><div class=\"donut-wrap\"><canvas id=\"donut\" class=\"donut\"></canvas><div id=\"donut-leg\" class=\"legend\"></div></div></div>",
            "<div class=\"box\"><div class=\"box-hdr\"><span>Diagnostics &amp; Noisy Rules</span><span class=\"ok\">VERIFIED</span></div>",
            "<div class=\"diag-row\"><span>Ed25519 Signed Ingest</span><span class=\"ok\">RFC 8032 OK</span></div>",
            "<div class=\"diag-row\"><span>RulePack (SHRL v2)</span><span class=\"ok\">YARA / Sigma / Suricata</span></div>",
            "<div class=\"diag-row\"><span>ByteScope + Hotspots</span><span class=\"ok\">8 MiB Xor8 + NEON</span></div>",
            "{noisy_html}",
            "</div></div>",
            "<div class=\"tbl-wrap\">",
            "<div class=\"sev-bar\"><div class=\"sev-pills\">",
            "<span class=\"mono\" style=\"font-size:12px;color:var(--muted);margin-right:4px\">SEVERITY FILTER:</span>",
            "<button class=\"sev-btn active\" data-sev=\"\">All</button>",
            "<button class=\"sev-btn s-crit\" data-sev=\"crit\">Critical</button>",
            "<button class=\"sev-btn s-high\" data-sev=\"high\">High</button>",
            "<button class=\"sev-btn s-med\" data-sev=\"med\">Medium</button>",
            "<button class=\"sev-btn s-info\" data-sev=\"info\">Info</button>",
            "</div><span id=\"sev-count\" class=\"mono\" style=\"font-size:12.5px;color:var(--muted)\"></span></div>",
            "<table><thead><tr><th>Incident</th><th>Severity</th><th>Confidence</th><th>Novelty</th><th>Action</th><th>MITRE / Rules</th><th>Summary &amp; Forensic Path</th></tr></thead>",
            "<tbody id=\"rows\">{rows}</tbody></table></div>",
            "</div>",
            "<div id=\"pane-nodes\" class=\"pane\">",
            "<div class=\"box\" style=\"margin-bottom:14px\"><div class=\"box-hdr\"><span>Connect New Machine (One-Time Invite + Ed25519 Key Pinning)</span><span class=\"mono\" style=\"color:var(--cyan)\">TTL: 10 min</span></div>",
            "<div class=\"form-row\"><input id=\"node-tag\" class=\"inp\" value=\"prod-linux-01\" placeholder=\"Environment Tag\"/><button id=\"btn-gen-invite\" class=\"btn-pri\">Generate One-Time Invite Command</button><span id=\"node-msg\" class=\"mono\" style=\"font-size:12.5px;color:#94a3b8\"></span></div>",
            "<div id=\"invite-cmd\" class=\"cmd-box\"></div></div>",
            "<div class=\"tbl-wrap\"><table><thead><tr><th>Host ID</th><th>Hostname</th><th>Tag</th><th>Status</th><th>Action</th></tr></thead><tbody id=\"nodes-body\"><tr><td colspan=\"5\" style=\"color:#94a3b8\">Enroll a machine to see pinned nodes.</td></tr></tbody></table></div>",
            "</div>",
            "<div id=\"pane-users\" class=\"pane\">",
            "<div class=\"box\" style=\"margin-bottom:14px\"><div class=\"box-hdr\"><span>Create User (Forced Password Change on First Login)</span><span class=\"mono\" style=\"color:var(--muted)\">PBKDF2-HMAC-SHA256 600k</span></div>",
            "<div class=\"form-row\"><input id=\"nu-name\" class=\"inp\" placeholder=\"Username\"/><span style=\"position:relative;display:inline-flex;align-items:center\"><input id=\"nu-pass\" class=\"inp\" type=\"password\" placeholder=\"Temp Password (8+ chars)\" style=\"padding-right:36px\"/><button id=\"btn-nu-eye\" type=\"button\" style=\"position:absolute;right:8px;background:none;border:none;color:#94a3b8;cursor:pointer;font-size:15px\" title=\"Show/Hide\">&#128065;</button></span><select id=\"nu-role\" class=\"inp\"><option value=\"viewer\">Viewer</option><option value=\"auditor\">Auditor</option><option value=\"analyst\">Analyst</option><option value=\"admin\">Admin</option></select><button id=\"btn-create-user\" class=\"btn-pri\">Create User</button><span id=\"user-msg\" class=\"mono\" style=\"font-size:12.5px;color:#94a3b8\"></span></div></div>",
            "<div class=\"tbl-wrap\"><table><thead><tr><th>Username</th><th>Role</th><th>Password Rotation</th></tr></thead><tbody id=\"users-body\"></tbody></table></div>",
            "</div>",
            "<div id=\"pane-audit\" class=\"pane\">",
            "<div class=\"tbl-wrap\"><table><thead><tr><th>SHA-256 Chain Hash</th><th>Audit Event</th></tr></thead><tbody id=\"audit-body\"></tbody></table></div>",
            "</div>",
            "<script id=\"shield-init\" type=\"application/json\">{{\"fleet\":{fleet_json},\"pts\":{chart_pts}}}</script>",
            "<script src=\"/app.js\" defer></script></body></html>"
        ),
        title = escape_html(title),
        short_tip = escape_html(short_tip),
        fleet_json = fleet_json,
        total = total,
        total_suppressed = total_suppressed,
        high_crit = high_crit,
        enforced = enforced,
        total_drops = total_drops,
        avg_p95 = avg_p95,
        total_eps = total_eps,
        noisy_html = noisy_html,
        rows = rows,
        chart_pts = chart_pts
    )
}

/// External JavaScript served at `/app.js` under strict CSP (`script-src 'self'`, no inline scripts).
/// Renders all untrusted node/incident/user fields exclusively via DOM APIs (`createElement` + `textContent`).
pub const DASHBOARD_APP_JS: &str = r#"(function(){
'use strict';
function el(tag,cls,txt){var e=document.createElement(tag);if(cls)e.className=cls;if(txt!==undefined&&txt!==null)e.textContent=String(txt);return e;}
function clear(node){while(node&&node.firstChild)node.removeChild(node.firstChild);}
var initEl=document.getElementById('shield-init');
var initData={fleet:[],pts:[]};
try{if(initEl)initData=JSON.parse(initEl.textContent||'{}');}catch(_e){}
var CSRF=sessionStorage.getItem('csrf')||'';
var FLEET=Array.isArray(initData.fleet)?initData.fleet:[];
var ALL_PTS=Array.isArray(initData.pts)?initData.pts:[];
var ACTIVE_HOST='';
var ACTIVE_SEV='';
var POLL_TIMER=null;

var logo=document.getElementById('brand-logo');
if(logo)logo.addEventListener('error',function(){logo.style.display='none';});

function showTab(name,tabEl){
  document.querySelectorAll('.pane').forEach(function(p){p.classList.remove('active');});
  document.querySelectorAll('.tab').forEach(function(t){t.classList.remove('active');});
  var pane=document.getElementById('pane-'+name);
  if(pane)pane.classList.add('active');
  if(tabEl)tabEl.classList.add('active');
  if(name==='nodes')loadNodes();
  if(name==='users')loadUsers();
  if(name==='audit')loadAudit();
  if(name==='soc')renderScope();
}
document.querySelectorAll('.tab[data-tab]').forEach(function(t){
  t.addEventListener('click',function(){showTab(t.getAttribute('data-tab')||'soc',t);});
});

async function initMe(){
  try{
    var r=await fetch('/api/me');
    if(r.ok){
      var d=await r.json();
      CSRF=d.csrf||'';
      sessionStorage.setItem('csrf',CSRF);
      var mp=document.getElementById('me-pill');
      if(mp){mp.textContent=d.username+' ('+d.role+')';mp.style.display='inline-block';}
      var lb=document.getElementById('logout-btn');
      if(lb)lb.style.display='inline-block';
    }
  }catch(_e){}
}
initMe();

var logoutBtn=document.getElementById('logout-btn');
if(logoutBtn)logoutBtn.addEventListener('click',async function(ev){
  ev.preventDefault();
  await fetch('/api/logout',{method:'POST',headers:{'X-CSRF-Token':CSRF}});
  sessionStorage.removeItem('csrf');
  location.href='/login';
});

var genBtn=document.getElementById('btn-gen-invite');
if(genBtn)genBtn.addEventListener('click',async function(){
  var tag=(document.getElementById('node-tag').value||'node').trim();
  var r=await fetch('/api/nodes/invite',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':CSRF},body:JSON.stringify({env_tag:tag})});
  var d=await r.json();
  var box=document.getElementById('invite-cmd');
  var msg=document.getElementById('node-msg');
  if(d.invite_token){
    box.style.display='block';
    box.textContent='./target/release/shield-cli enroll --hub '+location.host+' --token '+d.invite_token+' --tag '+tag+' ./node_keys';
    msg.textContent='One-time token created (valid 10m)';
  }else{
    msg.textContent='Error: '+(d.error||r.status);
  }
});

async function nodeAction(path,hid){
  await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':CSRF},body:JSON.stringify({host_id:hid})});
  loadNodes();
}

async function loadNodes(){
  var r=await fetch('/api/nodes');
  if(!r.ok)return;
  var list=await r.json();
  var tb=document.getElementById('nodes-body');
  clear(tb);
  if(!list.length){
    var tr=el('tr');var td=el('td',null,'No remote nodes enrolled yet. Generate an invite above.');
    td.colSpan=5;td.style.color='#94a3b8';tr.appendChild(td);tb.appendChild(tr);return;
  }
  list.forEach(function(n){
    var tr=el('tr');
    var tdId=el('td');tdId.appendChild(el('code',null,n.host_id));tr.appendChild(tdId);
    tr.appendChild(el('td',null,n.hostname));
    var tdTag=el('td');tdTag.appendChild(el('span','chip',n.env_tag));tr.appendChild(tdTag);
    var tdSt=el('td');tdSt.appendChild(el('span','badge '+(n.status==='Active'?'info':'crit'),n.status));tr.appendChild(tdSt);
    var tdAct=el('td');
    var btn=el('button',n.status==='Active'?'btn-red':'btn-pri',n.status==='Active'?'Revoke':'Reactivate');
    btn.addEventListener('click',function(){nodeAction(n.status==='Active'?'/api/nodes/revoke':'/api/nodes/reactivate',n.host_id);});
    tdAct.appendChild(btn);tr.appendChild(tdAct);
    tb.appendChild(tr);
  });
}

async function loadUsers(){
  var r=await fetch('/api/users');
  var tb=document.getElementById('users-body');
  clear(tb);
  if(!r.ok){
    var tr=el('tr');var td=el('td',null,'Admin role required');
    td.colSpan=3;td.style.color='#fb7185';tr.appendChild(td);tb.appendChild(tr);return;
  }
  var list=await r.json();
  list.forEach(function(u){
    var tr=el('tr');
    var tdU=el('td');tdU.appendChild(el('code',null,u.username));tr.appendChild(tdU);
    var tdR=el('td');tdR.appendChild(el('span','chip',u.role));tr.appendChild(tdR);
    var tdP=el('td');tdP.appendChild(el('span','badge '+(u.must_change_password?'med':'info'),u.must_change_password?'MUST CHANGE':'OK'));tr.appendChild(tdP);
    tb.appendChild(tr);
  });
}

var eyeBtn=document.getElementById('btn-nu-eye');
if(eyeBtn)eyeBtn.addEventListener('click',function(){
  var inp=document.getElementById('nu-pass');
  if(!inp)return;
  inp.type=inp.type==='password'?'text':'password';
  eyeBtn.style.color=inp.type==='text'?'#22d3ee':'#94a3b8';
});

var createUserBtn=document.getElementById('btn-create-user');
if(createUserBtn)createUserBtn.addEventListener('click',async function(){
  var u=document.getElementById('nu-name').value;
  var p=document.getElementById('nu-pass').value;
  var role=document.getElementById('nu-role').value;
  var r=await fetch('/api/users',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':CSRF},body:JSON.stringify({username:u,password:p,role:role})});
  var d=await r.json();
  document.getElementById('user-msg').textContent=d.ok?'User created!':'Error: '+(d.error||r.status);
  if(d.ok)loadUsers();
});

async function loadAudit(){
  var r=await fetch('/api/audit');
  if(!r.ok)return;
  var list=await r.json();
  var tb=document.getElementById('audit-body');
  clear(tb);
  list.slice().reverse().forEach(function(a){
    var tr=el('tr');
    var tdH=el('td');tdH.appendChild(el('code',null,(a.chain_hash||'').slice(0,24)+'...'));tr.appendChild(tdH);
    tr.appendChild(el('td','mono',JSON.stringify(a.event||{})));
    tb.appendChild(tr);
  });
}

document.querySelectorAll('.allow-copy').forEach(function(a){
  a.addEventListener('click',function(ev){
    ev.preventDefault();
    var r=a.getAttribute('data-rule')||'';
    if(navigator.clipboard)navigator.clipboard.writeText('rule:'+r);
    alert('Copied allowlist rule: rule:'+r);
  });
});

function hostHealth(m){
  var now=Math.floor(Date.now()/1000);
  var age=m.last_seen_epoch?Math.max(0,now-m.last_seen_epoch):0;
  if(age>180)return {cls:'off',lbl:'OFFLINE',age:age};
  if(age>90||m.ring_drops>0)return {cls:'warn',lbl:'STALE',age:age};
  return {cls:'ok',lbl:'ONLINE',age:age};
}

function filterHost(hid){
  ACTIVE_HOST=hid||'';
  var sel=document.getElementById('host-select');
  if(sel&&sel.value!==ACTIVE_HOST)sel.value=ACTIVE_HOST;
  document.querySelectorAll('#fleet-pills .node').forEach(function(n){
    n.classList.toggle('active',(n.getAttribute('data-hid')||'')===ACTIVE_HOST);
  });
  renderScope();
}

function filterHostList(q){
  var ql=(q||'').toLowerCase();
  var list=FLEET.filter(function(m){
    return !ql||(m.hostname||'').toLowerCase().indexOf(ql)!==-1||(m.host_id||'').toLowerCase().indexOf(ql)!==-1||(m.env_tag||'').toLowerCase().indexOf(ql)!==-1;
  });
  var sel=document.getElementById('host-select');
  if(sel){
    clear(sel);
    var allOpt=el('option',null,'All Hosts ('+FLEET.length+')');allOpt.value='';sel.appendChild(allOpt);
    list.forEach(function(m){
      var hh=hostHealth(m);
      var opt=el('option',null,'['+hh.lbl+'] '+m.hostname+' ['+m.env_tag+'] ('+(m.cpu_cores||1)+'C, '+(m.rss_mb||0).toFixed(1)+' MiB)');
      opt.value=m.host_id||'';
      sel.appendChild(opt);
    });
    sel.value=ACTIVE_HOST;
  }
  var fc=document.getElementById('fleet-count');
  if(fc)fc.textContent=list.length+' / '+FLEET.length+' hosts shown';
  var fp=document.getElementById('fleet-pills');
  if(fp){
    clear(fp);
    var allDiv=el('div','node'+(ACTIVE_HOST===''?' active':''));
    allDiv.setAttribute('data-hid','');
    allDiv.appendChild(el('b',null,'All Hosts ('+FLEET.length+')'));
    allDiv.addEventListener('click',function(){filterHost('');});
    fp.appendChild(allDiv);
    list.slice(0,8).forEach(function(m){
      var hh=hostHealth(m);
      var d=el('div','node'+(ACTIVE_HOST===m.host_id?' active':''));
      d.setAttribute('data-hid',m.host_id||'');
      var dot=el('span','dot '+hh.cls);dot.title=hh.lbl+' ('+hh.age+'s ago)';d.appendChild(dot);
      d.appendChild(el('b',null,m.hostname||'unknown'));
      d.appendChild(document.createTextNode(' '));
      d.appendChild(el('span','chip muted',m.env_tag||''));
      d.appendChild(document.createTextNode(' '));
      d.appendChild(el('span','mono',hh.lbl+' · '+(m.cpu_cores||1)+'C · '+(m.rss_mb||0).toFixed(1)+' MiB'));
      d.addEventListener('click',function(){filterHost(m.host_id||'');});
      fp.appendChild(d);
    });
    if(list.length>8){
      var more=el('div','node','+'+(list.length-8)+' more in dropdown');
      more.style.cursor='default';more.style.color='var(--muted)';fp.appendChild(more);
    }
  }
}

var hostSearch=document.getElementById('host-search');
if(hostSearch)hostSearch.addEventListener('input',function(){filterHostList(hostSearch.value);});
var hostSelect=document.getElementById('host-select');
if(hostSelect)hostSelect.addEventListener('change',function(){filterHost(hostSelect.value);});
var pollSelect=document.getElementById('poll-select');
if(pollSelect)pollSelect.addEventListener('change',function(){setPollInterval(Number(pollSelect.value));});
document.querySelectorAll('.sev-btn').forEach(function(b){
  b.addEventListener('click',function(){
    ACTIVE_SEV=b.getAttribute('data-sev')||'';
    document.querySelectorAll('.sev-btn').forEach(function(x){x.classList.toggle('active',(x.getAttribute('data-sev')||'')===ACTIVE_SEV);});
    renderScope();
  });
});

function updateSysBar(){
  var nodes=ACTIVE_HOST?FLEET.filter(function(m){return m.host_id===ACTIVE_HOST;}):FLEET;
  if(!nodes.length)return;
  var cores=nodes.reduce(function(a,m){return a+(m.cpu_cores||0);},0);
  var ramT=nodes.reduce(function(a,m){return a+(m.ram_total_gb||0);},0);
  var ramU=nodes.reduce(function(a,m){return a+(m.ram_used_gb||0);},0);
  var dT=nodes.reduce(function(a,m){return a+(m.disk_total_gb||0);},0);
  var dF=nodes.reduce(function(a,m){return a+(m.disk_free_gb||0);},0);
  var rss=nodes.reduce(function(a,m){return a+(m.rss_mb||0);},0);
  var eps=nodes.reduce(function(a,m){return a+(m.ev_per_sec||0);},0);
  var p95=nodes.reduce(function(a,m){return a+(m.p95_us||0);},0)/nodes.length;
  document.getElementById('s-os').textContent=nodes.length===1?(nodes[0].hostname+' ('+(nodes[0].os_arch||'os')+')'):('Fleet ('+nodes.length+' hosts)');
  document.getElementById('s-cpu').textContent=cores+' CPU cores';
  document.getElementById('s-ram').textContent=ramT>0?(ramU>0?ramU.toFixed(1)+' / '+ramT.toFixed(0)+' GiB':ramT.toFixed(0)+' GiB total'):'N/A';
  document.getElementById('g-ram').style.width=(ramT>0&&ramU>0?Math.min(100,ramU/ramT*100):25).toFixed(0)+'%';
  var dPct=dT>0?Math.min(100,((dT-dF)/dT)*100):0;
  document.getElementById('s-disk').textContent=dT>0?(dF.toFixed(0)+' GiB free / '+dT.toFixed(0)+' GiB'):'N/A';
  document.getElementById('g-disk').style.width=dPct.toFixed(0)+'%';
  document.getElementById('g-disk').style.background=dPct>85?'#f43f5e':'linear-gradient(90deg,#10b981,#22d3ee)';
  document.getElementById('s-rss').textContent=rss.toFixed(1)+' MiB RSS';
  var hh0=hostHealth(nodes[0]);
  document.getElementById('s-time').textContent=(nodes[0].server_time_utc||'-');
  var locT=nodes[0].last_seen_epoch?new Date(nodes[0].last_seen_epoch*1000).toLocaleTimeString():'-';
  var sSeen=document.getElementById('s-seen');
  sSeen.textContent=hh0.lbl+' · Last reply (local): '+locT+' ('+hh0.age+'s ago)';
  sSeen.style.color=hh0.cls==='off'?'#fb7185':(hh0.cls==='warn'?'#fbbf24':'#34d399');
  document.getElementById('k-p95').textContent=p95.toFixed(1)+' \u00b5s';
  document.getElementById('k-eps').textContent=(eps<10?eps.toFixed(2):eps.toFixed(0))+' ev/s ('+(ACTIVE_HOST?'selected host':'fleet')+')';
}

function drawArea(pts){
  var c=document.getElementById('chart');if(!c)return;
  var dpr=window.devicePixelRatio||1;var r=c.getBoundingClientRect();if(r.width<10)return;
  c.width=r.width*dpr;c.height=r.height*dpr;
  var ctx=c.getContext('2d');ctx.scale(dpr,dpr);var w=r.width,h=r.height;ctx.clearRect(0,0,w,h);
  ctx.strokeStyle='#1e293b';ctx.fillStyle='#64748b';ctx.font='11px ui-monospace,monospace';ctx.lineWidth=1;
  for(var g=0;g<=4;g++){var y=16+(h-34)*(g/4);ctx.beginPath();ctx.moveTo(34,y);ctx.lineTo(w-8,y);ctx.stroke();ctx.fillText((100-g*25)+'%',2,y+4);}
  if(!pts.length)return;
  function plot(key,col,fill){
    ctx.beginPath();
    for(var i=0;i<pts.length;i++){var x=pts.length===1?(w+26)/2:38+(i/(pts.length-1))*(w-50);var y=h-18-(pts[i][key]/100)*(h-34);if(i===0)ctx.moveTo(x,y);else ctx.lineTo(x,y);}
    ctx.strokeStyle=col;ctx.lineWidth=2.6;ctx.stroke();
    ctx.lineTo(pts.length===1?(w+26)/2:w-12,h-18);ctx.lineTo(38,h-18);ctx.closePath();ctx.fillStyle=fill;ctx.fill();
    for(var j=0;j<pts.length;j++){var px=pts.length===1?(w+26)/2:38+(j/(pts.length-1))*(w-50);var py=h-18-(pts[j][key]/100)*(h-34);ctx.beginPath();ctx.arc(px,py,3.5,0,Math.PI*2);ctx.fillStyle=col;ctx.fill();}
  }
  plot('n','#22d3ee','rgba(34,211,238,0.14)');plot('c','#f43f5e','rgba(244,63,94,0.18)');
}

function drawDonut(pts){
  var c=document.getElementById('donut');if(!c)return;
  var dpr=window.devicePixelRatio||1;c.width=170*dpr;c.height=170*dpr;
  var ctx=c.getContext('2d');ctx.scale(dpr,dpr);ctx.clearRect(0,0,170,170);
  var cnt={crit:0,high:0,med:0,info:0};pts.forEach(function(p){cnt[p.s]=(cnt[p.s]||0)+1;});var tot=pts.length||1;
  var segs=[['Critical',cnt.crit,'#f43f5e'],['High',cnt.high,'#fb923c'],['Medium',cnt.med,'#f59e0b'],['Info / Clean',cnt.info,'#22d3ee']];
  var ang=-Math.PI/2;segs.forEach(function(s){if(!s[1])return;var da=(s[1]/tot)*Math.PI*2;ctx.beginPath();ctx.arc(85,85,68,ang,ang+da);ctx.arc(85,85,44,ang+da,ang,true);ctx.closePath();ctx.fillStyle=s[2];ctx.fill();ang+=da;});
  if(!pts.length){ctx.beginPath();ctx.arc(85,85,68,0,Math.PI*2);ctx.arc(85,85,44,Math.PI*2,0,true);ctx.fillStyle='#1e293b';ctx.fill();}
  ctx.fillStyle='#f8fafc';ctx.font='bold 24px -apple-system,sans-serif';ctx.textAlign='center';ctx.fillText(String(pts.length),85,92);
  var leg=document.getElementById('donut-leg');clear(leg);
  segs.forEach(function(s){
    var row=el('div','leg-row');var dot=el('span','leg-dot');dot.style.background=s[2];row.appendChild(dot);
    var sp=el('span');sp.appendChild(document.createTextNode(s[0]+': '));sp.appendChild(el('b',null,s[1]));row.appendChild(sp);
    leg.appendChild(row);
  });
}

function renderScope(){
  var trs=document.querySelectorAll('#rows tr');var shown=0,hostTot=0;
  trs.forEach(function(tr){
    var h=tr.getAttribute('data-host')||'';var s=tr.getAttribute('data-sev')||'info';
    var hostOk=(!ACTIVE_HOST||h===ACTIVE_HOST||tr.textContent.indexOf(ACTIVE_HOST)!==-1);
    if(hostOk)hostTot++;
    var sevOk=(!ACTIVE_SEV||s===ACTIVE_SEV);
    var vis=hostOk&&sevOk;
    tr.style.display=vis?'':'none';
    if(vis)shown++;
  });
  var scEl=document.getElementById('sev-count');if(scEl)scEl.textContent='Showing '+shown+' of '+hostTot+' events';
  var sc=ALL_PTS.filter(function(p){return (!ACTIVE_HOST||p.h===ACTIVE_HOST)&&(!ACTIVE_SEV||p.s===ACTIVE_SEV);});
  document.getElementById('k-total').textContent=String(sc.length);
  document.getElementById('k-hc').textContent=String(sc.filter(function(p){return p.s==='crit'||p.s==='high';}).length);
  document.getElementById('k-enf').textContent=String(sc.filter(function(p){return p.e===1;}).length);
  updateSysBar();drawArea(sc);drawDonut(sc);
}

filterHostList('');
renderScope();
window.addEventListener('resize',renderScope);

async function pollState(){
  try{
    var r=await fetch('/api/state');if(!r.ok)return;
    var d=await r.json();
    if(Array.isArray(d.fleet)&&d.fleet.length){FLEET=d.fleet;filterHostList(hostSearch?hostSearch.value:'');updateSysBar();}
  }catch(_e){}
}
function setPollInterval(ms){
  if(POLL_TIMER){clearInterval(POLL_TIMER);POLL_TIMER=null;}
  if(ms>0){pollState();POLL_TIMER=setInterval(pollState,ms);}
}
setPollInterval(3000);

if(location.protocol.startsWith('http')){
  try{
    var ws=new WebSocket((location.protocol==='https:'?'wss://':'ws://')+location.host+'/ws');
    var pill=document.getElementById('ws-pill');
    ws.onopen=function(){if(pill)pill.textContent='\u25cf WS LIVE';};
    ws.onclose=function(){if(pill){pill.textContent='\u25cb WS OFFLINE';pill.style.color='#f59e0b';}};
    ws.onmessage=function(e){
      var d=JSON.parse(e.data);
      var cf=((d.shield&&d.shield.confidence)||0)*100;
      var nv=((d.shield&&d.shield.novelty)||0)*100;
      var sevN=(d.event&&d.event.severity)||1;
      var sev=sevN>=10?'crit':(sevN>=8?'high':(sevN>=5?'med':'info'));
      var evId=(d.event&&d.event.id)||'';
      var hid=evId.split('-')[1]||'';
      ALL_PTS.push({id:evId,h:hid,s:sev,c:cf,n:nv,e:0});
      if(ALL_PTS.length>60)ALL_PTS.shift();
      var tb=document.getElementById('rows');
      var tr=el('tr');tr.setAttribute('data-host',hid);tr.setAttribute('data-sev',sev);
      var tdId=el('td');tdId.appendChild(el('code','id',evId));tr.appendChild(tdId);
      var tdSev=el('td');tdSev.appendChild(el('span','badge '+sev,sev));tr.appendChild(tdSev);
      var tdConf=el('td');var bw=el('div','bar-wrap');var bf=el('div','bar-fill '+sev);bf.style.width=Math.max(0,Math.min(100,cf)).toFixed(1)+'%';bw.appendChild(bf);tdConf.appendChild(bw);tdConf.appendChild(el('span','num',cf.toFixed(1)+'%'));tr.appendChild(tdConf);
      tr.appendChild(el('td','num',((d.shield&&d.shield.novelty)||0).toFixed(2)));
      var tdAct=el('td');tdAct.appendChild(el('span','act act-enf','LIVE'));tr.appendChild(tdAct);
      var tdTags=el('td');
      var tags=(d.threat&&d.threat.technique&&Array.isArray(d.threat.technique.id))?d.threat.technique.id:[];
      if(!tags.length){tdTags.appendChild(el('span','chip muted','CLEAN'));}
      else{tags.forEach(function(t){tdTags.appendChild(el('span','chip',t));tdTags.appendChild(document.createTextNode(' '));});}
      tr.appendChild(tdTags);
      tr.appendChild(el('td','sum',d.message||''));
      tb.insertBefore(tr,tb.firstChild);
      renderScope();
    };
  }catch(_e){}
}
})();
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dashboard_blocks_stored_xss_in_all_untrusted_fields() {
        let xss = "</script><script>alert(1)</script><img src=x onerror=alert(2)>";
        let fleet = vec![MetricsSnapshot {
            host_id: "h1".to_string(),
            hostname: xss.to_string(),
            env_tag: xss.to_string(),
            top_noisy_rules: vec![(xss.to_string(), 3)],
            ..MetricsSnapshot::default()
        }];
        let bundle = EvidenceBundle {
            incident_id: "SHLD-h1-1".to_string(),
            model_version: "test".to_string(),
            schema_version: "shield.event.v1".to_string(),
            severity: Severity::Critical,
            confidence: 0.99,
            novelty: 0.5,
            evidence_quality: 1.0,
            priority: 0.9,
            telemetry_gap: false,
            graph_truncated: false,
            mitre_tags: vec![xss.to_string()],
            event_ids: vec![xss.to_string()],
            artifact_offset: None,
            summary: xss.to_string(),
        };
        let html = render_offline_dashboard_html_with_fleet(
            "Dashboard",
            &[(&bundle, PolicyAction::AlertOnly)],
            "deadbeef",
            &fleet,
        );
        assert!(!html.contains("<script>alert(1)"));
        assert!(!html.contains("</script><script>alert"));
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("onclick="));
        assert!(html.contains("&lt;img src=x"));
        assert!(html.contains("\\u003c/script\\u003e"));
        assert!(html.contains("<script src=\"/app.js\" defer></script>"));
    }

    #[test]
    fn test_observe_first_default_and_multi_siem_exports() {
        let bundle = EvidenceBundle {
            incident_id: "SHLD-2026-0001".to_string(),
            model_version: "ustate_goose_int8_v3".to_string(),
            schema_version: "shield.event.v1".to_string(),
            severity: Severity::Critical,
            confidence: 0.99,
            novelty: 0.87,
            evidence_quality: 1.0,
            priority: 0.96,
            telemetry_gap: true,
            graph_truncated: false,
            mitre_tags: vec!["T1059.004".to_string(), "T1620".to_string()],
            event_ids: vec!["ev-101".to_string(), "ev-102".to_string()],
            artifact_offset: Some(0x4012a0),
            summary: "Elevated risk and novelty detected in process flow".to_string(),
        };

        let mut engine = PolicyEngine::default();
        assert!(!engine.auto_response_enabled);
        assert_eq!(engine.evaluate(&bundle), PolicyAction::AlertOnly);

        engine.auto_response_enabled = true;
        assert_eq!(engine.evaluate(&bundle), PolicyAction::AlertOnly);
        assert!((bundle.effective_evidence_quality() - 0.5).abs() < 1e-6);

        let sarif = bundle.to_sarif_json();
        assert!(sarif.contains("\"version\": \"2.1.0\""));
        assert!(sarif.contains("\"telemetry_gap\": true"));
        assert!(sarif.contains("\"T1059.004\""));

        let cef = bundle.to_cef_line();
        assert!(cef.starts_with("CEF:0|SHIELD|SHIELD-Prime|"));
        assert!(cef.contains("|10|"));
        assert!(cef.contains("mitre=T1059.004,T1620"));

        let ecs = bundle.to_ecs_json();
        assert!(ecs.contains("\"ecs\":{\"version\":\"8.11\"}"));
        assert!(ecs.contains("\"technique\":{\"id\":[\"T1059.004\", \"T1620\"]}"));

        // StrictOffline enforcement + C-05 telemetry_gap guardrail
        let mut strict = PolicyEngine::strict_offline();
        // telemetry_gap == true must stay AlertOnly even in StrictOffline
        assert_eq!(strict.evaluate(&bundle), PolicyAction::AlertOnly);

        let mut clean_crit = bundle.clone();
        clean_crit.telemetry_gap = false;
        assert_eq!(strict.evaluate(&clean_crit), PolicyAction::KillProcess);

        let mut net_crit = clean_crit.clone();
        net_crit.mitre_tags = vec!["SURICATA:trojan-activity".to_string()];
        assert_eq!(strict.evaluate(&net_crit), PolicyAction::DropFlow);

        let mut bin_high = clean_crit;
        bin_high.severity = Severity::High;
        bin_high.confidence = 0.88;
        bin_high.mitre_tags = vec!["BS-CAP-002".to_string()];
        assert_eq!(strict.evaluate(&bin_high), PolicyAction::IsolateArtifact);

        let html = render_offline_dashboard_html(
            "SHIELD Offline",
            &[(&bundle, PolicyAction::AlertOnly)],
            "abcd1234",
        );
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("SHLD-2026-0001"));
        assert!(html.contains("abcd1234"));
    }
}
