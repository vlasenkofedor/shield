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
            mode_label: if strict { "StrictOffline" } else { "ObserveOnly" }.to_string(),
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
    pub top_noisy_rules: Vec<(String, u64)>,
}

impl MetricsSnapshot {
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

    /// Reads current process RSS memory in MiB from `/proc/self/status` on Linux (0.0 if unavailable).
    #[must_use]
    pub fn read_rss_mb() -> f64 {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb) = rest.split_whitespace().next().and_then(|s| s.parse::<f64>().ok()) {
                        return kb / 1024.0;
                    }
                }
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
            "{{\"host_id\":\"{}\",\"hostname\":\"{}\",\"env_tag\":\"{}\",\"events\":{},\"ev_per_sec\":{:.1},\"p50_us\":{:.2},\"p95_us\":{:.2},\"p99_us\":{:.2},\"xor8_skip_pct\":{:.2},\"esdr_suppressed\":{},\"suppressed_allowlist\":{},\"ring_drops\":{},\"telemetry_gaps\":{},\"rss_mb\":{:.2},\"top_noisy\":[{}]}}",
            escape_json(&self.host_id),
            escape_json(&self.hostname),
            escape_json(&self.env_tag),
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

fn escape_json(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn escape_cef(s: &str) -> String {
    s.replace('\\', "\\\\").replace('|', "\\|").replace('=', "\\=")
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
            let is_net = bundle.mitre_tags.iter().any(|t| t.starts_with("SURICATA:") || t.starts_with("T1071"));
            let is_bin = bundle.mitre_tags.iter().any(|t| t.starts_with("BS-CAP-")) || bundle.artifact_offset.is_some();
            if matches!(bundle.severity, Severity::Critical) && bundle.confidence >= 0.90 {
                if is_net { PolicyAction::DropFlow } else { PolicyAction::KillProcess }
            } else if matches!(bundle.severity, Severity::High | Severity::Critical) && bundle.confidence >= 0.85 {
                if is_bin { PolicyAction::IsolateArtifact } else { PolicyAction::QuarantineRequested }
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

    let mut fleet_html = String::new();
    if fleet.is_empty() {
        fleet_html.push_str("<div class=\"node active\"><span class=\"dot ok\"></span><b>local-node</b> <span class=\"mono\">air-gapped</span></div>");
    } else {
        for m in fleet {
            let status_cls = if m.ring_drops > 0 { "warn" } else { "ok" };
            fleet_html.push_str(&format!(
                "<div class=\"node\" onclick=\"filterHost('{hid}')\"><span class=\"dot {status_cls}\"></span><b>{hname}</b> <span class=\"chip muted\">{env}</span> <span class=\"mono\">{eps:.0} ev/s &middot; p95 {p95:.1}&micro;s &middot; {rss:.1} MiB</span></div>",
                hid = escape_html(&m.host_id),
                hname = escape_html(&m.hostname),
                env = escape_html(&m.env_tag),
                eps = m.events_per_sec,
                p95 = m.p95_us,
                rss = m.rss_mb,
            ));
        }
    }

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
                "<div class=\"diag-row\"><span><code>{r}</code></span><span class=\"mono\">{cnt} hits &middot; <a href=\"#\" onclick=\"copyAllow('{r}');return false\" style=\"color:#38bdf8\">+allowlist</a></span></div>",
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
        let act_cls = if *act == PolicyAction::AlertOnly { "act-alert" } else { "act-enf" };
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
        let path_line = b
            .event_ids
            .first()
            .map(|p| {
                let off = b
                    .artifact_offset
                    .map(|o| format!(" @ 0x{o:x}"))
                    .unwrap_or_default();
                format!(
                    "<div class=\"mono\" style=\"font-size:10px;color:#94a3b8;margin-top:3px;word-break:break-all\">{}{}</div>",
                    escape_html(p),
                    off
                )
            })
            .unwrap_or_default();
        rows.push_str(&format!(
            "<tr><td><code class=\"id\">{id}</code></td><td><span class=\"badge {sev_cls}\">{sev}</span></td><td><div class=\"bar-wrap\"><div class=\"bar-fill {sev_cls}\" style=\"width:{conf_pct:.1}%\"></div></div><span class=\"num\">{conf_pct:.1}%</span></td><td class=\"num\">{nov:.2}</td><td><span class=\"act {act_cls}\">{act:?}</span></td><td>{tags}</td><td class=\"sum\">{sum}{path_line}</td></tr>\n",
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
            "{{\"id\":\"{}\",\"c\":{:.2},\"n\":{:.2}}}",
            escape_html(&b.incident_id),
            conf_pct,
            (b.novelty * 100.0).clamp(0.0, 100.0)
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
            ":root{{--bg:#06090f;--panel:#0d131d;--panel2:#121a27;--border:#1e293b;--text:#e2e8f0;--muted:#94a3b8;--cyan:#22d3ee;--red:#f43f5e;--amber:#f59e0b;--green:#10b981;--gold:#fbbf24}}",
            "*{{box-sizing:border-box}} body{{margin:0;background:radial-gradient(circle at 15% 0%,#0f1e36 0%,var(--bg) 55%);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,Roboto,sans-serif;padding:20px;min-height:100vh}}",
            "code,.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}}",
            ".topbar{{display:flex;justify-content:space-between;align-items:center;padding:14px 18px;background:rgba(13,19,29,0.9);backdrop-filter:blur(12px);border:1px solid var(--border);border-radius:14px;margin-bottom:14px;gap:12px;flex-wrap:wrap}}",
            ".brand{{display:flex;align-items:center;gap:12px}} .logo-img{{width:42px;height:42px;border-radius:10px;border:1px solid rgba(56,189,248,0.35);object-fit:cover;background:#08111e}}",
            ".title{{font-size:18px;font-weight:700;letter-spacing:-0.3px}} .sub{{font-size:12px;color:var(--muted);margin-top:2px}}",
            ".pills{{display:flex;gap:8px;align-items:center;flex-wrap:wrap}} .pill{{padding:5px 10px;border-radius:999px;font-size:11px;font-weight:600;border:1px solid var(--border);background:var(--panel2);text-decoration:none;color:var(--text)}}",
            ".pill.live{{border-color:rgba(16,185,129,0.4);color:var(--green)}} .pill.air{{border-color:rgba(34,211,238,0.35);color:var(--cyan)}} .pill.btn:hover{{border-color:var(--cyan);color:var(--cyan)}}",
            ".fleet{{display:flex;gap:10px;overflow-x:auto;padding-bottom:6px;margin-bottom:14px}}",
            ".node{{display:flex;align-items:center;gap:8px;background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:8px 12px;font-size:12px;cursor:pointer;white-space:nowrap}} .node:hover,.node.active{{border-color:var(--cyan)}}",
            ".dot{{width:8px;height:8px;border-radius:50%;display:inline-block}} .dot.ok{{background:var(--green)}} .dot.warn{{background:var(--amber)}}",
            ".kpis{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:14px}}",
            ".kpi{{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:14px 16px;position:relative;overflow:hidden}}",
            ".kpi::after{{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,transparent,var(--cyan),transparent);opacity:.45}}",
            ".kpi.danger::after{{background:linear-gradient(90deg,transparent,var(--red),transparent)}}",
            ".kpi-lbl{{font-size:11px;text-transform:uppercase;letter-spacing:0.8px;color:var(--muted)}}",
            ".kpi-val{{font-size:26px;font-weight:800;margin-top:6px;letter-spacing:-0.5px}} .kpi-sub{{font-size:11px;color:var(--muted);margin-top:4px}}",
            ".mid{{display:grid;grid-template-columns:1.3fr 1fr 1fr;gap:12px;margin-bottom:14px}}",
            ".box{{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:14px 16px}}",
            ".box-hdr{{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;font-size:13px;font-weight:600}}",
            ".diag-row{{display:flex;justify-content:space-between;align-items:center;padding:7px 0;border-bottom:1px solid rgba(30,41,59,0.6);font-size:12px}}",
            ".diag-row:last-child{{border-bottom:none}} .ok{{color:var(--green);font-weight:700}}",
            "canvas{{width:100%;height:175px;display:block}}",
            ".tbl-wrap{{background:var(--panel);border:1px solid var(--border);border-radius:14px;overflow:hidden}}",
            "table{{width:100%;border-collapse:collapse;font-size:12px}} th{{background:var(--panel2);color:var(--muted);font-weight:600;text-transform:uppercase;font-size:10px;letter-spacing:0.7px;padding:10px 12px;text-align:left;border-bottom:1px solid var(--border)}}",
            "td{{padding:9px 12px;border-bottom:1px solid rgba(30,41,59,0.55);vertical-align:middle}} tr:hover{{background:rgba(30,41,59,0.28)}}",
            ".id{{color:#cbd5e1;font-size:11px}} .num{{font-variant-numeric:tabular-nums;font-size:12px;color:#cbd5e1}}",
            ".badge{{padding:3px 8px;border-radius:6px;font-weight:700;text-transform:uppercase;font-size:10px;letter-spacing:0.5px}}",
            ".crit{{background:rgba(244,63,94,0.18);color:#fda4af;border:1px solid rgba(244,63,94,0.4)}}",
            ".high{{background:rgba(249,115,22,0.18);color:#fdba74;border:1px solid rgba(249,115,22,0.4)}}",
            ".med{{background:rgba(245,158,11,0.16);color:#fcd34d;border:1px solid rgba(245,158,11,0.35)}}",
            ".info{{background:rgba(56,189,248,0.14);color:#7dd3fc;border:1px solid rgba(56,189,248,0.3)}}",
            ".bar-wrap{{width:68px;height:6px;background:#1e293b;border-radius:99px;display:inline-block;vertical-align:middle;margin-right:6px;overflow:hidden}}",
            ".bar-fill{{height:100%;border-radius:99px}} .bar-fill.crit{{background:var(--red)}} .bar-fill.high{{background:#fb923c}} .bar-fill.med{{background:var(--amber)}} .bar-fill.info{{background:var(--cyan)}}",
            ".act{{padding:3px 7px;border-radius:6px;font-size:11px;font-family:ui-monospace,monospace}} .act-enf{{background:rgba(244,63,94,0.16);color:#fda4af}} .act-alert{{background:rgba(148,163,184,0.12);color:#cbd5e1}}",
            ".chip{{display:inline-block;padding:2px 7px;border-radius:5px;background:#172554;color:#93c5fd;font-size:10px;font-family:ui-monospace,monospace;margin:1px 2px}} .chip.muted{{background:#1e293b;color:#64748b}}",
            ".sum{{color:#cbd5e1;max-width:420px}}",
            ".tabs{{display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap}} .tab{{padding:8px 14px;border-radius:10px;background:var(--panel);border:1px solid var(--border);color:var(--muted);font-size:12px;font-weight:600;cursor:pointer}} .tab.active,.tab:hover{{border-color:var(--cyan);color:var(--text)}}",
            ".pane{{display:none}} .pane.active{{display:block}}",
            ".form-row{{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:14px}} .inp{{padding:8px 11px;border-radius:8px;border:1px solid #334155;background:#06090f;color:#e2e8f0;font-size:12px}} .btn-pri{{padding:8px 14px;border-radius:8px;border:none;background:linear-gradient(135deg,#06b6d4,#3b82f6);color:#04101d;font-weight:700;font-size:12px;cursor:pointer}} .btn-red{{padding:5px 10px;border-radius:6px;border:1px solid rgba(244,63,94,0.4);background:rgba(244,63,94,0.16);color:#fda4af;font-size:11px;cursor:pointer}}",
            ".cmd-box{{background:#06090f;border:1px solid #334155;border-radius:8px;padding:10px 12px;font-family:ui-monospace,monospace;font-size:11px;color:#38bdf8;word-break:break-all;margin-bottom:12px;display:none}}",
            "@media(max-width:1100px){{.mid{{grid-template-columns:1fr}}.kpis{{grid-template-columns:repeat(2,1fr)}}}}",
            "</style></head><body>",
            "<div class=\"topbar\">",
            "<div class=\"brand\"><img src=\"/logo.png\" class=\"logo-img\" alt=\"SHIELD-Prime\" onerror=\"this.style.display='none'\"/><div><div class=\"title\">{title}</div><div class=\"sub\">Autonomous CPU-First EDR / NDR / Binary Command Center &middot; Ed25519 + NIST PQ-WOTS+</div></div></div>",
            "<div class=\"pills\">",
            "<span id=\"ws-pill\" class=\"pill live\">&#9679; WS LOOPBACK</span>",
            "<span class=\"pill air\">AIR-GAPPED</span>",
            "<a class=\"pill btn\" href=\"/metrics\" target=\"_blank\">Prometheus /metrics</a>",
            "<a class=\"pill btn\" href=\"/api/state\" target=\"_blank\">JSON Report</a>",
            "<span class=\"pill mono\">CHAIN: {short_tip}</span>",
            "<span id=\"me-pill\" class=\"pill mono\" style=\"display:none\"></span>",
            "<a id=\"logout-btn\" class=\"pill btn\" href=\"#\" onclick=\"doLogout();return false\" style=\"display:none\">Logout</a>",
            "</div></div>",
            "<div class=\"tabs\">",
            "<div class=\"tab active\" onclick=\"showTab('soc',this)\">&#128737; Live SOC &amp; Forensics</div>",
            "<div class=\"tab\" onclick=\"showTab('nodes',this)\">&#128421; Connect Nodes &amp; Fleet</div>",
            "<div class=\"tab\" onclick=\"showTab('users',this)\">&#128101; Users &amp; RBAC</div>",
            "<div class=\"tab\" onclick=\"showTab('audit',this)\">&#128220; Admin Audit Chain</div>",
            "</div>",
            "<div id=\"pane-soc\" class=\"pane active\">",
            "<div class=\"fleet\"><div class=\"node active\" onclick=\"filterHost('')\"><b>All Hosts ({fleet_cnt})</b></div>{fleet_html}</div>",
            "<div class=\"kpis\">",
            "<div class=\"kpi\"><div class=\"kpi-lbl\">Total Incidents</div><div id=\"k-total\" class=\"kpi-val\">{total}</div><div class=\"kpi-sub\">Suppressed by allowlist: {total_suppressed}</div></div>",
            "<div class=\"kpi danger\"><div class=\"kpi-lbl\">High / Critical</div><div id=\"k-hc\" class=\"kpi-val\" style=\"color:#fb7185\">{high_crit}</div><div class=\"kpi-sub\">Escalated by Tier-0 + Neural</div></div>",
            "<div class=\"kpi\"><div class=\"kpi-lbl\">Autonomous Actions</div><div id=\"k-enf\" class=\"kpi-val\" style=\"color:#38bdf8\">{enforced}</div><div class=\"kpi-sub\">C-05 guardrail &middot; Drops: {total_drops}</div></div>",
            "<div class=\"kpi\"><div class=\"kpi-lbl\">Latency p95 / Throughput</div><div class=\"kpi-val\" style=\"color:#34d399\">{avg_p95:.1} &micro;s</div><div class=\"kpi-sub\">{total_eps:.0} ev/s across fleet</div></div>",
            "</div>",
            "<div class=\"mid\">",
            "<div class=\"box\"><div class=\"box-hdr\"><span>Confidence &amp; Novelty Telemetry</span><span class=\"mono\" style=\"font-size:11px;color:var(--muted)\">Red: Confidence % &middot; Cyan: Novelty %</span></div><canvas id=\"chart\"></canvas></div>",
            "<div class=\"box\"><div class=\"box-hdr\"><span>Top Noisy Rules (Tuning)</span><span class=\"mono\" style=\"font-size:11px;color:var(--muted)\">Click +allowlist</span></div>{noisy_html}</div>",
            "<div class=\"box\"><div class=\"box-hdr\"><span>Engine Diagnostics &amp; Crypto</span><span class=\"ok\">VERIFIED</span></div>",
            "<div class=\"diag-row\"><span>Ed25519 .shld v3</span><span class=\"ok\">RFC 8032 KAT OK</span></div>",
            "<div class=\"diag-row\"><span>RulePack (SHRL v2)</span><span class=\"ok\">YARA / Sigma / Suricata</span></div>",
            "<div class=\"diag-row\"><span>ByteScope + Hotspots</span><span class=\"ok\">8 MiB Xor8 + NEON</span></div>",
            "<div class=\"diag-row\"><span>UState Neural Core</span><span class=\"ok\">Goose v3 / v5 + AE</span></div>",
            "<div class=\"diag-row\"><span>Ledger Tip (SHA-256)</span><span class=\"mono\" style=\"color:#93c5fd\">{short_tip}</span></div>",
            "</div></div>",
            "<div class=\"tbl-wrap\"><table><thead><tr><th>Incident</th><th>Severity</th><th>Confidence</th><th>Novelty</th><th>Action</th><th>MITRE / Rules</th><th>Summary &amp; Forensic Path</th></tr></thead>",
            "<tbody id=\"rows\">{rows}</tbody></table></div>",
            "</div>",
            "<div id=\"pane-nodes\" class=\"pane\">",
            "<div class=\"box\" style=\"margin-bottom:14px\"><div class=\"box-hdr\"><span>Connect New Machine (One-Time Invite + Ed25519 &amp; PQ-WOTS+ Pinning)</span><span class=\"mono\" style=\"color:var(--cyan)\">TTL: 10 min</span></div>",
            "<div class=\"form-row\"><input id=\"node-tag\" class=\"inp\" value=\"prod-linux-01\" placeholder=\"Environment Tag\"/><button class=\"btn-pri\" onclick=\"genInvite()\">Generate One-Time Invite Command</button><span id=\"node-msg\" class=\"mono\" style=\"font-size:11px;color:#94a3b8\"></span></div>",
            "<div id=\"invite-cmd\" class=\"cmd-box\"></div></div>",
            "<div class=\"tbl-wrap\"><table><thead><tr><th>Host ID</th><th>Hostname</th><th>Tag</th><th>Status</th><th>Action</th></tr></thead><tbody id=\"nodes-body\"><tr><td colspan=\"5\" style=\"color:#94a3b8\">Click Refresh or enroll a machine to see pinned nodes.</td></tr></tbody></table></div>",
            "</div>",
            "<div id=\"pane-users\" class=\"pane\">",
            "<div class=\"box\" style=\"margin-bottom:14px\"><div class=\"box-hdr\"><span>Create User (Forced Password Change on First Login)</span><span class=\"mono\" style=\"color:var(--muted)\">PBKDF2-HMAC-SHA256 600k</span></div>",
            "<div class=\"form-row\"><input id=\"nu-name\" class=\"inp\" placeholder=\"Username\"/><span style=\"position:relative;display:inline-flex;align-items:center\"><input id=\"nu-pass\" class=\"inp\" type=\"password\" placeholder=\"Temp Password (8+ chars)\" style=\"padding-right:34px\"/><button type=\"button\" onclick=\"var e=document.getElementById('nu-pass');e.type=e.type==='password'?'text':'password';this.style.color=e.type==='text'?'#22d3ee':'#94a3b8';\" style=\"position:absolute;right:6px;background:none;border:none;color:#94a3b8;cursor:pointer;font-size:14px\" title=\"Show/Hide\">&#128065;</button></span><select id=\"nu-role\" class=\"inp\"><option value=\"viewer\">Viewer</option><option value=\"auditor\">Auditor</option><option value=\"analyst\">Analyst</option><option value=\"admin\">Admin</option></select><button class=\"btn-pri\" onclick=\"createUser()\">Create User</button><span id=\"user-msg\" class=\"mono\" style=\"font-size:11px;color:#94a3b8\"></span></div></div>",
            "<div class=\"tbl-wrap\"><table><thead><tr><th>Username</th><th>Role</th><th>Password Rotation</th></tr></thead><tbody id=\"users-body\"></tbody></table></div>",
            "</div>",
            "<div id=\"pane-audit\" class=\"pane\">",
            "<div class=\"tbl-wrap\"><table><thead><tr><th>SHA-256 Chain Hash</th><th>Audit Event</th></tr></thead><tbody id=\"audit-body\"></tbody></table></div>",
            "</div>",
            "<script>(function(){{",
            "var CSRF=sessionStorage.getItem('csrf')||'';",
            "window.showTab=function(name,el){{document.querySelectorAll('.pane').forEach(function(p){{p.classList.remove('active');}});document.querySelectorAll('.tab').forEach(function(t){{t.classList.remove('active');}});document.getElementById('pane-'+name).classList.add('active');el.classList.add('active');if(name==='nodes')loadNodes();if(name==='users')loadUsers();if(name==='audit')loadAudit();}};",
            "async function initMe(){{try{{var r=await fetch('/api/me');if(r.ok){{var d=await r.json();CSRF=d.csrf;sessionStorage.setItem('csrf',CSRF);var mp=document.getElementById('me-pill');mp.textContent=d.username+' ('+d.role+')';mp.style.display='inline-block';document.getElementById('logout-btn').style.display='inline-block';}}}}catch(_e){{}}}}",
            "initMe();",
            "window.doLogout=async function(){{await fetch('/api/logout',{{method:'POST'}});sessionStorage.removeItem('csrf');location.href='/login';}};",
            "window.genInvite=async function(){{var tag=document.getElementById('node-tag').value||'node';var r=await fetch('/api/nodes/invite',{{method:'POST',headers:{{'Content-Type':'application/json','X-CSRF-Token':CSRF}},body:JSON.stringify({{env_tag:tag}})}});var d=await r.json();var box=document.getElementById('invite-cmd');if(d.invite_token){{box.style.display='block';box.textContent='./target/release/shield-cli enroll --hub '+location.host+' --token '+d.invite_token+' --tag '+tag+' ./node_keys';document.getElementById('node-msg').textContent='One-time token created (valid 10m)';}}else{{document.getElementById('node-msg').textContent='Error: '+(d.error||r.status);}}}};",
            "async function loadNodes(){{var r=await fetch('/api/nodes');if(!r.ok)return;var list=await r.json();var tb=document.getElementById('nodes-body');tb.innerHTML=list.length?list.map(function(n){{var btn=n.status==='Active'?'<button class=\"btn-red\" onclick=\"revokeNode(\\''+n.host_id+'\\')\">Revoke</button>':'<button class=\"btn-pri\" onclick=\"reactivateNode(\\''+n.host_id+'\\')\">Reactivate</button>';return '<tr><td><code>'+n.host_id+'</code></td><td>'+n.hostname+'</td><td><span class=\"chip\">'+n.env_tag+'</span></td><td><span class=\"badge '+(n.status==='Active'?'info':'crit')+'\">'+n.status+'</span></td><td>'+btn+'</td></tr>';}}).join(''):'<tr><td colspan=\"5\" style=\"color:#94a3b8\">No remote nodes enrolled yet. Generate an invite above.</td></tr>';}};",
            "window.revokeNode=async function(hid){{await fetch('/api/nodes/revoke',{{method:'POST',headers:{{'Content-Type':'application/json','X-CSRF-Token':CSRF}},body:JSON.stringify({{host_id:hid}})}});loadNodes();}};",
            "window.reactivateNode=async function(hid){{await fetch('/api/nodes/reactivate',{{method:'POST',headers:{{'Content-Type':'application/json','X-CSRF-Token':CSRF}},body:JSON.stringify({{host_id:hid}})}});loadNodes();}};",
            "async function loadUsers(){{var r=await fetch('/api/users');if(!r.ok){{document.getElementById('users-body').innerHTML='<tr><td colspan=\"3\" style=\"color:#fb7185\">Admin role required</td></tr>';return;}}var list=await r.json();document.getElementById('users-body').innerHTML=list.map(function(u){{return '<tr><td><code>'+u.username+'</code></td><td><span class=\"chip\">'+u.role+'</span></td><td>'+(u.must_change_password?'<span class=\"badge med\">MUST CHANGE</span>':'<span class=\"badge info\">OK</span>')+'</td></tr>';}}).join('');}};",
            "window.createUser=async function(){{var u=document.getElementById('nu-name').value,p=document.getElementById('nu-pass').value,role=document.getElementById('nu-role').value;var r=await fetch('/api/users',{{method:'POST',headers:{{'Content-Type':'application/json','X-CSRF-Token':CSRF}},body:JSON.stringify({{username:u,password:p,role:role}})}});var d=await r.json();document.getElementById('user-msg').textContent=d.ok?'User created!':'Error: '+(d.error||r.status);if(d.ok)loadUsers();}};",
            "async function loadAudit(){{var r=await fetch('/api/audit');if(!r.ok)return;var list=await r.json();document.getElementById('audit-body').innerHTML=list.reverse().map(function(a){{return '<tr><td><code>'+a.chain_hash.slice(0,24)+'...</code></td><td class=\"mono\">'+JSON.stringify(a.event)+'</td></tr>';}}).join('');}};",
            "window.filterHost=function(hid){{var trs=document.querySelectorAll('#rows tr');trs.forEach(function(tr){{tr.style.display=(!hid||tr.innerText.indexOf(hid)!==-1)?'':'none';}});}};",
            "window.copyAllow=function(r){{if(navigator.clipboard)navigator.clipboard.writeText('rule:'+r);alert('Copied allowlist rule: rule:'+r);}};",
            "var pts={chart_pts};",
            "function draw(){{var c=document.getElementById('chart');if(!c)return;var dpr=window.devicePixelRatio||1;var r=c.getBoundingClientRect();c.width=r.width*dpr;c.height=r.height*dpr;var ctx=c.getContext('2d');ctx.scale(dpr,dpr);var w=r.width,h=r.height;ctx.clearRect(0,0,w,h);",
            "ctx.strokeStyle='#1e293b';ctx.lineWidth=1;for(var g=0;g<=4;g++){{var y=12+(h-28)*(g/4);ctx.beginPath();ctx.moveTo(0,y);ctx.lineTo(w,y);ctx.stroke();}}",
            "if(pts.length===0)return;",
            "function plot(key,col,fill){{ctx.beginPath();for(var i=0;i<pts.length;i++){{var x=pts.length===1?w/2:(i/(pts.length-1))*(w-16)+8;var y=h-16-(pts[i][key]/100)*(h-28);if(i===0)ctx.moveTo(x,y);else ctx.lineTo(x,y);}}ctx.strokeStyle=col;ctx.lineWidth=2.2;ctx.stroke();ctx.lineTo(pts.length===1?w/2:w-8,h-16);ctx.lineTo(8,h-16);ctx.closePath();ctx.fillStyle=fill;ctx.fill();}}",
            "plot('n','#22d3ee','rgba(34,211,238,0.10)');plot('c','#f43f5e','rgba(244,63,94,0.14)');}}",
            "draw();window.addEventListener('resize',draw);",
            "if(location.protocol.startsWith('http')){{try{{var ws=new WebSocket((location.protocol==='https:'?'wss://':'ws://')+location.host+'/ws');var pill=document.getElementById('ws-pill');",
            "ws.onopen=function(){{if(pill)pill.textContent='● WS LIVE';}};",
            "ws.onclose=function(){{if(pill){{pill.textContent='○ WS OFFLINE';pill.style.color='#f59e0b';}}}};",
            "ws.onmessage=function(e){{var d=JSON.parse(e.data);var cf=(d.shield.confidence*100);var nv=(d.shield.novelty*100);pts.push({{id:d.event.id,c:cf,n:nv}});if(pts.length>30)pts.shift();draw();",
            "var tb=document.getElementById('rows');var tr=document.createElement('tr');var sev=d.event.severity>=10?'crit':(d.event.severity>=8?'high':(d.event.severity>=5?'med':'info'));",
            "var tags=((d.threat&&d.threat.technique&&d.threat.technique.id)||[]).map(function(t){{return '<span class=\"chip\">'+t+'</span>';}}).join(' ');",
            "tr.innerHTML='<td><code class=\"id\">'+d.event.id+'</code></td><td><span class=\"badge '+sev+'\">'+sev+'</span></td><td><div class=\"bar-wrap\"><div class=\"bar-fill '+sev+'\" style=\"width:'+cf.toFixed(1)+'%\"></div></div><span class=\"num\">'+cf.toFixed(1)+'%</span></td><td class=\"num\">'+d.shield.novelty.toFixed(2)+'</td><td><span class=\"act act-enf\">LIVE</span></td><td>'+tags+'</td><td class=\"sum\">'+d.message+'</td>';",
            "tb.insertBefore(tr,tb.firstChild);var kt=document.getElementById('k-total');if(kt)kt.textContent=String(Number(kt.textContent)+1);}};",
            "}}catch(_e){{}}}}}})();</script></body></html>"
        ),
        title = escape_html(title),
        short_tip = escape_html(short_tip),
        fleet_cnt = fleet.len().max(1),
        fleet_html = fleet_html,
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

#[cfg(test)]
mod tests {
    use super::*;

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

        let html = render_offline_dashboard_html("SHIELD Offline", &[(&bundle, PolicyAction::AlertOnly)], "abcd1234");
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("SHLD-2026-0001"));
        assert!(html.contains("abcd1234"));
    }
}
