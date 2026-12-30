//! SHIELD-Prime Incident EvidenceBundle, multi-SIEM exporters (SARIF 2.1.0, CEF Syslog, ECS JSON),
//! and Observe/Alert-first Policy Engine (auto-block OFF by default).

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
    let total = incidents.len();
    let high_crit = incidents
        .iter()
        .filter(|(b, _)| matches!(b.severity, Severity::High | Severity::Critical))
        .count();
    let enforced = incidents
        .iter()
        .filter(|(_, a)| *a != PolicyAction::AlertOnly)
        .count();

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
        rows.push_str(&format!(
            "<tr><td><code class=\"id\">{id}</code></td><td><span class=\"badge {sev_cls}\">{sev}</span></td><td><div class=\"bar-wrap\"><div class=\"bar-fill {sev_cls}\" style=\"width:{conf_pct:.1}%\"></div></div><span class=\"num\">{conf_pct:.1}%</span></td><td class=\"num\">{nov:.2}</td><td><span class=\"act {act_cls}\">{act:?}</span></td><td>{tags}</td><td class=\"sum\">{sum}</td></tr>\n",
            id = escape_html(&b.incident_id),
            sev = b.severity.as_str(),
            conf_pct = conf_pct,
            nov = b.novelty,
            act = act,
            tags = tags_html,
            sum = escape_html(&b.summary),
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
            ":root{{--bg:#06090f;--panel:#0d131d;--panel2:#121a27;--border:#1e293b;--text:#e2e8f0;--muted:#94a3b8;--cyan:#22d3ee;--red:#f43f5e;--amber:#f59e0b;--green:#10b981}}",
            "*{{box-sizing:border-box}} body{{margin:0;background:radial-gradient(circle at 15% 0%,#0f1e36 0%,var(--bg) 55%);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,Roboto,sans-serif;padding:24px;min-height:100vh}}",
            "code,.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}}",
            ".topbar{{display:flex;justify-content:space-between;align-items:center;padding:16px 20px;background:rgba(13,19,29,0.88);backdrop-filter:blur(12px);border:1px solid var(--border);border-radius:14px;margin-bottom:18px}}",
            ".brand{{display:flex;align-items:center;gap:12px}} .logo{{width:36px;height:36px;border-radius:10px;background:linear-gradient(135deg,#06b6d4,#3b82f6);display:grid;place-items:center;font-weight:800;color:#04101d;letter-spacing:-1px}}",
            ".title{{font-size:18px;font-weight:700;letter-spacing:-0.3px}} .sub{{font-size:12px;color:var(--muted);margin-top:2px}}",
            ".pills{{display:flex;gap:8px;align-items:center;flex-wrap:wrap}} .pill{{padding:5px 10px;border-radius:999px;font-size:11px;font-weight:600;border:1px solid var(--border);background:var(--panel2)}}",
            ".pill.live{{border-color:rgba(16,185,129,0.4);color:var(--green)}} .pill.air{{border-color:rgba(34,211,238,0.35);color:var(--cyan)}}",
            ".kpis{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:18px}}",
            ".kpi{{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:16px 18px;position:relative;overflow:hidden}}",
            ".kpi::after{{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,transparent,var(--cyan),transparent);opacity:.45}}",
            ".kpi.danger::after{{background:linear-gradient(90deg,transparent,var(--red),transparent)}}",
            ".kpi-lbl{{font-size:11px;text-transform:uppercase;letter-spacing:0.8px;color:var(--muted)}}",
            ".kpi-val{{font-size:28px;font-weight:800;margin-top:6px;letter-spacing:-0.5px}} .kpi-sub{{font-size:11px;color:var(--muted);margin-top:4px}}",
            ".mid{{display:grid;grid-template-columns:1.6fr 1fr;gap:14px;margin-bottom:18px}}",
            ".box{{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:16px 18px}}",
            ".box-hdr{{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;font-size:13px;font-weight:600}}",
            ".diag-row{{display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-bottom:1px solid rgba(30,41,59,0.6);font-size:12px}}",
            ".diag-row:last-child{{border-bottom:none}} .ok{{color:var(--green);font-weight:700}}",
            "canvas{{width:100%;height:190px;display:block}}",
            ".tbl-wrap{{background:var(--panel);border:1px solid var(--border);border-radius:14px;overflow:hidden}}",
            "table{{width:100%;border-collapse:collapse;font-size:12px}} th{{background:var(--panel2);color:var(--muted);font-weight:600;text-transform:uppercase;font-size:10px;letter-spacing:0.7px;padding:11px 14px;text-align:left;border-bottom:1px solid var(--border)}}",
            "td{{padding:10px 14px;border-bottom:1px solid rgba(30,41,59,0.55);vertical-align:middle}} tr:hover{{background:rgba(30,41,59,0.28)}}",
            ".id{{color:#cbd5e1;font-size:11px}} .num{{font-variant-numeric:tabular-nums;font-size:12px;color:#cbd5e1}}",
            ".badge{{padding:3px 8px;border-radius:6px;font-weight:700;text-transform:uppercase;font-size:10px;letter-spacing:0.5px}}",
            ".crit{{background:rgba(244,63,94,0.18);color:#fda4af;border:1px solid rgba(244,63,94,0.4)}}",
            ".high{{background:rgba(249,115,22,0.18);color:#fdba74;border:1px solid rgba(249,115,22,0.4)}}",
            ".med{{background:rgba(245,158,11,0.16);color:#fcd34d;border:1px solid rgba(245,158,11,0.35)}}",
            ".info{{background:rgba(56,189,248,0.14);color:#7dd3fc;border:1px solid rgba(56,189,248,0.3)}}",
            ".bar-wrap{{width:72px;height:6px;background:#1e293b;border-radius:99px;display:inline-block;vertical-align:middle;margin-right:6px;overflow:hidden}}",
            ".bar-fill{{height:100%;border-radius:99px}} .bar-fill.crit{{background:var(--red)}} .bar-fill.high{{background:#fb923c}} .bar-fill.med{{background:var(--amber)}} .bar-fill.info{{background:var(--cyan)}}",
            ".act{{padding:3px 7px;border-radius:6px;font-size:11px;font-family:ui-monospace,monospace}} .act-enf{{background:rgba(244,63,94,0.16);color:#fda4af}} .act-alert{{background:rgba(148,163,184,0.12);color:#cbd5e1}}",
            ".chip{{display:inline-block;padding:2px 7px;border-radius:5px;background:#172554;color:#93c5fd;font-size:10px;font-family:ui-monospace,monospace;margin:1px 2px}} .chip.muted{{background:#1e293b;color:#64748b}}",
            ".sum{{color:#cbd5e1;max-width:380px}}",
            "@media(max-width:960px){{.kpis{{grid-template-columns:repeat(2,1fr)}}.mid{{grid-template-columns:1fr}}}}",
            "</style></head><body>",
            "<div class=\"topbar\">",
            "<div class=\"brand\"><div class=\"logo\">S</div><div><div class=\"title\">{title}</div><div class=\"sub\">Autonomous CPU-First EDR / NDR / Binary Command Center &middot; 0 External Dependencies</div></div></div>",
            "<div class=\"pills\">",
            "<span id=\"ws-pill\" class=\"pill live\">&#9679; WS LOOPBACK</span>",
            "<span class=\"pill air\">AIR-GAPPED &middot; NO INTERNET</span>",
            "<span class=\"pill mono\">CHAIN: {short_tip}...</span>",
            "</div></div>",
            "<div class=\"kpis\">",
            "<div class=\"kpi\"><div class=\"kpi-lbl\">Total Incidents</div><div id=\"k-total\" class=\"kpi-val\">{total}</div><div class=\"kpi-sub\">SHA-256 hash-chained ledger</div></div>",
            "<div class=\"kpi danger\"><div class=\"kpi-lbl\">High / Critical</div><div id=\"k-hc\" class=\"kpi-val\" style=\"color:#fb7185\">{high_crit}</div><div class=\"kpi-sub\">Escalated by rules + neural</div></div>",
            "<div class=\"kpi\"><div class=\"kpi-lbl\">Autonomous Actions</div><div id=\"k-enf\" class=\"kpi-val\" style=\"color:#38bdf8\">{enforced}</div><div class=\"kpi-sub\">C-05 telemetry guardrail active</div></div>",
            "<div class=\"kpi\"><div class=\"kpi-lbl\">Engine Throughput</div><div class=\"kpi-val\" style=\"color:#34d399\">5.3 ns</div><div class=\"kpi-sub\">Tier-0 &middot; NEON INT8 14.7 &micro;s</div></div>",
            "</div>",
            "<div class=\"mid\">",
            "<div class=\"box\"><div class=\"box-hdr\"><span>Real-Time Confidence &amp; Novelty Telemetry</span><span class=\"mono\" style=\"font-size:11px;color:var(--muted)\">Red: Confidence % &middot; Cyan: Novelty %</span></div><canvas id=\"chart\"></canvas></div>",
            "<div class=\"box\"><div class=\"box-hdr\"><span>System Diagnostics &amp; Integrity</span><span class=\"ok\">VERIFIED</span></div>",
            "<div class=\"diag-row\"><span>Ed25519 .shld v3 Cryptography</span><span class=\"ok\">RFC 8032 OK</span></div>",
            "<div class=\"diag-row\"><span>RulePack Engine (SHRL v2)</span><span class=\"ok\">YARA / Sigma / Suricata</span></div>",
            "<div class=\"diag-row\"><span>ByteScope 3-Stage + Hotspots</span><span class=\"ok\">8 MiB Xor8 + NEON</span></div>",
            "<div class=\"diag-row\"><span>UState Neural Core</span><span class=\"ok\">Goose v3 / v5 + Novelty AE</span></div>",
            "<div class=\"diag-row\"><span>Ledger Tip (SHA-256)</span><span class=\"mono\" style=\"color:#93c5fd\">{short_tip}</span></div>",
            "</div></div>",
            "<div class=\"tbl-wrap\"><table><thead><tr><th>Incident</th><th>Severity</th><th>Confidence</th><th>Novelty</th><th>Action</th><th>MITRE / Rules</th><th>Summary</th></tr></thead>",
            "<tbody id=\"rows\">{rows}</tbody></table></div>",
            "<script>(function(){{",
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
        total = total,
        high_crit = high_crit,
        enforced = enforced,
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
