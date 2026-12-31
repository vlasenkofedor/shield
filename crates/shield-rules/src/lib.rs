//! Tier-0 deterministic rule engine combining Suricata/Zeek network invariants and C2 beacon
//! detection with Falco/Tetragon/Wazuh host syscall and process-lineage MITRE ATT&CK rules.

pub mod compiler;

use std::collections::HashMap;

/// Classification of deterministic rule severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleSeverity {
    Low,
    Medium,
    High,
    Critical,
}

/// Domain category of a triggered deterministic rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleDomain {
    NetworkProtocol,
    NetworkBeacon,
    NetworkDnsCovert,
    HostExecution,
    HostCredentialAccess,
    HostInjection,
    HostPersistence,
    HostPrivilegeEscalation,
}

/// Deterministic zero-FPR detection result mapped to MITRE ATT&CK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    pub rule_id: &'static str,
    pub mitre_technique: &'static str,
    pub domain: RuleDomain,
    pub severity: RuleSeverity,
    pub description: &'static str,
}

/// Canonical TCP flag bitmask constants.
pub mod tcp_flags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;
}

/// Normalized network flow telemetry inspected by Tier-0 rules.
#[derive(Debug, Clone)]
pub struct NetworkFlowObservation<'a> {
    pub subject_id: u64,
    pub dst_endpoint_hash: u64,
    pub timestamp_ns: u64,
    pub proto: u8,
    pub tcp_flags: u8,
    pub in_bytes: u64,
    pub out_bytes: u64,
    pub in_pkts: u64,
    pub out_pkts: u64,
    pub dns_query: Option<&'a str>,
}

/// Host syscall operation inspected by Falco/Tetragon/Wazuh-equivalent rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOp {
    Execve,
    OpenRead,
    OpenWrite,
    PtraceAttach,
    SetuidRoot,
    LoadKernelModule,
    MemfdCreate,
}

/// Normalized host process and target context for deterministic syscall evaluation.
#[derive(Debug, Clone)]
pub struct HostEventObservation<'a> {
    pub op: HostOp,
    pub comm: &'a str,
    pub parent_comm: &'a str,
    pub exe_path: &'a str,
    pub target_path: &'a str,
    pub prev_uid: u32,
    pub new_euid: u32,
    pub in_container: bool,
}

#[derive(Debug, Clone)]
struct BeaconSlot {
    last_ts_ns: u64,
    intervals_ms: [u64; 8],
    count: usize,
    cursor: usize,
}

/// Streaming Zeek-style C2 beacon detector with bounded memory.
#[derive(Debug, Clone)]
pub struct Tier0RuleEngine {
    beacons: HashMap<(u64, u64), BeaconSlot>,
    max_beacon_pairs: usize,
}

impl Default for Tier0RuleEngine {
    fn default() -> Self {
        Self::with_beacon_capacity(32_768)
    }
}

impl Tier0RuleEngine {
    /// Creates a Tier-0 engine with a hard cap on tracked `(subject, endpoint)` pairs.
    #[must_use]
    pub fn with_beacon_capacity(max_beacon_pairs: usize) -> Self {
        Self {
            beacons: HashMap::with_capacity(max_beacon_pairs.min(4096)),
            max_beacon_pairs,
        }
    }

    /// Evaluates Suricata protocol invariants, Zeek DNS covert-channel heuristics, and C2 periodicity.
    pub fn evaluate_network(&mut self, obs: &NetworkFlowObservation<'_>, out: &mut Vec<RuleMatch>) {
        if obs.proto == 6 {
            let f = obs.tcp_flags;
            let syn_fin =
                (f & (tcp_flags::SYN | tcp_flags::FIN)) == (tcp_flags::SYN | tcp_flags::FIN);
            let xmas = (f & (tcp_flags::FIN | tcp_flags::PSH | tcp_flags::URG))
                == (tcp_flags::FIN | tcp_flags::PSH | tcp_flags::URG);
            let null_scan = f == 0 && (obs.in_pkts + obs.out_pkts) > 0;
            if syn_fin || xmas || null_scan {
                out.push(RuleMatch {
                    rule_id: "SHLD-NET-001",
                    mitre_technique: "T1046",
                    domain: RuleDomain::NetworkProtocol,
                    severity: RuleSeverity::High,
                    description: "Illegal TCP flag combination (SYN+FIN, XMAS, or NULL scan)",
                });
            }

            if (f & tcp_flags::SYN) != 0
                && (f & tcp_flags::ACK) == 0
                && obs.out_bytes == 0
                && obs.in_pkts >= 4
            {
                out.push(RuleMatch {
                    rule_id: "SHLD-NET-002",
                    mitre_technique: "T1046",
                    domain: RuleDomain::NetworkProtocol,
                    severity: RuleSeverity::Medium,
                    description: "Unanswered TCP SYN probe burst consistent with port scanning",
                });
            }
        }

        if obs.proto == 17
            && obs.in_bytes > 0
            && obs.out_bytes > obs.in_bytes.saturating_mul(30)
            && obs.out_bytes > 65_536
        {
            out.push(RuleMatch {
                rule_id: "SHLD-NET-004",
                mitre_technique: "T1498.002",
                domain: RuleDomain::NetworkProtocol,
                severity: RuleSeverity::High,
                description: "Extreme UDP amplification / asymmetric exfiltration ratio (>30x)",
            });
        }

        if let Some(qname) = obs.dns_query {
            if is_dns_tunnel_or_dga(qname) {
                out.push(RuleMatch {
                    rule_id: "SHLD-NET-003",
                    mitre_technique: "T1071.004",
                    domain: RuleDomain::NetworkDnsCovert,
                    severity: RuleSeverity::High,
                    description:
                        "High-entropy or oversized DNS subdomain label (DNS tunneling / DGA)",
                });
            }
        }

        if obs.timestamp_ns > 0
            && self.record_and_check_beacon(obs.subject_id, obs.dst_endpoint_hash, obs.timestamp_ns)
        {
            out.push(RuleMatch {
                rule_id: "SHLD-NET-005",
                mitre_technique: "T1071.001",
                domain: RuleDomain::NetworkBeacon,
                severity: RuleSeverity::High,
                description:
                    "Low-jitter periodic C2 beaconing cadence detected across encrypted flows",
            });
        }
    }

    fn record_and_check_beacon(&mut self, subject_id: u64, endpoint: u64, ts_ns: u64) -> bool {
        let key = (subject_id, endpoint);
        if !self.beacons.contains_key(&key) && self.beacons.len() >= self.max_beacon_pairs {
            return false;
        }
        let slot = self.beacons.entry(key).or_insert(BeaconSlot {
            last_ts_ns: ts_ns,
            intervals_ms: [0; 8],
            count: 0,
            cursor: 0,
        });
        if ts_ns <= slot.last_ts_ns {
            return false;
        }
        let dt_ms = (ts_ns - slot.last_ts_ns) / 1_000_000;
        slot.last_ts_ns = ts_ns;
        // Track intervals between 1 second and 1 hour
        if !(1_000..=3_600_000).contains(&dt_ms) {
            return false;
        }
        slot.intervals_ms[slot.cursor] = dt_ms;
        slot.cursor = (slot.cursor + 1) % 8;
        slot.count = (slot.count + 1).min(8);
        if slot.count < 5 {
            return false;
        }
        let slice = &slot.intervals_ms[..slot.count];
        let mean = slice.iter().map(|&v| v as f64).sum::<f64>() / (slot.count as f64);
        if mean < 1_000.0 {
            return false;
        }
        let var = slice
            .iter()
            .map(|&v| {
                let d = (v as f64) - mean;
                d * d
            })
            .sum::<f64>()
            / (slot.count as f64);
        let cv = var.sqrt() / mean;
        cv < 0.15
    }

    /// Evaluates Falco / Cilium Tetragon / Wazuh deterministic host syscall & lineage rules.
    pub fn evaluate_host(&self, ev: &HostEventObservation<'_>, out: &mut Vec<RuleMatch>) {
        match ev.op {
            HostOp::Execve => {
                if is_server_daemon(ev.parent_comm) && is_shell_or_lolbin(ev.comm) {
                    out.push(RuleMatch {
                        rule_id: "SHLD-HOST-001",
                        mitre_technique: "T1059.004",
                        domain: RuleDomain::HostExecution,
                        severity: RuleSeverity::Critical,
                        description:
                            "Network service daemon spawned interactive shell or LotL interpreter",
                    });
                }
                if ev.exe_path.contains("(deleted)")
                    || ev.exe_path.starts_with("/dev/shm/")
                    || ev.exe_path.starts_with("/tmp/.")
                    || ev.exe_path.starts_with("memfd:")
                {
                    out.push(RuleMatch {
                        rule_id: "SHLD-HOST-006",
                        mitre_technique: "T1620",
                        domain: RuleDomain::HostExecution,
                        severity: RuleSeverity::Critical,
                        description:
                            "Fileless or ephemeral-path binary execution (memfd / deleted / shm)",
                    });
                }
            }
            HostOp::MemfdCreate => {
                out.push(RuleMatch {
                    rule_id: "SHLD-HOST-006",
                    mitre_technique: "T1620",
                    domain: RuleDomain::HostExecution,
                    severity: RuleSeverity::High,
                    description:
                        "Anonymous in-memory executable file descriptor created (memfd_create)",
                });
            }
            HostOp::OpenRead => {
                if is_sensitive_credential_path(ev.target_path) && !is_trusted_auth_binary(ev.comm)
                {
                    out.push(RuleMatch {
                        rule_id: "SHLD-HOST-002",
                        mitre_technique: "T1003.008",
                        domain: RuleDomain::HostCredentialAccess,
                        severity: RuleSeverity::High,
                        description: "Untrusted process read sensitive credential or key store",
                    });
                }
            }
            HostOp::OpenWrite => {
                if is_persistence_target(ev.target_path) {
                    out.push(RuleMatch {
                        rule_id: "SHLD-HOST-003",
                        mitre_technique: "T1574.006",
                        domain: RuleDomain::HostPersistence,
                        severity: RuleSeverity::Critical,
                        description: "Write to dynamic linker preload, sudoers, cron, or SSH authorized_keys",
                    });
                }
            }
            HostOp::PtraceAttach => {
                if !matches!(ev.comm, "gdb" | "lldb" | "strace" | "delve") {
                    out.push(RuleMatch {
                        rule_id: "SHLD-HOST-004",
                        mitre_technique: "T1055.008",
                        domain: RuleDomain::HostInjection,
                        severity: RuleSeverity::Critical,
                        description:
                            "Non-debugger process invoked ptrace attach (process injection)",
                    });
                }
            }
            HostOp::SetuidRoot => {
                if ev.prev_uid != 0
                    && ev.new_euid == 0
                    && !matches!(ev.comm, "sudo" | "su" | "sshd" | "login" | "polkitd")
                {
                    out.push(RuleMatch {
                        rule_id: "SHLD-HOST-005",
                        mitre_technique: "T1548.001",
                        domain: RuleDomain::HostPrivilegeEscalation,
                        severity: RuleSeverity::Critical,
                        description: "Unexpected transition from unprivileged UID to root EUID=0",
                    });
                }
            }
            HostOp::LoadKernelModule => {
                let sev = if ev.in_container {
                    RuleSeverity::Critical
                } else {
                    RuleSeverity::High
                };
                out.push(RuleMatch {
                    rule_id: "SHLD-HOST-007",
                    mitre_technique: "T1611",
                    domain: RuleDomain::HostPrivilegeEscalation,
                    severity: sev,
                    description: "Kernel module load attempt (critical container escape indicator if containerized)",
                });
            }
        }
    }
}

fn is_server_daemon(comm: &str) -> bool {
    matches!(
        comm,
        "nginx"
            | "apache2"
            | "httpd"
            | "postgres"
            | "mysqld"
            | "mariadbd"
            | "redis-server"
            | "php-fpm"
            | "tomcat"
            | "node"
            | "java"
    )
}

fn is_shell_or_lolbin(comm: &str) -> bool {
    matches!(
        comm,
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "ksh"
            | "python"
            | "python3"
            | "perl"
            | "ruby"
            | "nc"
            | "ncat"
            | "netcat"
            | "curl"
            | "wget"
            | "socat"
    )
}

fn is_sensitive_credential_path(path: &str) -> bool {
    path == "/etc/shadow"
        || path == "/etc/gshadow"
        || path == "/proc/kcore"
        || path.ends_with("/.ssh/id_rsa")
        || path.ends_with("/.ssh/id_ed25519")
        || path.ends_with("/.aws/credentials")
        || (path.starts_with("/proc/") && path.ends_with("/mem"))
}

fn is_trusted_auth_binary(comm: &str) -> bool {
    matches!(
        comm,
        "sshd" | "sudo" | "su" | "login" | "passwd" | "unix_chkpwd" | "systemd"
    )
}

fn is_persistence_target(path: &str) -> bool {
    path == "/etc/ld.so.preload"
        || path == "/etc/sudoers"
        || path.starts_with("/etc/sudoers.d/")
        || path == "/etc/crontab"
        || path.starts_with("/etc/cron.")
        || path.ends_with("/.ssh/authorized_keys")
}

/// Computes Shannon entropy and structural anomalies on DNS query names (Zeek DNS tunnel check).
#[must_use]
pub fn is_dns_tunnel_or_dga(qname: &str) -> bool {
    let trimmed = qname.trim_end_matches('.');
    if trimmed.len() > 100 {
        return true;
    }
    let leftmost = trimmed.split('.').next().unwrap_or("");
    if leftmost.len() > 36 {
        return true;
    }
    if leftmost.len() >= 18 {
        let mut counts = [0u32; 256];
        for &b in leftmost.as_bytes() {
            counts[b.to_ascii_lowercase() as usize] += 1;
        }
        let n = leftmost.len() as f64;
        let mut ent = 0.0f64;
        for &c in &counts {
            if c > 0 {
                let p = (c as f64) / n;
                ent -= p * p.log2();
            }
        }
        if ent >= 3.85 {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_suricata_zeek_network_rules_and_c2_beacon() {
        let mut eng = Tier0RuleEngine::default();
        let mut hits = Vec::new();

        // 1. SYN+FIN illegal scan + DNS tunnel query
        eng.evaluate_network(
            &NetworkFlowObservation {
                subject_id: 10,
                dst_endpoint_hash: 0xABCD,
                timestamp_ns: 1_000_000_000,
                proto: 6,
                tcp_flags: tcp_flags::SYN | tcp_flags::FIN,
                in_bytes: 60,
                out_bytes: 0,
                in_pkts: 1,
                out_pkts: 0,
                dns_query: Some("a8f91c0b3d4e77129ab00cde81726354aa91bc.c2.bad.example"),
            },
            &mut hits,
        );
        assert!(hits.iter().any(|r| r.rule_id == "SHLD-NET-001"));
        assert!(hits.iter().any(|r| r.rule_id == "SHLD-NET-003"));

        // 2. Periodic 5-second C2 beacon with ~1% jitter (6 callbacks -> 5 intervals recorded)
        hits.clear();
        let intervals_ms = [5000u64, 5100, 4920, 5050, 4980];
        let mut ts = 10_000_000_000u64;
        eng.evaluate_network(
            &NetworkFlowObservation {
                subject_id: 42,
                dst_endpoint_hash: 0xDEAD_BEEF,
                timestamp_ns: ts,
                proto: 17, // Encrypted QUIC C2!
                tcp_flags: 0,
                in_bytes: 320,
                out_bytes: 180,
                in_pkts: 2,
                out_pkts: 2,
                dns_query: None,
            },
            &mut hits,
        );
        for &dt in &intervals_ms {
            ts += dt * 1_000_000;
            eng.evaluate_network(
                &NetworkFlowObservation {
                    subject_id: 42,
                    dst_endpoint_hash: 0xDEAD_BEEF,
                    timestamp_ns: ts,
                    proto: 17, // Encrypted QUIC C2!
                    tcp_flags: 0,
                    in_bytes: 320,
                    out_bytes: 180,
                    in_pkts: 2,
                    out_pkts: 2,
                    dns_query: None,
                },
                &mut hits,
            );
        }
        assert!(hits.iter().any(|r| r.rule_id == "SHLD-NET-005"));
    }

    #[test]
    fn test_falco_tetragon_wazuh_host_rules() {
        let eng = Tier0RuleEngine::default();
        let mut hits = Vec::new();

        eng.evaluate_host(
            &HostEventObservation {
                op: HostOp::Execve,
                comm: "bash",
                parent_comm: "nginx",
                exe_path: "/dev/shm/.payload",
                target_path: "",
                prev_uid: 33,
                new_euid: 33,
                in_container: true,
            },
            &mut hits,
        );
        assert!(hits.iter().any(|r| r.rule_id == "SHLD-HOST-001"));
        assert!(hits.iter().any(|r| r.rule_id == "SHLD-HOST-006"));

        hits.clear();
        eng.evaluate_host(
            &HostEventObservation {
                op: HostOp::OpenRead,
                comm: "python3",
                parent_comm: "bash",
                exe_path: "/usr/bin/python3",
                target_path: "/etc/shadow",
                prev_uid: 0,
                new_euid: 0,
                in_container: false,
            },
            &mut hits,
        );
        assert!(hits.iter().any(|r| r.rule_id == "SHLD-HOST-002"));
    }
}
