//! Linux telemetry adapters for `SHIELD-Prime`:
//! - Bounded telemetry ring buffer with explicit `telemetry_gap` and `queue_overflow` signaling
//! - Linux `auditd` (`type=EXECVE`/`SYSCALL`) and `/proc/<pid>/stat` parsers
//! - AF_PACKET raw IPv4/TCP/UDP metadata decoder
//! - Companion CO-RE eBPF C probe source embedded in `ebpf/shield_probe.bpf.c`

use std::collections::VecDeque;

#[cfg(target_os = "linux")]
mod ebpf;

#[cfg(target_os = "linux")]
pub use ebpf::EbpfProbe;

/// Telemetry health counters emitted alongside every monitoring interval (`C-04`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SensorHealth {
    pub events_seen: u64,
    pub events_dropped: u64,
    pub queue_overflow: bool,
    pub telemetry_gap: bool,
    pub clock_skew_detected: bool,
}

/// Normalized sensor event emitted by Linux eBPF, auditd, `/proc`, or `AF_PACKET`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SensorEvent {
    ProcessExec {
        pid: u32,
        ppid: u32,
        uid: u32,
        euid: u32,
        comm: String,
        exe_path: String,
        timestamp_ns: u64,
    },
    ProcessPtrace {
        pid: u32,
        ppid: u32,
        uid: u32,
        euid: u32,
        comm: String,
        timestamp_ns: u64,
    },
    NetworkConnect {
        pid: u32,
        ppid: u32,
        uid: u32,
        euid: u32,
        comm: String,
        dst_ip: [u8; 4],
        dst_port: u16,
        timestamp_ns: u64,
    },
    NetworkPacket {
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        proto: u8,
        tcp_flags: u8,
        orig_len: u32,
        timestamp_ns: u64,
    },
    TelemetryGap {
        dropped_count: u64,
        reason: &'static str,
    },
}

/// Fixed-capacity ring buffer that never allocates unboundedly and explicitly records drops.
#[derive(Debug)]
pub struct BoundedTelemetryRing {
    queue: VecDeque<SensorEvent>,
    capacity: usize,
    last_ts_ns: u64,
    pub health: SensorHealth,
}

impl BoundedTelemetryRing {
    /// Creates a bounded ring buffer holding at most `capacity` events.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            queue: VecDeque::with_capacity(cap.min(4096)),
            capacity: cap,
            last_ts_ns: 0,
            health: SensorHealth::default(),
        }
    }

    /// Pushes an event, tracking monotonic clock skew and explicit drops on overflow.
    pub fn push(&mut self, event: SensorEvent) {
        self.health.events_seen = self.health.events_seen.saturating_add(1);
        let ts = match &event {
            SensorEvent::ProcessExec { timestamp_ns, .. }
            | SensorEvent::ProcessPtrace { timestamp_ns, .. }
            | SensorEvent::NetworkConnect { timestamp_ns, .. }
            | SensorEvent::NetworkPacket { timestamp_ns, .. } => *timestamp_ns,
            SensorEvent::TelemetryGap { .. } => 0,
        };
        if ts > 0 {
            if ts < self.last_ts_ns {
                self.health.clock_skew_detected = true;
            } else {
                self.last_ts_ns = ts;
            }
        }
        if self.queue.len() >= self.capacity {
            self.health.events_dropped = self.health.events_dropped.saturating_add(1);
            self.health.queue_overflow = true;
            self.health.telemetry_gap = true;
            // Drop oldest non-gap record to preserve bounded memory
            let _ = self.queue.pop_front();
        }
        self.queue.push_back(event);
    }

    /// Pops the next event, or synthesizes a `TelemetryGap` marker if drops occurred.
    pub fn pop(&mut self) -> Option<SensorEvent> {
        if self.health.events_dropped > 0 && self.health.queue_overflow {
            self.health.queue_overflow = false;
            return Some(SensorEvent::TelemetryGap {
                dropped_count: self.health.events_dropped,
                reason: "bounded_ring_overflow",
            });
        }
        self.queue.pop_front()
    }

    /// Current buffered event count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Returns `true` when no events are currently buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

/// Parses a single Linux `auditd` `type=SYSCALL` line into a [`SensorEvent::ProcessExec`].
#[must_use]
pub fn parse_audit_syscall_line(line: &str) -> Option<SensorEvent> {
    if !line.contains("type=SYSCALL") {
        return None;
    }
    let syscall = parse_audit_u32(line, "syscall=")?;
    // x86_64 execve(59)/execveat(322) or arm64 execve(221)/execveat(281)
    if !matches!(syscall, 59 | 322 | 221 | 281) {
        return None;
    }
    let pid = parse_audit_u32(line, "pid=")?;
    let ppid = parse_audit_u32(line, "ppid=").unwrap_or(0);
    let uid = parse_audit_u32(line, "uid=").unwrap_or(0);
    let euid = parse_audit_u32(line, "euid=").unwrap_or(uid);
    let comm = parse_audit_quoted(line, "comm=")
        .unwrap_or("unknown")
        .to_string();
    let exe_path = parse_audit_quoted(line, "exe=").unwrap_or("").to_string();
    let timestamp_ns = parse_audit_ts_ns(line).unwrap_or(0);

    Some(SensorEvent::ProcessExec {
        pid,
        ppid,
        uid,
        euid,
        comm,
        exe_path,
        timestamp_ns,
    })
}

/// Decodes a raw Linux `/proc/<pid>/stat` line into `(pid, comm, ppid)`.
#[must_use]
pub fn parse_proc_stat(line: &str) -> Option<(u32, String, u32)> {
    let open = line.find('(')?;
    let close = line.rfind(')')?;
    if close <= open {
        return None;
    }
    let pid = line[..open].trim().parse::<u32>().ok()?;
    let comm = line[open + 1..close].to_string();
    let rest: Vec<&str> = line[close + 1..].split_whitespace().collect();
    // rest[0] = state, rest[1] = ppid
    let ppid = rest.get(1)?.parse::<u32>().ok()?;
    Some((pid, comm, ppid))
}

/// Decoded IPv4 TCP socket row from Linux `/proc/net/tcp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpSocketEntry {
    pub local_ip: [u8; 4],
    pub local_port: u16,
    pub remote_ip: [u8; 4],
    pub remote_port: u16,
    /// Linux TCP state (`0x01` = ESTABLISHED, `0x0A` = LISTEN).
    pub state: u8,
}

/// Parses a single row of `/proc/net/tcp` into a [`TcpSocketEntry`].
#[must_use]
pub fn parse_proc_net_tcp_line(line: &str) -> Option<TcpSocketEntry> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 4 || cols[0] == "sl" {
        return None;
    }
    let (local_ip, local_port) = parse_proc_ipv4_port(cols[1])?;
    let (remote_ip, remote_port) = parse_proc_ipv4_port(cols[2])?;
    let state = u8::from_str_radix(cols[3], 16).ok()?;
    Some(TcpSocketEntry {
        local_ip,
        local_port,
        remote_ip,
        remote_port,
        state,
    })
}

fn parse_proc_ipv4_port(tok: &str) -> Option<([u8; 4], u16)> {
    let (ip_hex, port_hex) = tok.split_once(':')?;
    if ip_hex.len() != 8 {
        return None;
    }
    let raw = u32::from_str_radix(ip_hex, 16).ok()?;
    // /proc/net/tcp stores IPv4 in host byte order (little-endian on x86_64/arm64)
    let ip = raw.to_le_bytes();
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((ip, port))
}

/// Decodes an Ethernet + IPv4 frame (as delivered by Linux `AF_PACKET`) into a [`SensorEvent::NetworkPacket`].
#[must_use]
pub fn decode_af_packet_frame(frame: &[u8], timestamp_ns: u64) -> Option<SensorEvent> {
    if frame.len() < 14 {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let ip_off = if ethertype == 0x0800 {
        14
    } else if ethertype == 0x8100
        && frame.len() >= 18
        && u16::from_be_bytes([frame[16], frame[17]]) == 0x0800
    {
        18
    } else {
        return None;
    };
    if frame.len() < ip_off + 20 {
        return None;
    }
    let ip = &frame[ip_off..];
    if (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ip.len() < ihl {
        return None;
    }
    let proto = ip[9];
    let mut src_ip = [0u8; 4];
    let mut dst_ip = [0u8; 4];
    src_ip.copy_from_slice(&ip[12..16]);
    dst_ip.copy_from_slice(&ip[16..20]);
    let l4 = &ip[ihl..];
    let tcp_flags = if proto == 6 && l4.len() >= 14 {
        l4[13]
    } else {
        0
    };

    Some(SensorEvent::NetworkPacket {
        src_ip,
        dst_ip,
        proto,
        tcp_flags,
        orig_len: frame.len() as u32,
        timestamp_ns,
    })
}

fn parse_audit_u32(line: &str, key: &str) -> Option<u32> {
    for tok in line.split_whitespace() {
        if let Some(val) = tok.strip_prefix(key) {
            let digits: String = val.chars().take_while(char::is_ascii_digit).collect();
            return digits.parse::<u32>().ok();
        }
    }
    None
}

fn parse_audit_quoted<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    for tok in line.split_whitespace() {
        if let Some(rest) = tok.strip_prefix(key) {
            return if let Some(after_q) = rest.strip_prefix('"') {
                after_q
                    .strip_suffix('"')
                    .or_else(|| after_q.find('"').map(|e| &after_q[..e]))
            } else {
                Some(rest)
            };
        }
    }
    None
}

fn parse_audit_ts_ns(line: &str) -> Option<u64> {
    let start = line.find("audit(")? + 6;
    let rest = &line[start..];
    let end = rest.find(':')?;
    let sec = rest[..end].parse::<f64>().ok()?;
    Some((sec.max(0.0) * 1_000_000_000.0) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bounded_ring_overflow_audit_proc_and_af_packet() {
        let mut ring = BoundedTelemetryRing::with_capacity(2);
        let audit = r#"type=SYSCALL msg=audit(1700000001.250:42): arch=c000003e syscall=59 ppid=100 pid=200 uid=33 euid=0 comm="bash" exe="/bin/bash""#;
        let ev1 = parse_audit_syscall_line(audit).unwrap();
        if let SensorEvent::ProcessExec {
            pid,
            ppid,
            uid,
            euid,
            comm,
            ..
        } = &ev1
        {
            assert_eq!((*pid, *ppid, *uid, *euid), (200, 100, 33, 0));
            assert_eq!(comm, "bash");
        } else {
            panic!("expected ProcessExec");
        }
        ring.push(ev1.clone());
        ring.push(ev1.clone());
        ring.push(ev1); // triggers overflow!
        assert!(ring.health.telemetry_gap);
        assert_eq!(ring.health.events_dropped, 1);
        assert!(matches!(
            ring.pop(),
            Some(SensorEvent::TelemetryGap {
                dropped_count: 1,
                ..
            })
        ));

        // /proc/<pid>/stat with spaces in comm
        let (p, c, pp) = parse_proc_stat("512 (my worker) S 10 512").unwrap();
        assert_eq!((p, c.as_str(), pp), (512, "my worker", 10));

        // AF_PACKET Ethernet + IPv4 + TCP SYN
        let mut frame = vec![0u8; 54];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = 0x45;
        frame[23] = 6;
        frame[26..30].copy_from_slice(&[10, 0, 0, 1]);
        frame[30..34].copy_from_slice(&[10, 0, 0, 2]);
        frame[47] = 0x02; // SYN
        let pkt = decode_af_packet_frame(&frame, 999).unwrap();
        assert!(matches!(
            pkt,
            SensorEvent::NetworkPacket {
                proto: 6,
                tcp_flags: 0x02,
                ..
            }
        ));
    }

    #[test]
    fn test_sensor_clock_skew_and_malformed_inputs() {
        let mut ring = BoundedTelemetryRing::with_capacity(4);
        let ev_late = SensorEvent::ProcessExec {
            pid: 10,
            ppid: 1,
            uid: 0,
            euid: 0,
            comm: "sh".to_string(),
            exe_path: "/bin/sh".to_string(),
            timestamp_ns: 2_000,
        };
        let ev_early = SensorEvent::ProcessExec {
            pid: 11,
            ppid: 1,
            uid: 0,
            euid: 0,
            comm: "sh".to_string(),
            exe_path: "/bin/sh".to_string(),
            timestamp_ns: 1_000,
        };
        ring.push(ev_late);
        ring.push(ev_early);
        assert!(ring.health.clock_skew_detected);

        // Non-exec syscall ignored
        assert!(parse_audit_syscall_line(
            r#"type=SYSCALL msg=audit(1.0:1): syscall=1 pid=5 comm="cat""#
        )
        .is_none());
        // Short/non-IPv4 AF_PACKET rejected
        assert!(decode_af_packet_frame(&[0u8; 10], 1).is_none());
        assert!(parse_proc_stat("malformed line").is_none());

        // /proc/net/tcp parsing
        let tcp_row = "   0: 0100007F:2253 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1002 0 12345";
        let sock = parse_proc_net_tcp_line(tcp_row).unwrap();
        assert_eq!(sock.local_ip, [127, 0, 0, 1]);
        assert_eq!(sock.local_port, 0x2253);
        assert_eq!(sock.state, 0x0A);
        assert!(parse_proc_net_tcp_line("  sl  local_address rem_address   st").is_none());
    }

    #[test]
    fn test_fuzz_linux_sensors_2000() {
        let mut rng: u64 = 0xabcd_ef01_2345_6789;
        for i in 0..2000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let len = (rng as usize) % 160;
            let mut raw = vec![0u8; len];
            for b in &mut raw {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                *b = rng as u8;
            }
            let _ = decode_af_packet_frame(&raw, i as u64);
            let s = String::from_utf8_lossy(&raw);
            let _ = parse_audit_syscall_line(&s);
            let _ = parse_proc_stat(&s);
        }
    }
}
