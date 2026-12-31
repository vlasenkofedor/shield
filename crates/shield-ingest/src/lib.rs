//! Zero-dependency streaming parsers converting `libpcap`, Zeek TSV logs (`conn.log`, `dns.log`),
//! and line-delimited JSON events into normalized `SHIELD-Prime` records.

use std::fmt;

/// Errors emitted while parsing external telemetry formats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestError {
    TruncatedHeader,
    UnsupportedPcapMagic(u32),
    InvalidLinkType(u32),
    InvalidField(&'static str),
}

impl fmt::Display for IngestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IngestError::TruncatedHeader => write!(f, "truncated telemetry header"),
            IngestError::UnsupportedPcapMagic(m) => write!(f, "unsupported pcap magic: 0x{m:08x}"),
            IngestError::InvalidLinkType(lt) => write!(f, "unsupported pcap linktype: {lt}"),
            IngestError::InvalidField(field) => write!(f, "invalid telemetry field: {field}"),
        }
    }
}

impl std::error::Error for IngestError {}

/// Normalized network record emitted by `libpcap`, Zeek TSV, or JSONL parsers.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedFlow {
    pub timestamp_ns: u64,
    pub subject_id: u64,
    pub dst_endpoint_hash: u64,
    pub proto: u8,
    pub tcp_flags: u8,
    pub in_bytes: u64,
    pub out_bytes: u64,
    pub in_pkts: u64,
    pub out_pkts: u64,
    pub duration_sec: f32,
    pub dns_query: Option<String>,
}

impl ParsedFlow {
    /// Converts the parsed flow into a `USER v1` 48-dim vector with explicit 4-state missingness.
    ///
    /// Indices `0..24` hold normalized numeric features (Bias-Stripper: no raw IPs or ephemeral ports);
    /// indices `24..48` hold missingness masks scaled to `[0.0, 1.0]` (`0/3 = OBSERVED`, `2/3 = UNOBSERVABLE`).
    #[must_use]
    pub fn to_user_v1_vector(&self) -> [f32; 48] {
        let mut x = [0.0f32; 48];
        for i in 0..24 {
            x[24 + i] = 2.0 / 3.0; // M_UNOBS by default
        }
        let dur = self.duration_sec.max(0.0);
        let sb = self.in_bytes as f32;
        let db = self.out_bytes as f32;
        let sp = self.in_pkts as f32;
        let dp = self.out_pkts as f32;

        let set_obs = |arr: &mut [f32; 48], idx: usize, val: f32| {
            arr[idx] = val.clamp(-10.0, 10.0);
            arr[24 + idx] = 0.0; // M_OBS
        };

        set_obs(&mut x, 0, dur.ln_1p());
        set_obs(&mut x, 1, sb.ln_1p());
        set_obs(&mut x, 2, db.ln_1p());
        set_obs(&mut x, 3, sp.ln_1p());
        set_obs(&mut x, 4, dp.ln_1p());
        set_obs(&mut x, 5, (sb - db) / (sb + db + 1.0));
        set_obs(&mut x, 6, (sp - dp) / (sp + dp + 1.0));
        set_obs(&mut x, 7, ((sb + db) / (dur + 1e-4)).ln_1p());
        set_obs(&mut x, 8, ((sp + dp) / (dur + 1e-4)).ln_1p());
        set_obs(&mut x, 9, (sb / (sp + 1.0)).ln_1p());
        set_obs(&mut x, 10, (db / (dp + 1.0)).ln_1p());
        set_obs(&mut x, 17, f32::from((self.tcp_flags & 0x02) != 0));
        set_obs(&mut x, 18, f32::from((self.tcp_flags & 0x01) != 0));
        set_obs(&mut x, 19, f32::from((self.tcp_flags & 0x04) != 0));
        set_obs(&mut x, 20, f32::from((self.tcp_flags & 0x08) != 0));
        set_obs(&mut x, 21, f32::from((self.tcp_flags & 0x10) != 0));
        set_obs(&mut x, 22, f32::from(self.proto));
        x
    }
}

/// Deterministic FNV-1a 64-bit hash used to anonymize raw IP/host identifiers (`Bias-Stripper`).
#[must_use]
pub fn hash_identifier(text: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in text.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Parses a standard classic `libpcap` byte buffer (Ethernet `DLT_EN10MB = 1` or Raw IP `DLT_RAW = 101`).
///
/// # Errors
/// Returns [`IngestError`] on truncated headers, unsupported magic numbers, or unsupported link types.
pub fn parse_pcap(buf: &[u8]) -> Result<Vec<ParsedFlow>, IngestError> {
    if buf.len() < 24 {
        return Err(IngestError::TruncatedHeader);
    }
    let magic_le = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let (little_endian, ts_scale_ns): (bool, u64) = match magic_le {
        0xa1b2_c3d4 => (true, 1_000),  // microsecond LE
        0xa1b2_3c4d => (true, 1),      // nanosecond LE
        0xd4c3_b2a1 => (false, 1_000), // microsecond BE
        0x4d3c_b2a1 => (false, 1),     // nanosecond BE
        other => return Err(IngestError::UnsupportedPcapMagic(other)),
    };

    let read_u32 = |off: usize| -> u32 {
        let b = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
        if little_endian {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };

    let linktype = read_u32(20);
    if linktype != 1 && linktype != 101 {
        return Err(IngestError::InvalidLinkType(linktype));
    }

    let mut pos = 24usize;
    let mut flows = Vec::new();
    while pos + 16 <= buf.len() {
        let ts_sec = u64::from(read_u32(pos));
        let ts_sub = u64::from(read_u32(pos + 4));
        let incl_len = read_u32(pos + 8) as usize;
        let orig_len = u64::from(read_u32(pos + 12));
        pos += 16;
        if pos + incl_len > buf.len() {
            break;
        }
        let pkt = &buf[pos..pos + incl_len];
        pos += incl_len;

        let ip_off = if linktype == 1 {
            if pkt.len() < 14 {
                continue;
            }
            let ethertype = u16::from_be_bytes([pkt[12], pkt[13]]);
            if ethertype == 0x0800 {
                14
            } else if ethertype == 0x8100
                && pkt.len() >= 18
                && u16::from_be_bytes([pkt[16], pkt[17]]) == 0x0800
            {
                18
            } else {
                continue;
            }
        } else {
            0
        };

        if pkt.len() < ip_off + 20 {
            continue;
        }
        let ip = &pkt[ip_off..];
        let version = ip[0] >> 4;
        if version != 4 {
            continue;
        }
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        if ihl < 20 || ip.len() < ihl {
            continue;
        }
        let proto = ip[9];
        let src_ip = &ip[12..16];
        let dst_ip = &ip[16..20];
        let l4 = &ip[ihl..];

        let (tcp_flags, dns_query) = match proto {
            6 if l4.len() >= 14 => (l4[13], None),
            17 if l4.len() >= 8 => {
                let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                let q = if dst_port == 53 && l4.len() >= 20 {
                    parse_dns_qname(&l4[8..])
                } else {
                    None
                };
                (0, q)
            }
            _ => (0, None),
        };

        flows.push(ParsedFlow {
            timestamp_ns: ts_sec
                .saturating_mul(1_000_000_000)
                .saturating_add(ts_sub.saturating_mul(ts_scale_ns)),
            subject_id: hash_bytes(src_ip),
            dst_endpoint_hash: hash_bytes(dst_ip),
            proto,
            tcp_flags,
            in_bytes: orig_len,
            out_bytes: 0,
            in_pkts: 1,
            out_pkts: 0,
            duration_sec: 0.0,
            dns_query,
        });
    }
    Ok(flows)
}

/// Parses the first question name from a raw DNS UDP payload.
fn parse_dns_qname(dns: &[u8]) -> Option<String> {
    if dns.len() < 13 {
        return None;
    }
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    for _ in 0..16 {
        if pos >= dns.len() {
            return None;
        }
        let len = dns[pos] as usize;
        if len == 0 {
            break;
        }
        // Reject compression pointers in question section
        if (len & 0xc0) != 0 || pos + 1 + len > dns.len() {
            return None;
        }
        let label = std::str::from_utf8(&dns[pos + 1..pos + 1 + len]).ok()?;
        labels.push(label);
        pos += 1 + len;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

/// Parses Zeek TSV logs (`conn.log` or `dns.log`) using the `#fields` header row.
///
/// # Errors
/// Returns [`IngestError`] if `#fields` header is missing from non-empty input.
pub fn parse_zeek_tsv(input: &str) -> Result<Vec<ParsedFlow>, IngestError> {
    let mut fields: Vec<&str> = Vec::new();
    let mut out = Vec::new();

    for line in input.lines() {
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("#fields\t") {
            fields = rest.split('\t').collect();
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if fields.is_empty() {
            return Err(IngestError::InvalidField("missing Zeek #fields header"));
        }
        let cols: Vec<&str> = line.split('\t').collect();
        let get = |name: &str| -> Option<&str> {
            let idx = fields.iter().position(|&f| f == name)?;
            let val = *cols.get(idx)?;
            if val == "-" || val == "(empty)" {
                None
            } else {
                Some(val)
            }
        };

        let ts_sec = get("ts").and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
        let orig_h = get("id.orig_h").unwrap_or("unknown");
        let resp_h = get("id.resp_h").unwrap_or("unknown");
        let proto = match get("proto") {
            Some("tcp") => 6,
            Some("udp") => 17,
            Some("icmp") => 1,
            _ => 0,
        };
        let duration_sec = get("duration")
            .and_then(|s| s.parse::<f32>().ok())
            .unwrap_or(0.0);
        let in_bytes = get("orig_bytes")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let out_bytes = get("resp_bytes")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let in_pkts = get("orig_pkts")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(1);
        let out_pkts = get("resp_pkts")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let dns_query = get("query").map(str::to_owned);
        let tcp_flags = match get("conn_state") {
            Some("S0") => 0x02,
            Some("REJ") | Some("RSTO") | Some("RSTR") => 0x04,
            Some("SF") => 0x11,
            _ => 0,
        };

        out.push(ParsedFlow {
            timestamp_ns: (ts_sec.max(0.0) * 1_000_000_000.0) as u64,
            subject_id: hash_identifier(orig_h),
            dst_endpoint_hash: hash_identifier(resp_h),
            proto,
            tcp_flags,
            in_bytes,
            out_bytes,
            in_pkts,
            out_pkts,
            duration_sec,
            dns_query,
        });
    }
    Ok(out)
}

/// Parses simplified flat JSONL telemetry objects (`shield.event.v1` compatible fields).
#[must_use]
pub fn parse_jsonl(input: &str) -> Vec<ParsedFlow> {
    let mut out = Vec::new();
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('{') {
            continue;
        }
        let ts_ns = extract_json_u64(trimmed, "ts_ns").unwrap_or(0);
        let src = extract_json_str(trimmed, "src").unwrap_or("unknown");
        let dst = extract_json_str(trimmed, "dst").unwrap_or("unknown");
        let proto = extract_json_u64(trimmed, "proto").unwrap_or(6) as u8;
        let tcp_flags = extract_json_u64(trimmed, "tcp_flags").unwrap_or(0) as u8;
        let in_bytes = extract_json_u64(trimmed, "in_bytes").unwrap_or(0);
        let out_bytes = extract_json_u64(trimmed, "out_bytes").unwrap_or(0);
        let in_pkts = extract_json_u64(trimmed, "in_pkts").unwrap_or(1);
        let out_pkts = extract_json_u64(trimmed, "out_pkts").unwrap_or(0);
        let duration_sec = extract_json_f64(trimmed, "dur").unwrap_or(0.0) as f32;
        let dns_query = extract_json_str(trimmed, "dns_query").map(str::to_owned);

        out.push(ParsedFlow {
            timestamp_ns: ts_ns,
            subject_id: hash_identifier(src),
            dst_endpoint_hash: hash_identifier(dst),
            proto,
            tcp_flags,
            in_bytes,
            out_bytes,
            in_pkts,
            out_pkts,
            duration_sec,
            dns_query,
        });
    }
    out
}

fn find_json_value_start<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let after_key = &json[pos + needle.len()..];
    let colon = after_key.find(':')?;
    Some(after_key[colon + 1..].trim_start())
}

fn extract_json_str<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let val = find_json_value_start(json, key)?;
    let inner = val.strip_prefix('"')?;
    let end = inner.find('"')?;
    Some(&inner[..end])
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let val = find_json_value_start(json, key)?;
    let digits: String = val.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u64>().ok()
}

fn extract_json_f64(json: &str, key: &str) -> Option<f64> {
    let val = find_json_value_start(json, key)?;
    let num: String = val
        .chars()
        .take_while(|c| {
            c.is_ascii_digit() || *c == '.' || *c == '-' || *c == 'e' || *c == 'E' || *c == '+'
        })
        .collect();
    num.parse::<f64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_pcap_with_tcp_and_dns() -> Vec<u8> {
        let mut buf = Vec::new();
        // Global header: microsecond LE, v2.4, snaplen 65535, DLT_RAW (101)
        buf.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&65_535u32.to_le_bytes());
        buf.extend_from_slice(&101u32.to_le_bytes());

        // Packet 1: IPv4 + TCP SYN+FIN
        let mut pkt1 = vec![0u8; 40];
        pkt1[0] = 0x45; // IPv4, IHL=5 (20B)
        pkt1[9] = 6; // TCP
        pkt1[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt1[16..20].copy_from_slice(&[198, 51, 100, 9]);
        pkt1[33] = 0x03; // SYN | FIN
        buf.extend_from_slice(&100u32.to_le_bytes());
        buf.extend_from_slice(&500u32.to_le_bytes());
        buf.extend_from_slice(&(pkt1.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(pkt1.len() as u32).to_le_bytes());
        buf.extend_from_slice(&pkt1);

        // Packet 2: IPv4 + UDP DNS query
        let mut dns = vec![0u8; 12];
        dns[5] = 1; // QDCOUNT = 1
        let label = b"ab12cd34ef56gh78ij90";
        dns.push(label.len() as u8);
        dns.extend_from_slice(label);
        dns.push(3);
        dns.extend_from_slice(b"com");
        dns.push(0);
        dns.extend_from_slice(&[0, 1, 0, 1]);

        let mut pkt2 = vec![0u8; 28 + dns.len()];
        pkt2[0] = 0x45;
        pkt2[9] = 17; // UDP
        pkt2[12..16].copy_from_slice(&[10, 0, 0, 3]);
        pkt2[16..20].copy_from_slice(&[8, 8, 8, 8]);
        pkt2[22..24].copy_from_slice(&53u16.to_be_bytes());
        pkt2[28..].copy_from_slice(&dns);
        buf.extend_from_slice(&101u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&(pkt2.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(pkt2.len() as u32).to_le_bytes());
        buf.extend_from_slice(&pkt2);
        buf
    }

    #[test]
    fn test_pcap_zeek_and_jsonl_parsers() {
        let pcap = build_synthetic_pcap_with_tcp_and_dns();
        let flows = parse_pcap(&pcap).unwrap();
        assert_eq!(flows.len(), 2);
        assert_eq!(flows[0].proto, 6);
        assert_eq!(flows[0].tcp_flags, 0x03);
        assert_eq!(flows[1].proto, 17);
        assert_eq!(
            flows[1].dns_query.as_deref(),
            Some("ab12cd34ef56gh78ij90.com")
        );
        let vec = flows[0].to_user_v1_vector();
        assert_eq!(vec[24], 0.0); // dur observed
        assert_eq!(vec[24 + 13], 2.0 / 3.0); // ttl unobservable

        let zeek = "#separator \\x09\n#fields\tts\tid.orig_h\tid.resp_h\tproto\tduration\torig_bytes\tresp_bytes\torig_pkts\tresp_pkts\tconn_state\tquery\n1700000001.5\t10.0.0.5\t1.1.1.1\tudp\t0.12\t90\t120\t1\t1\tSF\ttunnel1234567890abcdef.example\n";
        let zflows = parse_zeek_tsv(zeek).unwrap();
        assert_eq!(zflows.len(), 1);
        assert_eq!(zflows[0].proto, 17);
        assert_eq!(
            zflows[0].dns_query.as_deref(),
            Some("tunnel1234567890abcdef.example")
        );

        let jsonl = "{\"ts_ns\":5000,\"src\":\"10.0.0.1\",\"dst\":\"10.0.0.2\",\"proto\":6,\"tcp_flags\":2,\"in_bytes\":60,\"out_bytes\":0,\"in_pkts\":6,\"out_pkts\":0,\"dur\":0.05}\n";
        let jflows = parse_jsonl(jsonl);
        assert_eq!(jflows.len(), 1);
        assert_eq!(jflows[0].in_pkts, 6);
    }

    #[test]
    fn test_fuzz_pcap_zeek_and_jsonl_2000() {
        let mut rng: u64 = 0xfeed_face_cafe_babe;
        for _ in 0..2000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let len = (rng as usize) % 256;
            let mut raw = vec![0u8; len];
            for b in &mut raw {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                *b = rng as u8;
            }
            let _ = parse_pcap(&raw);
            let s = String::from_utf8_lossy(&raw);
            let _ = parse_zeek_tsv(&s);
            let _ = parse_jsonl(&s);
        }
    }
}
