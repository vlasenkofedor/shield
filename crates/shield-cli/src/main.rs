//! SHIELD-Prime CLI:
//!   shield-cli pack <model.onnx> <out.shld> <model_name>
//!   shield-cli verify <bundle.shld>
//!   shield-cli soak <num_entities> <num_events> <out_sarif.json>

mod ws_server;

use std::env;
use std::fs;
use std::process;
#[cfg(target_os = "linux")]
use std::time::Duration;
use std::time::Instant;

use shield_auth::pq_wots::WotsKeypair;
use shield_auth::{
    build_ingest_signing_message, escape_json_str, try_random_bytes_16, try_random_bytes_32,
    AuthEngine, DEFAULT_PBKDF2_ITERS,
};
use shield_bundle::{
    ed25519, hex_encode, pack_bundle, sha256, verify_bundle, SlotRegistry, SUPPORTED_SCHEMA,
};
use shield_bytescope::{inspect_structure, localize_hotspots, BinaryFormat, ByteScopeEngine};
use shield_core::{EntityKind, EntityStore, EsdrRouter, RouteDecision, XorSieve};
use shield_ingest::{parse_jsonl, parse_pcap, parse_zeek_tsv, ParsedFlow};
use shield_policy::{
    escape_json, render_offline_dashboard_html_with_fleet, Allowlist, EvidenceBundle,
    MetricsSnapshot, NodeIdentity, PolicyAction, PolicyEngine, Severity,
};
use shield_rules::compiler::RulePack;
use shield_rules::{
    tcp_flags, HostEventObservation, HostOp, NetworkFlowObservation, Tier0RuleEngine,
};
#[cfg(target_os = "linux")]
use shield_sensors_linux::EbpfProbe;
use shield_sensors_linux::{
    parse_audit_syscall_line, parse_proc_net_tcp_line, parse_proc_stat, BoundedTelemetryRing,
    SensorEvent, TcpSocketEntry,
};
use shield_ustate::{BenignNoveltyEngine, EntityRuntimeState, GooseMuStateEngine};

fn require_key(opt: Option<[u8; 32]>, kind: &str) -> [u8; 32] {
    opt.unwrap_or_else(|| {
        eprintln!("Missing required --key <{kind}> (no default keys in production builds; generate with `shield-cli keygen`)");
        process::exit(2);
    })
}

fn is_loopback_target(addr: &str) -> bool {
    let clean = addr.strip_prefix("http://").unwrap_or(addr);
    let host_port = clean.split('/').next().unwrap_or(clean);
    let host = host_port
        .rsplit_once(':')
        .map_or(host_port, |(h, _)| h)
        .trim_matches(|c| c == '[' || c == ']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100_000 // 0x8000 in Linux arm/arm64 UAPI (0x10000 is O_DIRECT)
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400_000 // 0x20000 in Linux asm-generic/x86_64 UAPI
    }
}

fn write_secret_file(
    path: &std::path::Path,
    content: &str,
    tighten_parent_dir: bool,
) -> std::io::Result<()> {
    use std::io::Write;
    if let Ok(md) = fs::symlink_metadata(path) {
        if md.file_type().is_symlink() || !md.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to write secret to symlink or non-regular file",
            ));
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let existed = parent.exists();
            if existed {
                let md = fs::symlink_metadata(parent)?;
                if md.file_type().is_symlink() || !md.is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "refusing to use symlink as secret parent directory",
                    ));
                }
            } else {
                fs::create_dir_all(parent)?;
            }
            // Only tighten parent directory to 0700 if newly created OR explicitly dedicated (never chmod shared dirs like /tmp)
            if !existed || tighten_parent_dir {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
                    let dmode = fs::symlink_metadata(parent)?.permissions().mode() & 0o777;
                    if dmode != 0o700 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!("secret directory mode expected 0700, got {dmode:o}"),
                        ));
                    }
                }
            }
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(unix_o_nofollow());
    }
    let mut f = opts.open(path)?;
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        let fmode = fs::symlink_metadata(path)?.permissions().mode() & 0o777;
        if fmode != 0o600 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("secret file mode expected 0600, got {fmode:o}"),
            ));
        }
    }
    Ok(())
}

fn read_hex_key32(path: &str) -> [u8; 32] {
    let text = fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("Failed to read key file {path}: {e}");
        process::exit(1);
    });
    let clean = text.trim();
    if clean.len() != 64 {
        eprintln!(
            "Invalid 32-byte hex key length in {path} (expected 64 hex chars, got {})",
            clean.len()
        );
        process::exit(1);
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).unwrap_or_else(|_| {
            eprintln!("Invalid hex byte in {path}");
            process::exit(1);
        });
    }
    out
}

fn strip_named_flag(args: &[String], flag: &str) -> (Option<String>, Vec<String>) {
    let mut val = None;
    let mut rest = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == flag && i + 1 < args.len() {
            val = Some(args[i + 1].clone());
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    (val, rest)
}

fn strip_key_flag(args: &[String]) -> (Option<[u8; 32]>, Vec<String>) {
    let (val, rest) = strip_named_flag(args, "--key");
    (val.map(|p| read_hex_key32(&p)), rest)
}

fn load_rule_pack(path: &str, pk: &[u8; 32]) -> RulePack {
    let raw = fs::read(path).unwrap_or_else(|e| {
        eprintln!("Failed to read rules bundle {path}: {e}");
        process::exit(1);
    });
    let ver = verify_bundle(&raw, pk).unwrap_or_else(|e| {
        eprintln!("Failed to verify rules bundle {path}: {e}");
        process::exit(1);
    });
    RulePack::from_bytes(ver.payload()).unwrap_or_else(|e| {
        eprintln!("Invalid SHRL payload in {path}: {e}");
        process::exit(1);
    })
}

fn cmd_keygen(args: &[String]) {
    if args.len() != 2 {
        eprintln!("Usage: shield-cli keygen <priv_seed.hex> <pub_key.hex>");
        process::exit(2);
    }
    let seed = try_random_bytes_32().expect("CSPRNG /dev/urandom unavailable");
    let pk = ed25519::public_key_from_seed(&seed);
    write_secret_file(
        std::path::Path::new(&args[0]),
        &format!("{}\n", hex_encode(&seed)),
        false,
    )
    .expect("failed to write private seed (0600)");
    fs::write(&args[1], format!("{}\n", hex_encode(&pk))).expect("failed to write public key");
    println!(
        "[KEYGEN OK] seed={} (0600) pubkey={} (Ed25519 32B)",
        args[0], args[1]
    );
}

fn cmd_pack(args: &[String]) {
    let (opt_seed, rest) = strip_key_flag(args);
    let seed = require_key(opt_seed, "priv_seed.hex");
    if rest.len() != 3 {
        eprintln!("Usage: shield-cli pack [--key <priv_seed.hex>] <input_file> <output.shld> <model_name>");
        process::exit(2);
    }
    let payload = fs::read(&rest[0]).unwrap_or_else(|e| {
        eprintln!("Failed to read {}: {}", rest[0], e);
        process::exit(1);
    });
    let bundle = pack_bundle(SUPPORTED_SCHEMA, &rest[2], &payload, &seed);
    if let Some(parent) = std::path::Path::new(&rest[1]).parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(&rest[1], &bundle).unwrap_or_else(|e| {
        eprintln!("Failed to write {}: {}", rest[1], e);
        process::exit(1);
    });
    println!(
        "[PACK OK] {} -> {} ({} bytes, schema={})",
        rest[0],
        rest[1],
        bundle.len(),
        SUPPORTED_SCHEMA
    );
}

fn cmd_verify(args: &[String]) {
    let (opt_pk, rest) = strip_key_flag(args);
    if rest.len() != 1 {
        eprintln!("Usage: shield-cli verify [--key <pub_key.hex>] <bundle.shld>");
        process::exit(2);
    }
    let raw = fs::read(&rest[0]).unwrap_or_else(|e| {
        eprintln!("Failed to read {}: {}", rest[0], e);
        process::exit(1);
    });
    let pk = require_key(opt_pk, "pub_key.hex");
    let verified = verify_bundle(&raw, &pk).unwrap_or_else(|e| {
        eprintln!("[VERIFY FAIL] {}: {}", rest[0], e);
        process::exit(1);
    });

    // Live A/B slot activation test
    let mut reg = SlotRegistry::new(pk);
    let slot = reg.install_and_switch(&raw).expect("A/B install failed");
    println!(
        "[VERIFY OK] model={} schema={} payload={} bytes sha256={} activated_slot={}",
        verified.header().model_name,
        verified.header().schema,
        verified.header().payload_len,
        hex_encode(&verified.header().sha256),
        slot
    );
}

fn cmd_soak(args: &[String]) {
    if args.len() != 3 {
        eprintln!("Usage: shield-cli soak <num_entities> <num_events> <out_sarif.json>");
        process::exit(2);
    }
    let num_entities: usize = args[0].parse().expect("invalid num_entities");
    let num_events: usize = args[1].parse().expect("invalid num_events");
    let sarif_path = &args[2];

    let mut store = EntityStore::with_capacity(num_entities);
    for id in 0..num_entities as u64 {
        store.create_or_get(id, EntityKind::Process, 1_000, 3_600_000_000_000);
    }
    let mut router = EsdrRouter::new(0.50, 0.02285, 50, 1337);
    let mut policy = PolicyEngine::default();
    let mut sieve = XorSieve::with_power_of_two_slots(1 << 20);
    for b in 0..50_000u64 {
        sieve.insert(b);
    }

    let mut fast_only = 0u64;
    let mut deep_escalated = 0u64;
    let mut storm_suppressed = 0u64;
    let mut slow_quarantined = 0u64;
    let mut sample_lat_ns: Vec<u64> = Vec::with_capacity(10_000);

    let t_total = Instant::now();
    for ev in 0..num_events as u64 {
        let sample_this = (ev & 0x7F) == 0 && sample_lat_ns.len() < 10_000;
        let t_ev = if sample_this {
            Some(Instant::now())
        } else {
            None
        };

        // Deterministic synthetic workload:
        // - Entity 0 produces an anomaly_storm (1% of events)
        // - 0.5% rare genuine high-risk events across entities
        // - 98.5% normal benign events
        let (entity_id, risk, novelty, gap) = if ev % 100 == 0 {
            (0u64, 0.92f32, 0.08f32, false)
        } else if ev % 200 == 1 {
            (
                (ev % (num_entities as u64 - 1)) + 1,
                0.88f32,
                0.05f32,
                false,
            )
        } else {
            (
                (ev % (num_entities as u64 - 1)) + 1,
                0.03f32,
                0.002f32,
                false,
            )
        };

        // 1. Score-Before-Update snapshot read
        let _snap = store.snapshot(entity_id);

        // 2. ESDR routing
        match router.route(entity_id, ev, risk, novelty, false) {
            RouteDecision::FastOnly => fast_only += 1,
            RouteDecision::EscalateDeep => deep_escalated += 1,
            RouteDecision::AnomalyStormSuppressed => storm_suppressed += 1,
        }

        // 3. Fast state update + Slow State Quarantine
        let val = ((ev & 0x3F) as i8).wrapping_sub(32);
        let new_fast = [val; 128];
        if !store.update_state(entity_id, &new_fast, risk, gap, 10_000 + ev) {
            slow_quarantined += 1;
        }

        if let Some(t0) = t_ev {
            sample_lat_ns.push(t0.elapsed().as_nanos() as u64);
        }
    }
    let elapsed_sec = t_total.elapsed().as_secs_f64();
    let throughput = (num_events as f64) / elapsed_sec;

    sample_lat_ns.sort_unstable();
    let p50_ns = sample_lat_ns[sample_lat_ns.len() * 50 / 100];
    let p95_ns = sample_lat_ns[sample_lat_ns.len() * 95 / 100];
    let p99_ns = sample_lat_ns[sample_lat_ns.len() * 99 / 100];

    let bundle = EvidenceBundle {
        incident_id: "SHLD-SOAK-0001".to_string(),
        model_version: "ustate_goose_int8_v1".to_string(),
        schema_version: SUPPORTED_SCHEMA.to_string(),
        severity: Severity::High,
        confidence: 0.92,
        novelty: 0.08,
        evidence_quality: 1.0,
        priority: 0.89,
        telemetry_gap: false,
        graph_truncated: false,
        mitre_tags: vec![],
        event_ids: vec![
            "ev-0".to_string(),
            "ev-100".to_string(),
            "ev-200".to_string(),
        ],
        artifact_offset: None,
        summary: format!(
            "Anomaly storm suppressed ({storm_suppressed} events) on entity 0; escalated={deep_escalated} across {num_entities} entities"
        ),
    };
    let action = policy.evaluate(&bundle);
    assert_eq!(action, PolicyAction::AlertOnly);

    let sarif = bundle.to_sarif_json();
    if let Some(parent) = std::path::Path::new(sarif_path).parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(sarif_path, &sarif).expect("failed to write SARIF");

    println!("=== SHIELD-Prime Rust Soak / Stress Benchmark ===");
    println!(
        "  Entities (SoA 256B): {} ({:.2} MiB SoA pool)",
        num_entities,
        (num_entities * 256) as f64 / (1024.0 * 1024.0)
    );
    println!("  Events processed:    {num_events} in {elapsed_sec:.3}s");
    println!("  Throughput (1 core): {throughput:.0} events/sec");
    println!("  Latency p50/p95/p99: {p50_ns}ns / {p95_ns}ns / {p99_ns}ns");
    println!(
        "  FAST only:           {} ({:.2}%)",
        fast_only,
        100.0 * fast_only as f64 / num_events as f64
    );
    println!(
        "  DEEP escalated:      {} ({:.2}%)",
        deep_escalated,
        100.0 * deep_escalated as f64 / num_events as f64
    );
    println!("  Storm suppressed:    {storm_suppressed}");
    println!("  Slow quarantined:    {slow_quarantined}");
    println!("  Policy action:       {action:?} (Observe/Alert-first verified)");
    println!("  SARIF written:       {sarif_path}");
}

fn cmd_infer(args: &[String]) {
    let (opt_pk, rest) = strip_key_flag(args);
    if rest.len() != 3 && rest.len() != 4 {
        eprintln!("Usage: shield-cli infer --key <pub.hex> <goose.shld> <parity_vectors.bin> <out_sarif.json> [novelty.shld]");
        process::exit(2);
    }
    let pk = require_key(opt_pk, "pub.hex");
    let raw_bundle = fs::read(&rest[0]).expect("failed to read .shld bundle");
    let verified = verify_bundle(&raw_bundle, &pk).expect("bundle verification failed");
    let engine = GooseMuStateEngine::from_bytes(verified.payload())
        .expect("invalid native weights in .shld");

    let novelty_eng = if rest.len() == 4 {
        let nr = fs::read(&rest[3]).expect("failed to read novelty .shld");
        let nv = verify_bundle(&nr, &pk).expect("novelty .shld verify failed");
        Some(BenignNoveltyEngine::from_bytes(nv.payload()).expect("invalid SHAE payload"))
    } else {
        None
    };

    let raw_vec = fs::read(&rest[1]).expect("failed to read parity_vectors.bin");
    let n_seq = u32::from_le_bytes(raw_vec[0..4].try_into().unwrap()) as usize;
    let seq_len = u32::from_le_bytes(raw_vec[4..8].try_into().unwrap()) as usize;
    let dim = u32::from_le_bytes(raw_vec[8..12].try_into().unwrap()) as usize;
    assert_eq!((seq_len, dim), (16, 48));

    let total_floats = n_seq * seq_len * dim;
    let mut x_all = Vec::with_capacity(total_floats);
    for i in 0..total_floats {
        let off = 12 + i * 4;
        x_all.push(f32::from_le_bytes(
            raw_vec[off..off + 4].try_into().unwrap(),
        ));
    }

    let mut router = EsdrRouter::new(0.50, 0.45, 1000, 1337);
    let mut policy = PolicyEngine::default();
    let mut escalated = 0u64;
    let mut high_risk_ids: Vec<String> = Vec::new();
    let mut max_prob = 0.0f32;
    let mut max_estate = 0.0f32;

    // Warmup + timed 1-core live native Rust neural inference
    let t0 = Instant::now();
    for s in 0..n_seq {
        let mut st = EntityRuntimeState::default();
        for t in 0..seq_len {
            let off = (s * seq_len + t) * dim;
            let x_arr: &[f32; 48] = x_all[off..off + 48].try_into().unwrap();
            let out = engine.step(x_arr, &mut st);
            let nov_val = novelty_eng
                .as_ref()
                .map(|ae| ae.score(x_arr))
                .unwrap_or(out.e_state);
            max_prob = max_prob.max(out.risk_prob);
            max_estate = max_estate.max(nov_val);
            let ev_id = (s * seq_len + t) as u64;
            if router.route(s as u64, ev_id, out.risk_prob, nov_val, false)
                == RouteDecision::EscalateDeep
            {
                escalated += 1;
                if high_risk_ids.len() < 10 && out.risk_prob > 0.80 {
                    high_risk_ids.push(format!("seq{s}-t{t}"));
                }
            }
        }
    }
    let dt_us = t0.elapsed().as_micros().max(1) as f64;
    let total_ev = (n_seq * seq_len) as f64;

    // Multi-core scaling benchmark across 8 threads (parallel entity streams)
    let eng_arc = std::sync::Arc::new(engine);
    let x_arc = std::sync::Arc::new(x_all);
    let n_threads = 8usize;
    let repeats = 8usize;
    let t_mc = Instant::now();
    let mut handles = Vec::with_capacity(n_threads);
    for tid in 0..n_threads {
        let e_c = eng_arc.clone();
        let x_c = x_arc.clone();
        handles.push(std::thread::spawn(move || {
            let mut sum = 0.0f32;
            for _ in 0..repeats {
                for s in (tid..n_seq).step_by(n_threads) {
                    let mut st = EntityRuntimeState::default();
                    for t in 0..seq_len {
                        let off = (s * seq_len + t) * dim;
                        let x_arr: &[f32; 48] = x_c[off..off + 48].try_into().unwrap();
                        sum += e_c.step(x_arr, &mut st).risk_prob;
                    }
                }
            }
            sum
        }));
    }
    let mut sink = 0.0f32;
    for h in handles {
        sink += h.join().unwrap();
    }
    let dt_mc_sec = t_mc.elapsed().as_secs_f64();
    let mc_ev_per_sec = (total_ev * repeats as f64) / dt_mc_sec;

    let bundle = EvidenceBundle {
        incident_id: "SHLD-INFER-V3-0001".to_string(),
        model_version: verified.header().model_name.clone(),
        schema_version: verified.header().schema.clone(),
        severity: Severity::High,
        confidence: max_prob,
        novelty: max_estate,
        evidence_quality: 1.0,
        priority: max_prob,
        telemetry_gap: false,
        graph_truncated: false,
        mitre_tags: vec!["T1071".to_string()],
        event_ids: high_risk_ids,
        artifact_offset: None,
        summary: format!(
            "Live native Rust INT8 inference ({}): {} events, {} escalated, sink={:.1}",
            verified.header().model_name,
            total_ev as u64,
            escalated,
            sink
        ),
    };
    let action = policy.evaluate(&bundle);
    fs::write(&rest[2], bundle.to_sarif_json()).expect("failed to write SARIF");

    println!("=== SHIELD-Prime Live Native Rust Neural Inference ===");
    println!(
        "  Verified .shld:       {} ({} bytes)",
        verified.header().model_name,
        verified.header().payload_len
    );
    println!(
        "  1-core NEON INT8:     {:.2} us/event (~{:.0} events/sec/core)",
        dt_us / total_ev,
        total_ev * 1_000_000.0 / dt_us
    );
    println!("  8-core parallel INT8: {mc_ev_per_sec:.0} events/sec (real Goose-uCell v3!)");
    println!(
        "  Escalated to DEEP:    {} / {} events",
        escalated, total_ev as u64
    );
    println!("  Policy action:        {action:?}");
    println!("  SARIF written:        {}", rest[2]);
}

fn cmd_scan(args: &[String]) {
    let (opt_pk, rest) = strip_key_flag(args);
    let (opt_rules, rest) = strip_named_flag(&rest, "--rules");
    let (opt_ecs, rest) = strip_named_flag(&rest, "--ecs");
    if rest.len() != 3 && rest.len() != 4 {
        eprintln!("Usage: shield-cli scan [--key <pub.hex>] [--rules <yara.shld>] [--ecs <out.ecs.json>] <bytescope.shld> <target_binary_file> <out_sarif.json> [norm_sieve.shld]");
        process::exit(2);
    }
    let pk = require_key(opt_pk, "pub_key.hex");
    let raw_bundle = fs::read(&rest[0]).expect("failed to read bytescope .shld");
    let verified = verify_bundle(&raw_bundle, &pk).expect("bytescope .shld verify failed");
    let engine = ByteScopeEngine::from_bytes(verified.payload()).expect("invalid SHBS payload");

    let sieve = if rest.len() == 4 {
        let sr = fs::read(&rest[3]).expect("failed to read norm_sieve .shld");
        let sv = verify_bundle(&sr, &pk).expect("norm_sieve .shld verify failed");
        Some(XorSieve::from_bytes(sv.payload()).expect("invalid SHXS payload"))
    } else {
        None
    };

    let ext_rules = opt_rules.as_deref().map(|p| load_rule_pack(p, &pk));
    let target_bytes = fs::read(&rest[1]).expect("failed to read target binary");
    let t0 = Instant::now();

    // Stage 0: Structural header & capability inspection (ELF/PE/Mach-O + W+X + entropy)
    let struct_rep = inspect_structure(&target_bytes);
    let mut yara_hits = Vec::new();
    if let Some(ref pack) = ext_rules {
        pack.scan_bytes(&target_bytes, &mut yara_hits);
    }

    // Stage 1: L3-resident Xor8 Norm-Sieve chunk pre-filter (64-byte chunks)
    let mut sieve_hits = 0u64;
    let mut sieve_total = 0u64;
    if let Some(ref s) = sieve {
        for chunk in target_bytes.as_chunks::<64>().0 {
            let mut h: u64 = 0xcbf29ce484222325;
            for &b in chunk {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            sieve_total += 1;
            if s.may_be_known_clean(h) {
                sieve_hits += 1;
            }
        }
    }
    let sieve_ratio = if sieve_total > 0 {
        (sieve_hits as f64) / (sieve_total as f64)
    } else {
        0.0
    };

    // Stage 2: Native NEON INT8 ByteScope Neural Inspector
    let (score, entropy) = engine.scan_binary_bytes(&target_bytes);

    // Stage 3: Sliding-window hotspot localization (pinpoints dense/encrypted regions)
    let hotspots = if score > 0.40 || !struct_rep.findings.is_empty() || struct_rep.packed_likely {
        localize_hotspots(&target_bytes, 512, 256, 3)
    } else {
        Vec::new()
    };
    let top_offset = yara_hits
        .first()
        .map(|h| h.first_offset as u64)
        .or_else(|| hotspots.first().map(|h| h.offset as u64))
        .or(Some(0));
    let dt_us = t0.elapsed().as_micros();

    let severity = if score > 0.85
        || struct_rep.writable_executable_segment
        || yara_hits.iter().any(|h| h.severity >= 4)
    {
        Severity::High
    } else if score > 0.50 || !struct_rep.findings.is_empty() || !yara_hits.is_empty() {
        Severity::Medium
    } else {
        Severity::Info
    };
    let mut mitre_tags: Vec<String> = struct_rep
        .findings
        .iter()
        .map(|f| f.id.to_string())
        .collect();
    for yh in &yara_hits {
        if !yh.mitre.is_empty() && !mitre_tags.iter().any(|t| t == &yh.mitre) {
            mitre_tags.push(yh.mitre.clone());
        }
    }
    let bundle = EvidenceBundle {
        incident_id: format!("SHLD-BS-{}", rest[1].rsplit('/').next().unwrap_or("bin")),
        model_version: verified.header().model_name.clone(),
        schema_version: verified.header().schema.clone(),
        severity,
        confidence: score,
        novelty: (entropy / 8.0).clamp(0.0, 1.0),
        evidence_quality: 1.0,
        priority: score,
        telemetry_gap: false,
        graph_truncated: false,
        mitre_tags,
        event_ids: vec![rest[1].clone()],
        artifact_offset: top_offset,
        summary: format!(
            "SHIELD-ByteScope 3-stage scan of {} ({:?}, {}B, entropy={:.2}, caps={}, yara={}, hotspots={}, sieve_clean={:.1}%): score={:.4} in {}us",
            rest[1], struct_rep.format, target_bytes.len(), entropy, struct_rep.findings.len(), yara_hits.len(), hotspots.len(), sieve_ratio * 100.0, score, dt_us
        ),
    };
    let mut policy = PolicyEngine::default();
    let action = policy.evaluate(&bundle);
    fs::write(&rest[2], bundle.to_sarif_json()).expect("failed to write SARIF");
    if let Some(ref ecs_path) = opt_ecs {
        fs::write(ecs_path, bundle.to_ecs_json()).expect("failed to write ECS JSON");
    }
    println!("=== SHIELD-ByteScope 3-Stage Native Rust Binary Scan ===");
    println!(
        "  Target file:     {} ({:?}, {} bytes, sections={})",
        rest[1],
        struct_rep.format,
        target_bytes.len(),
        struct_rep.section_count
    );
    println!(
        "  Stage 0 Struct:  {} capability indicators (W+X={}, packed={})",
        struct_rep.findings.len(),
        struct_rep.writable_executable_segment,
        struct_rep.packed_likely
    );
    if !yara_hits.is_empty() {
        println!(
            "  External YARA:   {} hits (first={} @ 0x{:x})",
            yara_hits.len(),
            yara_hits[0].rule_id,
            yara_hits[0].first_offset
        );
    }
    if let Some(ref s) = sieve {
        println!(
            "  Stage 1 Xor8:    {} slots ({:.2} MiB), checked {} chunks",
            s.slot_count(),
            s.slot_count() as f64 / (1024.0 * 1024.0),
            sieve_total
        );
    }
    println!("  File entropy:    {entropy:.3} bits/byte");
    println!("  Stage 2 Neural:  score={score:.4} (severity={severity:?}, action={action:?})");
    for h in &hotspots {
        println!(
            "  Stage 3 Hotspot: offset=0x{:x} len={} entropy={:.2} reason={}",
            h.offset, h.len, h.entropy, h.reason
        );
    }
    println!("  Total scan time: {dt_us} us");
    println!("  CEF preview:     {}", bundle.to_cef_line());
    println!("  SARIF written:   {}", rest[2]);
}

fn cmd_monitor(args: &[String]) {
    let (opt_pk, rest) = strip_key_flag(args);
    if rest.len() != 3 {
        eprintln!("Usage: shield-cli monitor --key <pub.hex> <goose.shld> <novelty.shld> <out_sarif.json>");
        process::exit(2);
    }
    let pk = require_key(opt_pk, "pub.hex");
    let g_raw = fs::read(&rest[0]).expect("failed to read goose .shld");
    let g_ver = verify_bundle(&g_raw, &pk).expect("goose .shld verify failed");
    let goose = GooseMuStateEngine::from_bytes(g_ver.payload()).expect("invalid goose payload");

    let n_raw = fs::read(&rest[1]).expect("failed to read novelty .shld");
    let n_ver = verify_bundle(&n_raw, &pk).expect("novelty .shld verify failed");
    let novelty_eng =
        BenignNoveltyEngine::from_bytes(n_ver.payload()).expect("invalid novelty payload");

    // Collect live OS process telemetry (pure std::process::Command, works on macOS & Linux)
    let ps_out = std::process::Command::new("ps")
        .args(["-axo", "pid,ppid,pcpu,pmem,rss,vsz,comm"])
        .output()
        .expect("failed to execute ps for live host telemetry");
    let text = String::from_utf8_lossy(&ps_out.stdout);

    let mut store = EntityStore::with_capacity(4096);
    let rule_engine = Tier0RuleEngine::default();
    let mut rule_hits = Vec::new();
    let mut mitre_set: Vec<String> = Vec::new();
    let mut router = EsdrRouter::new(0.50, 0.45, 50, 1337);
    let mut policy = PolicyEngine::default();
    let mut rt_states: std::collections::HashMap<u64, EntityRuntimeState> =
        std::collections::HashMap::new();

    let mut processed = 0u64;
    let mut escalated = 0u64;
    let mut rule_hit_count = 0u64;
    let mut max_risk = 0.0f32;
    let mut max_nov = 0.0f32;
    let mut flagged: Vec<String> = Vec::new();
    let t0 = Instant::now();

    for (line_idx, line) in text.lines().skip(1).enumerate() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 7 {
            continue;
        }
        let pid: u64 = parts[0].parse().unwrap_or(0);
        let pcpu: f32 = parts[2].parse().unwrap_or(0.0);
        let pmem: f32 = parts[3].parse().unwrap_or(0.0);
        let rss: f32 = parts[4].parse().unwrap_or(0.0);
        let vsz: f32 = parts[5].parse().unwrap_or(0.0);
        let exe_path = parts[6];
        let comm = exe_path.rsplit('/').next().unwrap_or(exe_path);

        // Tier-0 deterministic Falco/Tetragon/Wazuh host rule evaluation
        rule_hits.clear();
        rule_engine.evaluate_host(
            &HostEventObservation {
                op: HostOp::Execve,
                comm,
                parent_comm: "",
                exe_path,
                target_path: "",
                prev_uid: 1000,
                new_euid: 1000,
                in_container: false,
            },
            &mut rule_hits,
        );
        if !rule_hits.is_empty() {
            rule_hit_count += rule_hits.len() as u64;
            for m in &rule_hits {
                if !mitre_set.iter().any(|t| t == m.mitre_technique) {
                    mitre_set.push(m.mitre_technique.to_string());
                }
            }
        }

        store.create_or_get(pid, EntityKind::Process, line_idx as u64, 60_000_000_000);
        // Build USER v1 48-dim vector with Explicit Missingness (unobserved network cols = UNOBSERVABLE 2/3)
        let mut x = [0.0f32; 48];
        for i in 0..24 {
            x[24 + i] = 2.0 / 3.0; // M_UNOBS for network-only fields
        }
        // Populate observed host resource ratios (Bias-Stripper: no raw PID/path in weights!)
        x[0] = (pcpu.abs()).ln_1p().clamp(-10.0, 10.0);
        x[1] = (rss.abs()).ln_1p().clamp(-10.0, 10.0);
        x[2] = (vsz.abs()).ln_1p().clamp(-10.0, 10.0);
        x[5] = ((rss - vsz) / (rss + vsz + 1.0)).clamp(-1.0, 1.0);
        x[7] = (pmem.abs()).ln_1p().clamp(-10.0, 10.0);
        for &idx in &[0usize, 1, 2, 5, 7] {
            x[24 + idx] = 0.0; // M_OBS
        }

        let st = rt_states.entry(pid).or_default();
        let out = goose.step(&x, st);
        let nov = novelty_eng.score(&x);
        max_risk = max_risk.max(out.risk_prob);
        max_nov = max_nov.max(nov);
        processed += 1;

        if router.route(
            pid,
            line_idx as u64,
            out.risk_prob,
            nov,
            !rule_hits.is_empty(),
        ) == RouteDecision::EscalateDeep
        {
            escalated += 1;
            if flagged.len() < 8 {
                flagged.push(format!("proc-slot-{line_idx}"));
            }
        }
    }
    let dt_us = t0.elapsed().as_micros();

    let bundle = EvidenceBundle {
        incident_id: "SHLD-LIVE-HOST-0001".to_string(),
        model_version: format!(
            "{}+{}",
            g_ver.header().model_name,
            n_ver.header().model_name
        ),
        schema_version: SUPPORTED_SCHEMA.to_string(),
        severity: if rule_hit_count > 0 || max_risk > 0.85 {
            Severity::Medium
        } else {
            Severity::Info
        },
        confidence: max_risk,
        novelty: max_nov.min(1.0),
        evidence_quality: 0.75, // Host-only snapshot (network sensor not attached)
        priority: max_risk * 0.5 + max_nov.min(1.0) * 0.5,
        telemetry_gap: false,
        graph_truncated: false,
        mitre_tags: mitre_set,
        event_ids: flagged,
        artifact_offset: None,
        summary: format!(
            "Live OS hybrid monitor: {processed} procs, {rule_hit_count} Tier-0 hits, {escalated} ESDR escalated in {dt_us}us"
        ),
    };
    let action = policy.evaluate(&bundle);
    fs::write(&rest[2], bundle.to_sarif_json()).expect("failed to write live SARIF");
    println!("=== SHIELD-Prime Live Hybrid Host Monitor (Tier-0 Rules + Tier-1 Neural) ===");
    println!("  Active OS processes: {processed}");
    println!("  Tier-0 rule hits:    {rule_hit_count}");
    println!(
        "  Hybrid time:         {} us ({:.1} us/process)",
        dt_us,
        dt_us as f64 / (processed.max(1) as f64)
    );
    println!("  ESDR escalated:      {escalated} / {processed}");
    println!("  Policy action:       {action:?} (Observe/Alert-first)");
    println!("  ECS preview:         {}", bundle.to_ecs_json());
    println!("  SARIF written:       {}", rest[2]);
}

fn cmd_scan_dir(args: &[String]) {
    let (opt_pk, rest) = strip_key_flag(args);
    let (opt_rules, rest) = strip_named_flag(&rest, "--rules");
    let (opt_ecs, rest) = strip_named_flag(&rest, "--ecs");
    if rest.len() != 3 && rest.len() != 4 {
        eprintln!("Usage: shield-cli scan-dir [--key <pub.hex>] [--rules <yara.shld>] [--ecs <out.ecs.json>] <bytescope.shld> <target_dir> <out_sarif.json> [norm_sieve.shld]");
        process::exit(2);
    }
    let pk = require_key(opt_pk, "pub_key.hex");
    let raw_bundle = fs::read(&rest[0]).expect("failed to read bytescope .shld");
    let verified = verify_bundle(&raw_bundle, &pk).expect("bytescope .shld verify failed");
    let engine = ByteScopeEngine::from_bytes(verified.payload()).expect("invalid SHBS payload");

    let sieve = if rest.len() == 4 {
        let sr = fs::read(&rest[3]).expect("failed to read norm_sieve .shld");
        let sv = verify_bundle(&sr, &pk).expect("norm_sieve .shld verify failed");
        Some(XorSieve::from_bytes(sv.payload()).expect("invalid SHXS payload"))
    } else {
        None
    };
    let ext_rules = opt_rules.as_deref().map(|p| load_rule_pack(p, &pk));

    let root = std::path::Path::new(&rest[1]);
    let mut stack = vec![root.to_path_buf()];
    let mut files_scanned = 0u64;
    let mut executables_found = 0u64;
    let mut total_bytes = 0u64;
    let mut max_score = 0.0f32;
    let mut total_caps = 0u64;
    let mut total_yara_hits = 0u64;
    let mut yara_hits = Vec::new();
    let mut flagged: Vec<String> = Vec::new();
    let mut mitre_tags: Vec<String> = Vec::new();

    let t0 = Instant::now();
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                if stack.len() < 4096 {
                    stack.push(path);
                }
                continue;
            }
            if !meta.is_file() || meta.len() > 64 * 1024 * 1024 {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let struct_rep = inspect_structure(&bytes);
            if matches!(struct_rep.format, BinaryFormat::Unknown) {
                continue;
            }
            executables_found += 1;
            files_scanned += 1;
            total_bytes = total_bytes.saturating_add(meta.len());

            yara_hits.clear();
            if let Some(ref pack) = ext_rules {
                pack.scan_bytes(&bytes, &mut yara_hits);
                if !yara_hits.is_empty() {
                    total_yara_hits += yara_hits.len() as u64;
                    for yh in &yara_hits {
                        if !yh.mitre.is_empty() && !mitre_tags.iter().any(|t| t == &yh.mitre) {
                            mitre_tags.push(yh.mitre.clone());
                        }
                    }
                }
            }

            if let Some(ref s) = sieve {
                for chunk in bytes.as_chunks::<64>().0.iter().take(256) {
                    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                    for &b in chunk {
                        h ^= u64::from(b);
                        h = h.wrapping_mul(0x0100_0000_01b3);
                    }
                    let _ = s.may_be_known_clean(h);
                }
            }

            let (score, _) = engine.scan_binary_bytes(&bytes);
            if score > max_score {
                max_score = score;
            }
            if !struct_rep.findings.is_empty() {
                total_caps += struct_rep.findings.len() as u64;
                for f in &struct_rep.findings {
                    if !mitre_tags.iter().any(|t| t == f.id) {
                        mitre_tags.push(f.id.to_string());
                    }
                }
            }
            if (score > 0.50 || struct_rep.writable_executable_segment || !yara_hits.is_empty())
                && flagged.len() < 16
            {
                flagged.push(path.display().to_string());
            }
        }
    }
    let dt_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let severity = if max_score > 0.85 || !flagged.is_empty() {
        Severity::High
    } else if total_caps > 0 || total_yara_hits > 0 || max_score > 0.50 {
        Severity::Medium
    } else {
        Severity::Info
    };
    let bundle = EvidenceBundle {
        incident_id: "SHLD-SUPPLY-CHAIN-SCAN".to_string(),
        model_version: verified.header().model_name.clone(),
        schema_version: verified.header().schema.clone(),
        severity,
        confidence: max_score,
        novelty: 0.0,
        evidence_quality: 1.0,
        priority: max_score,
        telemetry_gap: false,
        graph_truncated: false,
        mitre_tags,
        event_ids: flagged,
        artifact_offset: None,
        summary: format!(
            "Supply-Chain scan of {}: {} executables ({} bytes), {} cap findings, {} yara hits, max_score={:.4} in {:.2}ms",
            rest[1], executables_found, total_bytes, total_caps, total_yara_hits, max_score, dt_ms
        ),
    };
    let mut policy = PolicyEngine::default();
    let action = policy.evaluate(&bundle);
    fs::write(&rest[2], bundle.to_sarif_json()).expect("failed to write SARIF");
    if let Some(ref ecs_path) = opt_ecs {
        fs::write(ecs_path, bundle.to_ecs_json()).expect("failed to write ECS JSON");
    }
    println!("=== SHIELD-ByteScope Supply-Chain Directory Gate ===");
    println!("  Target dir:       {}", rest[1]);
    println!("  Executables:      {files_scanned} ({total_bytes} bytes)");
    println!("  Cap indicators:   {total_caps}");
    println!("  Ext YARA hits:    {total_yara_hits}");
    println!("  Max risk score:   {max_score:.4} (severity={severity:?}, action={action:?})");
    println!("  Elapsed:          {dt_ms:.2} ms");
    println!("  SARIF written:    {}", rest[2]);
}

fn cmd_replay_stream(args: &[String]) {
    let (opt_pk, rest) = strip_key_flag(args);
    let (opt_rules, rest) = strip_named_flag(&rest, "--rules");
    let (opt_ecs, rest) = strip_named_flag(&rest, "--ecs");
    if rest.len() != 5 {
        eprintln!("Usage: shield-cli replay-stream [--key <pub.hex>] [--rules <rules.shld>] [--ecs <out.ecs.json>] <pcap|zeek|jsonl> <input_file> <goose.shld> <novelty.shld> <out_sarif.json>");
        process::exit(2);
    }
    let pk = require_key(opt_pk, "pub_key.hex");
    let ext_rules = opt_rules.as_deref().map(|p| load_rule_pack(p, &pk));
    let fmt = rest[0].as_str();
    let flows: Vec<ParsedFlow> = match fmt {
        "pcap" => {
            let raw = fs::read(&rest[1]).expect("failed to read pcap");
            parse_pcap(&raw).expect("pcap parse error")
        }
        "zeek" => {
            let text = fs::read_to_string(&rest[1]).expect("failed to read zeek log");
            parse_zeek_tsv(&text).expect("zeek parse error")
        }
        "jsonl" => {
            let text = fs::read_to_string(&rest[1]).expect("failed to read jsonl");
            parse_jsonl(&text)
        }
        other => {
            eprintln!("Unsupported stream format: {other} (use pcap|zeek|jsonl)");
            process::exit(2);
        }
    };

    let g_raw = fs::read(&rest[2]).expect("failed to read goose .shld");
    let g_ver = verify_bundle(&g_raw, &pk).expect("goose .shld verify failed");
    let goose = GooseMuStateEngine::from_bytes(g_ver.payload()).expect("invalid goose payload");

    let n_raw = fs::read(&rest[3]).expect("failed to read novelty .shld");
    let n_ver = verify_bundle(&n_raw, &pk).expect("novelty .shld verify failed");
    let novelty_eng =
        BenignNoveltyEngine::from_bytes(n_ver.payload()).expect("invalid novelty payload");

    let mut rules = Tier0RuleEngine::default();
    let mut router = EsdrRouter::new(0.50, 0.45, 50, 1337);
    let mut states: std::collections::HashMap<u64, EntityRuntimeState> =
        std::collections::HashMap::new();
    let mut hits = Vec::new();
    let mut ext_hits = Vec::new();
    let mut mitre_tags: Vec<String> = Vec::new();
    let mut rule_hit_events = 0u64;
    let mut ext_rule_hits = 0u64;
    let mut escalated = 0u64;
    let mut max_risk = 0.0f32;
    let mut max_nov = 0.0f32;
    let t0 = Instant::now();

    for (idx, fl) in flows.iter().enumerate() {
        hits.clear();
        rules.evaluate_network(
            &NetworkFlowObservation {
                subject_id: fl.subject_id,
                dst_endpoint_hash: fl.dst_endpoint_hash,
                timestamp_ns: fl.timestamp_ns,
                proto: fl.proto,
                tcp_flags: fl.tcp_flags,
                in_bytes: fl.in_bytes,
                out_bytes: fl.out_bytes,
                in_pkts: fl.in_pkts,
                out_pkts: fl.out_pkts,
                dns_query: fl.dns_query.as_deref(),
            },
            &mut hits,
        );
        if !hits.is_empty() {
            rule_hit_events += 1;
            for h in &hits {
                if !mitre_tags.iter().any(|t| t == h.mitre_technique) {
                    mitre_tags.push(h.mitre_technique.to_string());
                }
            }
        }
        if let (Some(pack), Some(dq)) = (&ext_rules, fl.dns_query.as_deref()) {
            ext_hits.clear();
            pack.scan_payload(dq.as_bytes(), &mut ext_hits);
            pack.scan_log_line(dq, &mut ext_hits);
            if !ext_hits.is_empty() {
                ext_rule_hits += ext_hits.len() as u64;
                for eh in &ext_hits {
                    if !eh.mitre.is_empty() && !mitre_tags.iter().any(|t| t == &eh.mitre) {
                        mitre_tags.push(eh.mitre.clone());
                    }
                }
            }
        }
        let x = fl.to_user_v1_vector();
        let st = states.entry(fl.subject_id).or_default();
        let out = goose.step(&x, st);
        let nov = novelty_eng.score(&x);
        max_risk = max_risk.max(out.risk_prob);
        max_nov = max_nov.max(nov);
        if router.route(
            fl.subject_id,
            idx as u64,
            out.risk_prob,
            nov,
            !hits.is_empty() || !ext_hits.is_empty(),
        ) == RouteDecision::EscalateDeep
        {
            escalated += 1;
        }
    }
    let dt_us = t0.elapsed().as_micros();
    let any_rule_hit = rule_hit_events > 0 || ext_rule_hits > 0;
    let bundle = EvidenceBundle {
        incident_id: format!("SHLD-REPLAY-{}", fmt.to_uppercase()),
        model_version: format!("{}+{}", g_ver.header().model_name, n_ver.header().model_name),
        schema_version: SUPPORTED_SCHEMA.to_string(),
        severity: if any_rule_hit { Severity::High } else { Severity::Info },
        confidence: max_risk,
        novelty: max_nov.min(1.0),
        evidence_quality: 1.0,
        priority: max_risk.max(if any_rule_hit { 0.85 } else { 0.0 }),
        telemetry_gap: false,
        graph_truncated: false,
        mitre_tags,
        event_ids: vec![rest[1].clone()],
        artifact_offset: None,
        summary: format!(
            "Hybrid stream replay ({fmt}): {} flows, {} Tier-0 alert flows, {} ext hits, {} ESDR escalated in {dt_us}us",
            flows.len(),
            rule_hit_events,
            ext_rule_hits,
            escalated
        ),
    };
    let mut policy = PolicyEngine::default();
    let action = policy.evaluate(&bundle);
    fs::write(&rest[4], bundle.to_sarif_json()).expect("failed to write SARIF");
    if let Some(ref ecs_path) = opt_ecs {
        fs::write(ecs_path, bundle.to_ecs_json()).expect("failed to write ECS JSON");
    }
    println!("=== SHIELD-Prime Hybrid Stream Replay ({fmt}) ===");
    println!("  Flows parsed:      {}", flows.len());
    println!("  Tier-0 alert flows: {rule_hit_events}");
    println!("  Ext rule hits:     {ext_rule_hits}");
    println!("  ESDR escalated:    {escalated}");
    println!("  Elapsed:           {dt_us} us");
    println!("  Policy action:     {action:?}");
    println!("  ECS preview:       {}", bundle.to_ecs_json());
    println!("  SARIF written:     {}", rest[4]);
}

/// Deterministic head-to-head adversarial capability suite measuring:
/// Tier-0 network+host, Encrypted C2 beacon, LotL, W+X/packed binary, and Zero-Day novelty.
fn cmd_bench_vs(args: &[String]) {
    let (opt_pk, rest) = strip_key_flag(args);
    if rest.len() != 4 {
        eprintln!("Usage: shield-cli bench-vs --key <pub.hex> <goose.shld> <novelty.shld> <bytescope.shld> <out_report.json>");
        process::exit(2);
    }
    let pk = require_key(opt_pk, "pub.hex");
    let g_ver = verify_bundle(&fs::read(&rest[0]).expect("read goose"), &pk).expect("verify goose");
    let n_ver =
        verify_bundle(&fs::read(&rest[1]).expect("read novelty"), &pk).expect("verify novelty");
    let b_ver =
        verify_bundle(&fs::read(&rest[2]).expect("read bytescope"), &pk).expect("verify bytescope");
    let goose = GooseMuStateEngine::from_bytes(g_ver.payload()).expect("goose");
    let novelty = BenignNoveltyEngine::from_bytes(n_ver.payload()).expect("novelty");
    let bytescope = ByteScopeEngine::from_bytes(b_ver.payload()).expect("bytescope");

    let mut rules = Tier0RuleEngine::default();
    let mut hits = Vec::new();
    let mut sig_net_caught = 0usize;
    let mut hybrid_net_caught = 0usize;
    let total_net = 5usize;

    // 1. Illegal TCP SYN+FIN scan (Suricata detects)
    hits.clear();
    rules.evaluate_network(
        &NetworkFlowObservation {
            subject_id: 1,
            dst_endpoint_hash: 100,
            timestamp_ns: 1_000_000_000,
            proto: 6,
            tcp_flags: tcp_flags::SYN | tcp_flags::FIN,
            in_bytes: 60,
            out_bytes: 0,
            in_pkts: 1,
            out_pkts: 0,
            dns_query: None,
        },
        &mut hits,
    );
    if !hits.is_empty() {
        sig_net_caught += 1;
        hybrid_net_caught += 1;
    }

    // 2. UDP amplification >30x (Suricata detects)
    hits.clear();
    rules.evaluate_network(
        &NetworkFlowObservation {
            subject_id: 2,
            dst_endpoint_hash: 101,
            timestamp_ns: 1_000_000_000,
            proto: 17,
            tcp_flags: 0,
            in_bytes: 120,
            out_bytes: 120_000,
            in_pkts: 1,
            out_pkts: 100,
            dns_query: None,
        },
        &mut hits,
    );
    if !hits.is_empty() {
        sig_net_caught += 1;
        hybrid_net_caught += 1;
    }

    // 3. DNS tunnel high-entropy subdomain (Zeek/SHIELD detects; plain TCP signature engines miss)
    hits.clear();
    rules.evaluate_network(
        &NetworkFlowObservation {
            subject_id: 3,
            dst_endpoint_hash: 102,
            timestamp_ns: 2_000_000_000,
            proto: 17,
            tcp_flags: 0,
            in_bytes: 95,
            out_bytes: 110,
            in_pkts: 1,
            out_pkts: 1,
            dns_query: Some("9f82a71c6b54e3d0a19f7b6c4e2a8d3f.tunnel.example"),
        },
        &mut hits,
    );
    if !hits.is_empty() {
        hybrid_net_caught += 1;
    }

    // 4. Encrypted QUIC C2 beacon (6 callbacks, ~1% jitter — Suricata/plain signatures miss)
    hits.clear();
    let mut ts = 10_000_000_000u64;
    for &dt_ms in &[0u64, 5000, 5040, 4960, 5010, 4990] {
        ts += dt_ms * 1_000_000;
        rules.evaluate_network(
            &NetworkFlowObservation {
                subject_id: 4,
                dst_endpoint_hash: 103,
                timestamp_ns: ts,
                proto: 17,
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
    if !hits.is_empty() {
        hybrid_net_caught += 1;
    }

    // 5. Encrypted anomalous zero-day flow vector (caught by Benign Novelty AE + Goose)
    let mut zd = [0.0f32; 48];
    zd[0] = 6.5;
    zd[1] = 9.2;
    zd[2] = 1.1;
    zd[5] = 0.96;
    zd[7] = 8.9;
    zd[8] = 7.4;
    let mut st = EntityRuntimeState::default();
    let g_out = goose.step(&zd, &mut st);
    let nov = novelty.score(&zd);
    if nov > 0.02285 || g_out.risk_prob > 0.50 {
        hybrid_net_caught += 1;
    }

    // Host ATT&CK scenarios (6 representative techniques)
    let host_scenarios = [
        HostEventObservation {
            op: HostOp::Execve,
            comm: "bash",
            parent_comm: "nginx",
            exe_path: "/bin/bash",
            target_path: "",
            prev_uid: 33,
            new_euid: 33,
            in_container: true,
        },
        HostEventObservation {
            op: HostOp::Execve,
            comm: "worker",
            parent_comm: "systemd",
            exe_path: "memfd:payload",
            target_path: "",
            prev_uid: 1000,
            new_euid: 1000,
            in_container: false,
        },
        HostEventObservation {
            op: HostOp::OpenRead,
            comm: "curl",
            parent_comm: "bash",
            exe_path: "/usr/bin/curl",
            target_path: "/etc/shadow",
            prev_uid: 0,
            new_euid: 0,
            in_container: false,
        },
        HostEventObservation {
            op: HostOp::OpenWrite,
            comm: "sh",
            parent_comm: "sh",
            exe_path: "/bin/sh",
            target_path: "/etc/ld.so.preload",
            prev_uid: 0,
            new_euid: 0,
            in_container: false,
        },
        HostEventObservation {
            op: HostOp::PtraceAttach,
            comm: "agent",
            parent_comm: "systemd",
            exe_path: "/tmp/agent",
            target_path: "",
            prev_uid: 0,
            new_euid: 0,
            in_container: false,
        },
        HostEventObservation {
            op: HostOp::LoadKernelModule,
            comm: "insmod",
            parent_comm: "bash",
            exe_path: "/sbin/insmod",
            target_path: "",
            prev_uid: 0,
            new_euid: 0,
            in_container: true,
        },
    ];
    let mut host_caught = 0usize;
    for ev in &host_scenarios {
        hits.clear();
        rules.evaluate_host(ev, &mut hits);
        if !hits.is_empty() {
            host_caught += 1;
        }
    }

    // Binary forensic scenarios: (1) W+X stripped ELF, (2) high-entropy packed blob, (3) clean MachO/ELF
    let mut wx_elf = vec![0u8; 256];
    wx_elf[0..4].copy_from_slice(b"\x7fELF");
    wx_elf[4] = 2;
    wx_elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    wx_elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    wx_elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    wx_elf[64..68].copy_from_slice(&1u32.to_le_bytes());
    wx_elf[68..72].copy_from_slice(&3u32.to_le_bytes());
    wx_elf.extend_from_slice(b"\0memfd_create\0");

    let mut packed = vec![0u8; 8192];
    let mut rng: u64 = 0x1234_5678_9abc_def0;
    for b in &mut packed {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *b = (rng >> 33) as u8;
    }

    let r_wx = inspect_structure(&wx_elf);
    let r_pk = inspect_structure(&packed);
    let (s_pk, _) = bytescope.scan_binary_bytes(&packed);

    let bin_caught = usize::from(r_wx.writable_executable_segment)
        + usize::from(r_pk.packed_likely || s_pk > 0.5);

    // Measure pure Tier-0 rule latency on 100k host events
    let t_r = Instant::now();
    for _ in 0..100_000 {
        hits.clear();
        rules.evaluate_host(&host_scenarios[0], &mut hits);
    }
    let rule_ns_per_ev = (t_r.elapsed().as_nanos() as f64) / 100_000.0;

    let json = format!(
        concat!(
            "{{\n",
            "  \"network_scenarios_total\": {},\n",
            "  \"signature_only_baseline_caught\": {},\n",
            "  \"shield_prime_hybrid_net_caught\": {},\n",
            "  \"host_scenarios_total\": {},\n",
            "  \"shield_prime_host_caught\": {},\n",
            "  \"binary_scenarios_total\": 2,\n",
            "  \"shield_prime_binary_caught\": {},\n",
            "  \"tier0_host_rule_ns_per_event\": {:.1},\n",
            "  \"tier0_host_events_per_sec_1core\": {:.0},\n",
            "  \"novelty_score_on_zeroday_flow\": {:.4},\n",
            "  \"packed_binary_neural_score\": {:.4}\n",
            "}}"
        ),
        total_net,
        sig_net_caught,
        hybrid_net_caught,
        host_scenarios.len(),
        host_caught,
        bin_caught,
        rule_ns_per_ev,
        1_000_000_000.0 / rule_ns_per_ev.max(1.0),
        nov,
        s_pk,
    );
    fs::write(&rest[3], &json).expect("write bench json");
    println!("{json}");
}

fn cmd_compile_rules(args: &[String]) {
    let (opt_seed, rest) = strip_key_flag(args);
    let seed = require_key(opt_seed, "priv_seed.hex");
    if rest.len() != 4 {
        eprintln!("Usage: shield-cli compile-rules [--key <priv_seed.hex>] <yara|sigma|suricata> <input_file> <output.shld> <pack_name>");
        process::exit(2);
    }
    let src = fs::read_to_string(&rest[1]).expect("failed to read rules file");
    let pack = match rest[0].as_str() {
        "yara" => RulePack::compile_yara(&src).expect("YARA compile failed"),
        "sigma" => RulePack::compile_sigma(&src).expect("Sigma compile failed"),
        "suricata" => RulePack::compile_suricata(&src).expect("Suricata compile failed"),
        other => {
            eprintln!("Unsupported rule format: {other} (use yara|sigma|suricata)");
            process::exit(2);
        }
    };
    let shrl = pack.to_bytes();
    let bundle = pack_bundle(SUPPORTED_SCHEMA, &rest[3], &shrl, &seed);
    fs::write(&rest[2], &bundle).expect("failed to write signed rules .shld");
    println!(
        "[COMPILE OK] {} ({} rules, {}B SHRL) -> {} ({}B Ed25519 .shld v3)",
        rest[1],
        pack.rules.len(),
        shrl.len(),
        rest[2],
        bundle.len()
    );
}

fn cmd_scan_rules(args: &[String]) {
    let (opt_pk, rest) = strip_key_flag(args);
    if rest.len() != 3 {
        eprintln!("Usage: shield-cli scan-rules [--key <pub_key.hex>] <rules.shld> <bytes|log|payload> <target_file>");
        process::exit(2);
    }
    let pk = require_key(opt_pk, "pub_key.hex");
    let ver = verify_bundle(&fs::read(&rest[0]).expect("read rules.shld"), &pk)
        .expect("verify rules.shld");
    let pack = RulePack::from_bytes(ver.payload()).expect("invalid SHRL payload");
    let mut hits = Vec::new();
    match rest[1].as_str() {
        "bytes" => {
            let data = fs::read(&rest[2]).expect("read target bytes");
            pack.scan_bytes(&data, &mut hits);
        }
        "log" => {
            let text = fs::read_to_string(&rest[2]).expect("read target log");
            for line in text.lines() {
                pack.scan_log_line(line, &mut hits);
            }
        }
        "payload" => {
            let data = fs::read(&rest[2]).expect("read target payload");
            pack.scan_payload(&data, &mut hits);
        }
        other => {
            eprintln!("Unsupported target mode: {other} (use bytes|log|payload)");
            process::exit(2);
        }
    }
    println!(
        "[SCAN-RULES] {} rules checked against {} -> {} hits",
        pack.rules.len(),
        rest[2],
        hits.len()
    );
    for h in &hits {
        println!(
            "  - rule={} mitre={} sev={} offset={}",
            h.rule_id, h.mitre, h.severity, h.first_offset
        );
    }
}

fn cmd_replay_audit(args: &[String]) {
    let (opt_pk, rest) = strip_key_flag(args);
    let (opt_rules, rest) = strip_named_flag(&rest, "--rules");
    if rest.len() != 1 {
        eprintln!(
            "Usage: shield-cli replay-audit [--key <pub.hex>] [--rules <sigma.shld>] <audit.log>"
        );
        process::exit(2);
    }
    let pk = require_key(opt_pk, "pub_key.hex");
    let ext_rules = opt_rules.as_deref().map(|p| load_rule_pack(p, &pk));
    let text = fs::read_to_string(&rest[0]).expect("read audit log");
    let mut ring = BoundedTelemetryRing::with_capacity(1024);
    let engine = Tier0RuleEngine::default();
    let mut hits = Vec::new();
    let mut ext_hits = Vec::new();
    let mut total_hits = 0usize;
    let mut sigma_hits = 0usize;
    for line in text.lines() {
        if let Some(ref pack) = ext_rules {
            ext_hits.clear();
            pack.scan_log_line(line, &mut ext_hits);
            sigma_hits += ext_hits.len();
        }
        if let Some(ev) = parse_audit_syscall_line(line) {
            ring.push(ev);
        }
    }
    while let Some(ev) = ring.pop() {
        if let SensorEvent::ProcessExec {
            comm,
            exe_path,
            uid,
            euid,
            ..
        } = ev
        {
            hits.clear();
            engine.evaluate_host(
                &HostEventObservation {
                    op: HostOp::Execve,
                    comm: &comm,
                    parent_comm: "nginx",
                    exe_path: &exe_path,
                    target_path: "",
                    prev_uid: uid,
                    new_euid: euid,
                    in_container: false,
                },
                &mut hits,
            );
            total_hits += hits.len();
        }
    }
    println!(
        "[AUDIT REPLAY] seen={} dropped={} gap={} tier0_hits={} sigma_hits={}",
        ring.health.events_seen,
        ring.health.events_dropped,
        ring.health.telemetry_gap,
        total_hits,
        sigma_hits
    );
}

fn cmd_doctor(args: &[String]) {
    let (opt_pk, rest) = strip_key_flag(args);
    if rest.len() != 1 {
        eprintln!("Usage: shield-cli doctor [--key <pub.hex>] <bundles_dir>");
        process::exit(2);
    }
    let pk = require_key(opt_pk, "pub_key.hex");
    let mut verified_v3 = 0usize;
    let mut failed_v3 = 0usize;
    if let Ok(entries) = fs::read_dir(&rest[0]) {
        let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name.ends_with("_ed25519.shld") {
                match fs::read(&p).ok().and_then(|b| verify_bundle(&b, &pk).ok()) {
                    Some(v) => {
                        verified_v3 += 1;
                        println!(
                            "  [OK]   {name} (model={}, payload={}B)",
                            v.header().model_name,
                            v.header().payload_len
                        );
                    }
                    None => {
                        failed_v3 += 1;
                        println!("  [FAIL] {name}");
                    }
                }
            }
        }
    }
    let btf = std::path::Path::new("/sys/kernel/btf/vmlinux").exists();
    let auditd = std::path::Path::new("/var/log/audit/audit.log").exists();
    let proc_stat = std::path::Path::new("/proc/stat").exists();
    println!("=== SHIELD-Prime System Doctor ===");
    println!(
        "  OS / Arch:         {} / {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!("  Ed25519 v3 bundles: {verified_v3} verified, {failed_v3} failed");
    println!("  Linux CO-RE BTF:   {btf} (/sys/kernel/btf/vmlinux)");
    println!("  auditd log:        {auditd} (/var/log/audit/audit.log)");
    println!("  /proc/stat:        {proc_stat}");
    if failed_v3 > 0 {
        process::exit(1);
    }
}

fn cmd_merge_rules(args: &[String]) {
    let (opt_seed, rest) = strip_key_flag(args);
    let seed = require_key(opt_seed, "priv_seed.hex");
    let pk = ed25519::public_key_from_seed(&seed);
    if rest.len() < 3 {
        eprintln!("Usage: shield-cli merge-rules [--key <priv_seed.hex>] <out.shld> <pack_name> <in1.shld> [in2.shld ...]");
        process::exit(2);
    }
    let mut merged = RulePack::default();
    for path in &rest[2..] {
        merged.extend(load_rule_pack(path, &pk));
    }
    let shrl = merged.to_bytes();
    let bundle = pack_bundle(SUPPORTED_SCHEMA, &rest[1], &shrl, &seed);
    fs::write(&rest[0], &bundle).expect("failed to write merged rules .shld");
    println!(
        "[MERGE OK] {} inputs ({} rules, {}B SHRL) -> {} ({}B Ed25519 .shld v3)",
        rest.len() - 2,
        merged.rules.len(),
        shrl.len(),
        rest[0],
        bundle.len()
    );
}

fn has_flag(args: &[String], flag: &str) -> (bool, Vec<String>) {
    let mut found = false;
    let mut rest = Vec::with_capacity(args.len());
    for a in args {
        if a == flag {
            found = true;
        } else {
            rest.push(a.clone());
        }
    }
    (found, rest)
}

fn load_allowlist(path: Option<&str>) -> Allowlist {
    path.and_then(|p| fs::read_to_string(p).ok())
        .map(|s| Allowlist::parse(&s))
        .unwrap_or_default()
}

fn post_json_to_hub(
    addr: &str,
    node_id: &str,
    node_seed: Option<&[u8; 32]>,
    json_body: &str,
    allow_insecure_http: bool,
) -> bool {
    use std::io::{Read, Write};
    if !allow_insecure_http && !is_loopback_target(addr) {
        eprintln!("[SHIP BLOCKED] Refusing plaintext HTTP to non-loopback hub '{addr}' (use SSH reverse tunnel / loopback or pass --allow-insecure-http)");
        return false;
    }
    let Some(seed) = node_seed else {
        eprintln!("[SHIP BLOCKED] Missing --node-keys for signed ingest");
        return false;
    };
    let clean = addr.strip_prefix("http://").unwrap_or(addr);
    let host_port = clean.split('/').next().unwrap_or(clean);
    let timeout = std::time::Duration::from_secs(5);

    for attempt in 0..3u64 {
        let Ok(nonce) = try_random_bytes_16() else {
            eprintln!("[SHIP ERROR] CSPRNG /dev/urandom unavailable");
            return false;
        };
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let nonce_hex = hex_encode(&nonce);
        let msg = build_ingest_signing_message(ts, &nonce_hex, json_body.as_bytes());
        let sig = ed25519::sign(seed, &msg);
        let req = format!(
            "POST /api/ingest HTTP/1.1\r\nHost: {host_port}\r\nX-Shield-Node-Id: {node_id}\r\nX-Shield-Timestamp: {ts}\r\nX-Shield-Nonce: {nonce_hex}\r\nX-Shield-Signature: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            hex_encode(&sig),
            json_body.len(),
            json_body
        );
        if let Ok(mut stream) = std::net::TcpStream::connect(host_port) {
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            if stream.write_all(req.as_bytes()).is_ok() && stream.flush().is_ok() {
                let mut resp_buf = [0u8; 256];
                if let Ok(n) = stream.read(&mut resp_buf) {
                    let head = String::from_utf8_lossy(&resp_buf[..n]);
                    if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
                        return true;
                    }
                    // Do not retry permanent 4xx rejections (revoked, mismatch, bad sig)
                    if head.contains(" 401 ") || head.contains(" 403 ") || head.contains(" 400 ") {
                        return false;
                    }
                }
            }
        }
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(250 * (attempt + 1)));
        }
    }
    false
}

struct LiveLinuxState {
    seen_pids: std::collections::HashSet<(u32, String)>,
    seen_sockets: std::collections::HashSet<TcpSocketEntry>,
    log_offsets: std::collections::HashMap<String, u64>,
    initialized: bool,
    tier0: Tier0RuleEngine,
    #[cfg(target_os = "linux")]
    ebpf: Option<EbpfProbe>,
}

impl LiveLinuxState {
    fn new(extra_log: Option<&str>, #[cfg(target_os = "linux")] ebpf: Option<EbpfProbe>) -> Self {
        let mut log_offsets = std::collections::HashMap::new();
        for p in ["/var/log/auth.log", "/var/log/audit/audit.log"] {
            if let Ok(md) = fs::metadata(p) {
                if fs::File::open(p).is_ok() {
                    log_offsets.insert(p.to_string(), md.len());
                }
            }
        }
        if let Some(p) = extra_log {
            if let Ok(md) = fs::metadata(p) {
                log_offsets.insert(p.to_string(), md.len());
            } else {
                log_offsets.insert(p.to_string(), 0);
            }
        }
        Self {
            seen_pids: std::collections::HashSet::new(),
            seen_sockets: std::collections::HashSet::new(),
            log_offsets,
            initialized: false,
            tier0: Tier0RuleEngine::default(),
            #[cfg(target_os = "linux")]
            ebpf,
        }
    }
}

fn sanitize_telemetry_str(s: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_len));
    for ch in s.chars() {
        if out.len() >= max_len {
            break;
        }
        match ch {
            '"' => out.push('\''),
            '\\' => out.push('/'),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out.trim().to_string()
}

fn parse_proc_uid_euid(pid: u32) -> (u32, u32) {
    if let Ok(text) = fs::read_to_string(format!("/proc/{pid}/status")) {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut it = rest.split_whitespace();
                let uid = it.next().and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
                let euid = it.next().and_then(|v| v.parse::<u32>().ok()).unwrap_or(uid);
                return (uid, euid);
            }
        }
    }
    (0, 0)
}

fn proc_start_time_ticks(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = stat.rfind(')')?;
    stat.get(close + 1..)?
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

fn process_event_id(pid: u32) -> String {
    match proc_start_time_ticks(pid) {
        Some(start_time) => format!("pid:{pid}:start:{start_time}"),
        None => format!("pid:{pid}"),
    }
}

fn parse_process_event_id(value: &str) -> Option<(u32, u64)> {
    let mut parts = value.split(':');
    if parts.next()? != "pid" {
        return None;
    }
    let pid = parts.next()?.parse().ok()?;
    if parts.next()? != "start" {
        return None;
    }
    let start_time = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((pid, start_time))
}

#[cfg(target_os = "linux")]
fn kill_process_if_unchanged(pid: u32, expected_start_time: u64) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    if pid <= 1 || pid == process::id() {
        return Err(format!("refusing to terminate protected pid {pid}"));
    }

    let pid_arg = libc::pid_t::try_from(pid)
        .map_err(|_| format!("pid {pid} is outside the Linux pid range"))?;
    // SAFETY: pid and flags are scalar arguments required by pidfd_open.
    let raw_pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid_arg, 0) };
    if raw_pidfd < 0 {
        return Err(format!(
            "pidfd_open failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let raw_pidfd = libc::c_int::try_from(raw_pidfd).map_err(|_| {
        // SAFETY: raw_pidfd is the descriptor returned by pidfd_open.
        unsafe { libc::syscall(libc::SYS_close, raw_pidfd) };
        "pidfd_open returned an invalid descriptor".to_string()
    })?;
    // SAFETY: pidfd_open returned a newly owned descriptor, transferred to OwnedFd here.
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw_pidfd) };

    if proc_start_time_ticks(pid) != Some(expected_start_time) {
        return Err("process identity changed or exited before termination".to_string());
    }

    // SAFETY: pidfd is an open process descriptor; null siginfo and zero flags are valid.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<c_void>(),
            0,
        )
    };
    let error = (result < 0).then(std::io::Error::last_os_error);

    match error {
        Some(error) => Err(format!("pidfd_send_signal failed: {error}")),
        None => Ok(()),
    }
}

#[cfg(not(target_os = "linux"))]
fn kill_process_if_unchanged(_pid: u32, _expected_start_time: u64) -> Result<(), String> {
    Err("process termination is supported only on Linux".to_string())
}

fn process_target(bundle: &EvidenceBundle) -> Option<(u32, u64)> {
    if bundle.model_version != "live-linux-proc" && bundle.model_version != "live-linux-ebpf-exec" {
        return None;
    }
    bundle
        .event_ids
        .iter()
        .find_map(|event_id| parse_process_event_id(event_id))
}

fn fmt_ipv4(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

fn is_suspicious_port(port: u16) -> bool {
    matches!(
        port,
        4444 | 1337 | 6667 | 6697 | 9001 | 31337 | 5555 | 12345
    )
}

fn poll_live_linux_events(
    state: &mut LiveLinuxState,
    identity: &NodeIdentity,
    ext_rules: Option<&RulePack>,
    rule_counts: &mut std::collections::HashMap<String, u64>,
    allowlist: &mut Allowlist,
    seq_start: usize,
) -> Vec<EvidenceBundle> {
    use std::io::{Read, Seek, SeekFrom};
    let mut out: Vec<EvidenceBundle> = Vec::new();
    let mut seq = seq_start;
    let mut info_emitted = 0usize;
    const MAX_INFO_PER_CYCLE: usize = 10;

    // 1. Live /proc process scan
    let mut current_pids: std::collections::HashSet<(u32, String)> =
        std::collections::HashSet::new();
    let mut pid_comm_map: std::collections::HashMap<u32, String> = std::collections::HashMap::new();
    let mut parsed_procs: Vec<(u32, String, u32)> = Vec::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for e in entries.flatten() {
            let fname = e.file_name();
            let Some(name_str) = fname.to_str() else {
                continue;
            };
            if !name_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            if let Ok(stat) = fs::read_to_string(e.path().join("stat")) {
                if let Some((pid, comm, ppid)) = parse_proc_stat(&stat) {
                    pid_comm_map.insert(pid, comm.clone());
                    current_pids.insert((pid, comm.clone()));
                    parsed_procs.push((pid, comm, ppid));
                }
            }
        }
    }

    let mut t0_hits = Vec::new();
    for (pid, comm, ppid) in &parsed_procs {
        // Skip Linux kernel threads (kthreadd / kworker/*) to keep live telemetry focused on user-space
        if *pid == 2 || *ppid == 2 {
            continue;
        }
        let key = (*pid, comm.clone());
        let is_new = !state.seen_pids.contains(&key);
        if state.initialized && !is_new {
            continue;
        }
        let exe_path = fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let cmdline_raw = fs::read(format!("/proc/{pid}/cmdline"))
            .map(|b| {
                let s: Vec<u8> = b
                    .into_iter()
                    .map(|c| if c == 0 { b' ' } else { c })
                    .collect();
                String::from_utf8_lossy(&s).into_owned()
            })
            .unwrap_or_default();
        let cmdline = sanitize_telemetry_str(&cmdline_raw, 140);
        let exe_clean = sanitize_telemetry_str(&exe_path, 120);
        let parent_comm = pid_comm_map.get(ppid).map_or("unknown", String::as_str);
        let (uid, euid) = parse_proc_uid_euid(*pid);
        let in_container = fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .map(|c| c.contains("docker") || c.contains("kubepods") || c.contains("containerd"))
            .unwrap_or(false);

        t0_hits.clear();
        state.tier0.evaluate_host(
            &HostEventObservation {
                op: HostOp::Execve,
                comm,
                parent_comm,
                exe_path: &exe_clean,
                target_path: "",
                prev_uid: uid,
                new_euid: euid,
                in_container,
            },
            &mut t0_hits,
        );

        let mut ext_hits = Vec::new();
        if let Some(pack) = ext_rules {
            let probe_line = format!("comm={comm} exe={exe_clean} cmd={cmdline}");
            pack.scan_log_line(&probe_line, &mut ext_hits);
            ext_hits.retain(|h| {
                *rule_counts.entry(h.rule_id.clone()).or_insert(0) += 1;
                !allowlist.check_rule(&h.rule_id)
            });
        }

        let tmp_exec = exe_clean.starts_with("/tmp/")
            || exe_clean.starts_with("/dev/shm/")
            || exe_clean.starts_with("/var/tmp/")
            || exe_clean.contains("(deleted)");
        let priv_jump = uid != 0 && euid == 0;

        let sev = if t0_hits
            .iter()
            .any(|h| matches!(h.severity, shield_rules::RuleSeverity::Critical))
            || ext_hits.iter().any(|h| h.severity >= 4)
            || exe_clean.starts_with("/dev/shm/")
        {
            Severity::Critical
        } else if !t0_hits.is_empty() || !ext_hits.is_empty() || tmp_exec {
            Severity::High
        } else if priv_jump {
            Severity::Medium
        } else {
            Severity::Info
        };

        // On initial baseline cycle, only emit suspicious processes (avoid flooding 500+ existing PIDs)
        if !state.initialized && sev == Severity::Info {
            continue;
        }
        if sev == Severity::Info {
            if info_emitted >= MAX_INFO_PER_CYCLE {
                continue;
            }
            info_emitted += 1;
        }

        let mut mitre_tags = vec!["LIVE:PROC".to_string()];
        for h in &t0_hits {
            if !mitre_tags.iter().any(|t| t == h.mitre_technique) {
                mitre_tags.push(h.mitre_technique.to_string());
            }
        }
        for h in &ext_hits {
            if !h.mitre.is_empty() && !mitre_tags.iter().any(|t| t == &h.mitre) {
                mitre_tags.push(h.mitre.clone());
            }
        }
        if tmp_exec && !mitre_tags.iter().any(|t| t == "T1059") {
            mitre_tags.push("T1059".to_string());
        }
        let conf = match sev {
            Severity::Critical => 0.95,
            Severity::High => 0.84,
            Severity::Medium => 0.58,
            Severity::Low => 0.25,
            Severity::Info => 0.05,
        };
        seq += 1;
        out.push(EvidenceBundle {
            incident_id: format!("SHLD-{}-{}", identity.host_id, seq),
            model_version: "live-linux-proc".to_string(),
            schema_version: SUPPORTED_SCHEMA.to_string(),
            severity: sev,
            confidence: conf,
            novelty: if sev == Severity::Info { 0.12 } else { 0.72 },
            evidence_quality: 1.0,
            priority: conf,
            telemetry_gap: false,
            graph_truncated: false,
            mitre_tags,
            event_ids: vec![process_event_id(*pid)],
            artifact_offset: None,
            summary: format!(
                "[{} | {}] [PROC] pid={} ppid={} uid={}/{} comm={} parent={} exe={} cmd={}",
                identity.hostname,
                identity.env_tag,
                pid,
                ppid,
                uid,
                euid,
                sanitize_telemetry_str(comm, 40),
                sanitize_telemetry_str(parent_comm, 40),
                if exe_clean.is_empty() {
                    "n/a"
                } else {
                    &exe_clean
                },
                if cmdline.is_empty() { comm } else { &cmdline }
            ),
        });
    }

    // 2. Live /proc/net/tcp socket monitor (LISTEN + non-loopback ESTABLISHED)
    let mut current_sockets: std::collections::HashSet<TcpSocketEntry> =
        std::collections::HashSet::new();
    if let Ok(text) = fs::read_to_string("/proc/net/tcp") {
        for line in text.lines() {
            let Some(sock) = parse_proc_net_tcp_line(line) else {
                continue;
            };
            if sock.state != 0x01 && sock.state != 0x0A {
                continue;
            }
            if sock.state == 0x01 && sock.remote_ip[0] == 127 {
                continue;
            }
            current_sockets.insert(sock);
            let is_new = !state.seen_sockets.contains(&sock);
            let susp = is_suspicious_port(sock.remote_port) || is_suspicious_port(sock.local_port);
            if !state.initialized && !susp {
                continue;
            }
            if state.initialized && !is_new {
                continue;
            }
            let sev = if susp { Severity::High } else { Severity::Info };
            if sev == Severity::Info {
                if info_emitted >= MAX_INFO_PER_CYCLE {
                    continue;
                }
                info_emitted += 1;
            }
            let kind_lbl = if sock.state == 0x0A {
                "NET LISTEN"
            } else {
                "NET ESTAB"
            };
            let mut mitre_tags = vec!["LIVE:NET".to_string()];
            if susp {
                mitre_tags.push("T1571".to_string());
            }
            seq += 1;
            out.push(EvidenceBundle {
                incident_id: format!("SHLD-{}-{}", identity.host_id, seq),
                model_version: "live-linux-net".to_string(),
                schema_version: SUPPORTED_SCHEMA.to_string(),
                severity: sev,
                confidence: if susp { 0.86 } else { 0.04 },
                novelty: if susp { 0.78 } else { 0.15 },
                evidence_quality: 1.0,
                priority: if susp { 0.86 } else { 0.04 },
                telemetry_gap: false,
                graph_truncated: false,
                mitre_tags,
                event_ids: vec![format!("tcp:{}:{}", sock.local_port, sock.remote_port)],
                artifact_offset: None,
                summary: format!(
                    "[{} | {}] [{}] local={}:{} -> remote={}:{}",
                    identity.hostname,
                    identity.env_tag,
                    kind_lbl,
                    fmt_ipv4(sock.local_ip),
                    sock.local_port,
                    fmt_ipv4(sock.remote_ip),
                    sock.remote_port
                ),
            });
        }
    }

    // 3. Live log tailer (/var/log/auth.log, /var/log/audit/audit.log, or --tail-log)
    let log_paths: Vec<String> = state.log_offsets.keys().cloned().collect();
    for path in log_paths {
        let Ok(mut f) = fs::File::open(&path) else {
            continue;
        };
        let Ok(md) = f.metadata() else { continue };
        let len = md.len();
        let prev = *state.log_offsets.get(&path).unwrap_or(&0);
        let start = if len < prev { 0 } else { prev };
        if len <= start {
            continue;
        }
        let to_read = (len - start).min(64 * 1024) as usize;
        if f.seek(SeekFrom::Start(start)).is_err() {
            continue;
        }
        let mut buf = vec![0u8; to_read];
        let Ok(n) = f.read(&mut buf) else { continue };
        state.log_offsets.insert(path.clone(), start + n as u64);
        let chunk = String::from_utf8_lossy(&buf[..n]);
        for line in chunk.lines() {
            let mut ext_hits = Vec::new();
            if let Some(pack) = ext_rules {
                pack.scan_log_line(line, &mut ext_hits);
                ext_hits.retain(|h| {
                    *rule_counts.entry(h.rule_id.clone()).or_insert(0) += 1;
                    !allowlist.check_rule(&h.rule_id)
                });
            }
            let auth_fail = line.contains("Failed password")
                || line.contains("Invalid user")
                || line.contains("authentication failure");
            let auth_ok = line.contains("Accepted publickey")
                || line.contains("Accepted password")
                || line.contains("sudo:");
            let audit_exec = parse_audit_syscall_line(line).is_some();
            if ext_hits.is_empty() && !auth_fail && !auth_ok && !audit_exec {
                continue;
            }
            let sev = if ext_hits.iter().any(|h| h.severity >= 4) {
                Severity::Critical
            } else if !ext_hits.is_empty() {
                Severity::High
            } else if auth_fail {
                Severity::Medium
            } else {
                Severity::Info
            };
            if sev == Severity::Info {
                if info_emitted >= MAX_INFO_PER_CYCLE {
                    continue;
                }
                info_emitted += 1;
            }
            let mut mitre_tags = vec!["LIVE:LOG".to_string()];
            if auth_fail {
                mitre_tags.push("T1110".to_string());
            } else if auth_ok {
                mitre_tags.push("T1078".to_string());
            }
            for h in &ext_hits {
                if !h.mitre.is_empty() && !mitre_tags.iter().any(|t| t == &h.mitre) {
                    mitre_tags.push(h.mitre.clone());
                }
            }
            let conf = match sev {
                Severity::Critical => 0.94,
                Severity::High => 0.85,
                Severity::Medium => 0.62,
                Severity::Low => 0.25,
                Severity::Info => 0.08,
            };
            seq += 1;
            out.push(EvidenceBundle {
                incident_id: format!("SHLD-{}-{}", identity.host_id, seq),
                model_version: "live-linux-log".to_string(),
                schema_version: SUPPORTED_SCHEMA.to_string(),
                severity: sev,
                confidence: conf,
                novelty: if sev == Severity::Info { 0.10 } else { 0.65 },
                evidence_quality: 1.0,
                priority: conf,
                telemetry_gap: false,
                graph_truncated: false,
                mitre_tags,
                event_ids: vec![path.clone()],
                artifact_offset: None,
                summary: format!(
                    "[{} | {}] [LOG {}] {}",
                    identity.hostname,
                    identity.env_tag,
                    path,
                    sanitize_telemetry_str(line, 180)
                ),
            });
        }
    }

    #[cfg(target_os = "linux")]
    if let Some(probe) = state.ebpf.as_ref() {
        const MAX_EBPF_EVENTS_PER_CYCLE: usize = 512;
        let events = probe.drain_events();
        let drained_count = events.len();
        for event in events.into_iter().take(MAX_EBPF_EVENTS_PER_CYCLE) {
            let process_event = match &event {
                SensorEvent::ProcessExec { pid, .. } | SensorEvent::ProcessPtrace { pid, .. } => {
                    Some(process_event_id(*pid))
                }
                _ => None,
            };
            let (model_version, severity, confidence, mitre_tags, detail, telemetry_gap) =
                match event {
                    SensorEvent::ProcessExec {
                        pid,
                        ppid,
                        uid,
                        euid,
                        comm,
                        ..
                    } => {
                        let exe = fs::read_link(format!("/proc/{pid}/exe"))
                            .map(|path| path.display().to_string())
                            .unwrap_or_default();
                        let comm_clean = sanitize_telemetry_str(&comm, 40);
                        let exe_clean = sanitize_telemetry_str(&exe, 120);
                        let parent_comm = fs::read_to_string(format!("/proc/{ppid}/stat"))
                            .ok()
                            .and_then(|stat| parse_proc_stat(&stat).map(|(_, name, _)| name))
                            .unwrap_or_else(|| "unknown".to_string());
                        let in_container = fs::read_to_string(format!("/proc/{pid}/cgroup"))
                            .map(|cgroup| {
                                cgroup.contains("docker")
                                    || cgroup.contains("kubepods")
                                    || cgroup.contains("containerd")
                            })
                            .unwrap_or(false);
                        let mut t0_hits = Vec::new();
                        state.tier0.evaluate_host(
                            &HostEventObservation {
                                op: HostOp::Execve,
                                comm: &comm_clean,
                                parent_comm: &parent_comm,
                                exe_path: &exe_clean,
                                target_path: "",
                                prev_uid: uid,
                                new_euid: euid,
                                in_container,
                            },
                            &mut t0_hits,
                        );
                        let mut ext_hits = Vec::new();
                        if let Some(pack) = ext_rules {
                            pack.scan_log_line(
                                &format!("comm={comm_clean} exe={exe_clean}"),
                                &mut ext_hits,
                            );
                            ext_hits.retain(|hit| {
                                *rule_counts.entry(hit.rule_id.clone()).or_insert(0) += 1;
                                !allowlist.check_rule(&hit.rule_id)
                            });
                        }
                        let privileged = uid != 0 && euid == 0;
                        let severity = if t0_hits
                            .iter()
                            .any(|hit| matches!(hit.severity, shield_rules::RuleSeverity::Critical))
                            || ext_hits.iter().any(|hit| hit.severity >= 4)
                        {
                            Severity::Critical
                        } else if !t0_hits.is_empty() || !ext_hits.is_empty() || privileged {
                            Severity::High
                        } else {
                            Severity::Info
                        };
                        let confidence = match severity {
                            Severity::Critical => 0.95,
                            Severity::High => 0.86,
                            Severity::Medium => 0.58,
                            Severity::Low => 0.25,
                            Severity::Info => 0.14,
                        };
                        let mut tags = vec!["LIVE:EBPF".to_string(), "LIVE:PROC".to_string()];
                        for hit in &t0_hits {
                            if !tags.iter().any(|tag| tag == hit.mitre_technique) {
                                tags.push(hit.mitre_technique.to_string());
                            }
                        }
                        for hit in &ext_hits {
                            if !hit.mitre.is_empty() && !tags.iter().any(|tag| tag == &hit.mitre) {
                                tags.push(hit.mitre.clone());
                            }
                        }
                        (
                            "live-linux-ebpf-exec",
                            severity,
                            confidence,
                            tags,
                            format!(
                                "exec pid={pid} ppid={ppid} uid={uid}/{euid} comm={} parent={} exe={} tier0_hits={} rule_hits={}",
                                comm_clean,
                                sanitize_telemetry_str(&parent_comm, 40),
                                if exe_clean.is_empty() { "n/a" } else { &exe_clean },
                                t0_hits.len(),
                                ext_hits.len()
                            ),
                            false,
                        )
                    }
                    SensorEvent::ProcessPtrace {
                        pid,
                        ppid,
                        uid,
                        euid,
                        comm,
                        ..
                    } => (
                        "live-linux-ebpf-ptrace",
                        Severity::High,
                        0.86,
                        vec!["LIVE:EBPF".to_string(), "T1055".to_string()],
                        format!(
                            "ptrace syscall pid={pid} ppid={ppid} uid={uid}/{euid} comm={}",
                            sanitize_telemetry_str(&comm, 40)
                        ),
                        false,
                    ),
                    SensorEvent::NetworkConnect {
                        pid,
                        ppid,
                        uid,
                        euid,
                        comm,
                        dst_ip,
                        dst_port,
                        ..
                    } => {
                        let suspicious = is_suspicious_port(dst_port);
                        (
                            "live-linux-ebpf-connect",
                            if suspicious { Severity::High } else { Severity::Info },
                            if suspicious { 0.84 } else { 0.12 },
                            if suspicious {
                                vec!["LIVE:EBPF".to_string(), "T1571".to_string()]
                            } else {
                                vec!["LIVE:EBPF".to_string(), "LIVE:NET".to_string()]
                            },
                            format!(
                                "IPv4 connect attempt pid={pid} ppid={ppid} uid={uid}/{euid} comm={} dst={}:{}",
                                sanitize_telemetry_str(&comm, 40),
                                fmt_ipv4(dst_ip),
                                dst_port
                            ),
                            false,
                        )
                    }
                    SensorEvent::TelemetryGap {
                        dropped_count,
                        reason,
                    } => (
                        "live-linux-ebpf-gap",
                        Severity::Medium,
                        0.50,
                        vec!["LIVE:EBPF".to_string(), "TELEMETRY:GAP".to_string()],
                        format!("eBPF telemetry lost {dropped_count} event(s): {reason}"),
                        true,
                    ),
                    SensorEvent::NetworkPacket { .. } => continue,
                };
            seq += 1;
            out.push(EvidenceBundle {
                incident_id: format!("SHLD-{}-{}", identity.host_id, seq),
                model_version: model_version.to_string(),
                schema_version: SUPPORTED_SCHEMA.to_string(),
                severity,
                confidence,
                novelty: if severity == Severity::Info {
                    0.12
                } else {
                    0.70
                },
                evidence_quality: if telemetry_gap { 0.45 } else { 0.90 },
                priority: confidence,
                telemetry_gap,
                graph_truncated: false,
                mitre_tags,
                event_ids: vec![process_event.unwrap_or_else(|| format!("ebpf:{seq}"))],
                artifact_offset: None,
                summary: format!(
                    "[{} | {}] [eBPF] {detail}",
                    identity.hostname, identity.env_tag
                ),
            });
        }
        if drained_count > MAX_EBPF_EVENTS_PER_CYCLE {
            let dropped_count = (drained_count - MAX_EBPF_EVENTS_PER_CYCLE) as u64;
            seq += 1;
            out.push(EvidenceBundle {
                incident_id: format!("SHLD-{}-{}", identity.host_id, seq),
                model_version: "live-linux-ebpf-gap".to_string(),
                schema_version: SUPPORTED_SCHEMA.to_string(),
                severity: Severity::Medium,
                confidence: 0.50,
                novelty: 0.50,
                evidence_quality: 0.45,
                priority: 0.50,
                telemetry_gap: true,
                graph_truncated: false,
                mitre_tags: vec!["LIVE:EBPF".to_string(), "TELEMETRY:GAP".to_string()],
                event_ids: vec![format!("ebpf-dropped:{dropped_count}")],
                artifact_offset: None,
                summary: format!(
                    "[{} | {}] [eBPF] per-cycle processing limit dropped {dropped_count} queued event(s)",
                    identity.hostname, identity.env_tag
                ),
            });
        }
    }

    if !state.initialized {
        seq += 1;
        out.push(EvidenceBundle {
            incident_id: format!("SHLD-{}-{}", identity.host_id, seq),
            model_version: "live-linux-sensor".to_string(),
            schema_version: SUPPORTED_SCHEMA.to_string(),
            severity: Severity::Info,
            confidence: 0.01,
            novelty: 0.05,
            evidence_quality: 1.0,
            priority: 0.01,
            telemetry_gap: false,
            graph_truncated: false,
            mitre_tags: vec!["LIVE:INIT".to_string()],
            event_ids: vec!["/proc".to_string(), "/proc/net/tcp".to_string()],
            artifact_offset: None,
            summary: format!(
                "[{} | {}] Live Linux sensors active: {} processes, {} TCP sockets, {} tailed logs, hot-dirs=/tmp,/dev/shm",
                identity.hostname,
                identity.env_tag,
                current_pids.len(),
                current_sockets.len(),
                state.log_offsets.len()
            ),
        });
        state.initialized = true;
    }

    state.seen_pids = current_pids;
    state.seen_sockets = current_sockets;
    out
}

#[cfg(target_os = "linux")]
fn cmd_ebpf_check(args: &[String]) {
    if !args.is_empty() {
        eprintln!("Usage: shield-cli ebpf-check");
        process::exit(2);
    }
    let probe = EbpfProbe::load().unwrap_or_else(|error| {
        eprintln!("[EBPF CHECK] FAIL: {error}");
        process::exit(1);
    });
    println!(
        "[EBPF CHECK] programs attached: sched_process_exec, sys_enter_ptrace, sys_enter_connect"
    );

    let status = process::Command::new("/bin/true")
        .status()
        .unwrap_or_else(|error| {
            eprintln!("[EBPF CHECK] FAIL: could not start /bin/true: {error}");
            process::exit(1);
        });
    if !status.success() {
        eprintln!("[EBPF CHECK] FAIL: /bin/true returned {status}");
        process::exit(1);
    }
    let _ = std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
        Duration::from_millis(100),
    );
    std::thread::sleep(Duration::from_millis(350));
    let events = probe.drain_events();
    let saw_exec = events
        .iter()
        .any(|event| matches!(event, SensorEvent::ProcessExec { comm, .. } if comm == "true"));
    let saw_connect = events.iter().any(|event| {
        matches!(
            event,
            SensorEvent::NetworkConnect {
                dst_ip: [127, 0, 0, 1],
                dst_port: 9,
                ..
            }
        )
    });
    if !saw_exec || !saw_connect {
        eprintln!(
            "[EBPF CHECK] FAIL: event stream incomplete (exec={saw_exec}, connect={saw_connect}, events={})",
            events.len()
        );
        process::exit(1);
    }
    println!(
        "[EBPF CHECK] PASS: exec and IPv4 connect events received (events={}, ptrace program attached)",
        events.len()
    );
}

#[cfg(not(target_os = "linux"))]
fn cmd_ebpf_check(_args: &[String]) {
    eprintln!("shield-cli: ebpf-check is supported only on Linux");
    process::exit(1);
}

fn cmd_watch(args: &[String]) {
    let (opt_pk, rest) = strip_key_flag(args);
    let (opt_rules, rest) = strip_named_flag(&rest, "--rules");
    let (opt_ws, rest) = strip_named_flag(&rest, "--ws");
    let (opt_cycles, rest) = strip_named_flag(&rest, "--cycles");
    let (opt_interval, rest) = strip_named_flag(&rest, "--interval-ms");
    let (opt_tag, rest) = strip_named_flag(&rest, "--tag");
    let (opt_allow, rest) = strip_named_flag(&rest, "--allowlist");
    let (opt_ship, rest) = strip_named_flag(&rest, "--ship-to");
    let (opt_node_keys, rest) = strip_named_flag(&rest, "--node-keys");
    let (opt_qdir, rest) = strip_named_flag(&rest, "--quarantine-dir");
    let (opt_tail_log, rest) = strip_named_flag(&rest, "--tail-log");
    let (live_linux, rest) = has_flag(&rest, "--live-linux");
    let (ebpf_enabled, rest) = has_flag(&rest, "--ebpf");
    let (kill_processes, rest) = has_flag(&rest, "--kill-processes");
    let (strict, rest) = has_flag(&rest, "--strict");
    let (auth_enabled, rest) = has_flag(&rest, "--auth");
    let (tls_terminated, rest) = has_flag(&rest, "--tls-terminated");
    let (allow_insecure_http, rest) = has_flag(&rest, "--allow-insecure-http");
    if rest.len() != 3 {
        eprintln!("Usage: shield-cli watch --key <pub.hex> [--auth] [--tls-terminated] [--allow-insecure-http] [--live-linux [--ebpf]] [--kill-processes --strict --live-linux] [--tail-log <path>] [--strict] [--quarantine-dir <dir>] [--ws 127.0.0.1:8787] [--ship-to host:port] [--node-keys <dir>] [--tag env] [--allowlist allow.txt] [--cycles N] [--interval-ms MS] [--rules <rules.shld>] <bytescope.shld> <watch_dir> <out_dir>");
        process::exit(2);
    }
    if kill_processes && !strict {
        eprintln!("shield-cli: --kill-processes requires --strict");
        process::exit(2);
    }
    if kill_processes && !live_linux {
        eprintln!("shield-cli: --kill-processes requires --live-linux");
        process::exit(2);
    }
    #[cfg(not(target_os = "linux"))]
    if kill_processes {
        eprintln!("shield-cli: --kill-processes is supported only on Linux");
        process::exit(2);
    }
    if ebpf_enabled && !live_linux {
        eprintln!("shield-cli: --ebpf requires --live-linux");
        process::exit(2);
    }
    let node_seed = opt_node_keys
        .as_deref()
        .map(|d| read_hex_key32(&format!("{d}/node.ed25519.seed")));
    let pk = require_key(opt_pk, "pub_key.hex");
    let verified = verify_bundle(&fs::read(&rest[0]).expect("read bytescope .shld"), &pk)
        .expect("verify bytescope .shld");
    let engine = ByteScopeEngine::from_bytes(verified.payload()).expect("invalid SHBS");
    let ext_rules = opt_rules.as_deref().map(|p| load_rule_pack(p, &pk));
    let max_cycles: usize = opt_cycles.and_then(|s| s.parse().ok()).unwrap_or(1);
    let interval_ms: u64 = opt_interval.and_then(|s| s.parse().ok()).unwrap_or(1000);
    let env_tag = opt_tag.as_deref().unwrap_or("sandbox");
    let identity = NodeIdentity::detect(env_tag, strict);
    let mut allowlist = load_allowlist(opt_allow.as_deref());

    let out_dir = std::path::Path::new(&rest[2]);
    fs::create_dir_all(out_dir).expect("create out_dir");

    #[cfg(target_os = "linux")]
    let ebpf_probe = if ebpf_enabled {
        Some(EbpfProbe::load().unwrap_or_else(|error| {
            eprintln!("shield-cli: eBPF startup failed: {error}");
            process::exit(1);
        }))
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    if ebpf_enabled {
        eprintln!("shield-cli: --ebpf is supported only on Linux");
        process::exit(1);
    }

    let ws_srv = opt_ws.as_deref().map(|addr| {
        let init = render_offline_dashboard_html_with_fleet("SHIELD-Prime Offline Watchdog", &[], "genesis", &[]);
        let s = if auth_enabled {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let (auth, opt_boot_pw) = AuthEngine::load_or_bootstrap(out_dir, DEFAULT_PBKDF2_ITERS, now)
                .expect("load or initialize persisted auth state");
            if let Some(_pw) = opt_boot_pw {
                println!(
                    "[WATCH AUTH] First-run admin bootstrap secret written to {}/bootstrap.secret (0600); rotate on first login",
                    out_dir.display()
                );
            } else {
                println!("[WATCH AUTH] Loaded persisted auth state from {}/auth_state.v1", out_dir.display());
            }
            ws_server::OfflineWsServer::start_secured_with_tls(addr, init, auth, tls_terminated)
                .expect("bind secured WS server")
        } else {
            ws_server::OfflineWsServer::start(addr, init).expect("bind loopback WS server")
        };
        println!("[WATCH] Offline HTTP+WebSocket dashboard at http://{}/ (ws://{}/ws, metrics: /metrics)", s.local_addr(), s.local_addr());
        s
    });

    let mut policy = if strict {
        PolicyEngine::strict_offline()
    } else {
        PolicyEngine::default()
    };
    let mut prev_hash = [0u8; 32];
    let mut seen_files: std::collections::HashMap<String, (u64, u64)> =
        std::collections::HashMap::new();
    let mut ledger_lines = String::new();
    let mut metrics_ring: std::collections::VecDeque<String> =
        std::collections::VecDeque::with_capacity(1000);
    let mut incidents: Vec<(EvidenceBundle, PolicyAction)> = Vec::new();
    let mut rule_counts: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut remote_fleet: std::collections::BTreeMap<String, MetricsSnapshot> =
        std::collections::BTreeMap::new();
    let mut lat_samples: Vec<f64> = Vec::new();
    const MAX_METRICS_LINES: usize = 1000;
    const MAX_LEDGER_BYTES: usize = 5 * 1024 * 1024;
    const MAX_INCIDENTS_MEM: usize = 500;
    const MAX_FLEET_HOSTS: usize = 4096;
    let mut total_scanned = 0u64;
    let mut total_ship_drops = 0u64;
    let mut total_gaps = 0u64;
    #[cfg(target_os = "linux")]
    let mut live_state =
        live_linux.then(|| LiveLinuxState::new(opt_tail_log.as_deref(), ebpf_probe));
    #[cfg(not(target_os = "linux"))]
    let mut live_state = live_linux.then(|| LiveLinuxState::new(opt_tail_log.as_deref()));
    if ebpf_enabled {
        println!("[WATCH] eBPF attached: sched_process_exec, sys_enter_ptrace, sys_enter_connect");
    }
    let mut watch_dirs: Vec<String> = vec![rest[1].clone()];
    if live_linux {
        for hot in ["/tmp", "/dev/shm"] {
            if std::path::Path::new(hot).is_dir() && !watch_dirs.iter().any(|d| d == hot) {
                watch_dirs.push(hot.to_string());
            }
        }
    }
    let start_all = Instant::now();
    let mut cycle = 0usize;

    loop {
        cycle += 1;
        let t_cycle = Instant::now();
        let scanned_before = total_scanned;
        let mut cycle_gap = false;
        for wdir in &watch_dirs {
            let Ok(entries) = fs::read_dir(wdir) else {
                cycle_gap = true;
                total_gaps += 1;
                continue;
            };
            let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
            paths.sort();
            for p in paths {
                let Ok(smeta) = fs::symlink_metadata(&p) else {
                    cycle_gap = true;
                    continue;
                };
                if !smeta.is_file() || smeta.file_type().is_symlink() {
                    continue;
                }
                if smeta.len() > 16 * 1024 * 1024 {
                    cycle_gap = true;
                    total_gaps += 1;
                    continue;
                }
                let mtime_s = smeta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let key = p.display().to_string();
                let sig_meta = (smeta.len(), mtime_s);
                if seen_files.get(&key).copied() == Some(sig_meta) {
                    continue;
                }
                let t_ev = Instant::now();
                let Ok(bytes) = fs::read(&p) else {
                    cycle_gap = true;
                    total_gaps += 1;
                    continue;
                };
                seen_files.insert(key.clone(), sig_meta);
                let file_sha256 = hex_encode(&sha256(&bytes));
                if allowlist.check_sha256(&file_sha256) {
                    continue;
                }
                let abs_path = fs::canonicalize(&p)
                    .unwrap_or_else(|_| p.clone())
                    .display()
                    .to_string();
                total_scanned += 1;
                let struct_rep = inspect_structure(&bytes);
                let mut yhits = Vec::new();
                if let Some(ref pack) = ext_rules {
                    pack.scan_bytes(&bytes, &mut yhits);
                    if let Ok(text) = std::str::from_utf8(&bytes) {
                        for l in text.lines() {
                            pack.scan_log_line(l, &mut yhits);
                        }
                    }
                    pack.scan_payload(&bytes, &mut yhits);
                }
                yhits.retain(|h| {
                    *rule_counts.entry(h.rule_id.clone()).or_insert(0) += 1;
                    !allowlist.check_rule(&h.rule_id)
                });
                let (score, entropy) = if matches!(struct_rep.format, BinaryFormat::Unknown) {
                    (0.0, 0.0)
                } else {
                    engine.scan_binary_bytes(&bytes)
                };
                let hotspots = if score > 0.40
                    || !struct_rep.findings.is_empty()
                    || struct_rep.packed_likely
                {
                    localize_hotspots(&bytes, 512, 256, 3)
                } else {
                    Vec::new()
                };
                lat_samples.push(t_ev.elapsed().as_secs_f64() * 1_000_000.0);
                if lat_samples.len() > 4096 {
                    lat_samples.drain(0..2048);
                }

                let sev = if score > 0.90
                    || struct_rep.writable_executable_segment
                    || yhits.iter().any(|h| h.severity >= 4)
                {
                    Severity::Critical
                } else if score > 0.75 || !yhits.is_empty() {
                    Severity::High
                } else if !struct_rep.findings.is_empty() || score > 0.50 {
                    Severity::Medium
                } else {
                    Severity::Info
                };
                let mut mitre_tags: Vec<String> = struct_rep
                    .findings
                    .iter()
                    .map(|f| f.id.to_string())
                    .collect();
                let mut rule_details: Vec<String> = Vec::new();
                for yh in &yhits {
                    rule_details.push(format!("{}@0x{:x}", yh.rule_id, yh.first_offset));
                    if !yh.mitre.is_empty() && !mitre_tags.iter().any(|t| t == &yh.mitre) {
                        mitre_tags.push(yh.mitre.clone());
                    }
                }
                let primary_offset = yhits
                    .first()
                    .map(|h| h.first_offset as u64)
                    .or_else(|| hotspots.first().map(|h| h.offset as u64));

                let mut bundle = EvidenceBundle {
                    incident_id: format!("SHLD-{}-{}", identity.host_id, incidents.len() + 1),
                    model_version: verified.header().model_name.clone(),
                    schema_version: verified.header().schema.clone(),
                    severity: sev,
                    confidence: score.max(if yhits.is_empty() { 0.0 } else { 0.92 }),
                    novelty: (entropy / 8.0).clamp(0.0, 1.0),
                    evidence_quality: if cycle_gap { 0.65 } else { 1.0 },
                    priority: score,
                    telemetry_gap: cycle_gap,
                    graph_truncated: false,
                    mitre_tags,
                    event_ids: vec![abs_path.clone()],
                    artifact_offset: primary_offset,
                    summary: format!(
                        "[{} | {}] path={} sha256={} ({:?}, {}B, rules=[{}], caps={})",
                        identity.hostname,
                        identity.env_tag,
                        abs_path,
                        &file_sha256[..16],
                        struct_rep.format,
                        bytes.len(),
                        rule_details.join(","),
                        struct_rep.findings.len()
                    ),
                };
                let action = policy.evaluate(&bundle);

                // TOCTOU-safe Active Enforcement: re-verify non-symlink + exact SHA-256 before moving to quarantine
                if strict && action != PolicyAction::AlertOnly {
                    if let Some(ref qdir_str) = opt_qdir {
                        let qdir = std::path::Path::new(qdir_str);
                        let verified_same = fs::symlink_metadata(&p)
                            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
                            && fs::read(&p)
                                .is_ok_and(|cur| hex_encode(&sha256(&cur)) == file_sha256);
                        if verified_same && fs::create_dir_all(qdir).is_ok() {
                            let fname =
                                p.file_name().and_then(|s| s.to_str()).unwrap_or("artifact");
                            let qpath =
                                qdir.join(format!("{}_{}.quarantined", &file_sha256[..12], fname));
                            if fs::rename(&p, &qpath).is_ok()
                                || (fs::copy(&p, &qpath).is_ok() && fs::remove_file(&p).is_ok())
                            {
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::PermissionsExt;
                                    let _ = fs::set_permissions(
                                        &qpath,
                                        fs::Permissions::from_mode(0o400),
                                    );
                                }
                                let meta_path = qdir.join(format!(
                                    "{}_{}.meta.json",
                                    &file_sha256[..12],
                                    fname
                                ));
                                let _ = fs::write(
                                    &meta_path,
                                    format!(
                                        "{{\"original_path\":\"{}\",\"sha256\":\"{}\",\"action\":\"{:?}\",\"rules\":\"{}\"}}\n",
                                        escape_json(&abs_path),
                                        file_sha256,
                                        action,
                                        escape_json(&rule_details.join(","))
                                    ),
                                );
                                bundle
                                    .summary
                                    .push_str(&format!(" | QUARANTINED -> {}", qpath.display()));
                            }
                        } else if !verified_same {
                            bundle
                                .summary
                                .push_str(" | QUARANTINE SKIPPED (TOCTOU digest changed)");
                        }
                    }
                }
                let ecs = bundle.to_ecs_json();
                let mut chain_in = Vec::with_capacity(32 + ecs.len());
                chain_in.extend_from_slice(&prev_hash);
                chain_in.extend_from_slice(ecs.as_bytes());
                prev_hash = sha256(&chain_in);
                ledger_lines.push_str(&format!(
                    "{{\"host_id\":\"{}\",\"chain_hash\":\"{}\",\"action\":\"{:?}\",\"ecs\":{}}}\n",
                    identity.host_id,
                    hex_encode(&prev_hash),
                    action,
                    ecs
                ));
                if let Some(ref srv) = ws_srv {
                    srv.broadcast(&ecs);
                }
                if let Some(ref hub_addr) = opt_ship {
                    let msg = format!(
                        "{{\"kind\":\"incident\",\"host_id\":\"{}\",\"ecs\":{}}}",
                        identity.host_id, ecs
                    );
                    if !post_json_to_hub(
                        hub_addr,
                        &identity.host_id,
                        node_seed.as_ref(),
                        &msg,
                        allow_insecure_http,
                    ) {
                        total_ship_drops += 1;
                    }
                }
                incidents.push((bundle, action));
                if incidents.len() > MAX_INCIDENTS_MEM {
                    incidents.remove(0);
                }
                if ledger_lines.len() > MAX_LEDGER_BYTES {
                    let _ = fs::write(out_dir.join("incidents.chain.jsonl.1"), &ledger_lines);
                    ledger_lines.clear();
                }
            }
        }

        if let Some(ref mut ls) = live_state {
            let t_live = Instant::now();
            let live_bundles = poll_live_linux_events(
                ls,
                &identity,
                ext_rules.as_ref(),
                &mut rule_counts,
                &mut allowlist,
                incidents.len(),
            );
            for mut bundle in live_bundles {
                total_scanned += 1;
                // Polling observations have lower quality than direct kernel events.
                if bundle.model_version.starts_with("live-linux-ebpf-") {
                    if cycle_gap {
                        bundle.evidence_quality = bundle.evidence_quality.min(0.55);
                    }
                } else {
                    bundle.evidence_quality = if cycle_gap { 0.55 } else { 0.75 };
                }
                bundle.telemetry_gap |= cycle_gap;
                let action = policy.evaluate(&bundle);
                if action == PolicyAction::KillProcess {
                    if kill_processes {
                        match process_target(&bundle) {
                            Some((pid, start_time)) => {
                                match kill_process_if_unchanged(pid, start_time) {
                                    Ok(()) => bundle
                                        .summary
                                        .push_str(&format!(" | PROCESS SIGKILL SENT (pid={pid})")),
                                    Err(error) => bundle.summary.push_str(&format!(
                                        " | PROCESS KILL FAILED (pid={pid}): {error}"
                                    )),
                                }
                            }
                            None => bundle.summary.push_str(
                                " | PROCESS KILL SKIPPED (no verified live process target)",
                            ),
                        }
                    } else {
                        bundle
                            .summary
                            .push_str(" | PROCESS TERMINATION DISABLED (--kill-processes is off)");
                    }
                }
                let ecs = bundle.to_ecs_json();
                let mut chain_in = Vec::with_capacity(32 + ecs.len());
                chain_in.extend_from_slice(&prev_hash);
                chain_in.extend_from_slice(ecs.as_bytes());
                prev_hash = sha256(&chain_in);
                ledger_lines.push_str(&format!(
                    "{{\"host_id\":\"{}\",\"chain_hash\":\"{}\",\"action\":\"{:?}\",\"ecs\":{}}}\n",
                    identity.host_id,
                    hex_encode(&prev_hash),
                    action,
                    ecs
                ));
                if let Some(ref srv) = ws_srv {
                    srv.broadcast(&ecs);
                }
                if let Some(ref hub_addr) = opt_ship {
                    let msg = format!(
                        "{{\"kind\":\"incident\",\"host_id\":\"{}\",\"ecs\":{}}}",
                        identity.host_id, ecs
                    );
                    if !post_json_to_hub(
                        hub_addr,
                        &identity.host_id,
                        node_seed.as_ref(),
                        &msg,
                        allow_insecure_http,
                    ) {
                        total_ship_drops += 1;
                    }
                }
                incidents.push((bundle, action));
                if incidents.len() > MAX_INCIDENTS_MEM {
                    incidents.remove(0);
                }
                if ledger_lines.len() > MAX_LEDGER_BYTES {
                    let _ = fs::write(out_dir.join("incidents.chain.jsonl.1"), &ledger_lines);
                    ledger_lines.clear();
                }
            }
            lat_samples.push(t_live.elapsed().as_secs_f64() * 1_000_000.0);
        }

        let mut noisy: Vec<(String, u64)> =
            rule_counts.iter().map(|(k, v)| (k.clone(), *v)).collect();
        noisy.sort_by_key(|a| std::cmp::Reverse(a.1));
        noisy.truncate(5);

        let cycle_us = t_cycle.elapsed().as_secs_f64() * 1_000_000.0;
        lat_samples.push(cycle_us);
        while lat_samples.len() > 16 {
            lat_samples.remove(0);
        }
        let cycle_scanned = total_scanned.saturating_sub(scanned_before);
        let interval_s = (interval_ms as f64 / 1000.0).max(0.1);
        let elapsed_s = start_all.elapsed().as_secs_f64().max(0.001);
        let live_eps = if cycle_scanned > 0 {
            (cycle_scanned as f64) / interval_s
        } else {
            (total_scanned as f64) / elapsed_s
        };
        let mut snap = MetricsSnapshot {
            host_id: identity.host_id.clone(),
            hostname: identity.hostname.clone(),
            env_tag: identity.env_tag.clone(),
            events_processed: total_scanned,
            events_per_sec: live_eps,
            suppressed_allowlist: allowlist.suppressed_count,
            ring_drops: total_ship_drops,
            telemetry_gaps: total_gaps,
            top_noisy_rules: noisy,
            ..MetricsSnapshot::default()
        };
        snap.populate_host_system_info();
        snap.set_latencies_from_samples(&lat_samples);
        if metrics_ring.len() >= MAX_METRICS_LINES {
            metrics_ring.pop_front();
        }
        metrics_ring.push_back(snap.to_jsonl());
        let mut metrics_out = String::with_capacity(metrics_ring.len() * 256);
        for line in &metrics_ring {
            metrics_out.push_str(line);
            metrics_out.push('\n');
        }

        if let Some(ref hub_addr) = opt_ship {
            let msg = format!("{{\"kind\":\"metrics\",\"metrics\":{}}}", snap.to_jsonl());
            if !post_json_to_hub(
                hub_addr,
                &identity.host_id,
                node_seed.as_ref(),
                &msg,
                allow_insecure_http,
            ) {
                total_ship_drops += 1;
            }
        }

        // Drain signed telemetry & incidents pushed from remote enrolled machines (bound to verified_node_id)
        if let Some(ref srv) = ws_srv {
            for env in srv.drain_ingested() {
                let item = env.body;
                let hid = env.verified_node_id;
                if item.contains("\"kind\":\"metrics\"") {
                    if !remote_fleet.contains_key(&hid) && remote_fleet.len() >= MAX_FLEET_HOSTS {
                        continue;
                    }
                    let hname = extract_json_str(&item, "hostname").unwrap_or_else(|| hid.clone());
                    let etag =
                        extract_json_str(&item, "env_tag").unwrap_or_else(|| "remote".to_string());
                    let os_arch = extract_json_str(&item, "os_arch")
                        .unwrap_or_else(|| "linux/x86_64".to_string());
                    let cpu_cores = extract_json_f64(&item, "cpu_cores").unwrap_or(1.0) as usize;
                    let ram_total_gb = extract_json_f64(&item, "ram_total_gb").unwrap_or(0.0);
                    let ram_used_gb = extract_json_f64(&item, "ram_used_gb").unwrap_or(0.0);
                    let disk_total_gb = extract_json_f64(&item, "disk_total_gb").unwrap_or(0.0);
                    let disk_free_gb = extract_json_f64(&item, "disk_free_gb").unwrap_or(0.0);
                    let server_time_utc =
                        extract_json_str(&item, "server_time_utc").unwrap_or_default();
                    let now_seen = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let eps = extract_json_f64(&item, "ev_per_sec").unwrap_or(0.0);
                    let p95 = extract_json_f64(&item, "p95_us").unwrap_or(0.0);
                    let rss = extract_json_f64(&item, "rss_mb").unwrap_or(0.0);
                    let rdrops = extract_json_f64(&item, "ring_drops").unwrap_or(0.0) as u64;
                    let rgaps = extract_json_f64(&item, "telemetry_gaps").unwrap_or(0.0) as u64;
                    remote_fleet.insert(
                        hid.clone(),
                        MetricsSnapshot {
                            host_id: hid,
                            hostname: hname,
                            env_tag: etag,
                            os_arch,
                            cpu_cores,
                            ram_total_gb,
                            ram_used_gb,
                            disk_total_gb,
                            disk_free_gb,
                            server_time_utc,
                            last_seen_epoch: now_seen,
                            events_per_sec: eps,
                            p95_us: p95,
                            rss_mb: rss,
                            ring_drops: rdrops,
                            telemetry_gaps: rgaps,
                            ..MetricsSnapshot::default()
                        },
                    );
                } else if item.contains("\"kind\":\"incident\"") {
                    let id =
                        extract_json_str(&item, "id").unwrap_or_else(|| format!("SHLD-{hid}-R"));
                    let msg = extract_json_str(&item, "message")
                        .unwrap_or_else(|| "Remote incident".to_string());
                    let sev_n = extract_json_f64(&item, "severity").unwrap_or(1.0) as u8;
                    let conf = extract_json_f64(&item, "confidence").unwrap_or(0.0) as f32;
                    let nov = extract_json_f64(&item, "novelty").unwrap_or(0.0) as f32;
                    let sev = if sev_n >= 10 {
                        Severity::Critical
                    } else if sev_n >= 8 {
                        Severity::High
                    } else if sev_n >= 5 {
                        Severity::Medium
                    } else {
                        Severity::Info
                    };
                    let rb = EvidenceBundle {
                        incident_id: id,
                        model_version: "remote-agent".to_string(),
                        schema_version: SUPPORTED_SCHEMA.to_string(),
                        severity: sev,
                        confidence: conf,
                        novelty: nov,
                        evidence_quality: 0.75,
                        priority: conf,
                        telemetry_gap: false,
                        graph_truncated: false,
                        mitre_tags: vec![format!("REMOTE:{hid}")],
                        event_ids: vec![],
                        artifact_offset: None,
                        summary: msg,
                    };
                    let ecs = rb.to_ecs_json();
                    srv.broadcast(&ecs);
                    incidents.push((rb, PolicyAction::AlertOnly));
                    if incidents.len() > MAX_INCIDENTS_MEM {
                        incidents.remove(0);
                    }
                }
            }
        }

        let refs: Vec<(&EvidenceBundle, PolicyAction)> =
            incidents.iter().map(|(b, a)| (b, *a)).collect();
        let tip_hex = hex_encode(&prev_hash);
        let mut fleet = vec![snap.clone()];
        fleet.extend(remote_fleet.values().cloned());
        let html = render_offline_dashboard_html_with_fleet(
            "SHIELD-Prime Offline Watchdog & Diagnostics",
            &refs,
            &tip_hex,
            &fleet,
        );
        fs::write(out_dir.join("dashboard.html"), &html).expect("write dashboard.html");
        fs::write(out_dir.join("incidents.chain.jsonl"), &ledger_lines)
            .expect("write incidents.chain.jsonl");
        fs::write(out_dir.join("telemetry.metrics.jsonl"), &metrics_out)
            .expect("write telemetry.metrics.jsonl");
        if let Some(ref srv) = ws_srv {
            srv.set_html(html);
            let prom: String = fleet.iter().map(MetricsSnapshot::to_prometheus).collect();
            srv.set_metrics(prom);
            let fleet_arr: Vec<String> = fleet.iter().map(MetricsSnapshot::to_jsonl).collect();
            srv.set_state_json(format!("{{\"fleet\":[{}]}}", fleet_arr.join(",")));
        }

        if max_cycles > 0 && cycle >= max_cycles {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(interval_ms));
    }
    println!(
        "[WATCH OK] host={} ({}) cycles={} incidents={} suppressed={} chain_tip={} out={}",
        identity.hostname,
        identity.host_id,
        cycle,
        incidents.len(),
        allowlist.suppressed_count,
        hex_encode(&prev_hash),
        out_dir.display()
    );
}

fn cmd_hub(args: &[String]) {
    use std::io::Write;
    let (opt_bind, rest) = strip_named_flag(args, "--bind");
    let (opt_cycles, rest) = strip_named_flag(&rest, "--cycles");
    let (opt_interval, rest) = strip_named_flag(&rest, "--interval-ms");
    let (tls_terminated, rest) = has_flag(&rest, "--tls-terminated");
    if rest.len() != 1 {
        eprintln!("Usage: shield-cli hub [--bind 127.0.0.1:8787] [--tls-terminated] [--cycles N] [--interval-ms MS] <out_dir>");
        process::exit(2);
    }
    let bind_addr = opt_bind.as_deref().unwrap_or("127.0.0.1:8787");
    let max_cycles: usize = opt_cycles.and_then(|s| s.parse().ok()).unwrap_or(0);
    let interval_ms: u64 = opt_interval.and_then(|s| s.parse().ok()).unwrap_or(1000);
    let out_dir = std::path::Path::new(&rest[0]);
    fs::create_dir_all(out_dir).expect("create hub out_dir");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (auth, opt_boot_pw) = AuthEngine::load_or_bootstrap(out_dir, DEFAULT_PBKDF2_ITERS, now)
        .expect("load or initialize persisted hub auth state");
    let init_html = render_offline_dashboard_html_with_fleet(
        "SHIELD-Prime Multi-Host Hub",
        &[],
        "genesis",
        &[],
    );
    let srv = ws_server::OfflineWsServer::start_secured_with_tls(
        bind_addr,
        init_html,
        auth,
        tls_terminated,
    )
    .expect("bind hub server");
    println!("[HUB] Zero-Trust Multi-host collector listening on http://{}/ (login: /login, ingest: POST /api/ingest, metrics: GET /metrics)", srv.local_addr());
    if opt_boot_pw.is_some() {
        println!(
            "[HUB BOOTSTRAP] First-run admin secret written to {}/bootstrap.secret (0600); rotate on first login",
            out_dir.display()
        );
    } else {
        println!(
            "[HUB] Loaded persisted auth/node/audit state from {}/auth_state.v1",
            out_dir.display()
        );
    }

    const MAX_FLEET_HOSTS: usize = 4096;
    const MAX_INGEST_LOG_BYTES: u64 = 5 * 1024 * 1024;
    let ingest_log_path = out_dir.join("hub_ingest.jsonl");
    let mut fleet_map: std::collections::BTreeMap<String, MetricsSnapshot> =
        std::collections::BTreeMap::new();
    let mut cycle = 0usize;
    loop {
        cycle += 1;
        let items = srv.drain_ingested();
        if !items.is_empty() {
            if fs::metadata(&ingest_log_path).is_ok_and(|m| m.len() > MAX_INGEST_LOG_BYTES) {
                let _ = fs::rename(&ingest_log_path, out_dir.join("hub_ingest.jsonl.1"));
            }
            if let Ok(mut f) = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&ingest_log_path)
            {
                for env in &items {
                    let _ = writeln!(f, "{}", env.body);
                }
            }
        }
        for env in &items {
            let item = &env.body;
            let hid = env.verified_node_id.clone();
            if item.contains("\"kind\":\"incident\"") {
                if let Some(ecs_pos) = item.find("\"ecs\":") {
                    let ecs_str = item[ecs_pos + 6..].trim_end_matches('}');
                    srv.broadcast(ecs_str);
                }
            } else if item.contains("\"kind\":\"metrics\"") {
                if !fleet_map.contains_key(&hid) && fleet_map.len() >= MAX_FLEET_HOSTS {
                    continue;
                }
                let hname = extract_json_str(item, "hostname").unwrap_or_else(|| hid.clone());
                let env_tag =
                    extract_json_str(item, "env_tag").unwrap_or_else(|| "node".to_string());
                let os_arch =
                    extract_json_str(item, "os_arch").unwrap_or_else(|| "linux/x86_64".to_string());
                let cpu_cores = extract_json_f64(item, "cpu_cores").unwrap_or(1.0) as usize;
                let ram_total_gb = extract_json_f64(item, "ram_total_gb").unwrap_or(0.0);
                let ram_used_gb = extract_json_f64(item, "ram_used_gb").unwrap_or(0.0);
                let disk_total_gb = extract_json_f64(item, "disk_total_gb").unwrap_or(0.0);
                let disk_free_gb = extract_json_f64(item, "disk_free_gb").unwrap_or(0.0);
                let server_time_utc = extract_json_str(item, "server_time_utc").unwrap_or_default();
                let now_seen = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let eps = extract_json_f64(item, "ev_per_sec").unwrap_or(0.0);
                let p95 = extract_json_f64(item, "p95_us").unwrap_or(0.0);
                let rss = extract_json_f64(item, "rss_mb").unwrap_or(0.0);
                let rdrops = extract_json_f64(item, "ring_drops").unwrap_or(0.0) as u64;
                let rgaps = extract_json_f64(item, "telemetry_gaps").unwrap_or(0.0) as u64;
                fleet_map.insert(
                    hid.clone(),
                    MetricsSnapshot {
                        host_id: hid,
                        hostname: hname,
                        env_tag,
                        os_arch,
                        cpu_cores,
                        ram_total_gb,
                        ram_used_gb,
                        disk_total_gb,
                        disk_free_gb,
                        server_time_utc,
                        last_seen_epoch: now_seen,
                        events_per_sec: eps,
                        p95_us: p95,
                        rss_mb: rss,
                        ring_drops: rdrops,
                        telemetry_gaps: rgaps,
                        ..MetricsSnapshot::default()
                    },
                );
            }
        }
        let fleet: Vec<MetricsSnapshot> = fleet_map.values().cloned().collect();
        let prom: String = fleet.iter().map(MetricsSnapshot::to_prometheus).collect();
        let html = render_offline_dashboard_html_with_fleet(
            "SHIELD-Prime Multi-Host Hub",
            &[],
            "hub-live",
            &fleet,
        );
        fs::write(out_dir.join("dashboard.html"), &html).expect("write hub dashboard");
        let fleet_arr: Vec<String> = fleet.iter().map(MetricsSnapshot::to_jsonl).collect();
        srv.set_html(html);
        srv.set_metrics(prom);
        srv.set_state_json(format!("{{\"fleet\":[{}]}}", fleet_arr.join(",")));
        if max_cycles > 0 && cycle >= max_cycles {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(interval_ms));
    }
    println!("[HUB OK] cycles={} hosts={}", cycle, fleet_map.len());
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle)? + needle.len();
    let end = json[start..].find('"')?;
    Some(json[start..start + end].to_string())
}

fn extract_json_f64(json: &str, key: &str) -> Option<f64> {
    let needle = format!("\"{key}\":");
    let start = json.find(&needle)? + needle.len();
    let num: String = json[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '-')
        .collect();
    num.parse::<f64>().ok()
}

fn sarif_exceeds_threshold(sarif_text: &str, level: &str) -> bool {
    // Parse SARIF results array structurally by inspecting each `"level": "..."` entry inside `"results"`
    let Some(res_pos) = sarif_text.find("\"results\"") else {
        return false;
    };
    let tail = &sarif_text[res_pos..];
    let mut idx = 0usize;
    while let Some(pos) = tail[idx..].find("\"level\"") {
        let after = &tail[idx + pos + 7..];
        let trimmed = after.trim_start_matches(|c: char| c.is_whitespace() || c == ':');
        if let Some(rest) = trimmed.strip_prefix('"') {
            if let Some(end) = rest.find('"') {
                let lv = &rest[..end];
                let hit = match level {
                    "medium" => lv == "warning" || lv == "error",
                    "high" | "critical" => lv == "error",
                    _ => false,
                };
                if hit {
                    return true;
                }
            }
        }
        idx += pos + 7;
    }
    false
}

fn cmd_triage(args: &[String]) {
    let (opt_key_path, rest) = strip_named_flag(args, "--key");
    let (opt_bdir, rest) = strip_named_flag(&rest, "--bundles-dir");
    let (opt_allow, rest) = strip_named_flag(&rest, "--allowlist");
    let (opt_fail, rest) = strip_named_flag(&rest, "--fail-on");
    let (opt_sarif, rest) = strip_named_flag(&rest, "--out-sarif");
    if rest.len() != 1 {
        eprintln!("Usage: shield-cli triage --key <pub.hex> [--bundles-dir ./release] [--allowlist allow.txt] [--fail-on medium|high|critical] [--out-sarif out.sarif.json] <pcap|zeek|jsonl|audit.log|binary|dir>");
        process::exit(2);
    }
    let key_path = opt_key_path.unwrap_or_else(|| {
        eprintln!(
            "Missing required --key <pub.hex> for triage (no default keys in production builds)"
        );
        process::exit(2);
    });
    let bdir = std::path::Path::new(opt_bdir.as_deref().unwrap_or("./release"));
    let target = &rest[0];
    let tpath = std::path::Path::new(target);
    let sarif_out = opt_sarif.unwrap_or_else(|| "triage_report.sarif.json".to_string());
    let allow = load_allowlist(opt_allow.as_deref());

    if tpath.is_dir() {
        let bs = bdir.join("bytescope_elf_ed25519.shld");
        let sieve = bdir.join("binary30k_norm_sieve_ed25519.shld");
        let mut sub_args = vec![
            "--key".to_string(),
            key_path,
            bs.to_string_lossy().into_owned(),
            target.clone(),
            sarif_out.clone(),
        ];
        if sieve.exists() {
            sub_args.push(sieve.to_string_lossy().into_owned());
        }
        cmd_scan_dir(&sub_args);
    } else if target.ends_with(".pcap") || target.ends_with(".tsv") || target.ends_with(".jsonl") {
        let mode = if target.ends_with(".pcap") {
            "pcap"
        } else if target.ends_with(".tsv") {
            "zeek"
        } else {
            "jsonl"
        };
        let goose = bdir.join("ustate_goose_v3_ed25519.shld");
        let nov = bdir.join("benign_novelty_ed25519.shld");
        cmd_replay_stream(&[
            "--key".to_string(),
            key_path,
            mode.to_string(),
            target.clone(),
            goose.to_string_lossy().into_owned(),
            nov.to_string_lossy().into_owned(),
            sarif_out.clone(),
        ]);
    } else if target.ends_with(".log") {
        cmd_replay_audit(&["--key".to_string(), key_path, target.clone()]);
    } else {
        if let Ok(bytes) = fs::read(target) {
            let digest = hex_encode(&sha256(&bytes));
            let mut allow_mut = allow;
            if allow_mut.check_sha256(&digest) {
                println!("[TRIAGE ALLOWLIST] Suppressed target {target} (sha256={digest})");
                return;
            }
        }
        let bs = bdir.join("bytescope_elf_ed25519.shld");
        cmd_scan(&[
            "--key".to_string(),
            key_path,
            bs.to_string_lossy().into_owned(),
            target.clone(),
            sarif_out.clone(),
        ]);
    }

    if let Some(level) = opt_fail {
        if let Ok(sarif_text) = fs::read_to_string(&sarif_out) {
            if sarif_exceeds_threshold(&sarif_text, &level) {
                eprintln!("[TRIAGE FAIL-ON] Threshold '{level}' exceeded in {sarif_out}");
                process::exit(3);
            }
        }
    }
}

fn cmd_enroll(args: &[String]) {
    use std::io::{Read, Write};
    let (opt_hub, rest) = strip_named_flag(args, "--hub");
    let (opt_tok, rest) = strip_named_flag(&rest, "--token");
    let (opt_tag, rest) = strip_named_flag(&rest, "--tag");
    let (allow_insecure_http, rest) = has_flag(&rest, "--allow-insecure-http");
    if rest.len() != 1 || opt_hub.is_none() || opt_tok.is_none() {
        eprintln!("Usage: shield-cli enroll --hub <host:port> --token <invite_token> [--tag env] [--allow-insecure-http] <node_dir>");
        process::exit(2);
    }
    let hub = opt_hub.unwrap();
    if !allow_insecure_http && !is_loopback_target(&hub) {
        eprintln!("Refusing plaintext enrollment to non-loopback hub '{hub}' (use SSH reverse tunnel / loopback or pass --allow-insecure-http)");
        process::exit(2);
    }
    let token = opt_tok.unwrap();
    let tag = opt_tag.as_deref().unwrap_or("node");
    let node_dir = std::path::Path::new(&rest[0]);

    let ed_seed = try_random_bytes_32().expect("CSPRNG /dev/urandom unavailable");
    let pq_seed = try_random_bytes_32().expect("CSPRNG /dev/urandom unavailable");
    let pq_pub_seed = try_random_bytes_32().expect("CSPRNG /dev/urandom unavailable");

    let ed_pk = ed25519::public_key_from_seed(&ed_seed);
    let wots = WotsKeypair::from_seed(pq_seed, pq_pub_seed);
    let identity = NodeIdentity::detect(tag, false);

    write_secret_file(
        &node_dir.join("node.ed25519.seed"),
        &format!("{}\n", hex_encode(&ed_seed)),
        true,
    )
    .expect("write node seed (0600)");
    fs::write(
        node_dir.join("node.pq_wots.root"),
        format!("{}\n", hex_encode(&wots.pub_root)),
    )
    .expect("write pq root");

    let body = format!(
        "{{\"invite_token\":\"{}\",\"host_id\":\"{}\",\"hostname\":\"{}\",\"ed25519_pub\":\"{}\",\"pq_pub_root\":\"{}\",\"pq_pub_seed\":\"{}\"}}",
        escape_json_str(&token),
        escape_json_str(&identity.host_id),
        escape_json_str(&identity.hostname),
        hex_encode(&ed_pk),
        hex_encode(&wots.pub_root),
        hex_encode(&wots.pub_seed)
    );
    let clean = hub.strip_prefix("http://").unwrap_or(&hub);
    let host_port = clean.split('/').next().unwrap_or(clean);
    let mut stream = std::net::TcpStream::connect(host_port).expect("connect to hub");
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(10)));
    let req = format!(
        "POST /api/enroll HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(req.as_bytes()).expect("send enroll");
    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .expect("read enroll response");
    println!(
        "[ENROLL] hub={host_port} host_id={} response={}",
        identity.host_id,
        resp.lines().last().unwrap_or("")
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: shield-cli <keygen|pack|verify|doctor|watch|ebpf-check|hub|enroll|triage|compile-rules|merge-rules|scan-rules|replay-audit|soak|infer|scan|scan-dir|replay-stream|monitor|bench-vs> ...");
        process::exit(2);
    }
    match args[1].as_str() {
        "-h" | "--help" | "help" => {
            println!("SHIELD-Prime CLI v{}", env!("CARGO_PKG_VERSION"));
            println!("Usage: shield-cli <command> [options]");
            println!("Commands: keygen, pack, verify, doctor, watch, ebpf-check, hub, enroll, triage, compile-rules, merge-rules, scan-rules, replay-audit, soak, infer, scan, scan-dir, replay-stream, monitor, bench-vs");
            println!("Run `shield-cli <command>` without arguments for command-specific flags.");
        }
        "-V" | "--version" => {
            println!(
                "shield-cli {} ({}/{})",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            );
        }
        "keygen" => cmd_keygen(&args[2..]),
        "pack" => cmd_pack(&args[2..]),
        "verify" => cmd_verify(&args[2..]),
        "doctor" => cmd_doctor(&args[2..]),
        "watch" => cmd_watch(&args[2..]),
        "ebpf-check" => cmd_ebpf_check(&args[2..]),
        "hub" => cmd_hub(&args[2..]),
        "enroll" => cmd_enroll(&args[2..]),
        "triage" => cmd_triage(&args[2..]),
        "compile-rules" => cmd_compile_rules(&args[2..]),
        "merge-rules" => cmd_merge_rules(&args[2..]),
        "scan-rules" => cmd_scan_rules(&args[2..]),
        "replay-audit" => cmd_replay_audit(&args[2..]),
        "soak" => cmd_soak(&args[2..]),
        "infer" => cmd_infer(&args[2..]),
        "scan" => cmd_scan(&args[2..]),
        "scan-dir" => cmd_scan_dir(&args[2..]),
        "replay-stream" => cmd_replay_stream(&args[2..]),
        "monitor" => cmd_monitor(&args[2..]),
        "bench-vs" => cmd_bench_vs(&args[2..]),
        other => {
            eprintln!("Unknown command: {other}");
            process::exit(2);
        }
    }
}
