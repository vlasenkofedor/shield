<p align="center">
  <img src="assets/brand/shield_prime_poster.png" alt="SHIELD-Prime Hero Poster" width="100%" />
</p>

<p align="center">
  <img src="assets/brand/shield_prime_logo.png" alt="SHIELD-Prime Logo" width="110" />
</p>

<h1 align="center">SHIELD-Prime</h1>
<p align="center">
  <strong>Autonomous CPU-First EDR / NDR / Binary Security Engine</strong><br/>
  Zero External Rust Dependencies &bull; Air-Gapped &amp; Offline-First &bull; Ed25519 Signed &bull; ARM64 NEON INT8
</p>

---

## Overview

**SHIELD-Prime** is a self-contained, CPU-first cybersecurity engine written in pure Rust (`0` external crate dependencies) designed to run autonomously in **air-gapped, edge, banking, and government environments** without internet connectivity, cloud backends, or heavyweight runtime stacks.

Instead of deploying separate stacks for network IDS, host monitoring, log SIEM correlation, and binary malware triage, **SHIELD-Prime** unifies **Network + Host + Binary + Neural Novelty** inside a single static binary (`shield-cli`) paired with an offline Quasar + TypeScript SOC dashboard over a local `127.0.0.1` RFC 6455 WebSocket stream.

---

## Core Capabilities

### 1. Deterministic Tier-0 + External Rule Compiler (`shield-rules`, `SHRL v2`)
- **Sub-10ns Built-in Tier-0 Engine:** Evaluates network invariants (`SYN+FIN`, UDP amplification, DNS tunneling entropy, encrypted C2 beacons) and host ATT&CK behaviors (`nginx->bash`, `memfd_create`, `/etc/shadow`, `ld.so.preload`, `ptrace`, container `insmod`).
- **Multi-Syntax Rule Compiler (`compile-rules` / `merge-rules`):** Compiles external **YARA** (`.yar`), **Sigma** (`.yml`), and **Suricata** (`.rules`) into compact `SHRL v2` binary packs signed inside `.shld v3` bundles:
  - YARA: `wide` (UTF-16LE), `nocase`, `ascii`, `{ DE AD ?? BE EF }` wildcard hex, `/regex/i`.
  - Suricata: `content:"..."` with `|AA BB|` hex escapes, `nocase;`, `pcre:"/.../i";`.
  - Sigma: `|re`, `|startswith`, `|endswith`, `|contains` modifiers.

### 2. Neural Behavioral & Novelty Engines (`shield-ustate`, `shield-core`)
- **256-Byte SoA Entity Passport:** Per-process/per-flow state with `Score-Before-Update` and `Slow State` quarantine.
- **ESDR Router + L3 `XorSieve` (`Xor8`):** Suppresses anomaly storms and skips known-clean chunks at memory bandwidth.
- **Goose-µCell (`v3` / `v5`) & Benign Novelty Autoencoder:** Detects zero-day behavioral drift and encrypted C2 patterns without signatures on CPU (`aarch64` NEON `INT8`).

### 3. 3-Stage Binary Inspection & Hotspot Localization (`shield-bytescope`)
- **Stage 0 (Structure & Capabilities):** Zero-dep parser for `ELF32/64`, `PE32+`, and `Mach-O64/Fat` (`W+X` segments, entropy, null-delimited linked symbol checks without prose false positives).
- **Stage 1 (`8 MiB` `Xor8` Norm-Sieve):** Fast chunk pre-filter against known-clean normalized blocks.
- **Stage 2 (`NEON INT8` Inspector) + Stage 3 (`localize_hotspots`):** Pinpoints exact byte offsets (`offset` / `len` / `entropy`) of packed, encrypted, or shellcode-like blocks inside large binaries.

### 4. Air-Gapped Cryptography, Enforcement & Offline SOC (`shield-bundle`, `shield-policy`, `shield-cli`)
- **FIPS 180-4 `SHA-256`/`SHA-512` + RFC 8032 `Ed25519`:** Pure-Rust asymmetric signing (`keygen`, `pack`, `verify`) with Typestate `Bundle<Unverified> -> Bundle<Verified>` and atomic `SlotRegistry` A/B rollback.
- **Policy Guardrails (`C-05`):** Default `ObserveOnly` mode plus `StrictOffline` autonomous enforcement (`KillProcess`, `DropFlow`, `IsolateArtifact`) that automatically degrades to `AlertOnly` if `telemetry_gap == true` or `evidence_quality < 0.70`.
- **Tamper-Evident Ledger & Offline UI:** `shield-cli watch` maintains a `SHA-256` hash-chained JSONL ledger (`incidents.chain.jsonl`), exports **SARIF 2.1.0**, **CEF Syslog**, and **ECS 8.11**, and serves a zero-CDN local HTML + RFC 6455 WebSocket dashboard (`ui/quasar-dashboard/` in Quasar + TypeScript + Chart.js).

---

## Target Sectors & Deployment Scenarios

| Sector | Primary Use Case | Why SHIELD-Prime Fits |
| :--- | :--- | :--- |
| **Banking & FinTech** | Core payment switches, SWIFT/ISO-20022 gateways, air-gapped HSM/PKI segments | Zero external dependencies, `Ed25519` offline bundle verification, `SHA-256` hash-chained audit trail, `CEF`/`ECS` SIEM export |
| **Government & Critical Infrastructure** | Classified/isolated networks, energy/SCADA jump hosts, sovereign enclaves | 100% offline operation (no cloud telemetry, no external CDNs), deterministic `C-05` fail-safe guardrails |
| **DevSecOps & CI/CD Supply Chain** | Pre-release artifact gates (`scan-dir`) for ELF/PE/Mach-O builds | Scans `21` executables (`19 MB`) in `218.5 ms` with `SARIF 2.1.0` + `YARA` + `ByteScope` hotspot offsets |
| **Edge & Embedded Linux** | Resource-constrained gateways, industrial appliances, container hosts | Small static binary, `5.3 ns` Tier-0 rules, `138.8 KiB` `UState v3`, CO-RE eBPF probe (`shield_probe.bpf.c`) + `auditd` |

---

## Measured Performance Benchmarks

All benchmarks below were measured on **1 CPU core** (`Apple M4 Max`, `aarch64` NEON, `--release`, `0` external Rust dependencies):

| Engine / Stage | Footprint | Latency / Event | Throughput (1 Core) | Numerical Parity (`PyTorch <-> Rust`) |
| :--- | :---: | :---: | :---: | :--- |
| **`XorSieve` (`Xor8`, 100k lookups)** | `8.00 MiB` | `0.52 ns / op` | **`1,923,076,923 ops/s`** | L3-resident clean-chunk filter |
| **`Tier-0` Host Rules (`bench-vs`)** | Built-in | **`5.3 ns / event`** | **`186,974,252 ev/s`** | Deterministic MITRE ATT&CK rules |
| **`Benign Novelty AE`** | `28.5 KiB` | **`1.41 µs / event`** | **`~709,633 ev/s`** | `max_diff = 3.26e-8` |
| **`UState Goose-µCell v3 INT8`** | `138.8 KiB` | **`10.98 µs / event`** | **`~91,087 ev/s`** | `mean_prob_diff = 0.001382` |
| **`ByteScope ELF INT8` (`NEON`)** | `172.4 KiB` | **`14.73 µs / binary`** | **`~67,869 bin/s`** | `mean_diff = 0.000164`, `max_diff = 0.0022` |
| **`UState Core v5 INT8` (`NEON`)** | `1.34 MiB` | **`108.06 µs / event`** | **`~9,254 ev/s`** | `mean_diff = 0.000223`, `max_diff = 0.0132` |

### Adversarial Coverage (`shield-cli bench-vs`)
- **Network (`5` scenarios: `SYN+FIN`, UDP amp, DNS tunnel, `QUIC C2` beacon, zero-day):** `5 / 5 (100%)` vs `2 / 5 (40%)` for signature-only baseline (`novelty_score = 6.5668` on zero-day flow).
- **Host (`6` ATT&CK scenarios):** `6 / 6 (100%)`.
- **Binary (`2` scenarios: `W+X` stripped `ELF64` + packed blob):** `2 / 2 (100%)`.

---

## Architecture & Workspace Layout

```text
crates/
  shield-core/           # 256B SoA entity passports, ESDR router, Xor8 sieve
  shield-rules/          # Tier-0 rules + YARA/Sigma/Suricata -> SHRL v2 compiler
  shield-ingest/         # Zero-dep libpcap, Zeek TSV, and JSONL stream parsers
  shield-sensors-linux/  # BoundedTelemetryRing, auditd, /proc, AF_PACKET, CO-RE eBPF probe
  shield-ustate/         # Goose-µCell v3/v5 & Benign Novelty AE inference (NEON INT8)
  shield-bytescope/      # ELF/PE/Mach-O structural inspector + NEON INT8 + localize_hotspots
  shield-bundle/         # FIPS 180-4 SHA-256/512, RFC 8032 Ed25519, .shld v3, A/B SlotRegistry
  shield-policy/         # ObserveOnly / StrictOffline, SARIF/CEF/ECS, offline HTML dashboard
  shield-cli/            # Unified CLI, local RFC 6455 WebSocket server, watch daemon
ui/
  quasar-dashboard/      # Quasar + TypeScript + Chart.js offline WebSocket SOC UI
```

---

## Quick Start

> **Note:** This repository contains the open-source Rust engine, compilers, sensors, and UI. Pre-trained model weights (`.shld` / `.bin`) and training datasets are excluded from Git; generate your own Ed25519 keys and compile YARA/Sigma/Suricata rule packs locally:

```bash
# 1. Build & run the full workspace test suite (23/23 tests)
cargo clippy --all-targets --all-features -- -D warnings
cargo test --release --workspace
cargo build --release -p shield-cli

# 2. Generate offline Ed25519 signing keys
./target/release/shield-cli keygen prod.seed prod.pub

# 3. Compile & sign YARA / Sigma / Suricata rules into a .shld v3 bundle
./target/release/shield-cli compile-rules --key prod.seed yara rules.yar rules_yar.shld my_yara
./target/release/shield-cli compile-rules --key prod.seed suricata net.rules rules_net.shld my_suricata
./target/release/shield-cli merge-rules --key prod.seed unified.shld unified_pack rules_yar.shld rules_net.shld

# 4. Verify bundle integrity & host readiness
./target/release/shield-cli verify --key prod.pub unified.shld

# 5. Start autonomous offline watchdog with local WebSocket & HTML dashboard
./target/release/shield-cli watch --strict --ws 127.0.0.1:8787 --cycles 0 --key prod.pub --rules unified.shld <bytescope.shld> ./watch_in ./watch_out
```

---

## Brand & Media Assets

- Repository Logo: [`assets/brand/shield_prime_logo.png`](assets/brand/shield_prime_logo.png)
- GitHub Hero Poster: [`assets/brand/shield_prime_poster.png`](assets/brand/shield_prime_poster.png)
- LinkedIn Banner: [`assets/brand/shield_prime_linkedin_banner.png`](assets/brand/shield_prime_linkedin_banner.png)

---

## License

**SHIELD-Prime** is dual-licensed:
- **Free for private individuals & non-commercial use** under [`PolyForm Noncommercial License 1.0.0`](LICENSE).
- **Commercial, enterprise, banking, and government use** requires a paid Commercial License — see [`COMMERCIAL_LICENSE.md`](COMMERCIAL_LICENSE.md).
