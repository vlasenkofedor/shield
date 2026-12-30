<p align="center">
  <img src="assets/brand/shield_prime_poster.png" alt="SHIELD-Prime Hero Poster" width="100%" />
</p>

<p align="center">
  <img src="assets/brand/shield_prime_logo.png" alt="SHIELD-Prime Logo" width="110" />
</p>

<h1 align="center">🛡️ SHIELD-Prime</h1>
<p align="center">
  <strong>Autonomous CPU-First EDR / NDR / Binary Security Engine</strong><br/>
  ⚡ Zero External Rust Dependencies &bull; 🔒 Air-Gapped &amp; Offline-First &bull; 🔐 Ed25519 Signed &bull; 🧠 ARM64 NEON INT8
</p>

---

## 📋 Executive Technical Overview

**SHIELD-Prime** is a self-contained, deterministic, CPU-first cybersecurity engine written in pure Rust (`0` external crate dependencies). It is engineered for **high-assurance, air-gapped, and resource-constrained environments** where cloud-dependent EDR/XDR agents, heavyweight JVM/Elastic stacks, or unverified third-party dependency trees are unacceptable.

Instead of deploying fragmented tools for network intrusion detection, host telemetry, log correlation, and binary malware triage, **SHIELD-Prime** unifies **Network + Host + Binary + Neural Novelty** inside a single static binary (`shield-cli`), paired with an offline **Quasar + TypeScript + Chart.js** SOC dashboard over a local `127.0.0.1` RFC 6455 WebSocket stream.

```mermaid
flowchart LR
  subgraph Inputs["📡 Telemetry & Artifacts"]
    NET["pcap / Zeek TSV / JSONL"]
    HOST["Linux eBPF CO-RE / auditd / /proc"]
    BIN["ELF / PE / Mach-O Binaries"]
  end

  subgraph Stage01["⚡ Stage 0-1: Deterministic & L3 Sieve"]
    T0["Tier-0 Invariants (5.3 ns/ev)"]
    SHRL["SHRL v2 (YARA / Sigma / Suricata)"]
    XOR["8 MiB Xor8 Sieve + 256B SoA Passport"]
  end

  subgraph Stage23["🧠 Stage 2-3: Neural & Localization"]
    US["UState Goose v3/v5 + Novelty AE"]
    BS["ByteScope NEON INT8 + localize_hotspots"]
  end

  subgraph Response["🛡️ Policy & Output"]
    POL["PolicyEngine (C-05 Guardrail)"]
    OUT["SARIF 2.1.0 / CEF / ECS 8.11 / SHA-256 Chain / WS UI"]
  end

  NET --> T0
  HOST --> T0
  BIN --> SHRL
  T0 --> XOR
  SHRL --> XOR
  XOR --> US
  XOR --> BS
  US --> POL
  BS --> POL
  POL --> OUT
```

---

## 🏛️ Recommended Sectors & Production Use Cases

### 🏦 1. Banking, Payment Gateways & FinTech
- **Where to deploy:** Core payment switches, SWIFT / ISO-20022 gateways, HSM/PKI signing enclaves, card-processing backbones, and isolated clearing networks.
- **Technical fit:**
  - **Zero supply-chain bloat:** `0` external Rust crates eliminates third-party transitive vulnerability exposure.
  - **Offline cryptographic integrity:** All models and rule packs are distributed as `.shld v3` bundles signed with **RFC 8032 `Ed25519`** + **FIPS 180-4 `SHA-256`**, verified using an offline 32-byte public key with atomic A/B rollback (`SlotRegistry`).
  - **Compliance & Forensics:** Every alert is appended to a tamper-evident **SHA-256 hash-chained ledger** (`incidents.chain.jsonl`) and exported in **CEF Syslog** (ArcSight/QRadar) and **ECS 8.11** (Elastic/Wazuh).

### 🏛️ 2. Government, Defense & Sovereign Infrastructure
- **Where to deploy:** Classified air-gapped networks, diplomatic/state registries, sovereign cloud nodes, and zero-trust jump hosts.
- **Technical fit:**
  - **100% Air-Gapped Operation:** No external DNS, no cloud telemetry, no CDN assets in the local SOC UI.
  - **Fail-Safe Guardrail (`C-05`):** Autonomous enforcement (`StrictOffline`) automatically degrades to `AlertOnly` if `telemetry_gap == true` or `evidence_quality < 0.70`, preventing blind self-DoS on critical state systems.

### 🏭 3. Critical Infrastructure, Energy & OT/ICS Edge
- **Where to deploy:** Substation gateways, industrial Linux appliances, SCADA data diodes, and remote telemetry concentrators.
- **Technical fit:**
  - **Ultra-low footprint:** `Tier-0` rules execute in **`5.3 ns/event`**, `Benign Novelty AE` in **`1.41 µs/event`**, and `UState Goose-µCell v3 INT8` occupies just **`138.8 KiB`**.
  - **Bounded Memory Ring:** `BoundedTelemetryRing` prevents OOM under telemetry bursts while explicitly flagging `telemetry_gap` and `clock_skew_detected`.

### ⚙️ 4. DevSecOps & CI/CD Software Supply Chain
- **Where to deploy:** Build runners, air-gapped artifact registries, and pre-release signing pipelines.
- **Technical fit:**
  - **4-Contour Gate (`scan-dir`):** Scans `21` executables (`19 MB`) in **`218.5 ms`**, combining `ELF`/`PE`/`Mach-O` structural inspection (`W+X` segments, linked symbols), `YARA` rules, `8 MiB Xor8` sieve, `NEON INT8` scoring, and `localize_hotspots` byte-offset pinpointing with **SARIF 2.1.0** output.

### 🔍 5. SOC / Blue Team & Incident Response Triage
- **Where to deploy:** Forensic workstations, offline `pcap`/`Zeek`/`auditd` replay rigs, and rapid malware triage.
- **Technical fit:**
  - **Unified Rule Pack (`SHRL v2`):** Compile and merge **YARA** (`.yar`), **Sigma** (`.yml`), and **Suricata** (`.rules`) into a single signed `.shld v3` bundle (`compile-rules`, `merge-rules`).

---

## 🔧 Core Technical Subsystems

| Subsystem | Crate | Key Capabilities |
| :--- | :--- | :--- |
| **⚡ Core Routing & State** | `shield-core` | `256B` SoA Entity Passport (`Score-Before-Update`), `Slow State` quarantine, `EsdrRouter`, L3 `XorSieve` (`Xor8`) |
| **📜 Multi-Syntax Rules** | `shield-rules` | Built-in `Tier0RuleEngine` + `SHRL v2` compiler: **YARA** (`wide`, `nocase`, `??` wildcards, `/regex/i`), **Suricata** (`content`, `|hex|`, `nocase`, `pcre`), **Sigma** (`|re`, `|startswith`, `|endswith`, `|contains`) |
| **📡 Stream Ingest** | `shield-ingest` | Zero-dep `libpcap`, `Zeek TSV`, and `JSONL` flow parsers mapped to `UState` feature vectors |
| **🐧 Linux Sensors** | `shield-sensors-linux` | `BoundedTelemetryRing`, `auditd` (`execve`/`execveat`), `/proc/<pid>/stat`, `AF_PACKET` decoder, CO-RE eBPF probe (`shield_probe.bpf.c`) |
| **🧠 Neural Core** | `shield-ustate` | `Goose-µCell v3` (`138.8 KiB`), `Goose Core v5` (`1.34 MiB`, NEON `INT8`), `Benign Novelty AE` |
| **🔬 Binary Inspector** | `shield-bytescope` | `ELF32/64`, `PE32+`, `Mach-O64/Fat` parser, `NEON INT8` classifier, `localize_hotspots` sliding-window scanner |
| **🔐 Crypto & Bundles** | `shield-bundle` | FIPS 180-4 `SHA-256`/`SHA-512`, RFC 8032 `Ed25519` (`Bundle<Unverified> -> Bundle<Verified>`), atomic `SlotRegistry` A/B rollback |
| **⚖️ Policy & Exports** | `shield-policy` | `ObserveOnly` & `StrictOffline` modes (`C-05` invariant), `SARIF 2.1.0`, `CEF Syslog`, `ECS 8.11`, offline HTML dashboard |
| **🖥️ CLI & WebSocket UI** | `shield-cli`, `ui/` | Local RFC 6455 WebSocket + HTTP server (`127.0.0.1`), `watch` daemon, `doctor`, `keygen`, Quasar + TypeScript + Chart.js UI |

---

## 🚨 How Detection Triggers & Response Output

Every event, network flow, or binary artifact passes through a deterministic, fail-safe pipeline before any policy action is emitted:

### 1. Multi-Stage Trigger Pipeline
1. **⚡ Stage 0 — Deterministic Tier-0 & External `SHRL v2` Rules (`5.3 ns/event`):**
   - **Network:** Flags `SYN+FIN` scans, UDP amplification (`>30x`), high-entropy DNS tunnels, periodic `QUIC/TLS` C2 beacons, and compiled **Suricata** rules.
   - **Host:** Flags `nginx->bash`, `memfd_create` execution, `/etc/shadow` reads, `/etc/ld.so.preload` writes, `ptrace` attaches, container `insmod`, and compiled **Sigma** rules.
   - **Binary:** Parses `ELF`/`PE`/`Mach-O` headers (`W+X` segments, Shannon entropy `> 7.25`, null-delimited linked symbols) and compiled **YARA** rules.
2. **📦 Stage 1 — L3 `Xor8` Sieve & `256B` Entity Passport (`Score-Before-Update`):**
   - Known-clean chunks/flows are skipped at memory bandwidth (`~1.92B ops/s`).
   - Each process or flow updates its `256B` SoA state only *after* scoring; anomaly storms are damped by `EsdrRouter` and `Slow State` quarantine.
3. **🧠 Stage 2 & 3 — `NEON INT8` Neural Scoring & Hotspot Localization:**
   - `UState` (`Goose-µCell v3/v5` + `Benign Novelty AE`) catches zero-day behavioral drift and encrypted C2 without signatures.
   - `ByteScope` scores binary feature vectors (`14.73 µs/binary`) and runs `localize_hotspots` (512-byte sliding window) to pinpoint exact byte offsets (`artifact_offset`) of packed or shellcode-like blocks.

### 2. Policy Evaluation & `C-05` Safety Guardrail
`PolicyEngine` evaluates the resulting `EvidenceBundle` (`severity`, `confidence`, `novelty`, `evidence_quality`, `telemetry_gap`):

| Mode | Condition | Emitted `PolicyAction` |
| :--- | :--- | :--- |
| **Any mode** | `telemetry_gap == true` **or** `effective_evidence_quality() < 0.70` | **`AlertOnly`** *(C-05 fail-safe: never blocks blind)* |
| `ObserveOnly` *(default)* | Any severity (unless `auto_response_enabled && Critical && conf >= 0.95`) | **`AlertOnly`** *(or `QuarantineRequested`)* |
| `StrictOffline` (`--strict`) | `Critical` + `conf >= 0.90` on network flow (`SURICATA:` / `T1071`) | **`DropFlow`** |
| `StrictOffline` (`--strict`) | `Critical` + `conf >= 0.90` on host process | **`KillProcess`** |
| `StrictOffline` (`--strict`) | `High`/`Critical` + `conf >= 0.85` on binary artifact (`BS-CAP-*` / `artifact_offset`) | **`IsolateArtifact`** |
| `StrictOffline` (`--strict`) | `High`/`Critical` + `conf >= 0.85` (other) | **`QuarantineRequested`** |

### 3. Response Output When a Threat Triggers

When triggered, `shield-cli` simultaneously emits:
1. **🖥️ Console / CLI Telemetry:**
   ```text
   === SHIELD-ByteScope 3-Stage Native Rust Binary Scan ===
     Target file:     ./suspect.elf (Elf64, 65536 bytes, sections=14)
     Stage 0 Struct:  3 capability indicators (W+X=true, packed=true)
     External YARA:   1 hits (first=Yara_Wide_And_Wildcard @ 0x1040)
     File entropy:    7.482 bits/byte
     Stage 2 Neural:  score=0.9340 (severity=Critical, action=IsolateArtifact)
     Stage 3 Hotspot: offset=0x1000 len=512 entropy=7.89 reason=high-entropy packed/encrypted block
   ```
2. **📡 ECS 8.11 JSON (streamed live over `ws://127.0.0.1:8787/ws` to the Quasar/Chart.js SOC UI and saved via `--ecs`):**
   ```json
   {"ecs":{"version":"8.11"},"event":{"kind":"alert","module":"shield_prime","id":"SHLD-WATCH-1","severity":10,"risk_score":93.40},"message":"Watch scan 01_reverse_shell.log (Unknown, 45B, yara/sigma/suricata=1, caps=0)","shield":{"model":"bytescope_elf_native_int8_v1","schema":"shield.event.v1","confidence":0.9200,"novelty":0.0000,"evidence_quality":1.0000,"telemetry_gap":false,"graph_truncated":false},"threat":{"technique":{"id":["T1059.004"]}}}
   ```
3. **🔗 SHA-256 Hash-Chained Audit Ledger (`incidents.chain.jsonl`):**
   Every incident links `SHA-256(prev_chain_hash || ecs_json)` so offline tampering with historical alerts is immediately detectable.
4. **📑 SARIF 2.1.0 & CEF Syslog:**
   Standard `SARIF 2.1.0` reports for CI/CD gates (`scan` / `scan-dir`) and `CEF:0|SHIELD|SHIELD-Prime|...` lines for ArcSight/QRadar/Wazuh ingestion.

---

## 📊 Measured Performance Benchmarks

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
- **🌐 Network (`5` scenarios: `SYN+FIN`, UDP amp, DNS tunnel, `QUIC C2` beacon, zero-day):** `5 / 5 (100%)` vs `2 / 5 (40%)` for signature-only baseline (`novelty_score = 6.5668` on zero-day flow).
- **🖥️ Host (`6` ATT&CK scenarios):** `6 / 6 (100%)`.
- **📦 Binary (`2` scenarios: `W+X` stripped `ELF64` + packed blob):** `2 / 2 (100%)`.

---

## 🚀 Quick Start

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

## ⚖️ License

**SHIELD-Prime** is dual-licensed:
- **Free for private individuals & non-commercial use** under [`PolyForm Noncommercial License 1.0.0`](LICENSE).
- **Commercial, enterprise, banking, and government use** requires a paid Commercial License — see [`COMMERCIAL_LICENSE.md`](COMMERCIAL_LICENSE.md).
