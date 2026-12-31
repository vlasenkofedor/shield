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

## 🔐 Cryptography, Parser Safety & Auditability

**Why zero external crates (`0` dependencies) — and how regulated deployments handle compliance:**

1. **Standardized, Constant-Time Mathematics (Not Custom Algorithms):**
   - `shield-bundle` implements **FIPS 180-4 `SHA-256` / `SHA-512`** and **RFC 8032 `Ed25519`** using TweetNaCl's proven constant-time `gf = [i64; 16]` field arithmetic (`crates/shield-bundle/src/ed25519.rs`).
   - Verified against official **FIPS 180-4** KATs (empty, `"abc"`, 448-bit multi-block), **RFC 8032 Section 7.1 Test Vectors 1, 2, and 3**, and exhaustive **64-byte single-bit flip rejection** across the entire signature.
   - Only **public-key verification** (`32-byte` root key) runs on edge/air-gapped hosts; private signing seeds stay offline.
2. **Swappable Crypto Boundary for FIPS 140-3 / National Standards:**
   - All cryptographic operations are isolated behind `shield-bundle` (`verify_bundle`, `pack_bundle`, `SlotRegistry`). Regulated banking or defense deployments requiring a certified hardware/FIPS provider (`aws-lc-rs`, `ring`, or PKCS#11 HSM) can swap the backend in `shield-bundle` without modifying any detection, ingestion, or policy crate.
3. **Memory-Safe Untrusted Input Parsers:**
   - All parsers (`ELF`/`PE`/`Mach-O`, `pcap`, `Zeek TSV`, `JSONL`, `YARA`/`Sigma`/`Suricata`, `SHRL v2`, `auditd`, `AF_PACKET`, `RFC 6455` WebSocket) are implemented in safe Rust with explicit slice bounds, bounded loop/recursion depth, and zero `unsafe` blocks in parser paths.

---

## 🧪 Test Suite, 10k Fuzzing & Real Linux Server Verification

### Workspace Test & Deterministic Fuzzing Matrix (`29 / 29 PASS`)
Every crate is verified with `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features --locked -- -D warnings` (`0` warnings), and `cargo test --release --workspace --locked` (`34 passed, 0 failed`):

| Suite | Tests | Scope & Adversarial Coverage |
| :--- | :---: | :--- |
| **`shield-bundle`** | `4` | FIPS 180-4 `SHA-256`/`SHA-512` KATs, RFC 8032 `Ed25519` Vectors 1–3, 64-byte bit-flip rejection, A/B rollback, **`2,000`** mutated `.shld` fuzz inputs |
| **`shield-bytescope`** | `4` | `PyTorch <-> Rust INT8` parity, `ELF64` & `PE32+` `W+X` checks, `localize_hotspots`, **`2,000`** mutated binary fuzz inputs |
| **`shield-rules`** | `6` | Tier-0 net/host rules, `YARA`/`Sigma`/`Suricata` `SHRL v2` roundtrip (`wide`, `nocase`, `??`, `pcre`, regex), **`2,000`** mutated rule/SHRL fuzz inputs |
| **`shield-ingest`** | `2` | `pcap`/`Zeek`/`JSONL` parsing + feature mapping, **`2,000`** mutated stream fuzz inputs |
| **`shield-sensors-linux`** | `3` | `BoundedTelemetryRing` overflow & clock skew, `auditd` (`execve`/`execveat`), `/proc/<pid>/stat`, `AF_PACKET`, **`2,000`** mutated sensor fuzz inputs |
| **`shield-core` / `ustate` / `policy` / `auth` / `cli`** | `13` | `256B` SoA passports, `ESDR`, `Goose v3/v5` & `Novelty AE` parity, `StrictOffline` C-05 guardrails, `PBKDF2-600k` + `Ed25519 + PQ-WOTS+` hybrid, RBAC, RFC 6455 WS & secured Hub E2E |

### Real Linux Server Verification (`Ubuntu 7.0.0-29-generic x86_64`, 40 Cores)
Verified live on a bare-metal Linux host (`x86_64`, `/sys/kernel/btf/vmlinux` present):

| Command / Workload | Measured Result on Real Linux (`x86_64`) |
| :--- | :--- |
| `cargo test --release --workspace` | **`29 / 29 PASS`** *(including FIPS 180-4 / RFC 8032 KATs & 10,000 fuzz inputs)* |
| `shield-cli doctor release/` | `OS: linux / x86_64`, **`6 / 6` Ed25519 `.shld v3` verified**, `Linux CO-RE BTF: true`, `/proc/stat: true` |
| `shield-cli monitor` *(live OS processes)* | **`544` active Linux processes** scanned in **`74.71 ms`** (`137.3 µs/proc`), `0` false Tier-0 hits |
| `shield-cli scan-dir /usr/bin` *(real ELF64 corpus)* | **`709` system ELF binaries (`578.4 MB`)** scanned in **`26.93 s`** (1 core), **`0` false High/Critical alerts** (`max_score = 0.3616`) |
| `shield-cli bench-vs` | Network **`5/5`** (vs sig `2/5`), Host **`6/6`**, Binary **`2/2`**, Tier-0 **`14.5 ns/event`** (`68.88M ev/s/core`) |

---

## 🖥️ Dashboard Monitoring & Active Blocking Configuration

### 1. Starting the Monitoring Dashboard

#### Single-Host Offline Watchdog (`ObserveOnly` — Safe Default)
Starts a local loopback HTTP + WebSocket dashboard (`127.0.0.1:8787`), Prometheus exporter (`/metrics`), JSON report (`/api/state`), and bounded `SHA-256` hash-chained logs (`< 11 MiB` total disk usage via automatic ring rotation):
```bash
./target/release/shield-cli watch \
  --tag swift-sandbox \
  --ws 127.0.0.1:8787 \
  --cycles 0 \
  --interval-ms 5000 \
  --rules ./unified_rules.shld \
  ./bytescope_elf_ed25519.shld ./watch_in ./watch_out
```
Open `http://127.0.0.1:8787/` in your browser. Every **Critical / High** row displays full forensic telemetry:
- **Exact absolute file path** and **byte offset** (`path=/abs/path/to/file @ 0x0`)
- **Artifact `SHA-256`** digest and binary format (`ELF64` / `PE` / `Mach-O` / log)
- **Matched rule IDs & MITRE ATT&CK tags** (`rules=[SIG-REV@0x0]`, `T1059.004`)
- **Enforcement result** (`AlertOnly` or `QUARANTINED -> /quarantine/...`)

#### Multi-Host Zero-Trust Hub (`hub` + `enroll`) & Persistent First-Run Bootstrap
- **No Hardcoded Default Password:** On first launch against a new `<out_dir>`, `hub` or `watch --auth` generates a cryptographically random 20-character one-time password for `admin` from `/dev/urandom`, writes it with `0600` permissions to `<out_dir>/bootstrap.secret`, and persists salted `PBKDF2-HMAC-SHA256` password hashes, enrolled/revoked nodes, and the audit chain in `<out_dir>/auth_state.v1` (`0600`).
- **Durable Across Restarts:** Restarting the Hub reloads `<out_dir>/auth_state.v1` and **preserves** all users, rotated passwords, node revocations, and audit history without opening a new bootstrap. Once `admin` rotates its password on `/change-password`, `<out_dir>/bootstrap.secret` is automatically deleted.
- **TLS & Safe Bind Enforcement:** Non-loopback binds (`0.0.0.0:8787`) are refused unless `--tls-terminated` is passed (behind a TLS-terminating reverse proxy such as nginx/Caddy/Envoy, enabling `Secure` cookies). Plaintext agent shipping to non-loopback hosts is refused unless an SSH reverse tunnel / loopback is used (or `--allow-insecure-http` is explicitly passed).
- **Explicit Trust Root (`--key` Required):** Production binaries contain **no** embedded default signing or verification keys. Always generate your own Ed25519 keypair via `shield-cli keygen` (`0600` seed) and pass `--key <pub.hex>` explicitly.
- **Honest Runtime Scope Notes:**
  - `--live-linux` performs periodic user-space polling (`/proc`, `/proc/net/tcp`, `/tmp`, `/dev/shm`, and readable system logs). Companion CO-RE eBPF C source is included in `crates/shield-sensors-linux/ebpf/shield_probe.bpf.c` for future kernel loader integration and is not auto-loaded by the CLI yet.
  - Agent ingest authentication uses `Ed25519` + `timestamp` + anti-replay `nonce` with verified `X-Shield-Node-Id` body binding; `PQ-WOTS+` public roots are pinned at enrollment as an experimental primitive (not full NIST FIPS 205 SLH-DSA).
  - SIMD NEON intrinsics accelerate `aarch64` builds (`Apple M4 Max` table above); `x86_64` builds use portable scalar loops (see the Linux `x86_64` verification table above).

```bash
# 1. Start the Hub on loopback (first run writes one-time admin secret to ./hub_data/bootstrap.secret [0600])
./target/release/shield-cli hub --bind 127.0.0.1:8787 ./hub_data
cat ./hub_data/bootstrap.secret

# 2. Log in at http://127.0.0.1:8787/login -> forced redirect to /change-password (deletes bootstrap.secret)
# 3. Open the "Connect Nodes & Fleet" tab (or POST /api/nodes/invite) to create a one-time invite token
# 4. Enroll a remote machine through loopback/SSH tunnel (writes 0600 node.ed25519.seed):
./target/release/shield-cli enroll --hub 127.0.0.1:18787 --token <ONE_TIME_INVITE> --tag prod-db-01 ./node_keys

# 5. Stream LIVE Linux host telemetry (/proc, /proc/net/tcp, /tmp, /dev/shm, and readable auth/audit logs) to the Hub:
./target/release/shield-cli watch \
  --key ./prod.pub \
  --live-linux \
  --tail-log /var/log/auth.log \
  --tag prod-db-01 \
  --ship-to 127.0.0.1:18787 \
  --node-keys ./node_keys \
  --cycles 0 \
  --interval-ms 5000 \
  --rules ./unified_rules.shld \
  ./bytescope_elf_ed25519.shld /var/incoming /var/lib/shield/out
```
- **`--live-linux`** streams real-time user-space process launches (`/proc`, skipping kernel `kworker` threads), new `LISTEN` and external `ESTABLISHED` TCP sockets (`/proc/net/tcp`), hot drop directories (`/tmp`, `/dev/shm`), and readable system logs (`/var/log/auth.log`, `/var/log/audit/audit.log`, or `--tail-log <path>`), signed with `Ed25519 + ts + nonce` alongside periodic host health heartbeats (`ONLINE` <= 90s / `STALE` 91–180s / `OFFLINE` > 180s).

### 2. Configuring Active Blocking & Quarantine (`--strict`)

**SHIELD-Prime** defaults to **`ObserveOnly`** (never modifies files or kills processes). Follow this 3-stage rollout to enable active blocking safely:

1. **Stage 1 — Shadow / Sandbox (`ObserveOnly`):** Run `watch` without `--strict` and inspect **Top Noisy Rules** in the dashboard.
2. **Stage 2 — Suppress Legitimate Noise (`--allowlist`):** Create `allow.txt` to suppress verified benign artifacts/rules (all suppressions remain counted in `suppressed_allowlist` for auditability):
   ```text
   # allow.txt
   rule:DEMO_NOISY_RULE
   comm:backup-agent
   sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
   ```
3. **Stage 3 — Enable Active Quarantine (`--strict --quarantine-dir`):**
   ```bash
   ./target/release/shield-cli watch \
     --strict \
     --quarantine-dir /var/lib/shield/quarantine \
     --allowlist ./allow.txt \
     --tag prod-gateway \
     --ws 127.0.0.1:8787 \
     --cycles 0 \
     --rules ./unified_rules.shld \
     ./bytescope_elf_ed25519.shld /var/incoming /var/lib/shield/out
   ```
   - When a **Critical** (`confidence >= 0.90`) or **High** (`confidence >= 0.85`) threat triggers and **`C-05` guardrails pass** (`telemetry_gap == false` and `effective_evidence_quality >= 0.70`), `shield-cli` automatically **moves the offending file** into `/var/lib/shield/quarantine/<sha256>_<name>.quarantined`, strips execute permissions (`chmod 0400`), writes a `.meta.json` forensic sidecar with the original path and `SHA-256`, and records `QUARANTINED -> <dest>` in the dashboard and `SHA-256` hash-chained ledger.
   - For **CI/CD pipeline blocking**, use `shield-cli triage --fail-on high <dir>` (exits with code `3` when findings meet or exceed the threshold).

---

### 3. Complete CLI Flags & Options Reference (`watch`, `hub`, `enroll`, `triage`)

#### `shield-cli watch` Flags
| Flag | Default | Description |
| :--- | :---: | :--- |
| `--auth` | off | Enables Zero-Trust authentication (`/login`, `/change-password`, RBAC, CSRF, brute-force lockout, signed `/api/ingest`) on the built-in web server. |
| `--ws <ip:port>` | off | Starts the offline HTTP + WebSocket dashboard, Prometheus `/metrics`, and `/api/state` JSON endpoint on `<ip:port>` (e.g. `127.0.0.1:8787` or `0.0.0.0:8787`). |
| `--live-linux` | off | Enables real-time Linux host sensors: user-space `/proc` process launches (filters kernel `kworker` threads), `/proc/net/tcp` `LISTEN` & external `ESTABLISHED` sockets, hot drop directories (`/tmp`, `/dev/shm`), and readable `/var/log/auth.log` + `/var/log/audit/audit.log`. |
| `--tail-log <path>` | none | Tails an additional custom log file in real time (requires `--live-linux`), running `RulePack` + `auditd` + SSH/sudo pattern detection on newly appended lines. |
| `--ship-to <host:port>` | off | Pushes signed telemetry (`{"kind":"metrics"}` heartbeats every cycle, even with `0` incidents) and live incidents (`{"kind":"incident"}`) to a remote Hub or `watch --auth` collector via `POST /api/ingest`. |
| `--node-keys <dir>` | none | Directory containing the node's enrolled `node.ed25519.seed` and `node.pq_wots.root` generated by `shield-cli enroll`. Signs every outbound request with `Ed25519(ts || nonce || body)`. |
| `--tag <env>` | `sandbox` | Logical environment / group tag shown in the dashboard, Prometheus labels, and fleet search (e.g. `prod-linux-01`, `swift-gw`, `dmz-eu`). |
| `--cycles <N>` | `1` | Number of monitoring cycles to execute. Use **`--cycles 0`** for continuous daemon mode (infinite loop). |
| `--interval-ms <MS>` | `1000` | Polling & heartbeat interval in milliseconds (e.g. `5000` = 5 seconds, `10000` = 10 seconds). |
| `--rules <rules.shld>` | none | Signed `SHRL v2` rule bundle (compiled from YARA / Sigma / Suricata) verified via Ed25519 before loading. |
| `--key <pub.hex>` | dev key | Custom 32-byte Ed25519 public key (hex file) used to verify `.shld` model and rule bundles. |
| `--allowlist <file>` | none | Path to allowlist file (`rule:<id>`, `comm:<name>`, `sha256:<hex>`). Suppressed hits are still counted in `suppressed_allowlist`. |
| `--strict` | off | Switches policy engine from `ObserveOnly` to `StrictOffline` (enables active enforcement when `C-05` guardrails pass). |
| `--quarantine-dir <dir>` | none | Destination directory for active file quarantine when `--strict` triggers (`chmod 0400` + `.meta.json` sidecar). |

#### `shield-cli hub`, `enroll`, and `triage` Flags
| Command | Flags | Description |
| :--- | :--- | :--- |
| **`hub`** | `--bind <ip:port>`, `--cycles <N>`, `--interval-ms <MS>` | Standalone Zero-Trust multi-host collector & SOC dashboard (`--auth` always enabled). |
| **`enroll`** | `--hub <host:port>`, `--token <hex>`, `--tag <env>` | Consumes a one-time invite token (10-min TTL), generates local `Ed25519` + `NIST PQ-WOTS+` keys, and pins the node's public keys on the Hub. |
| **`triage`** | `--bundles-dir <dir>`, `--key <pub.hex>`, `--allowlist <file>`, `--fail-on <medium\|high\|critical>`, `--out-sarif <file>` | Auto-detects `pcap`, `Zeek TSV`, `JSONL`, `audit.log`, single binary, or directory; exits with code `3` when `--fail-on` is exceeded. |
| **Env Var** | `SHIELD_RANDOM_BOOTSTRAP=1` | Generates a random 20-char admin bootstrap password from `/dev/urandom` instead of `SHIELD-Prime-Init!`. |

---

### 4. Detailed Deployment Examples (Direct LAN, Bastion/Gateway & SSH Reverse Tunnel)

#### Scenario A — Local Hub (`127.0.0.1:8787`) Monitoring Remote Linux Server via SSH Reverse-Tunnel Gateway
Use this when your SOC workstation/Hub is behind NAT or bound strictly to loopback (`127.0.0.1:8787`), so no inbound firewall ports are opened on your workstation:

```bash
# Step 1 (Local Workstation): Start the secured Hub / Watchdog on loopback
./target/release/shield-cli watch \
  --auth \
  --tag local-soc \
  --ws 127.0.0.1:8787 \
  --cycles 0 \
  --interval-ms 2000 \
  --rules ./unified_rules.shld \
  ./bytescope_elf_ed25519.shld ./watch_in ./watch_out

# Step 2 (Browser): Log in at http://127.0.0.1:8787/login (admin / SHIELD-Prime-Init!),
# rotate password, open "Connect Nodes & Fleet", and click "Generate One-Time Invite Command".

# Step 3 (Local Workstation): Open a persistent SSH reverse tunnel gateway to the remote server
# (forwards remote 127.0.0.1:18787 -> local Hub 127.0.0.1:8787; works through jump/bastion hosts via -J user@bastion)
ssh -fN -R 18787:127.0.0.1:8787 -o ServerAliveInterval=30 -o ExitOnForwardFailure=yes user@prod-linux-01

# Step 4 (Remote Server): Enroll the node once through the tunnel gateway (generates Ed25519 + PQ-WOTS+ keys)
ssh user@prod-linux-01 'cd ~/shield && ./target/release/shield-cli enroll \
  --hub 127.0.0.1:18787 \
  --token <ONE_TIME_INVITE_TOKEN> \
  --tag prod-linux-01 \
  ~/shield/node_keys'

# Step 5 (Remote Server): Launch the continuous --live-linux daemon shipping every 5s through the tunnel gateway
ssh -f user@prod-linux-01 'pkill -x shield-cli 2>/dev/null || true; sleep 1; cd ~/shield && \
  nohup ./target/release/shield-cli watch \
    --live-linux \
    --tag prod-linux-01 \
    --ship-to 127.0.0.1:18787 \
    --node-keys ~/shield/node_keys \
    --cycles 0 \
    --interval-ms 5000 \
    --rules ./unified_rules.shld \
    ./bytescope_elf_ed25519.shld ~/shield/watch_in ~/shield/ship_out \
    > ~/shield/ship_out.log 2>&1 < /dev/null &'
```
> **Note:** Whenever the Hub is restarted and you run a fresh `enroll` (which rotates `node.ed25519.seed`), always restart the remote `shield-cli watch` daemon so it loads the new signing key. To also stream `/var/log/auth.log` and `/var/log/audit/audit.log`, run the remote agent as `root` or add the service user to the `adm` group (`sudo usermod -aG adm <user>`).

#### Scenario B — Corporate LAN / Air-Gapped Segment via Bastion Jump Host (`-J`)
If the remote server sits inside an isolated VLAN reachable only through a bastion/gateway host (`bastion.corp.local`), chain `-J` in Step 3:
```bash
ssh -fN -J ops@bastion.corp.local -R 18787:127.0.0.1:8787 -o ServerAliveInterval=30 ops@10.20.30.40
```
Then run Steps 4 and 5 identically via `ssh -J ops@bastion.corp.local ops@10.20.30.40 ...`.

#### Scenario C — Direct LAN / VPN Fleet (100+ Servers, No SSH Tunnel)
```bash
# On central SOC Hub server (10.0.1.10):
SHIELD_RANDOM_BOOTSTRAP=1 ./target/release/shield-cli hub --bind 0.0.0.0:8787 /var/lib/shield/hub

# On each Linux edge server (enroll once, then run continuously under systemd/nohup):
./target/release/shield-cli enroll --hub 10.0.1.10:8787 --token <TOKEN> --tag prod-eu-01 /etc/shield/node_keys
./target/release/shield-cli watch \
  --live-linux \
  --tail-log /var/log/auth.log \
  --strict \
  --quarantine-dir /var/lib/shield/quarantine \
  --allowlist /etc/shield/allow.txt \
  --tag prod-eu-01 \
  --ship-to 10.0.1.10:8787 \
  --node-keys /etc/shield/node_keys \
  --cycles 0 \
  --interval-ms 5000 \
  --key /etc/shield/prod.pub \
  --rules /etc/shield/unified_rules.shld \
  /etc/shield/bytescope_elf_ed25519.shld /var/incoming /var/lib/shield/out
```

---

## 🚀 Quick Start

### Install and start the Hub (Debian/Ubuntu, x86_64/arm64)

After a tagged GitHub release is published, install the latest Hub and start its
systemd service with one command:

```bash
(tmp="$(mktemp)" && trap 'rm -f "$tmp"' EXIT && curl -fsSL -o "$tmp" https://github.com/vlasenkofedor/shield/releases/latest/download/install.sh && sudo bash "$tmp" --role hub)
```

The installer checks the downloaded binary and unit against `SHA256SUMS`, creates
the `shield` system user and private data directory, and starts the Hub on
`127.0.0.1:8787`. To pin a release, append `--version vX.Y.Z` after `--role hub`.
Read the first-run admin secret with
`sudo cat /var/lib/shield/data/bootstrap.secret`. Put a TLS reverse proxy in front
of the loopback listener for remote access. Public releases also receive GitHub
build provenance attestations; private repositories can enable them on GitHub
Enterprise by setting the `SHIELD_ATTEST_PRIVATE` repository variable to `true`.
Users can verify a downloaded binary with
`gh attestation verify <binary> -R vlasenkofedor/shield`. The installer checks
SHA-256 sums; it does not verify the provenance attestation automatically.

### Установка Hub через curl

- **Поддерживаемые системы и архитектуры:** Debian / Ubuntu, `x86_64` (`amd64`) и `aarch64` (`arm64`).
- **Требования:** `root` / `sudo`, `systemd`, `curl`.
- **Область действия:** `scripts/install.sh` сейчас устанавливает **только Hub** (`--role hub`); установка удалённого агента с invite/enroll-токеном в этот установщик не входит.

**Установка последней версии (`latest`):**
```bash
(tmp="$(mktemp)" && trap 'rm -f "$tmp"' EXIT && curl -fsSL -o "$tmp" https://github.com/vlasenkofedor/shield/releases/latest/download/install.sh && sudo bash "$tmp" --role hub)
```

**Установка закреплённого релиза (`v0.1.0`):**
```bash
(tmp="$(mktemp)" && trap 'rm -f "$tmp"' EXIT && curl -fsSL -o "$tmp" https://github.com/vlasenkofedor/shield/releases/download/v0.1.0/install.sh && sudo bash "$tmp" --role hub --version v0.1.0)
```

**Что делает установщик:**
- Скачивает архив `shield-cli-linux-<arch>-gnu.tar.gz`, `shield-hub.service` и `SHA256SUMS`, сверяет контрольные суммы через `sha256sum --check` до установки.
- Создаёт системного пользователя `shield` (`/usr/sbin/nologin`), защищённые каталоги `/var/lib/shield` и `/var/lib/shield/data` (`0700`), устанавливает `/usr/local/bin/shield-cli` (`0755`) и запускает `systemd`-сервис `shield-hub.service`.

**Проверка работы сервиса:**
```bash
sudo systemctl status shield-hub.service
sudo journalctl -u shield-hub.service -f
curl -fsSI http://127.0.0.1:8787/login
```

**Первый вход, сеть и проверка provenance:**
- Прочитайте одноразовый пароль администратора (создаётся только при первом запуске):
  ```bash
  sudo cat /var/lib/shield/data/bootstrap.secret
  ```
  Откройте `http://127.0.0.1:8787/login` (логин `admin`) и **сразу смените пароль** на `/change-password` — после смены `bootstrap.secret` удаляется автоматически.
- По умолчанию Hub слушает только loopback **`127.0.0.1:8787`**. Для удалённого доступа разместите перед ним TLS reverse proxy (`nginx` / `Caddy` / `Envoy`).
- Установщик проверяет `SHA256SUMS`, но **сам не проверяет GitHub provenance attestation автоматически**. Чтобы проверить подлинность сборки бинарника вручную, выполните:
  ```bash
  gh attestation verify /usr/local/bin/shield-cli -R vlasenkofedor/shield
  ```

> **Note:** This repository contains the open-source Rust engine, compilers, sensors, and UI. Pre-trained model weights (`.shld` / `.bin`) and training datasets are excluded from Git; generate your own Ed25519 keys and compile YARA/Sigma/Suricata rule packs locally:

```bash
# 1. Build & run the full workspace test suite (35 tests)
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

# 5. One-command sandbox triage (auto-detects pcap/zeek/jsonl/audit.log/binary/dir)
./target/release/shield-cli triage --bundles-dir ./release --fail-on high --out-sarif report.sarif.json ./target_dump_or_dir

# 6. Start autonomous offline watchdog with local WebSocket, Prometheus /metrics, and HTML dashboard
./target/release/shield-cli watch --tag swift-sandbox --ws 127.0.0.1:8787 --cycles 0 --key prod.pub --rules unified.shld <bytescope.shld> ./watch_in ./watch_out

# 7. Multi-host LAN / Air-Gapped Hub + Agents (or via Docker Compose)
./target/release/shield-cli hub --bind 0.0.0.0:8787 ./hub_data
./target/release/shield-cli watch --ship-to 10.0.1.10:8787 --tag prod-node-01 --cycles 0 <bytescope.shld> ./watch_in ./watch_out
docker compose up -d --build
```

Compose keeps Hub state in the `shield-prime-hub-data` named volume. If upgrading
an older Compose deployment that used `./data/hub`, copy that directory into the
volume before the first startup with the new Compose file:

```bash
docker compose down
docker volume create shield-prime-hub-data
docker run --rm -v "$PWD/data/hub:/from:ro" -v shield-prime-hub-data:/to debian:bookworm-slim sh -c 'cp -a /from/. /to/ && chown -R 10001:10001 /to'
docker compose up -d --build
```

---

## ⚖️ License

**SHIELD-Prime** is dual-licensed:
- **Free for private individuals & non-commercial use** under [`PolyForm Noncommercial License 1.0.0`](LICENSE).
- **Commercial, enterprise, banking, and government use** requires a paid Commercial License — see [`COMMERCIAL_LICENSE.md`](COMMERCIAL_LICENSE.md).
