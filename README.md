<p align="center">
  <img src="assets/brand/shield_prime_poster.png" alt="SHIELD-Prime Hero Poster" width="100%" />
</p>

<p align="center">
  <img src="assets/brand/shield_prime_logo.png" alt="SHIELD-Prime Logo" width="110" />
</p>

<h1 align="center">🛡️ SHIELD-Prime</h1>
<p align="center">
  <strong>Offline-Capable Linux Monitoring & Artifact Analysis Toolkit</strong><br/>
  ⚡ No External Rust Crates &bull; 🔒 Local-First Operation &bull; 🔐 Ed25519-Signed Bundles &bull; 🧠 ARM64 NEON INT8
</p>

---

## 📋 Executive Technical Overview

**SHIELD-Prime** is a Rust toolkit for Linux host telemetry, local artifact analysis, rule processing, and event export (`0` external Rust crate dependencies, `Rust 1.88+`). The Hub runs on customer infrastructure without a hosted control plane. Offline and air-gapped operation, security efficacy, and production suitability must be validated in the target environment.

The `shield-cli` combines parsers and analysis paths for network data, Linux host signals, and file artifacts, with a local Hub dashboard over a `127.0.0.1` RFC 6455 WebSocket stream (plus a companion **Quasar + TypeScript + Chart.js** UI in `ui/`). It is intended to complement a customer's existing security controls until its behavior has been validated for a specific role.

```mermaid
flowchart LR
  subgraph Inputs["📡 Telemetry & Artifacts"]
    NET["pcap / Zeek TSV / JSONL"]
    HOST["Linux eBPF tracepoints + auditd /proc snapshots"]
    BIN["ELF / PE / Mach-O Binaries"]
  end

  subgraph Stage01["⚡ Stage 0-1: Deterministic & L3 Sieve"]
    T0["Tier-0 Invariants"]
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

## 🧭 Evaluation Scenarios and Current Scope

The scenarios below are starting points for controlled evaluation, not claims of certification or proven suitability for critical production systems. The current release focuses on Linux host telemetry, local artifact analysis, rule processing, and event export. Validate detection quality, operational impact, scale, and compatibility in the buyer's own environment before production use.

### 🏦 1. Banking & FinTech
- **Pilot scope:** A non-critical Linux segment or CI artifact-scanning workflow. Do not start with payment processing, SWIFT, HSM/PKI, or clearing systems; those require separate architecture, security, and operational approval.
- **Technical fit:**
  - **Rust dependency surface:** The workspace currently has no external Rust crates. This reduces third-party Rust library exposure but does not remove risks in the compiler, toolchain, operating system, CI, or build process.
  - **Bundle integrity:** Model and rule `.shld v3` bundles can be signed with **RFC 8032 `Ed25519`** and verified with an explicit public key (`--key <pub.hex>`); the `SlotRegistry` supports atomic A/B rollback.
  - **Event export:** CEF Syslog and ECS 8.11 output are available. The hash-chained incident file supports integrity checks; use an independently retained chain-head checkpoint and separately controlled storage to detect truncation or a complete rewrite.

### 🏛️ 2. Government, Defense & Sovereign Infrastructure
- **Pilot scope:** A non-classified, non-critical Linux environment. Classified and specially regulated systems require the customer's authorization, security review, and deployment validation; SHIELD-Prime is not presented as certified for those environments.
- **Technical fit:**
  - **Local operation:** The Hub can run on customer infrastructure without a hosted control plane. Verify network dependencies and offline update procedures in the target environment before describing a deployment as air-gapped.
  - **Policy guardrail (`C-05`):** `StrictOffline` falls back to `AlertOnly` when telemetry is incomplete or evidence quality is below the configured threshold. This is a policy behavior, not a guarantee against operational impact.

### 🏭 3. Critical Infrastructure, Energy & OT/ICS Edge
SHIELD-Prime has not been validated for OT/ICS production environments. Consider only lab or simulation evaluation until target hardware, failure behavior, and integration have been tested with the operator.

### ⚙️ 4. DevSecOps & CI/CD Software Supply Chain
- **Pilot scope:** Local artifact scanning in a build or pre-release workflow. Validate rules and SARIF results against the organization's own corpus before using them as a release gate.
- **Technical fit:**
  - **`scan-dir`:** Combines `ELF`/`PE`/`Mach-O` structural inspection, YARA rules, scoring, and byte-offset localization with **SARIF 2.1.0** output. Example benchmark figures are microbenchmarks, not an end-to-end performance or detection guarantee.

### 🔍 5. SOC / Blue Team & Incident Response Triage
- **Pilot scope:** Forensic workstations and offline `pcap`/`Zeek`/`auditd` replay for analyst triage.
- **Technical fit:**
  - **Unified Rule Pack (`SHRL v2`):** Compile and merge **YARA** (`.yar`), **Sigma** (`.yml`), and **Suricata** (`.rules`) into a single signed `.shld v3` bundle (`compile-rules`, `merge-rules`).

**Assurance boundary:** CI, container, and installation checks validate the tested software paths and supported packaging. They are not an independent penetration test, an efficacy study against real attacks, a regulatory certification, or proof that the product replaces an EDR/SIEM or security operations team.

---

## 🔧 Core Technical Subsystems

| Subsystem | Crate | Key Capabilities |
| :--- | :--- | :--- |
| **⚡ Core Routing & State** | `shield-core` | `256B` SoA Entity Passport (`Score-Before-Update`), `Slow State` quarantine, `EsdrRouter`, L3 `XorSieve` (`Xor8`) |
| **📜 Multi-Syntax Rules** | `shield-rules` | Built-in `Tier0RuleEngine` + `SHRL v2` compiler: **YARA** (`wide`, `nocase`, `??` wildcards, `/regex/i`), **Suricata** (`content`, `|hex|`, `nocase`, `pcre`), **Sigma** (`|re`, `|startswith`, `|endswith`, `|contains`) |
| **📡 Stream Ingest** | `shield-ingest` | No-external-crate `libpcap`, `Zeek TSV`, and `JSONL` flow parsers mapped to `UState` feature vectors |
| **🐧 Linux Sensors** | `shield-sensors-linux` | `BoundedTelemetryRing`, active Aya CO-RE loader, exec/ptrace/IPv4 connect tracepoints, explicit eBPF telemetry-gap events, `auditd`, `/proc`, and `AF_PACKET` decoder |
| **🧠 Neural Core** | `shield-ustate` | `Goose-µCell v3` (`138.8 KiB`), `Goose Core v5` (`1.34 MiB`, `INT8`), `Benign Novelty AE` |
| **🔬 Binary Inspector** | `shield-bytescope` | `ELF32/64`, `PE32+`, `Mach-O64/Fat` parser, `INT8` classifier, `localize_hotspots` sliding-window scanner |
| **🔐 Crypto & Bundles** | `shield-bundle` | FIPS 180-4 `SHA-256`/`SHA-512`, RFC 8032 `Ed25519` (`Bundle<Unverified> -> Bundle<Verified>`), atomic `SlotRegistry` A/B rollback |
| **🔑 Zero-Trust Auth & Fleet** | `shield-auth` | CSPRNG first-run bootstrap (`bootstrap.secret`), salted `PBKDF2-HMAC-SHA256` (600k iterations), RBAC, CSRF, anti-replay `Ed25519` ingest + experimental `PQ-WOTS+` root pinning, transactional `auth_state.v1` persistence & hash-chained admin audit |
| **⚖️ Policy & Exports** | `shield-policy` | `ObserveOnly` & `StrictOffline` modes (`C-05` invariant), `SARIF 2.1.0`, `CEF Syslog`, `ECS 8.11`, offline HTML dashboard |
| **🖥️ CLI & WebSocket UI** | `shield-cli`, `ui/` | Local RFC 6455 WebSocket + HTTP server (`127.0.0.1`), `hub`, `enroll`, `watch`, `triage`, `doctor`, `keygen`, Quasar + TypeScript + Chart.js UI |

---

## 🚨 How Signals Are Scored & Policy Responses Are Emitted

Each supplied event, network flow, or binary artifact passes through deterministic scoring and policy evaluation before a configured policy action is emitted. The quality of the result depends on the input signals, rules, and deployment configuration:

### 1. Multi-Stage Trigger Pipeline
1. **⚡ Stage 0 — Deterministic Tier-0 & External `SHRL v2` Rules:**
   - **Network:** Rules can flag patterns such as `SYN+FIN`, UDP amplification (`>30x`), high-entropy DNS tunnels, periodic `QUIC/TLS` C2 beacons, and compiled **Suricata** signatures.
   - **Host:** Rules can flag patterns such as `nginx->bash`, `memfd_create` execution, `/etc/shadow` reads, `/etc/ld.so.preload` writes, `ptrace` attaches, container `insmod`, and compiled **Sigma** rules.
   - **Binary:** Parses `ELF`/`PE`/`Mach-O` headers (`W+X` segments, Shannon entropy `> 7.25`, null-delimited linked symbols) and applies compiled **YARA** rules.
2. **📦 Stage 1 — L3 `Xor8` Sieve & `256B` Entity Passport (`Score-Before-Update`):**
   - Chunks and flows that match the configured Xor8 filter are skipped (`~1.92B ops/s` in the listed microbenchmark); this is not a claim that all skipped input is benign.
   - Each process or flow updates its `256B` SoA state only *after* scoring; anomaly storms are damped by `EsdrRouter` and `Slow State` quarantine.
3. **🧠 Stage 2 & 3 — `INT8` Neural Scoring & Hotspot Localization:**
   - `UState` (`Goose-µCell v3/v5` + `Benign Novelty AE`) scores supplied telemetry features for learned patterns and novelty. This does not establish detection of zero-day vulnerabilities or encrypted C2 in real environments.
   - `ByteScope` scores binary feature vectors (`14.73 µs/binary` in the ARM64 NEON microbenchmark below) and runs `localize_hotspots` (512-byte sliding window) to pinpoint exact byte offsets (`artifact_offset`) of packed or shellcode-like blocks.

### 2. Policy Evaluation & `C-05` Guardrail
`PolicyEngine` evaluates the resulting `EvidenceBundle` (`severity`, `confidence`, `novelty`, `evidence_quality`, `telemetry_gap`):

| Mode | Condition | Emitted `PolicyAction` |
| :--- | :--- | :--- |
| **Any mode** | `telemetry_gap == true` **or** `effective_evidence_quality() < 0.70` | **`AlertOnly`** *(C-05 fallback when evidence is incomplete)* |
| `ObserveOnly` *(default)* | Any severity (unless `auto_response_enabled && Critical && conf >= 0.95`) | **`AlertOnly`** *(or `QuarantineRequested`)* |
| `StrictOffline` (`--strict`) | `Critical` + `conf >= 0.90` on network flow (`SURICATA:` / `T1071`) | **`DropFlow`** |
| `StrictOffline` (`--strict`) | `Critical` + `conf >= 0.90` on a live host-process event | **`KillProcess`** |
| `StrictOffline` (`--strict`) | `High`/`Critical` + `conf >= 0.85` on binary artifact (`BS-CAP-*` / `artifact_offset`) | **`IsolateArtifact`** |
| `StrictOffline` (`--strict`) | `High`/`Critical` + `conf >= 0.85` (other) | **`QuarantineRequested`** |

These are policy decisions. `--strict` alone does not send `SIGKILL`: process termination also requires `--kill-processes --live-linux`. File quarantine requires `--quarantine-dir`.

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
2. **📡 ECS 8.11 JSON (streamed live over `ws://127.0.0.1:8787/ws` to the SOC UI and saved via `--ecs`):**
   ```json
   {"ecs":{"version":"8.11"},"event":{"kind":"alert","module":"shield_prime","id":"SHLD-WATCH-1","severity":10,"risk_score":93.40},"message":"Watch scan 01_reverse_shell.log (Unknown, 45B, yara/sigma/suricata=1, caps=0)","shield":{"model":"bytescope_elf_native_int8_v1","schema":"shield.event.v1","confidence":0.9200,"novelty":0.0000,"evidence_quality":1.0000,"telemetry_gap":false,"graph_truncated":false},"threat":{"technique":{"id":["T1059.004"]}}}
   ```
3. **🔗 SHA-256 Hash-Chained Audit Ledger (`incidents.chain.jsonl`):**
   Each incident links `SHA-256(prev_chain_hash || ecs_json)`. A verifier can check chain integrity; detecting truncation or a complete rewrite also requires an independently retained chain-head checkpoint. An operator with write access to the whole file could recompute the chain, so use separately controlled log storage for stronger retention guarantees.
4. **📑 SARIF 2.1.0 & CEF Syslog:**
   Standard `SARIF 2.1.0` reports for CI/CD gates (`scan` / `scan-dir` / `triage`) and `CEF:0|SHIELD|SHIELD-Prime|...` lines for ArcSight/QRadar/Wazuh ingestion.

---

## 📊 Measured Performance Benchmarks

These are kernel-level microbenchmarks measured on **1 CPU core** (`Apple M4 Max`, `aarch64` with SIMD NEON intrinsics, `--release`, `0` external Rust dependencies). They do not represent end-to-end pipeline throughput, production capacity, or a service-level guarantee. Validate performance on the target hardware and workload. On `x86_64`, the engine executes portable scalar loops (see the Linux `x86_64` verification table below).

| Engine / Stage | Footprint | Latency / Event | Throughput (1 Core) | Numerical Parity (`PyTorch <-> Rust`) |
| :--- | :---: | :---: | :---: | :--- |
| **`XorSieve` (`Xor8`, 100k lookups)** | `8.00 MiB` | `0.52 ns / op` | **`1,923,076,923 ops/s`** | L3-resident clean-chunk filter |
| **`Tier-0` Host Rules (`bench-vs`)** | Built-in | **`5.3 ns / event`** | **`186,974,252 ev/s`** | Deterministic MITRE ATT&CK rules |
| **`Benign Novelty AE`** | `28.5 KiB` | **`1.41 µs / event`** | **`~709,633 ev/s`** | `max_diff = 3.26e-8` |
| **`UState Goose-µCell v3 INT8`** | `138.8 KiB` | **`10.98 µs / event`** | **`~91,087 ev/s`** | `mean_prob_diff = 0.001382` |
| **`ByteScope ELF INT8` (`NEON`)** | `172.4 KiB` | **`14.73 µs / binary`** | **`~67,869 bin/s`** | `mean_diff = 0.000164`, `max_diff = 0.0022` |
| **`UState Core v5 INT8` (`NEON`)** | `1.34 MiB` | **`108.06 µs / event`** | **`~9,254 ev/s`** | `mean_diff = 0.000223`, `max_diff = 0.0132` |

### Synthetic Scenario Checks (`shield-cli bench-vs`)

The following are project-defined test scenarios, not real-world attack coverage, independent validation, or a measured detection rate. The network suite includes an unseen synthetic flow; this does not demonstrate detection of an unknown vulnerability.
- **🌐 Network (`5` synthetic scenarios: `SYN+FIN`, UDP amp, DNS tunnel, `QUIC C2` beacon, unseen flow):** matched `5 / 5` in this test run; the signature-only baseline matched `2 / 5`.
- **🖥️ Host (`6` ATT&CK-inspired synthetic scenarios):** matched `6 / 6` in this test run.
- **📦 Binary (`2` synthetic scenarios: `W+X` stripped `ELF64` + packed blob):** matched `2 / 2` in this test run.

---

## 🔐 Cryptography, Parser Safety & Auditability

**Cryptographic implementation and validation scope:**

1. **Standardized Algorithms (Not Custom Algorithms):**
   - `shield-bundle` implements **FIPS 180-4 `SHA-256` / `SHA-512`** and **RFC 8032 `Ed25519`** using TweetNaCl-style `gf = [i64; 16]` field arithmetic (`crates/shield-bundle/src/ed25519.rs`).
   - Verified against official **FIPS 180-4** KATs (empty, `"abc"`, 448-bit multi-block), **RFC 8032 Section 7.1 Test Vectors 1, 2, and 3**, and exhaustive **64-byte single-bit flip rejection** across the entire signature.
   - Only **public-key verification** (`32-byte` root key passed via `--key`) runs on edge/air-gapped hosts; private signing seeds stay offline.
2. **Certification boundary (Algorithms vs. FIPS 140-3 Module Validation):**
   - Implementing standardized `Ed25519` and `SHA-256`/`SHA-512` algorithms and passing KAT test vectors does **not** constitute FIPS 140-3 cryptographic module validation, nor does it certify the product for banking, government, or defense use. Integration with a FIPS 140-3 validated cryptographic module or HSM requires separate engineering and validation.
3. **Memory-Safe Untrusted Input Parsers:**
   - All parsers (`ELF`/`PE`/`Mach-O`, `pcap`, `Zeek TSV`, `JSONL`, `YARA`/`Sigma`/`Suricata`, `SHRL v2`, `auditd`, `AF_PACKET`, `RFC 6455` WebSocket) are implemented in safe Rust with explicit slice bounds, bounded loop/recursion depth, and zero `unsafe` blocks in parser paths.

---

## 🧪 Test Suite, 10k Fuzzing & Linux Verification

### Workspace Test & Deterministic Fuzzing Matrix
CI runs `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo doc --workspace --no-deps --locked`, and `cargo test --release --workspace --locked`; the release binary runtime smoke matrix covers `Debian 12`, `Debian 13`, and `Ubuntu 24.04`:

| Suite | Tests | Scope & Test Counts |
| :--- | :---: | :--- |
| **`shield-bundle`** | `4` | FIPS 180-4 `SHA-256`/`SHA-512` KATs, RFC 8032 `Ed25519` Vectors 1–3, 64-byte bit-flip rejection, A/B rollback, **`2,000`** mutated `.shld` fuzz inputs |
| **`shield-bytescope`** | `4` | `PyTorch <-> Rust INT8` parity, `ELF64` & `PE32+` `W+X` checks, `localize_hotspots`, **`2,000`** mutated binary fuzz inputs |
| **`shield-rules`** | `6` | Tier-0 net/host rules, `YARA`/`Sigma`/`Suricata` `SHRL v2` roundtrip (`wide`, `nocase`, `??`, `pcre`, regex), **`2,000`** mutated rule/SHRL fuzz inputs |
| **`shield-ingest`** | `2` | `pcap`/`Zeek`/`JSONL` parsing + feature mapping, **`2,000`** mutated stream fuzz inputs |
| **`shield-sensors-linux`** | `3` | `BoundedTelemetryRing` overflow & clock skew, `auditd` (`execve`/`execveat`), `/proc/<pid>/stat`, `AF_PACKET`, **`2,000`** mutated sensor fuzz inputs |
| **`shield-core` / `ustate` / `policy` / `auth` / `cli`** | `16` | `256B` SoA passports (`3`), `Goose v3/v5` & `Novelty AE` parity (`3`), `StrictOffline` C-05 guardrails (`2`), `PBKDF2-600k` + `O_NOFOLLOW` + transactional rollback (`3`), CLI unit + HTTP persistence & secured Hub E2E (`5`) |

### Bare-Metal Linux Server Verification (`Ubuntu x86_64`, 40 Cores)
These are observations from one test host and one local corpus, not independent detection validation or a capacity guarantee. Measured on a bare-metal Linux host (`x86_64`, `/sys/kernel/btf/vmlinux` present):

| Command / Workload | Measured Result on Bare-Metal Linux (`x86_64`) |
| :--- | :--- |
| `shield-cli doctor --key <pub.hex> release/` | `OS: linux / x86_64`, **`6 / 6` Ed25519 `.shld v3` verified**, `Linux CO-RE BTF: true`, `/proc/stat: true` |
| `shield-cli monitor` *(live OS processes)* | **`544` active Linux processes** scanned in **`74.71 ms`** (`137.3 µs/proc`), no Tier-0 alerts in this run |
| `shield-cli scan-dir --key <pub.hex> /usr/bin` *(real ELF64 corpus)* | **`709` system ELF binaries (`578.4 MB`)** scanned in **`26.93 s`** (1 core), no High/Critical alerts in this corpus (`max_score = 0.3616`) |
| `shield-cli bench-vs` | Network **`5/5`** (vs sig `2/5`), Host **`6/6`**, Binary **`2/2`**, Tier-0 **`14.5 ns/event`** (`68.88M ev/s/core`) |

### Release & Distribution Verification (`v0.1.1`)
- **Native Linux Builds:** GitHub Actions builds and publishes glibc binaries for `linux-amd64-gnu` (`x86_64`) and `linux-arm64-gnu` (`aarch64`) with `SHA256SUMS` and GitHub **SLSA v1** build provenance attestations (`actions/attest@v4`).
- **End-to-End `systemd` Install:** Verified end-to-end on disposable `Ubuntu 24.04` environments for both `x86_64` and `aarch64` (`shield-hub.service` active under `shield:shield`, bound to `127.0.0.1:8787`, `HTTP 200 /login`, `0700` data directory, `0600` `bootstrap.secret` and `auth_state.v1`).

---

## 🖥️ Dashboard Monitoring & Optional Policy Response

### 1. Starting the Monitoring Dashboard

#### Single-Host Offline Watchdog (`ObserveOnly` — Safe Default)
Starts a local loopback HTTP + WebSocket dashboard (`127.0.0.1:8787`), Prometheus exporter (`/metrics`), JSON report (`/api/state`), and bounded `SHA-256` hash-chained logs (`< 11 MiB` total disk usage via automatic ring rotation):
```bash
./target/release/shield-cli watch \
  --key ./prod.pub \
  --tag swift-sandbox \
  --ws 127.0.0.1:8787 \
  --cycles 0 \
  --interval-ms 5000 \
  --rules ./unified_rules.shld \
  ./bytescope_elf_ed25519.shld ./watch_in ./watch_out
```
Open `http://127.0.0.1:8787/` in your browser. **Critical / High** rows show the telemetry available for that evidence type:
- **File detections:** absolute path, byte offset, `SHA-256`, binary format, matched rules, and MITRE ATT&CK tags.
- **Process detections:** PID/PPID, user IDs, command name, executable path, command line, matched rules, and MITRE ATT&CK tags.
- **Enforcement result:** `AlertOnly`, `QUARANTINED -> /quarantine/...`, or `PROCESS SIGKILL SENT (pid=...)` when process termination is enabled.

#### Multi-Host Zero-Trust Hub (`hub` + `enroll`) & Persistent First-Run Bootstrap
- **No Hardcoded Default Password:** On first launch against a new `<out_dir>`, `hub` or `watch --auth` generates a cryptographically random 20-character one-time password for `admin` from `/dev/urandom`, writes it with `0600` permissions (`O_NOFOLLOW`) to `<out_dir>/bootstrap.secret`, and persists salted `PBKDF2-HMAC-SHA256` password hashes, enrolled/revoked nodes, and the audit chain in `<out_dir>/auth_state.v1` (`0600`).
- **Durable Across Restarts:** Restarting the Hub reloads `<out_dir>/auth_state.v1` and **preserves** all users, rotated passwords, node revocations, and audit history without opening a new bootstrap. Once `admin` rotates its password on `/change-password`, `<out_dir>/bootstrap.secret` is automatically deleted.
- **TLS & Safe Bind Enforcement:** Non-loopback binds (`0.0.0.0:8787`) are refused unless `--tls-terminated` is passed (behind a TLS-terminating reverse proxy such as nginx/Caddy/Envoy, enabling `Secure` cookies). Plaintext agent shipping to non-loopback hosts is refused unless an SSH reverse tunnel / loopback is used (or `--allow-insecure-http` is explicitly passed).
- **Explicit Trust Root (`--key` Required):** Production binaries contain **no** embedded default signing or verification keys. Always generate your own Ed25519 keypair via `shield-cli keygen` (`0600` seed) and pass `--key <pub.hex>` explicitly.
- **Runtime & Deployment Scope Notes:**
  - `shield-hub.service` runs the long-lived Hub daemon via `shield-cli hub` (user `shield`, bound to `127.0.0.1:8787`).
  - Two mutually exclusive systemd agent profiles share `/etc/shield-agent/agent.env` and `/usr/local/libexec/shield-agent-start` under user `shield-agent`:
    - **`shield-agent.service`** (polling-only, `SHIELD_EBPF=0`, zero Linux capabilities) — least-privilege default for `/proc`, `/proc/net/tcp`, `/tmp`, `/dev/shm`, and readable logs.
    - **`shield-agent-ebpf.service`** (CO-RE eBPF, `SHIELD_EBPF=1`, `CAP_BPF` + `CAP_PERFMON` + `CAP_DAC_READ_SEARCH`) — opt-in profile that loads the embedded CO-RE object for `sched_process_exec`, `sys_enter_ptrace`, and `sys_enter_connect` tracepoints alongside polling.
  - eBPF startup requires Linux 5.8+, readable kernel BTF at `/sys/kernel/btf/vmlinux`, ring-buffer and tracepoint support, and `CAP_BPF` + `CAP_PERFMON` + `CAP_DAC_READ_SEARCH` (or root for manual `ebpf-check`). Note that `CAP_DAC_READ_SEARCH` bypasses file read and directory search permission checks system-wide, not just for `tracefs`. Missing BTF or capabilities with eBPF enabled is a visible startup error without silent fallback. The sensor provides telemetry and does not guarantee prevention.
  - Agent ingest authentication uses `Ed25519` + `timestamp` + anti-replay `nonce` with verified `X-Shield-Node-Id` body binding; `PQ-WOTS+` public roots are pinned at enrollment as an experimental primitive (not full NIST FIPS 205 SLH-DSA).
  - SIMD NEON intrinsics accelerate `aarch64` builds (`Apple M4 Max` microbenchmark table above); `x86_64` builds use portable scalar loops (see the Linux `x86_64` verification table above).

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
- **`--live-linux`** (typically run long-lived with `--cycles 0`) performs periodic user-space polling for process/socket snapshots, hot drop directories (`/tmp`, `/dev/shm`), and readable system logs (`/var/log/auth.log`, `/var/log/audit/audit.log`, or `--tail-log <path>`). Polling complements eBPF and remains available on kernels without BTF.
- **`--ebpf`** (requires `--live-linux`) loads the embedded CO-RE object and attaches to process exec, ptrace syscall, and IPv4 connect-attempt tracepoints. It requires Linux 5.8+, kernel BTF, and `CAP_BPF` + `CAP_PERFMON` or root. Startup fails visibly when prerequisites are unavailable; there is no silent fallback. Ring-buffer or userspace queue drops are reported as telemetry gaps.

### 2. Configuring Active Blocking, Quarantine & Process Termination

**SHIELD-Prime** defaults to **`ObserveOnly`** (never modifies files or kills processes). Follow this staged rollout to enable active blocking safely:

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
     --key ./prod.pub \
     --strict \
     --quarantine-dir /var/lib/shield/quarantine \
     --allowlist ./allow.txt \
     --tag prod-gateway \
     --ws 127.0.0.1:8787 \
     --cycles 0 \
     --rules ./unified_rules.shld \
     ./bytescope_elf_ed25519.shld /var/incoming /var/lib/shield/out
   ```
   - When a configured **Critical** (`confidence >= 0.90`) or **High** (`confidence >= 0.85`) policy threshold is met and **`C-05` guardrails pass** (`telemetry_gap == false` and `effective_evidence_quality >= 0.70`), `shield-cli` can **move the matching file** into `/var/lib/shield/quarantine/<sha256>_<name>.quarantined`, strip execute permissions (`chmod 0400`), write a `.meta.json` sidecar with the original path and `SHA-256`, and record `QUARANTINED -> <dest>` in the dashboard and hash-chained ledger. Validate this workflow and false-positive handling before enabling it on production data.
4. **Optional — Enable process termination (`--kill-processes`):** Add `--live-linux --strict --kill-processes` to `watch`. This flag is off by default and requires both `--live-linux` and `--strict`. It sends `SIGKILL` only for a live process event classified as `KillProcess` after policy thresholds and `C-05` guardrails pass. The agent checks the process start time and uses a Linux pidfd before signaling, so a recycled PID is not targeted. The event summary records `PROCESS SIGKILL SENT` or why termination was skipped. This option requires Linux pidfd support and permission to signal the target process; it does not replace file quarantine.
   - For **CI/CD pipeline blocking**, use `shield-cli triage --key ./prod.pub --fail-on high <dir>` (exits with code `3` when findings meet or exceed the threshold).

---

### 3. Complete CLI Flags & Options Reference (`watch`, `hub`, `enroll`, `triage`)

Run `shield-cli --help` or `shield-cli --version` for global usage and build target info.

#### `shield-cli watch` Flags
| Flag | Default | Description |
| :--- | :---: | :--- |
| `--key <pub.hex>` | **required** | 32-byte Ed25519 public key (hex file) used to verify `.shld` model and rule bundles. |
| `--auth` | off | Enables Zero-Trust authentication (`/login`, `/change-password`, RBAC, CSRF, brute-force lockout, signed `/api/ingest`) on the built-in web server. |
| `--ws <ip:port>` | off | Starts the offline HTTP + WebSocket dashboard, Prometheus `/metrics`, and `/api/state` JSON endpoint on `<ip:port>` (e.g. `127.0.0.1:8787`). |
| `--tls-terminated` | off | Required when binding `--ws` to a non-loopback address (`0.0.0.0:8787`); asserts a TLS-terminating reverse proxy sits in front and enables `Secure` cookies. |
| `--allow-insecure-http` | off | Explicit opt-in to allow plaintext HTTP `--ship-to` to a non-loopback Hub (not recommended outside trusted isolated LANs; prefer SSH tunnel or VPN/TLS). |
| `--live-linux` | off | Enables periodic user-space polling of Linux host signals: `/proc` process/socket snapshots, `/tmp`, `/dev/shm`, and readable logs. Required by `--ebpf`. |
| `--ebpf` | off | Loads the embedded Aya CO-RE eBPF object and attaches exec, ptrace, and IPv4 connect-attempt tracepoints. Requires Linux 5.8+, kernel BTF, ring-buffer/tracepoint support, and `CAP_BPF` + `CAP_PERFMON` or root. Failure is explicit; this flag never falls back silently. |
| `--tail-log <path>` | none | Tails an additional custom log file in real time (requires `--live-linux`), running `RulePack` + `auditd` + SSH/sudo pattern detection on newly appended lines. |
| `--ship-to <host:port>` | off | Pushes signed telemetry (`{"kind":"metrics"}` heartbeats every cycle, even with `0` incidents) and live incidents (`{"kind":"incident"}`) to a remote Hub or `watch --auth` collector via `POST /api/ingest`. |
| `--node-keys <dir>` | none | Directory containing the node's enrolled `node.ed25519.seed` (`0600`) and `node.pq_wots.root` generated by `shield-cli enroll`. Signs every outbound request with `Ed25519(ts || nonce || body)`. |
| `--tag <env>` | `sandbox` | Logical environment / group tag shown in the dashboard, Prometheus labels, and fleet search (e.g. `prod-linux-01`, `swift-gw`, `dmz-eu`). |
| `--cycles <N>` | `1` | Number of monitoring cycles to execute. Use **`--cycles 0`** for continuous daemon mode (infinite loop). |
| `--interval-ms <MS>` | `1000` | Polling & heartbeat interval in milliseconds (e.g. `5000` = 5 seconds, `10000` = 10 seconds). |
| `--rules <rules.shld>` | none | Signed `SHRL v2` rule bundle (compiled from YARA / Sigma / Suricata) verified via Ed25519 before loading. |
| `--allowlist <file>` | none | Path to allowlist file (`rule:<id>`, `comm:<name>`, `sha256:<hex>`). Suppressed hits are still counted in `suppressed_allowlist`. |
| `--strict` | off | Switches policy evaluation from `ObserveOnly` to `StrictOffline`. File quarantine also requires `--quarantine-dir`; process termination also requires `--kill-processes --live-linux`. |
| `--quarantine-dir <dir>` | none | Destination directory for active file quarantine when `--strict` triggers (`chmod 0400` + `.meta.json` sidecar). |
| `--kill-processes` | off | Sends `SIGKILL` to a verified live Linux process when strict policy returns `KillProcess`; requires `--strict --live-linux` and Linux pidfd support. |

#### `shield-cli hub`, `enroll`, and `triage` Flags
| Command | Flags | Description |
| :--- | :--- | :--- |
| **`hub`** | `[--bind 127.0.0.1:8787] [--tls-terminated] [--cycles N] [--interval-ms MS] <out_dir>` | Standalone Zero-Trust multi-host collector & SOC dashboard (`--auth` always enabled). Writes first-run CSPRNG admin password to `<out_dir>/bootstrap.secret` (`0600`). |
| **`enroll`** | `--hub <host:port> --token <hex> [--tag env] [--allow-insecure-http] <node_dir>` | Consumes a one-time invite token (10-min TTL), generates local `Ed25519` (`0600`) + experimental `PQ-WOTS+` keys, and pins the node's public keys on the Hub. |
| **`triage`** | `--key <pub.hex> [--bundles-dir ./release] [--allowlist allow.txt] [--fail-on medium\|high\|critical] [--out-sarif out.sarif.json] <target>` | Auto-detects `pcap`, `Zeek TSV`, `JSONL`, `audit.log`, single binary, or directory; exits with code `3` when `--fail-on` is exceeded. |

---

### 4. Detailed Deployment Examples (Direct LAN, Bastion/Gateway & SSH Reverse Tunnel)

#### Scenario A — Local Hub (`127.0.0.1:8787`) Monitoring Remote Linux Server via SSH Reverse-Tunnel Gateway
Use this when your SOC workstation/Hub is behind NAT or bound strictly to loopback (`127.0.0.1:8787`), so no inbound firewall ports are opened on your workstation:

```bash
# Step 1 (Local Workstation): Start the secured Hub / Watchdog on loopback
./target/release/shield-cli watch \
  --key ./prod.pub \
  --auth \
  --tag local-soc \
  --ws 127.0.0.1:8787 \
  --cycles 0 \
  --interval-ms 2000 \
  --rules ./unified_rules.shld \
  ./bytescope_elf_ed25519.shld ./watch_in ./watch_out

# Step 2 (Browser): Read the generated one-time password from ./watch_out/bootstrap.secret,
# log in at http://127.0.0.1:8787/login as `admin`, rotate the password on /change-password,
# then open "Connect Nodes & Fleet" and click "Generate One-Time Invite Command".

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
    --key ./prod.pub \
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
> **Note:** Whenever you re-enroll a node (which rotates `node.ed25519.seed`), restart the remote `shield-cli watch` daemon so it loads the new signing key. To also stream `/var/log/auth.log` and `/var/log/audit/audit.log`, run the remote agent as `root` or add the service user to the `adm` group (`sudo usermod -aG adm <user>`).

#### Scenario B — Corporate LAN / Air-Gapped Segment via Bastion Jump Host (`-J`)
If the remote server sits inside an isolated VLAN reachable only through a bastion/gateway host (`bastion.corp.local`), chain `-J` in Step 3:
```bash
ssh -fN -J ops@bastion.corp.local -R 18787:127.0.0.1:8787 -o ServerAliveInterval=30 ops@10.20.30.40
```
Then run Steps 4 and 5 identically via `ssh -J ops@bastion.corp.local ops@10.20.30.40 ...`.

#### Scenario C — Direct Isolated LAN / VPN Fleet (100+ Servers, Behind TLS Reverse Proxy)
```bash
# On central SOC Hub server (10.0.1.10, behind nginx/Caddy/Envoy TLS termination):
./target/release/shield-cli hub --bind 0.0.0.0:8787 --tls-terminated /var/lib/shield/hub

# On each Linux edge server (prefer SSH tunnel/VPN; pass --allow-insecure-http only on trusted isolated LANs):
./target/release/shield-cli enroll --hub 10.0.1.10:8787 --allow-insecure-http --token <TOKEN> --tag prod-eu-01 /etc/shield/node_keys
./target/release/shield-cli watch \
  --key /etc/shield/prod.pub \
  --live-linux \
  --tail-log /var/log/auth.log \
  --strict \
  --quarantine-dir /var/lib/shield/quarantine \
  --allowlist /etc/shield/allow.txt \
  --tag prod-eu-01 \
  --ship-to 10.0.1.10:8787 \
  --allow-insecure-http \
  --node-keys /etc/shield/node_keys \
  --cycles 0 \
  --interval-ms 5000 \
  --rules /etc/shield/unified_rules.shld \
  /etc/shield/bytescope_elf_ed25519.shld /var/incoming /var/lib/shield/out
```

---

## 🚀 Quick Start

### Install and Start the Hub (Debian/Ubuntu, `x86_64` & `aarch64`)

- **Supported platforms:** Debian / Ubuntu on `x86_64` (`amd64`) and `aarch64` (`arm64`) (`glibc` binaries).
- **Requirements:** `root` / `sudo`, `systemd`, `curl`.
- **Scope:** `scripts/install.sh` supports two separate roles:
  - `--role hub` installs and starts **`shield-hub.service`** (`shield-cli hub`, user `shield`, loopback `127.0.0.1:8787`, dashboard & ingest collector).
  - `--role agent` installs both mutually exclusive agent units — **`shield-agent.service`** (polling-only, zero capabilities) and **`shield-agent-ebpf.service`** (CO-RE eBPF, `CAP_BPF` + `CAP_PERFMON` + `CAP_DAC_READ_SEARCH`) — plus `/usr/local/libexec/shield-agent-start` and `/etc/shield-agent/agent.env`. On a **fresh install**, neither unit is enabled or started until keys, signed bundles, and optional Hub enrollment are provisioned; on an **upgrade**, the installer preserves the existing profile and `enabled`/`active` state (see upgrade migration below).

**Install the latest release:**
```bash
(tmp="$(mktemp)" && trap 'rm -f "$tmp"' EXIT && curl -fsSL -o "$tmp" https://github.com/vlasenkofedor/shield/releases/latest/download/install.sh && sudo bash "$tmp" --role hub)
```

**Install a pinned release (`v0.1.1`):**
```bash
(tmp="$(mktemp)" && trap 'rm -f "$tmp"' EXIT && curl -fsSL -o "$tmp" https://github.com/vlasenkofedor/shield/releases/download/v0.1.1/install.sh && sudo bash "$tmp" --role hub --version v0.1.1)
```

**What the installer does:**
- Downloads `shield-cli-linux-<arch>-gnu.tar.gz`, `shield-hub.service`, and `SHA256SUMS`, and verifies all checksums via `sha256sum --check` before installing.
- Creates the `shield` system user (`/usr/sbin/nologin`) and private directories `/var/lib/shield` and `/var/lib/shield/data` (`0700`), installs `/usr/local/bin/shield-cli` (`0755`), and enables/starts `shield-hub.service`.

**Verify the running service:**
```bash
sudo systemctl status shield-hub.service
sudo journalctl -u shield-hub.service -f
curl -fsSI http://127.0.0.1:8787/login
```

**First-run login, network exposure & build provenance:**
- Read the one-time admin bootstrap password (generated only on first startup):
  ```bash
  sudo cat /var/lib/shield/data/bootstrap.secret
  ```
  Open `http://127.0.0.1:8787/login` (username `admin`) and **rotate the password immediately** on `/change-password` — `bootstrap.secret` is deleted automatically afterward.
- By default, the Hub listens only on loopback **`127.0.0.1:8787`**. Place a TLS-terminating reverse proxy (`nginx` / `Caddy` / `Envoy`) in front of it for remote access.
- Public releases include GitHub **SLSA v1** build provenance attestations (`actions/attest@v4`; private forks on GitHub Enterprise can enable them by setting repository variable `SHIELD_ATTEST_PRIVATE=true`). The installer checks `SHA256SUMS`, **not** the provenance attestation automatically; verify the installed binary manually with:
  ```bash
  gh attestation verify /usr/local/bin/shield-cli -R vlasenkofedor/shield
  ```

### Install and Configure the Linux Live Sensor Agent (`shield-agent.service` / `shield-agent-ebpf.service`)

`shield-hub.service` and the agent units are separate systemd services with separate system users (`shield` vs `shield-agent`) and separate directories (`/var/lib/shield` vs `/etc/shield-agent` + `/var/lib/shield-agent`). On a **fresh installation**, running the installer with `--role agent` **is not sufficient by itself** to start monitoring: it installs the binary, both mutually exclusive agent units, the wrapper, and the shared config template, and leaves both units disabled and inactive until you provide your public key, signed bundles, and optional Hub enrollment.

**Choose one mutually exclusive profile:**
- **`shield-agent.service` (Polling-only — least-privilege default):** sets `SHIELD_EBPF=0` and grants **zero Linux capabilities** (`CapabilityBoundingSet=`). Use this profile whenever eBPF is not needed or kernel BTF/capabilities are unavailable.
- **`shield-agent-ebpf.service` (CO-RE eBPF — explicit opt-in):** sets `SHIELD_EBPF=1` and grants `CAP_BPF`, `CAP_PERFMON`, and `CAP_DAC_READ_SEARCH` with `LimitMEMLOCK=16777216`.

> **Important:** Setting `SHIELD_EBPF=0` alone disables BPF loading, but does **not** remove capabilities from a systemd unit; both units enforce their own mode via systemd `Environment=` (not `/etc/shield-agent/agent.env`). To run polling-only with zero capabilities, always use `shield-agent.service`.

**Step 1 — Install the agent files (does not enable or start either unit):**
```bash
(tmp="$(mktemp)" && trap 'rm -f "$tmp"' EXIT && curl -fsSL -o "$tmp" https://github.com/vlasenkofedor/shield/releases/latest/download/install.sh && sudo bash "$tmp" --role agent)
```
*(Available in releases published with `shield-agent.service`, `shield-agent-ebpf.service`, `shield-agent.env.example`, and `shield-agent-start`; pin a release tag with `--version vX.Y.Z` once published.)*

**Step 2 — Provision public key and signed bundles (kept separate from secrets):**
```bash
sudo install -o root -g shield-agent -m 0640 ./prod.pub /etc/shield-agent/keys/prod.pub
sudo install -o root -g shield-agent -m 0640 ./bytescope_elf_ed25519.shld /etc/shield-agent/bundles/bytescope_elf_ed25519.shld
# Optional signed SHRL v2 rules bundle:
sudo install -o root -g shield-agent -m 0640 ./unified_rules.shld /etc/shield-agent/bundles/unified_rules.shld
```

**Step 3 — (Optional) Enroll with a Hub before enabling shipping:**
Do **not** store invite tokens or bootstrap secrets in `/etc/shield-agent/agent.env` or the systemd units. Run `enroll` once as `shield-agent` (for example through an SSH reverse tunnel to `127.0.0.1:18787`), which writes `node.ed25519.seed` with `0600` permissions inside `/var/lib/shield-agent/node_keys`:
```bash
sudo -u shield-agent /usr/local/bin/shield-cli enroll \
  --hub 127.0.0.1:18787 \
  --token <ONE_TIME_INVITE_TOKEN> \
  --tag prod-linux-01 \
  /var/lib/shield-agent/node_keys
```

**Step 4 — Review `/etc/shield-agent/agent.env` and enable ONE profile:**
Verify paths in `/etc/shield-agent/agent.env` (`0640 root:shield-agent`; uncomment `SHIELD_RULES_BUNDLE`, `SHIELD_SHIP_TO`, and `SHIELD_NODE_KEYS_DIR` if used). By default, `--strict`, quarantine, and process termination are **disabled**. Set `SHIELD_STRICT=1` and `SHIELD_KILL_PROCESSES=1` to enable process termination in the systemd agent; `SHIELD_QUARANTINE_DIR` continues to enable strict file quarantine. If required keys, bundles, or `0600` enrollment seed are missing, `/usr/local/libexec/shield-agent-start` exits with status `78` (`EX_CONFIG`) and systemd does not crash-loop.

- **Start Polling-only profile (zero capabilities):**
  ```bash
  sudo systemctl enable --now shield-agent.service
  ```
- **Or verify kernel eBPF support first, then start the CO-RE eBPF profile:**
  ```bash
  sudo /usr/local/bin/shield-cli ebpf-check
  sudo systemctl enable --now shield-agent-ebpf.service
  ```
  `ebpf-check` attaches the three tracepoints, starts `/bin/true`, makes one IPv4 connect attempt to `127.0.0.1:9`, and requires the exec and connect events to arrive. It does not need a model bundle and detaches the probes on exit.

**Switching between profiles (mutually exclusive via `Conflicts=`):**
```bash
# Switch from polling-only to CO-RE eBPF:
sudo systemctl disable --now shield-agent.service
sudo systemctl enable --now shield-agent-ebpf.service

# Switch from CO-RE eBPF back to polling-only (drops all Linux capabilities):
sudo systemctl disable --now shield-agent-ebpf.service
sudo systemctl enable --now shield-agent.service
```
- Because both units declare `Conflicts=` on each other, starting one automatically stops the other so at most one profile runs at a time.
- **Do not leave both units `enabled` at the same time:** at boot, `systemd` resolves the mutual `Conflicts=` nondeterministically (starting one and cancelling the other), and `install.sh --role agent` will refuse to upgrade until one unit is disabled (`sudo systemctl disable --now <unwanted>.service`).

**Upgrading from a single-unit (`shield-agent.service`) or existing split installation:**
- `install.sh --role agent` verifies all downloaded `SHA256SUMS` and inspects existing systemd state **before** modifying any file on disk.
- **From a legacy single-unit install:** the installer reads `SHIELD_EBPF` from `/etc/shield-agent/agent.env` (`1` or unset -> `shield-agent-ebpf.service`, `0` -> `shield-agent.service`), stops the legacy process if active (so no old process remains running with stale capabilities), installs both new units without overwriting `/etc/shield-agent/agent.env`, runs `systemctl daemon-reload`, transfers the `enabled`/`disabled` state to the matching profile, and restarts it if it was previously active.
- **From an existing split install:** the installer preserves `/etc/shield-agent/agent.env` and the `enabled`/`disabled` state, stops the active profile if running, updates the binary/units/wrapper, runs `systemctl daemon-reload`, and starts the same profile again.
- **Safe config parsing (no shell execution):** both `install.sh --role agent` (during legacy migration) and `/usr/local/libexec/shield-agent-start` parse `/etc/shield-agent/agent.env` strictly as plain `KEY=VALUE` lines without `source` or `eval`.
  - **Ownership & permissions required before reading:** `/etc/shield-agent` must be a real `root:shield-agent` directory (not a symlink) with mode `0750` or `0550` (traversable by `shield-agent`, not group/world-writable or world-accessible); `/etc/shield-agent/agent.env` must be a regular `root:shield-agent` file (not a symlink) with mode `0640` or `0440` (readable by `shield-agent`, not group-writable, world-accessible, or executable). Modes such as `0700`, `0600`, `0400`, or `root:root` ownership are rejected because `shield-agent` cannot access them.
  - **Syntax rules:** blank lines and full-line `#` comments are ignored; leading/trailing spaces around values are trimmed; one pair of matching outer `'...'` or `"..."` quotes is stripped; inline `#` comments, duplicate declarations (`SHIELD_EBPF` during migration, or any key in the wrapper), and shell metacharacters (`$(`, `${`, `` ` ``, `;`, `|`, `&`, `<`, `>`) are rejected before changing any files or starting the agent.
- **Fail-closed on ambiguity:** if `SHIELD_EBPF` is invalid (not `0`/`1`) or duplicated, `agent.env` has unsafe ownership/mode/symlink/syntax, custom drop-ins exist under `/etc/systemd/system/shield-agent.service.d/`, the legacy unit state is neither `enabled` nor `disabled`, or both split units are `enabled`, the installer aborts **before changing any files or stopping services** and prints manual remediation steps.
- **Brief monitoring gap:** stopping the active service before replacing files and restarting it introduces a brief monitoring interruption (typically a few seconds) during the upgrade.

**Inspect and manage the active agent profile:**
```bash
sudo systemctl status shield-agent.service       # or shield-agent-ebpf.service
sudo systemctl restart shield-agent.service      # or shield-agent-ebpf.service
sudo journalctl -u shield-agent.service -f       # or -u shield-agent-ebpf.service -f
```

**Operational scope and privilege notes:**
- **`shield-agent-ebpf.service`** loads an embedded CO-RE object, attaches `sched_process_exec`, `sys_enter_ptrace`, and `sys_enter_connect`, and drains a bounded ring buffer on a reader thread while polling remains active for process/socket snapshots, `/tmp` and `/dev/shm` file changes, and readable logs. Ring-buffer and userspace queue drops become explicit telemetry-gap incidents. The connect probe records IPv4 syscall attempts and destination metadata; it does not inspect packet payloads or report the connect result.
- **Exact eBPF profile capabilities:** `shield-agent-ebpf.service` runs as user `shield-agent` with `CAP_BPF`, `CAP_PERFMON`, and `CAP_DAC_READ_SEARCH`, plus `LimitMEMLOCK=16777216`. Be aware that **`CAP_DAC_READ_SEARCH` bypasses file read and directory search permission checks across the filesystem, not only for `tracefs`** (it is required so the unprivileged user can read root-only `/sys/kernel/tracing` tracepoint IDs without modifying global `tracefs` permissions).
- **`shield-agent.service` (polling-only)** runs as user `shield-agent` with **zero Linux capabilities** (`CapabilityBoundingSet=`), `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `UMask=0077`, and `ReadWritePaths=/var/lib/shield-agent/out` (omitting `PrivateTmp=yes` and `ProtectProc=invisible` so `/proc`, `/tmp`, and `/dev/shm` remain observable). To allow reading `/var/log/auth.log` in polling-only mode on Debian/Ubuntu, add `shield-agent` to the `adm` group (`sudo usermod -aG adm shield-agent && sudo systemctl restart shield-agent.service`).
- Neither unit guarantees prevention of all attacks or provides regulatory/FIPS certification.

### Build & Run from Source

> **Note:** This repository contains the open-source Rust engine, compilers, sensors, and UI. Pre-trained model weights (`.shld` / `.bin`) and training datasets are excluded from Git; generate your own Ed25519 keys and compile YARA/Sigma/Suricata rule packs locally:

Linux builds compile and embed the CO-RE eBPF object. Install `clang` and `libbpf-dev` before building on Linux (Debian/Ubuntu: `sudo apt-get install clang libbpf-dev`). Non-Linux builds omit the Linux loader.

```bash
# 1. Build & run the full workspace test suite (Rust 1.88+)
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --release --workspace --locked
cargo build --release -p shield-cli

# 2. Generate offline Ed25519 signing keys (prod.seed is written with 0600 permissions)
./target/release/shield-cli keygen prod.seed prod.pub

# 3. Compile & sign YARA / Sigma / Suricata rules into a .shld v3 bundle
./target/release/shield-cli compile-rules --key prod.seed yara rules.yar rules_yar.shld my_yara
./target/release/shield-cli compile-rules --key prod.seed suricata net.rules rules_net.shld my_suricata
./target/release/shield-cli merge-rules --key prod.seed unified.shld unified_pack rules_yar.shld rules_net.shld

# 4. Verify bundle integrity & host readiness
./target/release/shield-cli verify --key prod.pub unified.shld

# 5. One-command sandbox triage (auto-detects pcap/zeek/jsonl/audit.log/binary/dir)
./target/release/shield-cli triage --key prod.pub --bundles-dir ./release --fail-on high --out-sarif report.sarif.json ./target_dump_or_dir

# 6. Start autonomous offline watchdog with local WebSocket, Prometheus /metrics, and HTML dashboard
./target/release/shield-cli watch --key prod.pub --tag swift-sandbox --ws 127.0.0.1:8787 --cycles 0 --rules unified.shld <bytescope.shld> ./watch_in ./watch_out

# 7. Multi-host Zero-Trust Hub (or via Docker Compose)
./target/release/shield-cli hub --bind 127.0.0.1:8787 ./hub_data
docker compose up -d --build
```

### Docker Compose Persistence & Volume Migration

Compose stores Hub state in the `shield-prime-hub-data` named volume (running as non-root `UID:GID 10001:10001` with a read-only root filesystem). If upgrading an older Compose deployment that used a `./data/hub` bind mount, migrate that directory into the named volume before starting the updated stack:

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
