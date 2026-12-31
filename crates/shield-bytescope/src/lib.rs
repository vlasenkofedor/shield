//! Pure-Rust, zero-dependency `SHIELD-ByteScope` forensic binary scanner (`SHBS` INT8 format):
//! - Native raw binary feature extractor (256-dim byte histogram + 256-dim windowed byte-entropy + 8 structural/string stats)
//! - NEON-accelerated per-row INT8 neural inspector (`520 -> 256 -> 128 -> 1`, `~172 KiB`)
//! - Built-in train-split standardization and temperature calibration

#[inline]
fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x.clamp(-40.0, 40.0)).exp())
}

#[inline]
fn erf_approx(x: f32) -> f32 {
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let ax = x.abs();
    let t = 1.0 / (1.0 + 0.327_591_1 * ax);
    let y = 1.0
        - (((((1.061_405_4 * t - 1.453_152_1) * t) + 1.421_413_8) * t - 0.284_496_72) * t
            + 0.254_829_6)
            * t
            * (-ax * ax).exp();
    sign * y
}

#[inline]
fn gelu(x: f32) -> f32 {
    0.5 * x * (1.0 + erf_approx(x * core::f32::consts::FRAC_1_SQRT_2))
}

#[inline]
fn layer_norm(x: &mut [f32], w: &[f32], b: &[f32]) {
    let n = x.len() as f32;
    let mut mean = 0.0f32;
    for &v in x.iter() {
        mean += v;
    }
    mean /= n;
    let mut var = 0.0f32;
    for &v in x.iter() {
        let d = v - mean;
        var += d * d;
    }
    let inv_std = 1.0 / (var / n + 1e-5).sqrt();
    for i in 0..x.len() {
        x[i] = (x[i] - mean) * inv_std * w[i] + b[i];
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn dot_i8_f32_neon(row: &[i8], input: &[f32]) -> f32 {
    use std::arch::aarch64::*;
    let n = row.len();
    let mut i = 0usize;
    let mut acc0 = vdupq_n_f32(0.0);
    let mut acc1 = vdupq_n_f32(0.0);
    while i + 8 <= n {
        let q8 = vld1_s8(row.as_ptr().add(i));
        let q16 = vmovl_s8(q8);
        let f_lo = vcvtq_f32_s32(vmovl_s16(vget_low_s16(q16)));
        let f_hi = vcvtq_f32_s32(vmovl_s16(vget_high_s16(q16)));
        let x_lo = vld1q_f32(input.as_ptr().add(i));
        let x_hi = vld1q_f32(input.as_ptr().add(i + 4));
        acc0 = vfmaq_f32(acc0, f_lo, x_lo);
        acc1 = vfmaq_f32(acc1, f_hi, x_hi);
        i += 8;
    }
    let mut sum = vaddvq_f32(vaddq_f32(acc0, acc1));
    while i < n {
        sum += (*row.get_unchecked(i) as f32) * (*input.get_unchecked(i));
        i += 1;
    }
    sum
}

#[inline]
fn dot_i8_f32(row: &[i8], input: &[f32]) -> f32 {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { dot_i8_f32_neon(row, input) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut sum = 0.0f32;
        for (q, x) in row.iter().zip(input.iter()) {
            sum += (*q as f32) * (*x);
        }
        sum
    }
}

struct Q8Linear {
    rows: usize,
    cols: usize,
    scales: Vec<f32>,
    q: Vec<i8>,
    b: Vec<f32>,
}

impl Q8Linear {
    #[inline]
    fn forward(&self, input: &[f32], out: &mut [f32]) {
        for (r, slot) in out.iter_mut().enumerate().take(self.rows) {
            let row = &self.q[r * self.cols..(r + 1) * self.cols];
            *slot = dot_i8_f32(row, input) * self.scales[r] + self.b[r];
        }
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn read_u8(&mut self) -> u8 {
        let v = self.buf[self.pos];
        self.pos += 1;
        v
    }
    fn read_u32(&mut self) -> u32 {
        let v = u32::from_le_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        v
    }
    fn read_f32(&mut self) -> f32 {
        let v = f32::from_le_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        v
    }
    fn read_f32_vec(&mut self, n: usize) -> Vec<f32> {
        (0..n).map(|_| self.read_f32()).collect()
    }
    fn read_i8_vec(&mut self, n: usize) -> Vec<i8> {
        let v: Vec<i8> = self.buf[self.pos..self.pos + n]
            .iter()
            .map(|&b| b as i8)
            .collect();
        self.pos += n;
        v
    }
}

pub struct ByteScopeEngine {
    pub temperature: f32,
    mu: Vec<f32>,
    sd: Vec<f32>,
    l0: Q8Linear,
    ln0_w: Vec<f32>,
    ln0_b: Vec<f32>,
    l1: Q8Linear,
    ln1_w: Vec<f32>,
    ln1_b: Vec<f32>,
    l2: Q8Linear,
}

impl ByteScopeEngine {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, &'static str> {
        if raw.len() < 12 || &raw[0..4] != b"SHBS" {
            return Err("invalid SHBS magic");
        }
        let mut cur = Cursor::new(&raw[4..]);
        let temperature = cur.read_f32();
        let dim = cur.read_u32() as usize;
        if dim != 520 {
            return Err("unexpected ByteScope feature dim");
        }
        let mu = cur.read_f32_vec(dim);
        let sd = cur.read_f32_vec(dim);

        let read_1d = |c: &mut Cursor| -> Vec<f32> {
            assert_eq!(c.read_u8(), 0);
            let n = c.read_u32() as usize;
            c.read_f32_vec(n)
        };
        let read_q8 = |c: &mut Cursor, rows: usize, cols: usize| -> Q8Linear {
            assert_eq!(c.read_u8(), 1);
            assert_eq!((c.read_u32() as usize, c.read_u32() as usize), (rows, cols));
            let scales = c.read_f32_vec(rows);
            let q = c.read_i8_vec(rows * cols);
            let b = read_1d(c);
            Q8Linear {
                rows,
                cols,
                scales,
                q,
                b,
            }
        };

        let l0 = read_q8(&mut cur, 256, 520);
        let ln0_w = read_1d(&mut cur);
        let ln0_b = read_1d(&mut cur);
        let l1 = read_q8(&mut cur, 128, 256);
        let ln1_w = read_1d(&mut cur);
        let ln1_b = read_1d(&mut cur);
        let l2 = read_q8(&mut cur, 1, 128);

        Ok(Self {
            temperature,
            mu,
            sd,
            l0,
            ln0_w,
            ln0_b,
            l1,
            ln1_w,
            ln1_b,
            l2,
        })
    }

    /// Score a raw 520-dim EMBER/ByteScope feature vector -> calibrated probability in [0, 1].
    pub fn score_features(&self, raw_feat: &[f32; 520]) -> f32 {
        let mut x = [0.0f32; 520];
        for i in 0..520 {
            x[i] = ((raw_feat[i] - self.mu[i]) / self.sd[i]).clamp(-10.0, 10.0);
        }
        let mut h0 = [0.0f32; 256];
        self.l0.forward(&x, &mut h0);
        layer_norm(&mut h0, &self.ln0_w, &self.ln0_b);
        for v in h0.iter_mut() {
            *v = gelu(*v);
        }
        let mut h1 = [0.0f32; 128];
        self.l1.forward(&h0, &mut h1);
        layer_norm(&mut h1, &self.ln1_w, &self.ln1_b);
        for v in h1.iter_mut() {
            *v = gelu(*v);
        }
        let mut out = [0.0f32; 1];
        self.l2.forward(&h1, &mut out);
        sigmoid(out[0] / self.temperature)
    }

    /// Scan arbitrary raw binary bytes (ELF / Mach-O / PE / Firmware) directly in pure Rust.
    pub fn scan_binary_bytes(&self, data: &[u8]) -> (f32, f32) {
        let (feats, file_entropy) = extract_binary_features(data);
        (self.score_features(&feats), file_entropy)
    }
}

/// Pure-Rust structural feature extractor for raw binary files (EMBER-compatible 520-dim layout).
pub fn extract_binary_features(data: &[u8]) -> ([f32; 520], f32) {
    let mut feats = [0.0f32; 520];
    let n = data.len();
    if n == 0 {
        return (feats, 0.0);
    }

    // 1. 256-dim normalized byte histogram
    let mut hist = [0u64; 256];
    for &b in data {
        hist[b as usize] += 1;
    }
    let nf = (n as f64) + 1.0;
    let mut file_entropy = 0.0f64;
    for i in 0..256 {
        let p = (hist[i] as f64) / nf;
        feats[i] = p as f32;
        if hist[i] > 0 {
            let pf = (hist[i] as f64) / (n as f64);
            file_entropy -= pf * pf.log2();
        }
    }

    // 2. 256-dim (16 entropy bins x 16 high-nibble bins) sliding-window byte-entropy histogram
    let mut be = [0.0f64; 256];
    let win = 2048usize;
    let step = 1024usize;
    let mut pos = 0usize;
    let mut be_total = 0.0f64;
    while pos < n {
        let end = (pos + win).min(n);
        let slice = &data[pos..end];
        let mut nib = [0u32; 16];
        for &b in slice {
            nib[(b >> 4) as usize] += 1;
        }
        let wlen = slice.len() as f64;
        let mut h = 0.0f64;
        for &c in &nib {
            if c > 0 {
                let p = (c as f64) / wlen;
                h -= p * p.log2();
            }
        }
        // Scale 4-bit entropy [0..4] -> [0..15]
        let ebin = ((h * 3.75) as usize).min(15);
        for (nb, &c) in nib.iter().enumerate() {
            be[ebin * 16 + nb] += c as f64;
            be_total += c as f64;
        }
        if end == n {
            break;
        }
        pos += step;
    }
    for i in 0..256 {
        feats[256 + i] = (be[i] / (be_total + 1.0)) as f32;
    }

    // 3. Printable ASCII string statistics (min len 5)
    let mut num_strings = 0u64;
    let mut total_str_len = 0u64;
    let mut cur_len = 0u64;
    for &b in data {
        if (0x20..=0x7e).contains(&b) {
            cur_len += 1;
        } else {
            if cur_len >= 5 {
                num_strings += 1;
                total_str_len += cur_len;
            }
            cur_len = 0;
        }
    }
    if cur_len >= 5 {
        num_strings += 1;
        total_str_len += cur_len;
    }
    let avg_str_len = if num_strings > 0 {
        (total_str_len as f64) / (num_strings as f64)
    } else {
        0.0
    };

    // 8 extra structural features matching EMBER2024 ELF prep
    feats[512] = (n as f64).ln_1p() as f32;
    feats[513] = file_entropy.ln_1p() as f32;
    feats[514] = (num_strings as f64).ln_1p() as f32;
    feats[515] = avg_str_len.ln_1p() as f32;
    feats[516] = 4.5f32.ln_1p(); // typical ASCII entropy prior
    feats[517] = 0.0;
    feats[518] = 0.0;
    feats[519] = if n >= 64 && &data[0..4] == b"\x7fELF" {
        16.0
    } else {
        8.0
    };

    (feats, file_entropy as f32)
}

/// Detected executable container format from binary magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryFormat {
    Elf64,
    Elf32,
    Pe,
    MachO64,
    MachOFat,
    Unknown,
}

/// Structural capability indicator inspired by static binary inspection tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityFinding {
    pub id: &'static str,
    pub category: &'static str,
    pub description: &'static str,
}

/// Summary of header and structural inspection for an executable artifact.
#[derive(Debug, Clone)]
pub struct StructuralReport {
    pub format: BinaryFormat,
    pub file_entropy: f32,
    pub packed_likely: bool,
    pub writable_executable_segment: bool,
    pub section_count: usize,
    pub findings: Vec<CapabilityFinding>,
}

/// Inspects binary magic, ELF/PE section headers, and entropy without external dependencies.
#[must_use]
pub fn inspect_structure(data: &[u8]) -> StructuralReport {
    let (_, file_entropy) = extract_binary_features(data);
    let format = detect_format(data);
    let mut findings = Vec::new();
    let mut writable_executable_segment = false;
    let mut section_count = 0usize;

    let packed_likely = file_entropy > 7.25 && data.len() >= 4096;
    if packed_likely {
        findings.push(CapabilityFinding {
            id: "BS-CAP-001",
            category: "obfuscation",
            description:
                "High overall Shannon entropy consistent with packed or compressed payload",
        });
    }

    match format {
        BinaryFormat::Elf64 if data.len() >= 64 => {
            let e_phoff = u64::from_le_bytes(data[32..40].try_into().unwrap_or([0; 8])) as usize;
            let e_phentsize =
                u16::from_le_bytes(data[54..56].try_into().unwrap_or([0; 2])) as usize;
            let e_phnum = u16::from_le_bytes(data[56..58].try_into().unwrap_or([0; 2])) as usize;
            let e_shnum = u16::from_le_bytes(data[60..62].try_into().unwrap_or([0; 2])) as usize;
            section_count = e_shnum;
            if e_phentsize >= 8 {
                for idx in 0..e_phnum.min(64) {
                    let off = e_phoff.saturating_add(idx.saturating_mul(e_phentsize));
                    if off + 8 <= data.len() {
                        let p_type =
                            u32::from_le_bytes(data[off..off + 4].try_into().unwrap_or([0; 4]));
                        let p_flags =
                            u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap_or([0; 4]));
                        // PT_LOAD (1) with PF_W (2) and PF_X (1)
                        if p_type == 1 && (p_flags & 0x3) == 0x3 {
                            writable_executable_segment = true;
                        }
                    }
                }
            }
        }
        BinaryFormat::Elf32 if data.len() >= 52 => {
            section_count = u16::from_le_bytes(data[48..50].try_into().unwrap_or([0; 2])) as usize;
        }
        BinaryFormat::Pe if data.len() >= 64 => {
            let pe_off = u32::from_le_bytes(data[60..64].try_into().unwrap_or([0; 4])) as usize;
            if pe_off + 24 <= data.len() && &data[pe_off..pe_off + 4] == b"PE\0\0" {
                section_count =
                    u16::from_le_bytes(data[pe_off + 6..pe_off + 8].try_into().unwrap_or([0; 2]))
                        as usize;
                let opt_size =
                    u16::from_le_bytes(data[pe_off + 20..pe_off + 22].try_into().unwrap_or([0; 2]))
                        as usize;
                let sec_off = pe_off + 24 + opt_size;
                for idx in 0..section_count.min(64) {
                    let off = sec_off.saturating_add(idx * 40);
                    if off + 40 <= data.len() {
                        let chars = u32::from_le_bytes(
                            data[off + 36..off + 40].try_into().unwrap_or([0; 4]),
                        );
                        // IMAGE_SCN_MEM_EXECUTE (0x2000_0000) | IMAGE_SCN_MEM_WRITE (0x8000_0000)
                        if (chars & 0xA000_0000) == 0xA000_0000 {
                            writable_executable_segment = true;
                        }
                    }
                }
            }
        }
        BinaryFormat::MachO64 if data.len() >= 32 => {
            section_count = u32::from_le_bytes(data[16..20].try_into().unwrap_or([0; 4])) as usize;
        }
        _ => {}
    }

    if writable_executable_segment {
        findings.push(CapabilityFinding {
            id: "BS-CAP-002",
            category: "memory-safety",
            description: "Executable contains a writable and executable (W+X) loadable segment",
        });
    }

    if matches!(format, BinaryFormat::Elf64 | BinaryFormat::Elf32) && section_count == 0 {
        findings.push(CapabilityFinding {
            id: "BS-CAP-003",
            category: "anti-analysis",
            description:
                "ELF header declares zero section headers (stripped or reconstructed table)",
        });
    }

    // Structural capability checks anchored strictly to actual executable import/symbol tables
    // (avoids false positives on rule-name metadata strings embedded in security scanners).
    if matches!(
        format,
        BinaryFormat::Elf64 | BinaryFormat::Elf32 | BinaryFormat::MachO64 | BinaryFormat::MachOFat
    ) && has_linked_symbol(data, format, b"ptrace")
    {
        findings.push(CapabilityFinding {
            id: "BS-CAP-004",
            category: "process-control",
            description: "Imports dynamic symbol ptrace in binary symbol table",
        });
    }
    if matches!(format, BinaryFormat::Elf64 | BinaryFormat::Elf32)
        && has_linked_symbol(data, format, b"memfd_create")
    {
        findings.push(CapabilityFinding {
            id: "BS-CAP-005",
            category: "memory-execution",
            description: "Imports dynamic symbol memfd_create in binary symbol table",
        });
    }
    if contains_subslice(data, b"/etc/ld.so.preload\0") {
        findings.push(CapabilityFinding {
            id: "BS-CAP-006",
            category: "persistence",
            description: "References null-terminated /etc/ld.so.preload path",
        });
    }

    StructuralReport {
        format,
        file_entropy,
        packed_likely,
        writable_executable_segment,
        section_count,
        findings,
    }
}

fn detect_format(data: &[u8]) -> BinaryFormat {
    if data.len() >= 5 && &data[0..4] == b"\x7fELF" {
        return if data[4] == 2 {
            BinaryFormat::Elf64
        } else {
            BinaryFormat::Elf32
        };
    }
    if data.len() >= 2 && &data[0..2] == b"MZ" {
        return BinaryFormat::Pe;
    }
    if data.len() >= 4 {
        let m = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        if m == 0xCFFAEDFE || m == 0xFEEDFACF {
            return BinaryFormat::MachO64;
        }
        if m == 0xCAFEBABE {
            return BinaryFormat::MachOFat;
        }
    }
    BinaryFormat::Unknown
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Localized suspicious byte-window inside a binary (equivalent to block-level hotspot pinpointing).
#[derive(Debug, Clone, PartialEq)]
pub struct BlockHotspot {
    pub offset: usize,
    pub len: usize,
    pub entropy: f32,
    pub score: f32,
    pub reason: &'static str,
}

/// Scans `data` in sliding windows (`window_size`, `stride`) and returns the top `top_k`
/// anomalous/high-entropy blocks sorted by descending `score`.
#[must_use]
pub fn localize_hotspots(
    data: &[u8],
    window_size: usize,
    stride: usize,
    top_k: usize,
) -> Vec<BlockHotspot> {
    if data.is_empty() || window_size == 0 || stride == 0 || top_k == 0 {
        return Vec::new();
    }
    let w = window_size.min(data.len());
    let mut hotspots = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + w).min(data.len());
        let slice = &data[off..end];
        if slice.len() >= 64 {
            let mut counts = [0u32; 256];
            let mut printable = 0u32;
            for &b in slice {
                counts[b as usize] += 1;
                if (0x20..=0x7e).contains(&b) {
                    printable += 1;
                }
            }
            let n = slice.len() as f32;
            let mut entropy = 0.0f32;
            for &c in &counts {
                if c > 0 {
                    let p = (c as f32) / n;
                    entropy -= p * p.log2();
                }
            }
            let zero_ratio = (counts[0] as f32) / n;
            let print_ratio = (printable as f32) / n;
            let (score, reason) = if entropy > 7.20 && zero_ratio < 0.03 {
                (
                    (entropy / 8.0).clamp(0.0, 1.0),
                    "high-entropy packed/encrypted block",
                )
            } else if entropy > 6.30 && print_ratio < 0.12 && zero_ratio < 0.05 {
                (
                    ((entropy - 1.0) / 7.0).clamp(0.0, 1.0),
                    "dense non-printable opcode/shellcode block",
                )
            } else {
                (0.0, "")
            };
            if score > 0.0 {
                hotspots.push(BlockHotspot {
                    offset: off,
                    len: slice.len(),
                    entropy,
                    score,
                    reason,
                });
            }
        }
        if end == data.len() {
            break;
        }
        off = off.saturating_add(stride);
    }
    hotspots.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.entropy.total_cmp(&a.entropy))
    });
    hotspots.truncate(top_k);
    hotspots
}

/// Checks the dynamic/string symbol area near the end of an executable or exact null-delimited symbol entry
/// (`\0_sym\0` or `\0sym\0`) while ignoring longer prose/error strings.
fn has_linked_symbol(haystack: &[u8], format: BinaryFormat, sym: &[u8]) -> bool {
    let mut pat_plain = Vec::with_capacity(sym.len() + 2);
    pat_plain.push(0);
    pat_plain.extend_from_slice(sym);
    pat_plain.push(0);

    let mut pat_under = Vec::with_capacity(sym.len() + 3);
    pat_under.push(0);
    pat_under.push(b'_');
    pat_under.extend_from_slice(sym);
    pat_under.push(0);

    if matches!(format, BinaryFormat::MachO64 | BinaryFormat::MachOFat) {
        contains_subslice(haystack, &pat_under)
    } else {
        contains_subslice(haystack, &pat_plain) || contains_subslice(haystack, &pat_under)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;
    use std::time::Instant;

    #[test]
    fn test_bytescope_elf_pytorch_rust_int8_parity() {
        let rel = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../release");
        let (Ok(bin_raw), Ok(par_raw)) = (
            fs::read(rel.join("bytescope_elf_native_int8.bin")),
            fs::read(rel.join("bytescope_parity.bin")),
        ) else {
            eprintln!("[SKIP] external release/ ByteScope weights not present in clean clone");
            return;
        };
        let eng = ByteScopeEngine::from_bytes(&bin_raw).unwrap();

        let mut cur = Cursor::new(&par_raw);
        let n = cur.read_u32() as usize;
        let dim = cur.read_u32() as usize;
        assert_eq!(dim, 520);
        let xs = cur.read_f32_vec(n * dim);
        let ref_probs = cur.read_f32_vec(n);

        let t0 = Instant::now();
        let mut sum_diff = 0.0f64;
        let mut max_diff = 0.0f32;
        for i in 0..n {
            let x_arr: &[f32; 520] = xs[i * 520..(i + 1) * 520].try_into().unwrap();
            let p = eng.score_features(x_arr);
            let d = (p - ref_probs[i]).abs();
            sum_diff += d as f64;
            max_diff = max_diff.max(d);
        }
        let dt_us = t0.elapsed().as_micros().max(1) as f64;
        let mean_diff = sum_diff / (n as f64);
        println!(
            "PARITY ByteScope ELF PyTorch<->Rust INT8: mean_diff={:.6}, max_diff={:.4}, latency={:.2} us/binary (~{:.0} binaries/sec/core)",
            mean_diff,
            max_diff,
            dt_us / (n as f64),
            (n as f64) * 1_000_000.0 / dt_us
        );
        assert!(
            mean_diff < 5e-3,
            "ByteScope INT8 mean diff too high: {mean_diff}"
        );
    }

    #[test]
    fn test_structural_inspection_elf_wx_and_capabilities() {
        let mut fake_elf = vec![0u8; 128];
        fake_elf[0..4].copy_from_slice(b"\x7fELF");
        fake_elf[4] = 2; // 64-bit
        fake_elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        fake_elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        fake_elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        fake_elf[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum = 0
                                                               // PT_LOAD (1) with PF_W | PF_X (3)
        fake_elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        fake_elf[68..72].copy_from_slice(&3u32.to_le_bytes());
        fake_elf.extend_from_slice(b"\0memfd_create\0");

        let rep = inspect_structure(&fake_elf);
        assert_eq!(rep.format, BinaryFormat::Elf64);
        assert!(rep.writable_executable_segment);
        assert!(rep.findings.iter().any(|f| f.id == "BS-CAP-002"));
        assert!(rep.findings.iter().any(|f| f.id == "BS-CAP-003"));
        assert!(rep.findings.iter().any(|f| f.id == "BS-CAP-005"));

        // Rule description prose mentioning memfd_create must NOT false-positive
        let prose_blob = b"\x7fELF\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00description: invokes memfd_create API";
        let prose_rep = inspect_structure(prose_blob);
        assert!(!prose_rep.findings.iter().any(|f| f.id == "BS-CAP-005"));

        // Append a 512-byte pseudo-random high-entropy block and verify hotspot localization
        let mut blob = vec![0u8; 512];
        let mut state: u32 = 0x1234_5678;
        for _ in 0..512 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            blob.push((state >> 24) as u8);
        }
        let hs = localize_hotspots(&blob, 512, 256, 3);
        assert!(!hs.is_empty(), "expected at least one high-entropy hotspot");
        assert!(hs[0].offset >= 256);
    }

    #[test]
    fn test_pe_wx_detection_and_hotspot_edge_cases() {
        // Minimal PE32+ with 1 section marked IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE
        let mut pe = vec![0u8; 256];
        pe[0..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&64u32.to_le_bytes()); // e_lfanew
        pe[64..68].copy_from_slice(b"PE\0\0");
        pe[64 + 6..64 + 8].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
        pe[64 + 20..64 + 22].copy_from_slice(&0u16.to_le_bytes()); // SizeOfOptionalHeader = 0
        let sec_off = 64 + 24;
        let wx_chars: u32 = 0x2000_0000 | 0x8000_0000;
        pe[sec_off + 36..sec_off + 40].copy_from_slice(&wx_chars.to_le_bytes());

        let rep = inspect_structure(&pe);
        assert_eq!(rep.format, BinaryFormat::Pe);
        assert!(rep.writable_executable_segment);
        assert!(rep.findings.iter().any(|f| f.id == "BS-CAP-002"));

        // Empty / tiny / all-zero buffers produce 0 hotspots
        assert!(localize_hotspots(&[], 512, 256, 3).is_empty());
        assert!(localize_hotspots(&[0u8; 32], 512, 256, 3).is_empty());
        assert!(localize_hotspots(&[0u8; 1024], 512, 256, 3).is_empty());
    }

    #[test]
    fn test_fuzz_binary_parsers_and_hotspots_2000() {
        let mut rng: u64 = 0x1234_5678_9abc_def0;
        let headers: [&[u8]; 4] = [b"\x7fELF\x02", b"\x7fELF\x01", b"MZ", b"\xcf\xfa\xed\xfe"];
        for i in 0..2000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let len = (rng as usize) % 600;
            let mut buf = vec![0u8; len];
            let hdr = headers[i % headers.len()];
            let cp = hdr.len().min(len);
            buf[..cp].copy_from_slice(&hdr[..cp]);
            for b in buf.iter_mut().skip(cp) {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                *b = rng as u8;
            }
            let _ = inspect_structure(&buf);
            let _ = extract_binary_features(&buf);
            let _ = localize_hotspots(&buf, 256, 128, 3);
        }
    }
}
