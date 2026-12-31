//! Pure-Rust, zero-dependency SHIELD-Prime `Goose-µCell` (RWKV-7) inference engine.
//! Supports both `SHW1` (FP32 reference) and `SHQ8` (per-row INT8 weights + FP32 accumulators).

#[inline]
fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x.clamp(-40.0, 40.0)).exp())
}

/// High-precision erf(x) (Abramowitz & Stegun 7.1.26, max error < 1.5e-7) for exact PyTorch GELU.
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
fn rms_norm(x: &mut [f32], w: &[f32]) {
    let mut sum_sq = 0.0f32;
    for &v in x.iter() {
        sum_sq += v * v;
    }
    let inv_rms = 1.0 / (sum_sq / (x.len() as f32) + 1e-6).sqrt();
    for (v, &wi) in x.iter_mut().zip(w.iter()) {
        *v = *v * inv_rms * wi;
    }
}

/// Linear layer supporting either FP32 or per-row INT8 weights with FP32 accumulators.
pub enum LinearLayer {
    Fp32 {
        rows: usize,
        cols: usize,
        w: Vec<f32>,
        b: Vec<f32>,
    },
    Int8 {
        rows: usize,
        cols: usize,
        scales: Vec<f32>,
        q: Vec<i8>,
        b: Vec<f32>,
    },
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
        let lo32 = vmovl_s16(vget_low_s16(q16));
        let hi32 = vmovl_s16(vget_high_s16(q16));
        let f_lo = vcvtq_f32_s32(lo32);
        let f_hi = vcvtq_f32_s32(hi32);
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
        let n = row.len();
        let mut i = 0usize;
        let (mut a0, mut a1, mut a2, mut a3) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
        while i + 4 <= n {
            a0 += (row[i] as f32) * input[i];
            a1 += (row[i + 1] as f32) * input[i + 1];
            a2 += (row[i + 2] as f32) * input[i + 2];
            a3 += (row[i + 3] as f32) * input[i + 3];
            i += 4;
        }
        let mut sum = (a0 + a1) + (a2 + a3);
        while i < n {
            sum += (row[i] as f32) * input[i];
            i += 1;
        }
        sum
    }
}

impl LinearLayer {
    #[inline]
    pub fn forward(&self, input: &[f32], out: &mut [f32]) {
        match self {
            LinearLayer::Fp32 { rows, cols, w, b } => {
                debug_assert_eq!(input.len(), *cols);
                debug_assert_eq!(out.len(), *rows);
                for r in 0..*rows {
                    let row = &w[r * cols..(r + 1) * cols];
                    let mut acc = b[r];
                    for c in 0..*cols {
                        acc += row[c] * input[c];
                    }
                    out[r] = acc;
                }
            }
            LinearLayer::Int8 {
                rows,
                cols,
                scales,
                q,
                b,
            } => {
                debug_assert_eq!(input.len(), *cols);
                debug_assert_eq!(out.len(), *rows);
                for r in 0..*rows {
                    let row = &q[r * cols..(r + 1) * cols];
                    let acc = dot_i8_f32(row, input);
                    out[r] = acc * scales[r] + b[r];
                }
            }
        }
    }
}

pub struct GooseMuStateEngine {
    pub temperature: f32,
    enc0: LinearLayer,
    enc1_norm: Vec<f32>,
    enc3: LinearLayer,
    pred_next_x: LinearLayer,
    cell_in: LinearLayer,
    cell_norm: Vec<f32>,
    cell_w: LinearLayer,
    cell_kappa: LinearLayer,
    cell_eta: LinearLayer,
    cell_k: LinearLayer,
    cell_v: LinearLayer,
    cell_out_norm: Vec<f32>,
    slow_proj: LinearLayer,
    risk0: LinearLayer,
    risk1_norm: Vec<f32>,
    risk3: LinearLayer,
}

#[derive(Debug, Clone, Copy)]
pub struct StepOutput {
    pub risk_prob: f32,
    pub e_state: f32,
    pub slow_admitted: bool,
}

#[derive(Debug, Clone)]
pub struct EntityRuntimeState {
    pub h_fast: [f32; 128],
    pub h_slow: [f32; 64],
}

impl Default for EntityRuntimeState {
    fn default() -> Self {
        Self {
            h_fast: [0.0; 128],
            h_slow: [0.0; 64],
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
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(self.read_f32());
        }
        v
    }
    fn read_i8_vec(&mut self, n: usize) -> Vec<i8> {
        let mut v = Vec::with_capacity(n);
        for &b in &self.buf[self.pos..self.pos + n] {
            v.push(b as i8);
        }
        self.pos += n;
        v
    }
}

impl GooseMuStateEngine {
    /// Load either `SHW1` (FP32) or `SHQ8` (per-row INT8) weight pack.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, &'static str> {
        if raw.len() < 12 {
            return Err("truncated weight pack");
        }
        let magic = &raw[0..4];
        let is_int8 = match magic {
            b"SHW1" => false,
            b"SHQ8" => true,
            _ => return Err("unknown weight magic"),
        };
        let mut cur = Cursor::new(&raw[4..]);
        let temperature = cur.read_f32();
        let n_tensors = cur.read_u32();
        if n_tensors != 28 {
            return Err("unexpected tensor count");
        }

        // Helper closures reading tensors in exact TENSOR_ORDER
        let read_1d = |c: &mut Cursor| -> Vec<f32> {
            if is_int8 {
                let tag = c.read_u8();
                assert_eq!(tag, 0);
            }
            let len = c.read_u32() as usize;
            c.read_f32_vec(len)
        };

        let read_linear = |c: &mut Cursor, rows: usize, cols: usize| -> LinearLayer {
            if is_int8 {
                let tag = c.read_u8();
                assert_eq!(tag, 1);
                let r = c.read_u32() as usize;
                let k = c.read_u32() as usize;
                assert_eq!((r, k), (rows, cols));
                let scales = c.read_f32_vec(rows);
                let q = c.read_i8_vec(rows * cols);
                let b_tag = c.read_u8();
                assert_eq!(b_tag, 0);
                let b_len = c.read_u32() as usize;
                assert_eq!(b_len, rows);
                let b = c.read_f32_vec(rows);
                LinearLayer::Int8 {
                    rows,
                    cols,
                    scales,
                    q,
                    b,
                }
            } else {
                let w_len = c.read_u32() as usize;
                assert_eq!(w_len, rows * cols);
                let w = c.read_f32_vec(w_len);
                let b_len = c.read_u32() as usize;
                assert_eq!(b_len, rows);
                let b = c.read_f32_vec(rows);
                LinearLayer::Fp32 { rows, cols, w, b }
            }
        };

        let enc0 = read_linear(&mut cur, 128, 48);
        let enc1_norm = read_1d(&mut cur);
        let enc3 = read_linear(&mut cur, 128, 128);
        let pred_next_x = read_linear(&mut cur, 128, 192);
        let cell_in = read_linear(&mut cur, 128, 192);
        let cell_norm = read_1d(&mut cur);
        let cell_w = read_linear(&mut cur, 16, 128);
        let cell_kappa = read_linear(&mut cur, 16, 128);
        let cell_eta = read_linear(&mut cur, 16, 128);
        let cell_k = read_linear(&mut cur, 16, 128);
        let cell_v = read_linear(&mut cur, 32, 128);
        let cell_out_norm = read_1d(&mut cur);
        let slow_proj = read_linear(&mut cur, 64, 128);
        let risk0 = read_linear(&mut cur, 128, 321);
        let risk1_norm = read_1d(&mut cur);
        let risk3 = read_linear(&mut cur, 2, 128);

        Ok(Self {
            temperature,
            enc0,
            enc1_norm,
            enc3,
            pred_next_x,
            cell_in,
            cell_norm,
            cell_w,
            cell_kappa,
            cell_eta,
            cell_k,
            cell_v,
            cell_out_norm,
            slow_proj,
            risk0,
            risk1_norm,
            risk3,
        })
    }

    /// Execute one strict `Score-Before-Update` step for a single `USER v1` event (48 floats).
    pub fn step(&self, x_raw: &[f32; 48], st: &mut EntityRuntimeState) -> StepOutput {
        // 1. EventEncoder
        let mut h0 = [0.0f32; 128];
        self.enc0.forward(x_raw, &mut h0);
        rms_norm(&mut h0, &self.enc1_norm);
        for v in h0.iter_mut() {
            *v = gelu(*v);
        }
        let mut xt = [0.0f32; 128];
        self.enc3.forward(&h0, &mut xt);

        // 2. PredictNextX on S_{t-1} -> L1 surprise residual e_state
        let mut prev_cat = [0.0f32; 192];
        prev_cat[0..128].copy_from_slice(&st.h_fast);
        prev_cat[128..192].copy_from_slice(&st.h_slow);
        let mut exp_x = [0.0f32; 128];
        self.pred_next_x.forward(&prev_cat, &mut exp_x);
        let mut l1_sum = 0.0f32;
        for i in 0..128 {
            l1_sum += (xt[i] - exp_x[i]).abs();
        }
        let e_state = l1_sum / 128.0;

        // 3. Score-Before-Update RiskHead on [xt, h_fast, h_slow, e_state]
        let mut head_in = [0.0f32; 321];
        head_in[0..128].copy_from_slice(&xt);
        head_in[128..256].copy_from_slice(&st.h_fast);
        head_in[256..320].copy_from_slice(&st.h_slow);
        head_in[320] = e_state;

        let mut rh = [0.0f32; 128];
        self.risk0.forward(&head_in, &mut rh);
        rms_norm(&mut rh, &self.risk1_norm);
        for v in rh.iter_mut() {
            *v = gelu(*v);
        }
        let mut r_out = [0.0f32; 2];
        self.risk3.forward(&rh, &mut r_out);
        let r_logit = r_out[0];
        let raw_prob = sigmoid(r_logit);
        let cal_prob = sigmoid(r_logit / self.temperature);

        // 4. GooseMuCell (RWKV-7 4-head 8x4 matrix delta rule)
        let mut cell_cat = [0.0f32; 192];
        cell_cat[0..128].copy_from_slice(&xt);
        cell_cat[128..192].copy_from_slice(&st.h_slow);
        let mut u = [0.0f32; 128];
        self.cell_in.forward(&cell_cat, &mut u);
        rms_norm(&mut u, &self.cell_norm);

        let mut w_raw = [0.0f32; 16];
        let mut kap_raw = [0.0f32; 16];
        let mut eta_raw = [0.0f32; 16];
        let mut k_raw = [0.0f32; 16];
        let mut v_raw = [0.0f32; 32];
        self.cell_w.forward(&u, &mut w_raw);
        self.cell_kappa.forward(&u, &mut kap_raw);
        self.cell_eta.forward(&u, &mut eta_raw);
        self.cell_k.forward(&u, &mut k_raw);
        self.cell_v.forward(&u, &mut v_raw);

        let mut next_fast = [0.0f32; 128];
        for h in 0..4 {
            let hc = h * 4;
            let hr = h * 8;
            let base = h * 32;

            // Normalize kappa and k per head (dim=4, eps=1e-5)
            let mut kn2 = 0.0f32;
            let mut kapn2 = 0.0f32;
            for c in 0..4 {
                kn2 += k_raw[hc + c] * k_raw[hc + c];
                kapn2 += kap_raw[hc + c] * kap_raw[hc + c];
            }
            let k_inv = 1.0 / kn2.sqrt().max(1e-5);
            let kap_inv = 1.0 / kapn2.sqrt().max(1e-5);

            let mut w_h = [0.0f32; 4];
            let mut kap_h = [0.0f32; 4];
            let mut eta_kap = [0.0f32; 4];
            let mut k_h = [0.0f32; 4];
            for c in 0..4 {
                w_h[c] = 0.1 + 0.89 * sigmoid(w_raw[hc + c]);
                kap_h[c] = kap_raw[hc + c] * kap_inv;
                eta_kap[c] = sigmoid(eta_raw[hc + c]) * kap_h[c];
                k_h[c] = k_raw[hc + c] * k_inv;
            }

            for r in 0..8 {
                let row_off = base + r * 4;
                let v_hr = v_raw[hr + r].tanh();
                let mut proj = 0.0f32;
                for (c, &kc) in kap_h.iter().enumerate() {
                    proj += st.h_fast[row_off + c] * kc;
                }
                for c in 0..4 {
                    let s = st.h_fast[row_off + c];
                    next_fast[row_off + c] =
                        (s * w_h[c] - proj * eta_kap[c] + v_hr * k_h[c]).tanh();
                }
            }
        }
        rms_norm(&mut next_fast, &self.cell_out_norm);
        st.h_fast = next_fast;

        // 5. Dual-Clock Slow State Quarantine (admit only if raw_prob < 0.35)
        let slow_admitted = raw_prob < 0.35;
        if slow_admitted {
            let mut sp = [0.0f32; 64];
            self.slow_proj.forward(&st.h_fast, &mut sp);
            for (s_slot, &sp_v) in st.h_slow.iter_mut().zip(sp.iter()) {
                *s_slot = 0.92 * *s_slot + 0.08 * sp_v.tanh();
            }
        }

        StepOutput {
            risk_prob: cal_prob,
            e_state,
            slow_admitted,
        }
    }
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

/// Pure-Rust `BenignNoveltyAutoencoder` (`SHAE` format, ~27.7 KiB in L1 cache).
pub struct BenignNoveltyEngine {
    enc0: LinearLayer,
    enc1_w: Vec<f32>,
    enc1_b: Vec<f32>,
    enc3: LinearLayer,
    dec0: LinearLayer,
    dec1_w: Vec<f32>,
    dec1_b: Vec<f32>,
    dec3: LinearLayer,
}

impl BenignNoveltyEngine {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, &'static str> {
        if raw.len() < 8 || &raw[0..4] != b"SHAE" {
            return Err("invalid SHAE magic");
        }
        let mut cur = Cursor::new(&raw[4..]);
        let n_tensors = cur.read_u32();
        if n_tensors != 12 {
            return Err("unexpected SHAE tensor count");
        }
        let read_1d = |c: &mut Cursor| -> Vec<f32> {
            let len = c.read_u32() as usize;
            c.read_f32_vec(len)
        };
        let read_lin = |c: &mut Cursor, rows: usize, cols: usize| -> LinearLayer {
            let w_len = c.read_u32() as usize;
            assert_eq!(w_len, rows * cols);
            let w = c.read_f32_vec(w_len);
            let b_len = c.read_u32() as usize;
            assert_eq!(b_len, rows);
            let b = c.read_f32_vec(rows);
            LinearLayer::Fp32 { rows, cols, w, b }
        };
        let enc0 = read_lin(&mut cur, 64, 48);
        let enc1_w = read_1d(&mut cur);
        let enc1_b = read_1d(&mut cur);
        let enc3 = read_lin(&mut cur, 16, 64);
        let dec0 = read_lin(&mut cur, 64, 16);
        let dec1_w = read_1d(&mut cur);
        let dec1_b = read_1d(&mut cur);
        let dec3 = read_lin(&mut cur, 24, 64);
        Ok(Self {
            enc0,
            enc1_w,
            enc1_b,
            enc3,
            dec0,
            dec1_w,
            dec1_b,
            dec3,
        })
    }

    /// Masked reconstruction MSE strictly over OBSERVED features (mask < 0.05).
    #[inline]
    pub fn score(&self, x: &[f32; 48]) -> f32 {
        let mut h = [0.0f32; 64];
        self.enc0.forward(x, &mut h);
        layer_norm(&mut h, &self.enc1_w, &self.enc1_b);
        for v in h.iter_mut() {
            *v = gelu(*v);
        }
        let mut z = [0.0f32; 16];
        self.enc3.forward(&h, &mut z);

        let mut dh = [0.0f32; 64];
        self.dec0.forward(&z, &mut dh);
        layer_norm(&mut dh, &self.dec1_w, &self.dec1_b);
        for v in dh.iter_mut() {
            *v = gelu(*v);
        }
        let mut recon = [0.0f32; 24];
        self.dec3.forward(&dh, &mut recon);

        let mut sq_sum = 0.0f32;
        let mut obs_cnt = 0.0f32;
        for i in 0..24 {
            if x[24 + i] < 0.05 {
                let d = recon[i] - x[i];
                sq_sum += d * d;
                obs_cnt += 1.0;
            }
        }
        sq_sum / (obs_cnt + 1.0)
    }
}

#[inline]
fn silu(x: f32) -> f32 {
    x * sigmoid(x)
}

struct GooseCoreBlockRust {
    in_proj: LinearLayer,
    norm1: Vec<f32>,
    w_p: LinearLayer,
    kap_p: LinearLayer,
    eta_p: LinearLayer,
    k_p: LinearLayer,
    v_p: LinearLayer,
    out_norm: Vec<f32>,
    ffn_norm: Vec<f32>,
    ffn_w12: LinearLayer,
    ffn_w3: LinearLayer,
}

impl GooseCoreBlockRust {
    fn step(&self, xt: &[f32; 256], h_prev: &[f32; 256], h_slow: &[f32; 64]) -> [f32; 256] {
        let mut cat = [0.0f32; 320];
        cat[0..256].copy_from_slice(xt);
        cat[256..320].copy_from_slice(h_slow);
        let mut u = [0.0f32; 256];
        self.in_proj.forward(&cat, &mut u);
        rms_norm(&mut u, &self.norm1);

        let mut w_raw = [0.0f32; 32];
        let mut kap_raw = [0.0f32; 32];
        let mut eta_raw = [0.0f32; 32];
        let mut k_raw = [0.0f32; 32];
        let mut v_raw = [0.0f32; 64];
        self.w_p.forward(&u, &mut w_raw);
        self.kap_p.forward(&u, &mut kap_raw);
        self.eta_p.forward(&u, &mut eta_raw);
        self.k_p.forward(&u, &mut k_raw);
        self.v_p.forward(&u, &mut v_raw);

        let mut s_next = [0.0f32; 256];
        for h in 0..8 {
            let hc = h * 4;
            let hr = h * 8;
            let base = h * 32;
            let (mut kn2, mut kapn2) = (0.0f32, 0.0f32);
            for c in 0..4 {
                kn2 += k_raw[hc + c] * k_raw[hc + c];
                kapn2 += kap_raw[hc + c] * kap_raw[hc + c];
            }
            let k_inv = 1.0 / kn2.sqrt().max(1e-5);
            let kap_inv = 1.0 / kapn2.sqrt().max(1e-5);
            let (mut w_h, mut kap_h, mut eta_kap, mut k_h) =
                ([0.0f32; 4], [0.0f32; 4], [0.0f32; 4], [0.0f32; 4]);
            for c in 0..4 {
                w_h[c] = 0.1 + 0.89 * sigmoid(w_raw[hc + c]);
                kap_h[c] = kap_raw[hc + c] * kap_inv;
                eta_kap[c] = sigmoid(eta_raw[hc + c]) * kap_h[c];
                k_h[c] = k_raw[hc + c] * k_inv;
            }
            for r in 0..8 {
                let row_off = base + r * 4;
                let v_hr = v_raw[hr + r].tanh();
                let mut proj = 0.0f32;
                for c in 0..4 {
                    proj += h_prev[row_off + c] * kap_h[c];
                }
                for c in 0..4 {
                    let s = h_prev[row_off + c];
                    s_next[row_off + c] = (s * w_h[c] - proj * eta_kap[c] + v_hr * k_h[c]).tanh();
                }
            }
        }
        rms_norm(&mut s_next, &self.out_norm);

        // SwiGLU residual FFN
        let mut fn_in = s_next;
        rms_norm(&mut fn_in, &self.ffn_norm);
        let mut w12_out = [0.0f32; 1024];
        self.ffn_w12.forward(&fn_in, &mut w12_out);
        let mut gated = [0.0f32; 512];
        for i in 0..512 {
            gated[i] = silu(w12_out[i]) * w12_out[512 + i];
        }
        let mut ffn_out = [0.0f32; 256];
        self.ffn_w3.forward(&gated, &mut ffn_out);
        for i in 0..256 {
            s_next[i] += ffn_out[i];
        }
        s_next
    }
}

#[derive(Debug, Clone)]
pub struct CoreRuntimeState {
    pub h1: [f32; 256],
    pub h2: [f32; 256],
    pub h_slow: [f32; 64],
}

impl Default for CoreRuntimeState {
    fn default() -> Self {
        Self {
            h1: [0.0; 256],
            h2: [0.0; 256],
            h_slow: [0.0; 64],
        }
    }
}

/// Pure-Rust NEON INT8 `SHIELD-Prime Goose Core v5` (`1.38M` params, 2L SwiGLU, `~1.34 MiB`).
pub struct GooseCoreEngine {
    pub temperature: f32,
    enc0: LinearLayer,
    enc1_norm: Vec<f32>,
    enc3: LinearLayer,
    pred_next_x: LinearLayer,
    block1: GooseCoreBlockRust,
    block2: GooseCoreBlockRust,
    slow_proj: LinearLayer,
    risk0: LinearLayer,
    risk1_norm: Vec<f32>,
    risk3: LinearLayer,
}

impl GooseCoreEngine {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, &'static str> {
        if raw.len() < 12 || &raw[0..4] != b"SHC5" {
            return Err("invalid SHC5 magic");
        }
        let mut cur = Cursor::new(&raw[4..]);
        let temperature = cur.read_f32();
        let n_tensors = cur.read_u32();
        if n_tensors != 52 {
            return Err("unexpected SHC5 tensor count");
        }
        let read_1d = |c: &mut Cursor| -> Vec<f32> {
            assert_eq!(c.read_u8(), 0);
            let n = c.read_u32() as usize;
            c.read_f32_vec(n)
        };
        let read_q8 = |c: &mut Cursor, rows: usize, cols: usize| -> LinearLayer {
            assert_eq!(c.read_u8(), 1);
            assert_eq!((c.read_u32() as usize, c.read_u32() as usize), (rows, cols));
            let scales = c.read_f32_vec(rows);
            let q = c.read_i8_vec(rows * cols);
            let b = read_1d(c);
            LinearLayer::Int8 {
                rows,
                cols,
                scales,
                q,
                b,
            }
        };
        let read_blk = |c: &mut Cursor| -> GooseCoreBlockRust {
            GooseCoreBlockRust {
                in_proj: read_q8(c, 256, 320),
                norm1: read_1d(c),
                w_p: read_q8(c, 32, 256),
                kap_p: read_q8(c, 32, 256),
                eta_p: read_q8(c, 32, 256),
                k_p: read_q8(c, 32, 256),
                v_p: read_q8(c, 64, 256),
                out_norm: read_1d(c),
                ffn_norm: read_1d(c),
                ffn_w12: read_q8(c, 1024, 256),
                ffn_w3: read_q8(c, 256, 512),
            }
        };

        let enc0 = read_q8(&mut cur, 256, 48);
        let enc1_norm = read_1d(&mut cur);
        let enc3 = read_q8(&mut cur, 256, 256);
        let pred_next_x = read_q8(&mut cur, 256, 320);
        let block1 = read_blk(&mut cur);
        let block2 = read_blk(&mut cur);
        let slow_proj = read_q8(&mut cur, 64, 256);
        let risk0 = read_q8(&mut cur, 256, 577);
        let risk1_norm = read_1d(&mut cur);
        let risk3 = read_q8(&mut cur, 1, 256);

        Ok(Self {
            temperature,
            enc0,
            enc1_norm,
            enc3,
            pred_next_x,
            block1,
            block2,
            slow_proj,
            risk0,
            risk1_norm,
            risk3,
        })
    }

    pub fn step(&self, x_raw: &[f32; 48], st: &mut CoreRuntimeState) -> StepOutput {
        let mut h0 = [0.0f32; 256];
        self.enc0.forward(x_raw, &mut h0);
        rms_norm(&mut h0, &self.enc1_norm);
        for v in h0.iter_mut() {
            *v = gelu(*v);
        }
        let mut xt = [0.0f32; 256];
        self.enc3.forward(&h0, &mut xt);

        let mut prev_cat = [0.0f32; 320];
        prev_cat[0..256].copy_from_slice(&st.h2);
        prev_cat[256..320].copy_from_slice(&st.h_slow);
        let mut exp_x = [0.0f32; 256];
        self.pred_next_x.forward(&prev_cat, &mut exp_x);
        let mut l1 = 0.0f32;
        for i in 0..256 {
            l1 += (xt[i] - exp_x[i]).abs();
        }
        let e_state = l1 / 256.0;

        let mut head_in = [0.0f32; 577];
        head_in[0..256].copy_from_slice(&xt);
        head_in[256..512].copy_from_slice(&st.h2);
        head_in[512..576].copy_from_slice(&st.h_slow);
        head_in[576] = e_state;

        let mut rh = [0.0f32; 256];
        self.risk0.forward(&head_in, &mut rh);
        rms_norm(&mut rh, &self.risk1_norm);
        for v in rh.iter_mut() {
            *v = gelu(*v);
        }
        let mut r_out = [0.0f32; 1];
        self.risk3.forward(&rh, &mut r_out);
        let raw_prob = sigmoid(r_out[0]);
        let cal_prob = sigmoid(r_out[0] / self.temperature);

        st.h1 = self.block1.step(&xt, &st.h1, &st.h_slow);
        st.h2 = self.block2.step(&st.h1, &st.h2, &st.h_slow);

        let slow_admitted = raw_prob < 0.35;
        if slow_admitted {
            let mut sp = [0.0f32; 64];
            self.slow_proj.forward(&st.h2, &mut sp);
            for (s_slot, &sp_v) in st.h_slow.iter_mut().zip(sp.iter()) {
                *s_slot = 0.92 * *s_slot + 0.08 * sp_v.tanh();
            }
        }
        StepOutput {
            risk_prob: cal_prob,
            e_state,
            slow_admitted,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;
    use std::time::Instant;

    #[test]
    fn test_python_rust_fp32_and_int8_parity_and_throughput() {
        let rel = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../release");
        let (Ok(fp32_raw), Ok(int8_raw), Ok(par_raw)) = (
            fs::read(rel.join("ustate_goose_native_fp32.bin")),
            fs::read(rel.join("ustate_goose_native_int8.bin")),
            fs::read(rel.join("parity_vectors.bin")),
        ) else {
            eprintln!("[SKIP] external release/ Goose weights not present in clean clone");
            return;
        };

        let eng_fp32 = GooseMuStateEngine::from_bytes(&fp32_raw).unwrap();
        let eng_int8 = GooseMuStateEngine::from_bytes(&int8_raw).unwrap();

        let mut cur = Cursor::new(&par_raw);
        let n_seq = cur.read_u32() as usize;
        let seq_len = cur.read_u32() as usize;
        let dim = cur.read_u32() as usize;
        assert_eq!((seq_len, dim), (16, 48));

        let x_all = cur.read_f32_vec(n_seq * seq_len * dim);
        let ref_probs = cur.read_f32_vec(n_seq * seq_len);
        let ref_est = cur.read_f32_vec(n_seq * seq_len);

        // 1. Verify FP32 exact parity (Python PyTorch <-> Pure Rust)
        let mut max_fp32_p = 0.0f32;
        let mut max_fp32_e = 0.0f32;
        for s in 0..n_seq {
            let mut st = EntityRuntimeState::default();
            for t in 0..seq_len {
                let off = (s * seq_len + t) * dim;
                let x_arr: &[f32; 48] = x_all[off..off + 48].try_into().unwrap();
                let out = eng_fp32.step(x_arr, &mut st);
                let idx = s * seq_len + t;
                max_fp32_p = max_fp32_p.max((out.risk_prob - ref_probs[idx]).abs());
                max_fp32_e = max_fp32_e.max((out.e_state - ref_est[idx]).abs());
            }
        }
        println!(
            "PARITY PyTorch<->Rust FP32: max_prob_diff={max_fp32_p:.2e}, max_estate_diff={max_fp32_e:.2e}"
        );
        assert!(
            max_fp32_p < 1e-5,
            "FP32 prob parity exceeded 1e-5: {max_fp32_p}"
        );
        assert!(
            max_fp32_e < 1e-5,
            "FP32 estate parity exceeded 1e-5: {max_fp32_e}"
        );

        // 2. Verify INT8 per-row parity + measure native 1-core Rust throughput!
        let mut sum_int8_p = 0.0f64;
        let mut max_int8_p = 0.0f32;
        let t0 = Instant::now();
        for s in 0..n_seq {
            let mut st = EntityRuntimeState::default();
            for t in 0..seq_len {
                let off = (s * seq_len + t) * dim;
                let x_arr: &[f32; 48] = x_all[off..off + 48].try_into().unwrap();
                let out = eng_int8.step(x_arr, &mut st);
                let idx = s * seq_len + t;
                let d = (out.risk_prob - ref_probs[idx]).abs();
                sum_int8_p += d as f64;
                max_int8_p = max_int8_p.max(d);
            }
        }
        let dt_us = t0.elapsed().as_micros().max(1) as f64;
        let total_events = (n_seq * seq_len) as f64;
        let mean_int8_p = sum_int8_p / total_events;
        let us_per_ev = dt_us / total_events;
        let ev_per_sec = total_events * 1_000_000.0 / dt_us;
        println!(
            "PARITY PyTorch<->Rust INT8: mean_prob_diff={mean_int8_p:.6}, max_prob_diff={max_int8_p:.4}"
        );
        println!(
            "NATIVE RUST INT8 (1 core, 0 deps, 138.8 KiB): {us_per_ev:.2} us/event (~{ev_per_sec:.0} events/sec/core)"
        );
        assert!(
            mean_int8_p < 5e-3,
            "INT8 mean parity too high: {mean_int8_p}"
        );
    }

    #[test]
    fn test_benign_novelty_pytorch_rust_parity() {
        let rel = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../release");
        let (Ok(ae_raw), Ok(par_raw)) = (
            fs::read(rel.join("benign_novelty_v2_native.bin")),
            fs::read(rel.join("novelty_parity.bin")),
        ) else {
            eprintln!("[SKIP] external release/ Novelty AE weights not present in clean clone");
            return;
        };
        let ae = BenignNoveltyEngine::from_bytes(&ae_raw).unwrap();

        let mut cur = Cursor::new(&par_raw);
        let n = cur.read_u32() as usize;
        let dim = cur.read_u32() as usize;
        assert_eq!(dim, 48);
        let xs = cur.read_f32_vec(n * dim);
        let ref_scores = cur.read_f32_vec(n);

        let t0 = Instant::now();
        let mut max_diff = 0.0f32;
        for i in 0..n {
            let x_arr: &[f32; 48] = xs[i * 48..(i + 1) * 48].try_into().unwrap();
            let s = ae.score(x_arr);
            max_diff = max_diff.max((s - ref_scores[i]).abs());
        }
        let dt_us = t0.elapsed().as_micros().max(1) as f64;
        println!(
            "PARITY Novelty AE PyTorch<->Rust: max_diff={:.2e}, latency={:.2} us/event (~{:.0} ev/s/core)",
            max_diff,
            dt_us / (n as f64),
            (n as f64) * 1_000_000.0 / dt_us
        );
        assert!(
            max_diff < 1e-4,
            "Novelty AE parity diff too high: {max_diff}"
        );
    }

    #[test]
    fn test_goose_core_v5_neon_int8_parity_and_throughput() {
        let rel = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../release");
        let (Ok(bin_raw), Ok(par_raw)) = (
            fs::read(rel.join("ustate_goose_core_v5_native_int8.bin")),
            fs::read(rel.join("core_v5_parity.bin")),
        ) else {
            eprintln!("[SKIP] external release/ Goose Core v5 weights not present in clean clone");
            return;
        };
        let eng = GooseCoreEngine::from_bytes(&bin_raw).unwrap();

        let mut cur = Cursor::new(&par_raw);
        let n_seq = cur.read_u32() as usize;
        let seq_len = cur.read_u32() as usize;
        let dim = cur.read_u32() as usize;
        assert_eq!((seq_len, dim), (16, 48));
        let xs = cur.read_f32_vec(n_seq * seq_len * dim);
        let ref_p = cur.read_f32_vec(n_seq * seq_len);

        let t0 = Instant::now();
        let mut sum_d = 0.0f64;
        let mut max_d = 0.0f32;
        for s in 0..n_seq {
            let mut st = CoreRuntimeState::default();
            for t in 0..seq_len {
                let off = (s * seq_len + t) * dim;
                let x_arr: &[f32; 48] = xs[off..off + 48].try_into().unwrap();
                let out = eng.step(x_arr, &mut st);
                let d = (out.risk_prob - ref_p[s * seq_len + t]).abs();
                sum_d += d as f64;
                max_d = max_d.max(d);
            }
        }
        let dt_us = t0.elapsed().as_micros().max(1) as f64;
        let total = (n_seq * seq_len) as f64;
        let mean_d = sum_d / total;
        println!(
            "NATIVE RUST CORE v5 INT8 (1.38M, 1.34 MiB, 1 core NEON): mean_diff={:.6}, max_diff={:.4}, {:.2} us/event (~{:.0} ev/s/core)",
            mean_d, max_d, dt_us / total, total * 1_000_000.0 / dt_us
        );
        assert!(mean_d < 1e-2, "Core v5 INT8 parity diff too high: {mean_d}");
    }
}
