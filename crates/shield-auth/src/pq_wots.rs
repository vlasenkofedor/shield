//! Post-Quantum Hash-Based `WOTS+-SHA256` (`w = 16`, `n = 32`, `len = 67`, 256-bit PQ security)
//! — the core hash-based signature primitive of NIST SP 800-208 (XMSS) and NIST FIPS 205 (SLH-DSA),
//! paired with RFC 8032 `Ed25519` for zero-dependency Hybrid Classical + Post-Quantum authentication.

use shield_bundle::{ed25519, sha256};

/// Winternitz parameter `w = 16` (`log2(w) = 4` bits per digit).
pub const WOTS_W: u8 = 16;
/// Number of message chains (`256 bits / 4 = 64`).
pub const WOTS_LEN1: usize = 64;
/// Number of checksum chains (`ceil(log16(64 * 15)) = 3`).
pub const WOTS_LEN2: usize = 3;
/// Total chains (`64 + 3 = 67`).
pub const WOTS_LEN: usize = WOTS_LEN1 + WOTS_LEN2;

/// Advertised Post-Quantum / Hybrid algorithm suite identifiers aligned with NIST 2024+ standards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqcAlgorithmSuite {
    /// Active zero-dependency hybrid: RFC 8032 `Ed25519` + `WOTS+-SHA256` (256-bit PQ hash-based).
    HybridEd25519WotsSha256,
    /// Optional FIPS 204 profile (`--features nist-pqc`): `Ed25519` + `ML-DSA-87` (NIST Level 5).
    HybridEd25519MlDsa87,
    /// Optional FIPS 203 transport profile: `X25519` + `ML-KEM-1024` (NIST Level 5).
    HybridX25519MlKem1024,
}

/// 67-element `WOTS+-SHA256` signature (`2,144` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WotsSignature {
    pub chains: [[u8; 32]; WOTS_LEN],
}

/// Hybrid Classical (`Ed25519`) + Post-Quantum (`WOTS+-SHA256`) signature envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridPqSignature {
    pub ed25519_sig: [u8; 64],
    pub wots_sig: WotsSignature,
}

/// Deterministic `WOTS+-SHA256` keypair derived from a 32-byte secret seed and 32-byte public seed.
#[derive(Debug, Clone)]
pub struct WotsKeypair {
    secret_seed: [u8; 32],
    pub pub_seed: [u8; 32],
    pub pub_root: [u8; 32],
}

impl WotsKeypair {
    /// Derives all 67 secret chains and compresses their public endpoints into a 32-byte `pub_root`.
    #[must_use]
    pub fn from_seed(secret_seed: [u8; 32], pub_seed: [u8; 32]) -> Self {
        let mut pk_concat = Vec::with_capacity(WOTS_LEN * 32);
        for chain_idx in 0..WOTS_LEN {
            let sk_i = derive_chain_secret(&secret_seed, chain_idx as u16);
            let pk_i = chain_hash(&sk_i, 0, WOTS_W - 1, &pub_seed, chain_idx as u16);
            pk_concat.extend_from_slice(&pk_i);
        }
        let pub_root = sha256(&pk_concat);
        Self {
            secret_seed,
            pub_seed,
            pub_root,
        }
    }

    /// Signs a 32-byte SHA-256 message digest with `WOTS+-SHA256`.
    ///
    /// Security invariant: a `WOTS+` keypair is **one-time** (use a fresh derived seed per signature).
    #[must_use]
    pub fn sign_digest(&self, digest: &[u8; 32]) -> WotsSignature {
        let digits = message_and_checksum_digits(digest);
        let mut chains = [[0u8; 32]; WOTS_LEN];
        for (idx, &d) in digits.iter().enumerate() {
            let sk_i = derive_chain_secret(&self.secret_seed, idx as u16);
            chains[idx] = chain_hash(&sk_i, 0, d, &self.pub_seed, idx as u16);
        }
        WotsSignature { chains }
    }
}

/// Verifies a `WOTS+-SHA256` signature against `(pub_root, pub_seed)` in constant time.
#[must_use]
pub fn verify_wots_digest(
    pub_root: &[u8; 32],
    pub_seed: &[u8; 32],
    digest: &[u8; 32],
    sig: &WotsSignature,
) -> bool {
    let digits = message_and_checksum_digits(digest);
    let mut pk_concat = Vec::with_capacity(WOTS_LEN * 32);
    for (idx, &d) in digits.iter().enumerate() {
        let remaining = (WOTS_W - 1) - d;
        let pk_i = chain_hash(&sig.chains[idx], d, remaining, pub_seed, idx as u16);
        pk_concat.extend_from_slice(&pk_i);
    }
    let computed_root = sha256(&pk_concat);
    constant_time_eq_32(&computed_root, pub_root)
}

/// Produces a Hybrid `Ed25519 + WOTS+-SHA256` signature over `message`.
#[must_use]
pub fn hybrid_sign(
    ed25519_seed: &[u8; 32],
    wots: &WotsKeypair,
    message: &[u8],
) -> HybridPqSignature {
    let digest = sha256(message);
    let ed25519_sig = ed25519::sign(ed25519_seed, message);
    let wots_sig = wots.sign_digest(&digest);
    HybridPqSignature {
        ed25519_sig,
        wots_sig,
    }
}

/// Verifies a Hybrid `Ed25519 + WOTS+-SHA256` signature — **both** must succeed.
#[must_use]
pub fn hybrid_verify(
    ed25519_pk: &[u8; 32],
    wots_pub_root: &[u8; 32],
    wots_pub_seed: &[u8; 32],
    message: &[u8],
    sig: &HybridPqSignature,
) -> bool {
    if !ed25519::verify(ed25519_pk, message, &sig.ed25519_sig) {
        return false;
    }
    let digest = sha256(message);
    verify_wots_digest(wots_pub_root, wots_pub_seed, &digest, &sig.wots_sig)
}

fn derive_chain_secret(seed: &[u8; 32], chain_idx: u16) -> [u8; 32] {
    let mut buf = [0u8; 38];
    buf[0..4].copy_from_slice(b"WOTS");
    buf[4..36].copy_from_slice(seed);
    buf[36..38].copy_from_slice(&chain_idx.to_le_bytes());
    sha256(&buf)
}

fn chain_hash(
    input: &[u8; 32],
    start_step: u8,
    steps: u8,
    pub_seed: &[u8; 32],
    chain_idx: u16,
) -> [u8; 32] {
    let mut cur = *input;
    let mut buf = [0u8; 67];
    buf[0..32].copy_from_slice(pub_seed);
    buf[32..34].copy_from_slice(&chain_idx.to_le_bytes());
    for s in 0..steps {
        buf[34] = start_step + s;
        buf[35..67].copy_from_slice(&cur);
        cur = sha256(&buf);
    }
    cur
}

fn message_and_checksum_digits(digest: &[u8; 32]) -> [u8; WOTS_LEN] {
    let mut digits = [0u8; WOTS_LEN];
    let mut csum: u32 = 0;
    for (i, &b) in digest.iter().enumerate() {
        let hi = (b >> 4) & 0x0f;
        let lo = b & 0x0f;
        digits[i * 2] = hi;
        digits[i * 2 + 1] = lo;
        csum += u32::from((WOTS_W - 1) - hi) + u32::from((WOTS_W - 1) - lo);
    }
    // 3 base-16 checksum digits (big-endian nibbles)
    digits[WOTS_LEN1] = ((csum >> 8) & 0x0f) as u8;
    digits[WOTS_LEN1 + 1] = ((csum >> 4) & 0x0f) as u8;
    digits[WOTS_LEN1 + 2] = (csum & 0x0f) as u8;
    digits
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
