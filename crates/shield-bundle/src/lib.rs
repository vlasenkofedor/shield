//! SHIELD-Prime `.shld` offline model bundle loader:
//! - Standard FIPS 180-4 `SHA-256` + `SHA-512` and RFC 8032 `Ed25519` asymmetric signatures (0 external crates)
//! - Typestate verification pipeline (`Bundle<Unverified>` -> `Bundle<Verified>`)
//! - Atomic `A/B` slot registry with guaranteed rollback on invalid or tampered bundles

pub mod ed25519;

use std::fmt;
use std::marker::PhantomData;

pub const SHLD_MAGIC: [u8; 4] = *b"SHLD";
pub const SHLD_FORMAT_VERSION: u16 = 3;
pub const SUPPORTED_SCHEMA: &str = "shield.event.v1";

/// Typestate marker for an unverified raw bundle.
#[derive(Debug, Clone, Copy)]
pub struct Unverified;

/// Typestate marker for a bundle verified against schema, SHA-256, and Ed25519 signature.
#[derive(Debug, Clone, Copy)]
pub struct Verified;

/// Errors returned while parsing or authenticating a `.shld` container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    InvalidMagic,
    UnsupportedVersion(u16),
    UnsupportedSchema(String),
    CorruptedPayload,
    InvalidSignature,
    TruncatedHeader,
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BundleError::InvalidMagic => write!(f, "invalid SHLD magic header"),
            BundleError::UnsupportedVersion(v) => write!(f, "unsupported bundle version: {v}"),
            BundleError::UnsupportedSchema(s) => write!(f, "unsupported event schema: {s}"),
            BundleError::CorruptedPayload => write!(f, "payload SHA-256 digest mismatch"),
            BundleError::InvalidSignature => write!(f, "Ed25519 signature verification failed"),
            BundleError::TruncatedHeader => write!(f, "truncated bundle header"),
        }
    }
}

impl std::error::Error for BundleError {}

/// Parsed metadata header for a `.shld v3` bundle signed with Ed25519.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleHeader {
    pub format_version: u16,
    pub schema: String,
    pub model_name: String,
    pub payload_len: u32,
    pub sha256: [u8; 32],
    pub ed25519_sig: [u8; 64],
}

/// Typestate container ensuring callers cannot access unverified weights.
#[derive(Debug, Clone)]
pub struct Bundle<State> {
    header: BundleHeader,
    payload: Vec<u8>,
    _state: PhantomData<State>,
}

/// Alias kept for convenience across runtime crates.
pub type VerifiedBundle = Bundle<Verified>;

impl<State> Bundle<State> {
    /// Returns parsed metadata header.
    #[must_use]
    pub fn header(&self) -> &BundleHeader {
        &self.header
    }
}

impl Bundle<Unverified> {
    /// Parses a `.shld v3` binary container into an unverified handle.
    ///
    /// # Errors
    /// Returns [`BundleError`] if magic bytes, header length, or format version are invalid.
    pub fn parse(raw: &[u8]) -> Result<Self, BundleError> {
        if raw.len() < 8 {
            return Err(BundleError::TruncatedHeader);
        }
        if raw[0..4] != SHLD_MAGIC {
            return Err(BundleError::InvalidMagic);
        }
        let mut pos = 4;
        let format_version = u16::from_le_bytes([raw[pos], raw[pos + 1]]);
        pos += 2;
        if format_version != SHLD_FORMAT_VERSION {
            return Err(BundleError::UnsupportedVersion(format_version));
        }
        let s_len = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
        pos += 2;
        if raw.len() < pos + s_len + 2 {
            return Err(BundleError::TruncatedHeader);
        }
        let schema = String::from_utf8_lossy(&raw[pos..pos + s_len]).into_owned();
        pos += s_len;
        let m_len = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
        pos += 2;
        if raw.len() < pos + m_len + 100 {
            return Err(BundleError::TruncatedHeader);
        }
        let model_name = String::from_utf8_lossy(&raw[pos..pos + m_len]).into_owned();
        pos += m_len;
        let payload_len = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
        pos += 4;
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&raw[pos..pos + 32]);
        pos += 32;
        let mut ed25519_sig = [0u8; 64];
        ed25519_sig.copy_from_slice(&raw[pos..pos + 64]);
        pos += 64;
        if raw.len() != pos + payload_len as usize {
            return Err(BundleError::CorruptedPayload);
        }
        let payload = raw[pos..].to_vec();
        Ok(Self {
            header: BundleHeader {
                format_version,
                schema,
                model_name,
                payload_len,
                sha256,
                ed25519_sig,
            },
            payload,
            _state: PhantomData,
        })
    }

    /// Transitions `Bundle<Unverified>` into `Bundle<Verified>` after checking schema, SHA-256, and Ed25519.
    ///
    /// # Errors
    /// Returns [`BundleError`] if schema, digest, or Ed25519 signature validation fails.
    pub fn verify(self, public_key: &[u8; 32]) -> Result<Bundle<Verified>, BundleError> {
        if self.header.schema != SUPPORTED_SCHEMA {
            return Err(BundleError::UnsupportedSchema(self.header.schema));
        }
        let actual_sha = sha256(&self.payload);
        if !ct_eq(&actual_sha, &self.header.sha256) {
            return Err(BundleError::CorruptedPayload);
        }
        let msg = auth_message(&self.header.schema, &self.header.model_name, &actual_sha);
        if !ed25519::verify(public_key, &msg, &self.header.ed25519_sig) {
            return Err(BundleError::InvalidSignature);
        }
        Ok(Bundle {
            header: self.header,
            payload: self.payload,
            _state: PhantomData,
        })
    }
}

impl Bundle<Verified> {
    /// Borrows the verified payload bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

fn auth_message(schema: &str, model_name: &str, payload_sha256: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(schema.len() + model_name.len() + 34);
    msg.extend_from_slice(schema.as_bytes());
    msg.push(0);
    msg.extend_from_slice(model_name.as_bytes());
    msg.push(0);
    msg.extend_from_slice(payload_sha256);
    msg
}

/// Constant-time 32-byte tag comparison.
fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Serializes a v3 `.shld` bundle signed with FIPS 180-4 SHA-256 and RFC 8032 Ed25519.
#[must_use]
pub fn pack_bundle(
    schema: &str,
    model_name: &str,
    payload: &[u8],
    signing_seed: &[u8; 32],
) -> Vec<u8> {
    let digest = sha256(payload);
    let msg = auth_message(schema, model_name, &digest);
    let sig = ed25519::sign(signing_seed, &msg);
    let mut out = Vec::with_capacity(112 + schema.len() + model_name.len() + payload.len());
    out.extend_from_slice(&SHLD_MAGIC);
    out.extend_from_slice(&SHLD_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&(schema.len() as u16).to_le_bytes());
    out.extend_from_slice(schema.as_bytes());
    out.extend_from_slice(&(model_name.len() as u16).to_le_bytes());
    out.extend_from_slice(model_name.as_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&digest);
    out.extend_from_slice(&sig);
    out.extend_from_slice(payload);
    out
}

/// Parses and authenticates raw bytes directly into a [`VerifiedBundle`] using an Ed25519 public key.
///
/// # Errors
/// Returns [`BundleError`] on malformed headers, digest mismatch, or invalid Ed25519 signature.
pub fn verify_bundle(raw: &[u8], public_key: &[u8; 32]) -> Result<VerifiedBundle, BundleError> {
    Bundle::<Unverified>::parse(raw)?.verify(public_key)
}

/// Formats bytes as lowercase hex.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

/// Atomic A/B slot registry guaranteeing zero-downtime activation and instant rollback.
#[derive(Debug)]
pub struct SlotRegistry {
    slots: [Option<VerifiedBundle>; 2],
    active_slot: usize,
    public_key: [u8; 32],
}

impl SlotRegistry {
    /// Creates an empty registry authenticated with an Ed25519 `public_key`.
    #[must_use]
    pub fn new(public_key: [u8; 32]) -> Self {
        Self {
            slots: [None, None],
            active_slot: 0,
            public_key,
        }
    }

    /// Returns the currently active verified bundle, if installed.
    #[must_use]
    pub fn active(&self) -> Option<&VerifiedBundle> {
        self.slots[self.active_slot].as_ref()
    }

    /// Stages into the inactive slot, verifies SHA-256 + Ed25519, then atomically switches.
    ///
    /// # Errors
    /// Returns [`BundleError`] without mutating the active slot on failure.
    pub fn install_and_switch(&mut self, raw_bundle: &[u8]) -> Result<usize, BundleError> {
        let verified = verify_bundle(raw_bundle, &self.public_key)?;
        let inactive = 1 - self.active_slot;
        self.slots[inactive] = Some(verified);
        self.active_slot = inactive;
        Ok(self.active_slot)
    }

    /// Atomically rolls back to the previously verified slot.
    pub fn rollback(&mut self) -> bool {
        let prev = 1 - self.active_slot;
        if self.slots[prev].is_some() {
            self.active_slot = prev;
            true
        } else {
            false
        }
    }
}

/// FIPS 180-4 SHA-256 pure-Rust implementation (zero dependencies).
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    let (chunks, _) = padded.as_chunks::<64>();
    for chunk in chunks {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *word =
                u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, &val) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&val.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_ed25519_rfc8032_vector_and_ab_rollback() {
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // RFC 8032 Section 7.1 Test Vector 1 (empty message)
        let seed: [u8; 32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        let pk = ed25519::public_key_from_seed(&seed);
        assert_eq!(
            hex_encode(&pk),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig = ed25519::sign(&seed, b"");
        assert_eq!(
            hex_encode(&sig),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        assert!(ed25519::verify(&pk, b"", &sig));
        assert!(!ed25519::verify(&pk, b"tampered", &sig));

        let wrong_seed = [0x42u8; 32];
        let mut reg = SlotRegistry::new(pk);
        let b1 = pack_bundle(SUPPORTED_SCHEMA, "ustate_goose_v3", b"weights_v1", &seed);
        reg.install_and_switch(&b1).unwrap();
        assert_eq!(reg.active().unwrap().header().model_name, "ustate_goose_v3");

        let bad_sig = pack_bundle(
            SUPPORTED_SCHEMA,
            "ustate_goose_v4",
            b"weights_v2",
            &wrong_seed,
        );
        assert_eq!(
            reg.install_and_switch(&bad_sig),
            Err(BundleError::InvalidSignature)
        );
        assert_eq!(reg.active().unwrap().header().model_name, "ustate_goose_v3");

        let mut tampered = pack_bundle(SUPPORTED_SCHEMA, "ustate_goose_v4", b"weights_v2", &seed);
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert_eq!(
            reg.install_and_switch(&tampered),
            Err(BundleError::CorruptedPayload)
        );

        let b2 = pack_bundle(SUPPORTED_SCHEMA, "ustate_goose_v4", b"weights_v2", &seed);
        reg.install_and_switch(&b2).unwrap();
        assert_eq!(reg.active().unwrap().header().model_name, "ustate_goose_v4");
        assert!(reg.rollback());
        assert_eq!(reg.active().unwrap().header().model_name, "ustate_goose_v3");
    }

    #[test]
    fn test_bundle_error_paths_truncation_magic_and_sig_tamper() {
        let seed = [0x11u8; 32];
        let pk = ed25519::public_key_from_seed(&seed);
        let mut bundle = pack_bundle(SUPPORTED_SCHEMA, "m1", b"payload_ok", &seed);

        // Truncated
        assert_eq!(
            verify_bundle(&bundle[..10], &pk).unwrap_err(),
            BundleError::TruncatedHeader
        );

        // Bad magic
        let mut bad_magic = bundle.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            verify_bundle(&bad_magic, &pk).unwrap_err(),
            BundleError::InvalidMagic
        );

        // Bad version
        let mut bad_ver = bundle.clone();
        bad_ver[4..6].copy_from_slice(&99u16.to_le_bytes());
        assert_eq!(
            verify_bundle(&bad_ver, &pk).unwrap_err(),
            BundleError::UnsupportedVersion(99)
        );

        // Corrupt signature byte (just before payload)
        let sig_byte_idx = bundle.len() - b"payload_ok".len() - 1;
        bundle[sig_byte_idx] ^= 0x01;
        assert_eq!(
            verify_bundle(&bundle, &pk).unwrap_err(),
            BundleError::InvalidSignature
        );
    }

    #[test]
    fn test_rfc8032_vectors_2_3_and_fuzz_verify_2000() {
        // RFC 8032 Section 7.1 Test Vector 2 (1-byte message: 0x72)
        let seed2: [u8; 32] = [
            0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11,
            0x4e, 0x0f, 0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed,
            0x4f, 0xb8, 0xa6, 0xfb,
        ];
        let pk2 = ed25519::public_key_from_seed(&seed2);
        assert_eq!(
            hex_encode(&pk2),
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        );
        let sig2 = ed25519::sign(&seed2, &[0x72]);
        assert_eq!(
            hex_encode(&sig2),
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        );
        assert!(ed25519::verify(&pk2, &[0x72], &sig2));

        // RFC 8032 Section 7.1 Test Vector 3 (2-byte message: 0xaf82)
        let seed3: [u8; 32] = [
            0xc5, 0xaa, 0x8d, 0xf4, 0x3f, 0x9f, 0x83, 0x7b, 0xed, 0xb7, 0x44, 0x2f, 0x31, 0xdc,
            0xb7, 0xb1, 0x66, 0xd3, 0x85, 0x35, 0x07, 0x6f, 0x09, 0x4b, 0x85, 0xce, 0x3a, 0x2e,
            0x0b, 0x44, 0x58, 0xf7,
        ];
        let pk3 = ed25519::public_key_from_seed(&seed3);
        assert_eq!(
            hex_encode(&pk3),
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
        );
        let sig3 = ed25519::sign(&seed3, &[0xaf, 0x82]);
        assert!(ed25519::verify(&pk3, &[0xaf, 0x82], &sig3));

        // Fuzz verify_bundle with 2000 mutated buffers (must never panic)
        let base = pack_bundle(SUPPORTED_SCHEMA, "fuzz_m", b"fuzz_payload", &seed2);
        let mut rng: u64 = 0x9e37_79b9_7f4a_7c15;
        for i in 0..2000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let mut buf = base.clone();
            if i % 3 == 0 {
                buf.truncate((rng as usize) % buf.len());
            } else {
                let idx = (rng as usize) % buf.len();
                buf[idx] ^= (rng >> 8) as u8 | 1;
            }
            assert!(verify_bundle(&buf, &pk2).is_err());
        }
    }

    #[test]
    fn test_crypto_fips180_4_and_rfc8032_comprehensive_kat() {
        // FIPS 180-4 SHA-256: empty, "abc", and 448-bit multi-block vector
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        // FIPS 180-4 SHA-512: empty and "abc"
        assert_eq!(
            hex_encode(&ed25519::sha512(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            hex_encode(&ed25519::sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );

        // Exhaustive 64-byte single-bit flip rejection on Ed25519 signature
        let seed = [0x77u8; 32];
        let pk = ed25519::public_key_from_seed(&seed);
        let msg = b"SHIELD-Prime-Bundle-Integrity-KAT";
        let sig = ed25519::sign(&seed, msg);
        assert!(ed25519::verify(&pk, msg, &sig));
        for byte_idx in 0..64 {
            let mut bad_sig = sig;
            bad_sig[byte_idx] ^= 0x01;
            assert!(
                !ed25519::verify(&pk, msg, &bad_sig),
                "bit flip at sig[{byte_idx}] was accepted"
            );
        }
    }
}
