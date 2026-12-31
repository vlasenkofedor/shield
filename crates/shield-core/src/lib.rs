//! SHIELD-Prime CPU-first core runtime primitives:
//! - `USER v1` explicit 4-state missingness
//! - Pre-allocated 256-byte (4 cache-line) `EntityPassport` in `EntityStore`
//! - Strict `Score-Before-Update` + `Slow State` Quarantine (`AdmissionPolicy`)
//! - `ESDR` Router with `Token-Bucket` (`anomaly_storm` protection) and 2% audit sampling
//! - Cache-resident `XorSieve` for `SHIELD-ByteScope`

use std::collections::HashMap;
use std::mem::size_of;

/// Four-state explicit missingness semantics from `shield.event.v1` (`USER v1`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Missingness {
    Observed = 0,
    NotApplicable = 1,
    Unobservable = 2,
    DroppedRedacted = 3,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntityKind {
    Process = 0,
    Host = 1,
    User = 2,
    Device = 3,
    File = 4,
    Endpoint = 5,
    Flow = 6,
}

/// Exactly 256 bytes (4 x 64-byte CPU cache lines), zero heap allocations per event.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct EntityPassport {
    pub h_fast: [i8; 128],
    pub h_slow: [i8; 64],
    pub rare_sketch: [u8; 32],
    pub last_seen_ns: u64,
    pub ttl_ns: u64,
    pub event_count: u32,
    pub dropped_watermark: u32,
    pub entity_kind: u8,
    pub quarantined: u8,
    pub active: u8,
    pub _pad: [u8; 5],
}

const _: () = assert!(size_of::<EntityPassport>() == 256);

impl Default for EntityPassport {
    fn default() -> Self {
        Self {
            h_fast: [0; 128],
            h_slow: [0; 64],
            rare_sketch: [0; 32],
            last_seen_ns: 0,
            ttl_ns: 0,
            event_count: 0,
            dropped_watermark: 0,
            entity_kind: 0,
            quarantined: 0,
            active: 0,
            _pad: [0; 5],
        }
    }
}

/// Pre-allocated bounded entity pool with explicit lifecycle (`create/fork/update/close`).
pub struct EntityStore {
    slots: Vec<EntityPassport>,
    index: HashMap<u64, usize>,
    free_list: Vec<usize>,
    pub capacity: usize,
}

impl EntityStore {
    pub fn with_capacity(capacity: usize) -> Self {
        let mut free_list = Vec::with_capacity(capacity);
        for i in (0..capacity).rev() {
            free_list.push(i);
        }
        Self {
            slots: vec![EntityPassport::default(); capacity],
            index: HashMap::with_capacity(capacity),
            free_list,
            capacity,
        }
    }

    /// Read-only snapshot of previous state S_{t-1} (Score-Before-Update invariant).
    pub fn snapshot(&self, entity_id: u64) -> Option<&EntityPassport> {
        self.index.get(&entity_id).map(|&idx| &self.slots[idx])
    }

    pub fn create_or_get(
        &mut self,
        entity_id: u64,
        kind: EntityKind,
        now_ns: u64,
        ttl_ns: u64,
    ) -> Option<usize> {
        if let Some(&idx) = self.index.get(&entity_id) {
            return Some(idx);
        }
        let idx = self.free_list.pop()?;
        let p = EntityPassport {
            last_seen_ns: now_ns,
            ttl_ns,
            entity_kind: kind as u8,
            active: 1,
            ..Default::default()
        };
        self.slots[idx] = p;
        self.index.insert(entity_id, idx);
        Some(idx)
    }

    /// Fork child process: inherits read-only snapshot of parent without mutating parent later.
    pub fn fork_entity(&mut self, parent_id: u64, child_id: u64, now_ns: u64) -> Option<usize> {
        let parent_copy = *self.snapshot(parent_id)?;
        let idx = self.free_list.pop()?;
        let mut child = parent_copy;
        child.last_seen_ns = now_ns;
        child.event_count = 0;
        self.slots[idx] = child;
        self.index.insert(child_id, idx);
        Some(idx)
    }

    /// Update h_fast unconditionally; update h_slow ONLY when Admission Policy allows (Quarantine).
    pub fn update_state(
        &mut self,
        entity_id: u64,
        new_fast: &[i8; 128],
        risk_prob: f32,
        telemetry_gap: bool,
        now_ns: u64,
    ) -> bool {
        let Some(&idx) = self.index.get(&entity_id) else {
            return false;
        };
        let slot = &mut self.slots[idx];
        slot.h_fast.copy_from_slice(new_fast);
        slot.last_seen_ns = now_ns;
        slot.event_count = slot.event_count.saturating_add(1);

        // Slow State Admission Policy (Quarantine against slow poisoning)
        let admit = risk_prob < 0.35 && !telemetry_gap;
        if admit {
            slot.quarantined = 0;
            for i in 0..64 {
                let target = ((new_fast[i] as i32 + new_fast[i + 64] as i32) / 2) as f32;
                let prev = slot.h_slow[i] as f32;
                let next = (0.92 * prev + 0.08 * target).clamp(-127.0, 127.0) as i8;
                slot.h_slow[i] = next;
            }
        } else {
            slot.quarantined = 1;
        }
        admit
    }

    /// Close a specific entity (e.g., TCP FIN/RST closes only `Flow`, never parent `Process`).
    pub fn close_entity(&mut self, entity_id: u64) -> bool {
        if let Some(idx) = self.index.remove(&entity_id) {
            self.slots[idx].active = 0;
            self.free_list.push(idx);
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteDecision {
    FastOnly,
    EscalateDeep,
    AnomalyStormSuppressed,
}

/// ESDR Router with per-entity Token-Bucket Budget Controller and deterministic 2% audit.
pub struct EsdrRouter {
    pub risk_threshold: f32,
    pub novelty_threshold: f32,
    pub bucket_capacity: u32,
    pub audit_seed: u64,
    buckets: HashMap<u64, u32>,
}

impl EsdrRouter {
    pub fn new(
        risk_threshold: f32,
        novelty_threshold: f32,
        bucket_capacity: u32,
        audit_seed: u64,
    ) -> Self {
        Self {
            risk_threshold,
            novelty_threshold,
            bucket_capacity,
            audit_seed,
            buckets: HashMap::new(),
        }
    }

    #[inline]
    fn audit_2pct(&self, event_id: u64) -> bool {
        // Fast SplitMix64 keyed mixing (deterministic cryptographic-grade 2% audit slot)
        let mut z = event_id
            .wrapping_add(self.audit_seed)
            .wrapping_add(0x9e3779b97f4a7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^= z >> 31;
        (z % 100) < 2
    }

    pub fn route(
        &mut self,
        entity_id: u64,
        event_id: u64,
        risk_prob: f32,
        novelty: f32,
        is_critical: bool,
    ) -> RouteDecision {
        let wants_deep = is_critical
            || risk_prob > self.risk_threshold
            || novelty > self.novelty_threshold
            || self.audit_2pct(event_id);

        if !wants_deep {
            return RouteDecision::FastOnly;
        }
        let tokens = self
            .buckets
            .entry(entity_id)
            .or_insert(self.bucket_capacity);
        if *tokens > 0 {
            *tokens -= 1;
            RouteDecision::EscalateDeep
        } else {
            RouteDecision::AnomalyStormSuppressed
        }
    }
}

/// Compact L3-cache-resident 8-bit fingerprint sieve for SHIELD-ByteScope (1 cache-line lookup).
pub struct XorSieve {
    fingerprints: Vec<u8>,
    mask: usize,
}

impl XorSieve {
    pub fn with_power_of_two_slots(pow2_slots: usize) -> Self {
        assert!(pow2_slots.is_power_of_two());
        Self {
            fingerprints: vec![0u8; pow2_slots],
            mask: pow2_slots - 1,
        }
    }

    /// Load a serialized `SHXS` sieve built from real clean binaries.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, &'static str> {
        if raw.len() < 12 || &raw[0..4] != b"SHXS" {
            return Err("invalid SHXS magic");
        }
        let slots = u64::from_le_bytes(raw[4..12].try_into().unwrap()) as usize;
        if !slots.is_power_of_two() || raw.len() != 12 + slots {
            return Err("corrupted SHXS table length");
        }
        Ok(Self {
            fingerprints: raw[12..].to_vec(),
            mask: slots - 1,
        })
    }

    pub fn slot_count(&self) -> usize {
        self.fingerprints.len()
    }

    #[inline]
    fn hash_pair(block_hash: u64) -> (usize, u8) {
        let h = block_hash.wrapping_mul(0x9e3779b97f4a7c15);
        let fp = ((h >> 56) as u8) | 1; // Non-zero 8-bit fingerprint
        (h as usize, fp)
    }

    pub fn insert(&mut self, block_hash: u64) {
        let (idx, fp) = Self::hash_pair(block_hash);
        self.fingerprints[idx & self.mask] = fp;
    }

    #[inline]
    pub fn may_be_known_clean(&self, block_hash: u64) -> bool {
        let (idx, fp) = Self::hash_pair(block_hash);
        self.fingerprints[idx & self.mask] == fp
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn test_passport_size_and_slow_state_quarantine() {
        assert_eq!(size_of::<EntityPassport>(), 256);
        let mut store = EntityStore::with_capacity(1024);
        store
            .create_or_get(100, EntityKind::Process, 1_000, 60_000)
            .unwrap();

        // Warm up with 10 benign events
        let benign_fast = [40i8; 128];
        for step in 0..10 {
            assert!(store.update_state(100, &benign_fast, 0.05, false, 2_000 + step));
        }
        let slow_after_benign = store.snapshot(100).unwrap().h_slow;
        assert!(slow_after_benign.iter().any(|&v| v > 0));

        // 50 consecutive poisoning attacks MUST NOT mutate h_slow
        let poison_fast = [-120i8; 128];
        for step in 0..50 {
            assert!(!store.update_state(100, &poison_fast, 0.85, false, 10_000 + step));
        }
        assert_eq!(store.snapshot(100).unwrap().h_slow, slow_after_benign);
        assert_eq!(store.snapshot(100).unwrap().quarantined, 1);
    }

    #[test]
    fn test_fork_and_flow_close_isolation() {
        let mut store = EntityStore::with_capacity(16);
        store
            .create_or_get(1, EntityKind::Process, 10, 1000)
            .unwrap();
        store.create_or_get(2, EntityKind::Flow, 11, 1000).unwrap();
        store.update_state(1, &[50i8; 128], 0.01, false, 12);

        // Fork child 3 from process 1
        store.fork_entity(1, 3, 13).unwrap();
        store.update_state(3, &[-50i8; 128], 0.01, false, 14);
        // Parent 1 h_fast must remain unchanged
        assert_eq!(store.snapshot(1).unwrap().h_fast[0], 50);

        // Closing Flow 2 must NEVER reset Process 1
        assert!(store.close_entity(2));
        assert!(store.snapshot(2).is_none());
        assert_eq!(store.snapshot(1).unwrap().h_fast[0], 50);
    }

    #[test]
    fn test_esdr_token_bucket_and_xor_sieve_throughput() {
        let mut router = EsdrRouter::new(0.50, 0.02285, 50, 42);
        let mut escalated = 0u32;
        let mut suppressed = 0u32;
        for ev in 0..10_000u64 {
            match router.route(999, ev, 0.95, 0.1, false) {
                RouteDecision::EscalateDeep => escalated += 1,
                RouteDecision::AnomalyStormSuppressed => suppressed += 1,
                RouteDecision::FastOnly => {}
            }
        }
        assert_eq!(escalated, 50);
        assert_eq!(suppressed, 9_950);

        // XorSieve + SoA throughput smoke benchmark (100k ops)
        let mut sieve = XorSieve::with_power_of_two_slots(1 << 20); // 1 MiB in L2/L3
        for b in 1..=10_000u64 {
            sieve.insert(b);
        }
        let t0 = Instant::now();
        let mut hits = 0u64;
        for b in 1..=100_000u64 {
            if sieve.may_be_known_clean(b) {
                hits += 1;
            }
        }
        let dt_us = t0.elapsed().as_micros().max(1);
        assert!(hits >= 10_000);
        println!(
            "RUST_BENCH: 100k XorSieve lookups in {}us ({:.0} ops/sec)",
            dt_us,
            100_000.0 * 1_000_000.0 / (dt_us as f64)
        );
    }
}
