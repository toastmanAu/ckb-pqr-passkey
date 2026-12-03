//! Test-only raw serializers, written independently of `qa_host::spec` so that the
//! builders under test and the builders used to attack the parser are not the same code.
//!
//! Every struct here mirrors one table of spec/WIRE-FORMATS.md field for field, with NO
//! validation: any field can hold any value. `RawState::to_bytes` recomputes every
//! dependent count and length from the actual content unless an explicit override is
//! set, so a test that mutates one field produces a state in which only that field is
//! wrong.
#![allow(dead_code)]

use qa_host::keys::Key;
use qa_host::spec::CodeRef;
use qa_protocol::{consts::*, state::State, Error};
use sha2::{Digest, Sha256, Sha512};
use std::path::PathBuf;

/// SHA-512 computed with the `sha2` crate directly, not through `qa_protocol::transcript`.
pub fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

pub fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/handoff")
}

pub fn vector(name: &str) -> Vec<u8> {
    let p = vectors_dir().join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

pub fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
pub fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
pub fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
pub fn get16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}
pub fn get32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
pub fn get64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

// ---- state header offsets (WIRE-FORMATS "AccountStateV2") ----
pub const H_MAGIC: usize = 0;
pub const H_VERSION: usize = 4;
pub const H_STATUS: usize = 5;
pub const H_HEADER_LEN: usize = 6;
pub const H_SEQUENCE: usize = 8;
pub const H_FLAGS: usize = 16;
pub const H_AUTH_COUNT: usize = 20;
pub const H_POLICY_COUNT: usize = 22;
pub const H_FLOOR_LEN: usize = 24;
pub const H_DIGEST_PROFILE: usize = 26;
pub const H_AUTH_LEN: usize = 28;
pub const H_POLICY_LEN: usize = 32;
pub const H_PENDING_LEN: usize = 36;
pub const H_TOTAL: usize = 40;
pub const H_RESERVED: usize = 44;
pub const H_DELAY: usize = 48;

// ---- entry header offsets (WIRE-FORMATS "AuthenticatorEntryV2") ----
pub const E_LEN: usize = 0;
pub const E_SLOT: usize = 4;
pub const E_WEIGHT: usize = 6;
pub const E_ALG: usize = 8;
pub const E_FAMILY: usize = 12;
pub const E_PROFILE: usize = 14;
pub const E_CAPS: usize = 16;
pub const E_MODE: usize = 18;
pub const E_ABI: usize = 19;
pub const E_KEY_LEN: usize = 20;
pub const E_AUX_LEN: usize = 22;
pub const E_DATA_HASH: usize = 24;
pub const E_SHA512: usize = 56;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawEntry {
    pub slot: u16,
    pub weight: u16,
    pub algorithm: u32,
    pub family: u16,
    pub profile: u16,
    pub caps: u16,
    pub key_mode: u8,
    pub abi: u8,
    pub data_hash: [u8; 32],
    pub sha512: [u8; 64],
    pub key: Vec<u8>,
    pub aux: Vec<u8>,
}

impl RawEntry {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(((120 + self.key.len() + self.aux.len()) as u32).to_le_bytes());
        b.extend(self.slot.to_le_bytes());
        b.extend(self.weight.to_le_bytes());
        b.extend(self.algorithm.to_le_bytes());
        b.extend(self.family.to_le_bytes());
        b.extend(self.profile.to_le_bytes());
        b.extend(self.caps.to_le_bytes());
        b.push(self.key_mode);
        b.push(self.abi);
        b.extend((self.key.len() as u16).to_le_bytes());
        b.extend((self.aux.len() as u16).to_le_bytes());
        b.extend(self.data_hash);
        b.extend(self.sha512);
        b.extend(&self.key);
        b.extend(&self.aux);
        assert_eq!(b.len(), 120 + self.key.len() + self.aux.len());
        b
    }

    fn code(tag: &[u8]) -> ([u8; 32], [u8; 64]) {
        let c = CodeRef::of(tag);
        (c.data_hash, c.sha512)
    }

    /// Custom-algorithm entry (id >= 0x80000000, SHA-512 commitment key, profile 1).
    /// Distinct `tag`s give distinct algorithm ids AND distinct keys.
    pub fn custom(slot: u16, tag: u8, family: u16, caps: u16) -> Self {
        let (data_hash, sha512_) = Self::code(&[b"custom-verifier".as_slice(), &[tag]].concat());
        RawEntry {
            slot,
            weight: 1,
            algorithm: 0x8000_0000 | 0x00f1_0000 | tag as u32,
            family,
            profile: 1,
            caps,
            key_mode: 2,
            abi: 2,
            data_hash,
            sha512: sha512_,
            key: sha512(&[b"test-key", &[tag]]).to_vec(),
            aux: Vec::new(),
        }
    }

    pub fn from_key(slot: u16, weight: u16, caps: u16, key: &Key, code: &CodeRef) -> Self {
        RawEntry {
            slot,
            weight,
            algorithm: key.algorithm(),
            family: key.family(),
            profile: key.profile(),
            caps,
            key_mode: key.key_mode(),
            abi: 2,
            data_hash: code.data_hash,
            sha512: code.sha512,
            key: key.key_material(),
            aux: key.aux(),
        }
    }

    /// Structurally valid P-256 entry: 65-byte uncompressed SEC1 (0x04 prefix), 64-byte aux.
    pub fn p256(slot: u16, caps: u16) -> Self {
        let (data_hash, sha512_) = Self::code(b"p256-verifier");
        let mut key = vec![0x04];
        key.extend(sha512(&[b"p256-xy", &slot.to_le_bytes()]));
        RawEntry {
            slot,
            weight: 1,
            algorithm: ALG_P256,
            family: 1,
            profile: 1,
            caps,
            key_mode: 1,
            abi: 2,
            data_hash,
            sha512: sha512_,
            key,
            aux: sha512(&[b"rp||origin"]).to_vec(),
        }
    }

    /// Structurally valid ML-DSA entry: 64-byte SHA-512 commitment, empty aux.
    pub fn mldsa(slot: u16, algorithm: u32, caps: u16) -> Self {
        let (data_hash, sha512_) = Self::code(b"mldsa-verifier");
        RawEntry {
            slot,
            weight: 1,
            algorithm,
            family: 2,
            profile: 1,
            caps,
            key_mode: 2,
            abi: 2,
            data_hash,
            sha512: sha512_,
            key: sha512(&[b"mldsa-commitment", &algorithm.to_le_bytes(), &slot.to_le_bytes()]).to_vec(),
            aux: Vec::new(),
        }
    }

    /// Structurally valid SLH-DSA entry: full public key of the suite's length, aux = suite, 0.
    pub fn slh(slot: u16, suite: u8, pk_len: usize, caps: u16) -> Self {
        let (data_hash, sha512_) = Self::code(b"slh-verifier");
        RawEntry {
            slot,
            weight: 1,
            algorithm: ALG_SLHDSA,
            family: 3,
            profile: 1,
            caps,
            key_mode: 1,
            abi: 2,
            data_hash,
            sha512: sha512_,
            key: sha512(&[b"slh-pk", &[suite], &slot.to_le_bytes()])[..pk_len].to_vec(),
            aux: vec![suite, 0],
        }
    }
}

/// (family, reserved, minimum weight)
pub type RawReq = (u16, u16, u32);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawPolicy {
    pub op: u8,
    pub flags: u8,
    pub min_total: u32,
    pub min_distinct: u16,
    pub reserved: u32,
    pub reqs: Vec<RawReq>,
    /// Override of the declared entry length (default 16 + 8n).
    pub len: Option<u16>,
    /// Override of the declared requirement count (default n).
    pub count: Option<u16>,
}

impl RawPolicy {
    pub fn new(op: u8, min_total: u32, min_distinct: u16, reqs: &[(u16, u32)]) -> Self {
        RawPolicy {
            op,
            flags: 0,
            min_total,
            min_distinct,
            reserved: 0,
            reqs: reqs.iter().map(|&(f, w)| (f, 0, w)).collect(),
            len: None,
            count: None,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let n = self.reqs.len();
        let mut b = Vec::new();
        b.extend(self.len.unwrap_or((16 + 8 * n) as u16).to_le_bytes());
        b.push(self.op);
        b.push(self.flags);
        b.extend(self.min_total.to_le_bytes());
        b.extend(self.min_distinct.to_le_bytes());
        b.extend(self.count.unwrap_or(n as u16).to_le_bytes());
        b.extend(self.reserved.to_le_bytes());
        for &(f, r, w) in &self.reqs {
            b.extend(f.to_le_bytes());
            b.extend(r.to_le_bytes());
            b.extend(w.to_le_bytes());
        }
        b
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawFloor {
    pub len: u16,
    pub version: u8,
    pub flags: u8,
    pub min_pq: u16,
    pub family_count: u16,
    pub mask: u32,
    pub reserved: u32,
}

impl RawFloor {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(self.len.to_le_bytes());
        b.push(self.version);
        b.push(self.flags);
        b.extend(self.min_pq.to_le_bytes());
        b.extend(self.family_count.to_le_bytes());
        b.extend(self.mask.to_le_bytes());
        b.extend(self.reserved.to_le_bytes());
        assert_eq!(b.len(), 16);
        b
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawPending {
    pub nonce: u64,
    pub required_since: u64,
    pub initiating: u64,
    pub commitment: [u8; 64],
    pub reserved: u64,
}

impl RawPending {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(self.nonce.to_le_bytes());
        b.extend(self.required_since.to_le_bytes());
        b.extend(self.initiating.to_le_bytes());
        b.extend(self.commitment);
        b.extend(self.reserved.to_le_bytes());
        assert_eq!(b.len(), 96);
        b
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawState {
    pub magic: [u8; 4],
    pub version: u8,
    pub status: u8,
    pub header_len: u16,
    pub sequence: u64,
    pub flags: u32,
    pub floor_len_field: u16,
    pub digest_profile: u16,
    pub reserved: u32,
    pub delay: u64,
    pub floor: RawFloor,
    pub entries: Vec<RawEntry>,
    pub policies: Vec<RawPolicy>,
    pub pending: Option<RawPending>,
    // Overrides of derived header fields. None = computed from content.
    pub auth_count: Option<u16>,
    pub policy_count: Option<u16>,
    pub auth_len: Option<u32>,
    pub policy_len: Option<u32>,
    pub pending_len: Option<u32>,
    pub total: Option<u32>,
}

pub const OPS_NO_RECOVERY: [u8; 4] = [1, 2, 6, 7];
pub const OPS_RECOVERY: [u8; 7] = [1, 2, 3, 4, 5, 6, 7];

pub fn enabled_ops(recovery: bool) -> &'static [u8] {
    if recovery {
        &OPS_RECOVERY
    } else {
        &OPS_NO_RECOVERY
    }
}

pub fn mask_of(recovery: bool) -> u32 {
    enabled_ops(recovery).iter().map(|op| 1u32 << (op - 1)).sum()
}

/// Demo delay used for recovery-enabled baselines.
pub const DELAY: u64 = 6;

impl RawState {
    /// ACTIVE state, sequence 0, given entries, one identical policy per enabled op.
    /// `recovery = Some(delay)` enables recovery (7 policies, mask 0x7f).
    pub fn new(
        recovery: Option<u64>,
        floor_min_pq: u16,
        entries: Vec<RawEntry>,
        min_total: u32,
        min_distinct: u16,
        reqs: &[(u16, u32)],
    ) -> Self {
        let rec = recovery.is_some();
        RawState {
            magic: *b"CKAS",
            version: 2,
            status: 0,
            header_len: 56,
            sequence: 0,
            flags: rec as u32,
            floor_len_field: 16,
            digest_profile: 1,
            reserved: 0,
            delay: recovery.unwrap_or(0),
            floor: RawFloor {
                len: 16,
                version: 2,
                flags: 0,
                min_pq: floor_min_pq,
                family_count: 0,
                mask: mask_of(rec),
                reserved: 0,
            },
            entries,
            policies: enabled_ops(rec)
                .iter()
                .map(|&op| RawPolicy::new(op, min_total, min_distinct, reqs))
                .collect(),
            pending: None,
            auth_count: None,
            policy_count: None,
            auth_len: None,
            policy_len: None,
            pending_len: None,
            total: None,
        }
    }

    /// The "balanced" dual-PQ account: slot 1 lattice (family 2), slot 2 stateless hash
    /// (family 3), weight 1 each, all enabled capabilities, every policy
    /// total>=2, distinct>=2, lattice>=1 AND hash>=1, floor 2.
    pub fn dual(recovery: Option<u64>) -> Self {
        let caps = mask_of(recovery.is_some()) as u16;
        Self::new(
            recovery,
            2,
            vec![RawEntry::custom(1, 1, 2, caps), RawEntry::custom(2, 2, 3, caps)],
            2,
            2,
            &[(2, 1), (3, 1)],
        )
    }

    /// `dual` plus one more entry in slot 3. The first two entries alone satisfy every
    /// policy, so slot 3 can be made arbitrarily strange without tripping a policy rule.
    pub fn dual_plus(recovery: Option<u64>, mut third: RawEntry) -> Self {
        let mut s = Self::dual(recovery);
        third.slot = 3;
        s.entries.push(third);
        s
    }

    pub fn recovery_enabled(&self) -> bool {
        self.flags & 1 != 0
    }

    pub fn at(mut self, sequence: u64) -> Self {
        self.sequence = sequence;
        if let Some(p) = &mut self.pending {
            p.nonce = sequence;
            p.initiating = sequence.wrapping_sub(1);
        }
        self
    }

    /// Same configuration, PENDING, with a canonical pending record for `self.sequence`.
    pub fn into_pending(mut self, commitment: [u8; 64]) -> Self {
        self.status = 1;
        self.pending = Some(RawPending {
            nonce: self.sequence,
            required_since: 0x8000_0000_0000_0000 | self.delay,
            initiating: self.sequence.wrapping_sub(1),
            commitment,
            reserved: 0,
        });
        self
    }

    /// Same configuration, ACTIVE, no pending record.
    pub fn into_active(mut self) -> Self {
        self.status = 0;
        self.pending = None;
        self
    }

    pub fn policy_mut(&mut self, op: u8) -> &mut RawPolicy {
        self.policies.iter_mut().find(|p| p.op == op).expect("policy for op")
    }

    pub fn entry_mut(&mut self, slot: u16) -> &mut RawEntry {
        self.entries.iter_mut().find(|e| e.slot == slot).expect("entry for slot")
    }

    pub fn auth_bytes(&self) -> Vec<u8> {
        self.entries.iter().flat_map(|e| e.to_bytes()).collect()
    }
    pub fn policy_bytes(&self) -> Vec<u8> {
        self.policies.iter().flat_map(|p| p.to_bytes()).collect()
    }
    pub fn pending_bytes(&self) -> Vec<u8> {
        self.pending.as_ref().map(|p| p.to_bytes()).unwrap_or_default()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let auth = self.auth_bytes();
        let policies = self.policy_bytes();
        let pending = self.pending_bytes();
        let total = 56 + 16 + auth.len() + policies.len() + pending.len();
        let mut b = Vec::with_capacity(total);
        b.extend(self.magic);
        b.push(self.version);
        b.push(self.status);
        b.extend(self.header_len.to_le_bytes());
        b.extend(self.sequence.to_le_bytes());
        b.extend(self.flags.to_le_bytes());
        b.extend(self.auth_count.unwrap_or(self.entries.len() as u16).to_le_bytes());
        b.extend(self.policy_count.unwrap_or(self.policies.len() as u16).to_le_bytes());
        b.extend(self.floor_len_field.to_le_bytes());
        b.extend(self.digest_profile.to_le_bytes());
        b.extend(self.auth_len.unwrap_or(auth.len() as u32).to_le_bytes());
        b.extend(self.policy_len.unwrap_or(policies.len() as u32).to_le_bytes());
        b.extend(self.pending_len.unwrap_or(pending.len() as u32).to_le_bytes());
        b.extend(self.total.unwrap_or(total as u32).to_le_bytes());
        b.extend(self.reserved.to_le_bytes());
        b.extend(self.delay.to_le_bytes());
        assert_eq!(b.len(), 56);
        b.extend(self.floor.to_bytes());
        b.extend(auth);
        b.extend(policies);
        b.extend(pending);
        b
    }

    /// Byte offset of entry `index` (0-based) inside the serialized state.
    pub fn entry_offset(&self, index: usize) -> usize {
        72 + self.entries[..index].iter().map(|e| e.to_bytes().len()).sum::<usize>()
    }
    /// Byte offset of policy `index` (0-based) inside the serialized state.
    pub fn policy_offset(&self, index: usize) -> usize {
        72 + self.auth_bytes().len()
            + self.policies[..index].iter().map(|p| p.to_bytes().len()).sum::<usize>()
    }
    pub fn pending_offset(&self) -> usize {
        72 + self.auth_bytes().len() + self.policy_bytes().len()
    }
}

pub fn parse_err(b: &[u8]) -> Option<Error> {
    State::parse(b).err()
}

/// Positive control: the bytes must parse.
#[track_caller]
pub fn assert_state_ok(b: &[u8]) {
    if let Err(e) = State::parse(b) {
        panic!("expected a valid state, got {e:?}");
    }
}

/// The bytes must be rejected with exactly `want`.
#[track_caller]
pub fn assert_state_err(b: &[u8], want: Error, what: &str) {
    match State::parse(b) {
        Ok(_) => panic!("{what}: accepted, expected {want:?}"),
        Err(e) => assert_eq!(e, want, "{what}"),
    }
}

/// A nonzero 64-byte value usable as a pending commitment.
pub fn some_commitment() -> [u8; 64] {
    sha512(&[b"some proposal"])
}

/// Independent recomputation of the recovery proposal commitment (CONSENSUS §5).
pub fn proposal_commitment(final_state: &[u8]) -> [u8; 64] {
    sha512(&[b"CKB_ACCOUNT_RECOVERY_PROPOSAL_V2", final_state])
}
