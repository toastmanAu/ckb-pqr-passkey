//! AccountStateV2: zero-copy, fully validating parser.
//!
//! `State::parse` either returns a state for which EVERY structural rule in
//! spec/CONSENSUS.md §4 and §10 holds, or an error. There is no partially validated
//! state: callers never see bytes that were not checked.

use crate::consts::*;
use crate::error::{Error, Result};
use crate::rd::{u16_at, u32_at, u64_at};

#[derive(Clone, Copy, Debug)]
pub struct Entry<'a> {
    /// Entire canonical entry bytes (header, key material, aux).
    pub raw: &'a [u8],
    pub slot: u16,
    pub weight: u16,
    pub algorithm: u32,
    pub family: u16,
    pub profile: u16,
    pub capabilities: u16,
    pub key_mode: u8,
    pub code_data_hash: &'a [u8],
    pub code_sha512: &'a [u8],
    pub key: &'a [u8],
    pub aux: &'a [u8],
}

impl Entry<'_> {
    #[inline]
    pub fn eligible_for(&self, op: u8) -> bool {
        (1..=7).contains(&op) && self.capabilities & (1 << (op - 1)) != 0
    }
    #[inline]
    pub fn is_pq(&self) -> bool {
        family_is_pq(self.family)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Policy<'a> {
    pub op: u8,
    pub min_total_weight: u32,
    pub min_distinct_pq: u16,
    /// n * 8 bytes: family u16, zero u16, min weight u32.
    reqs: &'a [u8],
}

impl<'a> Policy<'a> {
    pub fn requirements(&self) -> impl Iterator<Item = (u16, u32)> + 'a {
        let reqs = self.reqs;
        (0..reqs.len() / POLICY_REQ_LEN).map(move |i| {
            let o = i * POLICY_REQ_LEN;
            // Offsets were bounds-checked when the policy was parsed.
            (
                u16::from_le_bytes([reqs[o], reqs[o + 1]]),
                u32::from_le_bytes([reqs[o + 4], reqs[o + 5], reqs[o + 6], reqs[o + 7]]),
            )
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Pending<'a> {
    pub nonce: u64,
    pub required_since: u64,
    pub initiating_sequence: u64,
    pub commitment: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct State<'a> {
    pub bytes: &'a [u8],
    pub status: u8,
    pub sequence: u64,
    pub recovery_enabled: bool,
    pub recovery_delay_blocks: u64,
    pub floor_min_pq: u16,
    pub enabled_mask: u32,
    auth_count: usize,
    policy_count: usize,
    auth: &'a [u8],
    policies: &'a [u8],
    pub pending: Option<Pending<'a>>,
}

#[inline]
pub fn family_is_valid(f: u16) -> bool {
    (FAMILY_CLASSICAL..=FAMILY_KNOWN_MAX).contains(&f)
        || (FAMILY_CUSTOM_MIN..=FAMILY_CUSTOM_MAX).contains(&f)
}

#[inline]
pub fn family_is_pq(f: u16) -> bool {
    family_is_valid(f) && f != FAMILY_CLASSICAL
}

pub fn slh_suite(id: u8) -> Option<(usize, usize)> {
    SLH_SUITES
        .iter()
        .find(|s| s.0 == id)
        .map(|s| (s.1, s.2))
}

pub fn mldsa_sizes(alg: u32) -> Option<(usize, usize)> {
    MLDSA_SIZES
        .iter()
        .find(|s| s.0 == alg)
        .map(|s| (s.1, s.2))
}

fn parse_entry(b: &[u8], enabled_mask: u32) -> Result<Entry<'_>> {
    if b.len() < ENTRY_HEADER_LEN {
        return Err(Error::EntryMalformed);
    }
    let len = u32_at(b, 0)? as usize;
    let key_len = u16_at(b, 20)? as usize;
    let aux_len = u16_at(b, 22)? as usize;
    if key_len > MAX_KEY_LEN || aux_len > MAX_AUX_LEN {
        return Err(Error::EntryMalformed);
    }
    // Bounded by the checks above, cannot overflow usize.
    if len != ENTRY_HEADER_LEN + key_len + aux_len || len > b.len() {
        return Err(Error::EntryMalformed);
    }
    let e = Entry {
        raw: &b[..len],
        slot: u16_at(b, 4)?,
        weight: u16_at(b, 6)?,
        algorithm: u32_at(b, 8)?,
        family: u16_at(b, 12)?,
        profile: u16_at(b, 14)?,
        capabilities: u16_at(b, 16)?,
        key_mode: b[18],
        code_data_hash: &b[24..56],
        code_sha512: &b[56..120],
        key: &b[ENTRY_HEADER_LEN..ENTRY_HEADER_LEN + key_len],
        aux: &b[ENTRY_HEADER_LEN + key_len..len],
    };
    if e.slot == 0 || e.weight == 0 || b[19] != ABI_VERSION {
        return Err(Error::EntryMalformed);
    }
    if e.capabilities == 0 || (e.capabilities as u32) & !enabled_mask != 0 {
        return Err(Error::EntryCapabilities);
    }
    check_algorithm(&e)?;
    Ok(e)
}

/// Known algorithm IDs use the prescribed family, key mode, key and aux layout and
/// profile. Custom IDs use the fixed SHA-512 commitment. Everything else rejects.
fn check_algorithm(e: &Entry<'_>) -> Result<()> {
    match e.algorithm {
        ALG_P256 => {
            if e.family != FAMILY_CLASSICAL {
                return Err(Error::EntryFamily);
            }
            if e.profile != PROFILE_V1 || e.key_mode != KEY_MODE_FULL {
                return Err(Error::EntryAlgorithm);
            }
            if e.key.len() != 65 || e.key[0] != 0x04 {
                return Err(Error::EntryKey);
            }
            if e.aux.len() != 64 {
                return Err(Error::EntryAux);
            }
        }
        ALG_MLDSA44 | ALG_MLDSA65 | ALG_MLDSA87 => {
            if e.family != FAMILY_LATTICE {
                return Err(Error::EntryFamily);
            }
            if e.profile != PROFILE_V1 || e.key_mode != KEY_MODE_SHA512 {
                return Err(Error::EntryAlgorithm);
            }
            if e.key.len() != 64 {
                return Err(Error::EntryKey);
            }
            if !e.aux.is_empty() {
                return Err(Error::EntryAux);
            }
        }
        ALG_SLHDSA => {
            if e.family != FAMILY_STATELESS_HASH {
                return Err(Error::EntryFamily);
            }
            if e.profile != PROFILE_V1 || e.key_mode != KEY_MODE_FULL {
                return Err(Error::EntryAlgorithm);
            }
            if e.aux.len() != 2 || e.aux[1] != 0 {
                return Err(Error::EntryAux);
            }
            let (pk_len, _) = slh_suite(e.aux[0]).ok_or(Error::EntryAux)?;
            if e.key.len() != pk_len {
                return Err(Error::EntryKey);
            }
        }
        a if a >= ALG_CUSTOM_MIN => {
            if !family_is_valid(e.family) {
                return Err(Error::EntryFamily);
            }
            if e.profile == 0 || e.key_mode != KEY_MODE_SHA512 {
                return Err(Error::EntryAlgorithm);
            }
            if e.key.len() != 64 {
                return Err(Error::EntryKey);
            }
        }
        _ => return Err(Error::EntryAlgorithm),
    }
    Ok(())
}

fn parse_policy(b: &[u8]) -> Result<(Policy<'_>, usize)> {
    if b.len() < POLICY_HEADER_LEN {
        return Err(Error::PolicyMalformed);
    }
    let len = u16_at(b, 0)? as usize;
    let n = u16_at(b, 10)? as usize;
    if n > MAX_FAMILY_REQS || len != POLICY_HEADER_LEN + POLICY_REQ_LEN * n || len > b.len() {
        return Err(Error::PolicyMalformed);
    }
    let p = Policy {
        op: b[2],
        min_total_weight: u32_at(b, 4)?,
        min_distinct_pq: u16_at(b, 8)?,
        reqs: &b[POLICY_HEADER_LEN..len],
    };
    if b[3] != 0 || p.min_total_weight == 0 || u32_at(b, 12)? != 0 {
        return Err(Error::PolicyMalformed);
    }
    let mut prev: Option<u16> = None;
    for i in 0..n {
        let o = POLICY_HEADER_LEN + i * POLICY_REQ_LEN;
        let fam = u16_at(b, o)?;
        if u16_at(b, o + 2)? != 0 || u32_at(b, o + 4)? == 0 || !family_is_valid(fam) {
            return Err(Error::PolicyRequirement);
        }
        if prev.is_some_and(|p| p >= fam) {
            return Err(Error::PolicyRequirement);
        }
        prev = Some(fam);
    }
    Ok((p, len))
}

/// Does `signers` satisfy `policy`? Used both for structural satisfiability (all
/// eligible slots) and for real authorization (the proven slots only).
pub fn policy_satisfied<'a>(
    policy: &Policy<'_>,
    signers: impl Iterator<Item = Entry<'a>> + Clone,
) -> Result<bool> {
    let mut total: u32 = 0;
    let mut pq = [0u16; MAX_AUTHENTICATORS];
    let mut pq_n = 0usize;
    for e in signers.clone() {
        total = total
            .checked_add(e.weight as u32)
            .ok_or(Error::LengthOverflow)?;
        if e.is_pq() && !pq[..pq_n].contains(&e.family) {
            if pq_n == MAX_AUTHENTICATORS {
                return Err(Error::LengthOverflow);
            }
            pq[pq_n] = e.family;
            pq_n += 1;
        }
    }
    if total < policy.min_total_weight || (pq_n as u32) < policy.min_distinct_pq as u32 {
        return Ok(false);
    }
    for (fam, min) in policy.requirements() {
        let mut w: u32 = 0;
        for e in signers.clone().filter(|e| e.family == fam) {
            w = w.checked_add(e.weight as u32).ok_or(Error::LengthOverflow)?;
        }
        if w < min {
            return Ok(false);
        }
    }
    Ok(true)
}

impl<'a> State<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Self> {
        if b.len() < STATE_HEADER_LEN + FLOOR_LEN {
            return Err(Error::StateTruncated);
        }
        if b.len() > MAX_STATE_LEN {
            return Err(Error::TooLarge);
        }
        if &b[0..4] != STATE_MAGIC {
            return Err(Error::StateMagic);
        }
        if b[4] != STATE_VERSION {
            return Err(Error::StateVersion);
        }
        let status = b[5];
        if status != STATUS_ACTIVE && status != STATUS_PENDING {
            return Err(Error::StateStatus);
        }
        if u16_at(b, 6)? as usize != STATE_HEADER_LEN {
            return Err(Error::StateHeader);
        }
        let sequence = u64_at(b, 8)?;
        let flags = u32_at(b, 16)?;
        if flags & !STATE_FLAG_RECOVERY != 0 {
            return Err(Error::StateFlags);
        }
        let recovery_enabled = flags & STATE_FLAG_RECOVERY != 0;
        let auth_count = u16_at(b, 20)? as usize;
        let policy_count = u16_at(b, 22)? as usize;
        if auth_count == 0 || auth_count > MAX_AUTHENTICATORS {
            return Err(Error::StateCounts);
        }
        let (want_policies, enabled_mask) = if recovery_enabled {
            (7, MASK_RECOVERY)
        } else {
            (4, MASK_NO_RECOVERY)
        };
        if policy_count != want_policies {
            return Err(Error::StateCounts);
        }
        if u16_at(b, 24)? as usize != FLOOR_LEN || u16_at(b, 26)? != DIGEST_PROFILE_SHA512 {
            return Err(Error::StateHeader);
        }
        let auth_len = u32_at(b, 28)? as usize;
        let policy_len = u32_at(b, 32)? as usize;
        let pending_len = u32_at(b, 36)? as usize;
        let total = u32_at(b, 40)? as usize;
        if u32_at(b, 44)? != 0 {
            return Err(Error::StateReserved);
        }
        let delay = u64_at(b, 48)?;
        if total != b.len() {
            return Err(if total < b.len() {
                Error::StateTrailing
            } else {
                Error::StateLengths
            });
        }
        // Each section length is < 2^32 and usize is 64 bit on every supported target;
        // checked anyway so a 32-bit host (wasm32) cannot wrap.
        let expect = (STATE_HEADER_LEN + FLOOR_LEN)
            .checked_add(auth_len)
            .and_then(|v| v.checked_add(policy_len))
            .and_then(|v| v.checked_add(pending_len))
            .ok_or(Error::LengthOverflow)?;
        if expect != total {
            return Err(Error::StateLengths);
        }
        match (status, pending_len) {
            (STATUS_ACTIVE, 0) | (STATUS_PENDING, PENDING_LEN) => {}
            _ => return Err(Error::StateLengths),
        }
        if recovery_enabled {
            if delay == 0 || delay > MAX_RECOVERY_DELAY {
                return Err(Error::StateRecoveryConfig);
            }
        } else if delay != 0 || status != STATUS_ACTIVE {
            return Err(Error::StateRecoveryConfig);
        }

        // Floor
        let f = &b[STATE_HEADER_LEN..STATE_HEADER_LEN + FLOOR_LEN];
        let floor_min_pq = u16_at(f, 4)?;
        if u16_at(f, 0)? as usize != FLOOR_LEN
            || f[2] != FLOOR_VERSION
            || f[3] != 0
            || floor_min_pq > MAX_FLOOR_FAMILIES
            || u16_at(f, 6)? != 0
            || u32_at(f, 12)? != 0
        {
            return Err(Error::FloorMalformed);
        }
        if u32_at(f, 8)? != enabled_mask {
            return Err(Error::FloorMask);
        }

        let auth_start = STATE_HEADER_LEN + FLOOR_LEN;
        let auth = &b[auth_start..auth_start + auth_len];
        let policies = &b[auth_start + auth_len..auth_start + auth_len + policy_len];
        let pending_bytes = &b[auth_start + auth_len + policy_len..];

        let state = State {
            bytes: b,
            status,
            sequence,
            recovery_enabled,
            recovery_delay_blocks: delay,
            floor_min_pq,
            enabled_mask,
            auth_count,
            policy_count,
            auth,
            policies,
            pending: None,
        };
        state.validate_entries()?;
        state.validate_policies()?;
        let pending = if status == STATUS_PENDING {
            Some(Self::parse_pending(pending_bytes, sequence, delay)?)
        } else {
            None
        };
        Ok(State { pending, ..state })
    }

    fn validate_entries(&self) -> Result<()> {
        let mut off = 0usize;
        let mut prev_slot = 0u16;
        for _ in 0..self.auth_count {
            let e = parse_entry(&self.auth[off..], self.enabled_mask)?;
            if e.slot <= prev_slot {
                return Err(Error::EntryOrder);
            }
            prev_slot = e.slot;
            off += e.raw.len();
        }
        if off != self.auth.len() {
            return Err(Error::StateLengths);
        }
        // (algorithm, key material) unique across slots, whatever the verifier or aux.
        for (i, a) in self.entries().enumerate() {
            for c in self.entries().skip(i + 1) {
                if a.algorithm == c.algorithm && a.key == c.key {
                    return Err(Error::EntryDuplicateKey);
                }
            }
        }
        Ok(())
    }

    fn validate_policies(&self) -> Result<()> {
        const NO_RECOVERY: [u8; 4] = [OP_SPEND, OP_ROTATE, OP_VERIFIER_UPGRADE, OP_POLICY_UPGRADE];
        const RECOVERY: [u8; 7] = [1, 2, 3, 4, 5, 6, 7];
        let want: &[u8] = if self.recovery_enabled {
            &RECOVERY
        } else {
            &NO_RECOVERY
        };
        let mut off = 0usize;
        for &op in want {
            let (p, len) = parse_policy(&self.policies[off..])?;
            if p.op != op {
                return Err(Error::PolicySet);
            }
            if p.min_distinct_pq < self.floor_min_pq {
                return Err(Error::PolicyBelowFloor);
            }
            if !policy_satisfied(&p, self.entries().filter(|e| e.eligible_for(op)))? {
                return Err(Error::PolicyUnsatisfiable);
            }
            off += len;
        }
        if off != self.policies.len() {
            return Err(Error::StateLengths);
        }
        Ok(())
    }

    fn parse_pending(b: &'a [u8], sequence: u64, delay: u64) -> Result<Pending<'a>> {
        if b.len() != PENDING_LEN {
            return Err(Error::PendingMalformed);
        }
        let p = Pending {
            nonce: u64_at(b, 0)?,
            required_since: u64_at(b, 8)?,
            initiating_sequence: u64_at(b, 16)?,
            commitment: &b[24..88],
        };
        if p.nonce != sequence
            || p.required_since != SINCE_RELATIVE_BLOCKS | delay
            || sequence == 0
            || p.initiating_sequence != sequence - 1
            || p.commitment.iter().all(|&x| x == 0)
            || u64_at(b, 88)? != 0
        {
            return Err(Error::PendingMalformed);
        }
        Ok(p)
    }

    /// Entries in ascending slot order. The section was validated in `parse`, so the
    /// iterator cannot fail; a defensive stop is used instead of a panic.
    pub fn entries(&self) -> impl Iterator<Item = Entry<'a>> + Clone {
        let auth = self.auth;
        let mask = self.enabled_mask;
        let mut off = 0usize;
        (0..self.auth_count).map_while(move |_| {
            let e = parse_entry(auth.get(off..)?, mask).ok()?;
            off += e.raw.len();
            Some(e)
        })
    }

    pub fn auth_count(&self) -> usize {
        self.auth_count
    }

    pub fn entry_by_slot(&self, slot: u16) -> Option<Entry<'a>> {
        self.entries().find(|e| e.slot == slot)
    }

    pub fn policies(&self) -> impl Iterator<Item = Policy<'a>> + Clone {
        let policies = self.policies;
        let mut off = 0usize;
        (0..self.policy_count).map_while(move |_| {
            let (p, len) = parse_policy(policies.get(off..)?).ok()?;
            off += len;
            Some(p)
        })
    }

    pub fn policy(&self, op: u8) -> Option<Policy<'a>> {
        self.policies().find(|p| p.op == op)
    }

    pub fn floor_bytes(&self) -> &'a [u8] {
        &self.bytes[STATE_HEADER_LEN..STATE_HEADER_LEN + FLOOR_LEN]
    }
    pub fn auth_bytes(&self) -> &'a [u8] {
        self.auth
    }
    pub fn policy_bytes(&self) -> &'a [u8] {
        self.policies
    }
    /// floor || authenticators || policies (everything between header and pending).
    pub fn config_bytes(&self) -> &'a [u8] {
        let end = STATE_HEADER_LEN + FLOOR_LEN + self.auth.len() + self.policies.len();
        &self.bytes[STATE_HEADER_LEN..end]
    }
    pub fn is_active(&self) -> bool {
        self.status == STATUS_ACTIVE
    }
}
