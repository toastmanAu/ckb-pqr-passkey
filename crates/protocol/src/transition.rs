//! Operation-specific mutation rules (spec/CONSENSUS.md §5) and authorization.
//!
//! `check_transition` answers two questions at once: is `new` a permitted successor of
//! `old` under `op`, and which successor slots must prove possession. Returning both
//! from one function keeps the "what changed" computation in a single place.

use crate::consts::*;
use crate::error::{Error, Result};
use crate::state::{policy_satisfied, Entry, State};
use crate::transcript::recovery_commitment;

/// Slots of the successor state that require an enrollment proof, ascending.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EnrollSet {
    slots: [u16; MAX_AUTHENTICATORS],
    len: usize,
}

impl EnrollSet {
    fn push(&mut self, slot: u16) -> Result<()> {
        if self.len == MAX_AUTHENTICATORS {
            return Err(Error::LengthOverflow);
        }
        self.slots[self.len] = slot;
        self.len += 1;
        Ok(())
    }
    pub fn as_slice(&self) -> &[u16] {
        &self.slots[..self.len]
    }
}

/// Every slot of a genesis state enrolls.
pub fn genesis_enrollment(state: &State<'_>) -> Result<EnrollSet> {
    let mut set = EnrollSet::default();
    for e in state.entries() {
        set.push(e.slot)?;
    }
    Ok(set)
}

/// New or changed = no predecessor slot, or the entire canonical entry bytes differ.
fn changed_entries(old: &State<'_>, new: &State<'_>) -> Result<EnrollSet> {
    let mut set = EnrollSet::default();
    for e in new.entries() {
        match old.entry_by_slot(e.slot) {
            Some(o) if o.raw == e.raw => {}
            _ => set.push(e.slot)?,
        }
    }
    Ok(set)
}

fn same_slots(old: &State<'_>, new: &State<'_>) -> Result<()> {
    if old.auth_count() != new.auth_count() {
        return Err(Error::TransitionMutation);
    }
    if old.entries().zip(new.entries()).any(|(a, b)| a.slot != b.slot) {
        return Err(Error::TransitionMutation);
    }
    Ok(())
}

fn rotate_entry_ok(a: &Entry<'_>, b: &Entry<'_>) -> bool {
    // Whole 120-byte header (lengths, slot, weight, algorithm, family, profile,
    // capabilities, key mode, ABI, verifier commitments) and aux are frozen.
    a.raw[..ENTRY_HEADER_LEN] == b.raw[..ENTRY_HEADER_LEN] && a.aux == b.aux
}

fn verifier_upgrade_entry_ok(a: &Entry<'_>, b: &Entry<'_>) -> bool {
    let frozen = a.slot == b.slot
        && a.weight == b.weight
        && a.algorithm == b.algorithm
        && a.family == b.family
        && a.capabilities == b.capabilities
        && a.key_mode == b.key_mode
        && a.key == b.key;
    // Known algorithms have one fixed profile, and their aux selects semantics (SLH
    // suite, WebAuthn RP/origin), so neither may move. Custom algorithms may change
    // profile and aux together with the code that interprets them.
    let compatible = a.algorithm >= ALG_CUSTOM_MIN || (a.profile == b.profile && a.aux == b.aux);
    frozen && compatible
}

/// Header bytes that every in-place ACTIVE->ACTIVE operation must leave untouched.
/// 0..8 magic/version/status/header length, 16..28 flags/counts/floor len/digest
/// profile, 32..40 policy and pending lengths, 44..56 reserved and recovery delay.
fn header_frozen(old: &[u8], new: &[u8], allow_auth_len_change: bool) -> bool {
    old[0..8] == new[0..8]
        && old[16..28] == new[16..28]
        && old[32..40] == new[32..40]
        && old[44..56] == new[44..56]
        && (allow_auth_len_change || (old[28..32] == new[28..32] && old[40..44] == new[40..44]))
}

pub fn check_transition(op: u8, old: &State<'_>, new: &State<'_>) -> Result<EnrollSet> {
    let next = old
        .sequence
        .checked_add(1)
        .ok_or(Error::SequenceExhausted)?;
    if new.sequence != next {
        return Err(Error::TransitionSequence);
    }
    // The floor can never decrease, whatever the operation.
    if new.floor_min_pq < old.floor_min_pq {
        return Err(Error::FloorDecreased);
    }
    match op {
        OP_ROTATE => {
            require_status(old, STATUS_ACTIVE)?;
            require_status(new, STATUS_ACTIVE)?;
            same_slots(old, new)?;
            if !header_frozen(old.bytes, new.bytes, false)
                || old.floor_bytes() != new.floor_bytes()
                || old.policy_bytes() != new.policy_bytes()
                || !old.entries().zip(new.entries()).all(|(a, b)| rotate_entry_ok(&a, &b))
            {
                return Err(Error::TransitionMutation);
            }
            changed_entries(old, new)
        }
        OP_VERIFIER_UPGRADE => {
            require_status(old, STATUS_ACTIVE)?;
            require_status(new, STATUS_ACTIVE)?;
            same_slots(old, new)?;
            if !header_frozen(old.bytes, new.bytes, true)
                || old.floor_bytes() != new.floor_bytes()
                || old.policy_bytes() != new.policy_bytes()
                || !old
                    .entries()
                    .zip(new.entries())
                    .all(|(a, b)| verifier_upgrade_entry_ok(&a, &b))
            {
                return Err(Error::TransitionMutation);
            }
            changed_entries(old, new)
        }
        OP_POLICY_UPGRADE => {
            require_status(old, STATUS_ACTIVE)?;
            require_status(new, STATUS_ACTIVE)?;
            changed_entries(old, new)
        }
        OP_RECOVERY_INIT => {
            require_status(old, STATUS_ACTIVE)?;
            require_status(new, STATUS_PENDING)?;
            if !old.recovery_enabled {
                return Err(Error::OperationNotAllowed);
            }
            if old.sequence > u64::MAX - 2 {
                return Err(Error::SequenceExhausted);
            }
            if !pending_wraps_active(new, old) {
                return Err(Error::TransitionMutation);
            }
            Ok(EnrollSet::default())
        }
        OP_RECOVERY_CANCEL => {
            require_status(old, STATUS_PENDING)?;
            require_status(new, STATUS_ACTIVE)?;
            if !pending_wraps_active(old, new) {
                return Err(Error::TransitionMutation);
            }
            Ok(EnrollSet::default())
        }
        OP_RECOVERY_FINALIZE => {
            require_status(old, STATUS_PENDING)?;
            require_status(new, STATUS_ACTIVE)?;
            let pending = old.pending.ok_or(Error::TransitionStatus)?;
            if recovery_commitment(new.bytes)[..] != *pending.commitment {
                return Err(Error::RecoveryCommitment);
            }
            changed_entries(old, new)
        }
        _ => Err(Error::OperationNotAllowed),
    }
}

fn require_status(s: &State<'_>, status: u8) -> Result<()> {
    if s.status == status {
        Ok(())
    } else {
        Err(Error::TransitionStatus)
    }
}

/// True iff `pending` is exactly `active` with status PENDING and a 96-byte record
/// appended (sequence aside). Used in both directions: INIT (active -> pending) and
/// CANCEL (pending -> active). The record's own fields were validated by State::parse.
fn pending_wraps_active(pending: &State<'_>, active: &State<'_>) -> bool {
    let p = pending.bytes;
    let a = active.bytes;
    p.len() == a.len() + PENDING_LEN
        && p[0..5] == a[0..5]
        && p[6..8] == a[6..8]
        && p[16..36] == a[16..36]
        && p[44..56] == a[44..56]
        && p[STATE_HEADER_LEN..a.len()] == a[STATE_HEADER_LEN..]
}

/// Which state statuses may an operation start from.
pub fn operation_allowed(op: u8, state: &State<'_>) -> bool {
    match (op, state.status) {
        (OP_SPEND, _) => true,
        (OP_ROTATE | OP_VERIFIER_UPGRADE | OP_POLICY_UPGRADE, STATUS_ACTIVE) => true,
        (OP_RECOVERY_INIT, STATUS_ACTIVE) => state.recovery_enabled,
        (OP_RECOVERY_CANCEL | OP_RECOVERY_FINALIZE, STATUS_PENDING) => true,
        _ => false,
    }
}

/// Authorization of `op` under the CURRENT state by the slots whose proofs verified.
/// `proven` must be strictly ascending (the witness parser guarantees it). Every slot
/// must exist and be eligible: a surplus or ineligible proof rejects the transaction.
pub fn check_authorization(state: &State<'_>, op: u8, proven: &[u16]) -> Result<()> {
    if !operation_allowed(op, state) {
        return Err(Error::OperationNotAllowed);
    }
    let policy = state.policy(op).ok_or(Error::OperationNotAllowed)?;
    if proven.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Error::WitnessProofOrder);
    }
    for &slot in proven {
        let e = state.entry_by_slot(slot).ok_or(Error::UnknownSlot)?;
        if !e.eligible_for(op) {
            return Err(Error::SlotNotEligible);
        }
    }
    let signers = state.entries().filter(|e| proven.contains(&e.slot));
    if policy_satisfied(&policy, signers)? {
        Ok(())
    } else {
        Err(Error::PolicyNotMet)
    }
}

/// `since` rule for the state input of a management operation.
pub fn check_state_since(op: u8, old: &State<'_>, since: u64) -> Result<()> {
    if op != OP_RECOVERY_FINALIZE {
        return if since == 0 {
            Ok(())
        } else {
            Err(Error::SinceInvalid)
        };
    }
    // Relative block number: high byte exactly 0x80, value in the low 56 bits.
    if since >> 56 != 0x80 {
        return Err(Error::SinceInvalid);
    }
    if since & MAX_RECOVERY_DELAY < old.recovery_delay_blocks {
        return Err(Error::SinceImmature);
    }
    Ok(())
}
