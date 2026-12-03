//! State type role: singleton genesis and structural transition checks.

use crate::{sys, tx::TxShape, verify, NETWORK_DOMAIN};
use ckb_std::ckb_constants::{CellField, Source};
use qa_protocol::{
    consts::*,
    script::{account_lock_script, creation_id, ScriptView},
    state::State,
    transcript::{enrollment_digest, AuthPrefix},
    transition::genesis_enrollment,
    witness::Witness,
    Error, Result,
};

pub fn run(
    script: &[u8],
    script_hash: &[u8; 32],
    view: &ScriptView<'_>,
    creation: &[u8],
) -> Result<()> {
    let n_in = sys::count_cells(Source::GroupInput)?;
    let n_out = sys::count_cells(Source::GroupOutput)?;
    // Actual role check: every group cell must carry this script as its TYPE. When
    // this script is (mis)used as a lock, group cells are selected by lock instead.
    for i in 0..n_in {
        require_type(i, Source::GroupInput, script)?;
    }
    for i in 0..n_out {
        require_type(i, Source::GroupOutput, script)?;
    }
    // account_id = H256(packed type script) = this script's hash.
    let expected_lock = account_lock_script(view.code_hash, script_hash)?;
    match (n_in, n_out) {
        (0, 1) => genesis(script, script_hash, creation, &expected_lock),
        (1, 1) => transition(&expected_lock),
        // Includes (1, 0): no state destruction in v1.
        _ => Err(Error::GroupShape),
    }
}

fn require_type(index: usize, source: Source, script: &[u8]) -> Result<()> {
    match sys::cell_field_eq(index, source, CellField::Type, script)? {
        Some(true) => Ok(()),
        _ => Err(Error::RoleConfusion),
    }
}

fn require_lock(index: usize, source: Source, lock: &[u8]) -> Result<()> {
    match sys::cell_field_eq(index, source, CellField::Lock, lock)? {
        Some(true) => Ok(()),
        _ => Err(Error::StateLockMismatch),
    }
}

/// Global index of the single output carrying this type script.
fn state_output_index(script_hash: &[u8; 32]) -> Result<usize> {
    let mut found = None;
    let mut i = 0usize;
    while let Some(eq) = sys::cell_field_eq(i, Source::Output, CellField::TypeHash, script_hash)? {
        if eq {
            if found.is_some() {
                return Err(Error::StateCellCount);
            }
            found = Some(i);
        }
        i += 1;
    }
    found.ok_or(Error::StateCellCount)
}

fn genesis(
    script: &[u8],
    script_hash: &[u8; 32],
    creation: &[u8],
    expected_lock: &[u8],
) -> Result<()> {
    let out_index = state_output_index(script_hash)?;
    let first_input = sys::packed_input(0)?;
    if creation_id(&first_input, out_index as u64)?[..] != *creation {
        return Err(Error::CreationId);
    }
    require_lock(0, Source::GroupOutput, expected_lock)?;

    let data = sys::load_cell_data(0, Source::GroupOutput, MAX_STATE_LEN)?;
    let state = State::parse(&data)?;
    if !state.is_active() || state.sequence != 0 {
        return Err(Error::TransitionStatus);
    }

    let shape = TxShape::load()?;
    // Dedicated raw AccountWitnessV2 at input_count + state output index.
    let witness_index = shape
        .input_count
        .checked_add(out_index)
        .ok_or(Error::LengthOverflow)?;
    let witness_bytes = sys::load_witness(witness_index, MAX_WITNESS_ENVELOPE_LEN)?;
    let witness = Witness::parse(&witness_bytes)?;
    if witness.operation != OP_CREATE {
        return Err(Error::WitnessOperation);
    }
    if witness.sequence != 0 {
        return Err(Error::SequenceMismatch);
    }
    if witness.auth_count() != 0 {
        return Err(Error::UnexpectedProofs);
    }
    let required = genesis_enrollment(&state)?;
    if !witness
        .enroll_proofs()
        .map(|p| p.slot)
        .eq(required.as_slice().iter().copied())
    {
        return Err(Error::EnrollmentSetMismatch);
    }

    let root = shape.finish_creation(
        AuthPrefix {
            network: &NETWORK_DOMAIN,
            account_id: script_hash,
            lock_script: expected_lock,
            operation: OP_CREATE,
            type_script: script,
            sequence: 0,
            state: &[],
        }
        .start()?,
        out_index as u64,
    )?;

    let mut cache = verify::CodeCache::default();
    for proof in witness.enroll_proofs() {
        let entry = state
            .entry_by_slot(proof.slot)
            .ok_or(Error::EnrollmentSetMismatch)?;
        let digest = enrollment_digest(&NETWORK_DOMAIN, script_hash, &root, 0, &data, proof.slot)?;
        verify::verify_proof(&entry, OP_CREATE, true, &digest, proof.bytes, &mut cache)?;
    }
    Ok(())
}

/// The lock role (mandatory on the predecessor) authorizes and checks the operation.
/// The type role independently pins identity, capacity, sequence and structural
/// validity, so a transition cannot escape them whatever the witness says.
fn transition(expected_lock: &[u8]) -> Result<()> {
    require_lock(0, Source::GroupInput, expected_lock)?;
    require_lock(0, Source::GroupOutput, expected_lock)?;
    if sys::cell_capacity(0, Source::GroupOutput)? < sys::cell_capacity(0, Source::GroupInput)? {
        return Err(Error::CapacityDecreased);
    }
    let old_data = sys::load_cell_data(0, Source::GroupInput, MAX_STATE_LEN)?;
    let new_data = sys::load_cell_data(0, Source::GroupOutput, MAX_STATE_LEN)?;
    let old = State::parse(&old_data)?;
    let new = State::parse(&new_data)?;
    let next = old
        .sequence
        .checked_add(1)
        .ok_or(Error::SequenceExhausted)?;
    if new.sequence != next {
        return Err(Error::TransitionSequence);
    }
    if new.floor_min_pq < old.floor_min_pq {
        return Err(Error::FloorDecreased);
    }
    Ok(())
}
