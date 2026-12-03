//! Lock role: SPEND against a live state dep, or authorize one state transition.

use crate::{sys, tx::TxShape, verify, NETWORK_DOMAIN};
use alloc::vec::Vec;
use ckb_std::ckb_constants::{CellField, Source};
use qa_protocol::{
    consts::*,
    script::{role_of, Role, ScriptView},
    state::State,
    transcript::{enrollment_digest, AuthPrefix, Digest64},
    transition::{check_authorization, check_state_since, check_transition, operation_allowed},
    witness::{Witness, WitnessArgsView},
    Error, Result,
};

/// Indices of cells in `source` whose type hash equals the account id.
fn state_cells(source: Source, account_id: &[u8]) -> Result<Vec<usize>> {
    let mut found = Vec::new();
    let mut i = 0usize;
    while let Some(eq) = sys::cell_field_eq(i, source, CellField::TypeHash, account_id)? {
        if eq {
            found.push(i);
        }
        i += 1;
    }
    Ok(found)
}

/// Load and check the state cell's type script: same executable, data2, state-type
/// args. Its hash already equals account_id; this pins the remaining fields.
fn load_state_type(
    index: usize,
    source: Source,
    own: &ScriptView<'_>,
) -> Result<Vec<u8>> {
    let bytes = sys::load_cell_field(index, source, CellField::Type, TYPE_SCRIPT_LEN)?;
    let view = ScriptView::parse(&bytes).map_err(|_| Error::StateTypeMismatch)?;
    if view.code_hash != own.code_hash || view.hash_type != own.hash_type {
        return Err(Error::StateTypeMismatch);
    }
    match role_of(&view) {
        Ok(Role::StateType { .. }) => Ok(bytes),
        _ => Err(Error::StateTypeMismatch),
    }
}

fn require_lock(index: usize, source: Source, script: &[u8]) -> Result<()> {
    match sys::cell_field_eq(index, source, CellField::Lock, script)? {
        Some(true) => Ok(()),
        _ => Err(Error::StateLockMismatch),
    }
}

pub fn run(
    script: &[u8],
    script_hash: &[u8; 32],
    view: &ScriptView<'_>,
    account_id: &[u8],
) -> Result<()> {
    // Actual role: a lock group has at least one input, every group input carries this
    // script as its LOCK, and a lock group never has outputs.
    let n_group = sys::count_cells(Source::GroupInput)?;
    if n_group == 0 || sys::count_cells(Source::GroupOutput)? != 0 {
        return Err(Error::RoleConfusion);
    }
    for i in 0..n_group {
        if sys::cell_field_eq(i, Source::GroupInput, CellField::LockHash, script_hash)? != Some(true) {
            return Err(Error::RoleConfusion);
        }
    }
    // Global indices of the group, ascending.
    let mut group: Vec<usize> = Vec::with_capacity(n_group);
    let mut i = 0usize;
    while let Some(eq) = sys::cell_field_eq(i, Source::Input, CellField::LockHash, script_hash)? {
        if eq {
            group.push(i);
        }
        i += 1;
    }
    if group.len() != n_group {
        return Err(Error::RoleConfusion);
    }

    let shape = TxShape::load()?;
    let first = sys::load_witness(group[0], MAX_FIRST_WITNESS_LEN)?;
    let args = WitnessArgsView::parse(&first)?;
    let envelope = args.lock.ok_or(Error::WitnessMissing)?;
    let witness = Witness::parse(envelope)?;

    let state_inputs = state_cells(Source::Input, account_id)?;
    let state_outputs = state_cells(Source::Output, account_id)?;
    let state_deps = state_cells(Source::CellDep, account_id)?;

    let ctx = Ctx {
        script,
        view,
        account_id,
        shape: &shape,
        group: &group,
        args: &args,
        witness: &witness,
    };
    match witness.operation {
        OP_SPEND => {
            if !state_inputs.is_empty() || !state_outputs.is_empty() || state_deps.len() != 1 {
                return Err(Error::StateCellCount);
            }
            ctx.spend(state_deps[0])
        }
        OP_ROTATE..=OP_POLICY_UPGRADE => {
            if state_inputs.len() != 1 || state_outputs.len() != 1 || !state_deps.is_empty() {
                return Err(Error::StateCellCount);
            }
            // Exactly one lock-group input and it is the state cell: no ordinary
            // asset input may ride along with a state transition.
            if group.len() != 1 || group[0] != state_inputs[0] {
                return Err(Error::GroupShape);
            }
            ctx.manage(state_inputs[0], state_outputs[0])
        }
        _ => Err(Error::OperationNotAllowed),
    }
}

struct Ctx<'a> {
    script: &'a [u8],
    view: &'a ScriptView<'a>,
    account_id: &'a [u8],
    shape: &'a TxShape,
    group: &'a [usize],
    args: &'a WitnessArgsView<'a>,
    witness: &'a Witness<'a>,
}

impl Ctx<'_> {
    fn auth_root(
        &self,
        operation: u8,
        type_script: &[u8],
        state: &State<'_>,
        successor_index: Option<u64>,
    ) -> Result<Digest64> {
        let prefix = AuthPrefix {
            network: &NETWORK_DOMAIN,
            account_id: self.account_id,
            lock_script: self.script,
            operation,
            type_script,
            sequence: state.sequence,
            state: state.bytes,
        };
        self.shape
            .finish_authorization(prefix.start()?, self.group, self.args, successor_index)
    }

    /// Verify every supplied authorization proof under the CURRENT state, then the
    /// policy. One invalid, unknown or ineligible proof rejects the transaction.
    fn authorize(
        &self,
        operation: u8,
        state: &State<'_>,
        root: &Digest64,
        cache: &mut verify::CodeCache,
    ) -> Result<()> {
        if self.witness.sequence != state.sequence {
            return Err(Error::SequenceMismatch);
        }
        if !operation_allowed(operation, state) {
            return Err(Error::OperationNotAllowed);
        }
        let mut proven = [0u16; MAX_PROOFS_PER_SECTION];
        let mut n = 0usize;
        for proof in self.witness.auth_proofs() {
            let entry = state.entry_by_slot(proof.slot).ok_or(Error::UnknownSlot)?;
            if !entry.eligible_for(operation) {
                return Err(Error::SlotNotEligible);
            }
            verify::verify_proof(&entry, operation, false, root, proof.bytes, cache)?;
            proven[n] = proof.slot;
            n += 1;
        }
        check_authorization(state, operation, &proven[..n])
    }

    fn spend(&self, dep_index: usize) -> Result<()> {
        if self.witness.enroll_count() != 0 {
            return Err(Error::UnexpectedProofs);
        }
        let type_script = load_state_type(dep_index, Source::CellDep, self.view)?;
        require_lock(dep_index, Source::CellDep, self.script)?;
        let data = sys::load_cell_data(dep_index, Source::CellDep, MAX_STATE_LEN)?;
        let state = State::parse(&data)?;
        let root = self.auth_root(OP_SPEND, &type_script, &state, None)?;
        let mut cache = verify::CodeCache::default();
        self.authorize(OP_SPEND, &state, &root, &mut cache)
    }

    fn manage(&self, input_index: usize, output_index: usize) -> Result<()> {
        let operation = self.witness.operation;
        let type_script = load_state_type(input_index, Source::Input, self.view)?;
        require_lock(output_index, Source::Output, self.script)?;
        if sys::cell_capacity(output_index, Source::Output)?
            < sys::cell_capacity(input_index, Source::Input)?
        {
            return Err(Error::CapacityDecreased);
        }
        let old_data = sys::load_cell_data(input_index, Source::Input, MAX_STATE_LEN)?;
        let new_data = sys::load_cell_data(output_index, Source::Output, MAX_STATE_LEN)?;
        let old = State::parse(&old_data)?;
        let new = State::parse(&new_data)?;

        let required = check_transition(operation, &old, &new)?;
        check_state_since(operation, &old, sys::input_since(input_index, Source::Input)?)?;

        let root = self.auth_root(operation, &type_script, &old, Some(output_index as u64))?;
        let mut cache = verify::CodeCache::default();
        self.authorize(operation, &old, &root, &mut cache)?;

        // Enrollment: exactly the new/changed successor slots, proven under the
        // successor configuration. Never pooled with the authorization weights.
        if !self
            .witness
            .enroll_proofs()
            .map(|p| p.slot)
            .eq(required.as_slice().iter().copied())
        {
            return Err(Error::EnrollmentSetMismatch);
        }
        for proof in self.witness.enroll_proofs() {
            let entry = new
                .entry_by_slot(proof.slot)
                .ok_or(Error::EnrollmentSetMismatch)?;
            let digest = enrollment_digest(
                &NETWORK_DOMAIN,
                self.account_id,
                &root,
                new.sequence,
                &new_data,
                proof.slot,
            )?;
            verify::verify_proof(&entry, operation, true, &digest, proof.bytes, &mut cache)?;
        }
        Ok(())
    }
}
