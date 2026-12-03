//! Regression tests from the independent kernel review (2026-12-04).

use ckb_testtool::ckb_types::{bytes::Bytes, core::TransactionBuilder, packed::CellInput, prelude::*};
use qa_host::{
    keys::Key,
    spec::{CodeRef, StateSpec},
};
use qa_protocol::{consts::*, Error};
use qa_vm_tests::*;

/// Slots 1 (lattice), 2 (hash), 3 (lattice), all served by the same verifier binary.
fn three_slot_spec(env: &Env) -> StateSpec {
    let mut spec = env.fixture_dual_spec();
    spec.entries.push(env.entry(3, Key::fixture(3, FAMILY_LATTICE), 0x63));
    spec
}

/// Right CKB data hash, wrong SHA-512.
fn bad_sha(code: &CodeRef) -> CodeRef {
    CodeRef { data_hash: code.data_hash, sha512: [0x5a; 64] }
}

/// Every entry's SHA-512 code commitment is checked, whichever slot was resolved
/// first. (Review finding F1: a cache keyed by data hash alone let a later slot with a
/// wrong SHA-512 ride on an earlier slot's check, so acceptance depended on who signed.)
#[test]
fn wrong_sha512_is_rejected_even_after_a_slot_with_the_same_data_hash() {
    let mut env = Env::new();
    let mut spec = three_slot_spec(&env);
    spec.entries[1].code = bad_sha(&spec.entries[1].code);
    let account = env.plant_account(&spec);
    assert_rejected(env.spend(&account, 1, &[1, 2]), Error::VerifierCodeHash);
    assert_rejected(env.spend(&account, 1, &[2, 3]), Error::VerifierCodeHash);
    // Control: the two well-formed lattice slots alone do not meet the dual policy, so
    // the account is rejected for policy, not for code: the fixture is otherwise valid.
    assert_rejected(env.spend(&account, 1, &[1, 3]), Error::PolicyNotMet);
}

#[test]
fn genesis_cannot_enroll_an_entry_with_a_wrong_sha512() {
    let mut env = Env::new();
    let mut spec = three_slot_spec(&env);
    spec.entries[1].code = bad_sha(&spec.entries[1].code);
    let (tx, _) = env.build_genesis(&spec);
    assert_rejected(env.verify(&tx), Error::VerifierCodeHash);
    // Control: the same three-slot account with correct commitments is created.
    let (tx, _) = env.build_genesis(&three_slot_spec(&env));
    env.verify(&tx).expect("control genesis");
}

#[test]
fn verifier_upgrade_cannot_install_a_wrong_sha512() {
    let mut env = Env::new();
    let spec = three_slot_spec(&env);
    let account = env.plant_account(&spec);
    let mut next = spec.at_sequence(1);
    next.entries[1].code = bad_sha(&next.entries[1].code);
    let (_, result) = env.transition(&account, OP_VERIFIER_UPGRADE, &next, &[1, 2], 0);
    assert_rejected(result, Error::VerifierCodeHash);
}

/// A state cell sitting under a foreign lock is not this account's state: it can
/// neither be transitioned nor authorize a spend.
#[test]
fn a_state_typed_cell_under_a_foreign_lock_has_no_authority() {
    let mut env = Env::new();
    let spec = env.fixture_dual_spec();
    let honest = env.plant_account(&spec);
    let foreign = env.ctx.create_cell(
        output(honest.state_capacity, &env.always_lock, Some(&honest.type_script)),
        Bytes::from(honest.state_bytes.clone()),
    );
    let impostor = Account { state: foreign, ..honest.clone() };
    assert_rejected(env.spend(&impostor, 1, &[1, 2]), Error::StateLockMismatch);

    let mut next = spec.at_sequence(1);
    next.entries[0].key = spec.entries[0].key.fixture_rekeyed(77);
    let tx = env.build_transition_unsigned(&impostor, &next.to_bytes(), 0);
    assert_rejected(env.verify(&tx), Error::StateLockMismatch);
}

/// A transition with two successor state outputs is refused.
#[test]
fn a_transition_cannot_produce_two_state_cells() {
    let mut env = Env::new();
    let spec = env.fixture_dual_spec();
    let account = env.plant_account(&spec);
    let mut next = spec.at_sequence(1);
    next.entries[0].key = spec.entries[0].key.fixture_rekeyed(77);
    let new_state = next.to_bytes();
    let tx = env.build_transition_unsigned(&account, &new_state, 0);
    let tx = tx
        .as_advanced_builder()
        .output(tx.outputs().get(0).unwrap())
        .output_data(Bytes::from(new_state.clone()).pack())
        .build();
    let tx = env.sign_transition(&account, &tx, OP_ROTATE, &next, &new_state, &[1, 2], &[1]);
    assert_rejected(env.verify(&tx), Error::StateCellCount);
}

/// The account lock script placed in the TYPE slot of an input-only cell.
#[test]
fn lock_script_as_an_input_only_type_is_role_confusion() {
    let mut env = Env::new();
    let account = env.plant_account(&env.fixture_dual_spec());
    let cell = env.ctx.create_cell(output(ckb(300), &env.always_lock, Some(&account.lock)), Bytes::new());
    let tx = TransactionBuilder::default()
        .input(CellInput::new(cell, 0))
        .output(output(ckb(299), &env.always_lock, None))
        .output_data(Bytes::new().pack())
        .cell_deps(env.code_deps())
        .build();
    assert_rejected(env.verify(&tx), Error::RoleConfusion);
}
