//! A02: singleton genesis. Creation id, exact state, all-slot enrollment, no bypass.

use ckb_testtool::ckb_types::{
    bytes::Bytes,
    core::{TransactionBuilder, TransactionView},
    packed::CellInput,
    prelude::*,
};
use qa_host::spec::{witness_bytes, StateSpec};
use qa_protocol::{consts::*, Error};
use qa_vm_tests::*;

fn genesis(env: &mut Env) -> (TransactionView, Account, StateSpec) {
    let spec = env.fixture_dual_spec();
    let (tx, account) = env.build_genesis(&spec);
    (tx, account, spec)
}

#[test]
fn control_valid_genesis_is_accepted() {
    let mut env = Env::new();
    let (tx, _, _) = genesis(&mut env);
    env.verify(&tx).expect("valid genesis");
}

#[test]
fn creation_id_binds_first_input() {
    let mut env = Env::new();
    let (tx, _, _) = genesis(&mut env);
    // Prepend another input: CellInput[0] is no longer the one the id was derived from.
    let other = env.fund(ckb(100));
    let inputs: Vec<CellInput> = [CellInput::new(other, 0)]
        .into_iter()
        .chain(tx.inputs())
        .collect();
    let tx = tx.as_advanced_builder().set_inputs(inputs).build();
    assert_rejected(env.verify(&tx), Error::CreationId);
}

#[test]
fn creation_id_binds_output_index() {
    let mut env = Env::new();
    let (tx, _, _) = genesis(&mut env);
    // Swap outputs so the state sits at global index 1 while the id says 0.
    let outs: Vec<_> = tx.outputs().into_iter().collect();
    let data: Vec<_> = tx.outputs_data().into_iter().collect();
    let tx = tx
        .as_advanced_builder()
        .set_outputs(vec![outs[1].clone(), outs[0].clone()])
        .set_outputs_data(vec![data[1].clone(), data[0].clone()])
        .build();
    assert_rejected(env.verify(&tx), Error::CreationId);
}

#[test]
fn duplicate_state_output_is_rejected() {
    let mut env = Env::new();
    let (tx, _, _) = genesis(&mut env);
    let state_out = tx.outputs().get(0).unwrap();
    let state_data = tx.outputs_data().get(0).unwrap();
    let tx = tx
        .as_advanced_builder()
        .output(state_out)
        .output_data(state_data)
        .build();
    assert_rejected(env.verify(&tx), Error::GroupShape);
}

#[test]
fn genesis_state_must_use_the_derived_account_lock() {
    let mut env = Env::new();
    let (tx, account, _) = genesis(&mut env);
    let hostile = output(account.state_capacity, &env.always_lock, Some(&account.type_script));
    let outs: Vec<_> = [hostile].into_iter().chain(tx.outputs().into_iter().skip(1)).collect();
    let tx = tx.as_advanced_builder().set_outputs(outs).build();
    assert_rejected(env.verify(&tx), Error::StateLockMismatch);
}

/// Build a genesis whose state bytes are `state` but whose proofs were made for
/// `spec` (so only the state rule under test can fail first).
fn genesis_with_state(env: &mut Env, spec: &StateSpec) -> TransactionView {
    env.build_genesis(spec).0
}

#[test]
fn genesis_sequence_must_be_zero() {
    let mut env = Env::new();
    let spec = env.fixture_dual_spec().at_sequence(1);
    let tx = genesis_with_state(&mut env, &spec);
    assert_rejected(env.verify(&tx), Error::TransitionStatus);
}

#[test]
fn genesis_cannot_start_pending() {
    let mut env = Env::new();
    let mut spec = env.fixture_recovery_spec();
    spec.sequence = 1;
    spec.pending_commitment = Some([9u8; 64]);
    let tx = genesis_with_state(&mut env, &spec);
    assert_rejected(env.verify(&tx), Error::TransitionStatus);
}

#[test]
fn every_initial_slot_must_enroll() {
    let mut env = Env::new();
    let (tx, account, spec) = genesis(&mut env);
    // Re-sign with only slot 1 enrolling.
    let envelope = env.genesis_envelope(
        &tx.as_advanced_builder().set_witnesses(vec![]).build(),
        &account.type_script,
        &account.lock,
        &account.account_id,
        &account.state_bytes,
        0,
        &spec.entries[..1],
    );
    let tx = set_witness(&tx, 1, envelope);
    assert_rejected(env.verify(&tx), Error::EnrollmentSetMismatch);
}

#[test]
fn genesis_witness_must_be_create_with_no_auth_section() {
    let mut env = Env::new();
    let (tx, _, _) = genesis(&mut env);
    let good = witnesses_of(&tx)[1].clone();
    let w = qa_protocol::witness::Witness::parse(&good).unwrap();
    let enroll: Vec<(u16, Vec<u8>)> = w.enroll_proofs().map(|p| (p.slot, p.bytes.to_vec())).collect();

    let wrong_op = witness_bytes(OP_SPEND, 0, &[], &enroll);
    assert_rejected(env.verify(&set_witness(&tx, 1, wrong_op)), Error::WitnessOperation);

    let wrong_seq = witness_bytes(OP_CREATE, 1, &[], &enroll);
    assert_rejected(env.verify(&set_witness(&tx, 1, wrong_seq)), Error::SequenceMismatch);

    let with_auth = witness_bytes(OP_CREATE, 0, &enroll[..1], &enroll);
    assert_rejected(env.verify(&set_witness(&tx, 1, with_auth)), Error::UnexpectedProofs);
}

#[test]
fn genesis_without_its_witness_is_rejected() {
    let mut env = Env::new();
    let (tx, _, _) = genesis(&mut env);
    let tx = tx.as_advanced_builder().set_witnesses(vec![Bytes::new().pack()]).build();
    assert_rejected(env.verify(&tx), Error::WitnessMissing);
    // Present but empty: not an envelope.
    let (tx2, _, _) = genesis(&mut env);
    assert_rejected(env.verify(&set_witness(&tx2, 1, vec![])), Error::WitnessTruncated);
}

#[test]
fn forged_enrollment_proof_is_rejected() {
    let mut env = Env::new();
    let (tx, _, _) = genesis(&mut env);
    let mut w = witnesses_of(&tx)[1].clone();
    let last = w.len() - 1;
    w[last] ^= 1;
    assert_rejected(env.verify(&set_witness(&tx, 1, w)), Error::VerifierRejected);
}

#[test]
fn creation_proofs_do_not_replay_into_another_transaction() {
    let mut env = Env::new();
    let (tx_a, _, _) = genesis(&mut env);
    let (tx_b, _, _) = genesis(&mut env);
    // Same keys and state, different funding input => different creation id and root.
    let replayed = set_witness(&tx_b, 1, witnesses_of(&tx_a)[1].clone());
    assert_rejected(env.verify(&replayed), Error::VerifierRejected);
}

#[test]
fn creation_root_binds_the_raw_transaction() {
    let mut env = Env::new();
    let (tx, _, _) = genesis(&mut env);
    // Redirect the change output after the proofs were made.
    let outs: Vec<_> = tx.outputs().into_iter().collect();
    let redirected = outs[1].clone().as_builder().capacity(ckb(3999)).build();
    let tx = tx
        .as_advanced_builder()
        .set_outputs(vec![outs[0].clone(), redirected])
        .build();
    assert_rejected(env.verify(&tx), Error::VerifierRejected);
}

#[test]
fn two_accounts_can_be_created_in_one_transaction() {
    let mut env = Env::new();
    let spec = env.fixture_dual_spec();
    let funding = env.fund(ckb(9000));
    let input = CellInput::new(funding, 0);
    let (type0, lock0, id0) = env.identity(&input, 0);
    let (type1, lock1, id1) = env.identity(&input, 1);
    let state = spec.to_bytes();
    let cap = ckb(state.len() as u64 + 141);
    let tx = TransactionBuilder::default()
        .input(input)
        .output(output(cap, &lock0, Some(&type0)))
        .output_data(Bytes::from(state.clone()).pack())
        .output(output(cap, &lock1, Some(&type1)))
        .output_data(Bytes::from(state.clone()).pack())
        .cell_deps(env.code_deps())
        .build();
    // Creation roots exclude witnesses, so the two envelopes do not depend on each other.
    let e0 = env.genesis_envelope(&tx, &type0, &lock0, &id0, &state, 0, &spec.entries);
    let e1 = env.genesis_envelope(&tx, &type1, &lock1, &id1, &state, 1, &spec.entries);
    let tx = set_witness(&set_witness(&tx, 1, e0.clone()), 2, e1.clone());
    env.verify(&tx).expect("two creations at input_count + {0,1}");
    // Swapped envelopes: each is bound to its own account and output index.
    let swapped = set_witness(&set_witness(&tx, 1, e1), 2, e0);
    assert_rejected(env.verify(&swapped), Error::VerifierRejected);
}

#[test]
fn state_cell_cannot_be_destroyed() {
    let mut env = Env::new();
    let account = env.plant_account(&env.fixture_dual_spec());
    let tx = TransactionBuilder::default()
        .input(CellInput::new(account.state.clone(), 0))
        .output(output(account.state_capacity, &env.always_lock, None))
        .output_data(Bytes::new().pack())
        .cell_deps(env.code_deps())
        .build();
    let tx = set_witness(&tx, 0, qa_host::spec::witness_args(Some(&[0u8]), None, None));
    // Sign it as a perfectly authorized SPEND of the state cell itself.
    let tx = env.sign_spend(&account, &tx, &[0], &[1, 2]);
    let err = env.verify(&tx).expect_err("destruction must fail");
    let code = exit_code(&err);
    // Both groups refuse independently; which one the VM reports first is not fixed.
    assert!(
        code == Some(Error::StateCellCount.code()) || code == Some(Error::GroupShape.code()),
        "unexpected: {err}"
    );
}
