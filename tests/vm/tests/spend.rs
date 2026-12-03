//! A03 / A04 / B02 / B04 (SPEND): transcript binding, witness canon, policy, deps.

use ckb_testtool::ckb_types::{
    bytes::Bytes,
    core::{DepType, TransactionBuilder, TransactionView},
    packed::{CellDep, CellInput, OutPointVec},
    prelude::*,
};
use qa_host::{
    keys::Key,
    spec::{witness_args, witness_bytes, CodeRef},
};
use qa_protocol::{consts::*, Error};
use qa_vm_tests::*;

fn setup() -> (Env, Account) {
    let mut env = Env::new();
    let account = env.plant_account(&env.fixture_dual_spec());
    (env, account)
}

fn signed_spend(env: &mut Env, account: &Account, n: usize) -> TransactionView {
    let (tx, group) = env.build_spend_unsigned(account, n);
    env.sign_spend(account, &tx, &group, &[1, 2])
}

#[test]
fn control_valid_spend_is_accepted() {
    let (mut env, account) = setup();
    let tx = signed_spend(&mut env, &account, 2);
    env.verify(&tx).expect("valid spend");
}

#[test]
fn one_family_alone_does_not_meet_the_dual_policy() {
    let (mut env, account) = setup();
    for slots in [&[1u16][..], &[2u16][..], &[][..]] {
        let (tx, group) = env.build_spend_unsigned(&account, 1);
        let tx = env.sign_spend(&account, &tx, &group, slots);
        assert_rejected(env.verify(&tx), Error::PolicyNotMet);
    }
}

#[test]
fn witness_sequence_must_match_state() {
    let (mut env, account) = setup();
    let (tx, group) = env.build_spend_unsigned(&account, 1);
    let root = env.auth_root(&account, &tx, OP_SPEND, &group, None);
    let envelope = witness_bytes(OP_SPEND, 7, &Env::auth_proofs(&account, &root, &[1, 2]), &[]);
    let tx = env.install_envelope(&tx, 0, &envelope);
    assert_rejected(env.verify(&tx), Error::SequenceMismatch);
}

#[test]
fn spend_carries_no_enrollment_proofs() {
    let (mut env, account) = setup();
    let (tx, group) = env.build_spend_unsigned(&account, 1);
    let root = env.auth_root(&account, &tx, OP_SPEND, &group, None);
    let proofs = Env::auth_proofs(&account, &root, &[1, 2]);
    let envelope = witness_bytes(OP_SPEND, 0, &proofs, &proofs[..1]);
    let tx = env.install_envelope(&tx, 0, &envelope);
    assert_rejected(env.verify(&tx), Error::UnexpectedProofs);
}

#[test]
fn outputs_are_bound_by_the_signature() {
    let (mut env, account) = setup();
    let tx = signed_spend(&mut env, &account, 1);
    let out = tx.outputs().get(0).unwrap().as_builder().capacity(ckb(198)).build();
    let tx = tx.as_advanced_builder().set_outputs(vec![out]).build();
    assert_rejected(env.verify(&tx), Error::VerifierRejected);
}

#[test]
fn extra_witnesses_are_bound_by_the_signature() {
    let (mut env, account) = setup();
    // Signed with an extra witness present...
    let (tx, group) = env.build_spend_unsigned(&account, 1);
    let tx = set_witness(&tx, 1, b"extra".to_vec());
    let tx = env.sign_spend(&account, &tx, &group, &[1, 2]);
    env.verify(&tx).expect("control: extra witness signed");
    // ...changing it, appending another, or dropping it all invalidate the proofs.
    assert_rejected(env.verify(&set_witness(&tx, 1, b"extrA".to_vec())), Error::VerifierRejected);
    assert_rejected(env.verify(&set_witness(&tx, 2, vec![])), Error::VerifierRejected);
    let dropped = tx
        .as_advanced_builder()
        .set_witnesses(vec![tx.witnesses().get(0).unwrap()])
        .build();
    assert_rejected(env.verify(&dropped), Error::VerifierRejected);
}

#[test]
fn other_group_witnesses_are_bound_exactly() {
    let (mut env, account) = setup();
    let (tx, group) = env.build_spend_unsigned(&account, 2);
    let tx = set_witness(&tx, 1, b"second input witness".to_vec());
    let tx = env.sign_spend(&account, &tx, &group, &[1, 2]);
    env.verify(&tx).expect("control");
    assert_rejected(env.verify(&set_witness(&tx, 1, vec![])), Error::VerifierRejected);
}

#[test]
fn non_group_input_witness_is_not_signed_by_this_account() {
    let (mut env, account) = setup();
    let (tx, _) = env.build_spend_unsigned(&account, 1);
    // Add a fee input owned by someone else at index 1.
    let fee = env.fund(ckb(100));
    let tx = tx.as_advanced_builder().input(CellInput::new(fee, 0)).build();
    let tx = set_witness(&tx, 1, b"other party".to_vec());
    let tx = env.sign_spend(&account, &tx, &[0], &[1, 2]);
    env.verify(&tx).expect("control");
    // The other party may still change ITS witness without breaking our proofs.
    env.verify(&set_witness(&tx, 1, b"changed by other party".to_vec()))
        .expect("non-group input witness is outside this account's transcript");
}

#[test]
fn witness_args_none_and_some_empty_are_distinct() {
    let (mut env, account) = setup();
    let (tx, group) = env.build_spend_unsigned(&account, 1);
    // Sign with input_type = None.
    let signed = env.sign_spend(&account, &tx, &group, &[1, 2]);
    let w = witnesses_of(&signed)[0].clone();
    let view = qa_protocol::witness::WitnessArgsView::parse(&w).unwrap();
    // Re-wrap the SAME envelope with input_type = Some(empty) and output_type = Some(empty).
    for (it, ot) in [(Some(&[][..]), None), (None, Some(&[][..])), (Some(&b"x"[..]), None)] {
        let rewrapped = witness_args(view.lock, it, ot);
        assert_rejected(env.verify(&set_witness(&signed, 0, rewrapped)), Error::VerifierRejected);
    }
    // And signing WITH Some(empty) verifies, proving the field is carried not dropped.
    let tx2 = set_witness(&tx, 0, witness_args(Some(&[0u8]), Some(&[]), Some(b"ot")));
    let tx2 = env.sign_spend(&account, &tx2, &group, &[1, 2]);
    env.verify(&tx2).expect("Some(empty) input_type preserved through signing");
}

#[test]
fn first_group_witness_must_be_canonical_witness_args_with_lock() {
    let (mut env, account) = setup();
    let tx = signed_spend(&mut env, &account, 1);
    assert_rejected(env.verify(&set_witness(&tx, 0, witness_args(None, None, None))), Error::WitnessMissing);
    assert_rejected(env.verify(&set_witness(&tx, 0, b"not molecule".to_vec())), Error::WitnessArgsMalformed);
    let mut trailing = witnesses_of(&tx)[0].clone();
    trailing.push(0);
    assert_rejected(env.verify(&set_witness(&tx, 0, trailing)), Error::WitnessArgsMalformed);
    assert_rejected(
        env.verify(&set_witness(&tx, 0, witness_args(Some(&[]), None, None))),
        Error::WitnessTruncated,
    );
}

#[test]
fn every_input_needs_a_witness_slot() {
    let (mut env, account) = setup();
    let tx = signed_spend(&mut env, &account, 2);
    let short = tx
        .as_advanced_builder()
        .set_witnesses(vec![tx.witnesses().get(0).unwrap()])
        .build();
    assert_rejected(env.verify(&short), Error::WitnessCount);
}

#[test]
fn spend_requires_exactly_one_state_dep_and_no_state_input() {
    let (mut env, account) = setup();
    let tx = signed_spend(&mut env, &account, 1);
    // No state dep.
    let no_dep = tx.as_advanced_builder().set_cell_deps(env.code_deps()).build();
    assert_rejected(env.verify(&no_dep), Error::StateCellCount);
    // State consumed as an input in a SPEND.
    let with_state_input = tx
        .as_advanced_builder()
        .input(CellInput::new(account.state.clone(), 0))
        .build();
    let err = env.verify(&set_witness(&with_state_input, 1, vec![])).expect_err("must fail");
    assert!(
        [Error::StateCellCount.code(), Error::GroupShape.code()].contains(&exit_code(&err).unwrap()),
        "{err}"
    );
}

#[test]
fn proofs_from_one_account_do_not_authorize_another() {
    let mut env = Env::new();
    let spec = env.fixture_dual_spec();
    // Two accounts with IDENTICAL keys and state bytes but different identities.
    let a = env.plant_account(&spec);
    let b = env.plant_account(&spec);
    let (tx_b, group) = env.build_spend_unsigned(&b, 1);
    // Sign B's transaction as if it were A's (same keys!) and install into B's tx.
    let as_a = Account { state: b.state.clone(), ..a.clone() };
    let root_a = env.auth_root(&as_a, &tx_b, OP_SPEND, &group, None);
    let envelope = witness_bytes(OP_SPEND, 0, &Env::auth_proofs(&a, &root_a, &[1, 2]), &[]);
    let tx = env.install_envelope(&tx_b, 0, &envelope);
    assert_rejected(env.verify(&tx), Error::VerifierRejected);
}

fn three_slot_account(env: &mut Env) -> Account {
    let mut spec = env.fixture_dual_spec();
    // Slot 3 may rotate but not spend.
    spec.entries.push(env.entry(3, Key::fixture(3, FAMILY_LATTICE), 0x02));
    env.plant_account(&spec)
}

#[test]
fn ineligible_and_unknown_slots_reject_even_with_enough_valid_proofs() {
    let mut env = Env::new();
    let account = three_slot_account(&mut env);
    let (tx, group) = env.build_spend_unsigned(&account, 1);
    let root = env.auth_root(&account, &tx, OP_SPEND, &group, None);
    let proofs = Env::auth_proofs(&account, &root, &[1, 2, 3]);

    // Slot 3 has no SPEND capability.
    let tx_ineligible = env.install_envelope(&tx, 0, &witness_bytes(OP_SPEND, 0, &proofs, &[]));
    assert_rejected(env.verify(&tx_ineligible), Error::SlotNotEligible);

    // Slot 9 does not exist.
    let mut unknown = proofs[..2].to_vec();
    unknown.push((9, proofs[2].1.clone()));
    let tx_unknown = env.install_envelope(&tx, 0, &witness_bytes(OP_SPEND, 0, &unknown, &[]));
    assert_rejected(env.verify(&tx_unknown), Error::UnknownSlot);
}

#[test]
fn one_invalid_surplus_proof_rejects_the_whole_transaction() {
    let mut env = Env::new();
    let mut spec = env.fixture_dual_spec();
    spec.entries.push(env.entry(3, Key::fixture(3, FAMILY_LATTICE), 0x63));
    let account = env.plant_account(&spec);
    let (tx, group) = env.build_spend_unsigned(&account, 1);
    let root = env.auth_root(&account, &tx, OP_SPEND, &group, None);
    let mut proofs = Env::auth_proofs(&account, &root, &[1, 2, 3]);
    env.verify(&env.install_envelope(&tx, 0, &witness_bytes(OP_SPEND, 0, &proofs, &[])))
        .expect("control: three valid proofs");
    // Slots 1 and 2 already satisfy the policy; slot 3's proof is garbage.
    let last = proofs[2].1.len() - 1;
    proofs[2].1[last] ^= 1;
    let tx = env.install_envelope(&tx, 0, &witness_bytes(OP_SPEND, 0, &proofs, &[]));
    assert_rejected(env.verify(&tx), Error::VerifierRejected);
}

#[test]
fn verifier_code_must_be_present_unique_and_match_both_hashes() {
    let (mut env, account) = setup();
    let tx = signed_spend(&mut env, &account, 1);
    let state_dep = Env::state_dep(&account);

    // Missing: no dep carries the committed data hash.
    let missing: Vec<CellDep> = vec![env.kernel.dep(), env.always.dep(), state_dep.clone()];
    assert_rejected(
        env.verify(&tx.as_advanced_builder().set_cell_deps(missing).build()),
        Error::VerifierDepMissing,
    );

    // Ambiguous: a second live cell with identical code bytes.
    let twin = env.ctx.deploy_cell(read_bin("verifier-fixture"));
    let twin_dep = CellDep::new_builder().out_point(twin).dep_type(DepType::Code).build();
    assert_rejected(
        env.verify(&tx.as_advanced_builder().cell_dep(twin_dep).build()),
        Error::VerifierDepAmbiguous,
    );

    // SHA-512 commitment wrong while the CKB data hash is right.
    let mut spec = env.fixture_dual_spec();
    let good = spec.entries[0].code.clone();
    spec.entries[0].code = CodeRef { data_hash: good.data_hash, sha512: [0x5a; 64] };
    let bad = env.plant_account(&spec);
    let tx = signed_spend(&mut env, &bad, 1);
    assert_rejected(env.verify(&tx), Error::VerifierCodeHash);
}

#[test]
fn state_and_code_resolve_through_a_dep_group() {
    // A04: resolved dep indices differ from declared cell_deps indices.
    let (mut env, account) = setup();
    let (tx, group) = env.build_spend_unsigned(&account, 1);
    let members: Vec<_> = vec![
        env.fixture.out_point.clone(),
        account.state.clone(),
        env.kernel.out_point.clone(),
    ];
    let group_data = OutPointVec::new_builder().set(members).build();
    let group_cell = env
        .ctx
        .create_cell(output(ckb(500), &env.always_lock, None), group_data.as_bytes());
    let deps = vec![
        env.always.dep(),
        CellDep::new_builder().out_point(group_cell).dep_type(DepType::DepGroup).build(),
    ];
    let tx = tx.as_advanced_builder().set_cell_deps(deps).build();
    let tx = env.sign_spend(&account, &tx, &group, &[1, 2]);
    env.verify(&tx).expect("spend with state + verifier + kernel inside one dep group");
}

#[test]
fn a_spend_also_works_while_recovery_is_pending() {
    let mut env = Env::new();
    let mut spec = env.fixture_recovery_spec();
    spec.sequence = 1;
    spec.pending_commitment = Some([7u8; 64]);
    let account = env.plant_account(&spec);
    env.spend(&account, 1, &[1, 2]).expect("pending state still authorizes spends");
    let _ = TransactionBuilder::default();
    let _ = Bytes::new();
}
