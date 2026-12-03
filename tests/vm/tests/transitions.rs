//! B02 / B04 / B05: state transitions through both roles in the real VM.

use ckb_testtool::ckb_types::{bytes::Bytes, packed::CellInput, prelude::*};
use qa_host::{keys::Key, spec::{witness_bytes, CodeRef, StateSpec}};
use qa_protocol::{consts::*, transcript::recovery_commitment, Error};
use qa_vm_tests::*;

fn setup() -> (Env, Account, StateSpec) {
    let mut env = Env::new();
    let spec = env.fixture_dual_spec();
    let account = env.plant_account(&spec);
    (env, account, spec)
}

fn rotated(spec: &StateSpec) -> StateSpec {
    let mut next = spec.at_sequence(spec.sequence + 1);
    next.entries[0].key = spec.entries[0].key.fixture_rekeyed(77);
    next
}

#[test]
fn control_rotate_then_old_state_cannot_be_reused_by_new_witness() {
    let (mut env, account, spec) = setup();
    let next = rotated(&spec);
    let (tx, result) = env.transition(&account, OP_ROTATE, &next, &[1, 2], 0);
    result.expect("rotate");
    let after = env.advance(&account, &tx, &next);
    env.spend(&after, 1, &[1, 2]).expect("new key spends against new state");
    // The pre-rotation key no longer authorizes against the NEW state.
    let stale = Account { spec: spec.clone(), state_bytes: after.state_bytes.clone(), ..after.clone() };
    let (stx, group) = env.build_spend_unsigned(&after, 1);
    let root = env.auth_root(&after, &stx, OP_SPEND, &group, None);
    let envelope = witness_bytes(OP_SPEND, 1, &Env::auth_proofs(&stale, &root, &[1, 2]), &[]);
    assert_rejected(env.verify(&env.install_envelope(&stx, 0, &envelope)), Error::VerifierRejected);
}

#[test]
fn rotation_needs_the_old_policy() {
    let (mut env, account, spec) = setup();
    let next = rotated(&spec);
    let (_, result) = env.transition(&account, OP_ROTATE, &next, &[2], 0);
    assert_rejected(result, Error::PolicyNotMet);
}

#[test]
fn changed_slot_must_prove_possession_exactly() {
    let (mut env, account, spec) = setup();
    let next = rotated(&spec);
    let new_state = next.to_bytes();
    let tx = env.build_transition_unsigned(&account, &new_state, 0);
    // Missing enrollment.
    let t = env.sign_transition(&account, &tx, OP_ROTATE, &next, &new_state, &[1, 2], &[]);
    assert_rejected(env.verify(&t), Error::EnrollmentSetMismatch);
    // Surplus enrollment for an unchanged slot.
    let t = env.sign_transition(&account, &tx, OP_ROTATE, &next, &new_state, &[1, 2], &[1, 2]);
    assert_rejected(env.verify(&t), Error::EnrollmentSetMismatch);
    // Enrollment "proof" made with the OLD key for the new slot contents.
    let mut wrong = next.clone();
    wrong.entries[0].key = spec.entries[0].key.clone();
    let t = env.sign_transition(&account, &tx, OP_ROTATE, &wrong, &new_state, &[1, 2], &[1]);
    assert_rejected(env.verify(&t), Error::VerifierRejected);
}

#[test]
fn an_authorization_proof_is_not_an_enrollment_proof() {
    // Same key, same digest domain separation: the request flag differs.
    let (mut env, account, spec) = setup();
    let next = rotated(&spec);
    let new_state = next.to_bytes();
    let tx = env.build_transition_unsigned(&account, &new_state, 0);
    let good = env.sign_transition(&account, &tx, OP_ROTATE, &next, &new_state, &[1, 2], &[1]);
    let w = witnesses_of(&good)[0].clone();
    let args = qa_protocol::witness::WitnessArgsView::parse(&w).unwrap();
    let env_w = qa_protocol::witness::Witness::parse(args.lock.unwrap()).unwrap();
    let auth: Vec<(u16, Vec<u8>)> = env_w.auth_proofs().map(|p| (p.slot, p.bytes.to_vec())).collect();
    // Reuse slot 2's AUTH proof bytes as slot 1's enrollment proof.
    let forged = witness_bytes(OP_ROTATE, 0, &auth, &[(1, auth[1].1.clone())]);
    assert_rejected(env.verify(&env.install_envelope(&good, 0, &forged)), Error::VerifierRejected);
}

#[test]
fn rotate_cannot_change_weight_capability_verifier_or_slots() {
    let (mut env, account, spec) = setup();
    let mut weight = spec.at_sequence(1);
    weight.entries[0].weight = 2;
    let mut verifier = spec.at_sequence(1);
    verifier.entries[0].code = CodeRef::of(b"another verifier");
    let mut added = spec.at_sequence(1);
    added.entries.push(env.entry(3, Key::fixture(3, FAMILY_LATTICE), 0x63));
    let mut removed = spec.at_sequence(1);
    removed.entries.push(env.entry(3, Key::fixture(3, FAMILY_LATTICE), 0x63));
    for next in [weight, verifier, added] {
        let (_, result) = env.transition(&account, OP_ROTATE, &next, &[1, 2], 0);
        assert_rejected(result, Error::TransitionMutation);
    }
    // Removing a slot via ROTATE: start from the 3-slot account.
    let big = env.plant_account(&removed.at_sequence(0));
    // Capability change on the spare slot 3 (policies stay satisfiable by slots 1+2,
    // so only the rotation rule can refuse it).
    let mut caps = removed.at_sequence(1);
    caps.entries[2].capabilities = 0x61;
    let (_, result) = env.transition(&big, OP_ROTATE, &caps, &[1, 2], 0);
    assert_rejected(result, Error::TransitionMutation);
    let (_, result) = env.transition(&big, OP_ROTATE, &spec.at_sequence(1), &[1, 2], 0);
    assert_rejected(result, Error::TransitionMutation);
}

#[test]
fn policy_upgrade_adds_and_removes_slots_with_possession() {
    let (mut env, account, spec) = setup();
    let mut bigger = spec.at_sequence(1);
    bigger.entries.push(env.entry(3, Key::fixture(3, FAMILY_LATTICE), 0x63));
    let (tx, result) = env.transition(&account, OP_POLICY_UPGRADE, &bigger, &[1, 2], 0);
    result.expect("add slot 3 with PoP");
    let account = env.advance(&account, &tx, &bigger);
    // Remove it again: no enrollment needed for a removed slot.
    let (_, result) = env.transition(&account, OP_POLICY_UPGRADE, &spec.at_sequence(2), &[1, 2], 0);
    result.expect("remove slot 3");
}

#[test]
fn the_security_floor_never_decreases() {
    let (mut env, account, spec) = setup();
    // Honest attempt to move to floor 1 with matching weaker policies.
    let mut weaker = spec.at_sequence(1);
    weaker.floor_min_pq = 1;
    for p in &mut weaker.policies {
        p.min_distinct_pq = 1;
        p.min_total_weight = 1;
        p.requirements = vec![];
    }
    for op in [OP_POLICY_UPGRADE, OP_ROTATE, OP_VERIFIER_UPGRADE] {
        let (_, result) = env.transition(&account, op, &weaker, &[1, 2], 0);
        assert_rejected(result, Error::FloorDecreased);
    }
    // Keeping the floor but weakening one policy below it is not even a valid state.
    let mut sneaky = spec.at_sequence(1);
    sneaky.policies[0].min_distinct_pq = 1;
    let (_, result) = env.transition(&account, OP_POLICY_UPGRADE, &sneaky, &[1, 2], 0);
    assert_rejected(result, Error::PolicyBelowFloor);
}

#[test]
fn raising_the_floor_is_allowed_from_a_transitional_account() {
    let mut env = Env::new();
    // F=1 account: classical-labelled + lattice-labelled fixture keys.
    let mut spec = env.fixture_dual_spec();
    spec.floor_min_pq = 1;
    spec.entries[1] = env.entry(2, Key::fixture(2, FAMILY_CLASSICAL), 0x63);
    for p in &mut spec.policies {
        p.min_distinct_pq = 1;
        p.requirements = vec![(1, 1), (2, 1)];
    }
    let account = env.plant_account(&spec);
    let mut dual = env.fixture_dual_spec().at_sequence(1);
    dual.entries[0] = spec.entries[0].clone();
    let (_, result) = env.transition(&account, OP_POLICY_UPGRADE, &dual, &[1, 2], 0);
    result.expect("F=1 -> F=2 with old policy auth and new-key PoP");
}

#[test]
fn sequence_must_increase_by_exactly_one() {
    let (mut env, account, spec) = setup();
    for seq in [0u64, 2, u64::MAX] {
        let mut next = rotated(&spec);
        next.sequence = seq;
        let (_, result) = env.transition(&account, OP_ROTATE, &next, &[1, 2], 0);
        assert_rejected(result, Error::TransitionSequence);
    }
}

#[test]
fn state_capacity_can_grow_but_never_shrink() {
    let (mut env, account, spec) = setup();
    let next = rotated(&spec);
    let new_state = next.to_bytes();
    let tx = env.build_transition_unsigned(&account, &new_state, 0);
    for (delta, ok) in [(1i64, true), (-1i64, false)] {
        let outs: Vec<_> = tx.outputs().into_iter().collect();
        let cap = (account.state_capacity as i64 + delta) as u64;
        let state_out = outs[0].clone().as_builder().capacity(cap).build();
        let t = tx.as_advanced_builder().set_outputs(vec![state_out, outs[1].clone()]).build();
        let t = env.sign_transition(&account, &t, OP_ROTATE, &next, &new_state, &[1, 2], &[1]);
        if ok {
            env.verify(&t).expect("top-up allowed");
        } else {
            assert_rejected(env.verify(&t), Error::CapacityDecreased);
        }
    }
}

#[test]
fn successor_must_keep_the_account_lock() {
    let (mut env, account, spec) = setup();
    let next = rotated(&spec);
    let new_state = next.to_bytes();
    let tx = env.build_transition_unsigned(&account, &new_state, 0);
    let outs: Vec<_> = tx.outputs().into_iter().collect();
    let stolen = output(account.state_capacity, &env.always_lock, Some(&account.type_script));
    let t = tx.as_advanced_builder().set_outputs(vec![stolen, outs[1].clone()]).build();
    let t = env.sign_transition(&account, &t, OP_ROTATE, &next, &new_state, &[1, 2], &[1]);
    assert_rejected(env.verify(&t), Error::StateLockMismatch);
}

#[test]
fn no_asset_input_may_ride_along_with_a_transition() {
    let (mut env, account, spec) = setup();
    let next = rotated(&spec);
    let new_state = next.to_bytes();
    let tx = env.build_transition_unsigned(&account, &new_state, 0);
    let asset = env.asset(&account, ckb(500));
    let t = tx.as_advanced_builder().input(CellInput::new(asset, 0)).build();
    let t = set_witness(&t, 2, vec![]);
    let t = env.sign_transition(&account, &t, OP_ROTATE, &next, &new_state, &[1, 2], &[1]);
    assert_rejected(env.verify(&t), Error::GroupShape);
}

#[test]
fn ordinary_transitions_require_since_zero() {
    let (mut env, account, spec) = setup();
    let next = rotated(&spec);
    for since in [1u64, SINCE_RELATIVE_BLOCKS | 6] {
        let (_, result) = env.transition(&account, OP_ROTATE, &next, &[1, 2], since);
        assert_rejected(result, Error::SinceInvalid);
    }
}

#[test]
fn state_cannot_also_be_a_dep_of_its_own_transition() {
    let (mut env, account, spec) = setup();
    let next = rotated(&spec);
    let new_state = next.to_bytes();
    let tx = env.build_transition_unsigned(&account, &new_state, 0);
    let t = tx.as_advanced_builder().cell_dep(Env::state_dep(&account)).build();
    let t = env.sign_transition(&account, &t, OP_ROTATE, &next, &new_state, &[1, 2], &[1]);
    assert_rejected(env.verify(&t), Error::StateCellCount);
}

#[test]
fn verifier_upgrade_replaces_code_under_the_same_identity() {
    let (mut env, account, spec) = setup();
    // A second, byte-different deployment of the fixture verifier.
    let mut elf = read_bin("verifier-fixture").to_vec();
    elf.extend(b"v2");
    let bytes = Bytes::from(elf);
    let v2 = Deployed { code: CodeRef::of(&bytes), len: bytes.len(), out_point: env.ctx.deploy_cell(bytes) };
    let mut next = spec.at_sequence(1);
    next.entries[0].code = v2.code.clone();

    let new_state = next.to_bytes();
    let tx = env.build_transition_unsigned(&account, &new_state, 0);
    let tx = tx.as_advanced_builder().cell_dep(v2.dep()).build();
    let t = env.sign_transition(&account, &tx, OP_VERIFIER_UPGRADE, &next, &new_state, &[1, 2], &[1]);
    env.verify(&t).expect("verifier replacement, same account id");

    // VERIFIER_UPGRADE cannot smuggle a key change.
    let mut sneaky = next.clone();
    sneaky.entries[0].key = spec.entries[0].key.fixture_rekeyed(5);
    let s = sneaky.to_bytes();
    let tx = env.build_transition_unsigned(&account, &s, 0);
    let tx = tx.as_advanced_builder().cell_dep(v2.dep()).build();
    let t = env.sign_transition(&account, &tx, OP_VERIFIER_UPGRADE, &sneaky, &s, &[1, 2], &[1]);
    assert_rejected(env.verify(&t), Error::TransitionMutation);
}

// ---------------------------------------------------------------- recovery (B05)

fn recovery_setup() -> (Env, Account, StateSpec) {
    let mut env = Env::new();
    let spec = env.fixture_recovery_spec();
    let account = env.plant_account(&spec);
    (env, account, spec)
}

/// The proposed final state: both everyday keys replaced, sequence = initiating + 2.
fn proposal(spec: &StateSpec) -> StateSpec {
    let mut p = spec.at_sequence(spec.sequence + 2);
    p.entries[0].key = spec.entries[0].key.fixture_rekeyed(31);
    p.entries[1].key = spec.entries[1].key.fixture_rekeyed(32);
    p
}

fn pending(spec: &StateSpec, proposal: &StateSpec) -> StateSpec {
    StateSpec {
        sequence: spec.sequence + 1,
        pending_commitment: Some(recovery_commitment(&proposal.to_bytes())),
        ..spec.clone()
    }
}

fn init(env: &mut Env, account: &Account, spec: &StateSpec) -> (Account, StateSpec, StateSpec) {
    let prop = proposal(spec);
    let pend = pending(spec, &prop);
    let (tx, result) = env.transition(account, OP_RECOVERY_INIT, &pend, &[3, 4], 0);
    result.expect("recovery init by recovery keys");
    (env.advance(account, &tx, &pend), pend, prop)
}

#[test]
fn recovery_init_cancel_roundtrip() {
    let (mut env, account, spec) = recovery_setup();
    let (pending_account, _, _) = init(&mut env, &account, &spec);
    // Everyday keys cancel; configuration is restored exactly, sequence moves on.
    let restored = spec.at_sequence(2);
    let (tx, result) = env.transition(&pending_account, OP_RECOVERY_CANCEL, &restored, &[1, 2], 0);
    result.expect("cancel");
    let account = env.advance(&pending_account, &tx, &restored);
    env.spend(&account, 1, &[1, 2]).expect("spend after cancel");
}

#[test]
fn recovery_init_needs_recovery_keys_and_changes_nothing_else() {
    let (mut env, account, spec) = recovery_setup();
    let prop = proposal(&spec);
    let pend = pending(&spec, &prop);
    // Everyday keys lack the INIT capability.
    let (_, result) = env.transition(&account, OP_RECOVERY_INIT, &pend, &[1, 2], 0);
    assert_rejected(result, Error::SlotNotEligible);
    // INIT may not alter configuration on the way.
    let mut tampered = pend.clone();
    tampered.entries[0].weight = 2;
    let (_, result) = env.transition(&account, OP_RECOVERY_INIT, &tampered, &[3, 4], 0);
    assert_rejected(result, Error::TransitionMutation);
    // INIT on an account without recovery.
    let mut env2 = Env::new();
    let plain = env2.plant_account(&env2.fixture_dual_spec());
    let mut fake = env2.fixture_dual_spec().at_sequence(1);
    fake.entries[0].key = fake.entries[0].key.fixture_rekeyed(3);
    let (_, result) = env2.transition(&plain, OP_RECOVERY_INIT, &fake, &[1, 2], 0);
    assert_rejected(result, Error::TransitionStatus);
}

#[test]
fn pending_state_blocks_rotation_upgrades_and_a_second_init() {
    let (mut env, account, spec) = recovery_setup();
    let (pending_account, pend, prop) = init(&mut env, &account, &spec);
    let mut rot = pend.clone();
    rot.sequence += 1;
    rot.pending_commitment = Some(recovery_commitment(&prop.to_bytes()));
    for op in [OP_ROTATE, OP_VERIFIER_UPGRADE, OP_POLICY_UPGRADE, OP_RECOVERY_INIT] {
        let (_, result) = env.transition(&pending_account, op, &spec.at_sequence(2), &[1, 2, 3, 4], 0);
        let err = result.expect_err("pending forbids this operation");
        let code = exit_code(&err).unwrap();
        assert!(
            [Error::TransitionStatus.code(), Error::SlotNotEligible.code()].contains(&code),
            "op {op}: {err}"
        );
    }
}

#[test]
fn recovery_finalize_installs_exactly_the_committed_state() {
    let (mut env, account, spec) = recovery_setup();
    let (pending_account, _, prop) = init(&mut env, &account, &spec);
    let mature = SINCE_RELATIVE_BLOCKS | 6;

    // Control: exact proposal, mature since, recovery keys, PoP of both new keys.
    let (tx, result) = env.transition(&pending_account, OP_RECOVERY_FINALIZE, &prop, &[3, 4], mature);
    result.expect("finalize");
    let recovered = env.advance(&pending_account, &tx, &prop);
    env.spend(&recovered, 1, &[1, 2]).expect("new keys spend");

    // A different successor than the one committed at INIT.
    let mut other = prop.clone();
    other.entries[0].key = spec.entries[0].key.fixture_rekeyed(99);
    let (_, result) = env.transition(&pending_account, OP_RECOVERY_FINALIZE, &other, &[3, 4], mature);
    assert_rejected(result, Error::RecoveryCommitment);

    // Everyday keys cannot finalize.
    let (_, result) = env.transition(&pending_account, OP_RECOVERY_FINALIZE, &prop, &[1, 2], mature);
    assert_rejected(result, Error::SlotNotEligible);

    // New keys must prove possession: drop the enrollment proofs.
    let new_state = prop.to_bytes();
    let tx = env.build_transition_unsigned(&pending_account, &new_state, mature);
    let t = env.sign_transition(&pending_account, &tx, OP_RECOVERY_FINALIZE, &prop, &new_state, &[3, 4], &[]);
    assert_rejected(env.verify(&t), Error::EnrollmentSetMismatch);
}

#[test]
fn recovery_finalize_since_must_be_relative_blocks_at_least_delay() {
    let (mut env, account, spec) = recovery_setup();
    let (pending_account, _, prop) = init(&mut env, &account, &spec);
    let cases = [
        (0u64, Error::SinceInvalid),                          // no since
        (6, Error::SinceInvalid),                             // absolute block 6
        (0xa000_0000_0000_0006, Error::SinceInvalid),         // relative epoch
        (0xc000_0000_0000_0006, Error::SinceInvalid),         // relative timestamp
        (0x8100_0000_0000_0006, Error::SinceInvalid),         // reserved flag bit
        (SINCE_RELATIVE_BLOCKS | 5, Error::SinceImmature),    // one block early
    ];
    for (since, want) in cases {
        let (_, result) = env.transition(&pending_account, OP_RECOVERY_FINALIZE, &prop, &[3, 4], since);
        assert_rejected(result, want);
    }
    // A longer wait than required is fine.
    let (_, result) = env.transition(&pending_account, OP_RECOVERY_FINALIZE, &prop, &[3, 4], SINCE_RELATIVE_BLOCKS | 600);
    result.expect("since above the delay");
}

#[test]
fn recovery_cannot_lower_the_floor() {
    let (mut env, account, spec) = recovery_setup();
    let mut weak = proposal(&spec);
    weak.floor_min_pq = 1;
    for p in &mut weak.policies {
        p.min_distinct_pq = 1;
    }
    let pend = pending(&spec, &weak);
    let (tx, result) = env.transition(&account, OP_RECOVERY_INIT, &pend, &[3, 4], 0);
    result.expect("INIT only commits to a hash; it cannot judge the proposal");
    let pending_account = env.advance(&account, &tx, &pend);
    let (_, result) = env.transition(&pending_account, OP_RECOVERY_FINALIZE, &weak, &[3, 4], SINCE_RELATIVE_BLOCKS | 6);
    assert_rejected(result, Error::FloorDecreased);
}
