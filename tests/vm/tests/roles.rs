//! A01: one ELF, two roles. Hostile cross-role invocations and malformed identities.

use ckb_testtool::ckb_types::{
    bytes::Bytes,
    core::TransactionBuilder,
    packed::CellInput,
    prelude::*,
};
use qa_protocol::{consts::*, Error};
use qa_vm_tests::*;

/// Spend one cell locked by `lock`, with a syntactically fine but unsigned witness.
fn spend_cell_locked_by(env: &mut Env, lock: &ckb_testtool::ckb_types::packed::Script) -> Result<u64, ckb_testtool::ckb_error::Error> {
    let cell = env.ctx.create_cell(output(ckb(200), lock, None), Bytes::new());
    let tx = TransactionBuilder::default()
        .input(CellInput::new(cell, 0))
        .output(output(ckb(199), &env.always_lock, None))
        .output_data(Bytes::new().pack())
        .cell_deps(env.code_deps())
        .build();
    env.verify(&tx)
}

/// Create one output carrying `type_` (no kernel inputs at all).
fn create_cell_typed_by(env: &mut Env, type_: &ckb_testtool::ckb_types::packed::Script) -> Result<u64, ckb_testtool::ckb_error::Error> {
    let fund = env.fund(ckb(1000));
    let tx = TransactionBuilder::default()
        .input(CellInput::new(fund, 0))
        .output(output(ckb(900), &env.always_lock, Some(type_)))
        .output_data(Bytes::new().pack())
        .cell_deps(env.code_deps())
        .build();
    env.verify(&tx)
}

#[test]
fn lock_args_script_used_as_type_is_role_confusion() {
    let mut env = Env::new();
    let account = env.plant_account(&env.fixture_dual_spec());
    // The account LOCK script placed in the type slot of a new output.
    assert_rejected(create_cell_typed_by(&mut env, &account.lock), Error::RoleConfusion);
}

#[test]
fn state_type_script_used_as_lock_is_role_confusion() {
    let mut env = Env::new();
    let account = env.plant_account(&env.fixture_dual_spec());
    // The state TYPE script placed in the lock slot of an asset cell.
    assert_rejected(spend_cell_locked_by(&mut env, &account.type_script), Error::RoleConfusion);
}

#[test]
fn kernel_referenced_by_data1_is_rejected() {
    let mut env = Env::new();
    let mut args = vec![ROLE_LOCK];
    args.extend([0x11u8; 32]);
    let lock = env.kernel_script(2, &args); // data1
    assert_rejected(spend_cell_locked_by(&mut env, &lock), Error::ScriptHashType);
}

#[test]
fn malformed_role_args_are_rejected() {
    let cases: Vec<Vec<u8>> = vec![
        vec![],                                   // empty
        vec![ROLE_LOCK; 32],                      // lock tag, one byte short
        vec![ROLE_LOCK; 34],                      // lock tag, one byte long
        [vec![ROLE_STATE_TYPE, 0x01], vec![0; 31]].concat(), // type, short
        [vec![ROLE_STATE_TYPE, 0x01], vec![0; 33]].concat(), // type, long
        [vec![ROLE_STATE_TYPE, 0x02], vec![0; 32]].concat(), // type, wrong version
        [vec![0x03], vec![0; 32]].concat(),       // unknown role, lock length
        [vec![0x00], vec![0; 33]].concat(),       // unknown role, type length
    ];
    for args in cases {
        let mut env = Env::new();
        let script = env.kernel_script(HASH_TYPE_DATA2, &args);
        assert_rejected(spend_cell_locked_by(&mut env, &script), Error::ScriptArgs);
        assert_rejected(create_cell_typed_by(&mut env, &script), Error::ScriptArgs);
    }
}

#[test]
fn lock_with_unknown_account_id_cannot_spend() {
    let mut env = Env::new();
    // A well-formed lock whose account id matches no state cell anywhere.
    let mut args = vec![ROLE_LOCK];
    args.extend([0x42u8; 32]);
    let lock = env.kernel_script(HASH_TYPE_DATA2, &args);
    // No witness at all: refused before any state lookup.
    assert_rejected(spend_cell_locked_by(&mut env, &lock), Error::WitnessMissing);
}

#[test]
fn spend_against_another_accounts_state_is_refused() {
    let mut env = Env::new();
    let alice = env.plant_account(&env.fixture_dual_spec());
    let mut other = env.fixture_dual_spec();
    other.entries[0].key = other.entries[0].key.fixture_rekeyed(50);
    other.entries[1].key = other.entries[1].key.fixture_rekeyed(51);
    let mallory = env.plant_account(&other);

    // Mallory spends ALICE's asset cell, pointing at Mallory's own state and signing
    // with Mallory's own keys.
    let (tx, group) = env.build_spend_unsigned(&alice, 1);
    let deps: Vec<_> = env
        .code_deps()
        .into_iter()
        .chain([Env::state_dep(&mallory)])
        .collect();
    let tx = tx.as_advanced_builder().set_cell_deps(deps).build();
    let forged = Account {
        lock: alice.lock.clone(),
        account_id: alice.account_id,
        ..mallory.clone()
    };
    let tx = env.sign_spend(&forged, &tx, &group, &[1, 2]);
    // Alice's lock finds no state whose type hash is Alice's account id.
    assert_rejected(env.verify(&tx), Error::StateCellCount);
}
