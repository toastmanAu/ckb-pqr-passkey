//! Happy paths through the real VM: genesis, spend, rotate. Negative cases live in
//! their own files so each failure names one rule.

use qa_host::keys::Key;
use qa_protocol::consts::*;
use qa_vm_tests::*;

#[test]
fn hash_type_data2_is_4() {
    use ckb_testtool::ckb_types::core::ScriptHashType;
    let byte: u8 = ScriptHashType::Data2.into();
    assert_eq!(byte, HASH_TYPE_DATA2);
}

#[test]
fn fixture_genesis_spend_rotate() {
    let mut env = Env::new();
    let spec = env.fixture_dual_spec();
    let (account, genesis_cycles) = env.create_account(&spec);
    println!("fixture genesis cycles: {genesis_cycles}");

    let spend_cycles = env.spend(&account, 1, &[1, 2]).expect("spend");
    println!("fixture spend (1 input) cycles: {spend_cycles}");
    let spend3 = env.spend(&account, 3, &[1, 2]).expect("spend 3 inputs");
    println!("fixture spend (3 inputs) cycles: {spend3}");

    // Rotate slot 1 to a new key.
    let mut next = spec.at_sequence(1);
    next.entries[0].key = spec.entries[0].key.fixture_rekeyed(9);
    let (tx, result) = env.transition(&account, OP_ROTATE, &next, &[1, 2], 0);
    println!("fixture rotate cycles: {}", result.expect("rotate"));

    let rotated = env.advance(&account, &tx, &next);
    env.spend(&rotated, 1, &[1, 2]).expect("spend after rotate");

    // A different algorithm in the same slot is not a rotation.
    let mut swapped = spec.at_sequence(1);
    swapped.entries[0] = env.entry(1, Key::fixture(9, FAMILY_LATTICE), 0x63);
    let (_, result) = env.transition(&account, OP_ROTATE, &swapped, &[1, 2], 0);
    assert_rejected(result, qa_protocol::Error::TransitionMutation);
}
