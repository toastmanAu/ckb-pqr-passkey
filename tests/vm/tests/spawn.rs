//! A05: spawn / pipe / wait behaviour under a misbehaving verifier, in the real VM.
//! The fixture verifier's `profile` selects the misbehaviour (see its source).

use qa_host::keys::Key;
use qa_protocol::{consts::*, Error};
use qa_vm_tests::*;

const MODE_EXIT0_AFTER_HEADER: u16 = 0x7002;
const MODE_SPIN: u16 = 0x7003;
const MODE_SPAWN_BOMB: u16 = 0x7004;
const MODE_ALWAYS_REJECT: u16 = 0x7005;
const MODE_UNKNOWN: u16 = 0x0002;

fn account_with_mode(env: &mut Env, mode: u16) -> Account {
    let mut spec = env.fixture_dual_spec();
    if let Key::Fixture { profile, .. } = &mut spec.entries[0].key {
        *profile = mode;
    }
    env.plant_account(&spec)
}

#[test]
fn control_normal_fixture_mode_is_accepted() {
    let mut env = Env::new();
    let account = account_with_mode(&mut env, 1);
    env.spend(&account, 1, &[1, 2]).expect("control");
}

#[test]
fn child_that_exits_zero_before_reading_the_request_does_not_authorize() {
    // A verifier that reports success without consuming its input must not count:
    // the parent's write fails once the reader is gone.
    let mut env = Env::new();
    let account = account_with_mode(&mut env, MODE_EXIT0_AFTER_HEADER);
    assert_rejected(env.spend(&account, 1, &[1, 2]), Error::VerifierWrite);
}

#[test]
fn child_nonzero_exit_rejects() {
    let mut env = Env::new();
    let account = account_with_mode(&mut env, MODE_ALWAYS_REJECT);
    // It exits after the header, so the parent may observe either the failed write or
    // the nonzero status; both are rejections. Record which one this VM produces.
    let err = env.spend(&account, 1, &[1, 2]).expect_err("must reject");
    let code = exit_code(&err).unwrap();
    assert!(
        [Error::VerifierWrite.code(), Error::VerifierRejected.code()].contains(&code),
        "{err}"
    );
    println!("always-reject child observed as exit code {code}");
}

#[test]
fn child_unsupported_profile_rejects_after_full_read() {
    let mut env = Env::new();
    let account = account_with_mode(&mut env, MODE_UNKNOWN);
    assert_rejected(env.spend(&account, 1, &[1, 2]), Error::VerifierRejected);
}

#[test]
fn spinning_child_exhausts_cycles_and_fails_closed() {
    let mut env = Env::new();
    let account = account_with_mode(&mut env, MODE_SPIN);
    let (tx, group) = env.build_spend_unsigned(&account, 1);
    let tx = env.sign_spend(&account, &tx, &group, &[1, 2]);
    let err = env.ctx.verify_tx(&tx, 20_000_000).expect_err("must not verify");
    let text = format!("{err}");
    assert!(text.contains("ExceededMaximumCycles") || text.contains("cycles"), "{text}");
}

#[test]
fn recursive_spawn_exhaustion_fails_closed() {
    let mut env = Env::new();
    let account = account_with_mode(&mut env, MODE_SPAWN_BOMB);
    let (tx, group) = env.build_spend_unsigned(&account, 1);
    let tx = env.sign_spend(&account, &tx, &group, &[1, 2]);
    let err = env.ctx.verify_tx(&tx, 200_000_000).expect_err("must not verify");
    println!("spawn bomb outcome: {err}");
}

#[test]
fn many_sequential_proofs_do_not_leak_descriptors() {
    // 16 authenticators, all proving: 16 pipes and 16 children in one script run.
    let mut env = Env::new();
    let mut spec = env.fixture_dual_spec();
    spec.entries = (1..=16u16)
        .map(|slot| {
            let family = if slot % 2 == 1 { FAMILY_LATTICE } else { FAMILY_STATELESS_HASH };
            env.entry(slot, Key::fixture(slot as u8, family), 0x63)
        })
        .collect();
    let account = env.plant_account(&spec);
    let all: Vec<u16> = (1..=16).collect();
    let cycles = env.spend(&account, 1, &all).expect("16 sequential verifier spawns");
    println!("16-proof fixture spend cycles: {cycles}");
}
