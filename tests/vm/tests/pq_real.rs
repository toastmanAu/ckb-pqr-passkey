//! Real FIPS 204 / FIPS 205 signatures verified inside CKB-VM by the release adapters.
//! Prints measured cycles; benchmarks/ records them.

use qa_host::{keys::Key, spec::StateSpec};
use qa_protocol::consts::*;
use ckb_testtool::ckb_types::prelude::*;
use qa_vm_tests::*;

fn slh(suite: u8, tag: u8) -> Key {
    let n = qa_protocol::state::slh_suite(suite).unwrap().0 / 2;
    Key::slh(suite, &vec![tag; n], &vec![tag ^ 0x55; n], &vec![tag ^ 0xaa; n]).unwrap()
}

fn dual(env: &Env, mldsa_alg: u32, suite: u8) -> StateSpec {
    StateSpec {
        sequence: 0,
        recovery_delay: None,
        floor_min_pq: 2,
        entries: vec![
            env.entry(1, Key::mldsa(mldsa_alg, [7u8; 32]).unwrap(), 0x63),
            env.entry(2, slh(suite, 3), 0x63),
        ],
        policies: dual_policies(&OPS_NO_RECOVERY, (2, 3)),
        pending_commitment: None,
    }
}

fn run_profile(name: &str, mldsa_alg: u32, suite: u8) {
    let mut env = Env::new();
    let spec = dual(&env, mldsa_alg, suite);
    let (tx, account) = env.build_genesis(&spec);
    let create = env.verify(&tx).expect("genesis");
    let create_bytes = tx.data().as_slice().len();
    env.commit(&tx);
    let (stx, group) = env.build_spend_unsigned(&account, 1);
    let stx = env.sign_spend(&account, &stx, &group, &[1, 2]);
    let spend = env.verify(&stx).expect("spend");
    println!(
        "BENCH {name}: create cycles={create} tx_bytes={create_bytes} | spend cycles={spend} tx_bytes={}",
        stx.data().as_slice().len()
    );
}

#[test]
fn balanced_mldsa65_slh_sha2_192s() {
    run_profile("balanced 65/192s", ALG_MLDSA65, 0x03);
}

#[test]
fn compact_mldsa65_slh_sha2_128s() {
    run_profile("compact 65/128s", ALG_MLDSA65, 0x01);
}

#[test]
fn high_mldsa87_slh_sha2_256s() {
    run_profile("high 87/256s", ALG_MLDSA87, 0x05);
}
