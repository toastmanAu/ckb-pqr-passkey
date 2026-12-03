//! Native signing-side timings (keygen, sign, verify) for the deployed parameter sets.
//! Wall-clock on the build machine, release profile, single thread; a browser's WASM
//! build is slower and is measured in the web app itself.
//!
//!   cargo test --release -p qa-host --test timing -- --ignored --nocapture

use qa_host::keys::{verify_proof, Key};
use qa_protocol::consts::*;
use std::time::Instant;

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

fn measure(name: &str, key: Key) {
    let digest = [0x42u8; 64];
    let t = Instant::now();
    let material = key.key_material();
    let keygen = ms(t);
    let t = Instant::now();
    let proof = key.prove(&digest, false).unwrap();
    // `prove` re-derives the key from its seed, as a wallet holding only seeds does.
    let sign = ms(t);
    let t = Instant::now();
    assert!(verify_proof(key.algorithm(), &material, &key.aux(), &digest, &proof).unwrap());
    let verify = ms(t);
    println!(
        "TIMING {name}: keygen_ms={keygen:.1} sign_from_seed_ms={sign:.1} verify_ms={verify:.2} proof_bytes={}",
        proof.len()
    );
}

#[test]
#[ignore = "timing run; use --release"]
fn native_timings() {
    for (name, alg) in [("ML-DSA-44", ALG_MLDSA44), ("ML-DSA-65", ALG_MLDSA65), ("ML-DSA-87", ALG_MLDSA87)] {
        measure(name, Key::mldsa(alg, [9u8; 32]).unwrap());
    }
    for (name, suite) in [("SLH-DSA-SHA2-128s", 0x01u8), ("SLH-DSA-SHA2-192s", 0x03), ("SLH-DSA-SHA2-256s", 0x05)] {
        let n = qa_protocol::state::slh_suite(suite).unwrap().0 / 2;
        measure(name, Key::slh(suite, &vec![1; n], &vec![2; n], &vec![3; n]).unwrap());
    }
}
