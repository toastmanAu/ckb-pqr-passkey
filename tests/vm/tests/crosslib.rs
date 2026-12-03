//! Gate C: the release adapters (RustCrypto ml-dsa / slh-dsa inside CKB-VM) checked
//! against a second, independent code base (the `fips204` / `fips205` crates), which
//! derives the keys and makes every signature here. Positive cases prove the two agree
//! on FIPS 204 / FIPS 205 pure mode with an empty context; negative cases prove the
//! adapters refuse the nearby-but-wrong modes and malformed inputs.

use ckb_testtool::ckb_types::core::TransactionView;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use fips205::traits::{KeyGen as _, SerDes as _, Signer as _};
use qa_host::{
    keys::Key,
    spec::{witness_bytes, StateSpec},
};
use qa_protocol::{consts::*, transcript::Digest64, Error};
use qa_vm_tests::*;

const MLDSA_SEED: [u8; 32] = [7u8; 32];
const SLH_TAG: u8 = 3;

/// How the independent library is asked to sign.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    /// pure, empty context, deterministic
    Pure,
    /// pure, empty context, hedged (fresh randomness)
    Hedged,
    /// pure, context "ckb"
    WrongContext,
    /// HashML-DSA / HashSLH-DSA with SHA-512 as the prehash
    Prehash,
}

fn slh_seeds(suite: u8) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let n = qa_protocol::state::slh_suite(suite).unwrap().0 / 2;
    (vec![SLH_TAG; n], vec![SLH_TAG ^ 0x55; n], vec![SLH_TAG ^ 0xaa; n])
}

fn slh_key(suite: u8) -> Key {
    let (a, b, c) = slh_seeds(suite);
    Key::slh(suite, &a, &b, &c).unwrap()
}

macro_rules! mldsa_other {
    ($m:ident, $msg:expr, $mode:expr) => {{
        let (pk, sk) = fips204::$m::KG::keygen_from_seed(&MLDSA_SEED);
        let sig = match $mode {
            Mode::Pure => sk.try_sign_with_seed(&[0u8; 32], $msg, &[]),
            Mode::Hedged => sk.try_sign($msg, &[]),
            Mode::WrongContext => sk.try_sign_with_seed(&[0u8; 32], $msg, b"ckb"),
            Mode::Prehash => sk.try_hash_sign($msg, &[], &fips204::pre_hash::SHA2_512),
        }
        .unwrap();
        (pk.into_bytes().to_vec(), sig.to_vec())
    }};
}

/// (public key, signature) from the independent FIPS 204 implementation.
fn mldsa_other(algorithm: u32, msg: &[u8], mode: Mode) -> (Vec<u8>, Vec<u8>) {
    match algorithm {
        ALG_MLDSA44 => mldsa_other!(ml_dsa_44, msg, mode),
        ALG_MLDSA65 => mldsa_other!(ml_dsa_65, msg, mode),
        _ => mldsa_other!(ml_dsa_87, msg, mode),
    }
}

macro_rules! slh_other {
    ($m:ident, $n:literal, $suite:expr, $msg:expr, $mode:expr) => {{
        let (a, b, c) = slh_seeds($suite);
        let arr = |v: Vec<u8>| -> [u8; $n] { v.try_into().unwrap() };
        let (pk, sk) = fips205::$m::KG::keygen_from_seed(&arr(a), &arr(b), &arr(c));
        let sig = match $mode {
            Mode::Pure => sk.try_sign($msg, &[], false),
            Mode::Hedged => sk.try_sign($msg, &[], true),
            Mode::WrongContext => sk.try_sign($msg, b"ckb", false),
            Mode::Prehash => sk.try_hash_sign($msg, &[], &fips205::pre_hash::SHA2_512, false),
        }
        .unwrap();
        (pk.into_bytes().to_vec(), sig.to_vec())
    }};
}

/// (public key, signature) from the independent FIPS 205 implementation.
fn slh_other(suite: u8, msg: &[u8], mode: Mode) -> (Vec<u8>, Vec<u8>) {
    match suite {
        0x01 => slh_other!(slh_dsa_sha2_128s, 16, suite, msg, mode),
        0x03 => slh_other!(slh_dsa_sha2_192s, 24, suite, msg, mode),
        0x05 => slh_other!(slh_dsa_sha2_256s, 32, suite, msg, mode),
        other => panic!("suite {other:#x} not deployed in the test Env"),
    }
}

fn mldsa_proof(pk: &[u8], sig: &[u8]) -> Vec<u8> {
    let mut p = vec![PROOF_VERSION];
    p.extend((pk.len() as u16).to_le_bytes());
    p.extend((sig.len() as u16).to_le_bytes());
    p.extend(pk);
    p.extend(sig);
    p
}

fn slh_proof(sig: &[u8]) -> Vec<u8> {
    let mut p = vec![PROOF_VERSION];
    p.extend((sig.len() as u16).to_le_bytes());
    p.extend(sig);
    p
}

struct Case {
    env: Env,
    tx: TransactionView,
    root: Digest64,
    algorithm: u32,
    suite: u8,
}

/// A committed dual-PQ account (keys derived by RustCrypto from fixed seeds) and an
/// unsigned spend of one asset cell with its authorization root.
fn case(algorithm: u32, suite: u8) -> Case {
    let mut env = Env::new();
    let spec = StateSpec {
        sequence: 0,
        recovery_delay: None,
        floor_min_pq: 2,
        entries: vec![
            env.entry(1, Key::mldsa(algorithm, MLDSA_SEED).unwrap(), 0x63),
            env.entry(2, slh_key(suite), 0x63),
        ],
        policies: dual_policies(&OPS_NO_RECOVERY, (2, 3)),
        pending_commitment: None,
    };
    let (account, _) = env.create_account(&spec);
    let (tx, group) = env.build_spend_unsigned(&account, 1);
    let root = env.auth_root(&account, &tx, OP_SPEND, &group, None);
    Case { env, tx, root, algorithm, suite }
}

impl Case {
    fn good_mldsa(&self) -> Vec<u8> {
        let (pk, sig) = mldsa_other(self.algorithm, &self.root, Mode::Pure);
        mldsa_proof(&pk, &sig)
    }
    fn good_slh(&self) -> Vec<u8> {
        slh_proof(&slh_other(self.suite, &self.root, Mode::Pure).1)
    }
    /// Verify the spend carrying exactly these two proofs (slot 1 lattice, slot 2 hash).
    fn run(&self, slot1: Vec<u8>, slot2: Vec<u8>) -> Result<u64, ckb_testtool::ckb_error::Error> {
        let envelope = witness_bytes(OP_SPEND, 0, &[(1, slot1), (2, slot2)], &[]);
        self.env.verify(&self.env.install_envelope(&self.tx, 0, &envelope))
    }
}

/// Both libraries derive the same public key from the same seed material, for every
/// deployed parameter set (FIPS 204 ML-DSA.KeyGen_internal, FIPS 205 slh_keygen_internal).
#[test]
fn independent_keygen_matches_for_every_deployed_parameter_set() {
    for algorithm in [ALG_MLDSA44, ALG_MLDSA65, ALG_MLDSA87] {
        let ours = Key::mldsa(algorithm, MLDSA_SEED).unwrap().public_key().unwrap();
        assert_eq!(ours, mldsa_other(algorithm, b"x", Mode::Pure).0, "ML-DSA {algorithm:#x}");
    }
    for suite in [0x01, 0x03, 0x05] {
        let ours = slh_key(suite).public_key().unwrap();
        assert_eq!(ours, slh_other(suite, b"x", Mode::Pure).0, "SLH-DSA suite {suite:#x}");
    }
}

/// Deterministic signatures are a function of (key, message) alone in both standards,
/// so two correct implementations must agree byte for byte.
#[test]
fn deterministic_signatures_are_byte_identical_across_libraries() {
    let digest: Digest64 = [0x5a; 64];
    for algorithm in [ALG_MLDSA44, ALG_MLDSA65, ALG_MLDSA87] {
        let key = Key::mldsa(algorithm, MLDSA_SEED).unwrap();
        let (pk, sig) = mldsa_other(algorithm, &digest, Mode::Pure);
        assert_eq!(key.prove(&digest, false).unwrap(), mldsa_proof(&pk, &sig), "ML-DSA {algorithm:#x}");
    }
    for suite in [0x01, 0x03, 0x05] {
        let sig = slh_other(suite, &digest, Mode::Pure).1;
        assert_eq!(slh_key(suite).prove(&digest, false).unwrap(), slh_proof(&sig), "SLH-DSA suite {suite:#x}");
    }
}

fn accepts_foreign_signatures(algorithm: u32, suite: u8) {
    let c = case(algorithm, suite);
    c.run(c.good_mldsa(), c.good_slh()).expect("deterministic signatures from the other library");
    let (pk, sig) = mldsa_other(algorithm, &c.root, Mode::Hedged);
    let slh = slh_other(suite, &c.root, Mode::Hedged).1;
    c.run(mldsa_proof(&pk, &sig), slh_proof(&slh)).expect("hedged signatures from the other library");
}

#[test]
fn adapters_accept_the_other_library_mldsa44_slh_sha2_128s() {
    accepts_foreign_signatures(ALG_MLDSA44, 0x01);
}

#[test]
fn adapters_accept_the_other_library_mldsa65_slh_sha2_192s() {
    accepts_foreign_signatures(ALG_MLDSA65, 0x03);
}

#[test]
fn adapters_accept_the_other_library_mldsa87_slh_sha2_256s() {
    accepts_foreign_signatures(ALG_MLDSA87, 0x05);
}

/// A valid signature in a different FIPS mode is not an authorization. In each case the
/// other slot carries a good proof, so only the adapter under test can refuse.
#[test]
fn wrong_context_and_prehash_modes_are_rejected() {
    let c = case(ALG_MLDSA65, 0x03);
    for mode in [Mode::WrongContext, Mode::Prehash] {
        let (pk, sig) = mldsa_other(c.algorithm, &c.root, mode);
        assert_rejected(c.run(mldsa_proof(&pk, &sig), c.good_slh()), Error::VerifierRejected);
        let slh = slh_other(c.suite, &c.root, mode).1;
        assert_rejected(c.run(c.good_mldsa(), slh_proof(&slh)), Error::VerifierRejected);
    }
}

/// A signature over anything but this transaction's authorization root is refused.
#[test]
fn signature_over_a_different_message_is_rejected() {
    let c = case(ALG_MLDSA65, 0x03);
    let mut other = c.root;
    other[63] ^= 1;
    let (pk, sig) = mldsa_other(c.algorithm, &other, Mode::Pure);
    assert_rejected(c.run(mldsa_proof(&pk, &sig), c.good_slh()), Error::VerifierRejected);
    let slh = slh_other(c.suite, &other, Mode::Pure).1;
    assert_rejected(c.run(c.good_mldsa(), slh_proof(&slh)), Error::VerifierRejected);
}

/// One flipped bit anywhere in a signature (start, middle, last byte) is refused.
#[test]
fn single_bit_flips_in_signatures_are_rejected() {
    let c = case(ALG_MLDSA65, 0x03);
    let (pk, sig) = mldsa_other(c.algorithm, &c.root, Mode::Pure);
    for at in [0, 1, sig.len() / 2, sig.len() - 100, sig.len() - 1] {
        let mut bad = sig.clone();
        bad[at] ^= 0x01;
        assert_rejected(c.run(mldsa_proof(&pk, &bad), c.good_slh()), Error::VerifierRejected);
    }
    let slh = slh_other(c.suite, &c.root, Mode::Pure).1;
    for at in [0, 23, 24, slh.len() / 2, slh.len() - 1] {
        let mut bad = slh.clone();
        bad[at] ^= 0x80;
        assert_rejected(c.run(c.good_mldsa(), slh_proof(&bad)), Error::VerifierRejected);
    }
}

/// The ML-DSA state entry stores only a commitment to the public key; a proof carrying
/// any other key (even with a signature valid under that key) is refused.
#[test]
fn mldsa_public_key_must_match_the_state_commitment() {
    let c = case(ALG_MLDSA65, 0x03);
    let (pk, sig) = mldsa_other(c.algorithm, &c.root, Mode::Pure);
    let mut flipped = pk.clone();
    flipped[40] ^= 1;
    assert_rejected(c.run(mldsa_proof(&flipped, &sig), c.good_slh()), Error::VerifierRejected);

    let (pk2, sk2) = fips204::ml_dsa_65::KG::keygen_from_seed(&[8u8; 32]);
    let sig2 = sk2.try_sign_with_seed(&[0u8; 32], &c.root, &[]).unwrap();
    assert!(fips204::traits::Verifier::verify(&pk2, &c.root, &sig2, &[]));
    assert_rejected(
        c.run(mldsa_proof(&pk2.into_bytes(), &sig2), c.good_slh()),
        Error::VerifierRejected,
    );
}

/// Structurally wrong proofs: bad version byte, wrong declared lengths, truncation,
/// trailing bytes, and non-canonical ML-DSA encodings of the right length.
#[test]
fn malformed_proofs_are_rejected() {
    let c = case(ALG_MLDSA65, 0x03);
    let good = c.good_mldsa();
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut v = good.clone();
    v[0] = 2;
    cases.push(("version", v));
    let mut v = good.clone();
    v[1] ^= 1;
    cases.push(("declared key length", v));
    let mut v = good.clone();
    v[3] ^= 1;
    cases.push(("declared signature length", v));
    cases.push(("truncated", good[..good.len() - 1].to_vec()));
    let mut v = good.clone();
    v.push(0);
    cases.push(("trailing byte", v));
    // Right length, impossible content: hint section all ones, then z all ones.
    let mut v = good.clone();
    let n = v.len();
    v[n - 61..].fill(0xff);
    cases.push(("non-canonical hint", v));
    let mut v = good.clone();
    v[5 + 1952 + 48..].fill(0xff);
    cases.push(("out-of-range response", v));
    for (name, proof) in cases {
        let result = c.run(proof, c.good_slh());
        let code = result.as_ref().err().and_then(exit_code);
        assert_eq!(code, Some(Error::VerifierRejected.code()), "ML-DSA {name}: {result:?}");
    }

    // An empty proof never reaches an adapter: the kernel's witness parser refuses it.
    assert_rejected(c.run(Vec::new(), c.good_slh()), Error::WitnessProofEntry);
    assert_rejected(c.run(c.good_mldsa(), Vec::new()), Error::WitnessProofEntry);

    let good = c.good_slh();
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut v = good.clone();
    v[0] = 0;
    cases.push(("version", v));
    let mut v = good.clone();
    v[1] ^= 1;
    cases.push(("declared signature length", v));
    cases.push(("truncated", good[..good.len() - 1].to_vec()));
    let mut v = good.clone();
    v.push(0);
    cases.push(("trailing byte", v));
    cases.push(("all zero", slh_proof(&vec![0u8; good.len() - 3])));
    for (name, proof) in cases {
        let result = c.run(c.good_mldsa(), proof);
        let code = result.as_ref().err().and_then(exit_code);
        assert_eq!(code, Some(Error::VerifierRejected.code()), "SLH-DSA {name}: {result:?}");
    }
}

/// A proof is bound to its slot's algorithm and parameter set: proofs swapped between
/// slots, or made with a sibling parameter set, never verify.
#[test]
fn proofs_do_not_cross_algorithms_or_parameter_sets() {
    let c = case(ALG_MLDSA65, 0x03);
    assert_rejected(c.run(c.good_slh(), c.good_mldsa()), Error::VerifierRejected);
    let (pk, sig) = mldsa_other(ALG_MLDSA87, &c.root, Mode::Pure);
    assert_rejected(c.run(mldsa_proof(&pk, &sig), c.good_slh()), Error::VerifierRejected);
    let slh = slh_other(0x05, &c.root, Mode::Pure).1;
    assert_rejected(c.run(c.good_mldsa(), slh_proof(&slh)), Error::VerifierRejected);
}
