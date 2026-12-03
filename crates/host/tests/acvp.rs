//! NIST ACVP vectors (usnistgov/ACVP-Server, pinned by scripts/fetch-acvp.sh) run
//! against the exact RustCrypto `ml-dsa` / `slh-dsa` versions the on-chain adapters
//! link. Host build only: the adapters accept nothing but a 64-byte digest with an
//! empty context, so these files cannot be replayed through CKB-VM. The RISC-V build
//! is checked separately in tests/vm/tests/crosslib.rs.
//!
//! Covered: keyGen (all vectors), sigVer external/pure (all, including NIST's
//! deliberately invalid signatures), SLH-DSA sigGen external/pure deterministic.
//! Not covered: pre-hash and internal interfaces (the protocol never uses them),
//! hedged sigGen (needs injected randomness), ML-DSA sigGen (vectors give only the
//! expanded private key; byte-identical output is shown against `fips204` instead).
//!
//!   scripts/fetch-acvp.sh && cargo test --release -p qa-host --test acvp -- --ignored

use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use serde_json::Value;
use slh_dsa::ParameterSet;

fn load(name: &str) -> Value {
    let dir = std::env::var("QA_ACVP_DIR")
        .unwrap_or_else(|_| format!("{}/.cache/qa-acvp", std::env::var("HOME").unwrap()));
    let path = format!("{dir}/{name}.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}; run scripts/fetch-acvp.sh"));
    serde_json::from_str(&text).unwrap()
}

fn hx(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().unwrap_or_else(|| panic!("missing {key}"))).unwrap()
}

/// (group, test) pairs of the groups matching `filter`.
fn cases<'a>(file: &'a Value, filter: impl Fn(&Value) -> bool + 'a) -> impl Iterator<Item = (&'a Value, &'a Value)> {
    file["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .filter(move |g| filter(g))
        .flat_map(|g| g["tests"].as_array().unwrap().iter().map(move |t| (g, t)))
}

fn external_pure(g: &Value) -> bool {
    g["signatureInterface"] == "external" && g["preHash"] == "pure"
}

fn mldsa_pk<P: MlDsaParams>(seed: &[u8]) -> Vec<u8> {
    let seed: [u8; 32] = seed.try_into().unwrap();
    ml_dsa::ExpandedSigningKey::<P>::from_seed(&ml_dsa::Seed::from(seed))
        .verifying_key()
        .encode()
        .to_vec()
}

fn mldsa_verify<P: MlDsaParams>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        ml_dsa::EncodedVerifyingKey::<P>::try_from(pk),
        ml_dsa::EncodedSignature::<P>::try_from(sig),
    ) else {
        return false;
    };
    let Some(sig) = ml_dsa::Signature::<P>::decode(&sig) else {
        return false;
    };
    ml_dsa::VerifyingKey::<P>::decode(&pk).verify_with_context(msg, ctx, &sig)
}

macro_rules! mldsa {
    ($set:expr, $f:ident, $($arg:expr),*) => {
        match $set {
            "ML-DSA-44" => $f::<MlDsa44>($($arg),*),
            "ML-DSA-65" => $f::<MlDsa65>($($arg),*),
            "ML-DSA-87" => $f::<MlDsa87>($($arg),*),
            other => panic!("unknown parameter set {other}"),
        }
    };
}

macro_rules! slh {
    ($set:expr, $f:ident, $($arg:expr),*) => {
        match $set {
            "SLH-DSA-SHA2-128s" => $f::<slh_dsa::Sha2_128s>($($arg),*),
            "SLH-DSA-SHA2-128f" => $f::<slh_dsa::Sha2_128f>($($arg),*),
            "SLH-DSA-SHA2-192s" => $f::<slh_dsa::Sha2_192s>($($arg),*),
            "SLH-DSA-SHA2-192f" => $f::<slh_dsa::Sha2_192f>($($arg),*),
            "SLH-DSA-SHA2-256s" => $f::<slh_dsa::Sha2_256s>($($arg),*),
            "SLH-DSA-SHA2-256f" => $f::<slh_dsa::Sha2_256f>($($arg),*),
            "SLH-DSA-SHAKE-128s" => $f::<slh_dsa::Shake128s>($($arg),*),
            "SLH-DSA-SHAKE-128f" => $f::<slh_dsa::Shake128f>($($arg),*),
            "SLH-DSA-SHAKE-192s" => $f::<slh_dsa::Shake192s>($($arg),*),
            "SLH-DSA-SHAKE-192f" => $f::<slh_dsa::Shake192f>($($arg),*),
            "SLH-DSA-SHAKE-256s" => $f::<slh_dsa::Shake256s>($($arg),*),
            "SLH-DSA-SHAKE-256f" => $f::<slh_dsa::Shake256f>($($arg),*),
            other => panic!("unknown parameter set {other}"),
        }
    };
}

fn slh_pk<P: ParameterSet>(a: &[u8], b: &[u8], c: &[u8]) -> Vec<u8> {
    let sk = slh_dsa::SigningKey::<P>::slh_keygen_internal(a, b, c);
    let vk: &slh_dsa::VerifyingKey<P> = sk.as_ref();
    vk.to_vec()
}

fn slh_verify<P: ParameterSet>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let (Ok(key), Ok(sig)) = (
        slh_dsa::VerifyingKey::<P>::try_from(pk),
        slh_dsa::Signature::<P>::try_from(sig),
    ) else {
        return false;
    };
    key.try_verify_with_context(msg, ctx, &sig).is_ok()
}

fn slh_sign<P: ParameterSet>(sk: &[u8], msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    slh_dsa::SigningKey::<P>::try_from(sk)
        .expect("ACVP private key decodes")
        .try_sign_with_context(msg, ctx, None)
        .expect("sign")
        .to_vec()
}

fn set(g: &Value) -> &str {
    g["parameterSet"].as_str().unwrap()
}

#[test]
#[ignore = "needs the ACVP vector files: scripts/fetch-acvp.sh"]
fn mldsa_keygen() {
    let file = load("ML-DSA-keyGen-FIPS204");
    let mut n = 0;
    for (g, t) in cases(&file, |_| true) {
        assert_eq!(mldsa!(set(g), mldsa_pk, &hx(t, "seed")), hx(t, "pk"), "{} tc {}", set(g), t["tcId"]);
        n += 1;
    }
    assert_eq!(n, 75);
}

#[test]
#[ignore = "needs the ACVP vector files: scripts/fetch-acvp.sh"]
fn mldsa_sigver_external_pure() {
    let file = load("ML-DSA-sigVer-FIPS204");
    let (mut pass, mut fail) = (0, 0);
    for (g, t) in cases(&file, external_pure) {
        let want = t["testPassed"].as_bool().unwrap();
        let got = mldsa!(set(g), mldsa_verify, &hx(t, "pk"), &hx(t, "message"), &hx(t, "context"), &hx(t, "signature"));
        assert_eq!(got, want, "{} tc {} ({})", set(g), t["tcId"], t["reason"]);
        if want { pass += 1 } else { fail += 1 }
    }
    println!("ACVP ML-DSA sigVer external/pure: {pass} valid accepted, {fail} invalid rejected");
    assert_eq!(pass + fail, 45);
    assert!(pass >= 3 && fail >= 3, "vectors must exercise both outcomes");
}

#[test]
#[ignore = "needs the ACVP vector files: scripts/fetch-acvp.sh"]
fn slhdsa_keygen() {
    let file = load("SLH-DSA-keyGen-FIPS205");
    let mut n = 0;
    for (g, t) in cases(&file, |_| true) {
        let pk = slh!(set(g), slh_pk, &hx(t, "skSeed"), &hx(t, "skPrf"), &hx(t, "pkSeed"));
        assert_eq!(pk, hx(t, "pk"), "{} tc {}", set(g), t["tcId"]);
        n += 1;
    }
    assert_eq!(n, 120);
}

#[test]
#[ignore = "needs the ACVP vector files: scripts/fetch-acvp.sh"]
fn slhdsa_sigver_external_pure() {
    let file = load("SLH-DSA-sigVer-FIPS205");
    let (mut pass, mut fail) = (0, 0);
    for (g, t) in cases(&file, external_pure) {
        let want = t["testPassed"].as_bool().unwrap();
        let got = slh!(set(g), slh_verify, &hx(t, "pk"), &hx(t, "message"), &hx(t, "context"), &hx(t, "signature"));
        assert_eq!(got, want, "{} tc {} ({})", set(g), t["tcId"], t["reason"]);
        if want { pass += 1 } else { fail += 1 }
    }
    println!("ACVP SLH-DSA sigVer external/pure: {pass} valid accepted, {fail} invalid rejected");
    assert_eq!(pass + fail, 168);
    assert!(pass >= 12 && fail >= 12, "vectors must exercise both outcomes");
}

#[test]
#[ignore = "needs the ACVP vector files: scripts/fetch-acvp.sh"]
fn slhdsa_siggen_external_pure_deterministic() {
    let file = load("SLH-DSA-sigGen-FIPS205");
    let mut n = 0;
    for (g, t) in cases(&file, |g| external_pure(g) && g["deterministic"] == true) {
        let sig = slh!(set(g), slh_sign, &hx(t, "sk"), &hx(t, "message"), &hx(t, "context"));
        assert!(sig == hx(t, "signature"), "{} tc {}", set(g), t["tcId"]);
        n += 1;
    }
    assert_eq!(n, 84);
}
