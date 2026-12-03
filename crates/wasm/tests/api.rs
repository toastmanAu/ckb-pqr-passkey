//! The JSON API must be a thin, exact wrapper: same bytes as calling qa-host directly.

use qa_host::{
    account::{self, Identity, TxView},
    keys::Key,
    spec::{witness_args, CodeRef, EntrySpec, PolicySpec, StateSpec},
};
use qa_protocol::consts::*;
use qa_wasm::api::call;
use serde_json::{json, Value};

const SEED: [u8; 32] = [7; 32];

fn mldsa() -> Key {
    Key::mldsa(ALG_MLDSA65, SEED).unwrap()
}
fn slh() -> Key {
    // 128f: fast keygen/sign on the host.
    Key::slh(0x02, &[1; 16], &[2; 16], &[3; 16]).unwrap()
}
fn mldsa_json() -> Value {
    json!({"type": "mldsa", "algorithm": ALG_MLDSA65, "seed": hex::encode(SEED)})
}
fn slh_json() -> Value {
    json!({"type": "slh", "suite": 2, "skSeed": hex::encode([1u8; 16]), "skPrf": hex::encode([2u8; 16]), "pkSeed": hex::encode([3u8; 16])})
}

fn spec() -> StateSpec {
    let policy = |op| PolicySpec { op, min_total_weight: 2, min_distinct_pq: 2, requirements: vec![(2, 1), (3, 1)] };
    StateSpec {
        sequence: 0,
        recovery_delay: None,
        floor_min_pq: 2,
        entries: vec![
            EntrySpec { slot: 1, weight: 1, capabilities: 0x63, key: mldsa(), code: CodeRef::of(b"mldsa elf") },
            EntrySpec { slot: 2, weight: 1, capabilities: 0x63, key: slh(), code: CodeRef::of(b"slh elf") },
        ],
        policies: [1, 2, 6, 7].map(policy).to_vec(),
        pending_commitment: None,
    }
}

fn ok(method: &str, req: Value) -> Value {
    serde_json::from_str(&call(method, &req.to_string()).unwrap_or_else(|e| panic!("{method}: {e}"))).unwrap()
}

fn id() -> Identity {
    Identity::derive(&[9; 32], &[5u8; 44], 0).unwrap()
}
fn id_json(id: &Identity) -> Value {
    json!({"typeScript": hex::encode(&id.type_script), "lockScript": hex::encode(&id.lock_script), "accountId": hex::encode(id.account_id)})
}

#[test]
fn key_public_matches_host() {
    for (j, k) in [(mldsa_json(), mldsa()), (slh_json(), slh())] {
        let v = ok("keyPublic", j);
        assert_eq!(v["keyMaterial"], hex::encode(k.key_material()));
        assert_eq!(v["publicKey"], hex::encode(k.public_key().unwrap()));
        assert_eq!(v["aux"], hex::encode(k.aux()));
        assert_eq!(v["algorithm"], k.algorithm());
        assert_eq!(v["family"], k.family());
    }
}

#[test]
fn forgeable_fixture_keys_are_not_reachable() {
    let e = call("keyPublic", &json!({"type": "fixture", "tag": 1}).to_string()).unwrap_err();
    assert!(e.contains("bad request"), "{e}");
}

#[test]
fn state_round_trips_and_equals_host_bytes() {
    let bytes = spec().to_bytes();
    let parsed = ok("stateParse", json!({"bytes": hex::encode(&bytes)}));
    assert_eq!(parsed["genesisEnrollment"], json!([1, 2]));
    assert_eq!(parsed["allowedOperations"], json!([1, 2, 6, 7]));
    let rebuilt = ok("stateBuild", parsed);
    assert_eq!(rebuilt["bytes"], hex::encode(&bytes));
}

#[test]
fn state_build_refuses_what_the_kernel_would_refuse() {
    let mut parsed = ok("stateParse", json!({"bytes": hex::encode(spec().to_bytes())}));
    parsed["policies"][0]["minDistinctPq"] = json!(1);
    let e = call("stateBuild", &parsed.to_string()).unwrap_err();
    assert_eq!(e, "PolicyBelowFloor (43)");
}

#[test]
fn identity_matches_host() {
    let v = ok("identityDerive", json!({"kernelHash": hex::encode([9u8; 32]), "firstInput": hex::encode([5u8; 44]), "outputIndex": 0}));
    assert_eq!(v, id_json(&id()));
    let again = ok("identityFromType", json!({"kernelHash": hex::encode([9u8; 32]), "typeScript": v["typeScript"]}));
    assert_eq!(again, v);
    // A lock script is not a state type script.
    let e = call("identityFromType", &json!({"kernelHash": hex::encode([9u8; 32]), "typeScript": v["lockScript"]}).to_string());
    assert!(e.is_err());
}

#[test]
fn envelopes_equal_direct_host_calls_and_proofs_verify() {
    let (network, id, state) = ([4u8; 32], id(), spec().to_bytes());
    let raw = b"opaque raw transaction bytes".to_vec();
    let (k1, k2) = (mldsa(), slh());
    let keys: Vec<(u16, &Key)> = vec![(1, &k1), (2, &k2)];
    let keys_json = json!([{"slot": 1, "key": mldsa_json()}, {"slot": 2, "key": slh_json()}]);

    let direct = account::creation_envelope(&network, &id, &raw, &state, 0, &keys).unwrap();
    let v = ok("creationEnvelope", json!({
        "network": hex::encode(network), "identity": id_json(&id), "rawTx": hex::encode(&raw),
        "state": hex::encode(&state), "outputIndex": 0, "keys": keys_json,
    }));
    assert_eq!(v["envelope"], hex::encode(&direct));

    let witnesses = vec![witness_args(Some(&[0]), None, Some(b"ot")), b"extra".to_vec()];
    let tx = TxView { raw: &raw, witnesses: &witnesses, input_count: 1 };
    let direct = account::spend_envelope(&network, &id, &state, &tx, &[0], &keys).unwrap();
    let base = json!({
        "network": hex::encode(network), "identity": id_json(&id), "state": hex::encode(&state),
        "rawTx": hex::encode(&raw), "witnesses": witnesses.iter().map(hex::encode).collect::<Vec<_>>(),
        "inputCount": 1, "group": [0], "operation": OP_SPEND, "authKeys": keys_json,
    });
    let v = ok("spendEnvelope", base.clone());
    assert_eq!(v["envelope"], hex::encode(&direct));

    // The envelope parses, and each proof verifies against the entry's public data
    // over the root; a flipped digest bit does not.
    let root = ok("authRoot", base)["root"].as_str().unwrap().to_string();
    let parsed = ok("witnessParse", json!({"bytes": v["envelope"]}));
    let state_json = ok("stateParse", json!({"bytes": hex::encode(&state)}));
    for (i, proof) in parsed["auth"].as_array().unwrap().iter().enumerate() {
        let entry = &state_json["entries"][i];
        let req = |digest: &str| json!({
            "algorithm": entry["algorithm"], "keyMaterial": entry["keyMaterial"], "aux": entry["aux"],
            "digest": digest, "proof": proof["proof"],
        });
        assert_eq!(ok("verifyProof", req(&root))["valid"], true);
        let mut bad = hex::decode(&root).unwrap();
        bad[0] ^= 1;
        assert_eq!(ok("verifyProof", req(&hex::encode(bad)))["valid"], false);
    }

    // installLock keeps output_type.
    let installed = ok("installLock", json!({"witness": hex::encode(&witnesses[0]), "lock": v["envelope"]}));
    assert_eq!(installed["witness"], hex::encode(witness_args(Some(&direct), None, Some(b"ot"))));
}

#[test]
fn transition_checks_report_the_rule() {
    let old = spec();
    let mut new = old.at_sequence(1);
    new.entries[0].key = Key::mldsa(ALG_MLDSA65, [8; 32]).unwrap();
    let req = |op: u8, n: &StateSpec| json!({"operation": op, "old": hex::encode(old.to_bytes()), "new": hex::encode(n.to_bytes())});
    assert_eq!(ok("checkTransition", req(OP_ROTATE, &new))["enroll"], json!([1]));
    let e = call("checkTransition", &req(OP_ROTATE, &old.at_sequence(2)).to_string()).unwrap_err();
    assert_eq!(e, "TransitionSequence (66)");
    let auth = |slots: Value| json!({"state": hex::encode(old.to_bytes()), "operation": OP_SPEND, "slots": slots});
    assert_eq!(ok("checkAuthorization", auth(json!([1, 2])))["ok"], true);
    assert_eq!(call("checkAuthorization", &auth(json!([1])).to_string()).unwrap_err(), "PolicyNotMet (64)");
}

#[test]
fn unknown_method_is_an_error() {
    assert!(call("nope", "{}").is_err());
}
