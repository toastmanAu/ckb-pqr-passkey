//! Deterministic transcript vectors for independent implementers:
//! `vectors/v0.8.1/transcript.json`. This test regenerates the file's content from the
//! Rust implementation and requires it to equal the committed file;
//! `vectors/check_transcript.py` recomputes every value in pure Python.
//!
//!   QA_WRITE_VECTORS=1 cargo test --release -p qa-host --test gen_vectors   # rewrite
//!
//! The raw transaction is an opaque byte string here (the transcript never parses it),
//! so these vectors pin hashing and framing, not transaction validity.

use qa_host::{
    account::{self, Identity, TxView},
    keys::Key,
    spec::{witness_args, CodeRef, EntrySpec, PolicySpec, StateSpec},
};
use qa_protocol::{
    consts::*,
    transcript::{enrollment_digest, key_commitment, recovery_commitment},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

fn sha256(b: &[u8]) -> String {
    hx(&Sha256::digest(b))
}

fn state(mldsa: &Key, slh: &Key, sequence: u64) -> StateSpec {
    let code = |tag: u8| CodeRef { data_hash: [tag; 32], sha512: [tag ^ 0xff; 64] };
    let entry = |slot: u16, key: &Key, tag: u8| EntrySpec {
        slot,
        weight: 1,
        capabilities: 0x63,
        key: key.clone(),
        code: code(tag),
    };
    StateSpec {
        sequence,
        recovery_delay: None,
        floor_min_pq: 2,
        entries: vec![entry(1, mldsa, 0xa1), entry(2, slh, 0xa2)],
        policies: [1u8, 2, 6, 7]
            .iter()
            .map(|op| PolicySpec {
                op: *op,
                min_total_weight: 2,
                min_distinct_pq: 2,
                requirements: vec![(FAMILY_LATTICE, 1), (FAMILY_STATELESS_HASH, 1)],
            })
            .collect(),
        pending_commitment: None,
    }
}

fn build() -> Value {
    let network = [0x4e; 32];
    let kernel_hash = [0x11; 32];
    let first_input: Vec<u8> = (0u8..44).collect();
    let id = Identity::derive(&kernel_hash, &first_input, 0).unwrap();

    let mldsa = Key::mldsa(ALG_MLDSA65, [7u8; 32]).unwrap();
    let slh = Key::slh(0x03, &[3u8; 24], &[0x56u8; 24], &[0xa9u8; 24]).unwrap();
    let new_mldsa = Key::mldsa(ALG_MLDSA65, [8u8; 32]).unwrap();
    let current = state(&mldsa, &slh, 5).to_bytes();
    let successor = state(&new_mldsa, &slh, 6).to_bytes();

    let raw_tx: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
    let witnesses = vec![
        witness_args(Some(&[0xee; 9]), Some(b"in"), None),
        Vec::new(),
        b"other party".to_vec(),
        b"extra-1".to_vec(),
        Vec::new(),
    ];
    // Inputs 0 and 1 belong to the account, input 2 to someone else; 3 and 4 are extra.
    let view = TxView { raw: &raw_tx, witnesses: &witnesses, input_count: 3 };
    let spend_root = account::auth_root(&network, &id, &current, OP_SPEND, &view, &[0, 1], None).unwrap();
    let rotate_view = TxView { raw: &raw_tx, witnesses: &witnesses[..1], input_count: 1 };
    let rotate_root =
        account::auth_root(&network, &id, &current, OP_ROTATE, &rotate_view, &[0], Some(0)).unwrap();
    let enroll = enrollment_digest(&network, &id.account_id, &rotate_root, 6, &successor, 1).unwrap();

    let genesis = state(&mldsa, &slh, 0).to_bytes();
    let creation = account::creation_envelope(&network, &id, &raw_tx, &genesis, 0, &[(1, &mldsa), (2, &slh)]).unwrap();
    let spend_envelope =
        account::spend_envelope(&network, &id, &current, &view, &[0, 1], &[(1, &mldsa), (2, &slh)]).unwrap();
    let mldsa_pk = mldsa.public_key().unwrap();

    json!({
        "description": "CKB Quantum Account v0.8.1 transcript vectors. Hex without 0x. raw_tx is opaque.",
        "network": hx(&network),
        "kernel_data_hash": hx(&kernel_hash),
        "first_input": hx(&first_input),
        "state_output_index": 0,
        "identity": {
            "type_script": hx(&id.type_script),
            "account_id": hx(&id.account_id),
            "lock_script": hx(&id.lock_script),
        },
        "keys": {
            "mldsa65_seed": hx(&[7u8; 32]),
            "mldsa65_public_key_sha256": sha256(&mldsa_pk),
            "mldsa65_public_key_len": mldsa_pk.len(),
            "mldsa65_key_commitment": hx(&key_commitment(ALG_MLDSA65, &mldsa_pk)),
            "slh_sha2_192s_sk_seed": hx(&[3u8; 24]),
            "slh_sha2_192s_sk_prf": hx(&[0x56u8; 24]),
            "slh_sha2_192s_pk_seed": hx(&[0xa9u8; 24]),
            "slh_sha2_192s_public_key": hx(&slh.public_key().unwrap()),
        },
        "state_sequence_5": hx(&current),
        "successor_state_sequence_6": hx(&successor),
        "genesis_state": hx(&genesis),
        "raw_tx": hx(&raw_tx),
        "spend": {
            "input_count": 3,
            "group": [0, 1],
            "witnesses": witnesses.iter().map(|w| hx(w)).collect::<Vec<_>>(),
            "authorization_root": hx(&spend_root),
            "envelope_len": spend_envelope.len(),
            "envelope_sha256": sha256(&spend_envelope),
        },
        "rotate": {
            "input_count": 1,
            "group": [0],
            "witnesses": [hx(&witnesses[0])],
            "successor_index": 0,
            "authorization_root": hx(&rotate_root),
            "enrollment_slot": 1,
            "enrollment_digest": hx(&enroll),
        },
        "create": {
            "envelope_len": creation.len(),
            "envelope_sha256": sha256(&creation),
            "creation_root": hx(&qa_host::transcript::creation_root(
                &qa_protocol::transcript::AuthPrefix {
                    network: &network,
                    account_id: &id.account_id,
                    lock_script: &id.lock_script,
                    operation: OP_CREATE,
                    type_script: &id.type_script,
                    sequence: 0,
                    state: &[],
                },
                &raw_tx,
                0,
            ).unwrap()),
        },
        "recovery_commitment_of_successor": hx(&recovery_commitment(&successor)),
    })
}

#[test]
fn transcript_vectors_match_the_committed_file() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/v0.8.1/transcript.json");
    let text = serde_json::to_string_pretty(&build()).unwrap() + "\n";
    if std::env::var_os("QA_WRITE_VECTORS").is_some() {
        std::fs::write(path, &text).unwrap();
    }
    let committed = std::fs::read_to_string(path).expect("vectors/v0.8.1/transcript.json");
    assert!(committed == text, "transcript vectors changed; if intended, rerun with QA_WRITE_VECTORS=1");
}
