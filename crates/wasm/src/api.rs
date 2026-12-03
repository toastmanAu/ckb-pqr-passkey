//! JSON API over `qa-host` / `qa-protocol`. Field names are camelCase; byte strings are
//! lowercase hex without prefix; errors are `"<RuleName> (<exit code>)"` for protocol
//! rules so the UI can show exactly which consensus rule a draft violates.

use qa_host::{
    account::{self, AccountError, Identity, TxView},
    keys::{verify_proof, Key},
    spec::{CodeRef, EntryPublic, PolicySpec, StatePublic},
};
use qa_protocol::{
    state::State,
    transcript::recovery_commitment,
    transition::{check_authorization, check_state_since, check_transition, genesis_enrollment, operation_allowed},
    witness::{Witness, WitnessArgsView},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const METHODS: &[&str] = &[
    "version",
    "keyPublic",
    "codeRef",
    "stateBuild",
    "stateParse",
    "identityDerive",
    "identityFromType",
    "creationEnvelope",
    "authRoot",
    "spendEnvelope",
    "transitionEnvelope",
    "installLock",
    "placeholderWitness",
    "witnessParse",
    "checkTransition",
    "checkAuthorization",
    "checkSince",
    "recoveryCommitment",
    "verifyProof",
];

type R<T> = Result<T, String>;

mod hexbytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(b: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(b))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s.strip_prefix("0x").unwrap_or(&s)).map_err(serde::de::Error::custom)
    }
}

fn fixed<const N: usize>(b: &[u8], what: &str) -> R<[u8; N]> {
    b.try_into().map_err(|_| format!("{what} must be {N} bytes, got {}", b.len()))
}

fn rule(e: qa_protocol::Error) -> String {
    format!("{e:?} ({})", e.code())
}

fn acct(e: AccountError) -> String {
    match e {
        AccountError::Protocol(p) => rule(p),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------- shared shapes

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum KeyJson {
    #[serde(rename_all = "camelCase")]
    Mldsa {
        algorithm: u32,
        #[serde(with = "hexbytes")]
        seed: Vec<u8>,
    },
    #[serde(rename_all = "camelCase")]
    Slh {
        suite: u8,
        #[serde(with = "hexbytes")]
        sk_seed: Vec<u8>,
        #[serde(with = "hexbytes")]
        sk_prf: Vec<u8>,
        #[serde(with = "hexbytes")]
        pk_seed: Vec<u8>,
    },
}

impl KeyJson {
    fn key(&self) -> R<Key> {
        match self {
            KeyJson::Mldsa { algorithm, seed } => {
                Key::mldsa(*algorithm, fixed(seed, "ML-DSA seed")?).map_err(|e| format!("{e:?}"))
            }
            KeyJson::Slh { suite, sk_seed, sk_prf, pk_seed } => {
                Key::slh(*suite, sk_seed, sk_prf, pk_seed).map_err(|e| format!("{e:?}"))
            }
        }
    }
}

#[derive(Deserialize)]
struct SlotKey {
    slot: u16,
    key: KeyJson,
}

fn signers(list: &[SlotKey]) -> R<Vec<(u16, Key)>> {
    list.iter().map(|s| Ok((s.slot, s.key.key()?))).collect()
}

fn borrow(keys: &[(u16, Key)]) -> Vec<(u16, &Key)> {
    keys.iter().map(|(s, k)| (*s, k)).collect()
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EntryJson {
    slot: u16,
    weight: u16,
    capabilities: u16,
    algorithm: u32,
    family: u16,
    profile: u16,
    key_mode: u8,
    #[serde(with = "hexbytes")]
    key_material: Vec<u8>,
    #[serde(with = "hexbytes")]
    aux: Vec<u8>,
    #[serde(with = "hexbytes")]
    code_data_hash: Vec<u8>,
    #[serde(with = "hexbytes")]
    code_sha512: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyJson {
    op: u8,
    min_total_weight: u32,
    min_distinct_pq: u16,
    /// [family, minimum weight]
    requirements: Vec<(u16, u32)>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StateJson {
    /// Decimal string: u64 does not fit a JavaScript number.
    sequence: String,
    /// Decimal string, or null when recovery is disabled.
    recovery_delay: Option<String>,
    floor_min_pq: u16,
    entries: Vec<EntryJson>,
    policies: Vec<PolicyJson>,
    /// Hex commitment when PENDING, else null.
    pending_commitment: Option<String>,
}

fn u64_str(s: &str, what: &str) -> R<u64> {
    s.parse().map_err(|_| format!("{what} must be a decimal u64 string"))
}

impl StateJson {
    fn to_public(&self) -> R<StatePublic> {
        Ok(StatePublic {
            sequence: u64_str(&self.sequence, "sequence")?,
            recovery_delay: self.recovery_delay.as_deref().map(|d| u64_str(d, "recoveryDelay")).transpose()?,
            floor_min_pq: self.floor_min_pq,
            entries: self
                .entries
                .iter()
                .map(|e| {
                    Ok(EntryPublic {
                        slot: e.slot,
                        weight: e.weight,
                        capabilities: e.capabilities,
                        algorithm: e.algorithm,
                        family: e.family,
                        profile: e.profile,
                        key_mode: e.key_mode,
                        key_material: e.key_material.clone(),
                        aux: e.aux.clone(),
                        code: CodeRef {
                            data_hash: fixed(&e.code_data_hash, "codeDataHash")?,
                            sha512: fixed(&e.code_sha512, "codeSha512")?,
                        },
                    })
                })
                .collect::<R<_>>()?,
            policies: self
                .policies
                .iter()
                .map(|p| PolicySpec {
                    op: p.op,
                    min_total_weight: p.min_total_weight,
                    min_distinct_pq: p.min_distinct_pq,
                    requirements: p.requirements.clone(),
                })
                .collect(),
            pending_commitment: self
                .pending_commitment
                .as_deref()
                .map(|c| fixed(&hex::decode(c).map_err(|e| e.to_string())?, "pendingCommitment"))
                .transpose()?,
        })
    }

    fn from_state(s: &State<'_>) -> Self {
        StateJson {
            sequence: s.sequence.to_string(),
            recovery_delay: s.recovery_enabled.then(|| s.recovery_delay_blocks.to_string()),
            floor_min_pq: s.floor_min_pq,
            entries: s
                .entries()
                .map(|e| EntryJson {
                    slot: e.slot,
                    weight: e.weight,
                    capabilities: e.capabilities,
                    algorithm: e.algorithm,
                    family: e.family,
                    profile: e.profile,
                    key_mode: e.key_mode,
                    key_material: e.key.to_vec(),
                    aux: e.aux.to_vec(),
                    code_data_hash: e.code_data_hash.to_vec(),
                    code_sha512: e.code_sha512.to_vec(),
                })
                .collect(),
            policies: s
                .policies()
                .map(|p| PolicyJson {
                    op: p.op,
                    min_total_weight: p.min_total_weight,
                    min_distinct_pq: p.min_distinct_pq,
                    requirements: p.requirements().collect(),
                })
                .collect(),
            pending_commitment: s.pending.as_ref().map(|p| hex::encode(p.commitment)),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdentityJson {
    #[serde(with = "hexbytes")]
    type_script: Vec<u8>,
    #[serde(with = "hexbytes")]
    lock_script: Vec<u8>,
    #[serde(with = "hexbytes")]
    account_id: Vec<u8>,
}

impl IdentityJson {
    fn to_identity(&self) -> R<Identity> {
        Ok(Identity {
            type_script: self.type_script.clone(),
            lock_script: self.lock_script.clone(),
            account_id: fixed(&self.account_id, "accountId")?,
        })
    }
    fn from_identity(id: Identity) -> Self {
        IdentityJson {
            type_script: id.type_script,
            lock_script: id.lock_script,
            account_id: id.account_id.to_vec(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TxJson {
    #[serde(with = "hexbytes")]
    raw_tx: Vec<u8>,
    witnesses: Vec<String>,
    input_count: usize,
}

impl TxJson {
    fn witnesses(&self) -> R<Vec<Vec<u8>>> {
        self.witnesses
            .iter()
            .map(|w| hex::decode(w.strip_prefix("0x").unwrap_or(w)).map_err(|e| e.to_string()))
            .collect()
    }
}

// ---------------------------------------------------------------- requests

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HexOnly {
    #[serde(with = "hexbytes")]
    bytes: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeriveReq {
    #[serde(with = "hexbytes")]
    kernel_hash: Vec<u8>,
    /// Packed CellInput (44 bytes): since u64 || tx hash || index u32.
    #[serde(with = "hexbytes", default)]
    first_input: Vec<u8>,
    #[serde(default)]
    output_index: u32,
    #[serde(with = "hexbytes", default)]
    type_script: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateReq {
    #[serde(with = "hexbytes")]
    network: Vec<u8>,
    identity: IdentityJson,
    #[serde(with = "hexbytes")]
    raw_tx: Vec<u8>,
    #[serde(with = "hexbytes")]
    state: Vec<u8>,
    output_index: u32,
    keys: Vec<SlotKey>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthReq {
    #[serde(with = "hexbytes")]
    network: Vec<u8>,
    identity: IdentityJson,
    #[serde(with = "hexbytes")]
    state: Vec<u8>,
    #[serde(default)]
    operation: u8,
    #[serde(flatten)]
    tx: TxJson,
    group: Vec<usize>,
    #[serde(default)]
    successor_index: Option<u32>,
    #[serde(with = "hexbytes", default)]
    successor_state: Vec<u8>,
    #[serde(default)]
    auth_keys: Vec<SlotKey>,
    #[serde(default)]
    enroll_keys: Vec<SlotKey>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TransitionCheckReq {
    operation: u8,
    #[serde(with = "hexbytes")]
    old: Vec<u8>,
    #[serde(with = "hexbytes")]
    new: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthCheckReq {
    #[serde(with = "hexbytes")]
    state: Vec<u8>,
    operation: u8,
    slots: Vec<u16>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SinceReq {
    #[serde(with = "hexbytes")]
    state: Vec<u8>,
    operation: u8,
    /// Decimal string.
    since: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifyReq {
    algorithm: u32,
    #[serde(with = "hexbytes")]
    key_material: Vec<u8>,
    #[serde(with = "hexbytes")]
    aux: Vec<u8>,
    #[serde(with = "hexbytes")]
    digest: Vec<u8>,
    #[serde(with = "hexbytes")]
    proof: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstallReq {
    #[serde(with = "hexbytes")]
    witness: Vec<u8>,
    #[serde(with = "hexbytes")]
    lock: Vec<u8>,
}

fn parse<'a, T: Deserialize<'a>>(request: &'a str) -> R<T> {
    serde_json::from_str(request).map_err(|e| format!("bad request: {e}"))
}

fn out(v: Value) -> R<String> {
    Ok(v.to_string())
}

fn proofs_json(w: &Witness<'_>) -> Value {
    let list = |it: &mut dyn Iterator<Item = qa_protocol::witness::Proof<'_>>| -> Vec<Value> {
        it.map(|p| json!({"slot": p.slot, "proof": hex::encode(p.bytes)})).collect()
    };
    json!({
        "operation": w.operation,
        "sequence": w.sequence.to_string(),
        "auth": list(&mut w.auth_proofs()),
        "enroll": list(&mut w.enroll_proofs()),
    })
}

/// Dispatch one call. See `METHODS`.
pub fn call(method: &str, request: &str) -> R<String> {
    match method {
        "version" => out(json!({
            "protocol": env!("CARGO_PKG_VERSION"),
            "stateVersion": qa_protocol::consts::STATE_VERSION,
            "abiVersion": qa_protocol::consts::ABI_VERSION,
            "methods": METHODS,
        })),
        "keyPublic" => {
            let key = parse::<KeyJson>(request)?.key()?;
            out(json!({
                "algorithm": key.algorithm(),
                "family": key.family(),
                "profile": key.profile(),
                "keyMode": key.key_mode(),
                "publicKey": hex::encode(key.public_key().map_err(|e| format!("{e:?}"))?),
                "keyMaterial": hex::encode(key.key_material()),
                "aux": hex::encode(key.aux()),
            }))
        }
        "codeRef" => {
            let code = CodeRef::of(&parse::<HexOnly>(request)?.bytes);
            out(json!({"dataHash": hex::encode(code.data_hash), "sha512": hex::encode(code.sha512)}))
        }
        "stateBuild" => {
            let bytes = parse::<StateJson>(request)?.to_public()?.to_bytes();
            // Never hand back bytes the kernel would refuse.
            State::parse(&bytes).map_err(rule)?;
            out(json!({"bytes": hex::encode(bytes)}))
        }
        "stateParse" => {
            let bytes = parse::<HexOnly>(request)?.bytes;
            let state = State::parse(&bytes).map_err(rule)?;
            let mut v = serde_json::to_value(StateJson::from_state(&state)).map_err(|e| e.to_string())?;
            v["status"] = json!(state.status);
            v["enabledMask"] = json!(state.enabled_mask);
            v["genesisEnrollment"] = json!(genesis_enrollment(&state).map_err(rule)?.as_slice());
            v["allowedOperations"] = json!((1u8..=7).filter(|op| operation_allowed(*op, &state)).collect::<Vec<_>>());
            if let Some(p) = &state.pending {
                v["pending"] = json!({
                    "nonce": p.nonce.to_string(),
                    "requiredSince": p.required_since.to_string(),
                    "initiatingSequence": p.initiating_sequence.to_string(),
                });
            }
            out(v)
        }
        "identityDerive" => {
            let r = parse::<DeriveReq>(request)?;
            let id = Identity::derive(&fixed(&r.kernel_hash, "kernelHash")?, &r.first_input, r.output_index as u64)
                .map_err(acct)?;
            out(serde_json::to_value(IdentityJson::from_identity(id)).unwrap())
        }
        "identityFromType" => {
            let r = parse::<DeriveReq>(request)?;
            let kernel = fixed(&r.kernel_hash, "kernelHash")?;
            let view = qa_protocol::script::ScriptView::parse(&r.type_script).map_err(rule)?;
            let role = qa_protocol::script::role_of(&view).map_err(rule)?;
            if view.code_hash != kernel || !matches!(role, qa_protocol::script::Role::StateType { .. }) {
                return Err("not a state type script of this kernel".into());
            }
            let id = Identity::from_type_script(&kernel, &r.type_script).map_err(acct)?;
            out(serde_json::to_value(IdentityJson::from_identity(id)).unwrap())
        }
        "creationEnvelope" => {
            let r = parse::<CreateReq>(request)?;
            let keys = signers(&r.keys)?;
            let envelope = account::creation_envelope(
                &fixed(&r.network, "network")?,
                &r.identity.to_identity()?,
                &r.raw_tx,
                &r.state,
                r.output_index as u64,
                &borrow(&keys),
            )
            .map_err(acct)?;
            out(json!({"envelope": hex::encode(envelope)}))
        }
        "authRoot" | "spendEnvelope" | "transitionEnvelope" => {
            let r = parse::<AuthReq>(request)?;
            let network = fixed(&r.network, "network")?;
            let id = r.identity.to_identity()?;
            let witnesses = r.tx.witnesses()?;
            let tx = TxView { raw: &r.tx.raw_tx, witnesses: &witnesses, input_count: r.tx.input_count };
            let auth = signers(&r.auth_keys)?;
            match method {
                "authRoot" => {
                    let root = account::auth_root(
                        &network, &id, &r.state, r.operation, &tx, &r.group, r.successor_index.map(u64::from),
                    )
                    .map_err(acct)?;
                    out(json!({"root": hex::encode(root)}))
                }
                "spendEnvelope" => {
                    let envelope =
                        account::spend_envelope(&network, &id, &r.state, &tx, &r.group, &borrow(&auth)).map_err(acct)?;
                    out(json!({"envelope": hex::encode(envelope)}))
                }
                _ => {
                    let enroll = signers(&r.enroll_keys)?;
                    let successor_index = r.successor_index.ok_or("successorIndex required")?;
                    let envelope = account::transition_envelope(
                        &network,
                        &id,
                        &r.state,
                        r.operation,
                        &r.successor_state,
                        successor_index as u64,
                        &tx,
                        &r.group,
                        &borrow(&auth),
                        &borrow(&enroll),
                    )
                    .map_err(acct)?;
                    out(json!({"envelope": hex::encode(envelope)}))
                }
            }
        }
        "installLock" => {
            let r = parse::<InstallReq>(request)?;
            out(json!({"witness": hex::encode(account::install_lock(&r.witness, &r.lock).map_err(acct)?)}))
        }
        "placeholderWitness" => out(json!({"witness": hex::encode(account::placeholder_witness())})),
        "witnessParse" => {
            let bytes = parse::<HexOnly>(request)?.bytes;
            // Accept either a raw envelope (CREATE) or a WitnessArgs carrying one in `lock`.
            if let Ok(w) = Witness::parse(&bytes) {
                return out(proofs_json(&w));
            }
            let args = WitnessArgsView::parse(&bytes).map_err(rule)?;
            let lock = args.lock.ok_or_else(|| rule(qa_protocol::Error::WitnessMissing))?;
            out(proofs_json(&Witness::parse(lock).map_err(rule)?))
        }
        "checkTransition" => {
            let r = parse::<TransitionCheckReq>(request)?;
            let old = State::parse(&r.old).map_err(rule)?;
            let new = State::parse(&r.new).map_err(rule)?;
            let set = check_transition(r.operation, &old, &new).map_err(rule)?;
            out(json!({"enroll": set.as_slice()}))
        }
        "checkAuthorization" => {
            let r = parse::<AuthCheckReq>(request)?;
            let state = State::parse(&r.state).map_err(rule)?;
            check_authorization(&state, r.operation, &r.slots).map_err(rule)?;
            out(json!({"ok": true}))
        }
        "checkSince" => {
            let r = parse::<SinceReq>(request)?;
            let state = State::parse(&r.state).map_err(rule)?;
            check_state_since(r.operation, &state, u64_str(&r.since, "since")?).map_err(rule)?;
            out(json!({"ok": true}))
        }
        "recoveryCommitment" => {
            let bytes = parse::<HexOnly>(request)?.bytes;
            State::parse(&bytes).map_err(rule)?;
            out(json!({"commitment": hex::encode(recovery_commitment(&bytes))}))
        }
        "verifyProof" => {
            let r = parse::<VerifyReq>(request)?;
            let valid = verify_proof(r.algorithm, &r.key_material, &r.aux, &fixed(&r.digest, "digest")?, &r.proof)
                .map_err(|e| format!("{e:?}"))?;
            out(json!({"valid": valid}))
        }
        other => Err(format!("unknown method {other}")),
    }
}
