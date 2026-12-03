//! Byte-level account operations: identity derivation, roots and witness envelopes over
//! already-serialized CKB structures. No CKB library types appear here, so the same
//! code serves the VM tests, the full-node tests and the browser (WASM).
//!
//! The caller supplies the exact packed `RawTransaction` and witnesses; nothing here
//! re-serializes native CKB structures.

use crate::{
    keys::{Key, KeyError},
    spec::{witness_args, witness_bytes},
    transcript::{authorization_root, creation_root, TxWitnesses},
};
use qa_protocol::{
    consts::*,
    script::{account_lock_script, creation_id, h256, state_type_script},
    transcript::{enrollment_digest, AuthPrefix, Digest64},
    witness::WitnessArgsView,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountError {
    Protocol(qa_protocol::Error),
    Key(KeyError),
    /// A slot was asked to sign but no key for it was supplied.
    MissingKey(u16),
    /// State bytes shorter than the fixed header.
    StateTooShort,
    /// A witness index does not exist in the transaction.
    WitnessIndex(usize),
}

impl From<qa_protocol::Error> for AccountError {
    fn from(e: qa_protocol::Error) -> Self {
        AccountError::Protocol(e)
    }
}
impl From<KeyError> for AccountError {
    fn from(e: KeyError) -> Self {
        AccountError::Key(e)
    }
}
impl core::fmt::Display for AccountError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AccountError::Protocol(e) => write!(f, "protocol rule {e:?} ({})", e.code()),
            AccountError::Key(e) => write!(f, "key error {e:?}"),
            AccountError::MissingKey(slot) => write!(f, "no key supplied for slot {slot}"),
            AccountError::StateTooShort => write!(f, "state bytes shorter than the header"),
            AccountError::WitnessIndex(i) => write!(f, "transaction has no witness {i}"),
        }
    }
}
impl std::error::Error for AccountError {}

pub type Result<T> = core::result::Result<T, AccountError>;

/// The two scripts and the identifier that define one account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// Packed state type Script (87 bytes).
    pub type_script: Vec<u8>,
    /// Packed account lock Script (86 bytes).
    pub lock_script: Vec<u8>,
    pub account_id: [u8; 32],
}

impl Identity {
    /// Identity of the account whose state is created at global output
    /// `state_output_index` of a transaction whose first input is `first_input`
    /// (packed CellInput, 44 bytes).
    pub fn derive(kernel_hash: &[u8; 32], first_input: &[u8], state_output_index: u64) -> Result<Self> {
        let cid = creation_id(first_input, state_output_index)?;
        let type_script = state_type_script(kernel_hash, &cid)?.to_vec();
        let account_id = h256(&[&type_script]);
        let lock_script = account_lock_script(kernel_hash, &account_id)?.to_vec();
        Ok(Identity { type_script, lock_script, account_id })
    }

    /// Identity from an existing packed state type Script.
    pub fn from_type_script(kernel_hash: &[u8; 32], type_script: &[u8]) -> Result<Self> {
        let account_id = h256(&[type_script]);
        let lock_script = account_lock_script(kernel_hash, &account_id)?.to_vec();
        Ok(Identity { type_script: type_script.to_vec(), lock_script, account_id })
    }
}

/// A transaction as the signer sees it.
pub struct TxView<'a> {
    /// Exact packed RawTransaction.
    pub raw: &'a [u8],
    /// Every witness, in order.
    pub witnesses: &'a [Vec<u8>],
    pub input_count: usize,
}

/// Keys available for signing, by slot.
pub type Signers<'a> = [(u16, &'a Key)];

fn sequence_of(state: &[u8]) -> Result<u64> {
    let b: [u8; 8] = state.get(8..16).and_then(|s| s.try_into().ok()).ok_or(AccountError::StateTooShort)?;
    Ok(u64::from_le_bytes(b))
}

/// Proofs sorted by slot, as the envelope requires.
fn prove_all(signers: &Signers<'_>, enrollment: bool, digest_for: impl Fn(u16) -> Result<Digest64>) -> Result<Vec<(u16, Vec<u8>)>> {
    let mut out = Vec::with_capacity(signers.len());
    for (slot, key) in signers {
        out.push((*slot, key.prove(&digest_for(*slot)?, enrollment)?));
    }
    out.sort_by_key(|(slot, _)| *slot);
    Ok(out)
}

/// CREATE envelope: every listed slot proves possession over the creation root.
/// Goes in the raw witness at `input_count + state_output_index`.
pub fn creation_envelope(
    network: &[u8; 32],
    id: &Identity,
    raw_tx: &[u8],
    state: &[u8],
    state_output_index: u64,
    enroll: &Signers<'_>,
) -> Result<Vec<u8>> {
    let root = creation_root(
        &AuthPrefix {
            network,
            account_id: &id.account_id,
            lock_script: &id.lock_script,
            operation: OP_CREATE,
            type_script: &id.type_script,
            sequence: 0,
            state: &[],
        },
        raw_tx,
        state_output_index,
    )?;
    let proofs = prove_all(enroll, true, |slot| {
        Ok(enrollment_digest(network, &id.account_id, &root, 0, state, slot)?)
    })?;
    Ok(witness_bytes(OP_CREATE, 0, &[], &proofs))
}

/// Authorization root for operations 1..=7 over the witnesses currently in `tx`.
/// `group` lists the global input indices of this account's lock group, ascending;
/// witness `group[0]` must already be a WitnessArgs with `lock` present.
pub fn auth_root(
    network: &[u8; 32],
    id: &Identity,
    state: &[u8],
    operation: u8,
    tx: &TxView<'_>,
    group: &[usize],
    successor_index: Option<u64>,
) -> Result<Digest64> {
    let witness = |i: usize| tx.witnesses.get(i).map(Vec::as_slice).ok_or(AccountError::WitnessIndex(i));
    let mut group_witnesses = Vec::with_capacity(group.len());
    for &i in group {
        group_witnesses.push((i as u64, witness(i)?));
    }
    let parts = TxWitnesses {
        group: group_witnesses,
        extra: (tx.input_count..tx.witnesses.len())
            .map(|i| (i as u64, tx.witnesses[i].as_slice()))
            .collect(),
    };
    Ok(authorization_root(
        &AuthPrefix {
            network,
            account_id: &id.account_id,
            lock_script: &id.lock_script,
            operation,
            type_script: &id.type_script,
            sequence: sequence_of(state)?,
            state,
        },
        tx.raw,
        &parts,
        successor_index,
    )?)
}

/// SPEND envelope for the lock group `group`.
pub fn spend_envelope(
    network: &[u8; 32],
    id: &Identity,
    state: &[u8],
    tx: &TxView<'_>,
    group: &[usize],
    auth: &Signers<'_>,
) -> Result<Vec<u8>> {
    let root = auth_root(network, id, state, OP_SPEND, tx, group, None)?;
    let proofs = prove_all(auth, false, |_| Ok(root))?;
    Ok(witness_bytes(OP_SPEND, sequence_of(state)?, &proofs, &[]))
}

/// Envelope for a state transition (operations 2..=7): `auth` keys of the CURRENT state
/// authorize, `enroll` keys of the SUCCESSOR state prove possession.
#[allow(clippy::too_many_arguments)]
pub fn transition_envelope(
    network: &[u8; 32],
    id: &Identity,
    state: &[u8],
    operation: u8,
    successor_state: &[u8],
    successor_index: u64,
    tx: &TxView<'_>,
    group: &[usize],
    auth: &Signers<'_>,
    enroll: &Signers<'_>,
) -> Result<Vec<u8>> {
    let root = auth_root(network, id, state, operation, tx, group, Some(successor_index))?;
    let successor_sequence = sequence_of(successor_state)?;
    let auth_proofs = prove_all(auth, false, |_| Ok(root))?;
    let enroll_proofs = prove_all(enroll, true, |slot| {
        Ok(enrollment_digest(network, &id.account_id, &root, successor_sequence, successor_state, slot)?)
    })?;
    Ok(witness_bytes(operation, sequence_of(state)?, &auth_proofs, &enroll_proofs))
}

/// Replace the `lock` field of a WitnessArgs, keeping `input_type` and `output_type`
/// byte for byte.
pub fn install_lock(witness: &[u8], lock: &[u8]) -> Result<Vec<u8>> {
    let view = WitnessArgsView::parse(witness)?;
    // stripped_prefix() is the 16-byte table header plus an empty `lock` (4 bytes);
    // its third offset therefore sits 20 bytes before the end of `input_type`.
    let prefix = view.stripped_prefix();
    let input_type_end = u32::from_le_bytes([prefix[12], prefix[13], prefix[14], prefix[15]]) as usize;
    let input_type_len = input_type_end - 20;
    let lock_field = 4 + lock.len();
    let total = 16 + lock_field + view.tail.len();
    let mut w = Vec::with_capacity(total);
    w.extend((total as u32).to_le_bytes());
    w.extend(16u32.to_le_bytes());
    w.extend(((16 + lock_field) as u32).to_le_bytes());
    w.extend(((16 + lock_field + input_type_len) as u32).to_le_bytes());
    w.extend((lock.len() as u32).to_le_bytes());
    w.extend(lock);
    w.extend(view.tail);
    Ok(w)
}

/// A WitnessArgs holding only a one-byte lock placeholder: the form the first group
/// witness must have before the authorization root is computed.
pub fn placeholder_witness() -> Vec<u8> {
    witness_args(Some(&[0u8]), None, None)
}
