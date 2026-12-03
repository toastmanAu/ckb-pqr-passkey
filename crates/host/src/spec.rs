//! Plain-data descriptions of states and witnesses, serialized per WIRE-FORMATS.md.

use crate::keys::Key;
use qa_protocol::consts::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeRef {
    pub data_hash: [u8; 32],
    pub sha512: [u8; 64],
}

impl CodeRef {
    pub fn of(elf: &[u8]) -> Self {
        CodeRef {
            data_hash: qa_protocol::script::h256(&[elf]),
            sha512: qa_protocol::transcript::h512(&[elf]),
        }
    }
}

/// One authenticator entry as it appears on chain: public data only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryPublic {
    pub slot: u16,
    pub weight: u16,
    pub capabilities: u16,
    pub algorithm: u32,
    pub family: u16,
    pub profile: u16,
    pub key_mode: u8,
    pub key_material: Vec<u8>,
    pub aux: Vec<u8>,
    pub code: CodeRef,
}

impl EntryPublic {
    pub fn to_bytes(&self) -> Vec<u8> {
        let (key, aux) = (&self.key_material, &self.aux);
        let mut b = Vec::with_capacity(ENTRY_HEADER_LEN + key.len() + aux.len());
        b.extend(((ENTRY_HEADER_LEN + key.len() + aux.len()) as u32).to_le_bytes());
        b.extend(self.slot.to_le_bytes());
        b.extend(self.weight.to_le_bytes());
        b.extend(self.algorithm.to_le_bytes());
        b.extend(self.family.to_le_bytes());
        b.extend(self.profile.to_le_bytes());
        b.extend(self.capabilities.to_le_bytes());
        b.push(self.key_mode);
        b.push(ABI_VERSION);
        b.extend((key.len() as u16).to_le_bytes());
        b.extend((aux.len() as u16).to_le_bytes());
        b.extend(self.code.data_hash);
        b.extend(self.code.sha512);
        b.extend(key);
        b.extend(aux);
        b
    }
}

/// An entry together with the key that controls it (tests and wallets).
#[derive(Clone, Debug)]
pub struct EntrySpec {
    pub slot: u16,
    pub weight: u16,
    pub capabilities: u16,
    pub key: Key,
    pub code: CodeRef,
}

impl EntrySpec {
    pub fn public(&self) -> EntryPublic {
        EntryPublic {
            slot: self.slot,
            weight: self.weight,
            capabilities: self.capabilities,
            algorithm: self.key.algorithm(),
            family: self.key.family(),
            profile: self.key.profile(),
            key_mode: self.key.key_mode(),
            key_material: self.key.key_material(),
            aux: self.key.aux(),
            code: self.code.clone(),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.public().to_bytes()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicySpec {
    pub op: u8,
    pub min_total_weight: u32,
    pub min_distinct_pq: u16,
    /// (family, minimum weight), must be sorted by family for a valid state.
    pub requirements: Vec<(u16, u32)>,
}

impl PolicySpec {
    pub fn to_bytes(&self) -> Vec<u8> {
        let n = self.requirements.len();
        let mut b = Vec::new();
        b.extend(((POLICY_HEADER_LEN + POLICY_REQ_LEN * n) as u16).to_le_bytes());
        b.push(self.op);
        b.push(0);
        b.extend(self.min_total_weight.to_le_bytes());
        b.extend(self.min_distinct_pq.to_le_bytes());
        b.extend((n as u16).to_le_bytes());
        b.extend(0u32.to_le_bytes());
        for (family, weight) in &self.requirements {
            b.extend(family.to_le_bytes());
            b.extend(0u16.to_le_bytes());
            b.extend(weight.to_le_bytes());
        }
        b
    }
}

/// A whole state as it appears on chain: public data only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatePublic {
    pub sequence: u64,
    /// Some(delay) enables recovery.
    pub recovery_delay: Option<u64>,
    pub floor_min_pq: u16,
    pub entries: Vec<EntryPublic>,
    pub policies: Vec<PolicySpec>,
    /// Some(commitment) makes the state PENDING.
    pub pending_commitment: Option<[u8; 64]>,
}

impl StatePublic {
    pub fn enabled_mask(&self) -> u32 {
        if self.recovery_delay.is_some() {
            MASK_RECOVERY
        } else {
            MASK_NO_RECOVERY
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let entries: Vec<u8> = self.entries.iter().flat_map(|e| e.to_bytes()).collect();
        let policies: Vec<u8> = self.policies.iter().flat_map(|p| p.to_bytes()).collect();
        let delay = self.recovery_delay.unwrap_or(0);
        let pending: Vec<u8> = match &self.pending_commitment {
            None => Vec::new(),
            Some(c) => {
                let mut p = Vec::with_capacity(PENDING_LEN);
                p.extend(self.sequence.to_le_bytes());
                p.extend((SINCE_RELATIVE_BLOCKS | delay).to_le_bytes());
                p.extend(self.sequence.wrapping_sub(1).to_le_bytes());
                p.extend(c);
                p.extend(0u64.to_le_bytes());
                p
            }
        };
        let total = STATE_HEADER_LEN + FLOOR_LEN + entries.len() + policies.len() + pending.len();
        let mut b = Vec::with_capacity(total);
        b.extend(STATE_MAGIC);
        b.push(STATE_VERSION);
        b.push(if pending.is_empty() {
            STATUS_ACTIVE
        } else {
            STATUS_PENDING
        });
        b.extend((STATE_HEADER_LEN as u16).to_le_bytes());
        b.extend(self.sequence.to_le_bytes());
        b.extend((self.recovery_delay.is_some() as u32).to_le_bytes());
        b.extend((self.entries.len() as u16).to_le_bytes());
        b.extend((self.policies.len() as u16).to_le_bytes());
        b.extend((FLOOR_LEN as u16).to_le_bytes());
        b.extend(DIGEST_PROFILE_SHA512.to_le_bytes());
        b.extend((entries.len() as u32).to_le_bytes());
        b.extend((policies.len() as u32).to_le_bytes());
        b.extend((pending.len() as u32).to_le_bytes());
        b.extend((total as u32).to_le_bytes());
        b.extend(0u32.to_le_bytes());
        b.extend(delay.to_le_bytes());
        // floor
        b.extend((FLOOR_LEN as u16).to_le_bytes());
        b.push(FLOOR_VERSION);
        b.push(0);
        b.extend(self.floor_min_pq.to_le_bytes());
        b.extend(0u16.to_le_bytes());
        b.extend(self.enabled_mask().to_le_bytes());
        b.extend(0u32.to_le_bytes());
        b.extend(entries);
        b.extend(policies);
        b.extend(pending);
        b
    }
}

/// A state together with the keys that control its entries (tests and wallets).
#[derive(Clone, Debug)]
pub struct StateSpec {
    pub sequence: u64,
    /// Some(delay) enables recovery.
    pub recovery_delay: Option<u64>,
    pub floor_min_pq: u16,
    pub entries: Vec<EntrySpec>,
    pub policies: Vec<PolicySpec>,
    /// Some(commitment) makes the state PENDING.
    pub pending_commitment: Option<[u8; 64]>,
}

impl StateSpec {
    pub fn public(&self) -> StatePublic {
        StatePublic {
            sequence: self.sequence,
            recovery_delay: self.recovery_delay,
            floor_min_pq: self.floor_min_pq,
            entries: self.entries.iter().map(EntrySpec::public).collect(),
            policies: self.policies.clone(),
            pending_commitment: self.pending_commitment,
        }
    }

    pub fn enabled_mask(&self) -> u32 {
        self.public().enabled_mask()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.public().to_bytes()
    }

    /// Same configuration with a different sequence, ACTIVE.
    pub fn at_sequence(&self, sequence: u64) -> Self {
        StateSpec {
            sequence,
            pending_commitment: None,
            ..self.clone()
        }
    }
}

/// AccountWitnessV2 envelope. Proof lists must be sorted by slot for a valid witness.
pub fn witness_bytes(
    operation: u8,
    sequence: u64,
    auth: &[(u16, Vec<u8>)],
    enroll: &[(u16, Vec<u8>)],
) -> Vec<u8> {
    fn section(proofs: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut s = Vec::new();
        for (slot, proof) in proofs {
            s.extend(slot.to_le_bytes());
            s.extend(0u16.to_le_bytes());
            s.extend((proof.len() as u32).to_le_bytes());
            s.extend(proof);
        }
        s
    }
    let a = section(auth);
    let e = section(enroll);
    let total = WITNESS_HEADER_LEN + a.len() + e.len();
    let mut b = Vec::with_capacity(total);
    b.extend(WITNESS_MAGIC);
    b.push(WITNESS_VERSION);
    b.push(operation);
    b.extend((WITNESS_HEADER_LEN as u16).to_le_bytes());
    b.extend(sequence.to_le_bytes());
    b.extend((auth.len() as u16).to_le_bytes());
    b.extend((enroll.len() as u16).to_le_bytes());
    b.extend((a.len() as u32).to_le_bytes());
    b.extend((e.len() as u32).to_le_bytes());
    b.extend((total as u32).to_le_bytes());
    b.extend(a);
    b.extend(e);
    b
}

/// Canonical Molecule WitnessArgs.
pub fn witness_args(
    lock: Option<&[u8]>,
    input_type: Option<&[u8]>,
    output_type: Option<&[u8]>,
) -> Vec<u8> {
    fn opt(x: Option<&[u8]>) -> Vec<u8> {
        match x {
            None => Vec::new(),
            Some(b) => [&(b.len() as u32).to_le_bytes()[..], b].concat(),
        }
    }
    let (l, i, o) = (opt(lock), opt(input_type), opt(output_type));
    let total = 16 + l.len() + i.len() + o.len();
    let mut b = Vec::with_capacity(total);
    b.extend((total as u32).to_le_bytes());
    b.extend(16u32.to_le_bytes());
    b.extend((16 + l.len() as u32).to_le_bytes());
    b.extend((16 + (l.len() + i.len()) as u32).to_le_bytes());
    b.extend(l);
    b.extend(i);
    b.extend(o);
    b
}
