//! AccountWitnessV2 envelope: 32-byte header, auth proofs, enrollment proofs.

use crate::consts::*;
use crate::error::{Error, Result};
use crate::rd::{u16_at, u32_at, u64_at};

#[derive(Clone, Copy, Debug)]
pub struct Proof<'a> {
    pub slot: u16,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct Witness<'a> {
    pub operation: u8,
    pub sequence: u64,
    auth_count: usize,
    enroll_count: usize,
    auth: &'a [u8],
    enroll: &'a [u8],
}

/// Walk one proof section, enforcing strictly ascending nonzero slots, zero reserved
/// field, proof length 1..=MAX_PROOF_LEN and exact section length.
fn check_section(b: &[u8], count: usize) -> Result<()> {
    let mut off = 0usize;
    let mut prev = 0u16;
    for _ in 0..count {
        let slot = u16_at(b, off).map_err(|_| Error::WitnessProofEntry)?;
        let reserved = u16_at(b, off + 2).map_err(|_| Error::WitnessProofEntry)?;
        let len = u32_at(b, off + 4).map_err(|_| Error::WitnessProofEntry)? as usize;
        if reserved != 0 || len == 0 || len > MAX_PROOF_LEN {
            return Err(Error::WitnessProofEntry);
        }
        if slot <= prev {
            return Err(Error::WitnessProofOrder);
        }
        prev = slot;
        // off <= b.len() <= 262144 and len <= 131072: no overflow.
        off += PROOF_ENTRY_HEADER_LEN + len;
        if off > b.len() {
            return Err(Error::WitnessProofEntry);
        }
    }
    if off != b.len() {
        return Err(Error::WitnessLengths);
    }
    Ok(())
}

fn iter_section<'a>(b: &'a [u8], count: usize) -> impl Iterator<Item = Proof<'a>> + Clone {
    let mut off = 0usize;
    (0..count).map_while(move |_| {
        let slot = u16_at(b, off).ok()?;
        let len = u32_at(b, off + 4).ok()? as usize;
        let start = off + PROOF_ENTRY_HEADER_LEN;
        let bytes = b.get(start..start.checked_add(len)?)?;
        off = start + len;
        Some(Proof { slot, bytes })
    })
}

impl<'a> Witness<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Self> {
        if b.len() < WITNESS_HEADER_LEN {
            return Err(Error::WitnessTruncated);
        }
        if b.len() > MAX_WITNESS_ENVELOPE_LEN {
            return Err(Error::TooLarge);
        }
        if &b[0..4] != WITNESS_MAGIC {
            return Err(Error::WitnessMagic);
        }
        if b[4] != WITNESS_VERSION || u16_at(b, 6)? as usize != WITNESS_HEADER_LEN {
            return Err(Error::WitnessHeader);
        }
        let operation = b[5];
        if !(OP_SPEND..=OP_CREATE).contains(&operation) {
            return Err(Error::WitnessOperation);
        }
        let sequence = u64_at(b, 8)?;
        let auth_count = u16_at(b, 16)? as usize;
        let enroll_count = u16_at(b, 18)? as usize;
        if auth_count > MAX_PROOFS_PER_SECTION || enroll_count > MAX_PROOFS_PER_SECTION {
            return Err(Error::WitnessCounts);
        }
        let auth_len = u32_at(b, 20)? as usize;
        let enroll_len = u32_at(b, 24)? as usize;
        let total = u32_at(b, 28)? as usize;
        let expect = WITNESS_HEADER_LEN
            .checked_add(auth_len)
            .and_then(|v| v.checked_add(enroll_len))
            .ok_or(Error::LengthOverflow)?;
        if total != b.len() || expect != total {
            return Err(Error::WitnessLengths);
        }
        let auth = &b[WITNESS_HEADER_LEN..WITNESS_HEADER_LEN + auth_len];
        let enroll = &b[WITNESS_HEADER_LEN + auth_len..];
        check_section(auth, auth_count)?;
        check_section(enroll, enroll_count)?;
        Ok(Witness {
            operation,
            sequence,
            auth_count,
            enroll_count,
            auth,
            enroll,
        })
    }

    pub fn auth_count(&self) -> usize {
        self.auth_count
    }
    pub fn enroll_count(&self) -> usize {
        self.enroll_count
    }
    pub fn auth_proofs(&self) -> impl Iterator<Item = Proof<'a>> + Clone {
        iter_section(self.auth, self.auth_count)
    }
    pub fn enroll_proofs(&self) -> impl Iterator<Item = Proof<'a>> + Clone {
        iter_section(self.enroll, self.enroll_count)
    }
}

/// Canonical Molecule `WitnessArgs { lock, input_type, output_type }` (three BytesOpt).
#[derive(Clone, Copy, Debug)]
pub struct WitnessArgsView<'a> {
    /// Content of `lock` if present (without its 4-byte length).
    pub lock: Option<&'a [u8]>,
    /// Raw serialized `input_type` then `output_type` BytesOpt fields, exactly as found.
    pub tail: &'a [u8],
    input_type_len: usize,
}

fn check_bytes_opt(b: &[u8]) -> Result<Option<&[u8]>> {
    if b.is_empty() {
        return Ok(None);
    }
    let n = u32_at(b, 0).map_err(|_| Error::WitnessArgsMalformed)? as usize;
    if b.len() - 4 != n {
        return Err(Error::WitnessArgsMalformed);
    }
    Ok(Some(&b[4..]))
}

pub const WITNESS_ARGS_HEADER_LEN: usize = 16;

impl<'a> WitnessArgsView<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Self> {
        if b.len() < WITNESS_ARGS_HEADER_LEN {
            return Err(Error::WitnessArgsMalformed);
        }
        let total = u32_at(b, 0)? as usize;
        let o0 = u32_at(b, 4)? as usize;
        let o1 = u32_at(b, 8)? as usize;
        let o2 = u32_at(b, 12)? as usize;
        // Exactly three fields (first offset 16), ascending offsets, no trailing bytes.
        if total != b.len() || o0 != WITNESS_ARGS_HEADER_LEN || o1 < o0 || o2 < o1 || o2 > total {
            return Err(Error::WitnessArgsMalformed);
        }
        let lock = check_bytes_opt(&b[o0..o1])?;
        check_bytes_opt(&b[o1..o2])?;
        check_bytes_opt(&b[o2..])?;
        Ok(WitnessArgsView {
            lock,
            tail: &b[o1..],
            input_type_len: o2 - o1,
        })
    }

    /// Length of this WitnessArgs re-serialized with `lock = Some(empty Bytes)`.
    pub fn stripped_len(&self) -> usize {
        WITNESS_ARGS_HEADER_LEN + 4 + self.tail.len()
    }

    /// The 20 bytes that precede `tail` in the stripped form: table header with
    /// recomputed total/offsets, then the 4-byte zero length of the empty lock.
    pub fn stripped_prefix(&self) -> [u8; 20] {
        let mut p = [0u8; 20];
        let total = self.stripped_len() as u32;
        p[0..4].copy_from_slice(&total.to_le_bytes());
        p[4..8].copy_from_slice(&16u32.to_le_bytes());
        p[8..12].copy_from_slice(&20u32.to_le_bytes());
        p[12..16].copy_from_slice(&(20 + self.input_type_len as u32).to_le_bytes());
        p
    }
}
