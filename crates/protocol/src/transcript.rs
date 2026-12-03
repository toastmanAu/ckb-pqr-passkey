//! SHA-512 transcripts. `FIELD(tag, x) = u16(tag) || u64(len(x)) || x`, all tags present
//! once in ascending order. The hasher enforces that framing itself: a caller that
//! skips a tag, repeats one, or writes the wrong number of bytes gets an error rather
//! than a digest.

use crate::consts::*;
use crate::error::{Error, Result};
use sha2::{Digest, Sha512};

pub type Digest64 = [u8; DIGEST_LEN];

pub fn h512(parts: &[&[u8]]) -> Digest64 {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub struct FieldHasher {
    inner: Sha512,
    next_tag: u16,
    last_tag: u16,
    remaining: u64,
}

impl FieldHasher {
    /// A transcript whose tags are exactly 1..=last_tag.
    pub fn new(last_tag: u16) -> Self {
        FieldHasher {
            inner: Sha512::new(),
            next_tag: 1,
            last_tag,
            remaining: 0,
        }
    }

    /// Open the next field. The previous field must be complete.
    pub fn begin(&mut self, tag: u16, len: u64) -> Result<()> {
        if self.remaining != 0 || tag != self.next_tag || tag > self.last_tag {
            return Err(Error::TranscriptFraming);
        }
        self.inner.update(tag.to_le_bytes());
        self.inner.update(len.to_le_bytes());
        self.next_tag = tag + 1;
        self.remaining = len;
        Ok(())
    }

    pub fn update(&mut self, data: &[u8]) -> Result<()> {
        let n = data.len() as u64;
        if n > self.remaining {
            return Err(Error::TranscriptFraming);
        }
        self.remaining -= n;
        self.inner.update(data);
        Ok(())
    }

    pub fn field(&mut self, tag: u16, data: &[u8]) -> Result<()> {
        self.begin(tag, data.len() as u64)?;
        self.update(data)
    }

    pub fn finish(self) -> Result<Digest64> {
        if self.remaining != 0 || self.next_tag != self.last_tag + 1 {
            return Err(Error::TranscriptFraming);
        }
        Ok(self.inner.finalize().into())
    }
}

pub const AUTH_LAST_TAG: u16 = 13;
pub const ENROLL_LAST_TAG: u16 = 7;

/// Fields 1..=9 of the authorization / creation transcript, everything known before
/// the transaction bytes are streamed.
pub struct AuthPrefix<'a> {
    pub network: &'a [u8],
    pub account_id: &'a [u8],
    pub lock_script: &'a [u8],
    pub operation: u8,
    pub type_script: &'a [u8],
    pub sequence: u64,
    /// Exact current state bytes; empty for CREATE.
    pub state: &'a [u8],
}

impl AuthPrefix<'_> {
    pub fn start(&self) -> Result<FieldHasher> {
        if self.network.len() != 32 || self.account_id.len() != 32 {
            return Err(Error::TranscriptFraming);
        }
        let create = self.operation == OP_CREATE;
        if create && (self.sequence != 0 || !self.state.is_empty()) {
            return Err(Error::TranscriptFraming);
        }
        let mut h = FieldHasher::new(AUTH_LAST_TAG);
        h.field(1, if create { DOMAIN_CREATE } else { DOMAIN_AUTH })?;
        h.field(2, &[TRANSCRIPT_VERSION])?;
        h.field(3, self.network)?;
        h.field(4, self.account_id)?;
        h.field(5, self.lock_script)?;
        h.field(6, &[self.operation])?;
        h.field(7, self.type_script)?;
        h.field(8, &self.sequence.to_le_bytes())?;
        h.field(9, self.state)?;
        Ok(h)
    }
}

/// Byte length of a witness collection body: u32 count, then per entry
/// u64 index || u64 length || bytes.
pub fn collection_len(lens: impl Iterator<Item = u64>) -> Result<u64> {
    let mut total: u64 = 4;
    for l in lens {
        total = total
            .checked_add(16)
            .and_then(|t| t.checked_add(l))
            .ok_or(Error::LengthOverflow)?;
    }
    Ok(total)
}

pub fn collection_entry_header(index: u64, len: u64) -> [u8; 16] {
    let mut h = [0u8; 16];
    h[..8].copy_from_slice(&index.to_le_bytes());
    h[8..].copy_from_slice(&len.to_le_bytes());
    h
}

/// Tag 13: successor global output index (u64) for transitions and CREATE, empty for SPEND.
pub fn finish_auth(mut h: FieldHasher, successor_index: Option<u64>) -> Result<Digest64> {
    match successor_index {
        Some(i) => h.field(13, &i.to_le_bytes())?,
        None => h.field(13, &[])?,
    }
    h.finish()
}

/// Enrollment transcript: proves possession of the key in `slot` of the successor state.
pub fn enrollment_digest(
    network: &[u8],
    account_id: &[u8],
    root: &Digest64,
    successor_sequence: u64,
    successor_state: &[u8],
    slot: u16,
) -> Result<Digest64> {
    if network.len() != 32 || account_id.len() != 32 {
        return Err(Error::TranscriptFraming);
    }
    let mut h = FieldHasher::new(ENROLL_LAST_TAG);
    h.field(1, DOMAIN_ENROLL)?;
    h.field(2, network)?;
    h.field(3, account_id)?;
    h.field(4, root)?;
    h.field(5, &successor_sequence.to_le_bytes())?;
    h.field(6, successor_state)?;
    h.field(7, &slot.to_le_bytes())?;
    h.finish()
}

pub fn recovery_commitment(final_state: &[u8]) -> Digest64 {
    h512(&[DOMAIN_RECOVERY, final_state])
}

/// H512("CKB_ACCOUNT_PUBLIC_KEY_V2" || algorithm u32 || pk length u32 || pk)
pub fn key_commitment(algorithm: u32, public_key: &[u8]) -> Digest64 {
    h512(&[
        DOMAIN_PUBKEY,
        &algorithm.to_le_bytes(),
        &(public_key.len() as u32).to_le_bytes(),
        public_key,
    ])
}
