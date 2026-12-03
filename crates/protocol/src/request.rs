//! VerifierRequestV2: 40-byte header, then digest, key material, aux, proof.
//! The kernel builds the header from trusted state; the child re-validates everything.

use crate::consts::*;
use crate::error::{Error, Result};
use crate::rd::{u16_at, u32_at};

#[derive(Clone, Copy, Debug)]
pub struct RequestFields {
    pub flags: u8,
    pub algorithm: u32,
    pub slot: u16,
    pub operation: u8,
    pub key_mode: u8,
    pub profile: u16,
    pub key_len: usize,
    pub aux_len: usize,
    pub proof_len: usize,
}

/// Build the request header for digest profile 1 (SHA-512, 64 bytes).
pub fn build_header(f: &RequestFields) -> Result<[u8; REQUEST_HEADER_LEN]> {
    if f.key_len > MAX_KEY_LEN
        || f.aux_len > MAX_AUX_LEN
        || f.proof_len == 0
        || f.proof_len > MAX_PROOF_LEN
        || f.flags & !REQUEST_FLAG_ENROLLMENT != 0
    {
        return Err(Error::RequestMalformed);
    }
    let total = REQUEST_HEADER_LEN + DIGEST_LEN + f.key_len + f.aux_len + f.proof_len;
    if total > MAX_REQUEST_LEN {
        return Err(Error::RequestMalformed);
    }
    let mut h = [0u8; REQUEST_HEADER_LEN];
    h[0..4].copy_from_slice(REQUEST_MAGIC);
    h[4] = ABI_VERSION;
    h[5] = f.flags;
    h[6..8].copy_from_slice(&(REQUEST_HEADER_LEN as u16).to_le_bytes());
    h[8..12].copy_from_slice(&f.algorithm.to_le_bytes());
    h[12..14].copy_from_slice(&f.slot.to_le_bytes());
    h[14] = f.operation;
    h[15] = f.key_mode;
    h[16..18].copy_from_slice(&f.profile.to_le_bytes());
    h[18..20].copy_from_slice(&DIGEST_PROFILE_SHA512.to_le_bytes());
    h[20..22].copy_from_slice(&(DIGEST_LEN as u16).to_le_bytes());
    h[22..24].copy_from_slice(&(f.key_len as u16).to_le_bytes());
    h[24..28].copy_from_slice(&(f.aux_len as u32).to_le_bytes());
    h[28..32].copy_from_slice(&(f.proof_len as u32).to_le_bytes());
    h[32..36].copy_from_slice(&(total as u32).to_le_bytes());
    Ok(h)
}

/// Total request length announced by a header, after validating every header field.
/// The child calls this on the first 40 bytes before reading the body.
pub fn header_total_len(h: &[u8]) -> Result<usize> {
    if h.len() < REQUEST_HEADER_LEN || &h[0..4] != REQUEST_MAGIC {
        return Err(Error::RequestMalformed);
    }
    if h[4] != ABI_VERSION
        || h[5] & !REQUEST_FLAG_ENROLLMENT != 0
        || u16_at(h, 6)? as usize != REQUEST_HEADER_LEN
        || u16_at(h, 18)? != DIGEST_PROFILE_SHA512
        || u16_at(h, 20)? as usize != DIGEST_LEN
        || u32_at(h, 36)? != 0
    {
        return Err(Error::RequestMalformed);
    }
    let key_len = u16_at(h, 22)? as usize;
    let aux_len = u32_at(h, 24)? as usize;
    let proof_len = u32_at(h, 28)? as usize;
    let total = u32_at(h, 32)? as usize;
    if key_len > MAX_KEY_LEN || aux_len > MAX_AUX_LEN || proof_len == 0 || proof_len > MAX_PROOF_LEN
    {
        return Err(Error::RequestMalformed);
    }
    if total != REQUEST_HEADER_LEN + DIGEST_LEN + key_len + aux_len + proof_len
        || total > MAX_REQUEST_LEN
    {
        return Err(Error::RequestMalformed);
    }
    Ok(total)
}

#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub enrollment: bool,
    pub algorithm: u32,
    pub slot: u16,
    pub operation: u8,
    pub key_mode: u8,
    pub profile: u16,
    pub digest: &'a [u8],
    pub key: &'a [u8],
    pub aux: &'a [u8],
    pub proof: &'a [u8],
}

impl<'a> Request<'a> {
    pub fn parse(b: &'a [u8]) -> Result<Self> {
        let total = header_total_len(b)?;
        if total != b.len() {
            return Err(Error::RequestMalformed);
        }
        let key_len = u16_at(b, 22)? as usize;
        let aux_len = u32_at(b, 24)? as usize;
        let d = REQUEST_HEADER_LEN;
        let k = d + DIGEST_LEN;
        let a = k + key_len;
        let p = a + aux_len;
        Ok(Request {
            enrollment: b[5] & REQUEST_FLAG_ENROLLMENT != 0,
            algorithm: u32_at(b, 8)?,
            slot: u16_at(b, 12)?,
            operation: b[14],
            key_mode: b[15],
            profile: u16_at(b, 16)?,
            digest: &b[d..k],
            key: &b[k..a],
            aux: &b[a..p],
            proof: &b[p..],
        })
    }
}
