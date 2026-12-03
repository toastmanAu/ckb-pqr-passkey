//! Proof layouts carried inside a proof entry (spec/WIRE-FORMATS.md "Algorithms").

use crate::consts::*;
use crate::error::{Error, Result};
use crate::rd::u16_at;
use crate::state::{mldsa_sizes, slh_suite};

#[derive(Clone, Copy, Debug)]
pub struct MldsaProof<'a> {
    pub public_key: &'a [u8],
    pub signature: &'a [u8],
}

/// `01 || pklen u16 || siglen u16 || pk || sig`, sizes fixed by the algorithm ID.
pub fn parse_mldsa_proof(algorithm: u32, b: &[u8]) -> Result<MldsaProof<'_>> {
    let (pk_len, sig_len) = mldsa_sizes(algorithm).ok_or(Error::ProofMalformed)?;
    if b.len() != 5 + pk_len + sig_len
        || b[0] != PROOF_VERSION
        || u16_at(b, 1)? as usize != pk_len
        || u16_at(b, 3)? as usize != sig_len
    {
        return Err(Error::ProofMalformed);
    }
    Ok(MldsaProof {
        public_key: &b[5..5 + pk_len],
        signature: &b[5 + pk_len..],
    })
}

/// `01 || siglen u16 || signature`, size fixed by the suite in aux.
pub fn parse_slh_proof(suite: u8, b: &[u8]) -> Result<&[u8]> {
    let (_, sig_len) = slh_suite(suite).ok_or(Error::ProofMalformed)?;
    if b.len() != 3 + sig_len || b[0] != PROOF_VERSION || u16_at(b, 1)? as usize != sig_len {
        return Err(Error::ProofMalformed);
    }
    Ok(&b[3..])
}
