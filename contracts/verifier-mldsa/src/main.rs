//! ML-DSA-44/65/87 adapter. FIPS 204 Algorithm 3 (ML-DSA.Verify), pure mode, empty
//! context, message = the 64-byte transcript digest. Not HashML-DSA, not the internal
//! interface. The public key travels in the proof; state holds only its commitment.
#![no_std]
#![no_main]

use ckb_std::{default_alloc, entry};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsaParams};
use ml_dsa::{Signature, VerifyingKey};
use qa_protocol::{
    consts::*, proofs::parse_mldsa_proof, request::Request, transcript::key_commitment,
};
use qa_verifier_rt::{exit, read_request};

default_alloc!(16384, 1048576, 64);
entry!(program_entry);

#[cfg(not(any(feature = "mldsa44", feature = "mldsa65", feature = "mldsa87")))]
compile_error!("verifier-mldsa needs at least one parameter-set feature");

fn verify_with<P: MlDsaParams>(pk: &[u8], sig: &[u8], digest: &[u8]) -> Result<(), i8> {
    let pk = EncodedVerifyingKey::<P>::try_from(pk).map_err(|_| exit::MALFORMED_KEY)?;
    let sig = EncodedSignature::<P>::try_from(sig).map_err(|_| exit::MALFORMED_PROOF)?;
    // Signature::decode enforces FIPS 204 sigDecode (hint canonicality, z range).
    let sig = Signature::<P>::decode(&sig).ok_or(exit::MALFORMED_PROOF)?;
    let key = VerifyingKey::<P>::decode(&pk);
    if key.verify_with_context(digest, &[], &sig) {
        Ok(())
    } else {
        Err(exit::INVALID_SIGNATURE)
    }
}

fn verify(bytes: &[u8]) -> Result<(), i8> {
    let r = Request::parse(bytes).map_err(|_| exit::MALFORMED_REQUEST)?;
    if !matches!(r.algorithm, ALG_MLDSA44 | ALG_MLDSA65 | ALG_MLDSA87) {
        return Err(exit::UNSUPPORTED_ALGORITHM);
    }
    if r.profile != PROFILE_V1 || r.key_mode != KEY_MODE_SHA512 {
        return Err(exit::UNSUPPORTED_PROFILE);
    }
    if !r.aux.is_empty() {
        return Err(exit::AUX_MISMATCH);
    }
    if r.digest.len() != DIGEST_LEN {
        return Err(exit::DIGEST_MISMATCH);
    }
    let proof = parse_mldsa_proof(r.algorithm, r.proof).map_err(|_| exit::MALFORMED_PROOF)?;
    if r.key.len() != 64 || key_commitment(r.algorithm, proof.public_key)[..] != *r.key {
        return Err(exit::KEY_MISMATCH);
    }
    match r.algorithm {
        #[cfg(feature = "mldsa44")]
        ALG_MLDSA44 => verify_with::<ml_dsa::MlDsa44>(proof.public_key, proof.signature, r.digest),
        #[cfg(feature = "mldsa65")]
        ALG_MLDSA65 => verify_with::<ml_dsa::MlDsa65>(proof.public_key, proof.signature, r.digest),
        #[cfg(feature = "mldsa87")]
        ALG_MLDSA87 => verify_with::<ml_dsa::MlDsa87>(proof.public_key, proof.signature, r.digest),
        // A parameter set this binary was not built for.
        _ => Err(exit::UNSUPPORTED_ALGORITHM),
    }
}

fn program_entry() -> i8 {
    match read_request().and_then(|request| verify(&request)) {
        Ok(()) => exit::VALID,
        Err(0) => exit::INTERNAL,
        Err(code) => code,
    }
}
