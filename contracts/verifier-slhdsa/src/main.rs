//! SLH-DSA adapter, all twelve FIPS 205 parameter sets. slh_verify (pure, external
//! interface), empty context, message = the 64-byte transcript digest. Suite IDs are
//! local to this protocol: aux = suite u8 || 0.
#![no_std]
#![no_main]

use ckb_std::{default_alloc, entry};
use qa_protocol::{consts::*, proofs::parse_slh_proof, request::Request, state::slh_suite};
use qa_verifier_rt::{exit, read_request};
use slh_dsa::{ParameterSet, Signature, VerifyingKey};

default_alloc!(16384, 1048576, 64);
entry!(program_entry);

#[cfg(not(any(
    feature = "sha2-128s", feature = "sha2-128f", feature = "sha2-192s", feature = "sha2-192f",
    feature = "sha2-256s", feature = "sha2-256f", feature = "shake-128s", feature = "shake-128f",
    feature = "shake-192s", feature = "shake-192f", feature = "shake-256s", feature = "shake-256f"
)))]
compile_error!("verifier-slhdsa needs at least one suite feature");

fn verify_with<P: ParameterSet>(pk: &[u8], sig: &[u8], digest: &[u8]) -> Result<(), i8> {
    let key = VerifyingKey::<P>::try_from(pk).map_err(|_| exit::MALFORMED_KEY)?;
    let sig = Signature::<P>::try_from(sig).map_err(|_| exit::MALFORMED_PROOF)?;
    key.try_verify_with_context(digest, &[], &sig)
        .map_err(|_| exit::INVALID_SIGNATURE)
}

fn verify(bytes: &[u8]) -> Result<(), i8> {
    let r = Request::parse(bytes).map_err(|_| exit::MALFORMED_REQUEST)?;
    if r.algorithm != ALG_SLHDSA {
        return Err(exit::UNSUPPORTED_ALGORITHM);
    }
    if r.profile != PROFILE_V1 || r.key_mode != KEY_MODE_FULL {
        return Err(exit::UNSUPPORTED_PROFILE);
    }
    if r.aux.len() != 2 || r.aux[1] != 0 {
        return Err(exit::AUX_MISMATCH);
    }
    if r.digest.len() != DIGEST_LEN {
        return Err(exit::DIGEST_MISMATCH);
    }
    let suite = r.aux[0];
    let (pk_len, _) = slh_suite(suite).ok_or(exit::AUX_MISMATCH)?;
    if r.key.len() != pk_len {
        return Err(exit::MALFORMED_KEY);
    }
    let sig = parse_slh_proof(suite, r.proof).map_err(|_| exit::MALFORMED_PROOF)?;
    let (pk, d) = (r.key, r.digest);
    match suite {
        #[cfg(feature = "sha2-128s")]
        0x01 => verify_with::<slh_dsa::Sha2_128s>(pk, sig, d),
        #[cfg(feature = "sha2-128f")]
        0x02 => verify_with::<slh_dsa::Sha2_128f>(pk, sig, d),
        #[cfg(feature = "sha2-192s")]
        0x03 => verify_with::<slh_dsa::Sha2_192s>(pk, sig, d),
        #[cfg(feature = "sha2-192f")]
        0x04 => verify_with::<slh_dsa::Sha2_192f>(pk, sig, d),
        #[cfg(feature = "sha2-256s")]
        0x05 => verify_with::<slh_dsa::Sha2_256s>(pk, sig, d),
        #[cfg(feature = "sha2-256f")]
        0x06 => verify_with::<slh_dsa::Sha2_256f>(pk, sig, d),
        #[cfg(feature = "shake-128s")]
        0x11 => verify_with::<slh_dsa::Shake128s>(pk, sig, d),
        #[cfg(feature = "shake-128f")]
        0x12 => verify_with::<slh_dsa::Shake128f>(pk, sig, d),
        #[cfg(feature = "shake-192s")]
        0x13 => verify_with::<slh_dsa::Shake192s>(pk, sig, d),
        #[cfg(feature = "shake-192f")]
        0x14 => verify_with::<slh_dsa::Shake192f>(pk, sig, d),
        #[cfg(feature = "shake-256s")]
        0x15 => verify_with::<slh_dsa::Shake256s>(pk, sig, d),
        #[cfg(feature = "shake-256f")]
        0x16 => verify_with::<slh_dsa::Shake256f>(pk, sig, d),
        // A suite this binary was not built for.
        _ => Err(exit::UNSUPPORTED_PROFILE),
    }
}

fn program_entry() -> i8 {
    match read_request().and_then(|request| verify(&request)) {
        Ok(()) => exit::VALID,
        Err(0) => exit::INTERNAL,
        Err(code) => code,
    }
}
