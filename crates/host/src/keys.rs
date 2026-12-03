//! Signers. Each key produces the state key material, aux and the proof layout its
//! on-chain adapter expects.
//!
//! Seeds here are caller-supplied bytes: tests use fixed seeds, wallets must draw them
//! from a CSPRNG and keep each family's key independent.

use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed};
use qa_protocol::{
    consts::*,
    state::{mldsa_sizes, slh_suite},
    transcript::{h512, key_commitment, Digest64},
};
use slh_dsa::ParameterSet;

/// Marker of the TEST-ONLY forgeable fixture verifier. Must equal
/// `contracts/verifier-fixture` MARK.
pub const FIXTURE_MARK: &[u8] = b"QA_TEST_FIXTURE_FORGEABLE_NOT_A_SIGNATURE";

#[derive(Clone, Debug)]
pub enum Key {
    Mldsa {
        algorithm: u32,
        seed: [u8; 32],
    },
    Slh {
        suite: u8,
        sk_seed: Vec<u8>,
        sk_prf: Vec<u8>,
        pk_seed: Vec<u8>,
    },
    /// Forgeable test authenticator (custom algorithm ID). No security.
    Fixture {
        algorithm: u32,
        family: u16,
        profile: u16,
        key: [u8; 64],
        aux: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    UnsupportedAlgorithm,
    BadSeedLength,
    SigningFailed,
}

fn mldsa_pk<P: MlDsaParams>(seed: &[u8; 32]) -> Vec<u8> {
    let sk = ExpandedSigningKey::<P>::from_seed(&Seed::from(*seed));
    sk.verifying_key().encode().to_vec()
}

fn mldsa_sign<P: MlDsaParams>(seed: &[u8; 32], digest: &Digest64) -> Result<Vec<u8>, KeyError> {
    let sk = ExpandedSigningKey::<P>::from_seed(&Seed::from(*seed));
    // FIPS 204 ML-DSA.Sign, pure, empty context, deterministic variant.
    let sig = sk
        .sign_deterministic(digest, &[])
        .map_err(|_| KeyError::SigningFailed)?;
    Ok(sig.encode().to_vec())
}

fn slh_key<P: ParameterSet>(a: &[u8], b: &[u8], c: &[u8]) -> slh_dsa::SigningKey<P> {
    slh_dsa::SigningKey::<P>::slh_keygen_internal(a, b, c)
}

macro_rules! slh_dispatch {
    ($suite:expr, $f:ident, $($arg:expr),*) => {
        match $suite {
            0x01 => $f::<slh_dsa::Sha2_128s>($($arg),*),
            0x02 => $f::<slh_dsa::Sha2_128f>($($arg),*),
            0x03 => $f::<slh_dsa::Sha2_192s>($($arg),*),
            0x04 => $f::<slh_dsa::Sha2_192f>($($arg),*),
            0x05 => $f::<slh_dsa::Sha2_256s>($($arg),*),
            0x06 => $f::<slh_dsa::Sha2_256f>($($arg),*),
            0x11 => $f::<slh_dsa::Shake128s>($($arg),*),
            0x12 => $f::<slh_dsa::Shake128f>($($arg),*),
            0x13 => $f::<slh_dsa::Shake192s>($($arg),*),
            0x14 => $f::<slh_dsa::Shake192f>($($arg),*),
            0x15 => $f::<slh_dsa::Shake256s>($($arg),*),
            0x16 => $f::<slh_dsa::Shake256f>($($arg),*),
            _ => Err(KeyError::UnsupportedAlgorithm),
        }
    };
}

fn slh_pk<P: ParameterSet>(a: &[u8], b: &[u8], c: &[u8]) -> Result<Vec<u8>, KeyError> {
    let sk = slh_key::<P>(a, b, c);
    let vk: &slh_dsa::VerifyingKey<P> = sk.as_ref();
    Ok(vk.to_vec())
}

fn slh_sign<P: ParameterSet>(
    a: &[u8],
    b: &[u8],
    c: &[u8],
    digest: &Digest64,
) -> Result<Vec<u8>, KeyError> {
    // FIPS 205 slh_sign, pure, empty context, deterministic (opt_rand = PK.seed).
    slh_key::<P>(a, b, c)
        .try_sign_with_context(digest, &[], None)
        .map(|s| s.to_vec())
        .map_err(|_| KeyError::SigningFailed)
}

impl Key {
    /// SLH-DSA key from three n-byte seeds (n = pk length / 2).
    pub fn slh(suite: u8, sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> Result<Self, KeyError> {
        let (pk_len, _) = slh_suite(suite).ok_or(KeyError::UnsupportedAlgorithm)?;
        let n = pk_len / 2;
        if sk_seed.len() != n || sk_prf.len() != n || pk_seed.len() != n {
            return Err(KeyError::BadSeedLength);
        }
        Ok(Key::Slh {
            suite,
            sk_seed: sk_seed.to_vec(),
            sk_prf: sk_prf.to_vec(),
            pk_seed: pk_seed.to_vec(),
        })
    }

    pub fn mldsa(algorithm: u32, seed: [u8; 32]) -> Result<Self, KeyError> {
        mldsa_sizes(algorithm).ok_or(KeyError::UnsupportedAlgorithm)?;
        Ok(Key::Mldsa { algorithm, seed })
    }

    pub fn fixture(tag: u8, family: u16) -> Self {
        Key::Fixture {
            algorithm: ALG_CUSTOM_MIN | 0x00f1_0000 | tag as u32,
            family,
            profile: 1,
            key: h512(&[b"fixture-key", &[tag]]),
            aux: Vec::new(),
        }
    }

    /// Same fixture algorithm/family/profile with different key bytes (a "rotated" key).
    pub fn fixture_rekeyed(&self, tag: u8) -> Self {
        match self {
            Key::Fixture {
                algorithm,
                family,
                profile,
                aux,
                ..
            } => Key::Fixture {
                algorithm: *algorithm,
                family: *family,
                profile: *profile,
                key: h512(&[b"fixture-rekey", &[tag]]),
                aux: aux.clone(),
            },
            other => other.clone(),
        }
    }

    pub fn algorithm(&self) -> u32 {
        match self {
            Key::Mldsa { algorithm, .. } | Key::Fixture { algorithm, .. } => *algorithm,
            Key::Slh { .. } => ALG_SLHDSA,
        }
    }
    pub fn family(&self) -> u16 {
        match self {
            Key::Mldsa { .. } => FAMILY_LATTICE,
            Key::Slh { .. } => FAMILY_STATELESS_HASH,
            Key::Fixture { family, .. } => *family,
        }
    }
    pub fn profile(&self) -> u16 {
        match self {
            Key::Fixture { profile, .. } => *profile,
            _ => PROFILE_V1,
        }
    }
    pub fn key_mode(&self) -> u8 {
        match self {
            Key::Slh { .. } => KEY_MODE_FULL,
            _ => KEY_MODE_SHA512,
        }
    }

    pub fn public_key(&self) -> Result<Vec<u8>, KeyError> {
        match self {
            Key::Mldsa { algorithm, seed } => match *algorithm {
                ALG_MLDSA44 => Ok(mldsa_pk::<MlDsa44>(seed)),
                ALG_MLDSA65 => Ok(mldsa_pk::<MlDsa65>(seed)),
                ALG_MLDSA87 => Ok(mldsa_pk::<MlDsa87>(seed)),
                _ => Err(KeyError::UnsupportedAlgorithm),
            },
            Key::Slh {
                suite,
                sk_seed,
                sk_prf,
                pk_seed,
            } => slh_dispatch!(*suite, slh_pk, sk_seed, sk_prf, pk_seed),
            Key::Fixture { key, .. } => Ok(key.to_vec()),
        }
    }

    /// Bytes stored in the state entry: commitment (mode 2) or full key (mode 1).
    pub fn key_material(&self) -> Vec<u8> {
        match self {
            Key::Mldsa { algorithm, .. } => {
                key_commitment(*algorithm, &self.public_key().unwrap_or_default()).to_vec()
            }
            Key::Slh { .. } => self.public_key().unwrap_or_default(),
            Key::Fixture { key, .. } => key.to_vec(),
        }
    }

    pub fn aux(&self) -> Vec<u8> {
        match self {
            Key::Mldsa { .. } => Vec::new(),
            Key::Slh { suite, .. } => vec![*suite, 0],
            Key::Fixture { aux, .. } => aux.clone(),
        }
    }

    /// Proof bytes for one proof entry over `digest`.
    pub fn prove(&self, digest: &Digest64, enrollment: bool) -> Result<Vec<u8>, KeyError> {
        match self {
            Key::Mldsa { algorithm, seed } => {
                let pk = self.public_key()?;
                let sig = match *algorithm {
                    ALG_MLDSA44 => mldsa_sign::<MlDsa44>(seed, digest)?,
                    ALG_MLDSA65 => mldsa_sign::<MlDsa65>(seed, digest)?,
                    ALG_MLDSA87 => mldsa_sign::<MlDsa87>(seed, digest)?,
                    _ => return Err(KeyError::UnsupportedAlgorithm),
                };
                let mut p = vec![PROOF_VERSION];
                p.extend((pk.len() as u16).to_le_bytes());
                p.extend((sig.len() as u16).to_le_bytes());
                p.extend(pk);
                p.extend(sig);
                Ok(p)
            }
            Key::Slh {
                suite,
                sk_seed,
                sk_prf,
                pk_seed,
            } => {
                let sig = slh_dispatch!(*suite, slh_sign, sk_seed, sk_prf, pk_seed, digest)?;
                let mut p = vec![PROOF_VERSION];
                p.extend((sig.len() as u16).to_le_bytes());
                p.extend(sig);
                Ok(p)
            }
            Key::Fixture { key, .. } => {
                let mut p = vec![PROOF_VERSION];
                p.extend(h512(&[FIXTURE_MARK, digest, key, &[enrollment as u8]]));
                Ok(p)
            }
        }
    }
}

fn mldsa_verify<P: MlDsaParams>(pk: &[u8], sig: &[u8], digest: &Digest64) -> bool {
    let (Ok(pk), Ok(sig)) = (
        ml_dsa::EncodedVerifyingKey::<P>::try_from(pk),
        ml_dsa::EncodedSignature::<P>::try_from(sig),
    ) else {
        return false;
    };
    let Some(sig) = ml_dsa::Signature::<P>::decode(&sig) else {
        return false;
    };
    ml_dsa::VerifyingKey::<P>::decode(&pk).verify_with_context(digest, &[], &sig)
}

fn slh_verify<P: ParameterSet>(pk: &[u8], sig: &[u8], digest: &Digest64) -> Result<bool, KeyError> {
    let (Ok(key), Ok(sig)) = (
        slh_dsa::VerifyingKey::<P>::try_from(pk),
        slh_dsa::Signature::<P>::try_from(sig),
    ) else {
        return Ok(false);
    };
    Ok(key.try_verify_with_context(digest, &[], &sig).is_ok())
}

/// Host-side check of one proof against an on-chain entry's public data, mirroring the
/// on-chain adapters (same libraries, same pure-mode / empty-context calls). For
/// wallets and benchmarks; consensus is decided only by the deployed adapters.
pub fn verify_proof(
    algorithm: u32,
    key_material: &[u8],
    aux: &[u8],
    digest: &Digest64,
    proof: &[u8],
) -> Result<bool, KeyError> {
    match algorithm {
        ALG_MLDSA44 | ALG_MLDSA65 | ALG_MLDSA87 => {
            let Ok(p) = qa_protocol::proofs::parse_mldsa_proof(algorithm, proof) else {
                return Ok(false);
            };
            if key_commitment(algorithm, p.public_key)[..] != *key_material {
                return Ok(false);
            }
            Ok(match algorithm {
                ALG_MLDSA44 => mldsa_verify::<MlDsa44>(p.public_key, p.signature, digest),
                ALG_MLDSA65 => mldsa_verify::<MlDsa65>(p.public_key, p.signature, digest),
                _ => mldsa_verify::<MlDsa87>(p.public_key, p.signature, digest),
            })
        }
        ALG_SLHDSA => {
            let [suite, 0] = *aux else {
                return Ok(false);
            };
            let Ok(sig) = qa_protocol::proofs::parse_slh_proof(suite, proof) else {
                return Ok(false);
            };
            slh_dispatch!(suite, slh_verify, key_material, sig, digest)
        }
        _ => Err(KeyError::UnsupportedAlgorithm),
    }
}
