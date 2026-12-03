//! Candidate constants from spec/WIRE-FORMATS.md v0.8.1. Consensus-relevant: do not edit
//! without amending both specs and the vectors.

pub const STATE_MAGIC: &[u8; 4] = b"CKAS";
pub const WITNESS_MAGIC: &[u8; 4] = b"CKAW";
pub const REQUEST_MAGIC: &[u8; 4] = b"CKVR";

pub const STATE_VERSION: u8 = 2;
pub const WITNESS_VERSION: u8 = 2;
pub const ABI_VERSION: u8 = 2;
pub const TRANSCRIPT_VERSION: u8 = 2;
pub const FLOOR_VERSION: u8 = 2;
pub const DIGEST_PROFILE_SHA512: u16 = 1;
pub const DIGEST_LEN: usize = 64;

pub const STATE_HEADER_LEN: usize = 56;
pub const FLOOR_LEN: usize = 16;
pub const ENTRY_HEADER_LEN: usize = 120;
pub const POLICY_HEADER_LEN: usize = 16;
pub const POLICY_REQ_LEN: usize = 8;
pub const PENDING_LEN: usize = 96;
pub const WITNESS_HEADER_LEN: usize = 32;
pub const PROOF_ENTRY_HEADER_LEN: usize = 8;
pub const REQUEST_HEADER_LEN: usize = 40;

pub const MAX_STATE_LEN: usize = 65536;
pub const MAX_AUTHENTICATORS: usize = 16;
pub const MAX_POLICIES: usize = 8;
pub const MAX_FAMILY_REQS: usize = 16;
pub const MAX_KEY_LEN: usize = 8192;
pub const MAX_AUX_LEN: usize = 4096;
pub const MAX_PROOF_LEN: usize = 131072;
pub const MAX_PROOFS_PER_SECTION: usize = 16;
pub const MAX_WITNESS_ENVELOPE_LEN: usize = 262144;
pub const MAX_REQUEST_DIGEST_LEN: usize = 128;
pub const MAX_REQUEST_LEN: usize = 143528;
pub const MAX_FLOOR_FAMILIES: u16 = 16;
pub const MAX_RECOVERY_DELAY: u64 = (1 << 56) - 1;

/// Candidate parser bound on the whole first-group WitnessArgs (envelope plus the
/// other two optional fields). Not in the handoff spec; see docs/SPEC-AMENDMENTS.md.
pub const MAX_FIRST_WITNESS_LEN: usize = 393216;
/// Candidate parser bound on a serialized Transaction. CKB blocks cap at 597000 bytes.
pub const MAX_TX_LEN: usize = 600_000;

pub const STATUS_ACTIVE: u8 = 0;
pub const STATUS_PENDING: u8 = 1;
pub const STATE_FLAG_RECOVERY: u32 = 1;

pub const OP_SPEND: u8 = 1;
pub const OP_ROTATE: u8 = 2;
pub const OP_RECOVERY_INIT: u8 = 3;
pub const OP_RECOVERY_CANCEL: u8 = 4;
pub const OP_RECOVERY_FINALIZE: u8 = 5;
pub const OP_VERIFIER_UPGRADE: u8 = 6;
pub const OP_POLICY_UPGRADE: u8 = 7;
pub const OP_CREATE: u8 = 8;

/// bits for ops 1,2,6,7
pub const MASK_NO_RECOVERY: u32 = 0x63;
/// bits for ops 1..=7
pub const MASK_RECOVERY: u32 = 0x7f;

pub const ROLE_LOCK: u8 = 0x01;
pub const ROLE_STATE_TYPE: u8 = 0x02;
pub const STATE_TYPE_ARGS_VERSION: u8 = 0x01;
pub const LOCK_ARGS_LEN: usize = 33;
pub const TYPE_ARGS_LEN: usize = 34;
/// Molecule Script: 16 byte table header + 32 + 1 + (4 + args).
pub const SCRIPT_FIXED_LEN: usize = 53;
pub const LOCK_SCRIPT_LEN: usize = SCRIPT_FIXED_LEN + LOCK_ARGS_LEN;
pub const TYPE_SCRIPT_LEN: usize = SCRIPT_FIXED_LEN + TYPE_ARGS_LEN;
/// ckb-types ScriptHashType::Data2. DataN = N << 1; verified against ckb-types 1.1.x
/// in tests/vm (`hash_type_data2_is_4`).
pub const HASH_TYPE_DATA2: u8 = 4;

pub const KEY_MODE_FULL: u8 = 1;
pub const KEY_MODE_SHA512: u8 = 2;

pub const ALG_P256: u32 = 1;
pub const ALG_MLDSA44: u32 = 0x101;
pub const ALG_MLDSA65: u32 = 0x102;
pub const ALG_MLDSA87: u32 = 0x103;
pub const ALG_SLHDSA: u32 = 0x201;
pub const ALG_CUSTOM_MIN: u32 = 0x8000_0000;

pub const FAMILY_CLASSICAL: u16 = 1;
pub const FAMILY_LATTICE: u16 = 2;
pub const FAMILY_STATELESS_HASH: u16 = 3;
pub const FAMILY_KNOWN_MAX: u16 = 6;
pub const FAMILY_CUSTOM_MIN: u16 = 0x8000;
pub const FAMILY_CUSTOM_MAX: u16 = 0xfffe;

pub const PROFILE_V1: u16 = 1;
pub const PROOF_VERSION: u8 = 1;

pub const REQUEST_FLAG_ENROLLMENT: u8 = 1;

pub const DOMAIN_AUTH: &[u8] = b"CKB_ACCOUNT_AUTHORIZATION_V2";
pub const DOMAIN_CREATE: &[u8] = b"CKB_ACCOUNT_CREATION_V2";
pub const DOMAIN_ENROLL: &[u8] = b"CKB_ACCOUNT_ENROLLMENT_V2";
pub const DOMAIN_PUBKEY: &[u8] = b"CKB_ACCOUNT_PUBLIC_KEY_V2";
pub const DOMAIN_RECOVERY: &[u8] = b"CKB_ACCOUNT_RECOVERY_PROPOSAL_V2";

pub const SINCE_RELATIVE_BLOCKS: u64 = 0x8000_0000_0000_0000;

/// (suite id, public key bytes, signature bytes)
pub const SLH_SUITES: [(u8, usize, usize); 12] = [
    (0x01, 32, 7856),
    (0x02, 32, 17088),
    (0x03, 48, 16224),
    (0x04, 48, 35664),
    (0x05, 64, 29792),
    (0x06, 64, 49856),
    (0x11, 32, 7856),
    (0x12, 32, 17088),
    (0x13, 48, 16224),
    (0x14, 48, 35664),
    (0x15, 64, 29792),
    (0x16, 64, 49856),
];

/// (algorithm id, public key bytes, signature bytes)
pub const MLDSA_SIZES: [(u32, usize, usize); 3] = [
    (ALG_MLDSA44, 1312, 2420),
    (ALG_MLDSA65, 1952, 3309),
    (ALG_MLDSA87, 2592, 4627),
];
