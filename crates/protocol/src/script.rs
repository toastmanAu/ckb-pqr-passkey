//! Canonical Molecule `Script` handling and the two kernel roles.

use crate::consts::*;
use crate::error::{Error, Result};
use crate::rd::u32_at;
use blake2b_ref::Blake2bBuilder;

pub const CKB_HASH_PERSONALIZATION: &[u8] = b"ckb-default-hash";

pub fn h256(parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut h = Blake2bBuilder::new(32)
        .personal(CKB_HASH_PERSONALIZATION)
        .build();
    for p in parts {
        h.update(p);
    }
    h.finalize(&mut out);
    out
}

#[derive(Clone, Copy, Debug)]
pub struct ScriptView<'a> {
    pub code_hash: &'a [u8],
    pub hash_type: u8,
    pub args: &'a [u8],
}

impl<'a> ScriptView<'a> {
    /// Accept only the canonical three-field table with no trailing bytes.
    pub fn parse(b: &'a [u8]) -> Result<Self> {
        if b.len() < SCRIPT_FIXED_LEN {
            return Err(Error::ScriptMalformed);
        }
        let total = u32_at(b, 0)? as usize;
        if total != b.len()
            || u32_at(b, 4)? != 16
            || u32_at(b, 8)? != 48
            || u32_at(b, 12)? != 49
            || u32_at(b, 49)? as usize != b.len() - SCRIPT_FIXED_LEN
        {
            return Err(Error::ScriptMalformed);
        }
        Ok(ScriptView {
            code_hash: &b[16..48],
            hash_type: b[48],
            args: &b[SCRIPT_FIXED_LEN..],
        })
    }
}

/// Serialize a Script into `out`; returns the byte length (53 + args).
pub fn write_script(code_hash: &[u8], hash_type: u8, args: &[u8], out: &mut [u8]) -> Result<usize> {
    let total = SCRIPT_FIXED_LEN
        .checked_add(args.len())
        .ok_or(Error::LengthOverflow)?;
    if code_hash.len() != 32 || out.len() < total {
        return Err(Error::ScriptMalformed);
    }
    out[0..4].copy_from_slice(&(total as u32).to_le_bytes());
    out[4..8].copy_from_slice(&16u32.to_le_bytes());
    out[8..12].copy_from_slice(&48u32.to_le_bytes());
    out[12..16].copy_from_slice(&49u32.to_le_bytes());
    out[16..48].copy_from_slice(code_hash);
    out[48] = hash_type;
    out[49..53].copy_from_slice(&(args.len() as u32).to_le_bytes());
    out[53..total].copy_from_slice(args);
    Ok(total)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role<'a> {
    Lock { account_id: &'a [u8] },
    StateType { creation_id: &'a [u8] },
}

/// Strict role dispatch on args length and tag. hash_type must be data2.
pub fn role_of<'a>(s: &ScriptView<'a>) -> Result<Role<'a>> {
    if s.hash_type != HASH_TYPE_DATA2 {
        return Err(Error::ScriptHashType);
    }
    match s.args {
        [ROLE_LOCK, id @ ..] if s.args.len() == LOCK_ARGS_LEN => Ok(Role::Lock { account_id: id }),
        [ROLE_STATE_TYPE, STATE_TYPE_ARGS_VERSION, id @ ..] if s.args.len() == TYPE_ARGS_LEN => {
            Ok(Role::StateType { creation_id: id })
        }
        _ => Err(Error::ScriptArgs),
    }
}

/// The account lock for a state type script: K, data2, 0x01 || H256(type script).
pub fn account_lock_script(code_hash: &[u8], type_script_hash: &[u8]) -> Result<[u8; LOCK_SCRIPT_LEN]> {
    if type_script_hash.len() != 32 {
        return Err(Error::ScriptMalformed);
    }
    let mut args = [0u8; LOCK_ARGS_LEN];
    args[0] = ROLE_LOCK;
    args[1..].copy_from_slice(type_script_hash);
    let mut out = [0u8; LOCK_SCRIPT_LEN];
    write_script(code_hash, HASH_TYPE_DATA2, &args, &mut out)?;
    Ok(out)
}

pub fn state_type_script(code_hash: &[u8], creation_id: &[u8]) -> Result<[u8; TYPE_SCRIPT_LEN]> {
    if creation_id.len() != 32 {
        return Err(Error::ScriptMalformed);
    }
    let mut args = [0u8; TYPE_ARGS_LEN];
    args[0] = ROLE_STATE_TYPE;
    args[1] = STATE_TYPE_ARGS_VERSION;
    args[2..].copy_from_slice(creation_id);
    let mut out = [0u8; TYPE_SCRIPT_LEN];
    write_script(code_hash, HASH_TYPE_DATA2, &args, &mut out)?;
    Ok(out)
}

/// creation_id = H256(packed CellInput[0] (44 bytes) || state output index u64 LE).
pub fn creation_id(first_input: &[u8], output_index: u64) -> Result<[u8; 32]> {
    if first_input.len() != 44 {
        return Err(Error::TxMalformed);
    }
    Ok(h256(&[first_input, &output_index.to_le_bytes()]))
}
