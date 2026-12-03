//! CKB Quantum Account kernel (candidate v0.8.1).
//!
//! One ELF, two roles selected strictly by the executing script's args:
//!   lock  args = 01 || account_id[32]
//!   type  args = 02 || 01 || creation_id[32]
//! Anything else exits nonzero. There is no success path that skips verification.
#![no_std]
#![no_main]

mod lock_role;
mod sys;
mod tx;
mod type_role;
mod verify;

use ckb_std::{default_alloc, entry};
use qa_protocol::{
    script::{role_of, Role, ScriptView},
    Error, Result,
};

include!(concat!(env!("OUT_DIR"), "/network.rs"));

// 2 MiB buddy heap: the first group witness (<= 393216), two states (<= 65536 each)
// and index vectors must fit with power-of-two rounding.
default_alloc!(16384, 2097152, 64);
entry!(program_entry);

fn run() -> Result<()> {
    let mut script_buf = [0u8; 128];
    let script = sys::load_script(&mut script_buf)?;
    let view = ScriptView::parse(script)?;
    let mut script_hash = [0u8; 32];
    sys::load_script_hash(&mut script_hash)?;
    match role_of(&view)? {
        Role::Lock { account_id } => lock_role::run(script, &script_hash, &view, account_id),
        Role::StateType { creation_id } => type_role::run(script, &script_hash, &view, creation_id),
    }
}

fn program_entry() -> i8 {
    match run() {
        Ok(()) => 0,
        Err(e) => {
            let code = e.code();
            // Defence in depth: an error can never be reported as success.
            if code == 0 {
                Error::Unimplemented.code()
            } else {
                code
            }
        }
    }
}
