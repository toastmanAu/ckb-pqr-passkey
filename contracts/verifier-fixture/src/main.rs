//! TEST-ONLY, FORGEABLE verifier. Anyone can compute an accepted proof: it provides
//! NO authentication. It exists so kernel rules can be exercised in the VM without
//! paying for real signatures, and so transport failures can be provoked on purpose.
//! The release build script refuses to package it and release manifests must not
//! reference its hash.
//!
//! Accepts custom algorithm IDs only. proof = 01 || H512(MARK || digest || key || flag)
//! where flag = 1 for enrollment. `profile` selects a deliberate misbehaviour.
#![no_std]
#![no_main]

use ckb_std::{ckb_constants::Source, default_alloc, entry, syscalls};
use qa_protocol::{consts::*, request::Request, transcript::h512};
use qa_verifier_rt::{exit, read_request};

default_alloc!(16384, 1048576, 64);
entry!(program_entry);

pub const MARK: &[u8] = b"QA_TEST_FIXTURE_FORGEABLE_NOT_A_SIGNATURE";

const MODE_OK: u16 = 1;
const MODE_EXIT0_WITHOUT_READING: u16 = 0x7001;
const MODE_EXIT0_AFTER_HEADER: u16 = 0x7002;
const MODE_SPIN: u16 = 0x7003;
const MODE_SPAWN_BOMB: u16 = 0x7004;
const MODE_ALWAYS_REJECT: u16 = 0x7005;

/// The misbehaviour mode must be known before the request is read, so the test
/// harness passes it as the first byte pair of the ELF's own trailing cell data is not
/// possible; instead each mode is a separately built binary (cfg feature free: the
/// mode is read from the first inherited request header without consuming the body).
fn program_entry() -> i8 {
    let mut fds = [0u64; 2];
    if syscalls::inherited_fds(&mut fds) != 1 {
        return exit::MALFORMED_REQUEST;
    }
    // Peek the header to learn the profile (mode) while still controlling how much of
    // the body is consumed.
    let mut header = [0u8; REQUEST_HEADER_LEN];
    let mut done = 0usize;
    while done < header.len() {
        match syscalls::read(fds[0], &mut header[done..]) {
            Ok(0) | Err(_) => return exit::MALFORMED_REQUEST,
            Ok(n) => done += n,
        }
    }
    let profile = u16::from_le_bytes([header[16], header[17]]);
    match profile {
        MODE_EXIT0_AFTER_HEADER => return 0,
        MODE_SPIN => loop {
            core::hint::spin_loop();
        },
        MODE_SPAWN_BOMB => loop {
            let mut pid = 0u64;
            let inherited = [0u64; 1];
            let mut args = syscalls::SpawnArgs {
                argc: 0,
                argv: core::ptr::null(),
                process_id: &mut pid,
                inherited_fds: inherited.as_ptr(),
            };
            // Re-spawn cell dep 0 forever; the VM must stop this, not the script.
            if syscalls::spawn(0, Source::CellDep, 0, 0, &mut args).is_err() {
                return exit::INTERNAL;
            }
        },
        MODE_ALWAYS_REJECT => return exit::INVALID_SIGNATURE,
        _ => {}
    }
    let total = match qa_protocol::request::header_total_len(&header) {
        Ok(t) => t,
        Err(_) => return exit::MALFORMED_REQUEST,
    };
    let mut body = alloc::vec![0u8; total];
    body[..REQUEST_HEADER_LEN].copy_from_slice(&header);
    let mut done = REQUEST_HEADER_LEN;
    while done < total {
        match syscalls::read(fds[0], &mut body[done..]) {
            Ok(0) | Err(_) => return exit::MALFORMED_REQUEST,
            Ok(n) => done += n,
        }
    }
    let mut extra = [0u8; 1];
    if !matches!(
        syscalls::read(fds[0], &mut extra),
        Ok(0) | Err(ckb_std::error::SysError::OtherEndClosed)
    ) {
        return exit::MALFORMED_REQUEST;
    }
    let r = match Request::parse(&body) {
        Ok(r) => r,
        Err(_) => return exit::MALFORMED_REQUEST,
    };
    if r.algorithm < ALG_CUSTOM_MIN {
        return exit::UNSUPPORTED_ALGORITHM;
    }
    if profile != MODE_OK {
        return exit::UNSUPPORTED_PROFILE;
    }
    let flag = [r.enrollment as u8];
    let want = h512(&[MARK, r.digest, r.key, &flag]);
    if r.proof.len() == 65 && r.proof[0] == PROOF_VERSION && r.proof[1..] == want {
        exit::VALID
    } else {
        exit::INVALID_SIGNATURE
    }
}

// Kept so the unused-import lint stays honest if read_request is later reused.
#[allow(dead_code)]
fn _uses_rt() -> Result<alloc::vec::Vec<u8>, i8> {
    read_request()
}
#[allow(dead_code)]
const _: u16 = MODE_EXIT0_WITHOUT_READING;
