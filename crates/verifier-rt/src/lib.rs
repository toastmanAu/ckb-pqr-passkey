//! ABI2 child runtime: read exactly one bounded VerifierRequestV2 from the single
//! inherited pipe, require EOF, and hand the validated bytes to the adapter.
#![no_std]
extern crate alloc;

use alloc::{vec, vec::Vec};
use ckb_std::{error::SysError, syscalls};
use qa_protocol::{consts::REQUEST_HEADER_LEN, request::header_total_len};

/// Suggested nonzero exit codes from spec/WIRE-FORMATS.md. The kernel treats every
/// nonzero status identically; these exist for diagnostics only.
pub mod exit {
    pub const VALID: i8 = 0;
    pub const INVALID_SIGNATURE: i8 = 1;
    pub const MALFORMED_REQUEST: i8 = 2;
    pub const UNSUPPORTED_ALGORITHM: i8 = 3;
    pub const UNSUPPORTED_PROFILE: i8 = 4;
    pub const KEY_MISMATCH: i8 = 5;
    pub const MALFORMED_KEY: i8 = 6;
    pub const MALFORMED_PROOF: i8 = 7;
    pub const DIGEST_MISMATCH: i8 = 8;
    pub const AUX_MISMATCH: i8 = 9;
    pub const INTERNAL: i8 = 10;
}

fn read_exact(fd: u64, out: &mut [u8]) -> Result<(), i8> {
    let mut done = 0usize;
    while done < out.len() {
        match syscalls::read(fd, &mut out[done..]) {
            Ok(0) | Err(_) => return Err(exit::MALFORMED_REQUEST),
            Ok(n) if n > out.len() - done => return Err(exit::INTERNAL),
            Ok(n) => done += n,
        }
    }
    Ok(())
}

pub fn read_request() -> Result<Vec<u8>, i8> {
    let mut fds = [0u64; 2];
    if syscalls::inherited_fds(&mut fds) != 1 {
        return Err(exit::MALFORMED_REQUEST);
    }
    let fd = fds[0];
    let mut header = [0u8; REQUEST_HEADER_LEN];
    read_exact(fd, &mut header)?;
    // Validates every header field and bounds the allocation at 143528 bytes.
    let total = header_total_len(&header).map_err(|_| exit::MALFORMED_REQUEST)?;
    let mut request = vec![0u8; total];
    request[..REQUEST_HEADER_LEN].copy_from_slice(&header);
    read_exact(fd, &mut request[REQUEST_HEADER_LEN..])?;
    // Exactly the announced bytes, then EOF. Trailing data rejects.
    let mut extra = [0u8; 1];
    match syscalls::read(fd, &mut extra) {
        Ok(0) | Err(SysError::OtherEndClosed) => {}
        _ => return Err(exit::MALFORMED_REQUEST),
    }
    syscalls::close(fd).map_err(|_| exit::INTERNAL)?;
    Ok(request)
}
