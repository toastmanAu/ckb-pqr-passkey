//! Verifier resolution and spawn (ABI2). A proof counts only if a child process,
//! loaded from the exact code the state commits to, exits 0.

use crate::sys;
use ckb_std::{
    ckb_constants::{CellField, Source},
    error::SysError,
    syscalls::{self, SpawnArgs},
};
use qa_protocol::{
    consts::*,
    request::{build_header, RequestFields},
    state::Entry,
    transcript::Digest64,
    Error, Result,
};
use sha2::{Digest, Sha512};

/// Code cells fully checked in this invocation: dep index plus BOTH commitments that
/// were verified against it. A hit requires both to match, so an entry that names the
/// same CKB data hash with a different SHA-512 is never served from the cache.
pub struct CodeCache {
    verified: [(usize, [u8; 32], [u8; 64]); MAX_AUTHENTICATORS],
    len: usize,
}

impl Default for CodeCache {
    fn default() -> Self {
        CodeCache { verified: [(0, [0; 32], [0; 64]); MAX_AUTHENTICATORS], len: 0 }
    }
}

impl CodeCache {
    fn get(&self, data_hash: &[u8], sha512: &[u8]) -> Option<usize> {
        self.verified[..self.len]
            .iter()
            .find(|(_, h, s)| h[..] == *data_hash && s[..] == *sha512)
            .map(|(i, _, _)| *i)
    }
    /// A full cache only costs a repeated check; nothing is ever assumed verified.
    fn put(&mut self, index: usize, data_hash: &[u8], sha512: &[u8; 64]) {
        if self.len < MAX_AUTHENTICATORS && data_hash.len() == 32 {
            self.verified[self.len].0 = index;
            self.verified[self.len].1.copy_from_slice(data_hash);
            self.verified[self.len].2 = *sha512;
            self.len += 1;
        }
    }
}

/// Scan resolved CELL_DEP by actual cell data hash. Exactly one match is required;
/// its full bytes must also hash to the committed SHA-512.
fn resolve_code(entry: &Entry<'_>, cache: &mut CodeCache) -> Result<usize> {
    if let Some(i) = cache.get(entry.code_data_hash, entry.code_sha512) {
        return Ok(i);
    }
    let mut found: Option<usize> = None;
    let mut i = 0usize;
    loop {
        match sys::cell_field_eq(i, Source::CellDep, CellField::DataHash, entry.code_data_hash)? {
            None => break,
            Some(true) => {
                if found.is_some() {
                    return Err(Error::VerifierDepAmbiguous);
                }
                found = Some(i);
            }
            Some(false) => {}
        }
        i += 1;
    }
    let index = found.ok_or(Error::VerifierDepMissing)?;

    let mut hasher = Sha512::new();
    let mut buf = [0u8; sys::CHUNK];
    let mut offset = 0usize;
    loop {
        match syscalls::load_cell_data(&mut buf, offset, index, Source::CellDep) {
            Ok(n) => {
                hasher.update(&buf[..n]);
                break;
            }
            Err(SysError::LengthNotEnough(_)) => {
                hasher.update(buf);
                offset = offset
                    .checked_add(sys::CHUNK)
                    .ok_or(Error::LengthOverflow)?;
            }
            Err(_) => return Err(Error::Syscall),
        }
    }
    let digest: [u8; 64] = hasher.finalize().into();
    if digest[..] != *entry.code_sha512 {
        return Err(Error::VerifierCodeHash);
    }
    cache.put(index, entry.code_data_hash, &digest);
    Ok(index)
}

fn write_all(fd: u64, mut data: &[u8]) -> Result<()> {
    while !data.is_empty() {
        match syscalls::write(fd, data) {
            Ok(0) | Err(_) => return Err(Error::VerifierWrite),
            Ok(n) if n > data.len() => return Err(Error::VerifierWrite),
            Ok(n) => data = &data[n..],
        }
    }
    Ok(())
}

/// Verify one proof for `entry` over `digest`. Everything in the request except the
/// proof bytes is reconstructed from the validated state entry.
pub fn verify_proof(
    entry: &Entry<'_>,
    operation: u8,
    enrollment: bool,
    digest: &Digest64,
    proof: &[u8],
    cache: &mut CodeCache,
) -> Result<()> {
    let header = build_header(&RequestFields {
        flags: if enrollment { REQUEST_FLAG_ENROLLMENT } else { 0 },
        algorithm: entry.algorithm,
        slot: entry.slot,
        operation,
        key_mode: entry.key_mode,
        profile: entry.profile,
        key_len: entry.key.len(),
        aux_len: entry.aux.len(),
        proof_len: proof.len(),
    })?;
    let dep_index = resolve_code(entry, cache)?;

    let (read_fd, write_fd) = syscalls::pipe().map_err(|_| Error::VerifierPipe)?;
    let inherited = [read_fd, 0];
    let mut pid = 0u64;
    let mut args = SpawnArgs {
        argc: 0,
        argv: core::ptr::null(),
        process_id: &mut pid,
        inherited_fds: inherited.as_ptr(),
    };
    // place 0 = cell data, bounds 0 = the whole ELF, no slicing.
    let pid = syscalls::spawn(dep_index, Source::CellDep, 0, 0, &mut args)
        .map_err(|_| Error::VerifierSpawn)?;

    // The read end now belongs to the child. Any write failure (child exited early,
    // closed its end, or stopped reading) is a rejection.
    let sent = write_all(write_fd, &header)
        .and_then(|_| write_all(write_fd, digest))
        .and_then(|_| write_all(write_fd, entry.key))
        .and_then(|_| write_all(write_fd, entry.aux))
        .and_then(|_| write_all(write_fd, proof));
    let closed = syscalls::close(write_fd);
    // Always reap the child so its exit status is observed even on a failed write.
    let status = syscalls::wait(pid);
    sent?;
    closed.map_err(|_| Error::VerifierPipe)?;
    match status {
        Ok(0) => Ok(()),
        Ok(_) => Err(Error::VerifierRejected),
        Err(_) => Err(Error::VerifierWait),
    }
}
