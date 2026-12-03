//! Thin, fail-closed wrappers over CKB syscalls. Every unexpected SysError maps to a
//! rejection; nothing here returns a default value on failure.

use alloc::vec;
use alloc::vec::Vec;
use ckb_std::{
    ckb_constants::{CellField, InputField, Source},
    error::SysError,
    syscalls,
};
use qa_protocol::{transcript::FieldHasher, Error, Result};

pub const CHUNK: usize = 4096;

pub fn load_script(buf: &mut [u8]) -> Result<&[u8]> {
    match syscalls::load_script(buf, 0) {
        Ok(n) => Ok(&buf[..n]),
        Err(SysError::LengthNotEnough(_)) => Err(Error::ScriptArgs),
        Err(_) => Err(Error::Syscall),
    }
}

pub fn load_script_hash(out: &mut [u8; 32]) -> Result<()> {
    match syscalls::load_script_hash(out, 0) {
        Ok(32) => Ok(()),
        _ => Err(Error::Syscall),
    }
}

/// Does `field` of the cell equal `expected` exactly? `Ok(None)` when the index is out
/// of bounds, `Ok(Some(false))` when the field is absent or differs.
pub fn cell_field_eq(
    index: usize,
    source: Source,
    field: CellField,
    expected: &[u8],
) -> Result<Option<bool>> {
    let mut buf = [0u8; 128];
    if expected.len() > buf.len() {
        return Err(Error::TooLarge);
    }
    let dst = &mut buf[..expected.len()];
    match syscalls::load_cell_by_field(dst, 0, index, source, field) {
        Ok(n) => Ok(Some(n == expected.len() && dst == expected)),
        Err(SysError::LengthNotEnough(_)) | Err(SysError::ItemMissing) => Ok(Some(false)),
        Err(SysError::IndexOutOfBound) => Ok(None),
        Err(_) => Err(Error::Syscall),
    }
}

/// Number of cells in `source`, counted until IndexOutOfBound.
pub fn count_cells(source: Source) -> Result<usize> {
    let mut buf = [0u8; 8];
    let mut i = 0usize;
    loop {
        match syscalls::load_cell_by_field(&mut buf, 0, i, source, CellField::Capacity) {
            Ok(_) | Err(SysError::LengthNotEnough(_)) => {
                i = i.checked_add(1).ok_or(Error::LengthOverflow)?
            }
            Err(SysError::IndexOutOfBound) => return Ok(i),
            Err(_) => return Err(Error::Syscall),
        }
    }
}

pub fn cell_capacity(index: usize, source: Source) -> Result<u64> {
    let mut buf = [0u8; 8];
    match syscalls::load_cell_by_field(&mut buf, 0, index, source, CellField::Capacity) {
        Ok(8) => Ok(u64::from_le_bytes(buf)),
        _ => Err(Error::Syscall),
    }
}

pub fn input_since(index: usize, source: Source) -> Result<u64> {
    let mut buf = [0u8; 8];
    match syscalls::load_input_by_field(&mut buf, 0, index, source, InputField::Since) {
        Ok(8) => Ok(u64::from_le_bytes(buf)),
        _ => Err(Error::Syscall),
    }
}

/// Packed CellInput (since u64 || OutPoint 36 bytes) of global input `index`.
pub fn packed_input(index: usize) -> Result<[u8; 44]> {
    let mut buf = [0u8; 44];
    match syscalls::load_input(&mut buf, 0, index, Source::Input) {
        Ok(44) => Ok(buf),
        _ => Err(Error::TxMalformed),
    }
}

fn load_bounded<F>(max: usize, too_large: Error, load: F) -> Result<Vec<u8>>
where
    F: Fn(&mut [u8], usize) -> core::result::Result<usize, SysError>,
{
    let mut probe = [0u8; 0];
    let len = match load(&mut probe, 0) {
        Ok(n) => n,
        Err(SysError::LengthNotEnough(n)) => n,
        Err(SysError::IndexOutOfBound) => return Err(Error::WitnessMissing),
        Err(_) => return Err(Error::Syscall),
    };
    if len > max {
        return Err(too_large);
    }
    let mut data = vec![0u8; len];
    if len > 0 {
        match load(&mut data, 0) {
            Ok(n) if n == len => {}
            _ => return Err(Error::Syscall),
        }
    }
    Ok(data)
}

pub fn load_cell_data(index: usize, source: Source, max: usize) -> Result<Vec<u8>> {
    load_bounded(max, Error::TooLarge, |b, o| {
        syscalls::load_cell_data(b, o, index, source)
    })
}

pub fn load_cell_field(
    index: usize,
    source: Source,
    field: CellField,
    max: usize,
) -> Result<Vec<u8>> {
    load_bounded(max, Error::TooLarge, |b, o| {
        syscalls::load_cell_by_field(b, o, index, source, field)
    })
}

/// Witnesses are addressed by absolute index: Source::Input indexes tx.witnesses.
pub fn load_witness(index: usize, max: usize) -> Result<Vec<u8>> {
    load_bounded(max, Error::TooLarge, |b, o| {
        syscalls::load_witness(b, o, index, Source::Input)
    })
}

/// Byte length of witness `index`, or None past the end of tx.witnesses.
pub fn witness_len(index: usize) -> Result<Option<usize>> {
    let mut probe = [0u8; 0];
    match syscalls::load_witness(&mut probe, 0, index, Source::Input) {
        Ok(n) => Ok(Some(n)),
        Err(SysError::LengthNotEnough(n)) => Ok(Some(n)),
        Err(SysError::IndexOutOfBound) => Ok(None),
        Err(_) => Err(Error::Syscall),
    }
}

/// Feed exactly `len` bytes starting at `start` from a partial-load syscall into the
/// transcript. A short read is a rejection, never a silently shorter hash input.
pub fn stream<F>(start: usize, len: usize, load: F, sink: &mut FieldHasher) -> Result<()>
where
    F: Fn(&mut [u8], usize) -> core::result::Result<usize, SysError>,
{
    let mut buf = [0u8; CHUNK];
    let mut done = 0usize;
    while done < len {
        let want = core::cmp::min(CHUNK, len - done);
        let offset = start.checked_add(done).ok_or(Error::LengthOverflow)?;
        match load(&mut buf[..want], offset) {
            Ok(n) if n == want => {}
            Err(SysError::LengthNotEnough(n)) if n > want => {}
            _ => return Err(Error::TxMalformed),
        }
        sink.update(&buf[..want])?;
        done += want;
    }
    Ok(())
}

pub fn stream_witness(index: usize, len: usize, sink: &mut FieldHasher) -> Result<()> {
    stream(
        0,
        len,
        |b, o| syscalls::load_witness(b, o, index, Source::Input),
        sink,
    )
}
