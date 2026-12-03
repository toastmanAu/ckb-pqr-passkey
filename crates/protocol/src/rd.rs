//! Bounds-checked little-endian readers. Never index untrusted input directly.
use crate::error::{Error, Result};

#[inline]
pub fn u16_at(b: &[u8], off: usize) -> Result<u16> {
    let s = b.get(off..off.checked_add(2).ok_or(Error::LengthOverflow)?);
    s.map(|s| u16::from_le_bytes([s[0], s[1]])).ok_or(Error::Encoding)
}

#[inline]
pub fn u32_at(b: &[u8], off: usize) -> Result<u32> {
    let s = b.get(off..off.checked_add(4).ok_or(Error::LengthOverflow)?);
    s.map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(Error::Encoding)
}

#[inline]
pub fn u64_at(b: &[u8], off: usize) -> Result<u64> {
    let s = b.get(off..off.checked_add(8).ok_or(Error::LengthOverflow)?);
    s.map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
        .ok_or(Error::Encoding)
}
