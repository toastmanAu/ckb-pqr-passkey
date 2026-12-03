//! Transaction-derived transcript fields 10..=13, streamed from native syscalls.

use crate::sys;
use alloc::vec::Vec;
use ckb_std::{ckb_constants::Source, error::SysError, syscalls};
use qa_protocol::{
    consts::*,
    transcript::{collection_entry_header, collection_len, finish_auth, Digest64, FieldHasher},
    witness::WitnessArgsView,
    Error, Result,
};

/// Global shape of the transaction that both roles need.
pub struct TxShape {
    pub input_count: usize,
    pub witness_count: usize,
    raw_len: usize,
}

impl TxShape {
    pub fn load() -> Result<Self> {
        // Transaction = table { raw, witnesses }: 12-byte header.
        let mut head = [0u8; 16];
        let total = match syscalls::load_transaction(&mut head, 0) {
            Err(SysError::LengthNotEnough(n)) => n,
            _ => return Err(Error::TxMalformed),
        };
        if total > MAX_TX_LEN {
            return Err(Error::TxTooLarge);
        }
        let le = |o: usize| u32::from_le_bytes([head[o], head[o + 1], head[o + 2], head[o + 3]]) as usize;
        let (declared, off_raw, off_wit, raw_declared) = (le(0), le(4), le(8), le(12));
        if declared != total || off_raw != 12 || off_wit < 12 + 4 || off_wit > total {
            return Err(Error::TxMalformed);
        }
        let raw_len = off_wit - off_raw;
        // RawTransaction is itself a table whose first u32 is its own length.
        if raw_declared != raw_len {
            return Err(Error::TxMalformed);
        }
        let mut input_count = 0usize;
        loop {
            match syscalls::load_input_by_field(
                &mut [0u8; 8],
                0,
                input_count,
                Source::Input,
                ckb_std::ckb_constants::InputField::Since,
            ) {
                Ok(_) => input_count += 1,
                Err(SysError::IndexOutOfBound) => break,
                Err(_) => return Err(Error::Syscall),
            }
        }
        let mut witness_count = 0usize;
        while sys::witness_len(witness_count)?.is_some() {
            witness_count += 1;
        }
        Ok(TxShape {
            input_count,
            witness_count,
            raw_len,
        })
    }

    /// Tag 10: exact packed RawTransaction bytes from the native Transaction table.
    fn feed_raw_tx(&self, h: &mut FieldHasher) -> Result<()> {
        h.begin(10, self.raw_len as u64)?;
        sys::stream(12, self.raw_len, syscalls::load_transaction, h)
    }

    /// CREATE root: tags 10..=13 with empty witness collections.
    pub fn finish_creation(&self, mut h: FieldHasher, state_output_index: u64) -> Result<Digest64> {
        self.feed_raw_tx(&mut h)?;
        h.field(11, &0u32.to_le_bytes())?;
        h.field(12, &0u32.to_le_bytes())?;
        finish_auth(h, Some(state_output_index))
    }

    /// Authorization root for the lock role.
    ///
    /// `group` are the ascending global indices of this lock group's inputs;
    /// `first_witness` is the already-loaded witness of `group[0]` and `first_args` its
    /// parsed view (lock present). Its lock is replaced by Some(empty) in the transcript.
    pub fn finish_authorization(
        &self,
        mut h: FieldHasher,
        group: &[usize],
        first_args: &WitnessArgsView<'_>,
        successor_index: Option<u64>,
    ) -> Result<Digest64> {
        if self.witness_count < self.input_count {
            return Err(Error::WitnessCount);
        }
        self.feed_raw_tx(&mut h)?;

        // Tag 11: group witnesses.
        let mut group_lens: Vec<usize> = Vec::with_capacity(group.len());
        group_lens.push(first_args.stripped_len());
        for &i in &group[1..] {
            group_lens.push(sys::witness_len(i)?.ok_or(Error::WitnessCount)?);
        }
        h.begin(11, collection_len(group_lens.iter().map(|&l| l as u64))?)?;
        h.update(&(group.len() as u32).to_le_bytes())?;
        h.update(&collection_entry_header(group[0] as u64, group_lens[0] as u64))?;
        h.update(&first_args.stripped_prefix())?;
        h.update(first_args.tail)?;
        for (&i, &len) in group[1..].iter().zip(&group_lens[1..]) {
            h.update(&collection_entry_header(i as u64, len as u64))?;
            sys::stream_witness(i, len, &mut h)?;
        }

        // Tag 12: every witness at index >= input_count.
        let extra = self.input_count..self.witness_count;
        let mut extra_lens: Vec<usize> = Vec::with_capacity(extra.len());
        for i in extra.clone() {
            extra_lens.push(sys::witness_len(i)?.ok_or(Error::WitnessCount)?);
        }
        h.begin(12, collection_len(extra_lens.iter().map(|&l| l as u64))?)?;
        h.update(&(extra_lens.len() as u32).to_le_bytes())?;
        for (i, &len) in extra.zip(&extra_lens) {
            h.update(&collection_entry_header(i as u64, len as u64))?;
            sys::stream_witness(i, len, &mut h)?;
        }
        finish_auth(h, successor_index)
    }
}
