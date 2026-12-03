//! In-memory transcripts over already-serialized transaction parts. Independent of the
//! kernel's streaming implementation in everything except the shared field framing.

use qa_protocol::{
    transcript::{
        collection_entry_header, collection_len, finish_auth, AuthPrefix, Digest64, FieldHasher,
    },
    witness::WitnessArgsView,
    Error, Result,
};

/// Witnesses relevant to one lock group.
pub struct TxWitnesses<'a> {
    /// (global input index, witness bytes) for every input of the group, ascending.
    /// The first must be a WitnessArgs with `lock` present (content irrelevant).
    pub group: Vec<(u64, &'a [u8])>,
    /// (global witness index, bytes) for every index >= input count, ascending.
    pub extra: Vec<(u64, &'a [u8])>,
}

fn feed_collection(h: &mut FieldHasher, tag: u16, items: &[(u64, Vec<u8>)]) -> Result<()> {
    h.begin(tag, collection_len(items.iter().map(|(_, b)| b.len() as u64))?)?;
    h.update(&(items.len() as u32).to_le_bytes())?;
    for (index, bytes) in items {
        h.update(&collection_entry_header(*index, bytes.len() as u64))?;
        h.update(bytes)?;
    }
    Ok(())
}

/// Authorization root (operations 1..=7).
pub fn authorization_root(
    prefix: &AuthPrefix<'_>,
    raw_tx: &[u8],
    witnesses: &TxWitnesses<'_>,
    successor_index: Option<u64>,
) -> Result<Digest64> {
    let (first_index, first) = *witnesses.group.first().ok_or(Error::WitnessMissing)?;
    let args = WitnessArgsView::parse(first)?;
    if args.lock.is_none() {
        return Err(Error::WitnessMissing);
    }
    let mut stripped = args.stripped_prefix().to_vec();
    stripped.extend_from_slice(args.tail);

    let mut group: Vec<(u64, Vec<u8>)> = vec![(first_index, stripped)];
    group.extend(witnesses.group[1..].iter().map(|(i, b)| (*i, b.to_vec())));
    let extra: Vec<(u64, Vec<u8>)> = witnesses.extra.iter().map(|(i, b)| (*i, b.to_vec())).collect();

    let mut h = prefix.start()?;
    h.field(10, raw_tx)?;
    feed_collection(&mut h, 11, &group)?;
    feed_collection(&mut h, 12, &extra)?;
    finish_auth(h, successor_index)
}

/// Creation root (operation 8): no witness content at all.
pub fn creation_root(
    prefix: &AuthPrefix<'_>,
    raw_tx: &[u8],
    state_output_index: u64,
) -> Result<Digest64> {
    let mut h = prefix.start()?;
    h.field(10, raw_tx)?;
    h.field(11, &0u32.to_le_bytes())?;
    h.field(12, &0u32.to_le_bytes())?;
    finish_auth(h, Some(state_output_index))
}
