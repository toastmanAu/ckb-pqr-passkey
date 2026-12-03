//! AccountWitnessV2 envelope and Molecule WitnessArgs rules (WIRE-FORMATS
//! "AccountWitnessV2", "Authorization transcript"; CONSENSUS §6, §7, §10), plus the
//! canonical Script table and role dispatch of CONSENSUS §2.
//!
//! `Witness::parse` is a structural parser only. Which operation may carry which proof
//! sections, and that the sequence equals the state's, are kernel checks
//! (UnexpectedProofs, SequenceMismatch, EnrollmentSetMismatch) and are not reachable
//! from the host crates.

mod common;

use common::*;
use qa_host::spec::{witness_args, witness_bytes};
use qa_protocol::{
    consts::*,
    script::{self, Role, ScriptView},
    witness::{Witness, WitnessArgsView},
    Error,
};

// =====================================================================================
// Raw envelope builder (independent of qa_host::spec::witness_bytes)
// =====================================================================================

#[derive(Clone, Debug, PartialEq)]
struct RawProof {
    slot: u16,
    reserved: u16,
    bytes: Vec<u8>,
    /// Override of the declared proof length.
    len: Option<u32>,
}

fn proof(slot: u16, n: usize) -> RawProof {
    RawProof {
        slot,
        reserved: 0,
        bytes: vec![slot as u8 | 0x80; n],
        len: None,
    }
}

#[derive(Clone, Debug, PartialEq)]
struct RawWitness {
    magic: [u8; 4],
    version: u8,
    operation: u8,
    header_len: u16,
    sequence: u64,
    auth: Vec<RawProof>,
    enroll: Vec<RawProof>,
    auth_count: Option<u16>,
    enroll_count: Option<u16>,
    auth_len: Option<u32>,
    enroll_len: Option<u32>,
    total: Option<u32>,
}

fn section(proofs: &[RawProof]) -> Vec<u8> {
    let mut s = Vec::new();
    for p in proofs {
        s.extend(p.slot.to_le_bytes());
        s.extend(p.reserved.to_le_bytes());
        s.extend(p.len.unwrap_or(p.bytes.len() as u32).to_le_bytes());
        s.extend(&p.bytes);
    }
    s
}

impl RawWitness {
    fn to_bytes(&self) -> Vec<u8> {
        let a = section(&self.auth);
        let e = section(&self.enroll);
        let total = 32 + a.len() + e.len();
        let mut b = Vec::with_capacity(total);
        b.extend(self.magic);
        b.push(self.version);
        b.push(self.operation);
        b.extend(self.header_len.to_le_bytes());
        b.extend(self.sequence.to_le_bytes());
        b.extend(self.auth_count.unwrap_or(self.auth.len() as u16).to_le_bytes());
        b.extend(self.enroll_count.unwrap_or(self.enroll.len() as u16).to_le_bytes());
        b.extend(self.auth_len.unwrap_or(a.len() as u32).to_le_bytes());
        b.extend(self.enroll_len.unwrap_or(e.len() as u32).to_le_bytes());
        b.extend(self.total.unwrap_or(total as u32).to_le_bytes());
        assert_eq!(b.len(), 32);
        b.extend(a);
        b.extend(e);
        b
    }
}

/// POLICY_UPGRADE at sequence 5: auth proofs for slots 1,2,5; enrollment for 2,7.
fn wbase() -> RawWitness {
    RawWitness {
        magic: *b"CKAW",
        version: 2,
        operation: 7,
        header_len: 32,
        sequence: 5,
        auth: vec![proof(1, 10), proof(2, 3), proof(5, 1)],
        enroll: vec![proof(2, 4), proof(7, 9)],
        auth_count: None,
        enroll_count: None,
        auth_len: None,
        enroll_len: None,
        total: None,
    }
}

fn werr(b: &[u8]) -> Option<Error> {
    Witness::parse(b).err()
}

#[track_caller]
fn reject(want: Error, what: &str, mutate: impl FnOnce(&mut RawWitness)) {
    reject_from(&wbase(), want, what, mutate)
}

#[track_caller]
fn reject_from(base: &RawWitness, want: Error, what: &str, mutate: impl FnOnce(&mut RawWitness)) {
    assert_eq!(werr(&base.to_bytes()), None, "{what}: baseline must parse");
    let mut w = base.clone();
    mutate(&mut w);
    assert_ne!(&w, base, "{what}: the mutation changed nothing");
    assert_eq!(werr(&w.to_bytes()), Some(want), "{what}");
}

#[track_caller]
fn accept(what: &str, mutate: impl FnOnce(&mut RawWitness)) {
    let mut w = wbase();
    mutate(&mut w);
    assert_eq!(werr(&w.to_bytes()), None, "{what}");
}

// =====================================================================================
// Envelope
// =====================================================================================

#[test]
fn baseline_parses_and_matches_the_host_builder() {
    let b = wbase().to_bytes();
    let w = Witness::parse(&b).unwrap();
    assert_eq!((w.operation, w.sequence), (7, 5));
    assert_eq!((w.auth_count(), w.enroll_count()), (3, 2));
    let a: Vec<_> = w.auth_proofs().map(|p| (p.slot, p.bytes.to_vec())).collect();
    let e: Vec<_> = w.enroll_proofs().map(|p| (p.slot, p.bytes.to_vec())).collect();
    assert_eq!(a.iter().map(|p| p.0).collect::<Vec<_>>(), [1, 2, 5]);
    assert_eq!(e.iter().map(|p| p.0).collect::<Vec<_>>(), [2, 7]);
    assert_eq!(a[0].1, vec![0x81; 10]);
    assert_eq!(e[1].1, vec![0x87; 9]);
    // Independent raw builder == host builder.
    assert_eq!(witness_bytes(7, 5, &a, &e), b);
}

#[test]
fn empty_envelope_is_structurally_valid() {
    // No proofs at all: 32 bytes. (Whether an operation may have no proofs is policy.)
    let b = witness_bytes(OP_SPEND, 0, &[], &[]);
    assert_eq!(b.len(), 32);
    let w = Witness::parse(&b).unwrap();
    assert_eq!((w.auth_count(), w.enroll_count()), (0, 0));
    assert_eq!(w.auth_proofs().count() + w.enroll_proofs().count(), 0);
}

#[test]
fn magic_must_be_ckaw() {
    for i in 0..4 {
        reject(Error::WitnessMagic, &format!("magic byte {i}"), |w| w.magic[i] ^= 1);
    }
    reject(Error::WitnessMagic, "state magic", |w| w.magic = *b"CKAS");
}

#[test]
fn version_must_be_2() {
    for v in [0u8, 1, 3, 0xff] {
        reject(Error::WitnessHeader, &format!("version {v}"), |w| w.version = v);
    }
}

#[test]
fn header_length_field_must_be_32() {
    for v in [0u16, 31, 33, 40, 0x2000] {
        reject(Error::WitnessHeader, &format!("header len {v}"), |w| w.header_len = v);
    }
}

#[test]
fn operation_must_be_1_to_8() {
    for op in 1..=8u8 {
        accept(&format!("operation {op}"), |w| w.operation = op);
    }
    for op in [0u8, 9, 10, 0x80, 0xff] {
        reject(Error::WitnessOperation, &format!("operation {op}"), |w| w.operation = op);
    }
}

#[test]
fn sequence_is_any_u64() {
    for seq in [0u64, 1, u64::MAX] {
        let mut w = wbase();
        w.sequence = seq;
        assert_eq!(Witness::parse(&w.to_bytes()).unwrap().sequence, seq);
    }
}

fn many(n: u16) -> Vec<RawProof> {
    (1..=n).map(|s| proof(s, 2)).collect()
}

#[test]
fn each_section_holds_at_most_16_proofs() {
    accept("16 auth + 16 enrollment proofs", |w| {
        w.auth = many(16);
        w.enroll = many(16);
    });
    // 17 well-formed, ascending proofs with consistent lengths.
    reject(Error::WitnessCounts, "17 auth proofs", |w| w.auth = many(17));
    reject(Error::WitnessCounts, "17 enrollment proofs", |w| w.enroll = many(17));
    reject(Error::WitnessCounts, "auth count field 0xffff", |w| w.auth_count = Some(0xffff));
    reject(Error::WitnessCounts, "enroll count field 17", |w| w.enroll_count = Some(17));
}

#[test]
fn counts_must_match_the_section_content() {
    // Fewer than present: the walk stops early and bytes are left over.
    reject(Error::WitnessLengths, "auth count 2 of 3", |w| w.auth_count = Some(2));
    reject(Error::WitnessLengths, "enroll count 1 of 2", |w| w.enroll_count = Some(1));
    reject(Error::WitnessLengths, "auth count 0 of 3", |w| w.auth_count = Some(0));
    // More than present: an entry header is read past the section end.
    reject(Error::WitnessProofEntry, "auth count 4 of 3", |w| w.auth_count = Some(4));
    reject(Error::WitnessProofEntry, "enroll count 3 of 2", |w| w.enroll_count = Some(3));
}

#[test]
fn proof_length_is_1_to_131072() {
    accept("proof of 1 byte", |w| w.auth = vec![proof(1, 1)]);
    accept("proof of 131072 bytes", |w| w.auth = vec![proof(1, 131072)]);
    // Entry header with length 0 and no bytes: sections stay exactly consistent.
    reject(Error::WitnessProofEntry, "empty auth proof", |w| w.auth[1].bytes.clear());
    reject(Error::WitnessProofEntry, "empty last auth proof", |w| w.auth[2].bytes.clear());
    reject(Error::WitnessProofEntry, "empty enrollment proof", |w| w.enroll[0].bytes.clear());
    reject(Error::WitnessProofEntry, "auth proof of 131073", |w| w.auth = vec![proof(1, 131073)]);
    reject(Error::WitnessProofEntry, "enrollment proof of 131073", |w| {
        w.auth.clear();
        w.enroll = vec![proof(1, 131073)];
    });
}

#[test]
fn proof_slots_are_nonzero() {
    // Slot 0 first keeps the section ascending (0 < 2 < 5), so only the nonzero rule
    // applies. The parser reports it through the ordering check (slot <= previous,
    // previous starting at 0).
    reject(Error::WitnessProofOrder, "auth slot 0", |w| w.auth[0].slot = 0);
    reject(Error::WitnessProofOrder, "enrollment slot 0", |w| w.enroll[0].slot = 0);
    accept("slot 65535", |w| w.auth[2].slot = 65535);
}

#[test]
fn proof_slots_are_strictly_ascending_within_a_section() {
    reject(Error::WitnessProofOrder, "auth 2,1,5", |w| w.auth.swap(0, 1));
    reject(Error::WitnessProofOrder, "auth 1,5,2", |w| w.auth.swap(1, 2));
    reject(Error::WitnessProofOrder, "auth 1,1,5", |w| w.auth[1].slot = 1);
    reject(Error::WitnessProofOrder, "auth 1,2,2", |w| w.auth[2].slot = 2);
    reject(Error::WitnessProofOrder, "enroll 7,2", |w| w.enroll.swap(0, 1));
    reject(Error::WitnessProofOrder, "enroll 7,7", |w| w.enroll[0].slot = 7);
    // Sections are independent: the same slot may authorize and enroll.
    accept("slot 2 in both sections", |_| {});
    accept("enrollment slots below the auth slots", |w| {
        w.auth = vec![proof(9, 1)];
        w.enroll = vec![proof(1, 1)];
    });
}

#[test]
fn proof_entry_reserved_field_must_be_zero() {
    for i in 0..3 {
        reject(Error::WitnessProofEntry, &format!("auth proof {i} reserved"), |w| {
            w.auth[i].reserved = 1
        });
    }
    reject(Error::WitnessProofEntry, "enroll reserved high bit", |w| w.enroll[1].reserved = 0x8000);
}

#[test]
fn proof_declared_length_must_match_its_bytes() {
    // Last proof of a section, so no following entry is misread.
    reject(Error::WitnessProofEntry, "last auth proof length +1", |w| w.auth[2].len = Some(2));
    reject(Error::WitnessLengths, "last enroll proof length -1", |w| w.enroll[1].len = Some(8));
    reject(Error::WitnessProofEntry, "last enroll proof length +1", |w| w.enroll[1].len = Some(10));
    reject(Error::WitnessProofEntry, "length 2^32-1", |w| w.enroll[1].len = Some(u32::MAX));
}

#[test]
fn section_lengths_must_sum_to_the_total() {
    let a = section(&wbase().auth).len() as u32;
    let e = section(&wbase().enroll).len() as u32;
    reject(Error::WitnessLengths, "auth len +1", |w| w.auth_len = Some(a + 1));
    reject(Error::WitnessLengths, "auth len -1", |w| w.auth_len = Some(a - 1));
    reject(Error::WitnessLengths, "enroll len +1", |w| w.enroll_len = Some(e + 1));
    reject(Error::WitnessLengths, "enroll len -1", |w| w.enroll_len = Some(e - 1));
    reject(Error::WitnessLengths, "auth len 0", |w| w.auth_len = Some(0));
    reject(Error::WitnessLengths, "auth len u32::MAX", |w| w.auth_len = Some(u32::MAX));
}

#[test]
fn section_boundary_must_be_exact() {
    let a = section(&wbase().auth).len() as u32;
    let e = section(&wbase().enroll).len() as u32;
    // Sum preserved, boundary moved by one byte.
    reject(Error::WitnessLengths, "auth +1 / enroll -1", |w| {
        w.auth_len = Some(a + 1);
        w.enroll_len = Some(e - 1);
    });
    reject(Error::WitnessProofEntry, "auth -1 / enroll +1", |w| {
        w.auth_len = Some(a - 1);
        w.enroll_len = Some(e + 1);
    });
    // Whole enrollment section declared as auth bytes: auth walk leaves bytes over.
    reject(Error::WitnessLengths, "all bytes in auth section", |w| {
        w.auth_len = Some(a + e);
        w.enroll_len = Some(0);
    });
}

#[test]
fn total_length_field_must_equal_the_byte_length() {
    let n = wbase().to_bytes().len() as u32;
    reject(Error::WitnessLengths, "total +1", |w| w.total = Some(n + 1));
    reject(Error::WitnessLengths, "total -1", |w| w.total = Some(n - 1));
    reject(Error::WitnessLengths, "total 0", |w| w.total = Some(0));
}

#[test]
fn trailing_bytes_are_rejected() {
    let good = wbase().to_bytes();
    for extra in [1usize, 8, 32] {
        let b = [good.as_slice(), &vec![0u8; extra]].concat();
        assert_eq!(werr(&b), Some(Error::WitnessLengths), "{extra} trailing bytes");
    }
}

#[test]
fn truncation_at_every_length_is_rejected() {
    for good in [wbase().to_bytes(), witness_bytes(OP_SPEND, 0, &[], &[])] {
        assert_eq!(werr(&good), None);
        for n in 0..good.len() {
            let want = if n < 32 { Error::WitnessTruncated } else { Error::WitnessLengths };
            assert_eq!(werr(&good[..n]), Some(want), "prefix of {n} bytes");
        }
        // Total rewritten to the cut length: the sections no longer sum to it.
        for n in 32..good.len() {
            let mut b = good[..n].to_vec();
            put32(&mut b, 28, n as u32);
            assert_eq!(werr(&b), Some(Error::WitnessLengths), "fixed-up prefix of {n} bytes");
        }
    }
}

#[test]
fn bundled_witness_vector_truncated_at_every_length() {
    let good = vector("witness-spend-STRUCTURAL.bin");
    assert_eq!(werr(&good), None);
    for n in 0..good.len() {
        let want = if n < 32 { Error::WitnessTruncated } else { Error::WitnessLengths };
        assert_eq!(werr(&good[..n]), Some(want), "prefix of {n} bytes");
    }
}

#[test]
fn envelope_size_limit_is_262144() {
    // 32 + (8 + 131072) + (8 + 131024) = 262144 exactly.
    let exact = witness_bytes(OP_SPEND, 0, &[(1, vec![1; 131072]), (2, vec![2; 131024])], &[]);
    assert_eq!(exact.len(), 262144);
    assert_eq!(werr(&exact), None);
    let over = witness_bytes(OP_SPEND, 0, &[(1, vec![1; 131072]), (2, vec![2; 131025])], &[]);
    assert_eq!(over.len(), 262145);
    assert_eq!(werr(&over), Some(Error::TooLarge));
    // Split across both sections.
    let over2 = witness_bytes(OP_ROTATE, 0, &[(1, vec![1; 131072])], &[(1, vec![2; 131072])]);
    assert_eq!(werr(&over2), Some(Error::TooLarge));
}

// =====================================================================================
// WitnessArgs
// =====================================================================================

fn aerr(b: &[u8]) -> Option<Error> {
    WitnessArgsView::parse(b).err()
}

/// Independent Molecule table serializer with an arbitrary number of BytesOpt fields.
fn table(fields: &[Option<&[u8]>]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = fields
        .iter()
        .map(|f| match f {
            None => vec![],
            Some(b) => [&(b.len() as u32).to_le_bytes()[..], b].concat(),
        })
        .collect();
    let header = 4 + 4 * fields.len();
    let total = header + items.iter().map(Vec::len).sum::<usize>();
    let mut out = (total as u32).to_le_bytes().to_vec();
    let mut off = header;
    for i in &items {
        out.extend((off as u32).to_le_bytes());
        off += i.len();
    }
    for i in items {
        out.extend(i);
    }
    out
}

const OPTS: [Option<&[u8]>; 4] = [None, Some(b""), Some(b"x"), Some(b"input or output type data")];

#[test]
fn witness_args_parse_all_field_combinations() {
    for lock in OPTS {
        for it in OPTS {
            for ot in OPTS {
                let b = witness_args(lock, it, ot);
                assert_eq!(b, table(&[lock, it, ot]), "host builder == independent table");
                let v = WitnessArgsView::parse(&b).unwrap();
                assert_eq!(v.lock, lock, "None and Some(empty) are distinguished");
                // tail = the two remaining BytesOpt fields exactly as serialized.
                let tail = &table(&[None, it, ot])[16..];
                assert_eq!(v.tail, tail);
            }
        }
    }
}

/// The signed form: lock replaced by Some(empty Bytes), other fields preserved
/// (None stays None, Some(empty) stays Some(empty)).
#[test]
fn stripped_form_is_the_canonical_lock_some_empty_encoding() {
    let envelope = wbase().to_bytes();
    let locks: [Option<&[u8]>; 4] = [None, Some(b""), Some(b"abc"), Some(&envelope)];
    let others: [Option<&[u8]>; 3] = [None, Some(b""), Some(b"type data")];
    for lock in locks {
        for it in others {
            for ot in others {
                let v_bytes = witness_args(lock, it, ot);
                let v = WitnessArgsView::parse(&v_bytes).unwrap();
                let stripped = [v.stripped_prefix().as_slice(), v.tail].concat();
                let want = witness_args(Some(&[]), it, ot);
                assert_eq!(stripped, want, "lock {lock:?} it {it:?} ot {ot:?}");
                assert_eq!(want, table(&[Some(b""), it, ot]));
                assert_eq!(v.stripped_len(), want.len());
                // Stripping is idempotent and yields a canonical WitnessArgs.
                let again = WitnessArgsView::parse(&stripped).unwrap();
                assert_eq!(again.lock, Some(&[][..]));
                assert_eq!([again.stripped_prefix().as_slice(), again.tail].concat(), stripped);
            }
        }
    }
}

#[test]
fn stripped_form_distinguishes_none_from_some_empty_in_other_fields() {
    let forms: Vec<Vec<u8>> = [
        (None, None),
        (Some(&b""[..]), None),
        (None, Some(&b""[..])),
        (Some(&b""[..]), Some(&b""[..])),
    ]
    .iter()
    .map(|&(it, ot)| {
        let b = witness_args(Some(b"sig"), it, ot);
        let v = WitnessArgsView::parse(&b).unwrap();
        [v.stripped_prefix().as_slice(), v.tail].concat()
    })
    .collect();
    for i in 0..forms.len() {
        for j in i + 1..forms.len() {
            assert_ne!(forms[i], forms[j], "combos {i} and {j} must hash differently");
        }
    }
}

#[test]
fn witness_args_must_have_exactly_three_fields() {
    assert_eq!(aerr(&table(&[Some(b"l"), Some(b"i"), Some(b"o")])), None);
    for fields in [
        vec![],
        vec![Some(&b"l"[..])],
        vec![Some(&b"l"[..]), Some(&b"i"[..])],
        vec![None, None],
        vec![Some(&b"l"[..]), Some(&b"i"[..]), Some(&b"o"[..]), Some(&b"x"[..])],
        vec![None, None, None, None],
        vec![Some(&b"l"[..]), None, None, None, None],
    ] {
        let b = table(&fields);
        assert_eq!(aerr(&b), Some(Error::WitnessArgsMalformed), "{} fields", fields.len());
    }
}

#[test]
fn witness_args_offsets_must_be_canonical() {
    let good = witness_args(Some(b"lock"), Some(b"in"), Some(b"out"));
    assert_eq!(aerr(&good), None);
    let (o0, o1, o2) = (get32(&good, 4), get32(&good, 8), get32(&good, 12));
    assert_eq!((o0, o1, o2), (16, 24, 30));
    let total = good.len() as u32;
    let cases: [(&str, usize, u32); 14] = [
        ("first offset 12", 4, 12),
        ("first offset 20", 4, 20),
        ("first offset 0", 4, 0),
        ("second offset before first", 8, 15),
        ("second offset 0", 8, 0),
        ("second offset after third", 8, o2 + 1),
        ("second offset inside lock", 8, o1 - 1),
        ("second offset inside input_type", 8, o1 + 1),
        ("third offset before second", 12, o1 - 1),
        ("third offset inside input_type", 12, o2 - 1),
        ("third offset inside output_type", 12, o2 + 1),
        ("third offset past total", 12, total + 1),
        ("total +1", 0, total + 1),
        ("total -1", 0, total - 1),
    ];
    for (what, off, val) in cases {
        let mut b = good.clone();
        put32(&mut b, off, val);
        assert_eq!(aerr(&b), Some(Error::WitnessArgsMalformed), "{what}");
    }
}

#[test]
fn witness_args_bytes_opt_inner_length_must_be_exact() {
    let good = witness_args(Some(b"lock"), Some(b"in"), Some(b"out"));
    for (what, off) in [("lock", 16usize), ("input_type", 24), ("output_type", 30)] {
        let n = get32(&good, off);
        for v in [n + 1, n - 1, 0, u32::MAX] {
            let mut b = good.clone();
            put32(&mut b, off, v);
            assert_eq!(aerr(&b), Some(Error::WitnessArgsMalformed), "{what} inner length {v}");
        }
    }
    // A present field shorter than its own 4-byte length prefix.
    for short in 1..4usize {
        for field in 0..3 {
            let mut lens = [0usize; 3];
            lens[field] = short;
            let total = 16 + short;
            let mut b = (total as u32).to_le_bytes().to_vec();
            b.extend(16u32.to_le_bytes());
            b.extend((16 + lens[0] as u32).to_le_bytes());
            b.extend((16 + (lens[0] + lens[1]) as u32).to_le_bytes());
            b.extend(vec![0u8; short]);
            assert_eq!(
                aerr(&b),
                Some(Error::WitnessArgsMalformed),
                "field {field} of {short} bytes"
            );
        }
    }
}

#[test]
fn witness_args_trailing_and_truncated_bytes_are_rejected() {
    for good in [
        witness_args(None, None, None),
        witness_args(Some(b"lock"), Some(b""), Some(b"out")),
        witness_args(Some(&wbase().to_bytes()), None, Some(b"o")),
    ] {
        assert_eq!(aerr(&good), None);
        for extra in [1usize, 4, 16] {
            let b = [good.as_slice(), &vec![0u8; extra]].concat();
            assert_eq!(aerr(&b), Some(Error::WitnessArgsMalformed), "{extra} trailing");
        }
        for n in 0..good.len() {
            assert_eq!(aerr(&good[..n]), Some(Error::WitnessArgsMalformed), "prefix {n}");
            // With the total rewritten so only the content is short.
            if n >= 16 {
                let mut b = good[..n].to_vec();
                put32(&mut b, 0, n as u32);
                let parsed = WitnessArgsView::parse(&b);
                // Cutting can land exactly on a field boundary and leave a shorter but
                // canonical table only if the dropped field becomes None, i.e. the
                // offsets still fit. Whatever parses must re-serialize to itself.
                if let Ok(v) = parsed {
                    let lock_field = table(&[v.lock, None, None]);
                    assert_eq!([&lock_field[16..], v.tail].concat(), b[16..]);
                }
            }
        }
    }
}

// =====================================================================================
// Script table and roles (CONSENSUS §2, WIRE-FORMATS "Scripts")
// =====================================================================================

fn script_bytes(code_hash: &[u8; 32], hash_type: u8, args: &[u8]) -> Vec<u8> {
    // Independent Molecule Script: table { code_hash: Byte32, hash_type: byte, args: Bytes }.
    let total = 16 + 32 + 1 + 4 + args.len();
    let mut b = (total as u32).to_le_bytes().to_vec();
    b.extend(16u32.to_le_bytes());
    b.extend(48u32.to_le_bytes());
    b.extend(49u32.to_le_bytes());
    b.extend(code_hash);
    b.push(hash_type);
    b.extend((args.len() as u32).to_le_bytes());
    b.extend(args);
    b
}

const K: [u8; 32] = [0x4b; 32];

#[test]
fn script_round_trip_and_role_dispatch() {
    let lock_args = [&[0x01][..], &[0xaa; 32]].concat();
    let type_args = [&[0x02, 0x01][..], &[0xbb; 32]].concat();

    let lock = script_bytes(&K, 4, &lock_args);
    let mut out = [0u8; 128];
    let n = script::write_script(&K, 4, &lock_args, &mut out).unwrap();
    assert_eq!(&out[..n], lock);
    let v = ScriptView::parse(&lock).unwrap();
    assert_eq!((v.code_hash, v.hash_type, v.args), (&K[..], 4, &lock_args[..]));
    assert_eq!(script::role_of(&v), Ok(Role::Lock { account_id: &[0xaa; 32] }));

    let ty = script_bytes(&K, 4, &type_args);
    let v = ScriptView::parse(&ty).unwrap();
    assert_eq!(script::role_of(&v), Ok(Role::StateType { creation_id: &[0xbb; 32] }));
    assert_eq!(script::state_type_script(&K, &[0xbb; 32]).unwrap().as_slice(), ty);

    // Expected state lock: K, data2, 0x01 || H256(packed type script).
    let account_id = script::h256(&[&ty]);
    let want = script_bytes(&K, 4, &[&[0x01][..], &account_id].concat());
    assert_eq!(script::account_lock_script(&K, &account_id).unwrap().as_slice(), want);
}

#[test]
fn role_dispatch_is_strict_on_hash_type_length_and_tags() {
    let lock_args = [&[0x01][..], &[0xaa; 32]].concat();
    let type_args = [&[0x02, 0x01][..], &[0xbb; 32]].concat();
    let role = |hash_type: u8, args: &[u8]| {
        let b = script_bytes(&K, hash_type, args);
        script::role_of(&ScriptView::parse(&b).unwrap()).map(|_| ())
    };
    assert_eq!(role(4, &lock_args), Ok(()));
    assert_eq!(role(4, &type_args), Ok(()));
    // hash_type: data(0), type(1), data1(2), 3, 5 all reject.
    for ht in [0u8, 1, 2, 3, 5, 6, 0xff] {
        assert_eq!(role(ht, &lock_args), Err(Error::ScriptHashType), "hash type {ht}");
        assert_eq!(role(ht, &type_args), Err(Error::ScriptHashType), "hash type {ht}");
    }
    let bad_args: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x01],
        lock_args[..32].to_vec(),                 // lock one byte short
        [&lock_args[..], &[0]].concat(),          // lock one byte long (34, tag 01)
        [&[0x00][..], &[0xaa; 32]].concat(),      // tag 00
        [&[0x02][..], &[0xaa; 32]].concat(),      // type tag with lock length
        [&[0x03][..], &[0xaa; 32]].concat(),
        type_args[..33].to_vec(),                 // type one byte short (33, tag 02)
        [&type_args[..], &[0]].concat(),          // type one byte long
        [&[0x02, 0x00][..], &[0xbb; 32]].concat(), // type args version 0
        [&[0x02, 0x02][..], &[0xbb; 32]].concat(), // type args version 2
        [&[0x01, 0x01][..], &[0xbb; 32]].concat(), // lock tag with type length
    ];
    for args in bad_args {
        assert_eq!(role(4, &args), Err(Error::ScriptArgs), "args {}", hex::encode(&args));
    }
}

#[test]
fn script_table_must_be_canonical() {
    let good = script_bytes(&K, 4, &[1u8; 33]);
    assert!(ScriptView::parse(&good).is_ok());
    let cases: [(&str, usize, u32); 8] = [
        ("total +1", 0, good.len() as u32 + 1),
        ("total -1", 0, good.len() as u32 - 1),
        ("first offset 12", 4, 12),
        ("first offset 20", 4, 20),
        ("second offset 47", 8, 47),
        ("third offset 50", 12, 50),
        ("args length +1", 49, 34),
        ("args length -1", 49, 32),
    ];
    for (what, off, val) in cases {
        let mut b = good.clone();
        put32(&mut b, off, val);
        assert_eq!(ScriptView::parse(&b).err(), Some(Error::ScriptMalformed), "{what}");
    }
    for n in 0..good.len() {
        assert_eq!(ScriptView::parse(&good[..n]).err(), Some(Error::ScriptMalformed), "prefix {n}");
    }
    let trailing = [good.as_slice(), &[0]].concat();
    assert_eq!(ScriptView::parse(&trailing).err(), Some(Error::ScriptMalformed));
}

#[test]
fn creation_id_binds_the_first_input_and_the_output_index() {
    let input = [0x11u8; 44];
    let id = script::creation_id(&input, 3).unwrap();
    assert_eq!(id, script::h256(&[&input, &3u64.to_le_bytes()]));
    assert_ne!(id, script::creation_id(&input, 4).unwrap());
    assert_eq!(script::creation_id(&input[..43], 3), Err(Error::TxMalformed));
    assert_eq!(script::creation_id(&[0u8; 45], 3), Err(Error::TxMalformed));
}
