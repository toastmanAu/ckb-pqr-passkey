//! VerifierRequestV2 (WIRE-FORMATS "VerifierRequestV2 — 40 byte header", CONSENSUS §7)
//! and the proof layouts the adapters parse (WIRE-FORMATS "Algorithms and proof
//! layouts").
//!
//! NOTE on precision: the request parser and the proof parsers each have a single
//! error variant (RequestMalformed / ProofMalformed), so the variant cannot show which
//! guard fired. Isolation is done structurally instead: every negative case mutates
//! exactly one header field of a request that is asserted valid first, and where a
//! length field is the target the body is resized with it so the total stays
//! consistent and only the bound under test can object.

mod common;

use common::*;
use qa_host::keys::Key;
use qa_protocol::{
    consts::*,
    proofs::{parse_mldsa_proof, parse_slh_proof},
    request::{build_header, header_total_len, Request, RequestFields},
    Error,
};

#[derive(Clone, Debug, PartialEq)]
struct RawRequest {
    magic: [u8; 4],
    abi: u8,
    flags: u8,
    header_len: u16,
    algorithm: u32,
    slot: u16,
    operation: u8,
    key_mode: u8,
    profile: u16,
    digest_profile: u16,
    reserved: u32,
    digest: Vec<u8>,
    key: Vec<u8>,
    aux: Vec<u8>,
    proof: Vec<u8>,
    // Overrides of the derived header fields.
    digest_len: Option<u16>,
    key_len: Option<u16>,
    aux_len: Option<u32>,
    proof_len: Option<u32>,
    total: Option<u32>,
}

impl RawRequest {
    fn to_bytes(&self) -> Vec<u8> {
        let total = 40 + self.digest.len() + self.key.len() + self.aux.len() + self.proof.len();
        let mut b = Vec::with_capacity(total);
        b.extend(self.magic);
        b.push(self.abi);
        b.push(self.flags);
        b.extend(self.header_len.to_le_bytes());
        b.extend(self.algorithm.to_le_bytes());
        b.extend(self.slot.to_le_bytes());
        b.push(self.operation);
        b.push(self.key_mode);
        b.extend(self.profile.to_le_bytes());
        b.extend(self.digest_profile.to_le_bytes());
        b.extend(self.digest_len.unwrap_or(self.digest.len() as u16).to_le_bytes());
        b.extend(self.key_len.unwrap_or(self.key.len() as u16).to_le_bytes());
        b.extend(self.aux_len.unwrap_or(self.aux.len() as u32).to_le_bytes());
        b.extend(self.proof_len.unwrap_or(self.proof.len() as u32).to_le_bytes());
        b.extend(self.total.unwrap_or(total as u32).to_le_bytes());
        b.extend(self.reserved.to_le_bytes());
        assert_eq!(b.len(), 40);
        b.extend(&self.digest);
        b.extend(&self.key);
        b.extend(&self.aux);
        b.extend(&self.proof);
        b
    }
}

fn rbase() -> RawRequest {
    RawRequest {
        magic: *b"CKVR",
        abi: 2,
        flags: 0,
        header_len: 40,
        algorithm: 0x8000_00aa,
        slot: 3,
        operation: 6,
        key_mode: 2,
        profile: 7,
        digest_profile: 1,
        reserved: 0,
        digest: (0..64).collect(),
        key: vec![0x11; 64],
        aux: vec![0x22; 5],
        proof: vec![0x33; 9],
        digest_len: None,
        key_len: None,
        aux_len: None,
        proof_len: None,
        total: None,
    }
}

fn rerr(b: &[u8]) -> Option<Error> {
    Request::parse(b).err()
}

/// Rejected by the header validator (what the child runs on the first 40 bytes) AND by
/// the full parser.
#[track_caller]
fn reject(what: &str, mutate: impl FnOnce(&mut RawRequest)) {
    let base = rbase();
    assert_eq!(rerr(&base.to_bytes()), None, "baseline must parse");
    let mut r = base.clone();
    mutate(&mut r);
    assert_ne!(r, base, "{what}: the mutation changed nothing");
    let b = r.to_bytes();
    assert_eq!(header_total_len(&b[..40]), Err(Error::RequestMalformed), "{what} (header)");
    assert_eq!(rerr(&b), Some(Error::RequestMalformed), "{what} (full)");
}

#[track_caller]
fn accept(what: &str, mutate: impl FnOnce(&mut RawRequest)) {
    let mut r = rbase();
    mutate(&mut r);
    let b = r.to_bytes();
    assert_eq!(header_total_len(&b[..40]), Ok(b.len()), "{what} (header)");
    assert_eq!(rerr(&b), None, "{what} (full)");
}

fn fields_of(r: &RawRequest) -> RequestFields {
    RequestFields {
        flags: r.flags,
        algorithm: r.algorithm,
        slot: r.slot,
        operation: r.operation,
        key_mode: r.key_mode,
        profile: r.profile,
        key_len: r.key.len(),
        aux_len: r.aux.len(),
        proof_len: r.proof.len(),
    }
}

// =====================================================================================
// Round trip
// =====================================================================================

#[test]
fn build_header_matches_the_wire_table_byte_for_byte() {
    let r = rbase();
    let h = build_header(&fields_of(&r)).unwrap();
    assert_eq!(h.as_slice(), &r.to_bytes()[..40]);
    // And field by field at the documented offsets.
    assert_eq!(&h[0..4], b"CKVR");
    assert_eq!((h[4], h[5], get16(&h, 6)), (2, 0, 40));
    assert_eq!((get32(&h, 8), get16(&h, 12), h[14], h[15]), (0x8000_00aa, 3, 6, 2));
    assert_eq!((get16(&h, 16), get16(&h, 18), get16(&h, 20)), (7, 1, 64));
    assert_eq!((get16(&h, 22), get32(&h, 24), get32(&h, 28)), (64, 5, 9));
    assert_eq!((get32(&h, 32), get32(&h, 36)), (40 + 64 + 64 + 5 + 9, 0));
}

#[test]
fn build_parse_round_trip_over_the_length_bounds() {
    for flags in [0u8, 1] {
        for key_len in [0usize, 1, 64, 65, 8192] {
            for aux_len in [0usize, 2, 64, 4096] {
                for proof_len in [1usize, 2, 5266, 131072] {
                    let mut r = rbase();
                    r.flags = flags;
                    r.key = vec![0xa1; key_len];
                    r.aux = vec![0xb2; aux_len];
                    r.proof = vec![0xc3; proof_len];
                    let header = build_header(&fields_of(&r)).unwrap();
                    let total = 40 + 64 + key_len + aux_len + proof_len;
                    assert_eq!(header_total_len(&header), Ok(total));
                    let bytes = [header.as_slice(), &r.digest, &r.key, &r.aux, &r.proof].concat();
                    assert_eq!(bytes, r.to_bytes());
                    let p = Request::parse(&bytes).unwrap();
                    assert_eq!(p.enrollment, flags == 1);
                    assert_eq!(
                        (p.algorithm, p.slot, p.operation, p.key_mode, p.profile),
                        (r.algorithm, r.slot, r.operation, r.key_mode, r.profile)
                    );
                    assert_eq!(p.digest, r.digest);
                    assert_eq!(p.key, r.key);
                    assert_eq!(p.aux, r.aux);
                    assert_eq!(p.proof, r.proof);
                }
            }
        }
    }
}

#[test]
fn largest_legal_request_is_accepted() {
    // 40 + 64 + 8192 + 4096 + 131072 = 143464. The generic ceiling 143528 assumes a
    // 128-byte digest; with profile 1 (64 bytes) it cannot be reached, so the
    // `total > MAX_REQUEST_LEN` guard is unreachable behind the per-field bounds.
    let mut r = rbase();
    r.key = vec![1; 8192];
    r.aux = vec![2; 4096];
    r.proof = vec![3; 131072];
    let b = r.to_bytes();
    assert_eq!(b.len(), 143464);
    assert!(b.len() < MAX_REQUEST_LEN);
    assert_eq!(rerr(&b), None);
}

// =====================================================================================
// build_header refusals
// =====================================================================================

#[test]
fn build_header_refuses_out_of_range_fields() {
    let ok = fields_of(&rbase());
    assert!(build_header(&ok).is_ok());
    let cases: [(&str, fn(&mut RequestFields)); 10] = [
        ("key 8193", |f| f.key_len = 8193),
        ("key 65536", |f| f.key_len = 65536),
        ("aux 4097", |f| f.aux_len = 4097),
        ("proof 0", |f| f.proof_len = 0),
        ("proof 131073", |f| f.proof_len = 131073),
        ("proof usize::MAX", |f| f.proof_len = usize::MAX),
        ("flags 2", |f| f.flags = 2),
        ("flags 3", |f| f.flags = 3),
        ("flags 0x80", |f| f.flags = 0x80),
        ("flags 0xff", |f| f.flags = 0xff),
    ];
    for (what, m) in cases {
        let mut f = ok;
        m(&mut f);
        assert_eq!(build_header(&f).err(), Some(Error::RequestMalformed), "{what}");
    }
    // Boundaries that must build.
    for (what, m) in [
        ("key 8192", (|f| f.key_len = 8192) as fn(&mut RequestFields)),
        ("key 0", |f| f.key_len = 0),
        ("aux 4096", |f| f.aux_len = 4096),
        ("proof 1", |f| f.proof_len = 1),
        ("proof 131072", |f| f.proof_len = 131072),
        ("flags enrollment", |f| f.flags = 1),
    ] {
        let mut f = ok;
        m(&mut f);
        assert!(build_header(&f).is_ok(), "{what}");
    }
}

// =====================================================================================
// Header validation (child side)
// =====================================================================================

#[test]
fn magic_must_be_ckvr() {
    for i in 0..4 {
        reject(&format!("magic byte {i}"), |r| r.magic[i] ^= 1);
    }
    reject("state magic", |r| r.magic = *b"CKAS");
}

#[test]
fn abi_must_be_2() {
    for v in [0u8, 1, 3, 0xff] {
        reject(&format!("abi {v}"), |r| r.abi = v);
    }
}

#[test]
fn flags_only_bit0_is_defined() {
    accept("enrollment flag", |r| r.flags = 1);
    for bit in 1..8 {
        reject(&format!("flag bit {bit}"), |r| r.flags = 1 << bit);
        reject(&format!("flag bit {bit} with enrollment"), |r| r.flags = 1 | 1 << bit);
    }
}

#[test]
fn header_length_field_must_be_40() {
    for v in [0u16, 39, 41, 56] {
        reject(&format!("header len {v}"), |r| r.header_len = v);
    }
}

#[test]
fn digest_profile_must_be_1() {
    for v in [0u16, 2, 0x100] {
        reject(&format!("digest profile {v}"), |r| r.digest_profile = v);
    }
}

#[test]
fn digest_length_must_be_exactly_64() {
    // Field alone (body unchanged, so the total is also inconsistent).
    for v in [0u16, 32, 63, 65, 128] {
        reject(&format!("digest len field {v}"), |r| r.digest_len = Some(v));
    }
    // Body resized with the field: total and every other length stay consistent, so
    // only the profile-1 "exactly 64" rule can reject. 128 is inside the generic
    // envelope limit and still refused.
    for n in [0usize, 32, 63, 65, 128, 129] {
        reject(&format!("digest of {n} bytes"), |r| r.digest = vec![9; n]);
    }
}

#[test]
fn key_length_is_at_most_8192() {
    accept("key 8192", |r| r.key = vec![1; 8192]);
    accept("key 0", |r| r.key.clear());
    reject("key 8193 (body resized)", |r| r.key = vec![1; 8193]);
    reject("key 65535 (body resized)", |r| r.key = vec![1; 65535]);
}

#[test]
fn aux_length_is_at_most_4096() {
    accept("aux 4096", |r| r.aux = vec![1; 4096]);
    accept("aux 0", |r| r.aux.clear());
    reject("aux 4097 (body resized)", |r| r.aux = vec![1; 4097]);
    reject("aux length field 2^31", |r| r.aux_len = Some(1 << 31));
}

#[test]
fn proof_length_is_1_to_131072() {
    accept("proof 1", |r| r.proof = vec![1]);
    accept("proof 131072", |r| r.proof = vec![1; 131072]);
    reject("proof 0 (body resized)", |r| r.proof.clear());
    reject("proof 131073 (body resized)", |r| r.proof = vec![1; 131073]);
    reject("proof length field u32::MAX", |r| r.proof_len = Some(u32::MAX));
}

#[test]
fn total_must_equal_the_sum_of_the_parts() {
    let n = rbase().to_bytes().len() as u32;
    for v in [n + 1, n - 1, 0, 40, u32::MAX] {
        reject(&format!("total {v}"), |r| r.total = Some(v));
    }
    // One length field off by one with the body untouched.
    reject("key len +1", |r| r.key_len = Some(65));
    reject("key len -1", |r| r.key_len = Some(63));
    reject("aux len +1", |r| r.aux_len = Some(6));
    reject("aux len -1", |r| r.aux_len = Some(4));
    reject("proof len +1", |r| r.proof_len = Some(10));
    reject("proof len -1", |r| r.proof_len = Some(8));
}

/// Lengths shifted between adjacent sections with the sum preserved are NOT detectable
/// by an envelope parser (the header is the only source of the boundaries); they are
/// prevented by the kernel building the header from the trusted state entry. Pinned
/// here so nobody mistakes the envelope parser for a defence against that.
#[test]
fn section_boundaries_come_from_the_header_alone() {
    let mut r = rbase();
    r.key_len = Some(63);
    r.aux_len = Some(6);
    let b = r.to_bytes();
    let p = Request::parse(&b).unwrap();
    assert_eq!((p.key.len(), p.aux.len(), p.proof.len()), (63, 6, 9));
}

#[test]
fn reserved_must_be_zero() {
    for v in [1u32, 0x100, 1 << 31, u32::MAX] {
        reject(&format!("reserved {v:#x}"), |r| r.reserved = v);
    }
}

#[test]
fn header_shorter_than_40_bytes_is_rejected() {
    let b = rbase().to_bytes();
    for n in 0..40 {
        assert_eq!(header_total_len(&b[..n]), Err(Error::RequestMalformed), "{n} bytes");
    }
    assert_eq!(header_total_len(&b[..40]), Ok(b.len()));
}

// =====================================================================================
// Whole request
// =====================================================================================

#[test]
fn trailing_bytes_are_rejected() {
    let good = rbase().to_bytes();
    assert_eq!(rerr(&good), None);
    for extra in [1usize, 2, 40, 64] {
        let b = [good.as_slice(), &vec![0u8; extra]].concat();
        assert_eq!(rerr(&b), Some(Error::RequestMalformed), "{extra} trailing bytes");
    }
}

#[test]
fn truncation_at_every_length_is_rejected() {
    let good = rbase().to_bytes();
    for n in 0..good.len() {
        assert_eq!(rerr(&good[..n]), Some(Error::RequestMalformed), "prefix of {n} bytes");
    }
    let vec_good = vector("abi-request-STRUCTURAL.bin");
    assert_eq!(rerr(&vec_good), None);
    for n in 0..vec_good.len() {
        assert_eq!(rerr(&vec_good[..n]), Some(Error::RequestMalformed), "vector prefix {n}");
    }
}

/// SPEC AMBIGUITY, pinned as current behaviour: WIRE-FORMATS says the child "validates
/// lengths, algorithm/profile, key commitment, proof and signature" and CONSENSUS §10
/// says "Slot IDs 1..65535" and "Reject unknown operations", but neither says whether
/// the generic envelope parser or each adapter must refuse slot 0, an operation outside
/// 1..=8 or an undefined key mode. `Request::parse` and `build_header` pass these
/// fields through untouched; the kernel only ever builds them from a validated state.
#[test]
fn envelope_parser_does_not_interpret_slot_operation_or_key_mode() {
    for (slot, op, mode) in [(0u16, 6u8, 2u8), (3, 0, 2), (3, 9, 2), (3, 6, 0), (3, 6, 3)] {
        let mut r = rbase();
        r.slot = slot;
        r.operation = op;
        r.key_mode = mode;
        let b = r.to_bytes();
        let p = Request::parse(&b).unwrap();
        assert_eq!((p.slot, p.operation, p.key_mode), (slot, op, mode));
        assert!(build_header(&fields_of(&r)).is_ok());
    }
}

// =====================================================================================
// Proof layouts
// =====================================================================================

fn mldsa_proof(pk: usize, sig: usize) -> Vec<u8> {
    let mut p = vec![1u8];
    p.extend((pk as u16).to_le_bytes());
    p.extend((sig as u16).to_le_bytes());
    p.extend(vec![0xaa; pk]);
    p.extend(vec![0xbb; sig]);
    p
}

const MLDSA: [(u32, usize, usize); 3] = [(0x101, 1312, 2420), (0x102, 1952, 3309), (0x103, 2592, 4627)];

#[test]
fn mldsa_proof_layout() {
    for (alg, pk, sig) in MLDSA {
        let good = mldsa_proof(pk, sig);
        let p = parse_mldsa_proof(alg, &good).unwrap();
        assert_eq!(p.public_key, vec![0xaa; pk]);
        assert_eq!(p.signature, vec![0xbb; sig]);

        let bad = |what: &str, b: Vec<u8>| {
            assert_eq!(
                parse_mldsa_proof(alg, &b).err(),
                Some(Error::ProofMalformed),
                "{alg:#x} {what}"
            );
        };
        for v in [0u8, 2, 0xff] {
            let mut b = good.clone();
            b[0] = v;
            bad(&format!("version {v}"), b);
        }
        // Length fields off by one with the total length unchanged.
        let mut b = good.clone();
        put16(&mut b, 1, pk as u16 + 1);
        put16(&mut b, 3, sig as u16 - 1);
        bad("pk +1 / sig -1 (same total)", b);
        let mut b = good.clone();
        put16(&mut b, 1, pk as u16 - 1);
        put16(&mut b, 3, sig as u16 + 1);
        bad("pk -1 / sig +1 (same total)", b);
        // Consistent but wrong sizes.
        bad("pk one byte long", mldsa_proof(pk + 1, sig));
        bad("sig one byte short", mldsa_proof(pk, sig - 1));
        bad("truncated", good[..good.len() - 1].to_vec());
        bad("trailing byte", [good.as_slice(), &[0]].concat());
        bad("empty", vec![]);
        // Another parameter set's proof.
        for (other, opk, osig) in MLDSA {
            if other != alg {
                bad(&format!("proof sized for {other:#x}"), mldsa_proof(opk, osig));
            }
        }
    }
    // Not an ML-DSA algorithm at all.
    for alg in [0u32, 1, 0x100, 0x104, 0x201, 0x8000_0000] {
        assert_eq!(
            parse_mldsa_proof(alg, &mldsa_proof(1952, 3309)).err(),
            Some(Error::ProofMalformed),
            "algorithm {alg:#x}"
        );
    }
}

fn slh_proof(sig: usize) -> Vec<u8> {
    let mut p = vec![1u8];
    p.extend((sig as u16).to_le_bytes());
    p.extend(vec![0xcc; sig]);
    p
}

/// (suite, signature bytes) — SHAKE IDs are the SHA2 IDs + 0x10 with identical sizes.
const SLH: [(u8, usize); 12] = [
    (0x01, 7856),
    (0x02, 17088),
    (0x03, 16224),
    (0x04, 35664),
    (0x05, 29792),
    (0x06, 49856),
    (0x11, 7856),
    (0x12, 17088),
    (0x13, 16224),
    (0x14, 35664),
    (0x15, 29792),
    (0x16, 49856),
];

#[test]
fn slh_proof_layout_for_all_twelve_suites() {
    for (suite, sig) in SLH {
        let good = slh_proof(sig);
        assert_eq!(parse_slh_proof(suite, &good).unwrap(), vec![0xcc; sig]);
        let bad = |what: &str, b: Vec<u8>| {
            assert_eq!(
                parse_slh_proof(suite, &b).err(),
                Some(Error::ProofMalformed),
                "suite {suite:#x} {what}"
            );
        };
        for v in [0u8, 2] {
            let mut b = good.clone();
            b[0] = v;
            bad(&format!("version {v}"), b);
        }
        let mut b = good.clone();
        put16(&mut b, 1, sig as u16 + 1);
        bad("length field +1", b);
        bad("sig one byte long", slh_proof(sig + 1));
        bad("sig one byte short", slh_proof(sig - 1));
        bad("truncated", good[..good.len() - 1].to_vec());
        bad("trailing", [good.as_slice(), &[0]].concat());
        bad("empty", vec![]);
        for (_, other) in SLH {
            if other != sig {
                bad(&format!("signature of {other} bytes"), slh_proof(other));
            }
        }
    }
    for suite in [0x00u8, 0x07, 0x10, 0x17, 0x21, 0xff] {
        assert_eq!(
            parse_slh_proof(suite, &slh_proof(7856)).err(),
            Some(Error::ProofMalformed),
            "unknown suite {suite:#x}"
        );
    }
}

/// Proofs produced by the real signers have exactly the layout the adapters parse.
#[test]
fn real_signers_emit_the_specified_proof_layouts() {
    let digest = sha512(&[b"some transcript root"]);
    for (alg, pk_len, sig_len) in MLDSA {
        let key = Key::mldsa(alg, [0x42; 32]).unwrap();
        let proof = key.prove(&digest, false).unwrap();
        assert_eq!(proof.len(), 5 + pk_len + sig_len);
        let p = parse_mldsa_proof(alg, &proof).unwrap();
        assert_eq!(p.public_key, key.public_key().unwrap());
        // The state commits to exactly this public key.
        let commitment = sha512(&[
            b"CKB_ACCOUNT_PUBLIC_KEY_V2",
            &alg.to_le_bytes(),
            &(pk_len as u32).to_le_bytes(),
            p.public_key,
        ]);
        assert_eq!(key.key_material(), commitment);
    }
    // One SLH suite end to end (128f: the fastest to sign).
    let key = Key::slh(0x02, &[1; 16], &[2; 16], &[3; 16]).unwrap();
    let proof = key.prove(&digest, true).unwrap();
    assert_eq!(parse_slh_proof(0x02, &proof).unwrap().len(), 17088);
}
