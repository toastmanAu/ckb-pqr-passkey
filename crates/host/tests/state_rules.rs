//! AccountStateV2 structural rules: CONSENSUS §4 / §10 and the state, floor, entry,
//! policy and pending tables of WIRE-FORMATS.md.
//!
//! Every negative case goes through `reject`, which (1) asserts the unmutated baseline
//! parses, (2) applies ONE mutation through `RawState` so that all dependent counts and
//! lengths are recomputed, and (3) asserts the exact error variant. Where a second guard
//! would also have rejected the mutated bytes the comment says so.

mod common;

use common::*;
use qa_host::keys::Key;
use qa_host::spec::CodeRef;
use qa_protocol::{consts::*, state::State, Error};

const CAPS: u16 = 0x63;
const RCAPS: u16 = 0x7f;

/// ACTIVE, recovery disabled, 2 entries, 4 policies.
fn base() -> RawState {
    RawState::dual(None)
}
/// ACTIVE, recovery enabled (delay 6), 2 entries, 7 policies.
fn rbase() -> RawState {
    RawState::dual(Some(DELAY))
}
/// PENDING at sequence 6 with a canonical pending record.
fn pbase() -> RawState {
    rbase().at(6).into_pending(some_commitment())
}

#[track_caller]
fn reject(baseline: &RawState, want: Error, what: &str, mutate: impl FnOnce(&mut RawState)) {
    assert_state_ok(&baseline.to_bytes());
    let mut s = baseline.clone();
    mutate(&mut s);
    assert_ne!(&s, baseline, "{what}: the mutation changed nothing");
    assert_state_err(&s.to_bytes(), want, what);
}

#[track_caller]
fn accept(baseline: &RawState, what: &str, mutate: impl FnOnce(&mut RawState)) {
    let mut s = baseline.clone();
    mutate(&mut s);
    if let Err(e) = State::parse(&s.to_bytes()) {
        panic!("{what}: expected acceptance, got {e:?}");
    }
}

/// 16 distinct valid families: the six known labels and ten custom ones.
fn sixteen_families() -> Vec<u16> {
    (1..=6).chain(0x8000..0x800a).collect()
}

fn n_entries(n: usize, caps: u16) -> Vec<RawEntry> {
    (0..n)
        .map(|i| RawEntry::custom(i as u16 + 1, i as u8 + 1, if i % 2 == 0 { 2 } else { 3 }, caps))
        .collect()
}

// =====================================================================================
// Baselines
// =====================================================================================

#[test]
fn baselines_parse_and_expose_their_fields() {
    let b = base().to_bytes();
    let s = State::parse(&b).unwrap();
    assert!(s.is_active() && !s.recovery_enabled && s.pending.is_none());
    assert_eq!((s.sequence, s.floor_min_pq, s.enabled_mask), (0, 2, 0x63));
    assert_eq!(s.auth_count(), 2);
    assert_eq!(s.entries().map(|e| e.slot).collect::<Vec<_>>(), [1, 2]);
    assert_eq!(s.policies().map(|p| p.op).collect::<Vec<_>>(), [1, 2, 6, 7]);
    assert!(s.entry_by_slot(2).is_some() && s.entry_by_slot(3).is_none());
    assert!(s.policy(6).is_some() && s.policy(3).is_none() && s.policy(8).is_none());
    assert_eq!(s.floor_bytes(), &b[56..72]);
    assert_eq!(s.auth_bytes(), base().auth_bytes());
    assert_eq!(s.policy_bytes(), base().policy_bytes());
    assert_eq!(s.config_bytes(), &b[56..]);

    let r = rbase().to_bytes();
    let s = State::parse(&r).unwrap();
    assert!(s.recovery_enabled && s.is_active());
    assert_eq!((s.recovery_delay_blocks, s.enabled_mask), (DELAY, 0x7f));
    assert_eq!(s.policies().map(|p| p.op).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 6, 7]);

    let p = pbase().to_bytes();
    let s = State::parse(&p).unwrap();
    assert_eq!(s.status, STATUS_PENDING);
    let rec = s.pending.unwrap();
    assert_eq!((rec.nonce, rec.initiating_sequence), (6, 5));
    assert_eq!(rec.required_since, 0x8000_0000_0000_0006);
    assert_eq!(rec.commitment, some_commitment());
    assert_eq!(s.config_bytes(), &p[56..p.len() - 96]);
}

/// The independent raw serializer and the host builder agree on a state both can express.
#[test]
fn raw_serializer_agrees_with_host_state_spec() {
    use qa_host::spec::{EntrySpec, PolicySpec, StateSpec};
    let code = CodeRef::of(b"some verifier");
    let keys = [Key::fixture(1, 2), Key::fixture(2, 3)];
    for (recovery, pending) in [(None, false), (Some(9u64), false), (Some(9), true)] {
        let caps = mask_of(recovery.is_some()) as u16;
        let spec = StateSpec {
            sequence: 4,
            recovery_delay: recovery,
            floor_min_pq: 1,
            entries: keys
                .iter()
                .enumerate()
                .map(|(i, k)| EntrySpec {
                    slot: i as u16 + 1,
                    weight: 3,
                    capabilities: caps,
                    key: k.clone(),
                    code: code.clone(),
                })
                .collect(),
            policies: enabled_ops(recovery.is_some())
                .iter()
                .map(|&op| PolicySpec {
                    op,
                    min_total_weight: 4,
                    min_distinct_pq: 1,
                    requirements: vec![(3, 2)],
                })
                .collect(),
            pending_commitment: pending.then(some_commitment),
        };
        let entries = keys
            .iter()
            .enumerate()
            .map(|(i, k)| RawEntry::from_key(i as u16 + 1, 3, caps, k, &code))
            .collect();
        let mut raw = RawState::new(recovery, 1, entries, 4, 1, &[(3, 2)]).at(4);
        if pending {
            raw = raw.into_pending(some_commitment());
        }
        assert_eq!(raw.to_bytes(), spec.to_bytes());
        assert_state_ok(&raw.to_bytes());
    }
}

// =====================================================================================
// Header (WIRE-FORMATS "AccountStateV2 — header 56 bytes")
// =====================================================================================

#[test]
fn header_magic_must_be_ckas() {
    for i in 0..4 {
        reject(&base(), Error::StateMagic, &format!("magic byte {i}"), |s| s.magic[i] ^= 0x20);
    }
    reject(&base(), Error::StateMagic, "witness magic", |s| s.magic = *b"CKAW");
}

#[test]
fn header_version_must_be_2() {
    for v in [0u8, 1, 3, 0xff] {
        reject(&base(), Error::StateVersion, &format!("version {v}"), |s| s.version = v);
    }
}

#[test]
fn header_status_must_be_active_or_pending() {
    for v in [2u8, 3, 0x80, 0xff] {
        reject(&base(), Error::StateStatus, &format!("status {v}"), |s| s.status = v);
        reject(&pbase(), Error::StateStatus, &format!("pending status {v}"), |s| s.status = v);
    }
}

#[test]
fn header_length_field_must_be_56() {
    for v in [0u16, 55, 57, 72, 0x3800] {
        reject(&base(), Error::StateHeader, &format!("header len {v}"), |s| s.header_len = v);
    }
}

#[test]
fn header_flags_only_bit0_is_defined() {
    for bit in 1..32 {
        let what = format!("flag bit {bit}");
        reject(&base(), Error::StateFlags, &what, |s| s.flags |= 1 << bit);
        reject(&rbase(), Error::StateFlags, &what, |s| s.flags |= 1 << bit);
    }
}

#[test]
fn authenticator_count_must_be_1_to_16() {
    // Zero entries, with an empty authenticator section so nothing else is inconsistent.
    // (An empty set could not satisfy any policy either; StateCounts is checked first.)
    reject(&base(), Error::StateCounts, "0 entries", |s| s.entries.clear());

    let sixteen = RawState::new(None, 2, n_entries(16, CAPS), 2, 2, &[(2, 1), (3, 1)]);
    assert_state_ok(&sixteen.to_bytes());
    assert_eq!(State::parse(&sixteen.to_bytes()).unwrap().entries().count(), 16);

    // 17 well-formed, distinct entries: only the count is wrong.
    reject(&sixteen, Error::StateCounts, "17 entries", |s| {
        s.entries.push(RawEntry::custom(17, 17, 2, CAPS))
    });
    reject(&sixteen, Error::StateCounts, "count field 0xffff", |s| s.auth_count = Some(0xffff));
}

#[test]
fn authenticator_count_must_match_the_section_content() {
    // Count too small: the declared entries parse but do not fill the section.
    reject(&base(), Error::StateLengths, "count 1, two entries present", |s| {
        s.auth_count = Some(1)
    });
    // Count too large: a third entry is read from an exhausted section.
    reject(&base(), Error::EntryMalformed, "count 3, two entries present", |s| {
        s.auth_count = Some(3)
    });
}

#[test]
fn policy_count_must_be_4_without_recovery_and_7_with() {
    // Recovery disabled: 3, 5 and 7 well-formed policies.
    reject(&base(), Error::StateCounts, "3 policies", |s| {
        s.policies.pop();
    });
    reject(&base(), Error::StateCounts, "5 policies", |s| {
        s.policies.push(RawPolicy::new(8, 2, 2, &[(2, 1), (3, 1)]))
    });
    reject(&base(), Error::StateCounts, "7 policies, recovery flag clear", |s| {
        s.policies = rbase().policies
    });
    reject(&base(), Error::StateCounts, "0 policies", |s| s.policies.clear());
    // Recovery enabled: 4, 6 and 8.
    reject(&rbase(), Error::StateCounts, "4 policies, recovery flag set", |s| {
        s.policies = base().policies
    });
    reject(&rbase(), Error::StateCounts, "6 policies", |s| {
        s.policies.remove(4);
    });
    reject(&rbase(), Error::StateCounts, "8 policies", |s| {
        s.policies.push(RawPolicy::new(8, 2, 2, &[(2, 1), (3, 1)]))
    });
    // Count field alone (content has the right number of policies).
    reject(&base(), Error::StateCounts, "count field 7", |s| s.policy_count = Some(7));
    reject(&rbase(), Error::StateCounts, "count field 4", |s| s.policy_count = Some(4));
}

#[test]
fn header_floor_length_field_must_be_16() {
    for v in [0u16, 15, 17, 32] {
        reject(&base(), Error::StateHeader, &format!("floor len field {v}"), |s| {
            s.floor_len_field = v
        });
    }
}

#[test]
fn header_digest_profile_must_be_1() {
    for v in [0u16, 2, 0x100] {
        reject(&base(), Error::StateHeader, &format!("digest profile {v}"), |s| {
            s.digest_profile = v
        });
    }
}

#[test]
fn header_reserved_must_be_zero() {
    for v in [1u32, 0x100, 0x8000_0000, u32::MAX] {
        reject(&base(), Error::StateReserved, &format!("reserved {v:#x}"), |s| s.reserved = v);
    }
}

#[test]
fn section_lengths_must_sum_to_the_total() {
    for (name, base) in [("active", rbase()), ("pending", pbase())] {
        let auth = base.auth_bytes().len() as u32;
        let pol = base.policy_bytes().len() as u32;
        let pend = base.pending_bytes().len() as u32;
        // One section length off by one, total untouched: the sum no longer matches.
        for d in [1i64, -1] {
            let adj = |v: u32| (v as i64 + d) as u32;
            reject(&base, Error::StateLengths, &format!("{name} auth len {d:+}"), |s| {
                s.auth_len = Some(adj(auth))
            });
            reject(&base, Error::StateLengths, &format!("{name} policy len {d:+}"), |s| {
                s.policy_len = Some(adj(pol))
            });
            if pend as i64 + d >= 0 {
                reject(&base, Error::StateLengths, &format!("{name} pending len {d:+}"), |s| {
                    s.pending_len = Some(adj(pend))
                });
            }
        }
    }
}

/// The boundary between two sections moved by one byte with the sum (and total) kept:
/// the header arithmetic is consistent, so the section walkers must notice.
#[test]
fn section_boundaries_must_be_exact() {
    let b = base();
    let auth = b.auth_bytes().len() as u32;
    let pol = b.policy_bytes().len() as u32;
    // Authenticator section one byte long: both entries parse, one byte is left over.
    reject(&b, Error::StateLengths, "auth +1 / policy -1", |s| {
        s.auth_len = Some(auth + 1);
        s.policy_len = Some(pol - 1);
    });
    // One byte short: the last entry's declared length exceeds what is left.
    reject(&b, Error::EntryMalformed, "auth -1 / policy +1", |s| {
        s.auth_len = Some(auth - 1);
        s.policy_len = Some(pol + 1);
    });

    // Policy section vs pending record on a PENDING state.
    let p = pbase();
    let ppol = p.policy_bytes().len() as u32;
    // The policy section swallows a byte of the record: 7 policies parse, one byte is
    // left over. (The record is also 95 bytes now; the status/pending-length check
    // runs first and gives the same variant.)
    reject(&p, Error::StateLengths, "policy +1 / pending -1", |s| {
        s.policy_len = Some(ppol + 1);
        s.pending_len = Some(95);
    });
    reject(&p, Error::StateLengths, "policy -1 / pending +1", |s| {
        s.policy_len = Some(ppol - 1);
        s.pending_len = Some(97);
    });
}

#[test]
fn policy_section_must_be_exactly_filled() {
    // A whole spare byte after the last policy, with every header length agreeing.
    let s = base();
    assert_state_ok(&s.to_bytes());
    let mut b = s.to_bytes();
    b.push(0);
    put32(&mut b, H_POLICY_LEN, s.policy_bytes().len() as u32 + 1);
    let total = b.len() as u32;
    put32(&mut b, H_TOTAL, total);
    assert_state_err(&b, Error::StateLengths, "spare byte in policy section");

    // Last policy cut by one byte, header lengths agreeing.
    let mut b = s.to_bytes();
    b.pop();
    put32(&mut b, H_POLICY_LEN, s.policy_bytes().len() as u32 - 1);
    let total = b.len() as u32;
    put32(&mut b, H_TOTAL, total);
    assert_state_err(&b, Error::PolicyMalformed, "last policy one byte short");
}

#[test]
fn pending_section_is_absent_when_active_and_96_bytes_when_pending() {
    // ACTIVE carrying a well-formed 96-byte record.
    reject(&rbase().at(6), Error::StateLengths, "active with a pending record", |s| {
        let rec = pbase().pending;
        s.pending = rec;
    });
    // PENDING with no record.
    reject(&pbase(), Error::StateLengths, "pending without a record", |s| s.pending = None);

    // PENDING with a 95- and a 97-byte record, all header lengths consistent.
    let p = pbase();
    assert_state_ok(&p.to_bytes());
    let mut b = p.to_bytes();
    b.pop();
    put32(&mut b, H_PENDING_LEN, 95);
    let total = b.len() as u32;
    put32(&mut b, H_TOTAL, total);
    assert_state_err(&b, Error::StateLengths, "95-byte pending record");
    let mut b = p.to_bytes();
    b.push(0);
    put32(&mut b, H_PENDING_LEN, 97);
    let total = b.len() as u32;
    put32(&mut b, H_TOTAL, total);
    assert_state_err(&b, Error::StateLengths, "97-byte pending record");
}

#[test]
fn total_length_field_must_equal_the_byte_length() {
    let n = base().to_bytes().len() as u32;
    reject(&base(), Error::StateLengths, "total +1", |s| s.total = Some(n + 1));
    reject(&base(), Error::StateTrailing, "total -1", |s| s.total = Some(n - 1));
    reject(&base(), Error::StateLengths, "total max", |s| s.total = Some(u32::MAX));
    reject(&base(), Error::StateTrailing, "total 0", |s| s.total = Some(0));
}

#[test]
fn trailing_bytes_are_rejected() {
    for s in [base(), rbase(), pbase()] {
        let good = s.to_bytes();
        assert_state_ok(&good);
        for extra in [1usize, 2, 96, 120] {
            let b = [good.as_slice(), &vec![0u8; extra]].concat();
            assert_state_err(&b, Error::StateTrailing, &format!("{extra} trailing bytes"));
        }
    }
}

/// Every proper prefix of a valid state is rejected, without panicking, and for the
/// reason the cut implies: shorter than header+floor is StateTruncated, otherwise the
/// total length field exceeds the buffer.
#[test]
fn truncation_at_every_length_is_rejected() {
    for s in [base(), rbase(), pbase()] {
        let good = s.to_bytes();
        assert_state_ok(&good);
        for n in 0..good.len() {
            let want = if n < 72 { Error::StateTruncated } else { Error::StateLengths };
            assert_state_err(&good[..n], want, &format!("prefix of {n} bytes"));
        }
    }
}

/// Same cuts, but with the total field rewritten to the cut length so the first length
/// guard passes. The section lengths then no longer sum to the total.
#[test]
fn truncation_with_a_fixed_up_total_is_rejected_at_every_length() {
    for s in [base(), pbase()] {
        let good = s.to_bytes();
        for n in 72..good.len() {
            let mut b = good[..n].to_vec();
            put32(&mut b, H_TOTAL, n as u32);
            assert_state_err(&b, Error::StateLengths, &format!("fixed-up prefix of {n} bytes"));
        }
    }
}

#[test]
fn total_size_limit_is_65536() {
    // 16 custom entries, 15 of them with the maximum 4096-byte aux, the last one sized
    // so the whole state is exactly 65536 bytes.
    let build = |last_aux: usize| {
        let mut entries = n_entries(16, CAPS);
        for e in entries.iter_mut().take(15) {
            e.aux = vec![0xa5; 4096];
        }
        entries[15].aux = vec![0x5a; last_aux];
        RawState::new(None, 2, entries, 2, 2, &[(2, 1), (3, 1)]).to_bytes()
    };
    let fill = 65536 - build(0).len();
    assert!(fill < 4096);
    let exact = build(fill);
    assert_eq!(exact.len(), 65536);
    assert_state_ok(&exact);
    let over = build(fill + 1);
    assert_eq!(over.len(), 65537);
    assert_state_err(&over, Error::TooLarge, "65537-byte state");
}

#[test]
fn shorter_than_header_plus_floor_is_truncated() {
    assert_state_err(&[], Error::StateTruncated, "empty");
    assert_state_err(b"CKAS", Error::StateTruncated, "magic only");
    assert_state_err(&base().to_bytes()[..71], Error::StateTruncated, "71 bytes");
}

// ---- recovery configuration ---------------------------------------------------------

#[test]
fn recovery_enabled_requires_delay_1_to_2_pow_56_minus_1() {
    const MAX: u64 = (1 << 56) - 1;
    reject(&rbase(), Error::StateRecoveryConfig, "delay 0", |s| s.delay = 0);
    reject(&rbase(), Error::StateRecoveryConfig, "delay 2^56", |s| s.delay = MAX + 1);
    reject(&rbase(), Error::StateRecoveryConfig, "delay 2^63", |s| s.delay = 1 << 63);
    reject(&rbase(), Error::StateRecoveryConfig, "delay u64::MAX", |s| s.delay = u64::MAX);
    accept(&rbase(), "delay 1", |s| s.delay = 1);
    accept(&rbase(), "delay 2^56-1", |s| s.delay = MAX);
    // The same bounds on a PENDING state whose record is consistent with the delay.
    let pending_with = |delay: u64| {
        let mut s = rbase().at(6);
        s.delay = delay;
        s.into_pending(some_commitment())
    };
    assert_state_ok(&pending_with(MAX).to_bytes());
    assert_state_err(&pending_with(MAX + 1).to_bytes(), Error::StateRecoveryConfig, "pending 2^56");
    assert_state_err(&pending_with(0).to_bytes(), Error::StateRecoveryConfig, "pending delay 0");
}

#[test]
fn recovery_disabled_requires_delay_zero() {
    for d in [1u64, 6, (1 << 56) - 1, u64::MAX] {
        reject(&base(), Error::StateRecoveryConfig, &format!("delay {d}"), |s| s.delay = d);
    }
}

#[test]
fn recovery_disabled_must_be_active() {
    // Status PENDING with a canonical 96-byte record, recovery flag clear, 4 policies.
    reject(&base().at(1), Error::StateRecoveryConfig, "pending without recovery", |s| {
        *s = s.clone().into_pending(some_commitment())
    });
}

// =====================================================================================
// Floor (WIRE-FORMATS "Floor — 16 bytes")
// =====================================================================================

#[test]
fn floor_length_version_flags_family_count_and_reserved_are_fixed() {
    let cases: [(&str, fn(&mut RawState)); 12] = [
        ("length 15", |s| s.floor.len = 15),
        ("length 17", |s| s.floor.len = 17),
        ("length 0", |s| s.floor.len = 0),
        ("version 1", |s| s.floor.version = 1),
        ("version 3", |s| s.floor.version = 3),
        ("version 0", |s| s.floor.version = 0),
        ("flags 1", |s| s.floor.flags = 1),
        ("flags 0x80", |s| s.floor.flags = 0x80),
        ("required family count 1", |s| s.floor.family_count = 1),
        ("required family count 0xffff", |s| s.floor.family_count = 0xffff),
        ("reserved 1", |s| s.floor.reserved = 1),
        ("reserved high bit", |s| s.floor.reserved = 0x8000_0000),
    ];
    for (what, f) in cases {
        reject(&base(), Error::FloorMalformed, what, f);
        reject(&pbase(), Error::FloorMalformed, what, f);
    }
}

#[test]
fn floor_min_pq_families_is_0_to_16() {
    // 16 distinct PQ labels are needed to satisfy distinct>=16: families 2..6 and
    // eleven custom labels.
    let fams: Vec<u16> = (2..=6).chain(0x8000..0x800b).collect();
    let entries: Vec<RawEntry> = fams
        .iter()
        .enumerate()
        .map(|(i, &f)| RawEntry::custom(i as u16 + 1, i as u8 + 1, f, CAPS))
        .collect();
    let sixteen = RawState::new(None, 16, entries, 16, 16, &[]);
    assert_state_ok(&sixteen.to_bytes());
    assert_eq!(State::parse(&sixteen.to_bytes()).unwrap().floor_min_pq, 16);

    // 17 is out of range. No policy could reach 17 distinct families with at most 16
    // entries, so PolicyBelowFloor / PolicyUnsatisfiable would follow; FloorMalformed
    // is what the parser reports because the floor is validated first.
    reject(&sixteen, Error::FloorMalformed, "floor 17", |s| s.floor.min_pq = 17);
    reject(&sixteen, Error::FloorMalformed, "floor 17, policies raised to 17", |s| {
        s.floor.min_pq = 17;
        s.policies.iter_mut().for_each(|p| p.min_distinct = 17);
    });
    reject(&base(), Error::FloorMalformed, "floor 0xffff", |s| s.floor.min_pq = 0xffff);
    accept(&base(), "floor 0", |s| s.floor.min_pq = 0);
    accept(&base(), "floor 1", |s| s.floor.min_pq = 1);
}

#[test]
fn floor_mask_is_exactly_the_enabled_operations() {
    for m in [0u32, 0x7f, 0x62, 0x61, 0x43, 0x23, 0xe3, 0x163, 0x8000_0063, u32::MAX] {
        reject(&base(), Error::FloorMask, &format!("disabled, mask {m:#x}"), |s| s.floor.mask = m);
    }
    for m in [0u32, 0x63, 0x7e, 0x3f, 0x7b, 0xff, 0x17f, u32::MAX] {
        reject(&rbase(), Error::FloorMask, &format!("enabled, mask {m:#x}"), |s| s.floor.mask = m);
    }
}

// =====================================================================================
// Authenticator entries (WIRE-FORMATS "AuthenticatorEntryV2")
// =====================================================================================

#[test]
fn entry_slot_must_be_nonzero() {
    // Slot 0 in first position keeps the section sorted (0 < 2), so only the nonzero
    // rule can reject it.
    reject(&base(), Error::EntryMalformed, "slot 0", |s| s.entries[0].slot = 0);
    accept(&base(), "slot 65535", |s| s.entries[1].slot = 65535);
}

#[test]
fn entries_must_be_strictly_ascending_by_slot() {
    reject(&base(), Error::EntryOrder, "slots 2,1", |s| s.entries.swap(0, 1));
    reject(&base(), Error::EntryOrder, "slots 1,1", |s| s.entries[1].slot = 1);
    reject(&base(), Error::EntryOrder, "slots 5,5", |s| {
        s.entries[0].slot = 5;
        s.entries[1].slot = 5;
    });
    let three = RawState::dual_plus(None, RawEntry::custom(3, 3, 2, CAPS));
    reject(&three, Error::EntryOrder, "slots 1,3,2", |s| s.entries.swap(1, 2));
    reject(&three, Error::EntryOrder, "slots 1,2,2", |s| s.entries[2].slot = 2);
    accept(&three, "slots 1,2,9 (gaps allowed)", |s| s.entries[2].slot = 9);
}

#[test]
fn entry_weight_must_be_nonzero() {
    // Slot 3 is surplus to every policy, so its weight is not needed for satisfiability.
    let three = RawState::dual_plus(None, RawEntry::custom(3, 3, 2, CAPS));
    reject(&three, Error::EntryMalformed, "weight 0", |s| s.entries[2].weight = 0);
    accept(&three, "weight 65535", |s| s.entries[2].weight = 65535);
}

#[test]
fn entry_abi_must_be_2() {
    for v in [0u8, 1, 3, 0xff] {
        reject(&base(), Error::EntryMalformed, &format!("abi {v}"), |s| s.entries[0].abi = v);
    }
}

#[test]
fn entry_needs_at_least_one_capability() {
    let three = RawState::dual_plus(None, RawEntry::custom(3, 3, 2, CAPS));
    reject(&three, Error::EntryCapabilities, "caps 0", |s| s.entries[2].caps = 0);
    for bit in [0u16, 1, 5, 6] {
        accept(&three, &format!("single capability bit {bit}"), |s| s.entries[2].caps = 1 << bit);
    }
}

#[test]
fn entry_capabilities_must_be_enabled_operations() {
    let three = RawState::dual_plus(None, RawEntry::custom(3, 3, 2, CAPS));
    // Recovery disabled: bits 2,3,4 (ops 3,4,5) and everything from bit 7 (CREATE) up.
    for bit in (2..=4).chain(7..16) {
        let what = format!("recovery disabled, capability bit {bit}");
        reject(&three, Error::EntryCapabilities, &what, |s| s.entries[2].caps = CAPS | 1 << bit);
        reject(&three, Error::EntryCapabilities, &what, |s| s.entries[2].caps = 1 << bit);
    }
    // Recovery enabled: bits 0..=6 are all usable, bit 7 (CREATE is not a policy) and
    // the undefined high bits are not.
    let rthree = RawState::dual_plus(Some(DELAY), RawEntry::custom(3, 3, 2, RCAPS));
    for bit in 0..7 {
        accept(&rthree, &format!("recovery enabled, bit {bit}"), |s| s.entries[2].caps = 1 << bit);
    }
    for bit in 7..16 {
        let what = format!("recovery enabled, capability bit {bit}");
        reject(&rthree, Error::EntryCapabilities, &what, |s| s.entries[2].caps = RCAPS | 1 << bit);
    }
}

#[test]
fn entry_key_and_aux_size_limits() {
    let three = RawState::dual_plus(None, RawEntry::custom(3, 3, 2, CAPS));
    // Aux: a custom algorithm takes opaque aux of 0..=4096 bytes.
    accept(&three, "aux 4096", |s| s.entries[2].aux = vec![7; 4096]);
    reject(&three, Error::EntryMalformed, "aux 4097", |s| s.entries[2].aux = vec![7; 4097]);
    reject(&three, Error::EntryMalformed, "aux 60000", |s| s.entries[2].aux = vec![7; 60000]);
    // Key: no accepted algorithm has a key longer than 65 bytes, so the 8192 ceiling is
    // redundant with the per-algorithm key length rule (EntryKey). The generic bound is
    // checked first, which is what distinguishes 8192 from 8193 here.
    reject(&three, Error::EntryKey, "key 8192 (within the generic bound)", |s| {
        s.entries[2].key = vec![7; 8192]
    });
    reject(&three, Error::EntryMalformed, "key 8193", |s| s.entries[2].key = vec![7; 8193]);
}

#[test]
fn entry_declared_lengths_must_be_consistent() {
    let s = RawState::dual_plus(None, RawEntry::custom(3, 3, 2, CAPS));
    let good = s.to_bytes();
    assert_state_ok(&good);
    let e = s.entry_offset(2); // last entry, so nothing follows it in the section
    let len = get32(&good, e + E_LEN);
    for (what, off, val) in [
        ("entry length +1", E_LEN, len + 1),
        ("entry length -1", E_LEN, len - 1),
        ("entry length 119", E_LEN, 119),
        ("entry length 0", E_LEN, 0),
        ("entry length 2^31", E_LEN, 1 << 31),
    ] {
        let mut b = good.clone();
        put32(&mut b, e + off, val);
        assert_state_err(&b, Error::EntryMalformed, what);
    }
    for (what, off, val) in [
        ("key length +1", E_KEY_LEN, 65u16),
        ("key length -1", E_KEY_LEN, 63),
        ("aux length +1", E_AUX_LEN, 1),
    ] {
        let mut b = good.clone();
        put16(&mut b, e + off, val);
        assert_state_err(&b, Error::EntryMalformed, what);
    }
    // First entry claiming to extend over the second: consistent with its own key/aux
    // lengths only if those are changed too, so the length equation rejects it.
    let mut b = good.clone();
    let first = get32(&good, 72 + E_LEN);
    put32(&mut b, 72 + E_LEN, first + 184);
    assert_state_err(&b, Error::EntryMalformed, "first entry length covers the second");
}

// ---- known algorithms ---------------------------------------------------------------

fn with_third(e: RawEntry) -> RawState {
    RawState::dual_plus(None, e)
}

#[test]
fn p256_layout() {
    let good = with_third(RawEntry::p256(3, CAPS));
    assert_state_ok(&good.to_bytes());
    {
        let b = good.to_bytes();
        let e = State::parse(&b).unwrap().entry_by_slot(3).unwrap();
        assert_eq!((e.algorithm, e.family, e.key.len(), e.aux.len()), (1, 1, 65, 64));
        assert!(!e.is_pq());
    }
    let cases: [(&str, Error, fn(&mut RawEntry)); 17] = [
        ("family lattice", Error::EntryFamily, |e| e.family = 2),
        ("family 0", Error::EntryFamily, |e| e.family = 0),
        ("family custom", Error::EntryFamily, |e| e.family = 0x8000),
        ("profile 0", Error::EntryAlgorithm, |e| e.profile = 0),
        ("profile 2", Error::EntryAlgorithm, |e| e.profile = 2),
        ("key mode 2", Error::EntryAlgorithm, |e| e.key_mode = 2),
        ("key mode 0", Error::EntryAlgorithm, |e| e.key_mode = 0),
        ("key 64 bytes", Error::EntryKey, |e| {
            e.key.pop();
        }),
        ("key 66 bytes", Error::EntryKey, |e| e.key.push(0)),
        ("compressed key 33 bytes", Error::EntryKey, |e| {
            e.key.truncate(33);
            e.key[0] = 0x02;
        }),
        ("key prefix 02", Error::EntryKey, |e| e.key[0] = 0x02),
        ("key prefix 03", Error::EntryKey, |e| e.key[0] = 0x03),
        ("key prefix 00", Error::EntryKey, |e| e.key[0] = 0x00),
        ("key empty", Error::EntryKey, |e| e.key.clear()),
        ("aux 63 bytes", Error::EntryAux, |e| {
            e.aux.pop();
        }),
        ("aux 65 bytes", Error::EntryAux, |e| e.aux.push(0)),
        ("aux empty", Error::EntryAux, |e| e.aux.clear()),
    ];
    for (what, want, f) in cases {
        reject(&good, want, &format!("P256 {what}"), |s| f(&mut s.entries[2]));
    }
}

#[test]
fn mldsa_layout_for_44_65_87() {
    for (alg, pk_len) in [(0x101u32, 1312usize), (0x102, 1952), (0x103, 2592)] {
        let good = with_third(RawEntry::mldsa(3, alg, CAPS));
        assert_state_ok(&good.to_bytes());
        let check = |what: &str, want: Error, f: &dyn Fn(&mut RawEntry)| {
            reject(&good, want, &format!("ML-DSA {alg:#x} {what}"), |s| f(&mut s.entries[2]));
        };
        check("family classical", Error::EntryFamily, &|e| e.family = 1);
        check("family hash", Error::EntryFamily, &|e| e.family = 3);
        check("family custom", Error::EntryFamily, &|e| e.family = 0x8000);
        check("profile 0", Error::EntryAlgorithm, &|e| e.profile = 0);
        check("profile 2", Error::EntryAlgorithm, &|e| e.profile = 2);
        check("key mode full", Error::EntryAlgorithm, &|e| e.key_mode = 1);
        check("key mode 3", Error::EntryAlgorithm, &|e| e.key_mode = 3);
        check("key 63", Error::EntryKey, &|e| e.key.truncate(63));
        check("key 65", Error::EntryKey, &|e| e.key.push(0));
        check("key empty", Error::EntryKey, &|e| e.key.clear());
        check("full public key instead of commitment", Error::EntryKey, &|e| {
            e.key = vec![9; pk_len]
        });
        check("aux 1 byte", Error::EntryAux, &|e| e.aux = vec![0]);
        check("aux 2 bytes", Error::EntryAux, &|e| e.aux = vec![1, 0]);
    }
}

/// (suite id, public key length) — WIRE-FORMATS "Algorithms and proof layouts".
const SUITES: [(u8, usize); 12] = [
    (0x01, 32),
    (0x02, 32),
    (0x03, 48),
    (0x04, 48),
    (0x05, 64),
    (0x06, 64),
    (0x11, 32),
    (0x12, 32),
    (0x13, 48),
    (0x14, 48),
    (0x15, 64),
    (0x16, 64),
];

#[test]
fn slh_layout_for_all_twelve_suites() {
    for (suite, pk_len) in SUITES {
        let good = with_third(RawEntry::slh(3, suite, pk_len, CAPS));
        assert_state_ok(&good.to_bytes());
        let check = |what: &str, want: Error, f: &dyn Fn(&mut RawEntry)| {
            reject(&good, want, &format!("SLH suite {suite:#04x} {what}"), |s| {
                f(&mut s.entries[2])
            });
        };
        // Key length: every other suite length and the off-by-ones.
        for wrong in [0usize, 16, 31, 32, 33, 47, 48, 49, 63, 64, 65, 96] {
            if wrong != pk_len {
                check(&format!("key {wrong} bytes"), Error::EntryKey, &|e| e.key = vec![3; wrong]);
            }
        }
        check("aux[1] = 1", Error::EntryAux, &|e| e.aux[1] = 1);
        check("aux[1] = 0xff", Error::EntryAux, &|e| e.aux[1] = 0xff);
        check("aux 1 byte", Error::EntryAux, &|e| e.aux.truncate(1));
        check("aux 3 bytes", Error::EntryAux, &|e| e.aux.push(0));
        check("aux empty", Error::EntryAux, &|e| e.aux.clear());
        check("family lattice", Error::EntryFamily, &|e| e.family = 2);
        check("family stateful hash", Error::EntryFamily, &|e| e.family = 4);
        check("profile 0", Error::EntryAlgorithm, &|e| e.profile = 0);
        check("profile 2", Error::EntryAlgorithm, &|e| e.profile = 2);
        check("key mode commitment", Error::EntryAlgorithm, &|e| e.key_mode = 2);
    }
}

#[test]
fn slh_unknown_suite_ids_reject() {
    let known: Vec<u8> = SUITES.iter().map(|s| s.0).collect();
    for pk_len in [32usize, 48, 64] {
        let good = with_third(RawEntry::slh(3, if pk_len == 32 { 1 } else if pk_len == 48 { 3 } else { 5 }, pk_len, CAPS));
        for suite in 0..=255u8 {
            if !known.contains(&suite) {
                reject(&good, Error::EntryAux, &format!("suite {suite:#04x}, key {pk_len}"), |s| {
                    s.entries[2].aux[0] = suite
                });
            }
        }
    }
}

#[test]
fn reserved_and_unknown_algorithm_ids_reject() {
    // Whatever layout the entry otherwise has (custom-like, ML-DSA-like, SLH-like,
    // P256-like), these IDs are not algorithms.
    let layouts: [RawEntry; 4] = [
        RawEntry::custom(3, 3, 2, CAPS),
        RawEntry::mldsa(3, 0x102, CAPS),
        RawEntry::slh(3, 0x03, 48, CAPS),
        RawEntry::p256(3, CAPS),
    ];
    let ids = [
        0u32, 2, 3, 0xff, 0x100, 0x104, 0x1ff, 0x200, 0x202, 0x300, 0x301, 0x302, 0x303,
        0x0001_0000, 0x7fff_ffff,
    ];
    for layout in &layouts {
        let good = with_third(layout.clone());
        assert_state_ok(&good.to_bytes());
        for id in ids {
            if id == layout.algorithm {
                continue;
            }
            reject(&good, Error::EntryAlgorithm, &format!("algorithm {id:#x}"), |s| {
                s.entries[2].algorithm = id
            });
        }
    }
    // Falcon reserved IDs with a custom family label too.
    let good = with_third(RawEntry::custom(3, 3, 0x8000, CAPS));
    for id in [0x301u32, 0x302] {
        reject(&good, Error::EntryAlgorithm, &format!("reserved {id:#x}"), |s| {
            s.entries[2].algorithm = id
        });
    }
}

// ---- custom algorithms --------------------------------------------------------------

#[test]
fn custom_algorithm_id_range() {
    let good = with_third(RawEntry::custom(3, 3, 2, CAPS));
    for id in [0x8000_0000u32, 0x8000_0001, 0xc000_0000, 0xffff_ffff] {
        accept(&good, &format!("custom id {id:#x}"), |s| s.entries[2].algorithm = id);
    }
    reject(&good, Error::EntryAlgorithm, "id 0x7fffffff", |s| {
        s.entries[2].algorithm = 0x7fff_ffff
    });
}

#[test]
fn custom_algorithm_profile_key_mode_and_key_length() {
    let good = with_third(RawEntry::custom(3, 3, 2, CAPS));
    reject(&good, Error::EntryAlgorithm, "profile 0", |s| s.entries[2].profile = 0);
    accept(&good, "profile 2", |s| s.entries[2].profile = 2);
    accept(&good, "profile 0xffff", |s| s.entries[2].profile = 0xffff);
    reject(&good, Error::EntryAlgorithm, "key mode full", |s| s.entries[2].key_mode = 1);
    reject(&good, Error::EntryAlgorithm, "key mode 0", |s| s.entries[2].key_mode = 0);
    reject(&good, Error::EntryAlgorithm, "key mode 3", |s| s.entries[2].key_mode = 3);
    for n in [0usize, 32, 63, 65, 128] {
        reject(&good, Error::EntryKey, &format!("key {n} bytes"), |s| {
            s.entries[2].key = vec![0x11; n]
        });
    }
    for n in [1usize, 2, 64, 4096] {
        accept(&good, &format!("opaque aux {n} bytes"), |s| s.entries[2].aux = vec![1; n]);
    }
}

#[test]
fn custom_algorithm_family_labels() {
    let good = with_third(RawEntry::custom(3, 3, 2, CAPS));
    for f in [0u16, 7, 8, 0xff, 0x7fff, 0xffff] {
        reject(&good, Error::EntryFamily, &format!("family {f:#x}"), |s| s.entries[2].family = f);
    }
    for f in (1..=6).chain([0x8000, 0x8001, 0xabcd, 0xfffd, 0xfffe]) {
        accept(&good, &format!("family {f:#x}"), |s| s.entries[2].family = f);
        let mut s = good.clone();
        s.entries[2].family = f;
        let b = s.to_bytes();
        let e = State::parse(&b).unwrap().entry_by_slot(3).unwrap();
        assert_eq!(e.is_pq(), f != 1, "family {f:#x} PQ classification");
    }
}

// ---- real keys ----------------------------------------------------------------------

/// Entries produced by real ML-DSA keys have the prescribed layout and parse.
#[test]
fn real_mldsa_keys_produce_valid_entries() {
    let code = CodeRef::of(b"mldsa");
    for (alg, pk_len) in [(0x101u32, 1312usize), (0x102, 1952), (0x103, 2592)] {
        let key = Key::mldsa(alg, [alg as u8; 32]).unwrap();
        let pk = key.public_key().unwrap();
        assert_eq!(pk.len(), pk_len);
        let e = RawEntry::from_key(3, 1, CAPS, &key, &code);
        assert_eq!((e.family, e.key_mode, e.profile), (2, 2, 1));
        assert!(e.aux.is_empty());
        let commitment = sha512(&[
            b"CKB_ACCOUNT_PUBLIC_KEY_V2",
            &alg.to_le_bytes(),
            &(pk_len as u32).to_le_bytes(),
            &pk,
        ]);
        assert_eq!(e.key, commitment, "key commitment for {alg:#x}");
        assert_state_ok(&with_third(e).to_bytes());
    }
}

/// Real SLH-DSA keys for the six fast ("f") suites. The "s" suites share the same key
/// and aux layout and are covered structurally by `slh_layout_for_all_twelve_suites`.
#[test]
fn real_slh_keys_produce_valid_entries() {
    let code = CodeRef::of(b"slh");
    for (suite, pk_len) in SUITES.iter().filter(|s| s.0 & 1 == 0) {
        let n = pk_len / 2;
        let key = Key::slh(*suite, &vec![1; n], &vec![2; n], &vec![3; n]).unwrap();
        let e = RawEntry::from_key(3, 1, CAPS, &key, &code);
        assert_eq!((e.algorithm, e.family, e.key_mode, e.profile), (0x201, 3, 1, 1));
        assert_eq!(e.key.len(), *pk_len, "suite {suite:#x}");
        assert_eq!(e.aux, [*suite, 0]);
        assert_state_ok(&with_third(e).to_bytes());
    }
}

// ---- key uniqueness -----------------------------------------------------------------

/// Slots 1,2 are the dual pair; `a` goes to slot 3 and `b` to slot 4.
fn with_pair(a: RawEntry, mut b: RawEntry) -> RawState {
    let mut s = RawState::dual_plus(None, a);
    b.slot = 4;
    s.entries.push(b);
    s
}

#[test]
fn duplicate_algorithm_and_key_rejects_whatever_else_differs() {
    let a = RawEntry::custom(3, 3, 2, CAPS);
    let distinct = RawEntry::custom(4, 4, 2, CAPS);
    let good = with_pair(a.clone(), distinct);
    assert_state_ok(&good.to_bytes());

    let variants: [(&str, fn(&mut RawEntry)); 8] = [
        ("identical", |_| {}),
        ("different verifier data hash", |e| e.data_hash = [0xee; 32]),
        ("different verifier sha512", |e| e.sha512 = [0xdd; 64]),
        ("different aux", |e| e.aux = vec![1, 2, 3]),
        ("different profile", |e| e.profile = 9),
        ("different weight", |e| e.weight = 7),
        ("different capabilities", |e| e.caps = 0x01),
        ("different family", |e| e.family = 0x8000),
    ];
    for (what, f) in variants {
        let mut twin = a.clone();
        f(&mut twin);
        let s = with_pair(a.clone(), twin);
        assert_state_err(&s.to_bytes(), Error::EntryDuplicateKey, what);
    }
    // Everything changed at once except (algorithm, key).
    let mut twin = a.clone();
    twin.data_hash = [1; 32];
    twin.sha512 = [2; 64];
    twin.aux = vec![9; 100];
    twin.profile = 77;
    assert_state_err(&with_pair(a.clone(), twin).to_bytes(), Error::EntryDuplicateKey, "all else");

    // Same key under a different algorithm ID is not a duplicate by this rule.
    let mut other_alg = a.clone();
    other_alg.algorithm ^= 0x4000;
    assert_state_ok(&with_pair(a.clone(), other_alg).to_bytes());
    // Same algorithm, different key.
    let mut other_key = a.clone();
    other_key.key[0] ^= 1;
    assert_state_ok(&with_pair(a, other_key).to_bytes());
}

#[test]
fn duplicate_key_is_found_between_non_adjacent_slots() {
    // Slot 1 (lattice) duplicated into slot 3, with slot 2 in between.
    let s = base();
    let twin = s.entries[0].clone();
    assert_state_err(
        &RawState::dual_plus(None, twin).to_bytes(),
        Error::EntryDuplicateKey,
        "slots 1 and 3",
    );
}

#[test]
fn slh_duplicate_public_key_across_suites_rejects() {
    // Same 32-byte key under SHA2-128s/128f and SHA2/SHAKE; same 48 and 64 likewise.
    for (s1, s2, n) in [(0x01u8, 0x02u8, 32usize), (0x01, 0x11, 32), (0x03, 0x14, 48), (0x05, 0x16, 64)] {
        let a = RawEntry::slh(3, s1, n, CAPS);
        let mut b = RawEntry::slh(4, s2, n, CAPS);
        assert_state_ok(&with_pair(a.clone(), b.clone()).to_bytes());
        b.key = a.key.clone();
        assert_ne!(a.aux, b.aux);
        assert_state_err(
            &with_pair(a, b).to_bytes(),
            Error::EntryDuplicateKey,
            &format!("suites {s1:#x}/{s2:#x}"),
        );
    }
}

#[test]
fn mldsa_duplicate_commitment_rejects_and_differs_per_parameter_set() {
    let a = RawEntry::mldsa(3, 0x102, CAPS);
    let mut twin = RawEntry::mldsa(4, 0x102, CAPS);
    twin.key = a.key.clone();
    twin.data_hash = [5; 32];
    assert_state_err(&with_pair(a.clone(), twin).to_bytes(), Error::EntryDuplicateKey, "ML-DSA-65 x2");
    // The same 64 bytes under ML-DSA-87 is a different (algorithm, key) pair.
    let mut other = RawEntry::mldsa(4, 0x103, CAPS);
    other.key = a.key.clone();
    assert_state_ok(&with_pair(a, other).to_bytes());
}

// =====================================================================================
// Policies (WIRE-FORMATS "OperationPolicyV2")
// =====================================================================================

#[test]
fn policy_set_and_order_without_recovery() {
    let set = |ops: [u8; 4]| {
        move |s: &mut RawState| {
            for (p, op) in s.policies.iter_mut().zip(ops) {
                p.op = op;
            }
        }
    };
    for ops in [
        [2u8, 1, 6, 7], // wrong order
        [1, 2, 7, 6],   // wrong order
        [1, 6, 2, 7],   // wrong order
        [1, 1, 6, 7],   // ROTATE missing, SPEND twice
        [1, 2, 6, 6],   // POLICY_UPGRADE missing
        [1, 2, 2, 7],   // VERIFIER_UPGRADE missing
        [2, 2, 6, 7],   // SPEND missing
        [1, 2, 3, 7],   // recovery op while disabled
        [1, 2, 4, 7],
        [1, 2, 5, 7],
        [1, 2, 6, 8],   // CREATE is not a policy
        [0, 2, 6, 7],   // unknown op
        [1, 2, 6, 9],
    ] {
        reject(&base(), Error::PolicySet, &format!("ops {ops:?}"), set(ops));
    }
}

#[test]
fn policy_set_and_order_with_recovery() {
    for ops in [
        [1u8, 2, 3, 4, 5, 7, 6],
        [2, 1, 3, 4, 5, 6, 7],
        [1, 2, 4, 3, 5, 6, 7],
        [1, 2, 3, 4, 4, 6, 7], // FINALIZE missing
        [1, 2, 3, 3, 5, 6, 7], // CANCEL missing
        [1, 2, 2, 4, 5, 6, 7], // INIT missing
        [1, 2, 3, 4, 5, 6, 8], // CREATE instead of POLICY_UPGRADE
        [1, 2, 3, 4, 5, 6, 6],
    ] {
        reject(&rbase(), Error::PolicySet, &format!("ops {ops:?}"), |s| {
            for (p, op) in s.policies.iter_mut().zip(ops) {
                p.op = op;
            }
        });
    }
}

#[test]
fn policy_flags_and_reserved_are_zero_and_threshold_is_at_least_one() {
    for op in [1u8, 2, 6, 7] {
        reject(&base(), Error::PolicyMalformed, &format!("op {op} flags 1"), |s| {
            s.policy_mut(op).flags = 1
        });
        reject(&base(), Error::PolicyMalformed, &format!("op {op} flags 0x80"), |s| {
            s.policy_mut(op).flags = 0x80
        });
        reject(&base(), Error::PolicyMalformed, &format!("op {op} reserved"), |s| {
            s.policy_mut(op).reserved = 1
        });
        reject(&base(), Error::PolicyMalformed, &format!("op {op} reserved high"), |s| {
            s.policy_mut(op).reserved = 1 << 31
        });
        reject(&base(), Error::PolicyMalformed, &format!("op {op} min total 0"), |s| {
            s.policy_mut(op).min_total = 0
        });
        accept(&base(), &format!("op {op} min total 1"), |s| s.policy_mut(op).min_total = 1);
    }
}

#[test]
fn policy_requirement_count_is_at_most_16() {
    // 16 entries carrying 16 distinct valid families (15 of them PQ), every policy
    // naming all 16: the maximum is accepted.
    let fams = sixteen_families();
    let entries: Vec<RawEntry> = fams
        .iter()
        .enumerate()
        .map(|(i, &f)| RawEntry::custom(i as u16 + 1, i as u8 + 1, f, CAPS))
        .collect();
    let reqs: Vec<(u16, u32)> = fams.iter().map(|&f| (f, 1)).collect();
    let sixteen = RawState::new(None, 2, entries, 16, 15, &reqs);
    assert_state_ok(&sixteen.to_bytes());
    assert_eq!(
        State::parse(&sixteen.to_bytes()).unwrap().policy(1).unwrap().requirements().count(),
        16
    );
    // A 17th sorted, unique, valid requirement with a consistent entry length (152).
    // No 17th family can exist among 16 entries, so the policy would also be
    // unsatisfiable; the count bound is checked first.
    reject(&sixteen, Error::PolicyMalformed, "17 requirements", |s| {
        s.policy_mut(1).reqs.push((0x800a, 0, 1))
    });
}

#[test]
fn policy_declared_length_and_count_must_agree() {
    let cases: [(&str, fn(&mut RawPolicy)); 7] = [
        ("length +8", |p| p.len = Some(40)),
        ("length -8", |p| p.len = Some(24)),
        ("length +1", |p| p.len = Some(33)),
        ("length 0", |p| p.len = Some(0)),
        ("length 15", |p| p.len = Some(15)),
        ("count +1", |p| p.count = Some(3)),
        ("count -1", |p| p.count = Some(1)),
    ];
    for (what, f) in cases {
        for op in [1u8, 7] {
            reject(&base(), Error::PolicyMalformed, &format!("op {op} {what}"), |s| {
                f(s.policy_mut(op))
            });
        }
    }
}

#[test]
fn policy_requirements_are_sorted_unique_valid_families_with_nonzero_weight() {
    let cases: [(&str, fn(&mut RawPolicy)); 11] = [
        ("unsorted 3,2", |p| p.reqs = vec![(3, 0, 1), (2, 0, 1)]),
        ("duplicate 2,2", |p| p.reqs = vec![(2, 0, 1), (2, 0, 1)]),
        ("duplicate 3,3", |p| p.reqs = vec![(3, 0, 1), (3, 0, 1)]),
        ("weight 0 first", |p| p.reqs[0].2 = 0),
        ("weight 0 second", |p| p.reqs[1].2 = 0),
        ("reserved nonzero first", |p| p.reqs[0].1 = 1),
        ("reserved nonzero second", |p| p.reqs[1].1 = 0x8000),
        ("family 0", |p| p.reqs = vec![(0, 0, 1), (2, 0, 1)]),
        ("family 7", |p| p.reqs = vec![(2, 0, 1), (7, 0, 1)]),
        ("family 0x7fff", |p| p.reqs = vec![(2, 0, 1), (0x7fff, 0, 1)]),
        ("family 0xffff", |p| p.reqs = vec![(2, 0, 1), (0xffff, 0, 1)]),
    ];
    for (what, f) in cases {
        for op in [1u8, 2, 6, 7] {
            reject(&base(), Error::PolicyRequirement, &format!("op {op} {what}"), |s| {
                f(s.policy_mut(op))
            });
        }
    }
}

#[test]
fn policy_min_distinct_must_not_be_below_the_floor() {
    // Floor 2; each policy in turn asks for only 1 (still satisfiable, still otherwise
    // well formed). Includes RECOVERY_CANCEL (CONSENSUS §10).
    for op in 1..=7u8 {
        reject(&rbase(), Error::PolicyBelowFloor, &format!("op {op} distinct 1"), |s| {
            s.policy_mut(op).min_distinct = 1
        });
        reject(&rbase(), Error::PolicyBelowFloor, &format!("op {op} distinct 0"), |s| {
            s.policy_mut(op).min_distinct = 0
        });
    }
    for op in [1u8, 2, 6, 7] {
        reject(&base(), Error::PolicyBelowFloor, &format!("op {op} distinct 1"), |s| {
            s.policy_mut(op).min_distinct = 1
        });
    }
    // Raising the floor above unchanged policies is the same violation.
    reject(&base(), Error::PolicyBelowFloor, "floor 3 over distinct-2 policies", |s| {
        s.floor.min_pq = 3
    });
    // Equal is fine; lower floor is fine.
    accept(&base(), "floor 1, policies 2", |s| s.floor.min_pq = 1);
}

#[test]
fn policy_unsatisfiable_by_total_weight() {
    for op in 1..=7u8 {
        reject(&rbase(), Error::PolicyUnsatisfiable, &format!("op {op} total 3 of 2"), |s| {
            s.policy_mut(op).min_total = 3
        });
        reject(&rbase(), Error::PolicyUnsatisfiable, &format!("op {op} total max"), |s| {
            s.policy_mut(op).min_total = u32::MAX
        });
    }
    // Exactly reachable totals are accepted, including the largest possible sum.
    accept(&rbase(), "weights 65535+65535, total 131070", |s| {
        s.entries[0].weight = 65535;
        s.entries[1].weight = 65535;
        s.policies.iter_mut().for_each(|p| p.min_total = 131070);
    });
    reject(&rbase(), Error::PolicyUnsatisfiable, "one more than the sum", |s| {
        s.entries[0].weight = 65535;
        s.entries[1].weight = 65535;
        s.policy_mut(4).min_total = 131071;
    });
}

#[test]
fn policy_unsatisfiable_by_distinct_pq_families() {
    // Two lattice keys, floor 0, no explicit requirements: one distinct PQ family.
    let two_lattice = RawState::new(
        None,
        0,
        vec![RawEntry::custom(1, 1, 2, CAPS), RawEntry::custom(2, 2, 2, CAPS)],
        2,
        1,
        &[],
    );
    assert_state_ok(&two_lattice.to_bytes());
    for op in [1u8, 2, 6, 7] {
        reject(&two_lattice, Error::PolicyUnsatisfiable, &format!("op {op} distinct 2"), |s| {
            s.policy_mut(op).min_distinct = 2
        });
    }
    // Control: with a hash key in slot 2 the same policy is satisfiable.
    accept(&two_lattice, "lattice + hash, distinct 2", |s| {
        s.entries[1].family = 3;
        s.policies.iter_mut().for_each(|p| p.min_distinct = 2);
    });
    reject(&two_lattice, Error::PolicyUnsatisfiable, "distinct 3 of lattice + hash", |s| {
        s.entries[1].family = 3;
        s.policy_mut(1).min_distinct = 3;
    });
}

#[test]
fn classical_family_does_not_count_as_pq() {
    // Classical + lattice. distinct>=1 is satisfiable, distinct>=2 is not.
    let mixed = RawState::new(
        None,
        0,
        vec![RawEntry::custom(1, 1, 1, CAPS), RawEntry::custom(2, 2, 2, CAPS)],
        2,
        1,
        &[(1, 1), (2, 1)],
    );
    assert_state_ok(&mixed.to_bytes());
    reject(&mixed, Error::PolicyUnsatisfiable, "classical+lattice, distinct 2", |s| {
        s.policy_mut(1).min_distinct = 2
    });
    // Classical only: even distinct>=1 is unsatisfiable, distinct 0 is fine.
    let classical = RawState::new(
        None,
        0,
        vec![RawEntry::custom(1, 1, 1, CAPS), RawEntry::p256(2, CAPS)],
        2,
        0,
        &[(1, 2)],
    );
    assert_state_ok(&classical.to_bytes());
    reject(&classical, Error::PolicyUnsatisfiable, "classical only, distinct 1", |s| {
        s.policy_mut(7).min_distinct = 1
    });
    // Every other valid label counts: classical + X satisfies distinct>=1 for X != 1.
    for f in (2..=6).chain([0x8000, 0xfffe]) {
        accept(&classical, &format!("classical + family {f:#x}, distinct 1"), |s| {
            s.entries[1] = RawEntry::custom(2, 2, f, CAPS);
            s.policies.iter_mut().for_each(|p| {
                p.min_distinct = 1;
                p.reqs = vec![];
            });
        });
    }
}

#[test]
fn policy_unsatisfiable_by_explicit_family_requirement() {
    // No stateful-hash (4) key exists.
    for op in [1u8, 2, 6, 7] {
        reject(&base(), Error::PolicyUnsatisfiable, &format!("op {op} needs family 4"), |s| {
            s.policy_mut(op).reqs.push((4, 0, 1))
        });
        reject(&base(), Error::PolicyUnsatisfiable, &format!("op {op} lattice >= 2"), |s| {
            s.policy_mut(op).reqs[0].2 = 2
        });
        reject(&base(), Error::PolicyUnsatisfiable, &format!("op {op} needs classical"), |s| {
            s.policy_mut(op).reqs.insert(0, (1, 0, 1))
        });
    }
    accept(&base(), "lattice >= 2 with a weight-2 lattice key", |s| {
        s.entries[0].weight = 2;
        s.policy_mut(1).reqs[0].2 = 2;
    });
}

/// Satisfiability counts only the slots ELIGIBLE for that operation.
#[test]
fn policy_satisfiability_counts_eligible_slots_only() {
    for op in 1..=7u8 {
        // The only hash key loses its capability for `op`; that op's policy needs hash>=1.
        reject(&rbase(), Error::PolicyUnsatisfiable, &format!("op {op} hash key ineligible"), |s| {
            s.entries[1].caps = RCAPS & !(1 << (op - 1))
        });
        // With a second, eligible hash key the same state is fine.
        accept(&rbase(), &format!("op {op} second hash key"), |s| {
            s.entries[1].caps = RCAPS & !(1 << (op - 1));
            s.entries.push(RawEntry::custom(3, 3, 3, RCAPS));
        });
    }
}

// =====================================================================================
// Pending record (WIRE-FORMATS "Pending recovery — 96 bytes")
// =====================================================================================

fn pend(s: &mut RawState) -> &mut RawPending {
    s.pending.as_mut().unwrap()
}

#[test]
fn pending_nonce_must_equal_the_state_sequence() {
    for n in [0u64, 5, 7, u64::MAX] {
        reject(&pbase(), Error::PendingMalformed, &format!("nonce {n}"), |s| pend(s).nonce = n);
    }
}

#[test]
fn pending_required_since_must_be_relative_blocks_or_delay() {
    for (what, v) in [
        ("delay without the relative flag", DELAY),
        ("delay - 1", 0x8000_0000_0000_0000 | (DELAY - 1)),
        ("delay + 1", 0x8000_0000_0000_0000 | (DELAY + 1)),
        ("zero delay", 0x8000_0000_0000_0000),
        ("epoch flag", 0xa000_0000_0000_0000 | DELAY),
        ("timestamp flag", 0xc000_0000_0000_0000 | DELAY),
        ("extra flag bit", 0x8100_0000_0000_0000 | DELAY),
        ("zero", 0),
    ] {
        reject(&pbase(), Error::PendingMalformed, what, |s| pend(s).required_since = v);
    }
}

#[test]
fn pending_initiating_sequence_must_be_the_predecessor() {
    for v in [0u64, 4, 6, 7, u64::MAX] {
        reject(&pbase(), Error::PendingMalformed, &format!("initiating {v}"), |s| {
            pend(s).initiating = v
        });
    }
}

#[test]
fn pending_commitment_must_be_nonzero() {
    reject(&pbase(), Error::PendingMalformed, "zero commitment", |s| pend(s).commitment = [0; 64]);
    // A single nonzero byte anywhere is enough.
    for i in [0usize, 31, 63] {
        accept(&pbase(), &format!("only byte {i} nonzero"), |s| {
            pend(s).commitment = [0; 64];
            pend(s).commitment[i] = 1;
        });
    }
}

#[test]
fn pending_reserved_must_be_zero() {
    for v in [1u64, 1 << 32, 1 << 63] {
        reject(&pbase(), Error::PendingMalformed, &format!("reserved {v:#x}"), |s| {
            pend(s).reserved = v
        });
    }
}

#[test]
fn pending_state_cannot_have_sequence_zero() {
    // A PENDING state is always the successor of an ACTIVE one, so its sequence is at
    // least 1. At sequence 0 the record's nonce (0) matches; the initiating sequence
    // has no valid value, whatever is written there.
    for initiating in [u64::MAX, 0, 1] {
        reject(&pbase(), Error::PendingMalformed, &format!("seq 0, initiating {initiating}"), |s| {
            s.sequence = 0;
            pend(s).nonce = 0;
            pend(s).initiating = initiating;
        });
    }
    accept(&pbase(), "sequence 1", |s| *s = s.clone().at(1));
    accept(&pbase(), "sequence u64::MAX", |s| *s = s.clone().at(u64::MAX));
}
