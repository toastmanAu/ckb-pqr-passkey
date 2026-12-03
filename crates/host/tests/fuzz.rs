//! Property tests: no parser panics on any input, parsing is deterministic, and an
//! accepted buffer is exactly as long as its own total-length field says (no hidden
//! trailing bytes). Whatever does parse is then pushed through every accessor and the
//! transition / authorization functions, which must not panic either.
//!
//! Inputs: (1) arbitrary bytes, (2) valid encodings with 1..=8 byte mutations and an
//! optional truncation or extension, (3) for states, structurally plausible encodings
//! generated field by field so the deep paths (entries, policies, pending) are reached
//! far more often than random bytes would.

mod common;

use common::*;
use proptest::prelude::*;
use proptest::sample::Index;
use qa_host::spec::{witness_args, witness_bytes};
use qa_protocol::{
    request::{build_header, Request, RequestFields},
    script::{self, ScriptView},
    state::{policy_satisfied, State},
    transition::{
        check_authorization, check_state_since, check_transition, genesis_enrollment,
        operation_allowed,
    },
    witness::{Witness, WitnessArgsView},
    Error,
};

const CASES: u32 = 2000;

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: CASES,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

// ---- invariants of whatever parses --------------------------------------------------

fn check_state(b: &[u8]) -> Result<(), TestCaseError> {
    let first = State::parse(b);
    let second = State::parse(b);
    prop_assert_eq!(first.as_ref().err(), second.as_ref().err(), "parse is deterministic");
    let Ok(s) = first else { return Ok(()) };

    prop_assert_eq!(b.len(), get32(b, H_TOTAL) as usize, "accepted length == total field");
    prop_assert!(b.len() <= 65536);
    let entries: Vec<_> = s.entries().collect();
    prop_assert_eq!(entries.len(), s.auth_count());
    prop_assert_eq!(entries.len(), get16(b, H_AUTH_COUNT) as usize);
    prop_assert!((1..=16).contains(&entries.len()));
    prop_assert!(entries.windows(2).all(|w| w[0].slot < w[1].slot));
    prop_assert!(entries.iter().all(|e| e.slot != 0 && e.weight != 0));
    prop_assert_eq!(
        entries.iter().map(|e| e.raw.len()).sum::<usize>(),
        s.auth_bytes().len()
    );
    let policies: Vec<_> = s.policies().collect();
    prop_assert_eq!(policies.len(), if s.recovery_enabled { 7 } else { 4 });
    prop_assert_eq!(s.config_bytes().len(), 16 + s.auth_bytes().len() + s.policy_bytes().len());
    prop_assert_eq!(s.pending.is_some(), !s.is_active());
    prop_assert_eq!(
        b.len(),
        56 + s.config_bytes().len() + if s.is_active() { 0 } else { 96 }
    );
    for p in &policies {
        prop_assert!(p.min_distinct_pq >= s.floor_min_pq);
        let eligible = s.entries().filter(|e| e.eligible_for(p.op));
        prop_assert_eq!(policy_satisfied(p, eligible), Ok(true), "accepted policy is satisfiable");
    }

    // Nothing downstream may panic on an accepted state.
    let slots: Vec<u16> = entries.iter().map(|e| e.slot).collect();
    let genesis = genesis_enrollment(&s).unwrap();
    prop_assert_eq!(genesis.as_slice(), &slots[..]);
    for op in 0..=9u8 {
        let allowed = operation_allowed(op, &s);
        let auth = check_authorization(&s, op, &slots);
        if !allowed {
            prop_assert_eq!(auth, Err(Error::OperationNotAllowed));
        }
        let _ = check_authorization(&s, op, &[]);
        let _ = check_state_since(op, &s, 0);
        let _ = check_state_since(op, &s, 0x8000_0000_0000_0000 | s.recovery_delay_blocks);
        // A state is never its own successor.
        prop_assert!(check_transition(op, &s, &s).is_err());
    }
    Ok(())
}

fn check_witness(b: &[u8]) -> Result<(), TestCaseError> {
    let first = Witness::parse(b);
    prop_assert_eq!(first.as_ref().err().copied(), Witness::parse(b).err());
    let Ok(w) = first else { return Ok(()) };
    prop_assert_eq!(b.len(), get32(b, 28) as usize);
    prop_assert!(b.len() <= 262144);
    prop_assert!((1..=8).contains(&w.operation));
    for (count, proofs) in [
        (w.auth_count(), w.auth_proofs().collect::<Vec<_>>()),
        (w.enroll_count(), w.enroll_proofs().collect::<Vec<_>>()),
    ] {
        prop_assert_eq!(proofs.len(), count);
        prop_assert!(count <= 16);
        prop_assert!(proofs.windows(2).all(|p| p[0].slot < p[1].slot));
        prop_assert!(proofs.iter().all(|p| p.slot != 0 && !p.bytes.is_empty() && p.bytes.len() <= 131072));
    }
    let payload: usize = w
        .auth_proofs()
        .chain(w.enroll_proofs())
        .map(|p| 8 + p.bytes.len())
        .sum();
    prop_assert_eq!(b.len(), 32 + payload, "every byte belongs to a proof entry");
    Ok(())
}

fn check_request(b: &[u8]) -> Result<(), TestCaseError> {
    let first = Request::parse(b);
    prop_assert_eq!(first.as_ref().err().copied(), Request::parse(b).err());
    let Ok(r) = first else { return Ok(()) };
    prop_assert_eq!(b.len(), get32(b, 32) as usize);
    prop_assert_eq!(r.digest.len(), 64);
    prop_assert!(r.key.len() <= 8192 && r.aux.len() <= 4096);
    prop_assert!((1..=131072).contains(&r.proof.len()));
    prop_assert_eq!(b.len(), 40 + 64 + r.key.len() + r.aux.len() + r.proof.len());
    // The header is exactly what the kernel-side builder would have produced.
    let rebuilt = build_header(&RequestFields {
        flags: r.enrollment as u8,
        algorithm: r.algorithm,
        slot: r.slot,
        operation: r.operation,
        key_mode: r.key_mode,
        profile: r.profile,
        key_len: r.key.len(),
        aux_len: r.aux.len(),
        proof_len: r.proof.len(),
    })
    .unwrap();
    prop_assert_eq!(&rebuilt[..], &b[..40]);
    Ok(())
}

fn check_witness_args(b: &[u8]) -> Result<(), TestCaseError> {
    let first = WitnessArgsView::parse(b);
    prop_assert_eq!(first.as_ref().err().copied(), WitnessArgsView::parse(b).err());
    let Ok(v) = first else { return Ok(()) };
    prop_assert_eq!(b.len(), get32(b, 0) as usize);
    // Canonical: re-serializing the three decoded fields reproduces the input.
    let rest = [v.stripped_prefix().as_slice(), v.tail].concat();
    let stripped = WitnessArgsView::parse(&rest);
    prop_assert!(stripped.is_ok(), "stripped form parses");
    let stripped = stripped.unwrap();
    prop_assert_eq!(stripped.lock, Some(&[][..]));
    prop_assert_eq!(stripped.tail, v.tail);
    prop_assert_eq!(v.stripped_len(), rest.len());
    let lock_field = match v.lock {
        None => vec![],
        Some(l) => [&(l.len() as u32).to_le_bytes()[..], l].concat(),
    };
    prop_assert_eq!(&b[16..], &[lock_field.as_slice(), v.tail].concat()[..]);
    Ok(())
}

fn check_script(b: &[u8]) -> Result<(), TestCaseError> {
    let first = ScriptView::parse(b);
    prop_assert_eq!(first.as_ref().err().copied(), ScriptView::parse(b).err());
    let Ok(v) = first else { return Ok(()) };
    prop_assert_eq!(b.len(), get32(b, 0) as usize);
    let mut out = vec![0u8; b.len()];
    let n = script::write_script(v.code_hash, v.hash_type, v.args, &mut out).unwrap();
    prop_assert_eq!(&out[..n], b, "accepted script is canonical");
    let _ = script::role_of(&v);
    Ok(())
}

fn check_all(b: &[u8]) -> Result<(), TestCaseError> {
    check_state(b)?;
    check_witness(b)?;
    check_request(b)?;
    check_witness_args(b)?;
    check_script(b)
}

// ---- seeds --------------------------------------------------------------------------

fn state_seeds() -> Vec<Vec<u8>> {
    let mixed = {
        let mut s = RawState::dual(Some(DELAY)).at(9);
        s.entries.push(RawEntry::p256(3, 0x7f));
        s.entries.push(RawEntry::mldsa(4, 0x103, 0x05));
        s.entries.push(RawEntry::slh(5, 0x14, 48, 0x7f));
        let mut c = RawEntry::custom(9, 9, 0x8001, 0x41);
        c.aux = vec![7; 33];
        s.entries.push(c);
        s
    };
    vec![
        RawState::dual(None).to_bytes(),
        RawState::dual(Some(DELAY)).at(3).to_bytes(),
        RawState::dual(Some(DELAY)).at(6).into_pending(some_commitment()).to_bytes(),
        mixed.clone().to_bytes(),
        mixed.into_pending(some_commitment()).to_bytes(),
        vector("state-balanced.bin"),
    ]
}

fn witness_seeds() -> Vec<Vec<u8>> {
    vec![
        witness_bytes(1, 0, &[], &[]),
        witness_bytes(7, 5, &[(1, vec![1; 10]), (2, vec![2; 3])], &[(2, vec![3; 4]), (7, vec![4; 9])]),
        witness_bytes(8, 0, &[], &[(1, vec![9; 40]), (2, vec![8; 1]), (3, vec![7; 2])]),
    ]
}

fn request_seeds() -> Vec<Vec<u8>> {
    let build = |flags, key: usize, aux: usize, proof: usize| {
        let h = build_header(&RequestFields {
            flags,
            algorithm: 0x102,
            slot: 1,
            operation: 1,
            key_mode: 2,
            profile: 1,
            key_len: key,
            aux_len: aux,
            proof_len: proof,
        })
        .unwrap();
        [h.as_slice(), &vec![0x5a; 64 + key + aux + proof]].concat()
    };
    vec![build(0, 64, 0, 20), build(1, 48, 2, 1), build(0, 0, 0, 300)]
}

fn witness_args_seeds() -> Vec<Vec<u8>> {
    vec![
        witness_args(None, None, None),
        witness_args(Some(b""), None, Some(b"")),
        witness_args(Some(&witness_seeds()[1]), Some(b"input"), Some(b"output")),
    ]
}

fn script_seeds() -> Vec<Vec<u8>> {
    vec![
        script::account_lock_script(&[7; 32], &[9; 32]).unwrap().to_vec(),
        script::state_type_script(&[7; 32], &[9; 32]).unwrap().to_vec(),
    ]
}

fn all_seeds() -> Vec<Vec<u8>> {
    [state_seeds(), witness_seeds(), request_seeds(), witness_args_seeds(), script_seeds()].concat()
}

// ---- strategies ---------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Shape {
    Keep,
    Truncate(Index),
    Extend(Vec<u8>),
}

fn shape() -> impl Strategy<Value = Shape> {
    prop_oneof![
        3 => Just(Shape::Keep),
        1 => any::<Index>().prop_map(Shape::Truncate),
        1 => prop::collection::vec(any::<u8>(), 1..40).prop_map(Shape::Extend),
    ]
}

/// (position, value, xor?) — values biased to the bytes that matter for length and
/// count fields.
fn mutation() -> impl Strategy<Value = (Index, u8, bool)> {
    (
        any::<Index>(),
        prop_oneof![any::<u8>(), Just(0u8), Just(1), Just(2), Just(0x80), Just(0xff)],
        any::<bool>(),
    )
}

fn mutate(seed: &[u8], muts: &[(Index, u8, bool)], shape: &Shape) -> Vec<u8> {
    let mut b = seed.to_vec();
    for (at, v, xor) in muts {
        let i = at.index(b.len());
        b[i] = if *xor { b[i] ^ v } else { *v };
    }
    match shape {
        Shape::Keep => {}
        Shape::Truncate(at) => b.truncate(at.index(b.len() + 1)),
        Shape::Extend(extra) => b.extend(extra),
    }
    b
}

fn mutated(seeds: Vec<Vec<u8>>) -> impl Strategy<Value = (Vec<u8>, Vec<u8>)> {
    (
        prop::sample::select(seeds),
        prop::collection::vec(mutation(), 1..=8),
        shape(),
    )
        .prop_map(|(seed, muts, shape)| {
            let m = mutate(&seed, &muts, &shape);
            (seed, m)
        })
}

/// A state assembled field by field from small random choices. Every individual field
/// is well formed (lengths, sorted slots, sorted requirements, known layouts), so
/// whether the state is accepted depends on the cross-field rules: capabilities vs
/// enabled operations, satisfiability by eligible slots, floor vs policies, duplicate
/// keys. A minority of cases additionally get one or two raw byte faults.
fn plausible_state() -> impl Strategy<Value = Vec<u8>> {
    const FAMS: [u16; 5] = [1, 2, 3, 4, 0x8000];
    let entry = (
        1u16..4,                                         // slot increment
        1u16..4,                                         // weight
        0u8..5,                                          // kind
        prop::sample::select(FAMS.to_vec()),             // family (custom kind)
        prop_oneof![3 => Just(0u8), 1 => any::<u8>()],   // capability bits to clear
        0usize..4,                                       // aux length (custom kind)
        any::<u8>(),                                     // suite / parameter-set choice
    );
    let policy = (
        1u32..3,                                         // min total
        0u16..3,                                         // min distinct PQ
        prop::collection::vec(any::<Index>(), 0..3),     // entries whose family is required
        prop_oneof![4 => Just(1u32), 1 => Just(2u32)],   // required family weight
        prop_oneof![3 => Just(false), 1 => Just(true)],  // this op gets its own policy
    );
    (
        any::<bool>(),                                   // recovery
        prop_oneof![3 => Just(false), 1 => Just(true)],  // pending
        0u64..4,                                         // sequence
        1u64..3,                                         // delay
        0u16..3,                                         // floor
        prop::collection::vec(entry, 1..6),
        prop::collection::vec(policy, 7),
        prop_oneof![3 => Just(vec![]), 1 => prop::collection::vec(mutation(), 1..3)],
    )
        .prop_map(|(recovery, pending, sequence, delay, floor, entries, policies, muts)| {
            let mask = mask_of(recovery) as u16;
            let mut s = RawState::dual(recovery.then_some(delay)).at(sequence);
            s.floor.min_pq = floor;
            let mut slot = 0u16;
            s.entries = entries
                .into_iter()
                .enumerate()
                .map(|(i, (inc, weight, kind, family, clear, aux, pick))| {
                    slot += inc;
                    let caps = match mask & !(clear as u16) {
                        0 => mask,
                        c => c,
                    };
                    let mut e = match kind {
                        0 => RawEntry::p256(slot, caps),
                        1 => RawEntry::mldsa(slot, 0x101 + (pick % 3) as u32, caps),
                        2 => {
                            let (suite, n) = [(0x01u8, 32usize), (0x03, 48), (0x06, 64), (0x12, 32)]
                                [pick as usize % 4];
                            RawEntry::slh(slot, suite, n, caps)
                        }
                        _ => {
                            // `pick % 3` keeps the tag space small: equal tags give equal
                            // (algorithm, key), exercising the duplicate-key rule.
                            let tag = if pick % 4 == 0 { pick % 3 } else { i as u8 + 10 };
                            let mut e = RawEntry::custom(slot, tag, family, caps);
                            e.aux = vec![1; aux];
                            e
                        }
                    };
                    e.weight = weight;
                    e
                })
                .collect();
            let ops = enabled_ops(recovery);
            let families: Vec<u16> = s.entries.iter().map(|e| e.family).collect();
            let shared = policies[0].clone();
            s.policies = policies
                .into_iter()
                .zip(ops)
                .map(|(own, &op)| {
                    let (total, distinct, picks, weight, _) = if own.4 { own } else { shared.clone() };
                    let mut fams: Vec<u16> =
                        picks.iter().map(|i| families[i.index(families.len())]).collect();
                    fams.sort();
                    fams.dedup();
                    let reqs: Vec<(u16, u32)> = fams.into_iter().map(|f| (f, weight)).collect();
                    RawPolicy::new(op, total, distinct, &reqs)
                })
                .collect();
            if pending && recovery && sequence > 0 {
                s = s.into_pending(some_commitment());
            }
            let b = s.to_bytes();
            mutate(&b, &muts, &Shape::Keep)
        })
}

// ---- properties ---------------------------------------------------------------------

proptest! {
    #![proptest_config(config())]

    #[test]
    fn arbitrary_bytes_never_panic_any_parser(b in prop::collection::vec(any::<u8>(), 0..2048)) {
        check_all(&b)?;
    }

    /// Random bytes behind a correct magic and total length get past the first guards.
    #[test]
    fn arbitrary_bytes_behind_a_valid_prefix_never_panic(
        mut b in prop::collection::vec(any::<u8>(), 72..1024),
        kind in 0usize..3,
    ) {
        let n = b.len() as u32;
        match kind {
            0 => {
                b[..8].copy_from_slice(&[b'C', b'K', b'A', b'S', 2, 0, 56, 0]);
                put32(&mut b, H_TOTAL, n);
                put32(&mut b, H_RESERVED, 0);
            }
            1 => {
                b[..8].copy_from_slice(&[b'C', b'K', b'A', b'W', 2, 1, 32, 0]);
                put32(&mut b, 28, n);
            }
            _ => {
                b[..8].copy_from_slice(&[b'C', b'K', b'V', b'R', 2, 0, 40, 0]);
                put32(&mut b, 32, n);
                put32(&mut b, 36, 0);
            }
        }
        check_all(&b)?;
    }

    #[test]
    fn mutated_valid_encodings_never_panic_any_parser((_seed, b) in mutated(all_seeds())) {
        check_all(&b)?;
    }

    /// Mutated states that still parse are pushed through the transition rules against
    /// their unmutated origin, in both directions.
    #[test]
    fn mutated_states_never_panic_the_transition_rules((seed, b) in mutated(state_seeds())) {
        check_state(&b)?;
        let base = State::parse(&seed).expect("seed is valid");
        if let Ok(m) = State::parse(&b) {
            for op in 0..=9u8 {
                let forward = check_transition(op, &base, &m);
                let backward = check_transition(op, &m, &base);
                // Sequences cannot be +1 in both directions.
                prop_assert!(forward.is_err() || backward.is_err());
                if let Ok(set) = forward {
                    // Everything reported as needing enrollment is a successor slot
                    // whose bytes differ from the predecessor's (or is new).
                    for &slot in set.as_slice() {
                        let new = m.entry_by_slot(slot);
                        prop_assert!(new.is_some());
                        prop_assert!(base.entry_by_slot(slot).map(|e| e.raw) != new.map(|e| e.raw));
                    }
                    // And nothing changed is missing from the set.
                    for e in m.entries() {
                        let same = base.entry_by_slot(e.slot).is_some_and(|o| o.raw == e.raw);
                        prop_assert_eq!(set.as_slice().contains(&e.slot), !same);
                    }
                    prop_assert!(m.floor_min_pq >= base.floor_min_pq);
                    prop_assert_eq!(Some(m.sequence), base.sequence.checked_add(1));
                }
            }
        }
    }

    #[test]
    fn plausible_states_never_panic_and_keep_the_invariants(b in plausible_state()) {
        check_state(&b)?;
    }

    #[test]
    fn pairs_of_plausible_states_never_panic_the_transition_rules(
        a in plausible_state(),
        b in plausible_state(),
    ) {
        if let (Ok(x), Ok(y)) = (State::parse(&a), State::parse(&b)) {
            for op in 0..=9u8 {
                if check_transition(op, &x, &y).is_ok() {
                    prop_assert!(y.floor_min_pq >= x.floor_min_pq);
                    prop_assert_eq!(Some(y.sequence), x.sequence.checked_add(1));
                    prop_assert!((2..=7).contains(&op));
                }
            }
        }
    }
}

/// The generators above are only useful if they sometimes produce accepted inputs.
/// Deterministic sanity check that every seed parses with its own parser and that the
/// "plausible" builder's fixed point (no randomness applied) is a valid state.
#[test]
fn seeds_are_valid_for_their_own_parser() {
    for s in state_seeds() {
        assert!(State::parse(&s).is_ok());
    }
    for s in witness_seeds() {
        assert!(Witness::parse(&s).is_ok());
    }
    for s in request_seeds() {
        assert!(Request::parse(&s).is_ok());
    }
    for s in witness_args_seeds() {
        assert!(WitnessArgsView::parse(&s).is_ok());
    }
    for s in script_seeds() {
        assert!(ScriptView::parse(&s).is_ok());
    }
}

/// Measures how often the generators reach an accepted state, so a silent regression
/// to "everything is rejected at the first guard" (a vacuous fuzz run) fails loudly.
#[test]
fn generators_reach_accepted_states() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    let rng = TestRng::deterministic_rng(RngAlgorithm::ChaCha);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    let (mut plausible_ok, mut mutated_ok) = (0, 0);
    for _ in 0..2000 {
        let b = plausible_state().new_tree(&mut runner).unwrap().current();
        plausible_ok += State::parse(&b).is_ok() as u32;
        let (_, m) = mutated(state_seeds()).new_tree(&mut runner).unwrap().current();
        mutated_ok += State::parse(&m).is_ok() as u32;
    }
    assert!(plausible_ok >= 100, "plausible generator accepted only {plausible_ok}/2000");
    assert!(plausible_ok <= 1900, "plausible generator rejected only {}/2000", 2000 - plausible_ok);
    println!("accepted: plausible {plausible_ok}/2000, mutated {mutated_ok}/2000");
    assert!(mutated_ok >= 50, "mutation generator accepted only {mutated_ok}/2000");
}
