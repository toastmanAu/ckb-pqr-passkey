//! Operation restrictions (CONSENSUS §5), authorization (§4) and the state-input
//! `since` rule (§5, §10): `check_transition`, `check_authorization`,
//! `check_state_since`, `operation_allowed`, `genesis_enrollment`.
//!
//! Every state handed to the functions under test is first parsed with `State::parse`
//! (the helper panics if a fixture is not a valid state), so a rejection always comes
//! from a transition rule and never from a malformed fixture.

mod common;

use common::*;
use qa_protocol::{
    consts::*,
    state::State,
    transition::{
        check_authorization, check_state_since, check_transition, genesis_enrollment,
        operation_allowed,
    },
    Error,
};

const RCAPS: u16 = 0x7f;
const MUT: Result<&[u16], Error> = Err(Error::TransitionMutation);

/// ACTIVE, recovery enabled (delay 6), sequence 5, floor 2.
/// slot 1 lattice, slot 2 hash, slot 3 lattice (spare, 3-byte aux); all capabilities.
/// Slots 1 and 2 alone satisfy every policy, so slot 3 can change freely.
fn old() -> RawState {
    let mut spare = RawEntry::custom(3, 3, 2, RCAPS);
    spare.aux = vec![1, 2, 3];
    RawState::dual_plus(Some(DELAY), spare).at(5)
}

fn next(s: &RawState) -> RawState {
    s.clone().at(s.sequence + 1)
}

/// Same configuration with recovery switched off (4 policies, mask 0x63, caps 0x63).
fn without_recovery(mut s: RawState) -> RawState {
    s.flags = 0;
    s.delay = 0;
    s.floor.mask = 0x63;
    s.policies.retain(|p| [1, 2, 6, 7].contains(&p.op));
    s.entries.iter_mut().for_each(|e| e.caps &= 0x63);
    s
}

/// Parse both states (panicking on an invalid fixture) and run the transition check.
#[track_caller]
fn tr(op: u8, old: &RawState, new: &RawState) -> Result<Vec<u16>, Error> {
    let (ob, nb) = (old.to_bytes(), new.to_bytes());
    let o = State::parse(&ob).unwrap_or_else(|e| panic!("old fixture invalid: {e:?}"));
    let n = State::parse(&nb).unwrap_or_else(|e| panic!("new fixture invalid: {e:?}"));
    check_transition(op, &o, &n).map(|s| s.as_slice().to_vec())
}

#[track_caller]
fn expect(op: u8, old: &RawState, new: &RawState, want: Result<&[u16], Error>, what: &str) {
    assert_eq!(tr(op, old, new), want.map(|s| s.to_vec()), "op {op}: {what}");
}

/// A PENDING version of `s` whose record commits to `final_state`.
fn pending_committing_to(s: &RawState, final_state: &RawState) -> RawState {
    s.clone().into_pending(proposal_commitment(&final_state.to_bytes()))
}

// =====================================================================================
// The mutation matrix
// =====================================================================================

struct Case {
    name: &'static str,
    apply: fn(&mut RawState),
    /// Expected result when the mutated state is the ROTATE successor.
    rotate: Result<&'static [u16], Error>,
    /// ... the VERIFIER_UPGRADE successor.
    verifier: Result<&'static [u16], Error>,
    /// Slots that are new or whose entry bytes changed (POLICY_UPGRADE / FINALIZE).
    changed: &'static [u16],
    /// The mutation leaves the configuration untouched.
    noop: bool,
}

fn rekey(s: &mut RawState, slot: u16) {
    let e = s.entry_mut(slot);
    e.key = sha512(&[b"rotated", &e.key]).to_vec();
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            name: "nothing changes",
            apply: |_| {},
            rotate: Ok(&[]),
            verifier: Ok(&[]),
            changed: &[],
            noop: true,
        },
        Case {
            name: "key of slot 1",
            apply: |s| rekey(s, 1),
            rotate: Ok(&[1]),
            verifier: MUT,
            changed: &[1],
            noop: false,
        },
        Case {
            name: "keys of slots 1 and 2",
            apply: |s| {
                rekey(s, 1);
                rekey(s, 2);
            },
            rotate: Ok(&[1, 2]),
            verifier: MUT,
            changed: &[1, 2],
            noop: false,
        },
        Case {
            name: "keys of all slots",
            apply: |s| (1..=3).for_each(|i| rekey(s, i)),
            rotate: Ok(&[1, 2, 3]),
            verifier: MUT,
            changed: &[1, 2, 3],
            noop: false,
        },
        Case {
            name: "one key bit of slot 3",
            apply: |s| s.entry_mut(3).key[63] ^= 0x80,
            rotate: Ok(&[3]),
            verifier: MUT,
            changed: &[3],
            noop: false,
        },
        Case {
            name: "weight of slot 3",
            apply: |s| s.entry_mut(3).weight = 2,
            rotate: MUT,
            verifier: MUT,
            changed: &[3],
            noop: false,
        },
        Case {
            name: "capabilities of slot 3",
            apply: |s| s.entry_mut(3).caps = 0x01,
            rotate: MUT,
            verifier: MUT,
            changed: &[3],
            noop: false,
        },
        Case {
            name: "family of slot 3",
            apply: |s| s.entry_mut(3).family = 4,
            rotate: MUT,
            verifier: MUT,
            changed: &[3],
            noop: false,
        },
        Case {
            name: "algorithm of slot 3",
            apply: |s| s.entry_mut(3).algorithm ^= 0x100,
            rotate: MUT,
            verifier: MUT,
            changed: &[3],
            noop: false,
        },
        Case {
            name: "verifier data hash of slot 1",
            apply: |s| s.entry_mut(1).data_hash[0] ^= 1,
            rotate: MUT,
            verifier: Ok(&[1]),
            changed: &[1],
            noop: false,
        },
        Case {
            name: "verifier SHA-512 of slot 2",
            apply: |s| s.entry_mut(2).sha512[63] ^= 1,
            rotate: MUT,
            verifier: Ok(&[2]),
            changed: &[2],
            noop: false,
        },
        Case {
            name: "both verifier hashes of slots 1 and 3",
            apply: |s| {
                for slot in [1, 3] {
                    s.entry_mut(slot).data_hash = [0x77; 32];
                    s.entry_mut(slot).sha512 = [0x88; 64];
                }
            },
            rotate: MUT,
            verifier: Ok(&[1, 3]),
            changed: &[1, 3],
            noop: false,
        },
        Case {
            name: "profile of custom slot 3",
            apply: |s| s.entry_mut(3).profile = 2,
            rotate: MUT,
            verifier: Ok(&[3]),
            changed: &[3],
            noop: false,
        },
        Case {
            name: "aux content of custom slot 3",
            apply: |s| s.entry_mut(3).aux[0] ^= 1,
            rotate: MUT,
            verifier: Ok(&[3]),
            changed: &[3],
            noop: false,
        },
        Case {
            name: "aux length of custom slot 3",
            apply: |s| s.entry_mut(3).aux.push(9),
            rotate: MUT,
            verifier: Ok(&[3]),
            changed: &[3],
            noop: false,
        },
        Case {
            name: "key and verifier of slot 1",
            apply: |s| {
                rekey(s, 1);
                s.entry_mut(1).data_hash[5] ^= 1;
            },
            rotate: MUT,
            verifier: MUT,
            changed: &[1],
            noop: false,
        },
        Case {
            name: "slot 4 added",
            apply: |s| s.entries.push(RawEntry::custom(4, 4, 3, RCAPS)),
            rotate: MUT,
            verifier: MUT,
            changed: &[4],
            noop: false,
        },
        Case {
            name: "slot 3 removed",
            apply: |s| {
                s.entries.pop();
            },
            rotate: MUT,
            verifier: MUT,
            changed: &[],
            noop: false,
        },
        Case {
            name: "slot 3 renumbered to 4",
            apply: |s| s.entry_mut(3).slot = 4,
            rotate: MUT,
            verifier: MUT,
            changed: &[4],
            noop: false,
        },
        Case {
            name: "slot 3 replaced by a different key in slot 9",
            apply: |s| {
                s.entries.pop();
                s.entries.push(RawEntry::custom(9, 9, 5, RCAPS));
            },
            rotate: MUT,
            verifier: MUT,
            changed: &[9],
            noop: false,
        },
        Case {
            name: "slot 3 removed, slot 1 rekeyed, slot 4 added",
            apply: |s| {
                s.entries.pop();
                rekey(s, 1);
                s.entries.push(RawEntry::custom(4, 4, 3, RCAPS));
            },
            rotate: MUT,
            verifier: MUT,
            changed: &[1, 4],
            noop: false,
        },
        Case {
            name: "SPEND threshold lowered",
            apply: |s| s.policy_mut(1).min_total = 1,
            rotate: MUT,
            verifier: MUT,
            changed: &[],
            noop: false,
        },
        Case {
            name: "ROTATE family requirement dropped",
            apply: |s| {
                s.policy_mut(2).reqs.pop();
            },
            rotate: MUT,
            verifier: MUT,
            changed: &[],
            noop: false,
        },
        Case {
            name: "POLICY_UPGRADE threshold raised",
            apply: |s| s.policy_mut(7).min_total = 3,
            rotate: MUT,
            verifier: MUT,
            changed: &[],
            noop: false,
        },
        Case {
            name: "recovery delay changed",
            apply: |s| {
                s.delay = 7;
                if let Some(p) = &mut s.pending {
                    p.required_since = 0x8000_0000_0000_0007;
                }
            },
            rotate: MUT,
            verifier: MUT,
            changed: &[],
            noop: false,
        },
    ]
}

#[test]
fn baseline_fixtures_are_valid() {
    assert_state_ok(&old().to_bytes());
    assert_state_ok(&without_recovery(old()).to_bytes());
    assert_state_ok(&old().into_pending(some_commitment()).to_bytes());
    for c in cases() {
        let mut n = next(&old());
        (c.apply)(&mut n);
        assert_state_ok(&n.to_bytes());
        assert_eq!(n == next(&old()), c.noop, "{}: noop flag", c.name);
    }
}

/// ROTATE may change only key material of existing slots.
#[test]
fn rotate_changes_key_material_only() {
    for c in cases() {
        let mut n = next(&old());
        (c.apply)(&mut n);
        expect(OP_ROTATE, &old(), &n, c.rotate, c.name);
    }
}

/// VERIFIER_UPGRADE may change only the verifier commitments, plus profile and aux of
/// custom algorithms.
#[test]
fn verifier_upgrade_changes_verifier_commitments_only() {
    for c in cases() {
        let mut n = next(&old());
        (c.apply)(&mut n);
        expect(OP_VERIFIER_UPGRADE, &old(), &n, c.verifier, c.name);
    }
}

/// POLICY_UPGRADE may change anything valid; every new or changed entry enrolls,
/// removed slots do not.
#[test]
fn policy_upgrade_allows_any_valid_successor_and_enrolls_changed_entries() {
    for c in cases() {
        let mut n = next(&old());
        (c.apply)(&mut n);
        expect(OP_POLICY_UPGRADE, &old(), &n, Ok(c.changed), c.name);
    }
}

/// RECOVERY_INIT: the successor is the predecessor plus the pending record, nothing else.
#[test]
fn recovery_init_preserves_the_whole_configuration() {
    for c in cases() {
        let mut n = next(&old()).into_pending(some_commitment());
        (c.apply)(&mut n);
        let want = if c.noop { Ok(&[][..]) } else { MUT };
        expect(OP_RECOVERY_INIT, &old(), &n, want, c.name);
    }
}

/// RECOVERY_CANCEL restores exactly the configuration that was pending.
#[test]
fn recovery_cancel_restores_the_exact_configuration() {
    let pending = old().into_pending(some_commitment());
    for c in cases() {
        let mut n = next(&old());
        (c.apply)(&mut n);
        let want = if c.noop { Ok(&[][..]) } else { MUT };
        expect(OP_RECOVERY_CANCEL, &pending, &n, want, c.name);
    }
}

/// RECOVERY_FINALIZE installs exactly the committed state and enrolls its new or
/// changed entries (relative to the pending configuration).
#[test]
fn recovery_finalize_installs_the_committed_state_and_enrolls_changed_entries() {
    for c in cases() {
        let mut n = next(&old());
        (c.apply)(&mut n);
        let pending = pending_committing_to(&old(), &n);
        expect(OP_RECOVERY_FINALIZE, &pending, &n, Ok(c.changed), c.name);
    }
}

/// The successor presented at FINALIZE must be byte-identical to the committed one.
#[test]
fn recovery_finalize_rejects_any_state_other_than_the_committed_one() {
    let committed = next(&old());
    let pending = pending_committing_to(&old(), &committed);
    expect(OP_RECOVERY_FINALIZE, &pending, &committed, Ok(&[]), "control");
    for c in cases().iter().filter(|c| !c.noop) {
        let mut n = committed.clone();
        (c.apply)(&mut n);
        expect(OP_RECOVERY_FINALIZE, &pending, &n, Err(Error::RecoveryCommitment), c.name);
    }
}

// =====================================================================================
// More single-rule cases
// =====================================================================================

#[test]
fn recovery_configuration_changes_only_under_policy_upgrade() {
    let off = without_recovery(next(&old()));
    assert_state_ok(&off.to_bytes());
    // Disabling recovery rewrites flags, delay, mask, the policy set and every entry's
    // capabilities, so all three entries are "changed".
    expect(OP_ROTATE, &old(), &off, MUT, "recovery disabled");
    expect(OP_VERIFIER_UPGRADE, &old(), &off, MUT, "recovery disabled");
    expect(OP_POLICY_UPGRADE, &old(), &off, Ok(&[1, 2, 3]), "recovery disabled");
    expect(OP_RECOVERY_CANCEL, &old().into_pending(some_commitment()), &off, MUT, "cancel");
    // Enabling it from a recovery-less account.
    let o = without_recovery(old());
    let on = next(&old());
    expect(OP_ROTATE, &o, &on, MUT, "recovery enabled");
    expect(OP_VERIFIER_UPGRADE, &o, &on, MUT, "recovery enabled");
    expect(OP_POLICY_UPGRADE, &o, &on, Ok(&[1, 2, 3]), "recovery enabled");
}

#[test]
fn rotate_may_swap_keys_between_slots() {
    let mut n = next(&old());
    let (k1, k3) = (n.entry_mut(1).key.clone(), n.entry_mut(3).key.clone());
    n.entry_mut(1).key = k3;
    n.entry_mut(3).key = k1;
    expect(OP_ROTATE, &old(), &n, Ok(&[1, 3]), "swap keys of slots 1 and 3");
}

/// Known algorithms have one fixed profile and their aux selects semantics (SLH suite,
/// WebAuthn RP/origin): VERIFIER_UPGRADE may move the code hashes but not the aux.
#[test]
fn verifier_upgrade_on_known_algorithms_freezes_aux() {
    // SLH: suite 0x01 -> 0x02 keeps the 32-byte key, so the successor is a valid state.
    let o = RawState::dual_plus(Some(DELAY), RawEntry::slh(3, 0x01, 32, RCAPS)).at(5);
    let mut code_only = next(&o);
    code_only.entry_mut(3).data_hash = [9; 32];
    code_only.entry_mut(3).sha512 = [8; 64];
    expect(OP_VERIFIER_UPGRADE, &o, &code_only, Ok(&[3]), "SLH code hashes");
    for suite in [0x02u8, 0x11, 0x12] {
        let mut n = next(&o);
        n.entry_mut(3).aux[0] = suite;
        expect(OP_VERIFIER_UPGRADE, &o, &n, MUT, "SLH suite change");
        let mut n2 = code_only.clone();
        n2.entry_mut(3).aux[0] = suite;
        expect(OP_VERIFIER_UPGRADE, &o, &n2, MUT, "SLH suite change with new code");
        expect(OP_ROTATE, &o, &n, MUT, "SLH suite change under ROTATE");
        expect(OP_POLICY_UPGRADE, &o, &n, Ok(&[3]), "SLH suite change under POLICY_UPGRADE");
    }
    // SLH key rotation under ROTATE (same suite, same length).
    let mut n = next(&o);
    n.entry_mut(3).key[0] ^= 1;
    expect(OP_ROTATE, &o, &n, Ok(&[3]), "SLH rekey");
    expect(OP_VERIFIER_UPGRADE, &o, &n, MUT, "SLH rekey under VERIFIER_UPGRADE");

    // P-256: aux = SHA256(RP ID) || SHA256(origin).
    let o = RawState::dual_plus(Some(DELAY), RawEntry::p256(3, RCAPS)).at(5);
    let mut n = next(&o);
    n.entry_mut(3).aux[10] ^= 1;
    expect(OP_VERIFIER_UPGRADE, &o, &n, MUT, "P256 aux change");
    let mut n = next(&o);
    n.entry_mut(3).sha512[0] ^= 1;
    expect(OP_VERIFIER_UPGRADE, &o, &n, Ok(&[3]), "P256 code hash");

    // ML-DSA: nothing but the code hashes can differ at all.
    let o = RawState::dual_plus(Some(DELAY), RawEntry::mldsa(3, 0x102, RCAPS)).at(5);
    let mut n = next(&o);
    n.entry_mut(3).data_hash[31] ^= 1;
    expect(OP_VERIFIER_UPGRADE, &o, &n, Ok(&[3]), "ML-DSA code hash");
    let mut n = next(&o);
    n.entry_mut(3).algorithm = 0x103;
    expect(OP_VERIFIER_UPGRADE, &o, &n, MUT, "ML-DSA-65 -> 87");
    expect(OP_ROTATE, &o, &n, MUT, "ML-DSA-65 -> 87 under ROTATE");
}

// ---- floor --------------------------------------------------------------------------

/// One valid (old, new) pair per transition operation, with nothing wrong.
fn valid_pair(op: u8) -> (RawState, RawState) {
    let o = old();
    let mut n = next(&o);
    match op {
        OP_ROTATE => {
            rekey(&mut n, 1);
            (o, n)
        }
        OP_VERIFIER_UPGRADE => {
            n.entry_mut(1).data_hash[0] ^= 1;
            (o, n)
        }
        OP_POLICY_UPGRADE => {
            n.entry_mut(3).weight = 2;
            (o, n)
        }
        OP_RECOVERY_INIT => (o, n.into_pending(some_commitment())),
        OP_RECOVERY_CANCEL => (o.into_pending(some_commitment()), n),
        OP_RECOVERY_FINALIZE => {
            rekey(&mut n, 2);
            (pending_committing_to(&o, &n), n)
        }
        _ => unreachable!(),
    }
}

const TRANSITION_OPS: [u8; 6] = [2, 3, 4, 5, 6, 7];

#[test]
fn valid_pairs_are_accepted() {
    let want: [(u8, &[u16]); 6] = [(2, &[1]), (3, &[]), (4, &[]), (5, &[2]), (6, &[1]), (7, &[3])];
    for (op, enroll) in want {
        let (o, n) = valid_pair(op);
        expect(op, &o, &n, Ok(enroll), "valid pair");
    }
}

/// The floor cannot decrease over ANY transition, RECOVERY_FINALIZE included. Lowering
/// only the floor field leaves a valid state (policies still ask for 2 >= floor).
///
/// For POLICY_UPGRADE and RECOVERY_FINALIZE the floor rule is the only rule that can
/// reject. For ROTATE, VERIFIER_UPGRADE, INIT and CANCEL a changed floor would also be
/// a forbidden mutation; the floor check runs first, so FloorDecreased is reported.
#[test]
fn floor_cannot_decrease_for_any_operation() {
    for op in TRANSITION_OPS {
        for lower in [1u16, 0] {
            let (mut o, mut n) = valid_pair(op);
            n.floor.min_pq = lower;
            if op == OP_RECOVERY_FINALIZE {
                // The pending record commits to exactly the lowered-floor proposal.
                o = pending_committing_to(&old(), &n);
            }
            expect(op, &o, &n, Err(Error::FloorDecreased), &format!("floor 2 -> {lower}"));
        }
    }
}

#[test]
fn floor_may_rise_only_where_the_operation_may_change_the_floor() {
    // Old floor 1 under distinct-2 policies; the successor raises it to 2.
    let mut o = old();
    o.floor.min_pq = 1;
    let n = next(&old());
    assert_eq!(n.floor.min_pq, 2);
    expect(OP_POLICY_UPGRADE, &o, &n, Ok(&[]), "raise");
    expect(OP_RECOVERY_FINALIZE, &pending_committing_to(&o, &n), &n, Ok(&[]), "raise");
    expect(OP_ROTATE, &o, &n, MUT, "raise");
    expect(OP_VERIFIER_UPGRADE, &o, &n, MUT, "raise");
    expect(OP_RECOVERY_INIT, &o, &n.clone().into_pending(some_commitment()), MUT, "raise");
    expect(OP_RECOVERY_CANCEL, &o.into_pending(some_commitment()), &n, MUT, "raise");
}

// ---- sequence -----------------------------------------------------------------------

/// Rebuild the pair with the successor at `seq`, keeping everything else valid
/// (pending record of the successor and FINALIZE commitment follow the new bytes).
fn pair_with_successor_sequence(op: u8, seq: u64) -> (RawState, RawState) {
    let (o, n) = valid_pair(op);
    let n = n.at(seq);
    if op == OP_RECOVERY_FINALIZE {
        (pending_committing_to(&old(), &n), n)
    } else {
        (o, n)
    }
}

#[test]
fn sequence_must_increase_by_exactly_one() {
    for op in TRANSITION_OPS {
        // Predecessor is at 5. A PENDING successor cannot sit at sequence 0.
        for seq in [5u64, 7, 4, 1, 100, u64::MAX] {
            let (o, n) = pair_with_successor_sequence(op, seq);
            expect(op, &o, &n, Err(Error::TransitionSequence), &format!("5 -> {seq}"));
        }
        if op != OP_RECOVERY_INIT {
            let (o, n) = pair_with_successor_sequence(op, 0);
            expect(op, &o, &n, Err(Error::TransitionSequence), "5 -> 0");
        }
        let (o, n) = pair_with_successor_sequence(op, 6);
        assert!(tr(op, &o, &n).is_ok(), "op {op}: 5 -> 6 control");
    }
}

#[test]
fn sequence_cannot_wrap() {
    for op in TRANSITION_OPS {
        let (o, n) = valid_pair(op);
        let o = o.at(u64::MAX);
        // Successor at 0 (wrap) where a state can have sequence 0, and at u64::MAX.
        let mut successors = vec![n.clone().at(u64::MAX)];
        if op != OP_RECOVERY_INIT {
            successors.push(n.clone().at(0));
        }
        for n in successors {
            let o = if op == OP_RECOVERY_FINALIZE {
                pending_committing_to(&old().at(u64::MAX), &n)
            } else {
                o.clone()
            };
            expect(op, &o, &n, Err(Error::SequenceExhausted), "predecessor at u64::MAX");
        }
    }
    // The last legal step: u64::MAX-1 -> u64::MAX.
    let o = old().at(u64::MAX - 1);
    let mut n = next(&o);
    rekey(&mut n, 1);
    expect(OP_ROTATE, &o, &n, Ok(&[1]), "MAX-1 -> MAX");
}

/// INIT needs room for INIT and FINALIZE: predecessor sequence <= u64::MAX - 2.
#[test]
fn recovery_init_requires_room_for_two_increments() {
    for (seq, want) in [
        (u64::MAX - 3, Ok(&[][..])),
        (u64::MAX - 2, Ok(&[][..])),
        (u64::MAX - 1, Err(Error::SequenceExhausted)),
        (u64::MAX, Err(Error::SequenceExhausted)),
    ] {
        let o = old().at(seq);
        let n = old().at(seq.wrapping_add(1).max(1)).into_pending(some_commitment());
        expect(OP_RECOVERY_INIT, &o, &n, want, &format!("predecessor {seq:#x}"));
    }
}

// ---- status -------------------------------------------------------------------------

#[test]
fn each_operation_requires_its_predecessor_and_successor_status() {
    let active = |seq| old().at(seq);
    let pending = |seq| old().at(seq).into_pending(some_commitment());
    // (old status, new status) -> which operations may make that move.
    let moves: [(&str, RawState, RawState, &[u8]); 4] = [
        ("ACTIVE -> ACTIVE", active(5), active(6), &[2, 6, 7]),
        ("ACTIVE -> PENDING", active(5), pending(6), &[3]),
        ("PENDING -> ACTIVE", pending(5), active(6), &[4, 5]),
        ("PENDING -> PENDING", pending(5), pending(6), &[]),
    ];
    for (name, o, n, allowed) in moves {
        for op in TRANSITION_OPS {
            let got = tr(op, &o, &n);
            if allowed.contains(&op) {
                assert_ne!(got, Err(Error::TransitionStatus), "op {op} {name}");
            } else {
                assert_eq!(got, Err(Error::TransitionStatus), "op {op} {name}");
            }
        }
    }
}

/// Pending forbids ROTATE, RECOVERY_INIT, VERIFIER_UPGRADE and POLICY_UPGRADE, even
/// when the proposed successor would be a perfectly valid result from ACTIVE.
#[test]
fn pending_state_forbids_ops_2_3_6_7() {
    for op in [OP_ROTATE, OP_RECOVERY_INIT, OP_VERIFIER_UPGRADE, OP_POLICY_UPGRADE] {
        let (o, n) = valid_pair(op);
        assert!(tr(op, &o, &n).is_ok(), "control from ACTIVE");
        let o = o.into_pending(some_commitment());
        expect(op, &o, &n, Err(Error::TransitionStatus), "from PENDING");
    }
}

#[test]
fn spend_create_and_unknown_operations_are_not_transitions() {
    let (o, n) = (old(), next(&old()));
    for op in [0u8, OP_SPEND, OP_CREATE, 9, 0x80, 0xff] {
        expect(op, &o, &n, Err(Error::OperationNotAllowed), "not a transition");
    }
}

// ---- recovery -----------------------------------------------------------------------

#[test]
fn recovery_init_requires_recovery_enabled() {
    // The predecessor has no recovery configuration. A PENDING successor necessarily
    // has one (State::parse), so the successor also differs from the predecessor; the
    // "recovery enabled" check runs first and names the real reason.
    let o = without_recovery(old());
    let n = next(&old()).into_pending(some_commitment());
    expect(OP_RECOVERY_INIT, &o, &n, Err(Error::OperationNotAllowed), "recovery disabled");
}

#[test]
fn recovery_init_and_cancel_enroll_nothing() {
    let (o, n) = valid_pair(OP_RECOVERY_INIT);
    expect(OP_RECOVERY_INIT, &o, &n, Ok(&[]), "init");
    let (o, n) = valid_pair(OP_RECOVERY_CANCEL);
    expect(OP_RECOVERY_CANCEL, &o, &n, Ok(&[]), "cancel");
}

#[test]
fn recovery_finalize_commitment_is_h512_domain_then_final_bytes() {
    let mut n = next(&old());
    rekey(&mut n, 1);
    n.entries.pop();
    n.entries.push(RawEntry::custom(4, 4, 6, RCAPS));
    let final_bytes = n.to_bytes();

    let with = |commitment: [u8; 64]| old().into_pending(commitment);
    let good = sha512(&[b"CKB_ACCOUNT_RECOVERY_PROPOSAL_V2", &final_bytes]);
    expect(OP_RECOVERY_FINALIZE, &with(good), &n, Ok(&[1, 4]), "exact commitment");

    let wrong: [(&str, [u8; 64]); 6] = [
        ("no domain", sha512(&[&final_bytes])),
        ("V1 domain", sha512(&[b"CKB_ACCOUNT_RECOVERY_PROPOSAL_V1", &final_bytes])),
        ("domain with NUL", sha512(&[b"CKB_ACCOUNT_RECOVERY_PROPOSAL_V2\0", &final_bytes])),
        ("another domain", sha512(&[b"CKB_ACCOUNT_ENROLLMENT_V2", &final_bytes])),
        ("config bytes only", sha512(&[b"CKB_ACCOUNT_RECOVERY_PROPOSAL_V2", &final_bytes[56..]])),
        ("one bit off", {
            let mut c = good;
            c[0] ^= 1;
            c
        }),
    ];
    for (what, c) in wrong {
        expect(OP_RECOVERY_FINALIZE, &with(c), &n, Err(Error::RecoveryCommitment), what);
    }
}

/// The committed bytes include the final sequence (initiating predecessor + 2).
#[test]
fn recovery_finalize_commitment_binds_the_final_sequence() {
    // Pending at 5 (initiated from 4): the final state must be at 6.
    let at6 = next(&old());
    let at7 = old().at(7);
    // Committed at 7 by mistake: presenting 7 breaks the +1 rule, presenting the same
    // configuration at 6 is not what was committed.
    let pending = pending_committing_to(&old(), &at7);
    expect(OP_RECOVERY_FINALIZE, &pending, &at7, Err(Error::TransitionSequence), "present 7");
    expect(OP_RECOVERY_FINALIZE, &pending, &at6, Err(Error::RecoveryCommitment), "present 6");
    // Committed at 5 (forgot both increments).
    let pending = pending_committing_to(&old(), &old());
    expect(OP_RECOVERY_FINALIZE, &pending, &at6, Err(Error::RecoveryCommitment), "committed 5");
}

/// A proposal can only be an ACTIVE state: a PENDING successor is refused.
#[test]
fn recovery_finalize_successor_must_be_active() {
    let n = next(&old()).into_pending(some_commitment());
    let pending = pending_committing_to(&old(), &n);
    expect(OP_RECOVERY_FINALIZE, &pending, &n, Err(Error::TransitionStatus), "pending proposal");
}

// =====================================================================================
// operation_allowed
// =====================================================================================

#[test]
fn operation_allowed_table() {
    let no_recovery = without_recovery(old()).to_bytes();
    let active = old().to_bytes();
    let pending = old().into_pending(some_commitment()).to_bytes();
    // (op, ACTIVE without recovery, ACTIVE with recovery, PENDING)
    let table: [(u8, bool, bool, bool); 11] = [
        (0, false, false, false),
        (OP_SPEND, true, true, true),
        (OP_ROTATE, true, true, false),
        (OP_RECOVERY_INIT, false, true, false),
        (OP_RECOVERY_CANCEL, false, false, true),
        (OP_RECOVERY_FINALIZE, false, false, true),
        (OP_VERIFIER_UPGRADE, true, true, false),
        (OP_POLICY_UPGRADE, true, true, false),
        (OP_CREATE, false, false, false),
        (9, false, false, false),
        (0xff, false, false, false),
    ];
    for (op, a, b, c) in table {
        assert_eq!(operation_allowed(op, &State::parse(&no_recovery).unwrap()), a, "op {op} no rec");
        assert_eq!(operation_allowed(op, &State::parse(&active).unwrap()), b, "op {op} active");
        assert_eq!(operation_allowed(op, &State::parse(&pending).unwrap()), c, "op {op} pending");
    }
}

// =====================================================================================
// check_authorization
// =====================================================================================

#[track_caller]
fn auth(s: &RawState, op: u8, proven: &[u16]) -> Result<(), Error> {
    let b = s.to_bytes();
    let st = State::parse(&b).unwrap_or_else(|e| panic!("fixture invalid: {e:?}"));
    check_authorization(&st, op, proven)
}

/// slot 1 lattice, slot 2 hash, slot 3 lattice with SPEND capability only,
/// slot 4 classical. Policies: total 2, distinct 2, lattice>=1, hash>=1. Floor 2.
fn auth_state() -> RawState {
    let mut s = RawState::dual(Some(DELAY)).at(5);
    s.entries.push(RawEntry::custom(3, 3, 2, 0x01));
    s.entries.push(RawEntry::custom(4, 4, 1, RCAPS));
    s
}

#[test]
fn authorization_succeeds_with_the_required_families() {
    let active = auth_state();
    let pending = auth_state().into_pending(some_commitment());
    for op in [1u8, 2, 3, 6, 7] {
        assert_eq!(auth(&active, op, &[1, 2]), Ok(()), "active op {op}");
        assert_eq!(auth(&active, op, &[1, 2, 4]), Ok(()), "active op {op} with classical too");
    }
    for op in [1u8, 4, 5] {
        assert_eq!(auth(&pending, op, &[1, 2]), Ok(()), "pending op {op}");
    }
    assert_eq!(auth(&active, OP_SPEND, &[1, 2, 3, 4]), Ok(()), "all four for SPEND");
    assert_eq!(auth(&active, OP_SPEND, &[2, 3]), Ok(()), "spare lattice + hash for SPEND");
}

#[test]
fn authorization_rejects_operations_not_allowed_in_this_status() {
    let active = auth_state();
    let pending = auth_state().into_pending(some_commitment());
    let no_recovery = RawState::dual(None);
    for op in [OP_RECOVERY_CANCEL, OP_RECOVERY_FINALIZE, OP_CREATE, 0, 9] {
        assert_eq!(auth(&active, op, &[1, 2]), Err(Error::OperationNotAllowed), "active {op}");
    }
    for op in [OP_ROTATE, OP_RECOVERY_INIT, OP_VERIFIER_UPGRADE, OP_POLICY_UPGRADE, OP_CREATE] {
        assert_eq!(auth(&pending, op, &[1, 2]), Err(Error::OperationNotAllowed), "pending {op}");
    }
    for op in [OP_RECOVERY_INIT, OP_RECOVERY_CANCEL, OP_RECOVERY_FINALIZE, OP_CREATE] {
        assert_eq!(auth(&no_recovery, op, &[1, 2]), Err(Error::OperationNotAllowed), "no rec {op}");
    }
    assert_eq!(auth(&no_recovery, OP_SPEND, &[1, 2]), Ok(()));
}

#[test]
fn authorization_rejects_unknown_slots() {
    let s = auth_state();
    assert_eq!(auth(&s, OP_SPEND, &[1, 2]), Ok(()));
    // The valid pair plus one slot that does not exist: the surplus alone rejects.
    assert_eq!(auth(&s, OP_SPEND, &[1, 2, 9]), Err(Error::UnknownSlot));
    assert_eq!(auth(&s, OP_SPEND, &[0, 1, 2]), Err(Error::UnknownSlot));
    assert_eq!(auth(&s, OP_SPEND, &[1, 2, 65535]), Err(Error::UnknownSlot));
    assert_eq!(auth(&s, OP_SPEND, &[5]), Err(Error::UnknownSlot));
}

#[test]
fn authorization_rejects_ineligible_slots_even_when_the_policy_is_otherwise_met() {
    let s = auth_state();
    // Slot 3 has only the SPEND bit.
    assert_eq!(auth(&s, OP_SPEND, &[1, 2, 3]), Ok(()));
    for op in [OP_ROTATE, OP_RECOVERY_INIT, OP_VERIFIER_UPGRADE, OP_POLICY_UPGRADE] {
        assert_eq!(auth(&s, op, &[1, 2]), Ok(()), "control op {op}");
        assert_eq!(auth(&s, op, &[1, 2, 3]), Err(Error::SlotNotEligible), "op {op}");
        assert_eq!(auth(&s, op, &[2, 3]), Err(Error::SlotNotEligible), "op {op}");
    }
    let p = auth_state().into_pending(some_commitment());
    for op in [OP_RECOVERY_CANCEL, OP_RECOVERY_FINALIZE] {
        assert_eq!(auth(&p, op, &[1, 2, 3]), Err(Error::SlotNotEligible), "op {op}");
    }
}

#[test]
fn authorization_requires_strictly_ascending_unique_slots() {
    let s = auth_state();
    assert_eq!(auth(&s, OP_SPEND, &[1, 2, 4]), Ok(()));
    for proven in [&[2u16, 1][..], &[1, 1, 2], &[1, 2, 2], &[1, 4, 2], &[4, 2, 1]] {
        assert_eq!(auth(&s, OP_SPEND, proven), Err(Error::WitnessProofOrder), "{proven:?}");
    }
}

#[test]
fn authorization_fails_on_insufficient_total_weight() {
    // Three lattice keys of weight 1, floor 0, policy: total >= 3 and nothing else.
    let s = RawState::new(
        None,
        0,
        (1..=3).map(|i| RawEntry::custom(i, i as u8, 2, 0x63)).collect(),
        3,
        0,
        &[],
    );
    assert_eq!(auth(&s, OP_SPEND, &[1, 2, 3]), Ok(()));
    for proven in [&[][..], &[1], &[1, 2], &[2, 3], &[1, 3]] {
        assert_eq!(auth(&s, OP_SPEND, proven), Err(Error::PolicyNotMet), "{proven:?}");
    }
    // Weight, not head count: one weight-3 key is enough.
    let mut heavy = s.clone();
    heavy.entry_mut(1).weight = 3;
    assert_eq!(auth(&heavy, OP_SPEND, &[1]), Ok(()));
    assert_eq!(auth(&heavy, OP_SPEND, &[2, 3]), Err(Error::PolicyNotMet));
}

#[test]
fn authorization_fails_on_insufficient_distinct_pq_families() {
    // lattice, lattice, hash; policy: total >= 2, distinct PQ >= 2, no explicit family.
    let s = RawState::new(
        None,
        2,
        vec![
            RawEntry::custom(1, 1, 2, 0x63),
            RawEntry::custom(2, 2, 2, 0x63),
            RawEntry::custom(3, 3, 3, 0x63),
        ],
        2,
        2,
        &[],
    );
    assert_eq!(auth(&s, OP_SPEND, &[1, 3]), Ok(()));
    assert_eq!(auth(&s, OP_SPEND, &[2, 3]), Ok(()));
    // Weight 2 reached, but both signers carry the same family label.
    assert_eq!(auth(&s, OP_SPEND, &[1, 2]), Err(Error::PolicyNotMet));
}

#[test]
fn classical_signers_do_not_count_towards_distinct_pq() {
    // classical, lattice, hash; policy: total >= 2, distinct PQ >= 2.
    let s = RawState::new(
        None,
        2,
        vec![
            RawEntry::custom(1, 1, 1, 0x63),
            RawEntry::custom(2, 2, 2, 0x63),
            RawEntry::custom(3, 3, 3, 0x63),
        ],
        2,
        2,
        &[],
    );
    assert_eq!(auth(&s, OP_SPEND, &[2, 3]), Ok(()));
    assert_eq!(auth(&s, OP_SPEND, &[1, 2]), Err(Error::PolicyNotMet), "classical + lattice");
    assert_eq!(auth(&s, OP_SPEND, &[1, 3]), Err(Error::PolicyNotMet), "classical + hash");
    // A real P-256 entry behaves the same.
    let mut p = s.clone();
    p.entries[0] = RawEntry::p256(1, 0x63);
    assert_eq!(auth(&p, OP_SPEND, &[1, 2]), Err(Error::PolicyNotMet), "P256 + lattice");
    assert_eq!(auth(&p, OP_SPEND, &[1, 2, 3]), Ok(()));
}

#[test]
fn authorization_fails_on_a_missing_explicit_family() {
    // lattice, lattice, hash(w1), hash(w1); policy: total >= 2, hash >= 2.
    let s = RawState::new(
        None,
        0,
        vec![
            RawEntry::custom(1, 1, 2, 0x63),
            RawEntry::custom(2, 2, 2, 0x63),
            RawEntry::custom(3, 3, 3, 0x63),
            RawEntry::custom(4, 4, 3, 0x63),
        ],
        2,
        0,
        &[(3, 2)],
    );
    assert_eq!(auth(&s, OP_SPEND, &[3, 4]), Ok(()));
    assert_eq!(auth(&s, OP_SPEND, &[1, 2]), Err(Error::PolicyNotMet), "no hash signer");
    assert_eq!(auth(&s, OP_SPEND, &[1, 2, 3]), Err(Error::PolicyNotMet), "hash weight 1 of 2");
    assert_eq!(auth(&s, OP_SPEND, &[1, 2, 4]), Err(Error::PolicyNotMet), "hash weight 1 of 2");
}

/// Each operation is judged by its own policy.
#[test]
fn authorization_uses_the_policy_of_the_requested_operation() {
    let mut s = RawState::new(
        None,
        0,
        vec![RawEntry::custom(1, 1, 2, 0x63), RawEntry::custom(2, 2, 3, 0x63)],
        2,
        0,
        &[],
    );
    *s.policy_mut(OP_SPEND) = RawPolicy::new(OP_SPEND, 1, 0, &[]);
    *s.policy_mut(OP_VERIFIER_UPGRADE) = RawPolicy::new(OP_VERIFIER_UPGRADE, 1, 0, &[(3, 1)]);
    assert_eq!(auth(&s, OP_SPEND, &[1]), Ok(()));
    assert_eq!(auth(&s, OP_ROTATE, &[1]), Err(Error::PolicyNotMet));
    assert_eq!(auth(&s, OP_VERIFIER_UPGRADE, &[1]), Err(Error::PolicyNotMet));
    assert_eq!(auth(&s, OP_VERIFIER_UPGRADE, &[2]), Ok(()));
    assert_eq!(auth(&s, OP_POLICY_UPGRADE, &[2]), Err(Error::PolicyNotMet));
    assert_eq!(auth(&s, OP_POLICY_UPGRADE, &[1, 2]), Ok(()));
}

// =====================================================================================
// check_state_since
// =====================================================================================

const REL: u64 = 0x8000_0000_0000_0000;

fn since(op: u8, s: &RawState, v: u64) -> Result<(), Error> {
    let b = s.to_bytes();
    check_state_since(op, &State::parse(&b).unwrap(), v)
}

#[test]
fn non_finalize_state_input_since_must_be_zero() {
    let active = old();
    let pending = old().into_pending(some_commitment());
    for op in [OP_ROTATE, OP_RECOVERY_INIT, OP_VERIFIER_UPGRADE, OP_POLICY_UPGRADE] {
        assert_eq!(since(op, &active, 0), Ok(()), "op {op}");
        for v in [1u64, DELAY, REL, REL | DELAY, REL | 1, 1 << 56, u64::MAX] {
            assert_eq!(since(op, &active, v), Err(Error::SinceInvalid), "op {op} since {v:#x}");
        }
    }
    assert_eq!(since(OP_RECOVERY_CANCEL, &pending, 0), Ok(()));
    for v in [1u64, REL | DELAY, u64::MAX] {
        assert_eq!(since(OP_RECOVERY_CANCEL, &pending, v), Err(Error::SinceInvalid), "{v:#x}");
    }
}

#[test]
fn finalize_since_must_be_relative_block_number_of_at_least_the_delay() {
    let pending = old().into_pending(some_commitment());
    assert_eq!(DELAY, 6);
    for v in [REL | 6, REL | 7, REL | 1000, REL | ((1 << 56) - 1)] {
        assert_eq!(since(OP_RECOVERY_FINALIZE, &pending, v), Ok(()), "{v:#x}");
    }
    // Right flags, too young.
    for v in [REL | 5, REL | 1, REL] {
        assert_eq!(since(OP_RECOVERY_FINALIZE, &pending, v), Err(Error::SinceImmature), "{v:#x}");
    }
    // Wrong metric or flag bits, with a value that would otherwise be mature.
    let wrong_flags: [(&str, u64); 11] = [
        ("zero", 0),
        ("absolute block number", 6),
        ("absolute block number, large", 1_000_000),
        ("absolute epoch", 0x2000_0000_0000_0000 | 6),
        ("absolute timestamp", 0x4000_0000_0000_0000 | 6),
        ("relative epoch", 0xa000_0000_0000_0000 | 6),
        ("relative timestamp", 0xc000_0000_0000_0000 | 6),
        ("relative, reserved metric 11", 0xe000_0000_0000_0000 | 6),
        ("relative block with reserved flag bit", 0x8100_0000_0000_0000 | 6),
        ("relative block with low reserved flag bits", 0x9f00_0000_0000_0000 | 6),
        ("all ones", u64::MAX),
    ];
    for (what, v) in wrong_flags {
        assert_eq!(since(OP_RECOVERY_FINALIZE, &pending, v), Err(Error::SinceInvalid), "{what}");
    }
}

#[test]
fn finalize_since_at_the_maximum_delay() {
    const MAX: u64 = (1 << 56) - 1;
    let mut s = old();
    s.delay = MAX;
    let pending = s.into_pending(some_commitment());
    assert_eq!(since(OP_RECOVERY_FINALIZE, &pending, REL | MAX), Ok(()));
    assert_eq!(since(OP_RECOVERY_FINALIZE, &pending, REL | (MAX - 1)), Err(Error::SinceImmature));
    let mut s = old();
    s.delay = 1;
    let pending = s.into_pending(some_commitment());
    assert_eq!(since(OP_RECOVERY_FINALIZE, &pending, REL | 1), Ok(()));
    assert_eq!(since(OP_RECOVERY_FINALIZE, &pending, REL), Err(Error::SinceImmature));
}

// =====================================================================================
// Genesis enrollment
// =====================================================================================

#[test]
fn genesis_enrolls_every_slot() {
    let mut s = old();
    s.entry_mut(3).slot = 40;
    s.entries.push(RawEntry::custom(65535, 7, 6, RCAPS));
    let b = s.to_bytes();
    let set = genesis_enrollment(&State::parse(&b).unwrap()).unwrap();
    assert_eq!(set.as_slice(), [1, 2, 40, 65535]);

    let sixteen: Vec<RawEntry> = (1..=16)
        .map(|i| RawEntry::custom(i * 3, i as u8, if i % 2 == 0 { 2 } else { 3 }, 0x63))
        .collect();
    let b = RawState::new(None, 2, sixteen, 2, 2, &[]).to_bytes();
    let set = genesis_enrollment(&State::parse(&b).unwrap()).unwrap();
    assert_eq!(set.as_slice(), (1..=16).map(|i| i * 3).collect::<Vec<u16>>());
}
