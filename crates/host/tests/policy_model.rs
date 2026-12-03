//! Port of formal/policy_model.py that drives the REAL kernel logic with real
//! serialized states instead of an abstract predicate.
//!
//! The Python model's `accepts`, `valid` and `update_allowed` are re-implemented here
//! (`model_*`) and used as the oracle. For every abstract policy, floor and
//! compromised-family subset of the model, the test builds the corresponding
//! AccountStateV2 bytes and requires:
//!   * `State::parse` accepts exactly the (policy, floor) pairs the model calls valid,
//!     and names the right reason otherwise;
//!   * `check_authorization` agrees with the model's `accepts` for an attacker who can
//!     prove every slot of the compromised families and nothing else, for every
//!     enabled operation;
//!   * in particular authorization FAILS whenever fewer PQ families are compromised
//!     than the floor;
//!   * `check_transition` allows a policy change iff the floor does not decrease.
//!
//! Model scope (unchanged from the Python): weights, distinct family labels, duplicate
//! slots, monotone floor, current-policy authorization. Proof verification is assumed.

mod common;

use common::*;
use qa_protocol::{
    consts::*,
    state::State,
    transition::{check_authorization, check_transition},
    Error,
};

/// classical, lattice, stateless hash, an explicitly trusted custom label.
const FAMILIES: [u16; 4] = [1, 2, 3, 0x8000];
const RCAPS: u16 = 0x7f;

fn is_pq(f: u16) -> bool {
    f != 1
}

/// Two slots per family with weights 1 and 2: (model id, family, weight).
/// The real state uses slot = id + 1.
fn model_slots() -> Vec<(usize, u16, u32)> {
    let mut v = Vec::new();
    for f in FAMILIES {
        for w in [1u32, 2] {
            v.push((v.len(), f, w));
        }
    }
    v
}

#[derive(Clone, Debug, PartialEq)]
struct Policy {
    total: u32,
    distinct: u16,
    /// (family, minimum weight), ascending by family.
    required: Vec<(u16, u32)>,
}

/// formal/policy_model.py `accepts`.
fn model_accepts(p: &Policy, slots: &[(usize, u16, u32)]) -> bool {
    let mut ids: Vec<usize> = slots.iter().map(|s| s.0).collect();
    ids.sort();
    ids.dedup();
    if ids.len() != slots.len() {
        return false;
    }
    let weight = |f: u16| slots.iter().filter(|s| s.1 == f).map(|s| s.2).sum::<u32>();
    FAMILIES.iter().map(|&f| weight(f)).sum::<u32>() >= p.total
        && FAMILIES.iter().filter(|&&f| is_pq(f) && weight(f) > 0).count() >= p.distinct as usize
        && p.required.iter().all(|&(f, w)| weight(f) >= w)
}

/// formal/policy_model.py `valid`.
fn model_valid(p: &Policy, floor: u16) -> bool {
    floor <= 3 && p.distinct >= floor && model_accepts(p, &model_slots())
}

fn subsets() -> Vec<Vec<u16>> {
    (0u32..16)
        .map(|mask| FAMILIES.iter().enumerate().filter(|(i, _)| mask >> i & 1 == 1).map(|(_, &f)| f).collect())
        .collect()
}

/// The real state for a model policy: 8 custom-algorithm entries, recovery enabled so
/// all seven operations have a policy, the same policy for every operation.
fn real_state(p: &Policy, floor: u16) -> RawState {
    let entries = model_slots()
        .iter()
        .map(|&(id, f, w)| {
            let mut e = RawEntry::custom(id as u16 + 1, id as u8 + 1, f, RCAPS);
            e.weight = w as u16;
            e
        })
        .collect();
    RawState::new(Some(DELAY), floor, entries, p.total, p.distinct, &p.required).at(5)
}

fn forged_slots(broken: &[u16]) -> Vec<(usize, u16, u32)> {
    model_slots().into_iter().filter(|s| broken.contains(&s.1)).collect()
}

fn slot_numbers(slots: &[(usize, u16, u32)]) -> Vec<u16> {
    slots.iter().map(|s| s.0 as u16 + 1).collect()
}

/// Operations enabled in each status.
const ACTIVE_OPS: [u8; 5] = [OP_SPEND, OP_ROTATE, OP_RECOVERY_INIT, OP_VERIFIER_UPGRADE, OP_POLICY_UPGRADE];
const PENDING_OPS: [u8; 3] = [OP_SPEND, OP_RECOVERY_CANCEL, OP_RECOVERY_FINALIZE];

/// Exhaust every abstract policy, floor and compromised-family subset of the model.
#[test]
fn exhaustive_model_agrees_with_the_real_parser_and_authorization() {
    let subsets = subsets();
    let all = model_slots();
    let (mut valid_states, mut auth_checks, mut security_checks) = (0u32, 0u32, 0u32);

    for total in 1..=12u32 {
        for distinct in 0..=3u16 {
            for req in &subsets {
                let p = Policy {
                    total,
                    distinct,
                    required: req.iter().map(|&f| (f, 1)).collect(),
                };
                for floor in 0..=3u16 {
                    let raw = real_state(&p, floor);
                    let active = raw.to_bytes();
                    let parsed = State::parse(&active);

                    // --- structural validity must match the model ---
                    if !model_valid(&p, floor) {
                        let want = if distinct < floor {
                            Error::PolicyBelowFloor
                        } else {
                            assert!(!model_accepts(&p, &all));
                            Error::PolicyUnsatisfiable
                        };
                        assert_eq!(parsed.err(), Some(want), "{p:?} floor {floor}");
                        continue;
                    }
                    let active_state = parsed.unwrap_or_else(|e| {
                        panic!("model-valid state rejected with {e:?}: {p:?} floor {floor}")
                    });
                    let pending = raw.clone().into_pending(some_commitment()).to_bytes();
                    let pending_state = State::parse(&pending).expect("pending form");
                    valid_states += 1;

                    // --- authorization under every compromised-family subset ---
                    for broken in &subsets {
                        let forged = forged_slots(broken);
                        let proven = slot_numbers(&forged);
                        let model = model_accepts(&p, &forged);
                        let broken_pq = broken.iter().filter(|&&f| is_pq(f)).count();
                        if broken_pq < floor as usize {
                            // The model's theorem; must hold of the oracle itself.
                            assert!(!model, "model property: {p:?} floor {floor} {broken:x?}");
                        }
                        let want = if model { Ok(()) } else { Err(Error::PolicyNotMet) };
                        for (state, ops) in
                            [(&active_state, &ACTIVE_OPS[..]), (&pending_state, &PENDING_OPS[..])]
                        {
                            for &op in ops {
                                let got = check_authorization(state, op, &proven);
                                assert_eq!(
                                    got, want,
                                    "{p:?} floor {floor} broken {broken:x?} op {op}"
                                );
                                auth_checks += 1;
                                if broken_pq < floor as usize {
                                    assert!(got.is_err());
                                    security_checks += 1;
                                }
                            }
                        }
                        // Presenting the forged proofs twice gains nothing.
                        if !proven.is_empty() {
                            let mut twice = [proven.clone(), proven.clone()].concat();
                            twice.sort();
                            assert_eq!(
                                check_authorization(&active_state, OP_SPEND, &twice),
                                Err(Error::WitnessProofOrder)
                            );
                        }
                    }
                }
            }
        }
    }
    // Guard against a vacuous run: the loops must have reached real work. Both counts
    // were obtained independently from formal/policy_model.py's own definitions
    // (12 totals x 16 requirement sets x 10 (distinct, floor) pairs with distinct >= floor).
    assert_eq!(valid_states, 1920, "model-valid (policy, floor) pairs");
    assert_eq!(auth_checks, valid_states * 16 * 8);
    assert_eq!(security_checks, 55_296, "security property checks");
}

// =====================================================================================
// The proposed profiles and migrations
// =====================================================================================

fn legacy() -> Policy {
    Policy { total: 1, distinct: 0, required: vec![(1, 1)] }
}
fn transition() -> Policy {
    Policy { total: 2, distinct: 1, required: vec![(1, 1), (2, 1)] }
}
fn dual() -> Policy {
    Policy { total: 2, distinct: 2, required: vec![(2, 1), (3, 1)] }
}
fn future() -> Policy {
    Policy { total: 2, distinct: 2, required: vec![(3, 1), (0x8000, 1)] }
}

const TRANSITION_OPS: [u8; 6] = [2, 3, 4, 5, 6, 7];

/// Real (old, new) states for `op` moving from configuration `from` to `to`.
/// Statuses, sequences, the pending record and the FINALIZE commitment are all set so
/// that the only thing a rule can object to is the configuration change itself.
fn pair(op: u8, from: &RawState, to: &RawState) -> (RawState, RawState) {
    let old = from.clone().at(5);
    let new = to.clone().at(6);
    match op {
        OP_ROTATE | OP_VERIFIER_UPGRADE | OP_POLICY_UPGRADE => (old, new),
        OP_RECOVERY_INIT => (old, new.into_pending(some_commitment())),
        OP_RECOVERY_CANCEL => (old.into_pending(some_commitment()), new),
        OP_RECOVERY_FINALIZE => {
            let c = proposal_commitment(&new.to_bytes());
            (old.into_pending(c), new)
        }
        _ => unreachable!(),
    }
}

fn transition_result(op: u8, from: &RawState, to: &RawState) -> Result<Vec<u16>, Error> {
    let (o, n) = pair(op, from, to);
    let (ob, nb) = (o.to_bytes(), n.to_bytes());
    let o = State::parse(&ob).expect("old state valid");
    let n = State::parse(&nb).expect("new state valid");
    check_transition(op, &o, &n).map(|s| s.as_slice().to_vec())
}

/// formal/policy_model.py `update_allowed`, on real states, for one operation.
fn real_update_allowed(op: u8, cur: &Policy, old_floor: u16, new: &Policy, new_floor: u16, proofs: &[u16]) -> bool {
    let from = real_state(cur, old_floor);
    let to = real_state(new, new_floor);
    if State::parse(&from.to_bytes()).is_err() || State::parse(&to.to_bytes()).is_err() {
        return false;
    }
    let (o, _) = pair(op, &from, &to);
    let ob = o.to_bytes();
    let authorized = check_authorization(&State::parse(&ob).unwrap(), op, proofs).is_ok();
    authorized && transition_result(op, &from, &to).is_ok()
}

#[test]
fn proposed_migrations_are_allowed_with_full_authorization() {
    let all: Vec<u16> = (1..=8).collect();
    for (name, cur, f0, new, f1) in [
        ("legacy -> transition", legacy(), 0, transition(), 1),
        ("transition -> dual", transition(), 1, dual(), 2),
        ("dual -> future", dual(), 2, future(), 2),
    ] {
        assert!(model_valid(&cur, f0) && model_valid(&new, f1), "{name}");
        // The paths that may install a different policy set.
        for op in [OP_POLICY_UPGRADE, OP_RECOVERY_FINALIZE] {
            assert!(real_update_allowed(op, &cur, f0, &new, f1, &all), "{name} via op {op}");
        }
        // No entry changes (only policies and floor), so nothing enrolls.
        let (from, to) = (real_state(&cur, f0), real_state(&new, f1));
        assert_eq!(transition_result(OP_POLICY_UPGRADE, &from, &to), Ok(vec![]), "{name}");
        // The other operations cannot change policies at all.
        for op in [OP_ROTATE, OP_RECOVERY_INIT, OP_RECOVERY_CANCEL, OP_VERIFIER_UPGRADE] {
            assert_eq!(
                transition_result(op, &from, &to),
                Err(Error::TransitionMutation),
                "{name} via op {op}"
            );
        }
    }
}

/// dual -> future needs two PQ families under the CURRENT (dual) policy, for every
/// operation: an attacker holding fewer than two PQ families cannot authorize it.
#[test]
fn dual_account_resists_every_compromise_below_the_floor_for_every_operation() {
    let all: Vec<u16> = (1..=8).collect();
    for op in TRANSITION_OPS {
        let mut refused = 0;
        for broken in subsets() {
            let proven = slot_numbers(&forged_slots(&broken));
            if broken.iter().filter(|&&f| is_pq(f)).count() < 2 {
                assert!(
                    !real_update_allowed(op, &dual(), 2, &future(), 2, &proven),
                    "op {op} broken {broken:x?}"
                );
                // And precisely because the current policy is not met.
                let (o, _) = pair(op, &real_state(&dual(), 2), &real_state(&future(), 2));
                let ob = o.to_bytes();
                assert_eq!(
                    check_authorization(&State::parse(&ob).unwrap(), op, &proven),
                    Err(Error::PolicyNotMet),
                    "op {op} broken {broken:x?}"
                );
                refused += 1;
            }
        }
        assert_eq!(refused, 8, "subsets with fewer than two PQ families");
        // Control: with everything, the current policy authorizes the operation.
        let (o, _) = pair(op, &real_state(&dual(), 2), &real_state(&future(), 2));
        let ob = o.to_bytes();
        assert_eq!(check_authorization(&State::parse(&ob).unwrap(), op, &all), Ok(()));
    }
}

/// Downgrades, with full authorization, are refused for every operation: either the
/// successor lowers the floor (FloorDecreased), or it keeps the floor and is then not
/// a valid state at all (PolicyBelowFloor).
#[test]
fn downgrades_are_rejected_for_every_operation() {
    let all: Vec<u16> = (1..=8).collect();
    let from = real_state(&dual(), 2);
    for (name, weaker, weaker_floor) in [("legacy", legacy(), 0u16), ("transition", transition(), 1)] {
        assert!(model_valid(&weaker, weaker_floor));
        for op in TRANSITION_OPS {
            // (a) honest about the lower floor.
            let to = real_state(&weaker, weaker_floor);
            assert_eq!(
                transition_result(op, &from, &to),
                Err(Error::FloorDecreased),
                "dual -> {name} via op {op}"
            );
            assert!(!real_update_allowed(op, &dual(), 2, &weaker, weaker_floor, &all));

            // (b) keeps floor 2 but installs the weaker policies: not a state.
            let (_, n) = pair(op, &from, &real_state(&weaker, 2));
            assert_state_err(
                &n.to_bytes(),
                Error::PolicyBelowFloor,
                &format!("dual -> {name} at floor 2 via op {op}"),
            );
            assert!(!real_update_allowed(op, &dual(), 2, &weaker, 2, &all));
        }
    }
}

/// Every ordered pair of valid (profile, floor) configurations, every operation:
/// the real transition rule is "floor monotone" exactly as in the model, restricted by
/// what each operation may change.
#[test]
fn floor_is_monotone_across_all_profile_pairs_and_operations() {
    let profiles = [("legacy", legacy()), ("transition", transition()), ("dual", dual()), ("future", future())];
    let mut configs = Vec::new();
    for (name, p) in &profiles {
        for floor in 0..=3u16 {
            if model_valid(p, floor) {
                configs.push((format!("{name}/F{floor}"), p.clone(), floor));
            }
        }
    }
    // legacy: F0; transition: F0,F1; dual and future: F0,F1,F2.
    assert_eq!(configs.len(), 9);

    let mut decreased = 0;
    for (a_name, a, a_floor) in &configs {
        for (b_name, b, b_floor) in &configs {
            let (from, to) = (real_state(a, *a_floor), real_state(b, *b_floor));
            let same = a == b && a_floor == b_floor;
            for op in TRANSITION_OPS {
                let got = transition_result(op, &from, &to);
                let want = if b_floor < a_floor {
                    decreased += 1;
                    Err(Error::FloorDecreased)
                } else if same || op == OP_POLICY_UPGRADE || op == OP_RECOVERY_FINALIZE {
                    Ok(vec![])
                } else {
                    Err(Error::TransitionMutation)
                };
                assert_eq!(got, want, "{a_name} -> {b_name} via op {op}");
            }
        }
    }
    assert!(decreased > 0);
}
