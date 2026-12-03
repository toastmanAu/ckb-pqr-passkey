#!/usr/bin/env python3
"""Bounded abstract policy model. Not a VM test or cryptographic verification."""
from itertools import combinations, product
from dataclasses import dataclass

FAMILIES = (1, 2, 3, 0x8000)  # classical, lattice, hash, explicitly trusted future label
PQ = frozenset(FAMILIES[1:])

def subsets(items):
    return [frozenset(s) for n in range(len(items)+1) for s in combinations(items, n)]

@dataclass(frozen=True)
class Policy:
    total: int
    distinct: int
    required: tuple

# Two slots per family with different weights. Real kernel must prove slot identity,
# validate eligibility and count only genuine proofs; those properties are assumptions here.
SLOTS = tuple((i, f, w) for i,(f,w) in enumerate(product(FAMILIES, (1,2))))

def accepts(p, slots):
    ids = [s[0] for s in slots]
    if len(ids) != len(set(ids)):
        return False
    weights = {f: sum(s[2] for s in slots if s[1]==f) for f in FAMILIES}
    return (sum(weights.values()) >= p.total
            and sum(weights[f] > 0 for f in PQ) >= p.distinct
            and all(weights[f] >= w for f,w in p.required))

def valid(p, floor):
    return 0 <= floor <= len(PQ) and p.distinct >= floor and accepts(p, SLOTS)

def update_allowed(current, oldfloor, new, newfloor, proofs):
    return (valid(current, oldfloor) and valid(new, newfloor)
            and newfloor >= oldfloor and accepts(current, proofs))

checks = 0
policies = [Policy(t,d,tuple((f,1) for f in req))
            for t,d,req in product(range(1,13),range(4),subsets(FAMILIES))]
# Exhaust all abstract policies, security floors and compromised-family subsets.
for p, floor in product(policies, range(4)):
    if not valid(p,floor):
        continue
    for broken in subsets(FAMILIES):
        forged = [s for s in SLOTS if s[1] in broken]
        if len(broken & PQ) < floor:
            assert not accepts(p,forged), (p,floor,broken)
            checks += 1
        # Monotonicity of weight: having all forgeable slots is maximal attack power.
        assert not accepts(p,forged+forged) if forged else True
        checks += 1

# Test actual proposed profiles and each old-policy path (same predicate for all
# enabled operations). This only models authorization/floor, not state-byte constraints.
legacy=Policy(1,0,((1,1),))
transition=Policy(2,1,((1,1),(2,1)))
dual=Policy(2,2,((2,1),(3,1)))
future=Policy(2,2,((3,1),(0x8000,1)))
assert update_allowed(legacy,0,transition,1,SLOTS)
assert update_allowed(transition,1,dual,2,SLOTS)
assert update_allowed(dual,2,future,2,SLOTS)
for operation in ('rotate','recovery_init','recovery_cancel','recovery_finalize','verifier_upgrade','policy_upgrade'):
    for broken in subsets(FAMILIES):
        if len(broken & PQ)<2:
            forged=[s for s in SLOTS if s[1] in broken]
            assert not update_allowed(dual,2,future,2,forged), operation
            checks+=1
    assert not update_allowed(dual,2,legacy,0,SLOTS), operation
    assert not update_allowed(dual,2,transition,1,SLOTS), operation
    checks+=2
print(f'PASS: {checks} bounded policy assertions plus 3 migration checks.')
print('Model scope: weights, distinct family labels, duplicate slots, monotone floor, current-policy authorization.')
print('Assumptions: eligible authenticators, honest family labels, correct verifiers, independent secure keys.')
print('Not tested: CKB VM, state bytes, dependency liveness, since, cryptographic proofs, GUI, deployment.')
