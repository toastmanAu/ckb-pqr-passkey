# Amendments and findings against the v0.8.1 handoff specification

The handoff says: if a specification assumption fails, stop, document it and amend the
specs and vectors. This file is that record. Each entry says what the handoff text
states or leaves open, what was measured or decided, and where it is enforced and tested.
`spec/` itself is unchanged; these are proposed for the next revision.

## Findings from real execution

### F1. A CREATE envelope must fit in 32,768 bytes when a secp256k1 lock pays
Spec §6 puts the creation envelope in an extra witness at `input_count + state_output_index`
and notes that other lock groups commit to it. Measured on a v0.210.0 node: the genesis
`secp256k1_blake160_sighash_all` lock loads each witness it hashes into a 32,768-byte
buffer and fails with its own error -22 on anything larger. A four-key dual-PQ creation
(ML-DSA-65 ×2, SLH-DSA-SHA2-192s ×2) is about 43 KB and is refused by the fee payer's
lock before the kernel's verdict matters.
- Mechanism: `sighash_all` hashes its own group's witnesses and every witness at an
  index at or beyond the input count. It does not load witnesses of other lock groups,
  which is why a 44.8 KB account witness at input index 0 is accepted next to a secp
  fee input (policy upgrade and recovery finalize, measured).
- Possible spec change: carry creation proofs somewhere a co-signing lock does not hash.
  Not done here; it would change the creation transcript.
- Consequence: with an ordinary fee wallet, an account is created with proofs totalling
  at most 32 KiB (the default two-key account is 21.5 KB) and further authenticators are
  added by POLICY_UPGRADE, whose proofs sit inside the account's own witness.
- Enforced: `SECP_WITNESS_LIMIT` in `packages/account-sdk/src/tx.ts`.
- Tested: `refuses a creation whose proofs exceed the fee lock's 32 KiB witness limit`
  (SDK refuses; the forced transaction is refused by the node with -22).
- The kernel itself has no such limit; a fee lock without it could create larger accounts.

### F2. About four post-quantum proofs fit in one transaction
The node's pool refuses transactions above 70,000,000 cycles (`max_tx_verify_cycles`).
Measured (balanced profile, real node): 2 proofs ≈ 28–30M, 3 proofs ≈ 35–46M, 4 proofs
≈ 52M. By difference between those runs, one more ML-DSA-65 proof adds about 7.5M cycles and one more SLH-DSA-SHA2-192s proof about 18M (verification plus hashing the larger transaction).
`MAX_PROOFS_PER_SECTION = 16` is therefore a parser bound, not a usable capacity.
Wallets must stage larger changes (for example rotate one key per transaction).
Tested: `balanced_pq_account_on_a_real_node`.

### F3. The pool admits a relative-`since` transaction before it can be committed
With a recovery delay of 6 blocks the node's pool accepted FINALIZE when the tip was
3 blocks past INIT, and committed it at INIT+7. Consensus enforces the delay at commit;
pool admission is earlier because of the proposal window. A wallet must not present
"accepted by the node" as "recovery complete". Tested: `recovery_delay_is_enforced_by_the_node`.

### F4. A consumed state cell is reported two different ways
Spending against a state cell that a committed transaction consumed fails with
`Unknown(OutPoint)`; against one consumed by a pool transaction, with `Dead(OutPoint)`.
Both mean "rebuild against the current state". Tested: `pending_rotation_and_dependent_spends`.

## Decisions where the handoff text is open

### D1. Parser bounds not in WIRE-FORMATS.md
`MAX_FIRST_WITNESS_LEN = 393216` bounds the whole first-group WitnessArgs (envelope
plus `input_type` and `output_type`); `MAX_TX_LEN = 600000` bounds the serialized
transaction (CKB blocks cap at 597,000 bytes). Both exist so every length is checked
before allocation. `crates/protocol/src/consts.rs`.

### D2. VERIFIER_UPGRADE and "profile/aux if semantics remain compatible"
The spec does not define compatible. Implemented: for known algorithm IDs neither
profile nor aux may change (aux selects the SLH-DSA suite); custom algorithm IDs
(≥ 0x80000000) may change both together with the code. Slot, weight, algorithm, family,
capabilities, key mode and key never change. Every changed entry proves possession.
`verifier_upgrade_entry_ok`, tested in `transition_rules.rs` and
`verifier_upgrade_replaces_code_under_the_same_identity`.

### D3. "POLICY_UPGRADE ... while preserving floor" (§5) versus "unchanged or increased F" (§4)
Read as: the floor must not decrease. POLICY_UPGRADE and RECOVERY_FINALIZE may raise
it; ROTATE, VERIFIER_UPGRADE, INIT and CANCEL may not change it at all.

### D4. One verifier binary per parameter set
The spec describes one ML-DSA and one SLH-DSA adapter. Built instead: one ELF per
parameter set (3 ML-DSA, 12 SLH-DSA), selected by cargo feature. An authenticator then
commits to exactly the code it runs, and the kernel's SHA-512 over the executable
(39.4 cycles per byte, measured) covers 58–74 KB instead of several hundred. A binary
asked for a parameter set it was not built for exits with `UNSUPPORTED_PROFILE`.

### D5. RISC-V B extension
Contracts are compiled with `+zba,+zbb,+zbc,+zbs`. CKB-VM has implemented the B
extension since version 1; the kernel requires `data2` (VM version 2) anyway because it
uses spawn, and refuses `data1` (`kernel_referenced_by_data1_is_rejected`). Rotation
instructions cut SHA-2 and Keccak cycles substantially; the cycle figures in
`benchmarks/` are only valid for binaries built with these flags.

### D6. No-op transitions
A ROTATE or VERIFIER_UPGRADE whose successor differs only in sequence is accepted with
an empty enrollment set. The spec does not forbid it and it changes no authority.

### D7. The request envelope parser does not interpret slot, operation or key mode
§7 says the kernel reconstructs the header and adapters validate algorithm, profile and
key. Slot range and operation range are enforced by the kernel before a request is
built, not by `Request::parse`. Worth one sentence in the spec so nobody treats the
envelope parser as a defence. Pinned by
`envelope_parser_does_not_interpret_slot_operation_or_key_mode`.

## Guards that no test can isolate

Mutation testing (74 single-guard mutations of `crates/protocol`) left two survivors,
both redundant with an earlier check, kept as defence in depth:
`total > MAX_REQUEST_LEN` in `header_total_len` (the per-field bounds always fire first)
and the header-range comparison in `pending_wraps_active` (the body comparison already
implies it for two parsed states).

## Not implemented

- P-256 / WebAuthn adapter (Gate C03, optional in the handoff). Algorithm 1 is accepted
  in state layout only; no verifier binary exists, so no such authenticator can be used.
- Falcon IDs 0x301 / 0x302 reject, as the spec requires.
