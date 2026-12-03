# qa-host integration tests

Host-side tests of the `qa-protocol` crate (the `no_std` parsers, transcripts and
transition kernel linked into the on-chain contracts) against
`spec/CONSENSUS.md` and `spec/WIRE-FORMATS.md` v0.8.1.

## Run

```bash
cargo test -p qa-host                       # everything (about 10 s in a debug build)
cargo test -p qa-host --test state_rules    # one file
cargo test -p qa-host --test fuzz -- --nocapture   # also prints generator acceptance rates
cargo test -p qa-protocol                   # the protocol crate's own unit tests
```

Do not pass `--locked`. Nothing here builds a RISC-V target or needs the contract
binaries.

## Files

| File | Rule family pinned |
|---|---|
| `common/mod.rs` | Not a test. Raw serializers (`RawState`, `RawEntry`, `RawPolicy`, `RawFloor`, `RawPending`) written independently of `qa_host::spec`, with every field free and every dependent count/length recomputed unless explicitly overridden. |
| `vectors.rs` | Bundled handoff vectors (`vectors/handoff`). `state-balanced.bin`, `witness-spend-STRUCTURAL.bin` and `abi-request-STRUCTURAL.bin` are rebuilt byte for byte and parsed; every `negative-*.bin` is rejected with the error of the rule its mutated offset belongs to; each negative is checked to be the advertised one-byte mutation; all files match `manifest.json` sha256; the TLV framing example and its SHA-512; `FieldHasher` framing refusals. |
| `state_rules.rs` | `State::parse`: CONSENSUS §4, §10 and the WIRE-FORMATS state header, floor, authenticator entry, policy and pending tables. Header fields, counts, section lengths and boundaries, size limit, truncation at every length, recovery configuration, floor, entry fields, P-256 / ML-DSA-44,65,87 / SLH (all 12 suites) layouts, reserved and custom algorithm IDs, family labels, key uniqueness, policy set and order, requirements, floor vs policies, satisfiability by eligible slots, pending record. |
| `witness_rules.rs` | `Witness::parse` (AccountWitnessV2 header, counts, proof entries, section lengths, 262144 limit, truncation at every length), `WitnessArgsView` (canonical three-field table, BytesOpt, None vs Some(empty), the stripped "lock = Some(empty)" signing form), and the Molecule `Script` table plus role dispatch of CONSENSUS §2. |
| `request_rules.rs` | VerifierRequestV2: `build_header` / `header_total_len` / `Request::parse` round trip and every refusal; ML-DSA and SLH-DSA proof layouts (`proofs.rs`), including proofs from the real signers. |
| `transition_rules.rs` | CONSENSUS §5: `check_transition` for operations 2..7 over a mutation matrix (what ROTATE, VERIFIER_UPGRADE, POLICY_UPGRADE, RECOVERY_INIT / CANCEL / FINALIZE may change, and exactly which slots must enroll), floor monotonicity, sequence +1 and no wrap, status requirements, recovery commitment; `operation_allowed`; `check_authorization` (unknown, ineligible, unsorted, weight, distinct PQ, explicit family); `check_state_since`; `genesis_enrollment`. |
| `policy_model.rs` | Port of `formal/policy_model.py`. The Python predicates are the oracle; real serialized states go through the real `State::parse`, `check_authorization` and `check_transition` for every abstract policy, floor and compromised-family subset (1920 valid configurations, 245,760 authorization decisions, 55,296 of them instances of the "fewer broken PQ families than the floor cannot authorize" property), plus the legacy / transition / dual / future migrations and downgrades. |
| `fuzz.rs` | proptest: no parser panics on arbitrary bytes, on valid encodings with 1..=8 byte mutations / truncation / extension, or on field-by-field generated states; parsing is deterministic; an accepted buffer is exactly as long as its total field; accepted states keep their invariants and never panic the transition and authorization functions. Includes a non-vacuity check on the generators. 2000 cases per property. |

## Conventions

- Every negative test asserts the exact `qa_protocol::Error` variant, after asserting
  that the unmutated baseline is accepted.
- A mutation changes one field; counts and lengths that depend on it are recomputed,
  so no earlier guard can reject in place of the rule under test. Where two guards are
  genuinely redundant (the mutated bytes would be refused by another rule too), a
  comment at the case says which one the parser reports and why.
- The request and proof parsers have a single error variant each, so there the
  isolation is structural only (one field changed, body resized with it); see the
  header comment of `request_rules.rs`.
- A test that is correct per the spec but fails against the implementation is kept
  and marked `#[ignore = "SPEC DIVERGENCE: ..."]`, never weakened. There are currently
  none.

## Not testable from the host crates

These rules live in the kernel (`contracts/account-kernel`) or need a VM / node, and
are out of reach of `qa-protocol` + `qa-host`:

- which operation may carry which proof sections (`UnexpectedProofs`), witness
  sequence == state sequence (`SequenceMismatch`), enrollment proofs == required set
  (`EnrollmentSetMismatch`);
- script group shape, role confusion, state cell counting, capacity, state resolution
  through cell deps, creation ID against the real first input;
- RawTransaction extraction, witness collections (transcript tags 10..12) over a real
  transaction, verifier dep resolution and spawn;
- `since` maturity as enforced by a node.
