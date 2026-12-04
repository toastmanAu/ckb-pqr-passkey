# Acceptance gates: evidence as of 2026-12-04

Status words: **PASS** = the listed tests ran and passed on the commit named below.
**PARTIAL** = some of the item is proven, the rest is named. **NOT DONE** = no evidence.
Nothing is marked on the strength of code existing.

Environment for every entry unless stated: commit on branch `main` (see `git log`),
Linux x86_64, rustc 1.95.0, ckb v0.210.0, Node 22.22, pinned as in `docs/PINS.md`.
All chain evidence is from a **local dev chain**. Nothing has been deployed to the
public testnet, so there are no chain links.

Commands:
- VM: `cargo test --release -p qa-vm-tests` (84 tests)
- Host: `cargo test -p qa-host -p qa-wasm` (191 host + 8 WASM API tests)
- Node: `scripts/devnet-tests.sh --test-threads=1` (6 tests, one of which runs 8 SDK tests)
- ACVP: `scripts/fetch-acvp.sh && cargo test --release -p qa-host --test acvp -- --ignored` (5 tests, 492 vectors)
- Model and vectors: `python3 -I formal/policy_model.py`, `python3 -I vectors/check_transcript.py`

## Gate A: kernel roles and chain behaviour

**A01 PASS.** One ELF, `data2`, two roles. `tests/vm/tests/roles.rs` (6):
role confusion both ways, `data1` reference, malformed args, unknown account, another
account's state. Malformed genesis: `genesis.rs` (15).

**A02 PASS.** `creation_id_binds_first_input`, `creation_id_binds_output_index`,
`duplicate_state_output_is_rejected`, `state_cell_cannot_be_destroyed`,
`sequence_must_increase_by_exactly_one`, `state_capacity_can_grow_but_never_shrink`,
`successor_must_keep_the_account_lock`. Sequence wrap: `SequenceExhausted` cases in
`crates/host/tests/transition_rules.rs`.

**A03 PASS.** `outputs_are_bound_by_the_signature`, `extra_witnesses_are_bound_by_the_signature`,
`other_group_witnesses_are_bound_exactly`, `non_group_input_witness_is_not_signed_by_this_account`,
`witness_args_none_and_some_empty_are_distinct`, `every_input_needs_a_witness_slot`,
`two_accounts_can_be_created_in_one_transaction`,
`creation_proofs_do_not_replay_into_another_transaction`,
`proofs_from_one_account_do_not_authorize_another`. Cross-network and cross-operation:
domain and operation are transcript fields; `vectors/check_transcript.py` recomputes
the roots independently and shows SPEND and ROTATE roots differ for the same transaction.

**A04 PASS on a dev chain.** `state_and_code_resolve_through_a_dep_group`,
`verifier_code_must_be_present_unique_and_match_both_hashes`,
`spend_requires_exactly_one_state_dep_and_no_state_input` (VM);
`pending_rotation_and_dependent_spends` (a spend against the old state is refused once a
rotation is in the pool or committed; a spend may depend on the unconfirmed successor)
and `reorg_returns_authority_to_the_previous_state` (real node).
`rotates the ML-DSA key; the old key stops working on chain` (SDK, node error 87).

**A05 PASS.** `tests/vm/tests/spawn.rs` (7): child exits 0 before reading, nonzero exit,
unsupported profile after a full read, spinning child, recursive spawn exhaustion, 16
sequential proofs without descriptor leak. Short writes by the kernel cannot be forced
from a test; the write loop is covered by review only.

## Gate B: parsing, policy, transitions

**B01 PASS.** `crates/host/tests/{state_rules,witness_rules,request_rules}.rs` (124 tests,
each asserting the exact error), `fuzz.rs` (8, with a non-vacuity check on generator
acceptance), handoff negative vectors in `vectors.rs` (13). A 74-mutation run of
`crates/protocol` left two survivors, both redundant guards (SPEC-AMENDMENTS).

**B02 PASS.** `the_security_floor_never_decreases`, `recovery_cannot_lower_the_floor`,
`rotation_needs_the_old_policy`, `one_family_alone_does_not_meet_the_dual_policy`,
`ineligible_and_unknown_slots_reject_even_with_enough_valid_proofs`,
`one_invalid_surplus_proof_rejects_the_whole_transaction`; `transition_rules.rs` (40).

**B03 PASS for the model, with stated limits.** `formal/policy_model.py`: 37,692 bounded
assertions. `policy_model.rs`: the Rust rules agree with the model on all 1,920
model-valid configurations (245,760 decisions), including that fewer broken PQ families
than the floor can never authorize. No forgeable verifier is in any release build
(CI checks the marker is absent from `build/testnet`). The model assumes honest family
labels and independent keys; it says nothing about cryptography.

**B04 PASS.** `no_asset_input_may_ride_along_with_a_transition`,
`state_capacity_can_grow_but_never_shrink`, `changed_slot_must_prove_possession_exactly`,
`an_authorization_proof_is_not_an_enrollment_proof`, `spend_carries_no_enrollment_proofs`,
`every_initial_slot_must_enroll`. Independent fee funding: every SDK transition is paid
by a separate wallet and the builder refuses if an account cell is among the inputs.

**B05 PASS on a dev chain.** VM: `recovery_init_cancel_roundtrip`,
`recovery_init_needs_recovery_keys_and_changes_nothing_else`,
`pending_state_blocks_rotation_upgrades_and_a_second_init`,
`recovery_finalize_installs_exactly_the_committed_state`,
`recovery_finalize_since_must_be_relative_blocks_at_least_delay`,
`a_spend_also_works_while_recovery_is_pending`. Node:
`recovery_delay_is_enforced_by_the_node` (refused before maturity, committed after) and
the SDK run `recovers with the independent keys after the on-chain delay`.

## Gate C: cryptography

**C01 PASS.** NIST ACVP on the adapter libraries: ML-DSA keyGen 75, sigVer 45 (9 valid,
36 invalid), SLH-DSA keyGen 120, sigVer 168 (24 valid, 144 invalid), sigGen 84.
Cross-library through the real adapters in CKB-VM (`tests/vm/tests/crosslib.rs`, 11):
keys and deterministic signatures byte-identical to `fips204` / `fips205`; foreign
deterministic and hedged signatures accepted; wrong context, pre-hash mode, other
message, bit flips, wrong key against the commitment, malformed and cross-parameter
proofs refused with the exact code. One mutation (commitment check removed from the
adapter) was killed by exactly the named test. Executable dual-hash mismatch:
`verifier_code_must_be_present_unique_and_match_both_hashes`.
Limits: ACVP runs on the host build, not in the VM; ACVP ML-DSA sigGen and all
pre-hash/internal groups are not run (the protocol does not use them).

**C02 PASS for what is listed in `benchmarks/README.md`.** Real-node cycles, sizes and
fees for create, spend and three rotations; VM figures for compact, balanced and high
profiles; native signing times. Not measured: cycles of the SDK-built policy upgrade and
finalize, fast and SHAKE suites on a node, anything on public testnet.

**C03 NOT DONE.** No P-256 / WebAuthn verifier exists. The handoff marks it optional.

## Gate D: SDK

**D01 PARTIAL.** SDK builds create, spend and every transition; 8 end-to-end tests on a
real node (`packages/account-sdk/e2e/devnet.e2e.ts`). Deterministic vectors
`vectors/v0.8.1/transcript.json` with an independent Python recomputation.
Testnet transactions: `deploy/testnet-proof.json` (create, spend, rotate, a refused
spend with the replaced key, sweep) and `deploy/testnet-upgrades-proof.json` (policy
upgrade, recovery start, cancel and delayed finalize, verifier replacement), built by
the same SDK. See F01 for what the verifier replacement does and does not show.

**D02 PARTIAL (local dev chain only).** In a real browser (Playwright, Chromium,
`apps/web-demo/e2e/wallet.spec.ts`, run by `scripts/web-e2e.sh`): vault creation,
two keys generated locally, creation gated on an exported backup and on funding,
CREATE with the 695 CKB state capacity shown before approval, deposit, SPEND with both
post-quantum keys, ROTATE, lock, wrong-password refusal, restore of the encrypted
backup in a fresh browser context showing the rotated account. Zero console errors
under the production CSP shape. The production build is checked for devnet paths, key
references, loopback addresses, source maps, analytics and CDNs
(`apps/web-demo/scripts/check-dist.mjs`).
A second browser test covers recovery on the dev chain: enable it, grant the everyday
keys the cancel permission (a second policy upgrade), start a recovery and cancel it.
Missing: all of it on public testnet; recovery finalize, fee-wallet send, QR and
"send everything" paths have no browser test; no telemetry audit beyond the dist check.

Vault access (added after the handoff, which specified a password only): the vault key
can come from a passkey through the WebAuthn PRF extension, so the device's biometrics
unlock it; a password vault remains available, and a locked vault can be deleted and
started again. `apps/web-demo/e2e/vault.spec.ts` (3 tests, Chromium with a virtual
authenticator): reset of a locked password vault; passkey create, lock, unlock, backup,
reset, restore with the passkey and restore of a password-protected copy; a passkey
without PRF is refused and no vault is stored. `src/vault/crypto.test.ts` covers the key
derivation and header binding. Not tested: any real phone or real platform authenticator.

**D03 NOT VERIFIED.** The migration lab route exists and its SDK steps (upgrade one key
per transaction to ML-DSA-87 then SLH-DSA-SHA2-256s, spend under the upgraded policy,
receipt building) pass against a real node in `apps/web-demo/tests/devnet`. The lab UI
itself has never been driven in a browser. F0/F1 classical stages are absent because no
P-256 verifier exists (C03), so the lab starts at a PQ account, not a legacy one.
Verifier replacement has run once on testnet (F01), to a copy of the same code under a
different hash; no independently built second verifier exists.

## Gate E: public application

**E01 PARTIAL.** Static hash-routed app; every route renders on desktop and a Pixel 7
viewport without console errors or horizontal overflow (`e2e/shell.spec.ts`).
Not done: physical mobile devices, Safari/Firefox, an accessibility audit, keyboard-only
run, browser tests of the public account and inspector views.

**E02 PARTIAL.** The app hashes the kernel and every listed verifier from the chain
before enabling anything. Browser test: the production build loads the live manifest,
verifies the code cells against `testnet.ckb.dev` and offers the wallet. No mainnet
switch exists. Not tested in a browser: any transaction on testnet, RPC failover,
custom RPC.

**E03 PARTIAL.** Lab negative demos are local protocol-core checks and are labelled as
such, not as node results; no forgeable verifier is in the release set (the deploy tool
refuses it); benchmark and inventory panels show the measured dev-chain figures. Not
browser-tested.

**E04 PARTIAL.** Contract build reproduced on a second host: CI run 47233101528 rebuilt
the 16 testnet binaries on a GitHub runner and they matched the recorded checksums (the
first run did not; see `docs/PINS.md`). That run also passed the host, VM, ACVP and
full-node jobs. CI pinned by commit SHA; dependencies pinned exactly. Not done: an
offline bundle, release signing, host migration test. CI does not run the browser
tests (`scripts/web-e2e.sh`).

## Gate F: release

**F01 PARTIAL.** Contracts deployed to the public testnet on 2026-12-04 from commit
`446cd39`: transaction `0x4c000f4794ac0b6399888464ef877393ecc2d00cfbf862fb8a7d16253e187491`, block 23,271,521, outputs 0 to 2 (kernel, ML-DSA-65,
SLH-DSA-SHA2-192s), 198,831 CKB, burned lock. Checked independently of the deploy tool:
each cell's data equals the local `build/testnet` binary byte for byte and matches the
recorded SHA-256 and SHA-512; the cells are live, have no type script, and their lock is
secp256k1 with an all-zero key hash. Before sending, the binaries were rebuilt from a
clean checkout and the kernel's compiled genesis hash was compared with block 0 of the
network.

Proof run on testnet (`deploy/testnet-proof.json`, script
`packages/account-sdk/testnet/proof.testnet.ts`), account
`28ecd4f8355d88d0e929c81212381fcb4111ff0f0c6944e530540fd44155136f`:

| Step | Transaction | Block | Cycles |
|---|---|---|---|
| Create (2 PQ keys) | `0xa193189627e9d9ac2cf72670ba221895c8d70832204989cc7260b89c0e2afeac` | 23,271,542 | 29,958,377 |
| Fund from a secp256k1 wallet | `0xe17e6b215b6cd26b62294342df970c29db2029b00448b8a695669efb0eaf1d4e` | 23,271,545 | 1,637,206 |
| Spend 100 CKB, both families | `0xfe882f90ecd9e5c4351953a4b9cf4756394ba1570626ebe7191614e71e8802d9` | 23,271,549 | 27,469,603 |
| Rotate the ML-DSA key | `0x3b2d33a1d58c193b05fb7e256788e51a2a82e172ed5f10180b73fd46fdf9ec1c` | 23,271,553 | 34,886,908 |
| Sweep with the new key | `0xcac6c78496aa1f6cf6ec6e858b48e18e0062fdd1f12c3d0225e318267cbfc32c` | 23,271,556 | 27,252,134 |

After the rotation the node refused a spend signed with the replaced key (kernel exit
87); a one-family spend was refused by the SDK before sending and was not sent to the
node.

Public URL: https://toastmanau.github.io/ckb-pqr-passkey/, published by
`.github/workflows/pages.yml`. Checked once in headless Chromium on 2026-12-04: the
site reports the manifest LIVE, offers the wallet after a vault is made, and its public
account view shows the proof account at sequence 1 with no console errors.

Through the published site (build `0.8.1+2dd159c012`, headless Chromium, script
`apps/web-demo/e2e-live/testnet.spec.ts`, evidence `deploy/testnet-browser-proof.json`):
vault, backup gate, CREATE in `0x73bdef64131220bd81e8233a9587fbde04c59a2cecccd10424fc5ff20868d22d`
(block 23,271,865), a 300 CKB deposit from the page's fee wallet, and a 100 CKB SPEND
signed in the page with both post-quantum keys in
`0x306363a449a58f3d2308b8e4399282ed0dc2f83553e0210a419e2cdfdab06672` (block 23,271,873,
28,031,931 cycles). No console errors. The fee wallet was funded from outside the page.

Recovery through the published site (build `0.8.1+eaa0e22e6b`, headless Chromium, script
`apps/web-demo/e2e-live/recovery.spec.ts`, evidence
`deploy/testnet-browser-recovery-proof.json`). The page built and signed every step; the
signing slots were read back from the node with the SDK, and every proof verified.

| Step | Transaction | Block | Proofs from slots |
|---|---|---|---|
| CREATE | `0xd30b4d1823fefbcd42e571568d0c0834e285422d1d5d8d1c5dd885fce6c808a8` | 23,274,006 | 1, 2 |
| POLICY_UPGRADE: enable recovery | `0x74edfed89aaa1b1f13bab959f97188407f86fd651acdbda870ac14047e59bfc2` | 23,274,010 | 1, 2, 3, 4 |
| POLICY_UPGRADE: everyday keys may cancel | `0xb4229b8dd5d6318d26af2534ff14bf708bdd30db6a2923db35dba9409449ad85` | 23,274,014 | 1, 2 (authorize and re-enrol) |
| RECOVERY_INIT | `0x4d0a58255bcce836c3d30c21ac1d48c54622ae597e817a35990ce6daa76c539d` | 23,274,019 | 3, 4 |
| RECOVERY_CANCEL | `0xfa27e544e5d05fce74a2671f9ea70c74b161a88897d17a9e46f247e812c21324` | 23,274,023 | 1, 2 |
| RECOVERY_INIT (second) | `0xa2e784d3f066a4311463464e48cdb8525958f755bd9cdcf5ac306802627c9ef1` | 23,274,027 | 3, 4 |
| RECOVERY_FINALIZE | `0x09be9535c6fb7a85d0eae33c93dc3bdb12552aa9421190df74157f08c4c47cbd` | 23,274,037 | 1, 2, 3, 4 |

The finalize button was disabled while the 6-block demo delay had not passed. No console
errors. An early finalize was not sent to the node from the page (the SDK run above did
that).

Rotation and restore through the published site (build `0.8.1+b5c8a744c0`, headless
Chromium, script `apps/web-demo/e2e-live/rotate-restore.spec.ts`, evidence
`deploy/testnet-browser-rotate-proof.json`). The backup taken after the new key was staged
was restored in a fresh browser profile sharing no storage with the first; the restored
vault then signed a spend, so the rotated key is in the backup and usable.

| Step | Transaction | Block | Proofs from slots |
|---|---|---|---|
| CREATE | `0xa5410af919521ea4f2ab1906771b14748590b3b923a8d184249934d85b8ba7d2` | 23,274,132 | 1, 2 |
| ROTATE slot 1 | `0xe22561035e589c451ca04ffa65dd565d66118d05e0729a5c9aad54c644731631` | 23,274,135 | 1, 2 authorize; new 1 enrols |
| Deposit 300 CKB (restored vault) | `0xaf3b377d3479816598704bfb116257ca1b8e6f8989341b1463e23ad9a67acc5f` | 23,274,140 | fee wallet |
| SPEND 100 CKB (restored vault) | `0xb02cac320f9ebee233459f40afa23365b47072380c978236b9dca515a6fb8c57` | 23,274,144 | 1, 2 |

No console errors. Not tested: that the backup from before the rotation can no longer
sign for slot 1, and restore through the passkey vault. Not done through the published
site: verifier upgrade, the migration lab, any browser other than Chromium, any physical
device.

Recovery and upgrade run on testnet (`deploy/testnet-upgrades-proof.json`, script
`packages/account-sdk/testnet/upgrades.testnet.ts`), account
`540533a4a45c3ff660546fd71ad16f5f14501c0dd0411455bee8f63ebff48918`:

| Step | Transaction | Block | Cycles |
|---|---|---|---|
| Create (2 PQ keys, no recovery) | `0x8cbc313a46ef7f5db5b8dd9bdb1ce8f12094c7b877414d57cf0345e8319d96f3` | 23,273,187 | 29,039,197 |
| Policy upgrade: add 2 recovery keys and a 12-block delay (4 proofs) | `0xb37c19f597078ad3966f5f3f78dc2ba0efecc7f435c2af9f95bc6a332a7db51a` | 23,273,192 | 50,896,369 |
| Recovery start (recovery keys) | `0x15b518381c2a39aed53e0d4d1b3c9154bc68124f74db719c7c55c3d2fcb9f798` | 23,273,195 | 28,691,952 |
| Recovery cancel | `0x7180958de7b90a248b9f1fd23f3881a2092b6a908b975c48624779fefe4a2af2` | 23,273,200 | 29,486,266 |
| Recovery start again | `0x4a9abbd56360e596bd1ea876df97b159eabc983fe86a32841a63eb514742baa9` | 23,273,204 | 29,342,505 |
| Recovery finalize: both everyday keys replaced | `0x534f1775b959b3ce31ecbcf2f233359299a12fa27fae296117ed5f74f7642913` | 23,273,217 | 52,143,638 |
| Deploy the replacement verifier cell | `0x24f133b4c1c0d0cfb5d03b78baacf16029d85a7a17ddf7a0c9862b2dddf186f1` | 23,273,220 | 1,652,640 |
| Verifier upgrade: slot 2 moves to the replacement | `0x6486df02674f44c51e7646826ccf5f75a2b4bce4ced1205c92f8d0a6fc4cd12a` | 23,273,225 | 48,256,012 |
| Fund from a secp256k1 wallet | `0x31cd431072f7e92b7dbcd816b2027e6e8df1a426b8c618fd43dc19c7d21335f7` | 23,273,228 | 1,635,701 |
| Spend, checked by the replacement verifier | `0x7c1583f4aea431e9b6bdc4ada17896803efb31097729b40f46a6baec24d50fa9` | 23,273,232 | 27,236,635 |

The finalize transaction was first sent in the block of the second recovery start and
the node refused it as immature; it committed 13 blocks after that start (delay 12).
After the recovery, a spend signed with the two replaced everyday keys was refused by
the node (kernel exit 87). Refused by the SDK before sending, never sent to the node:
a recovery start signed by the everyday keys, and a verifier upgrade that also changes
the key.

The replacement verifier is not a new implementation. It is the deployed
SLH-DSA-SHA2-192s binary with a text trailer appended (54,041 bytes, data hash
`0x0b374c9e6d438cd5a48c00b4d2fec7de63773217ebb21d8a9c50183a1da14068`), so it has a
different code hash and identical behaviour. The run shows that the kernel moves an
entry to new code under the same key and that later spends run the new code cell and
not the old one. It does not show a change of verifier logic. Its cell holds
54,102 CKB under the deploy key, not a burned lock, and is not in `deploy/testnet.json`;
the account above stops working if that cell is spent.

Recovery cancelled by the everyday keys on testnet (`deploy/testnet-cancel-proof.json`,
script `packages/account-sdk/testnet/cancel.testnet.ts`), account
`11e14763daa18cdf912784fdea04425102196c671a2c3706a17b162e804ec180`:

| Step | Transaction | Block | Cycles |
|---|---|---|---|
| Create (2 PQ keys, no recovery) | `0x8525c98278e6533efc64a1cc3544eea40906a7709c22e4bd2f4aee4d9007d44b` | 23,273,522 | 29,666,848 |
| Policy upgrade: enable recovery (2 recovery keys) | `0x00b19146465dbb6d709f7e5ac3c6df7bcb4b101253866d5a2680c2811f577934` | 23,273,527 | 51,179,522 |
| Policy upgrade: everyday keys gain the cancel permission | `0x5e2e727f2cd4c431b7f6acd58dc92bac9de2d88edc7cea3f464ed28b88212eae` | 23,273,532 | 51,742,853 |
| Recovery start (recovery keys) | `0x6a1838fe6a7243bf7185ee9604b797b40212e71e2a6ba86b92e4011783dcebee` | 23,273,535 | 29,069,259 |
| Recovery cancel, signed by the everyday keys only | `0x7acd4f884825d49bdd09dc3c853e77fcb9ae9bd4a68b25d7a78584df7db21099` | 23,273,540 | 29,392,263 |

The cancel transaction carries two valid proofs, from slots 1 and 2 (checked by reading
it back from the node). Refused by the SDK before sending, never sent to the node: a
creation whose keys already hold the cancel permission (error 38), and a recovery start
signed by the everyday keys after the grant.

Not done: the other 13 verifier binaries, an independently built second verifier,
a verifier upgrade through the web app on testnet, migration evidence, a signed
release.

**F02 NOT DONE.** No external audit. One internal adversarial review of the kernel
(2026-12-04) found a code-cache defect, fixed with regression tests in
`tests/vm/tests/review.rs`; its other findings are R15 to R17 in `docs/RISKS.md`.
