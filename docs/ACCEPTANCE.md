# Acceptance gates — all unchecked until implementation evidence

For each, record test name, source commit, exact environment, command, result and artifact or chain link. No tests may be marked passed merely by presence of code.

- [ ] A01 Shared immutable ELF actual data2 roles; reject mismatched type, lock, args, foreign state, role confusion and malformed genesis.
- [ ] A02 Singleton genesis creation ID exact packed input+output index; no duplicate state/destruction, sequence wrap, capacity reduction or lock/type change.
- [ ] A03 Actual native RawTransaction bytes and canonical WitnessArgs Some(empty) vs None; missing/extra witnesses, multi-group signing, multiple creations and replay across account/network/op.
- [ ] A04 Resolved dep groups, duplicate state/code, stale/dead state, same-block ordering and reorg behavior on pinned full node; no old-state spend after effective rotation.
- [ ] A05 Real spawn FD ownership, exact length/EOF, partial writes, early exit, wait failures, nesting and exhaustion; all errors fail closed.
- [ ] B01 Every header/length/count/flag/reserved/ordering mutation, arithmetic overflow, truncated/oversized data; fuzz bounded parser.
- [ ] B02 All operations satisfy floor; downgrade attempts fail including recovery; old policy must authorize change; duplicates and ineligible slots reject.
- [ ] B03 Mock entire ECC/lattice/hash family compromised, ensure dual-PQ remains protected, no fake production verifier; model independent labels and key assumptions explicitly.
- [ ] B04 No mixed state/asset inputs in group; no state capacity drain; independent fee funding; new/changed entries must prove possession, no extra/missing proofs.
- [ ] B05 Recovery initiation, immutable proposal, exact final bytes, fresh recovery auth, actual relative maturity, cancel, pending spend, no concurrent upgrade; actual node tests before/at maturity.
- [ ] C01 FIPS204/205 pure-mode real KATs, cross-library verification, incorrect context/prehash and malformed keys/signatures rejected, executable dual hash mismatch rejected.
- [ ] C02 Benchmark actual signing times, VM cycles, witness bytes, fees, genesis/rotation/recovery multi-proof constraints; validate balanced/high/compact profiles.
- [ ] C03 Optional WebAuthn strict JSON/DER/flags/origin/RP/challenge and real mobile Safari/Chromium fixtures; no silent fallback.
- [ ] D01 Reusable SDK and deterministic independent transcript/proof vectors; valid actual testnet transactions and negative VM fixtures.
- [ ] D02 Real default dual-PQ creation/funding/spend, correct capacity/fee UX and encrypted backup restore; independent keys generated locally; no secret URL/log/telemetry.
- [ ] D03 Separate legacy migration lab F0→F1→F2, full original lock and funded outpoint preserved, final spend of original cell under PQ; verifier replacement same identity; shareable JSON receipt.
- [ ] E01 Modern responsive public Pages GUI, accessibility, mobile physical tests, hash routes, shareable public account/tx inspector without vault.
- [ ] E02 Verify genesis/deployed code, browser CORS/failover/custom RPC, real confirmation state; missing manifest fails closed; no mainnet or fake live data.
- [ ] E03 Attack simulation distinguished from actual VM/RPC rejection, no public forged verifier, no invalid broadcast spam; inventory and measured benchmark panels.
- [ ] E04 Reproducible bundled offline artifact, pinned CI/actions/deps, independent release verification, key backup and host migration tested.
- [ ] F01 Actual deployed outpoints/hashes/tx evidence and public Pages URL; documented source/license/audit scope, unresolved risk register.
- [ ] F02 Independent security review before mainnet (mainnet out of scope for handoff).
