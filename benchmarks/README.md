# Benchmarks

Every number here is copied from `benchmarks/raw/*.txt`, which `scripts/bench.sh`
regenerates from real runs. Nothing is estimated. Run of 2026-12-03T19:11:53Z, commit
`4692d23`, rustc 1.95.0, Linux x86_64, Intel i7-14700KF (`raw/ENVIRONMENT.txt`).

The binaries were rebuilt after this run with host paths remapped (`docs/PINS.md`). Their
sizes are unchanged but their bytes are not, and these figures have not been regenerated
on the new binaries.

Limits that matter: the node's pool refuses a transaction above **70,000,000 cycles**
(`max_tx_verify_cycles`, CKB v0.210.0 default) and the minimum fee rate is 1,000
shannons per 1,000 bytes. The SDK pays 1,200.

## On a real CKB v0.210.0 node (local dev chain)

Balanced profile: ML-DSA-65 and SLH-DSA-SHA2-192s, both required. Cycles are the node's
own figure from `test_tx_pool_accept` or the committed transaction.

| Operation | PQ proofs | Cycles | Share of limit | Transaction bytes | Fee (shannons) |
|---|---|---|---|---|---|
| Create account (2 keys enroll) | 2 | 30,301,466 | 43% | 22,774 | 27,334 |
| Spend one cell | 2 | 28,258,185 | 40% | 21,938 | 26,477 ¹ |
| Rotate the ML-DSA key | 3 | 35,536,890 | 51% | 28,112 | 33,740 |
| Rotate the SLH-DSA key | 3 | 45,831,197 | 65% | 39,073 | not built by the SDK run |
| Rotate both keys at once | 4 | 51,125,306 | 73% | 44,347 | not built by the SDK run |
| Add two recovery keys (policy upgrade) | 4 | not recorded | | 44,797 | 53,762 |
| Recovery finalize, two new keys | 4 | not recorded | | 44,797 | 53,762 |

¹ SDK-built spend with a change output: 22,060 bytes.

The state cell of the default account is 554 bytes of data and occupies **695 CKB**.
Fees are a few ten-thousandths of a CKB; the cost that matters to a user is the locked
capacity.

Recovery timing (delay 6 blocks): INIT committed in block 28, FINALIZE first admitted to
the pool at tip 31, committed in block 35. See SPEC-AMENDMENTS F3.

## In CKB-VM via ckb-testtool

Same binaries, mock chain, no pool rules. Byte counts differ slightly from the node
runs because the test transactions have different funding inputs.

| Profile | Create cycles | Create bytes | Spend cycles | Spend bytes |
|---|---|---|---|---|
| Compact: ML-DSA-65 + SLH-DSA-SHA2-128s | 21,934,694 | 14,470 | 21,998,152 | 13,772 |
| Balanced: ML-DSA-65 + SLH-DSA-SHA2-192s | 27,442,987 | 22,854 | 27,930,393 | 22,140 |
| High: ML-DSA-87 + SLH-DSA-SHA2-256s | 37,676,735 | 38,396 | 38,456,058 | 37,666 |

Kernel overhead without real cryptography (forgeable test fixture, never in a release
build): create 1,688,041; spend 1,612,863 (one input) and 1,634,677 (three inputs);
rotate 1,936,891; a 16-proof spend 4,148,588. Hashing a verifier executable with SHA-512
costs about 39.4 cycles per byte, which is why each parameter set has its own binary.

## Signing side, native

Release build, one thread. "Sign from seed" includes re-deriving the key from its seed,
which is what a wallet holding only seeds does. Browser WASM is slower; the web app
measures that on the user's device.

| Parameter set | Keygen ms | Sign from seed ms | Verify ms | Proof bytes |
|---|---|---|---|---|
| ML-DSA-44 | 0.4 | 1.1 | 0.17 | 3,737 |
| ML-DSA-65 | 0.6 | 3.2 | 0.26 | 5,266 |
| ML-DSA-87 | 0.8 | 1.3 | 0.19 | 7,224 |
| SLH-DSA-SHA2-128s | 12.6 | 108.5 | 0.10 | 7,859 |
| SLH-DSA-SHA2-192s | 19.1 | 221.4 | 0.19 | 16,227 |
| SLH-DSA-SHA2-256s | 13.3 | 209.1 | 0.27 | 29,795 |

Single measurements, not averaged; treat the ML-DSA figures as order of magnitude.
Cycle counts move by up to a few percent between runs because signatures and funding
inputs differ; the tables show one run.

## Binary sizes (bytes)

account-kernel 70,312 · verifier-mldsa44 70,312 · mldsa65 74,408 · mldsa87 70,312 ·
slhdsa-sha2-128s 41,640 · sha2-192s 58,024 · sha2-256s 58,024 (all 12 SLH-DSA builds in
`raw/binary-sizes.txt`).

## Not measured

- Cycles for the SDK-built policy upgrade and recovery finalize (sizes and fees only).
- The fast ("f") SLH-DSA suites and the SHAKE suites on a node: they are built and
  hash-pinned but not deployed in the test environment.
- Anything on the public testnet: nothing is deployed there yet.
- Browser and mobile timings (measured live by the web app, not recorded here).
