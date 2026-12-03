# CKB Quantum Account

A post-quantum, crypto-agile account for Nervos CKB. **Testnet reference
implementation: unaudited, not deployed, never for mainnet or real funds.**

One immutable program (the kernel) acts as both the lock on an account's cells and the
type script of a single state cell. The state cell lists the account's authenticators
and the policy each operation must satisfy. The default account needs two independent
post-quantum signatures for everything: ML-DSA-65 (lattice, FIPS 204) and
SLH-DSA-SHA2-192s (hash-based, FIPS 205). Keys, verifier code and policy can be changed
later without moving funds or changing the address; the number of distinct post-quantum
families required can never be lowered.

## Layout

| Path | What |
|---|---|
| `spec/` | Normative specification (handoff v0.8.1) |
| `contracts/account-kernel` | The kernel: lock role and state-type role in one ELF |
| `contracts/verifier-{mldsa,slhdsa}` | Signature verifiers the kernel spawns; one build per parameter set |
| `crates/protocol` | `no_std` parsers, rules and transcript shared by contracts and wallets |
| `crates/host`, `crates/wasm` | Signing and transaction-side logic; the same code compiled to WASM |
| `packages/account-sdk` | TypeScript SDK on CCC: create, spend, rotate, upgrade, recover; deploy tool |
| `apps/web-demo` | Static web app |
| `tests/vm`, `tests/devnet` | CKB-VM tests; tests against a real `ckb` node |
| `docs/` | Acceptance evidence, pins, spec amendments, risks |
| `benchmarks/` | Measured cycles, sizes, fees, timings |

## Build and test

```sh
scripts/build-contracts.sh test 7e577e577e577e577e577e577e577e577e577e577e577e577e577e577e577e57
cargo test -p qa-host -p qa-wasm                 # protocol rules, vectors, model, fuzz
cargo test --release -p qa-vm-tests              # real binaries in CKB-VM
scripts/fetch-acvp.sh && cargo test --release -p qa-host --test acvp -- --ignored
scripts/build-wasm.sh && pnpm install --frozen-lockfile
scripts/fetch-ckb.sh && scripts/devnet-tests.sh --test-threads=1   # real node + SDK e2e
scripts/bench.sh                                 # regenerate benchmarks/raw
```

Release binaries: `scripts/build-contracts.sh testnet <genesis hash>`; the result must
equal `deploy/testnet-binaries.SHA256SUMS`.

## Deploying to testnet

Nothing is deployed. `deploy/testnet.json` says `UNDEPLOYED_DO_NOT_USE` and the SDK and
web app refuse live use until that changes. To deploy (about 203,000 testnet CKB for
the default profile, locked in the code cells):

```sh
QA_DEPLOY_KEY=<funded testnet key> node packages/account-sdk/scripts/deploy.mjs \
  --build build/testnet --rpc https://testnet.ckb.dev --lock burn            # dry run
# add --broadcast to send; it verifies the live cells and writes deploy/testnet.json
```

## Read next

`docs/ACCEPTANCE.md` (what is proven and what is not), `docs/RISKS.md`,
`docs/SPEC-AMENDMENTS.md`, `benchmarks/README.md`.
