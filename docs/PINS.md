# Pinned toolchain and dependencies

Every version below is the one the recorded evidence was produced with. Change one and
the binary hashes in `deploy/testnet-binaries.SHA256SUMS` change with it.

| Component | Pin | Where |
|---|---|---|
| Rust | 1.95.0 | `rust-toolchain.toml` |
| Contract target | `riscv64imac-unknown-none-elf`, `+zba,+zbb,+zbc,+zbs` | `.cargo/config.toml` |
| ckb-std | =1.1.0 | `Cargo.toml` |
| ckb-testtool | =1.1.1 | `Cargo.toml` |
| ml-dsa (RustCrypto) | =0.1.2 | `Cargo.toml` |
| slh-dsa (RustCrypto) | =0.2.0-rc.5 (a release candidate) | `Cargo.toml` |
| sha2 | =0.11.3 | `Cargo.toml` |
| blake2b-ref | =0.3.1 | `Cargo.toml` |
| fips204, fips205 (tests only, second implementation) | =0.5.0 | `tests/vm/Cargo.toml` |
| All transitive Rust crates | `Cargo.lock`, builds use `--locked` | repo root |
| CKB node for full-node tests | v0.210.0 (2592ddf), tarball SHA-256 `68a94c19…472b27bdf` | `scripts/fetch-ckb.sh` |
| NIST ACVP vectors | usnistgov/ACVP-Server `c719d09b`, six files with SHA-256 | `scripts/fetch-acvp.sh` |
| wasm-pack / wasm-bindgen | 0.13.1 / =0.2.100 | `scripts/build-wasm.sh`, `crates/wasm/Cargo.toml` |
| Node / pnpm | 22.22 / 10.0.0 | `package.json` |
| @ckb-ccc/core | 1.24.0 (exact) | `packages/account-sdk/package.json` |
| JS dependencies | `pnpm-lock.yaml`, `save-exact`, `ignore-scripts=true` | `.npmrc` |

## Network constants

| Network | Genesis hash | Checked against |
|---|---|---|
| CKB testnet (Pudge) | `0x10639e0895502b5688a6be8cf69460d76541bfa4821629d86d62ba0aae3f9606` | `get_block_hash(0)` on testnet.ckb.dev and testnet.ckbapp.dev, and `ckb list-hashes -b` of the pinned v0.210.0 binary (2026-12-04) |
| Local dev chain | `0xcf98fca4b666f9312b7502be10df1c4b9f326355b752f64af114433bc58d1e76` | derived by `scripts/devnet-tests.sh` from the pinned `--ba-arg` and `--genesis-message` |

The genesis hash is compiled into the kernel (`QA_NETWORK_DOMAIN`), so the kernel binary
differs per network. Verifier adapters contain no network constant and are identical on
every network.

## Reproducible build

`scripts/build-contracts.sh testnet <genesis>` was run twice on 2026-12-04: once in the
working tree and once from `git archive HEAD` unpacked at a different path with a
separate `CARGO_TARGET_DIR`. All 16 binaries were byte-identical.

That test shared one cargo home and so missed a real defect: panic locations embedded
the builder's `~/.cargo` path, and the first CI run produced 16 different binaries.
Since commit `dd28017` the build script remaps that prefix to `/cargo`, and the testnet
checksums changed with it. CI run 47233101528 (GitHub `ubuntu-24.04` runner, a different
machine, user and home directory) rebuilt all 16 testnet binaries and they matched
`deploy/testnet-binaries.SHA256SUMS` and `SHA512SUMS`. Not yet tested: a different OS
or CPU architecture as the build host, or a build without network access.
