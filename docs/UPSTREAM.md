# Upstream provenance record

Scope: provenance of two upstream CKB post-quantum lock repositories and of four candidate Rust
verification crates, recorded before any verification core is reused in the Quantum Account kernel.

- Inspection date: 2026-12-04 (local). All on-chain checks ran 2026-12-03 15:17-15:20 UTC.
- Method: `gh api`, read-only `git clone` (no build script or upstream code was executed),
  crates.io API and `.crate` tarballs, JSON-RPC over `curl` to `https://testnet.ckb.dev` and
  `https://mainnet.ckb.dev`, hashes computed locally with `python3 -I` / `hashlib`.
- Chain tips at check time: mainnet 21,170,801 (`chain: ckb`), testnet 23,266,967 (`chain: ckb_testnet`).
- "CKB data hash" below means `blake2b-256(data, person=b"ckb-default-hash")`, computed locally.
  "Type script hash" means the same hash over the molecule-serialised `Script`.
- Labels: **claimed** = stated by the upstream repo, not checked by me. **verified** = I recomputed
  it from chain data or source. **mismatch** = I checked it and it differs from the claim.
- Only the verification core is a reuse candidate. Upstream sighash / framing is described so it can
  be told apart from ours; it is not to be reused.

---

## 1. toastmanAu/ckb-mldsa-lock

### 1.1 Identity

| Item | Value |
|---|---|
| URL | https://github.com/toastmanAu/ckb-mldsa-lock |
| Default branch | `main` |
| HEAD | `7dc89c7f4d1e6c2f48116082e608f40358986c5c`, committed 2026-07-08T00:24:41Z ("feat: parameterize ML-DSA lock for 44/65/87 param sets") |
| Tags / releases | none (GitHub API returns empty lists for both) |
| `Cargo.lock` | not committed (`.gitignore` lists `Cargo.lock`) |

### 1.2 License

| Component | License | Source |
|---|---|---|
| Repo as a whole | README says "MIT". **No `LICENSE` file exists**; GitHub API reports `license: null` | README, `gh api` |
| `contracts/*/Cargo.toml`, `crates/*/Cargo.toml`, `sdk/js/package.json` | `MIT` (SPDX field) | manifests |
| RustCrypto `ml-dsa` (core of `mldsa-lock-v2-rust`) | `Apache-2.0 OR MIT` | `ml-dsa/Cargo.toml` at the pinned rev |
| `fips204` (core of `mldsa-lock-v2`) | `MIT OR Apache-2.0` | crates.io |
| `mldsa-native` (core of the deprecated v1 C lock) | `Apache-2.0 OR ISC OR MIT` for library files; test files carry other terms. GitHub reports `NOASSERTION` | upstream `LICENSE` |
| `fn-dsa-vrfy` (Falcon locks, out of scope here) | `Unlicense` | crates.io |

### 1.3 Verification cores, mode, framing

Four lock families exist in the repo. Facts below are from source at HEAD.

| Lock | Core | Version / pin | Mode as called |
|---|---|---|---|
| `mldsa-lock-v2-rust` | RustCrypto `ml-dsa` | git `https://github.com/RustCrypto/signatures` rev `66473ec` = `66473ecba8634591ccd58efbca0c4c9c7489c8a6` (2026-04-06). Crate version at that rev is `0.1.0-rc.8`; it is not a crates.io release | `VerifyingKey::verify_with_context(msg, ctx, sig)`: FIPS 204 final, pure ML-DSA.Verify (Algorithm 3) |
| `mldsa-lock-v2` | `fips204` | `0.4.6`, reached through a **path dependency outside the repo**: `../../../code/key-vault-wasm/crates/ckb-fips204-utils` | `Verifier::verify(message, sig, &[])`: FIPS 204 final, pure mode, **empty** context |
| `mldsa-lock` (v1, deprecated) | `pq-code-package/mldsa-native` (C) | submodule commit `b20a5b83b9a7a05a9b2e101a408d997d9eab6438` (2026-04-05). Submodule contents were not fetched or inspected | `verify(sig, msg, ctx, pk)`, pure mode with context |
| `falcon-lock-v2` | `fn-dsa-vrfy` | `0.3.0` (FIPS 206 draft) | out of scope |

Framing (theirs, not to be reused):

- **`mldsa-lock-v2-rust`**: `M` = 32-byte `blake2b-256` (personalisation `ckb-mldsa-msg`) over a
  "CighashAll" stream (tx hash, every input cell and its data, first group witness with the lock
  field excluded, remaining witnesses). `ctx` = `b"CKB-MLDSA-LOCK"` (14 bytes). The crate builds
  `M' = 0x00 || len(ctx) || ctx || M` internally. This is pure ML-DSA over an application-level
  digest, not HashML-DSA (no OID).
- **`mldsa-lock-v2`**: same 32-byte digest, but the lock builds
  `0x00 || 14 || "CKB-MLDSA-LOCK" || digest` itself (`build_fips204_final_message`) and then calls
  `fips204` verify with an empty context, which wraps again. The effective signed message is a
  48-byte string under pure mode with empty context. The repo's own `Cargo.toml` comment calls this
  "double-wraps (non-standard but self-consistent)". Signatures are not interchangeable with the
  `-rust` lock.
- **v1 C lock**: `msg = blake2b_256("CKB-MLDSA-LOCK" || tx_hash)`, `ctx = "CKB-MLDSA-LOCK"`. Covers
  `tx_hash` only; the source and README both record this as a known gap ("HIGH-1").
- Lock args (all v2): 37 bytes `[0x80, 0x01, 0x01, 0x01, flag, blake2b_256(pk)]`, pubkey hash
  personalisation `ckb-mldsa-sct`.

The `ckb-fips204-utils` crate that `mldsa-lock-v2` and `falcon-lock-v2` depend on is not in this
repo. The README places it at `quantumpurse/key-vault-wasm` branch `feat/mldsa65-cighash`. That
branch does not exist there (branches: `develop`, `main`). It exists at
`toastmanAu/key-vault-wasm`, branch head `5cc0c1e3cec71103dac9c5d0534ef3a693513803` (2026-04-07),
which is where I read `verifying.rs` and `message.rs`.

### 1.4 Parameter sets

ML-DSA-44, ML-DSA-65, ML-DSA-87 (one binary per set, param ids 60/61/62) in both v2 families.
v1 C lock: ML-DSA-65 as deployed; HEAD parameterises the build for 44/65/87. Falcon-512/1024
separately.

### 1.5 Audit claims

None. README: "**Testnet only.** Not audited. Do not use for real funds." `docs/trust-model.md`
and `docs/mainnet-readiness-checklist.md` list an external audit as an unchecked item. README
mentions a "core-dev review" that led to re-enabling `overflow-checks`; no reviewer, report or
commit is named.

### 1.6 Published cycle counts (claimed by README, not re-measured)

| Variant | "Session-10" table (overflow-checks on) | Top-of-README table |
|---|---:|---:|
| mldsa44-lock-v2-rust | 4.04M | 3.63M |
| mldsa65-lock-v2-rust | 6.15M | 5.56M |
| mldsa87-lock-v2-rust | 9.59M | 8.76M |
| mldsa65-lock-v2 (fips204) | 10.24M (`ckb-debugger`: `10236259`) | 10.2M |
| mldsa44 / mldsa87 -lock-v2 (fips204) | not given | "~8M" / "~12M", marked as estimates |
| falcon512 / falcon1024 | 1.16M / 2.13M | 1.09M / 1.97M |
| v1 C lock (`docs/benchmark-report.md`) | 4,761,611 | |

The two README tables disagree with each other; the README says the session-10 table is current.
Numbers are whole-script (their sighash stream included), single input, single output.

### 1.7 Deployment claims and independent verification

No mainnet deployment is claimed. All claims are testnet. README states `hash_type: "type"` for
every v2 variant.

Independently verified on 2026-12-03 via `https://testnet.ckb.dev` (`get_transaction`,
`get_live_cell` with data, `get_header`, indexer `get_cells` / `get_transactions`).

**Code hashes (README "v2 lock scripts" table).** For each, I recomputed the type script hash of
the cell output in the deploy transaction.

| Claim (README) | Independently verified? | Evidence |
|---|---|---|
| mldsa44-lock-v2 `0x1e9798b5545214d7c6bf9a23564847b671c40f3f91536608e7c2eadf782ba237` | hash verified; **no live cell** | type id args `0x49264d4d…d75399e8`; see "destroyed cells" below |
| mldsa65-lock-v2 `0xda3e5dc140c25b62ba0697fa83dc866e6c8e29eba4d9d91df5735bf4f06960a7` | hash verified; **no live cell** | type id args `0xece0f0e3…435915d7`; see below |
| mldsa87-lock-v2 `0x37dc2a33c484de9b2378a07f926e78083e53a0322bc05e78681bb47510607e15` | verified, live | `0x39b1c11e…f1f1:2` |
| mldsa44-lock-v2-rust `0x52acc41edd9218617e164555d99d2830292754c79370b61bee4e5f0e89d34756` | verified, live | `0x1074b1ac…0cb1:2` |
| mldsa65-lock-v2-rust `0xd70653f7fd51e173ec506b76081f37bf4acebb8a15dc79e6d4ad43ca4d3b78a4` | verified, live | `0x1074b1ac…0cb1:3` |
| mldsa87-lock-v2-rust `0x70021f94a11de672edd16bdb2f577cb2178cd8581080c951513e8650cfca033c` | verified, live | `0x1074b1ac…0cb1:4` |
| falcon512-lock-v2 `0xbf949c7980454296ca2d537471fd86b746f5fa86df50533644d10c9b06a2fbd4` | verified, live | `0x1074b1ac…0cb1:0` |
| falcon1024-lock-v2 `0xbf26aaceee7237aad36e984c04917dc0d94ee46d6a84965063509729716cfd10` | verified, live | `0x1074b1ac…0cb1:1` |
| v1 "type_id" `0x8984f4230ded4ac1f5efee2b67fef45fcda08bd6344c133a2f378e2f469d310d` | verified, live | `0xba4a6560…cba7:0` (full hash from git history, see below) |

**Live code cells as found on chain.** Every cell below has the Type ID type script and the lock
`{code_hash 0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8, hash_type type,
args 0xa776bf02d19cafa3749d906cc2c9ab1cf1e80ff7}` (secp256k1_blake160, single key), except v1.

| Cell | Out point | Size (bytes) | CKB data hash | sha256 |
|---|---|---:|---|---|
| mldsa44-lock-v2-rust | `0x1074b1ac79213c22b5e32a0fde44a858a47f9575c9f54006a1deb80d32070cb1:2` | 74,408 | `0xaff8f6b491f3f2563eb8d3076f0d66b5adf4679b8740e9d947a680f1492ce4a1` | `4a9395d57644f1a6c2079b32c59d4d0685847e43da0712dea0a410000695e81c` |
| mldsa65-lock-v2-rust | `…0cb1:3` | 78,504 | `0xb2062a5ce2c8b93e01ddbbfb773a56049ebe327441e079c8769eeda90a6bf6e5` | `dc808e54a1fb49b9d1249f0bddf2245dcc8f287c6c4457e0800f1c2dd9d122e9` |
| mldsa87-lock-v2-rust | `…0cb1:4` | 82,600 | `0xc0659d78b4ea41109a9502bf6abf27c28dd4e9d1f11cee1d70405360a85431e2` | `92ce059ea38a78c5af6fcb0f3178fb7493d2f89d3b96de8756f957faed00dd59` |
| falcon512-lock-v2 | `…0cb1:0` | 49,904 | `0x4f703c55772e2ef23760d419c351d1760619673d501cbef04f0599e8b0cbfdf6` | `a4d00339563cdd73a5bb3f96b8274b6847ae93a28a869498deb39ff19521d558` |
| falcon1024-lock-v2 | `…0cb1:1` | 49,904 | `0x9ccdb5c9955e70c51411b53adfa2791c5bb37a8794fc4ca635e1046426bee1a3` | `8c00ccdf0e2b6e143beb223aa69d8164eaac468d05aa8bb5663c4ab60bad52b2` |
| mldsa87-lock-v2 (fips204) | `0x39b1c11ed7ca2e4a0491c69d105ee07e5659e88109661d4b48f2ff39a45cf1f1:2` | 49,904 | `0x79ae9a29c7455ed91d5fd18c6ed48081aceecba6c88a43690a436ccee7064288` | `be78feaf8aa172c03eeb344b97a8cd241221e1e318ff8728d2225bd216e50ff6` |
| v1 mldsa-lock (C) | `0xba4a6560ef719b24d170bf678611b25b799c56e6a80f18ce9c79e9561085cba7:0` | 25,016 | `0x7dcb281583da642016be3a0a4a4d7d4c4d573df2ae10cd4fb4d1616d74007725` | `4564b464bf8b5d2cf47edb08f95624163b3f8079de6518dfc019c3c41013921b` |

sha512 of the same cells:

- mldsa44-rust: `8a2a60bc89f6a88964badfebd2ebbd3d3d91ec3fde029a835d6641194329a2f3f5fcfc8587afe25a3aee2fa5f430c655644d779358ab6067a05b7b1899cec91b`
- mldsa65-rust: `625a3ba4d2f1871494ea6514d16dc77a60413347b0cf7960be0a784570c3c4ba7d27c0c43731eee45d1c335e0fe6a504dd54ea86b5b58b8d6093669a7891ab42`
- mldsa87-rust: `b08b06ed342a89b702b1c2ecf88fa20651144b521646bee94890aac4c7d630a8ae04f00e8b1709f59f33fbbbf074a2ebaf4924be6b8fdf3aee929c04fec42b59`
- falcon512: `8b6f3292da13ec06cb9564fce754b7076bd05214cc637a154e7cd9adc6b5d0c73e49cbeaf85b964c38285e94c883248e364c94206c86e7e449e2da8c72a20efd`
- falcon1024: `90ed08a6938cefd96ef48061441017b903b3bbfde98f2236e7b79dce453ab965503d685cc6990aa773fce4c19bc767f43107e7462e2ce6e59872a89feab71d56`
- mldsa87-lock-v2: `a69f3f5293185e9250d0e2bb34a269459b83360007869544f0642347a5a380ff1993c3acc817c6d338c0f8d9988c996ab9ce889aa3e108c85fa83e0d6eadfc0e`
- v1: `51635912fd5656fbc64acd30e6bec8082a07e633cca69e30518a4f75d9491e7c0cd63a22a6083df9a40cad5a5ef1be621558a5121aa9877203081833f3a13e81`

For every live cell the bytes returned by `get_live_cell` were identical to the bytes in the
creating transaction, and the node-reported data hash equalled my recomputation.

**Who can change or destroy them.** All v2 cells: the single secp256k1 key with blake160
`0xa776bf02d19cafa3749d906cc2c9ab1cf1e80ff7`. Because the cells are referenced by Type ID
(`hash_type: type`), that key can replace the binary behind an unchanged `code_hash`, or destroy
the cell. The repo's `docs/trust-model.md` states the same. v1 cell: secp256k1 lock args
`0x98ecd69bb16e590486d6109bd129caf6b7ca02fe`; the repo claims that key is lost (not verifiable).

**Deploy transactions and other claims.**

| Claim | Source | Independently verified? | Evidence |
|---|---|---|---|
| Session-10 deploy tx `0x1074b1ac79213c22b5e32a0fde44a858a47f9575c9f54006a1deb80d32070cb1`, cells "falcon512 @ 0, falcon1024 @ 1, mldsa44-rust @ 2, mldsa65-rust @ 3, mldsa87-rust @ 4" | README | verified | committed; outputs 0-4 carry the matching type script hashes; inputs are `0x39b1c11e…:3..7` (in-place Type ID upgrade) |
| Same tx is in block "20,716,841" | README | **mismatch** | actual block 20,716,329 (2026-04-10T02:30:29Z) |
| Session-9 tx `0x39b1c11ed7ca2e4a0491c69d105ee07e5659e88109661d4b48f2ff39a45cf1f1`: "mldsa44-lock-v2 @ 0, mldsa65-lock-v2 @ 1, mldsa87-lock-v2 @ 2" | README | verified historically | committed, block 20,710,971 (2026-04-09T14:40:32Z), 9 outputs |
| "The 3 C-based mldsa-lock-v2 cells remain at the session-9 tx" | README | **mismatch** | only `:2` is live. `:0` and `:1` return `unknown` from `get_live_cell`; indexer shows them consumed (next row) |
| (not claimed) destroyed cells | chain | found | mldsa44-lock-v2 cell consumed as input 1 of `0x6c2239cb12ed1f73b323f4ce7ecd7c84e97a12b00c277fc618b1ee1495f1895d` (block 21,110,669, 2026-05-16). mldsa65-lock-v2 cell consumed as input 1 of `0x655c91d08f95df918bd1cdf4033b0afdf3a366d944a45be6e71eb6ecc8b188bc` (block 21,126,767, 2026-05-18). Neither transaction has an output with those Type ID args, and indexer `get_cells` returns 0 live cells for either type script. Under the Type ID rule the same args cannot be minted again, so code hashes `0x1e9798b5…` and `0xda3e5dc1…` currently resolve to no code cell |
| Session-4 tx `0xb1a05b5000cecdcb51a1518e96cb13d81a1b28cea21d861a64081430cb35ae88`, "mldsa44/65/87 @ 0/1/2", block "20,690,678" | README | tx and cells verified (now spent); block **mismatch** | actual block 20,690,422 (2026-04-07T16:59:39Z) |
| Session-7 tx `0x0e15396cff81e32b8abbcb37f9cbdce87b7edc60fc4150220c081bf85822bbc0`, falcon @ 0/1, block 20,691,215 | README | verified (cells now spent) | block 20,691,215 |
| 15 "proof of life" spend transactions with block numbers | README | verified (existence, block, cell dep) | all 15 are `committed` at exactly the stated blocks; each has one `code` cell dep pointing at the stated deploy cell; witness length = README witness-lock size + 20 bytes in every case |
| Those spends prove the stated cycle counts | README | not verified | RPC returned no cycle figure for committed transactions; I did not run `ckb-debugger` |
| `docs/trust-model.md` table of `data_hash` prefixes for 8 cells in `0x39b1c11e…` | trust-model.md | verified historically; **stale** | all 8 prefixes match the session-9 outputs. 7 of those 8 cells are no longer live (5 upgraded to `0x1074b1ac…` with different data hashes, 2 destroyed). The doc recommends pinning by data hash; only the mldsa87-lock-v2 hash still points at a live cell |
| trust-model.md labels the backends "fips204 (C)" and "pqclean (C)" | trust-model.md | contradicts source | `fips204` is a Rust crate; the Falcon lock uses `fn-dsa-vrfy` (Rust) |
| Built binary sizes "74,408 / 74,408 / 78,504 bytes" for the `-rust` locks | README build section | matches session-9 cells only | live session-10 cells are 74,408 / 78,504 / 82,600 bytes |
| Legacy v1 "deploy tx `0xba4a6560...`, block ~20,668,800" | README (truncated) | verified | full hash `0xba4a6560ef719b24d170bf678611b25b799c56e6a80f18ce9c79e9561085cba7` recovered from git history (commit `34e6ba3`); committed block 20,668,540 (2026-04-05T16:10:58Z); output 0 live |
| On-chain binaries were built from this source tree | implied | **not verifiable** | no tag, no committed `Cargo.lock`, no checksum file, no reproducible-build recipe, and one core dependency is an out-of-repo path dependency |

---

## 2. nervosnetwork/quantum-resistant-lock-script

### 2.1 Identity

| Item | Value |
|---|---|
| URL | https://github.com/nervosnetwork/quantum-resistant-lock-script (audit report links it as `cryptape/quantum-resistant-lock-script`) |
| Default branch | `main` |
| HEAD | `082c0a19ce4e0b2c0b00f7b46f423f59a30afc71`, committed 2026-02-04T00:46:30Z ("Add Testnet deployment info to README (#23)") |
| Tags / releases | none |
| Mainnet deployment commit | `df4f3a96cb77bc3103a8efa0db373bbdac6825d4` (2026-01-13, "chore: mainnet deployment (#16)") |
| `Cargo.lock`, `checksums.txt` | both committed; reproducible Docker build script present (not run) |

### 2.2 License

| Component | License | Source |
|---|---|---|
| Repo | `MIT` (Copyright (c) 2023 Cryptape) | `LICENSE`, GitHub API |
| `deps/sphincsplus` (C core of the deployed lock) | `(LicenseRef-SPHINCS-PLUS-Public-Domain OR CC0-1.0 OR 0BSD OR MIT-0) AND MIT` | submodule `LICENSE` |
| `fips205` (core of the Rust lock) | `MIT OR Apache-2.0` | crates.io |
| `deps/ckb-c-stdlib` | not inspected | |

### 2.3 Verification cores, mode, framing

Three implementations of the same lock; the README and `contracts/README.md` say the **pure C**
one is the one deployed.

| Lock | Core | Version / pin |
|---|---|---|
| `c-sphincs-all-in-one-lock` (deployed) | `sphincs/sphincsplus` reference C, `ref/` directory, `simple` thash | submodule commit `129b72c80e122a22a61f71b5d2b042770890ccee` (2024-04-15, branch `consistent-basew`, also contained in `bas/fips205`) |
| `sphincs-all-in-one-lock` (Rust) | `fips205` crate | `0.4.1` (`Cargo.lock` checksum `2f5626bf5534df4ebdbd2536465d7eaa8a9dc2cdeb7e036e0ecf291dcc80ffb6`), `default-features = false`, all 12 parameter features |
| `hybrid-sphincs-all-in-one-lock` | same C library, Rust glue | same submodule |

Other pins: `deps/ckb-c-stdlib` `7245b6268ef623f204501dc2beb6b3ae7d7b3cf4`; `ckb-std 0.17.1`.

Mode and framing (theirs, not to be reused):

- `M` = 32-byte `blake2b-256` (personalisation `ckb-sphincs+-msg`) over `CKB_TX_MESSAGE_ALL`
  (nervosnetwork/rfcs PR 446).
- FIPS 205 pure SLH-DSA with an **empty context**. The C root script prepends the two bytes
  `0x00 0x00` itself and hands the 34-byte result to the reference library's `crypto_sign_verify`;
  source comments say "Empty FIPS 205 context". The Rust lock passes the 32-byte digest to
  `fips205` `verify(message, sig, &[])`, which applies the same prefix internally.
- Lock args: 32-byte `blake2b-256` (personalisation `ckb-sphincs+-sct`) over a multisig
  configuration (nervosnetwork/rfcs PR 448); single-sig prefix `[0x80, 0x01, 0x01, 0x01, flag]`.
- Architecture: one root script plus 12 leaf scripts concatenated in one cell; the root uses
  `exec` or `spawn` to run the leaf for a parameter set.

FIPS 205 final conformance of the C core is claimed by the README ("based on NIST FIPS 205
standard"). The repo contains a `nist-vector-tester` and a fuzzing workflow that compares the C
and `fips205` implementations. I did not run either.

### 2.4 Parameter sets

All 12 FIPS 205 sets in one binary: SHA2 and SHAKE, 128/192/256, `s` and `f` (param ids 48-59).

### 2.5 Audit claims

| Claim | Source | Independently verified? | Evidence |
|---|---|---|---|
| "This project has been audited by ScaleBit" with link `https://scalebit.xyz/reports/20251216-Quantum-Resistant-Lock-Script-Final-Audit-Report.pdf` | README | report fetched and read | HTTP 200, 1,281,315 bytes, sha256 `1996f4e2b4518d0274f8d3d511b5986f129ae1fb252b173d31c84bdf0577d4a3`, 11 pages (I read pages 1-8) |
| Auditors, timeline | report | as stated in report | auditors "fishmen, jolyon"; Sun Oct 26 2025 - Fri Nov 21 2025; cover dated Nov 21 2025 |
| Audited commit | report | verified to exist | `74245405ee3bee9e2c9c75112556fd020ce6eeae` (2025-11-13) |
| Scope | report | verified against repo | eight files, all under `contracts/c-sphincs-all-in-one-lock/` (`ckb-sphincsplus.c`, `-leaf-lock.c`, `-root-lock.c`, `-common.h`, `ckb-sphincsplus.h`, `utils/ckb_tx_message_all.h`, `utils/witness_args_lazy_utils.h`, `utils/zero_escape_encoding.h`). The SHA-1 values printed in the report equal the SHA-1 of those files at the audited commit **and at HEAD** (all eight unchanged) |
| Findings | report | as stated in report | 1 issue: CSR-1 "DoS in `multisig_preliminary_check`", Minor, Acknowledged (not fixed) |

Outside the audit's file list: the `sphincsplus` C library itself, the Rust and hybrid locks, the
`fips205` crate, `ckb-fips205-utils`, and the build / merge tooling. The report language field is
"C". `checksums.txt` is unchanged between the audited commit and HEAD, and the submodule pins are
the same at both.

### 2.6 Published cycle counts (claimed by README, not re-measured)

Whole-script figures, "M stands for million" per README.

| | 128s | 128f | 192s | 192f | 256s | 256f |
|---|---:|---:|---:|---:|---:|---:|
| pubkey size | 32 | 32 | 48 | 48 | 64 | 64 |
| signature size | 7856 | 17088 | 16224 | 35664 | 29792 | 49856 |
| sha2 simple (C) | 11.5M | 32.2M | 17.6M | 49.4M | 25.7M | 49.7M |
| sha2 simple (Hybrid) | 11.6M | 34.5M | 18.5M | 49.4M | 25.7M | 49.0M |
| sha2 simple (Rust) | 21.9M | 59.2M | 31.5M | 87.1M | 45.3M | 92.6M |
| shake simple (C) | 20.5M | 60.4M | 31.7M | 91.9M | 46.5M | 91.5M |
| shake simple (Hybrid) | 20.8M | 62.0M | 31.7M | 89.9M | 48.1M | 92.4M |
| shake simple (Rust) | 37.6M | 111.6M | 53.3M | 156.6M | 76.5M | 157.6M |

`docs/performance.md` shows raw per-run figures consistent with the 128f row (C about 32-35M,
Rust about 58-65M). `contracts/README.md` gives binary sizes 206K (C), 224K (Rust), 277K (hybrid).

### 2.7 Deployment claims and independent verification

**Mainnet, claimed by README:**

| Parameter | Value |
|---|---|
| `code_hash` | `0x302d35982f865ebcbedb9a9360e40530ed32adb8e10b42fbbe70d8312ff7cedf` |
| `hash_type` | `type` |
| `tx_hash` | `0x4598d00df2f3dc8bc40eee38689a539c94f6cc3720b7a2a6746736daa60f500a` |
| `index` | `0x0` |
| `dep_type` | `code` |

Independently verified on 2026-12-03 via `https://mainnet.ckb.dev`:

| Claim | Source | Independently verified? | Evidence |
|---|---|---|---|
| tx / index exist | README | verified | `committed`, block 18,363,853, 2026-01-13T00:58:43Z |
| cell is live | implied | verified | `get_live_cell` status `live`; bytes identical to the creating transaction |
| `code_hash` with `hash_type: type` | README | verified | type script `{code_hash 0x00000000000000000000000000000000000000000000000000545950455f4944, hash_type type, args 0xf75c922a8abc94895eecf172b9efcea049f4a9f666f9be3c9f6494fa71c7c25b}`; recomputed type script hash = `0x302d35982f865ebcbedb9a9360e40530ed32adb8e10b42fbbe70d8312ff7cedf` |
| `data_hash` `0x49417a0ed39196e8d90d0088ca98bf6b881966ba1c2ea12160ca42141787565e` | `deployment/mainnet/info.json`, migration file | verified | recomputed CKB data hash is identical |
| binary is the reproducible-build artefact | `checksums.txt`, `verify.sh` | verified (hash equality only) | on-chain sha256 `59a4c25e6185f906ba379db530fc08c1e1f8aa23db2bcb265a6ab321a0d5b527` equals the `checksums.txt` entry for `build/release/c-sphincs-all-in-one-lock`. I did not rebuild |
| data size / capacity | info.json | verified | 211,296 bytes; capacity 211,422 CKB |
| sha512 (not claimed) | | computed | `43d80ed4f84ff3be26d9ebb16c94953dcb33cbe033774a8cec6a219e8cec09b12963ae96c4b4374305291ae3f5b24eb56264b419b29eb8968262f650332669d3` |
| cell is locked by a 3-of-5 multisig of five named addresses | `deployment/mainnet/README.md` | verified | lock `{code_hash 0x36c971b8d41fbd94aabca77dc75e826729ac98447b46f91e00796155dddb0d29, hash_type data1, args 0x6040e88e7d2b5f66c3adfe3777a94defb6d32fc3}`. I decoded the five addresses and recomputed `blake160(0x00 ‖ 0x00 ‖ 0x03 ‖ 0x05 ‖ five pubkey hashes)` = `0x6040e88e…32fc3`. A live mainnet cell with data hash `0x36c971b8…` exists (`0x3e27a1a247f2378dd609dbb2f29876350ac2898d22332dac64bfa22d1e5fa282:0`, 52,344 bytes) |
| the five addresses belong to the named people | deployment README | not verifiable | identity of key holders cannot be checked from chain |

Who can change or destroy it: any 3 of those 5 keys. The cell is Type ID referenced, so the
multisig can replace the binary while `code_hash` `0x302d3598…` stays the same; a consumer that
needs to detect that has to compare the dep cell's data hash, not the code hash.

**Testnet, claimed by README:**

| Parameter | Value |
|---|---|
| `code_hash` | `0x147ecbb5c5127d982ee1362d2c2bb4267803da2eb006d150e88af6caaa0a7eaf` |
| `hash_type` | `data1` |
| `tx_hash` | `0x631d9a6049fb1fc3790e89d9daf35abe535b5e754cd8c3404319319710f0b106` |
| `index` | `0x0` |
| `dep_type` | `code` |

Independently verified on 2026-12-03 via `https://testnet.ckb.dev`:

| Claim | Source | Independently verified? | Evidence |
|---|---|---|---|
| tx / index exist | README | verified | `committed`, block 19,249,395, 2025-11-25T04:57:42Z |
| cell is live | implied | verified | status `live`; bytes identical to the creating transaction |
| `code_hash` with `hash_type: data1` | README | verified | recomputed CKB data hash = `0x147ecbb5c5127d982ee1362d2c2bb4267803da2eb006d150e88af6caaa0a7eaf`; no type script |
| same binary as mainnet | not claimed | **different binary** | 216,544 bytes; sha256 `9736dd5de27f7cfe21fc590bcc405764c63823fd7a9d9c83916e583a041e2d67`; sha512 `20929faf8613c92fe9c931bdad521492ae3016c8ac9f3c05f21ff1b7f4029b6abc86943e5625b9c0ebda6ed0c22c0734231f2a4c2629098c30556daf3de1bd15`. This sha256 appears nowhere in the repo or its git history, so the source commit and build of the testnet binary are unknown. It predates the end of the audit window's deployment (mainnet build is 211,296 bytes) |
| lock / owner | not claimed | verified | lock `{code_hash 0x00…00 (32 zero bytes), hash_type type, args 0xc8328aabcd9b9e8e64fbc566c4385c3bdeb219d7}`. No script can have an all-zero type script hash in practice, so the cell cannot be unlocked: nobody can change or destroy it. Capacity 250,000 CKB |

---

## 3. Candidate verification crates

Facts from crates.io API, the published `.crate` tarballs, the RustSec advisory-db
(`rustsec/advisory-db` at `9afcb8773b181437b23d6cb3bed67e416adb0e66`, 2026-12-03) and the GitHub
advisory database, all read 2026-12-03. Nothing was compiled.

### 3.1 Facts

| | `ml-dsa` 0.1.2 | `slh-dsa` 0.1.0 | `slh-dsa` 0.2.0-rc.5 | `fips204` 0.5.0 | `fips205` 0.5.0 |
|---|---|---|---|---|---|
| Publisher | RustCrypto/signatures | RustCrypto/signatures | RustCrypto/signatures | integritychain | integritychain |
| Published | 2026-10-31 | 2024-08-18 | 2026-04-28 (pre-release) | 2026-10-23 | 2026-10-23 |
| License | `Apache-2.0 OR MIT` | `Apache-2.0 OR MIT` | `Apache-2.0 OR MIT` | `MIT OR Apache-2.0` | `MIT OR Apache-2.0` |
| MSRV | 1.87 | 1.75 | 1.85 | 1.85 | 1.85 |
| `.crate` sha256 | `6f6d49c3f3f0e10e18ca975ffda66f8da0ec36521c1d911adcbc521bf0743f5c` | `069c0368c5352eeea0134fa9bfd45feb28c5c5412719b2db81c12c784adb1aef` | `371c02fe34044d8866ddf7cb0e8204a87ef31a39f0408bed41c4253ea9dd61ed` | `a823e139c2d539b1b735d31cdce8b0b356671585eac3d54dec79d1d15052093b` | `4a5a5dcc490a93ad15deabf0534af8b2b6e9d20e01e8066f6fcba4da7e316100` |
| `no_std` | `#![no_std]`; `alloc` is an optional feature (on by default) | `#![cfg_attr(not(feature = "alloc"), no_std)]`: `no_std` only with default features off | `#![no_std]`; `alloc` optional (default on) | `#![no_std]`; README says no heap allocation | `#![no_std]`; README says no heap allocation |
| Unsafe policy in `lib.rs` | none declared | none declared | none declared | `#![deny(unsafe_code)]` | `#![deny(unsafe_code)]` |
| Pure-mode verify with context | `VerifyingKey::verify_with_context(M, ctx, sig) -> bool`, documented as FIPS 204 Algorithm 3. Also `verify_internal`, `verify_mu` | `VerifyingKey::try_verify_with_context(msg, ctx, sig)` | `VerifyingKey::try_verify_with_context(msg, ctx, sig)`, documented as FIPS 205 slh-verify | `Verifier::verify(message, sig, ctx) -> bool`; separate `hash_verify` for HashML-DSA | `Verifier::verify(message, sig, ctx) -> bool`; separate `hash_verify` for HashSLH-DSA |
| FIPS final | description says "FIPS-204 (final)" | changelog: "changes from FIP 205 Initial Public Draft -> FIPS 205 Final" | same | README: FIPS 204 | README: FIPS 205 |
| Parameter sets | 44 / 65 / 87 (generic types) | 12 sets | 12 sets | 44 / 65 / 87 (one feature each) | 12 sets (one feature each; feature names changed from `slh_dsa_*` in 0.4.1 to `slh-dsa-*` in 0.5.0) |
| Runtime dependencies | `crypto-common`, `ctutils`, `hybrid-array`, `module-lattice` 0.2.4, `shake`, `signature` 3; optional `pkcs8`, `const-oid`, `zeroize` | `digest`, `hmac`, `hybrid-array` 0.2.0-rc.8, `rand_core`, `sha2`, `sha3`, `signature` 2.3.0-pre.4, `typenum`, `zerocopy` 0.7 (two pre-release deps, `rand_core` not optional) | `const-oid`, `digest` 0.11, `hmac`, `hybrid-array`, `pkcs8`, `rand_core` 0.10, `sha2` 0.11, `sha3` 0.11, `signature` 3.0.0-rc.10, `typenum`, `zerocopy` 0.8 | `rand_core` 0.6.4, `sha3` 0.10.9, `zeroize` | `rand_core` 0.6.4, `sha2` 0.10.8, `sha3` 0.10.9, `zeroize` |
| Third-party audit | README: "has never been independently audited" | README: same sentence | README: same sentence | no audit statement in README; none found | no audit statement in README; none found |
| crates.io downloads | 7,198,908 | 1,840,912 (crate total) | | 1,749,132 | 904,470 |

Version note for `slh-dsa`: crates.io lists `0.1.0` (2024-08-18) as the highest stable version and
a later-published `0.0.3` (2025-04-10); `0.0.1` and `0.0.2` are yanked.

### 3.2 Advisories

| Crate | ID | Summary | Affected | Fixed |
|---|---|---|---|---|
| `ml-dsa` | RUSTSEC-2025-0144 = CVE-2026-22705 = GHSA-hcp2-x6j4-29j7 | Timing side channel in `decompose` during **signing** | `<= 0.1.0-rc.2` | `>= 0.1.0-rc.3` |
| `ml-dsa` | GHSA-5x2r-hc65-25f9 = CVE-2026-24850 (no RustSec file found) | **Verification** accepts signatures with repeated hint indices | `>= 0.0.4, < 0.1.0-rc.4` | `0.1.0-rc.4` |
| `ml-dsa` | GHSA-h37v-hp6w-2pp8 (no CVE, no RustSec file found) | `UseHint` off-by-two when `r0` equals zero (affects **verification**) | `<= 0.1.0-rc.4` | `0.1.0-rc.5` |
| `slh-dsa` | none found | | | |
| `fips204` | none found (RustSec, GitHub global, repo advisories) | | | |
| `fips205` | none found (RustSec, GitHub global, repo advisories) | | | |

Related facts:

- `ml-dsa` 0.1.2 is outside every affected range above. Its changelog also lists, under
  "Security", "Fixed constant time issues (#1386)" with no advisory ID that I could find, and under
  "Fixed", "Reject oversized contexts in `compute_mu` (#1489)".
- The rev pinned by `ckb-mldsa-lock` (`66473ec`, crate version `0.1.0-rc.8`) is after all three
  fixes and before the 0.1.2 changes.
- Transitive: `keccak` has RUSTSEC-2026-0012 (GHSA-3288-p39f-rqpv), unsoundness in the
  off-by-default ARMv8 `asm` backend, patched `>= 0.1.6`. `sha2` has RUSTSEC-2021-0100 (file exists;
  I did not read it). No RustSec directory exists for `module-lattice`, `hybrid-array`, `sha3` or
  `signature`.

### 3.3 Evidence of use on CKB-VM (from the two upstream repos, not from me)

- `ml-dsa` at rev `66473ec`: three testnet binaries built for `riscv64imac-unknown-none-elf` with
  `ckb-std 1.1` feature `dummy-atomic`; live cells verified in section 1.7.
- `fips204` 0.4.6: three testnet binaries; one still live.
- `fips205` 0.4.1: Rust lock in the Nervos repo with published cycle figures and a fuzzing setup
  comparing it against the C reference; not the deployed mainnet binary.
- `ml-dsa` 0.1.2, `fips204` 0.5.0, `fips205` 0.5.0 and either `slh-dsa` version: I found no evidence
  of a CKB-VM build of these exact versions.
- `ckb-mldsa-lock` documents that CKB-VM does not implement the RISC-V A extension, so a
  `riscv64imac` build needs `-C target-feature=-a` or `ckb-std`'s `dummy-atomic`.

### 3.4 Recommendation (opinion, separate from the facts above)

**ML-DSA adapter: `ml-dsa` 0.1.2, exact-pinned, with `fips204` 0.5.0 as a host-side differential
oracle.**

- It is now a stable crates.io release, so the git-rev pin the upstream lock needed is unnecessary.
- It exposes pure-mode verify with a context directly, which is the call the kernel needs.
- The upstream lock's published figures put it at roughly 40-45% fewer cycles than `fips204` on
  CKB-VM (claimed, not re-measured, and measured on rc.8 / 0.4.6 rather than on the current
  versions).
- The cost is its history: two of its three 2026 advisories were verification-correctness bugs in
  release candidates, and it has never been independently audited. Both are fixed in 0.1.2, but
  that record is the reason not to trust it alone. I would gate the adapter on NIST ACVP sigVer
  vectors run against the riscv binary and on agreement with `fips204` over a random and a
  malformed-signature corpus.
- If cycle cost turns out not to matter, `fips204` 0.5.0 is the lower-surface choice: no advisories,
  `deny(unsafe_code)`, no allocation, three small dependencies. It is equally unaudited and has a
  single maintainer organisation.

**SLH-DSA adapter: `fips205` 0.5.0.**

- It is stable, `no_std` without feature juggling, allocation-free, `deny(unsafe_code)`, covers all
  12 sets behind per-set features, and has no advisories.
- Its predecessor 0.4.1 is the only Rust SLH-DSA core with CKB-VM cycle figures and with
  differential fuzzing against the reference C code.
- `slh-dsa` is the weaker option today: 0.1.0 is from 2024, links `std` unless default features are
  disabled, and depends on two pre-release crates; 0.2.0 is still a release candidate.
- Constraint to plan around: by the Nervos README's figures the Rust core costs about 1.8-1.9x the C
  core. Assuming a 70M-cycle per-transaction limit (the figure the `ckb-mldsa-lock` README budgets
  against; I did not confirm the node setting), that leaves SHA2-128s/128f/192s/256s and SHAKE-128s/192s
  for a single signature and rules out the rest. If the `f` sets or SHAKE-256s are required, the only
  core with those numbers under the limit is the `sphincsplus` C reference at `129b72c`, which is
  also the only core behind an audited (glue-code-only) mainnet deployment.

In both cases: record the `.crate` sha256 above in the lockfile review, re-measure cycles on the
exact pinned versions, and treat upstream cycle figures as claims until then.

---

## 4. Unverified / could not check

- Whether any on-chain binary of `ckb-mldsa-lock` was built from the repo source: no reproducible
  build, no committed `Cargo.lock`, no checksums, and `mldsa-lock-v2` depends on a crate outside the
  repo.
- Whether the mainnet Nervos binary rebuilds byte-identically from the audited commit: I compared
  hashes with `checksums.txt` only and did not run the Docker build.
- Source commit and build of the Nervos **testnet** binary (sha256 `9736dd5d…`): not recorded
  anywhere in the repo.
- All cycle counts in both repos: none re-measured; RPC returned no cycle data for committed
  transactions.
- FIPS 204 / FIPS 205 conformance of any core: no KAT or ACVP vectors were run by me.
- Contents of the `mldsa-native` submodule at `b20a5b83` (not fetched) and of `deps/ckb-c-stdlib`.
- Pages 9-11 of the ScaleBit report (I read 1-8). The report filename is dated 2025-12-16 while its
  cover is dated 2025-11-21; I did not establish why.
- Identity of the five mainnet multisig key holders, and the claim that the `ckb-mldsa-lock` v1
  deploy key is lost.
- The "core-dev review" mentioned in the `ckb-mldsa-lock` README: no reviewer, scope or artefact
  found.
- Why the mldsa44-lock-v2 and mldsa65-lock-v2 testnet code cells were consumed in May 2026; I only
  established that they were and that no successor cell exists.
- That `0x36c971b8…` is specifically the "multisig v2" system script: I confirmed a live mainnet
  cell with that data hash and that the lock args match a 3-of-5 over the five addresses, and relied
  on the repo's `verify.sh` reference for the script's identity.
- Advisories for transitive crates other than those named in section 3.2 (`shake`, `ctutils`,
  `crypto-common`, `typenum`, `zerocopy`, `hmac`, `digest`, `rand_core`, `zeroize`, `pkcs8`,
  `const-oid`).
- Whether RustSec holds entries for GHSA-5x2r-hc65-25f9 and GHSA-h37v-hp6w-2pp8 under another path;
  the `crates/ml-dsa` directory contained one file.
- Buildability of any candidate crate for `riscv64imac-unknown-none-elf`: nothing was compiled.
- Raw RPC outputs are not stored in this repo (single-file constraint); every value needed to repeat
  a check is quoted above.
