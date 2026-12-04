# Risk register and cryptographic inventory

Status of this repository: **testnet reference implementation, unaudited, not deployed.**
Nothing here is suitable for mainnet or for funds anyone cares about.

## Open risks

| # | Risk | Why it matters | Current mitigation | What would close it |
|---|---|---|---|---|
| R1 | No independent security review | The kernel decides who can spend. Tests and an internal adversarial review are not an audit. | 84 CKB-VM tests with exact exit codes, 190 host rule tests, 74-mutation run, full-node tests. | External audit of `contracts/` and `crates/protocol` (acceptance F02). |
| R2 | `slh-dsa` 0.2.0-rc.5 is a release candidate | The hash-based verifier is pre-1.0 code. | Byte-identical signatures against `fips205`, NIST ACVP keyGen/sigVer/sigGen pass, exact pin. | A stable upstream release, re-pinned and re-tested. |
| R3 | `ml-dsa` 0.1.2 is young and unaudited to our knowledge | Same, for the lattice verifier. | Byte-identical against `fips204`, ACVP keyGen/sigVer pass. | Upstream audit or a second on-chain implementation. |
| R4 | Both PQ families run on one kernel and one hash function per role | A kernel bug or a SHA-512 / BLAKE2b break defeats both families at once. "Dual PQ" protects against a break of one signature family only. | Stated in the UI and here. | Out of scope for this design. |
| R5 | Signing is not constant-time reviewed, and runs in browser WASM | Side channels on the user's device. | Keys never leave the device; no claim of side-channel resistance is made. | Review of the signing path; hardware-backed keys. |
| R6 | Browser vault | A compromised origin, extension or device reads the keys after unlock. | Argon2id + AES-256-GCM at rest, auto-lock, no secrets in URLs or logs, static site with no third-party scripts. | Hardware authenticators; reproducible, hash-verified site bundles. |
| R7 | Code cells can be consumed if deployed under a spendable lock | Accounts reference verifier code by cell; a consumed code cell stops every account using it until someone redeploys the same bytes. | Deploy tool offers a burned lock; binaries are reproducible so anyone can redeploy; data hash stays the same. | Done for the testnet deployment: the three code cells are under the burned lock. |
| R8 | Loss of keys without recovery configured | Funds are unrecoverable by design: there is no admin and no bypass. | Mandatory encrypted backup before creation; recovery keys can be added later. | User practice. |
| R9 | Recovery keys are as powerful as the account after the delay | Whoever holds them can take over once the delay passes unless the owner cancels. | Delay enforced by consensus; recovery must meet the same PQ floor. The recovery keys can always cancel. The everyday keys can cancel only after a second policy upgrade grants them that permission (capabilities 0x6b): it cannot be set at creation, since a capability is valid only for an enabled operation, and it cannot ride in the transaction that enables recovery, since that would be six proofs. The web app prompts for this step. Until it is done the everyday keys can still spend while a recovery is pending. Consequence of granting it: whoever holds the everyday keys can cancel every recovery, so recovery helps after lost keys, not reliably after stolen ones. | Monitoring that alerts the owner to a pending recovery (not built). |
| R10 | Reproducibility shown on two Linux x86-64 hosts only | Another OS or CPU architecture as build host might produce different binaries. | CI rebuilds the testnet binaries and compares them with the recorded checksums on every push; host paths are remapped; toolchain and lockfile pinned. | Rebuild on a different OS and architecture, and offline. |
| R11 | Nodes and indexers can lie or omit | A wallet could be shown a false balance or an old state. | SDK proves every input cell from its source transaction hash, verifies code cells by hash, caps fees; liveness still comes from the node. | Light-client verification (not built). |
| R12 | Public testnet behaviour not yet exercised | Everything was run on a local v0.210.0 dev chain. Faucet limits, public RPC CORS and indexer lag are untested. | Same node software and consensus rules as testnet. | Testnet deployment and the same end-to-end run there. |
| R13 | Limits found by measurement (SPEC-AMENDMENTS F1, F2) | Creation above 32 KiB of proofs and operations above about four PQ proofs are refused by the network. | SDK refuses early with the reason; flows are staged. | Spec revision. |
| R14 | Formal model covers policy and floor only | Transaction-level properties rest on tests, not proof. | Differential test of the Rust rules against the model on all 1,920 model-valid configurations. | A model of the state machine and transcript. |
| R15 | A valid policy can need more proofs than a relayable transaction holds | About four PQ proofs fit under the 70M-cycle pool limit. A threshold-only POLICY_UPGRADE that demands more freezes the account for normal relay, including the upgrade that would undo it. | None in the kernel. The SDK does not check it yet. | SDK refusal of any policy without a signer set that fits the measured limit. |
| R16 | Deposits before creation is final can be lost | The account id derives from the first input of the creation transaction. If that transaction is reorged out and the input spent elsewhere, cells already sent to the address are unspendable. | The app shows the address only for an account whose state cell it found on chain; it does not wait for a confirmation depth. | A confirmation threshold before showing a receive address; input 0 owned by the account owner. |
| R17 | VERIFIER_UPGRADE authority is full control of the slots it touches | The possession proof for a changed entry is checked by the new code, so an accept-all verifier passes it. | By specification: authorizing code is trusting it. | Keep the op-6 policy at least as strong as op 7; UI must not present that proof as evidence about the key. |
| R18 | Web app is largely untested | Create, spend, rotate and restore are tested in a browser on a local chain; create, deposit, spend and the recovery flow (enable, grant cancel, start, cancel, finalize), rotation and restore from backup once each through the published site on testnet. The migration lab and the inspector are not, and only Chromium was used. | Typecheck, 29 unit tests, 9 SDK tests on a node. | Browser tests per route; accessibility and device testing. |
| R19 | Passkey vaults depend on one passkey | A vault made with a passkey opens only with that passkey, on this site. A deleted passkey, a device that does not sync it, or a browser without the WebAuthn PRF extension locks the vault out for good. The passkey does not sign transactions; it only releases the vault key, so a compromised page still reads the keys after unlock (R6). | The app refuses to make a vault with a passkey that returns no PRF secret, offers a password-protected backup copy, and has a reset that deletes a vault that cannot be opened. | Require the password-protected copy before the first transaction; test on physical iOS and Android devices; an on-chain P-256/WebAuthn verifier if the passkey itself should authorize. |

## Cryptographic inventory

| Purpose | Primitive | Standard | Implementation | Where |
|---|---|---|---|---|
| Lattice signatures | ML-DSA-44 / 65 / 87, pure mode, empty context | FIPS 204 | RustCrypto `ml-dsa` 0.1.2 | `contracts/verifier-mldsa`, `crates/host` |
| Hash-based signatures | SLH-DSA, 12 parameter sets, pure mode, empty context | FIPS 205 | RustCrypto `slh-dsa` 0.2.0-rc.5 | `contracts/verifier-slhdsa`, `crates/host` |
| Transcript and commitments (H512) | SHA-512 | FIPS 180-4 | RustCrypto `sha2` 0.11.3 | `crates/protocol/src/transcript.rs` |
| Script and cell identity (H256) | BLAKE2b-256, personalization `ckb-default-hash` | RFC 7693 | `blake2b-ref` 0.3.1, CKB itself | `crates/protocol/src/script.rs` |
| Vault key derivation | Argon2id | RFC 9106 | `hash-wasm` | web app |
| Vault encryption | AES-256-GCM, 96-bit random nonce | SP 800-38D | WebCrypto | web app |
| Fee wallet | secp256k1 ECDSA (CKB system lock) | SEC 2 | `@ckb-ccc/core` | SDK, web app |

Sizes (public key / signature bytes): ML-DSA 1312/2420, 1952/3309, 2592/4627. SLH-DSA
128s 32/7856, 128f 32/17088, 192s 48/16224, 192f 48/35664, 256s 64/29792, 256f 64/49856.

The fee wallet's secp256k1 key is classical. It can pay fees and nothing else: it has no
authority over an account's assets or state. A quantum attacker who breaks it can steal
the fee wallet's own balance.

What is signed: a 64-byte SHA-512 root over tagged fields (domain, network genesis hash,
account id, lock and type scripts, operation, sequence, current state bytes, the exact
raw transaction, the account's witnesses with the signature field blanked, all other
extra witnesses, successor index). Signatures are over that root directly, not a
pre-hash mode.

Not present: P-256 / WebAuthn (no verifier is built), Falcon, any classical signature in
the account's authority path, any forgeable verifier in a release build.
