# Research references — checked 4 December 2026
- Cloudflare, Project Quantum Leap, 3 Dec 2026: https://blog.cloudflare.com/project-quantum-leap/ — accelerated 2027 PQ migration, authentication and software ecosystem priority.
- ONCD/NSA/CISA joint statement, 2 Dec 2026: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/ — acceleration, no immediate widespread threat assessment.
- NIST IR 8547 final: https://csrc.nist.gov/pubs/ir/8547/final
- NIST crypto agility CSWP 39 update: https://doi.org/10.6028/NIST.CSWP.39-upd1
- FIPS 204: https://csrc.nist.gov/pubs/fips/204/final ; FIPS 205: https://csrc.nist.gov/pubs/fips/205/final
- CKB native Type ID source: https://github.com/nervosnetwork/ckb/blob/develop/script/src/type_id.rs — first packed input + global output index uniqueness.
- CKB transaction and deps: https://github.com/nervosnetwork/rfcs/blob/master/rfcs/0022-transaction-structure/0022-transaction-structure.md
- CKB VM syscalls: https://github.com/nervosnetwork/rfcs/blob/master/rfcs/0009-vm-syscalls/0009-vm-syscalls.md ; https://github.com/nervosnetwork/rfcs/blob/master/rfcs/0046-syscalls-summary/0046-syscalls-summary.md (draft summary; current spawn source takes precedence).
- Actual spawn source: https://docs.rs/ckb-script/latest/src/ckb_script/syscalls/spawn.rs.html ; ckb-std https://docs.rs/crate/ckb-std/latest ; testtool https://docs.rs/ckb-testtool/latest/ckb_testtool/context/struct.Context.html
- Existing CKB ML-DSA: https://github.com/toastmanAu/ckb-mldsa-lock ; SLH-DSA: https://github.com/nervosnetwork/quantum-resistant-lock-script — README deployment/implementation claims, not independently checked live on chain; original audit scope not verified in this pass.
- WebAuthn Level 3: https://www.w3.org/TR/2026/REC-webauthn-3-20260825/
- GitHub Pages Actions: https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site
- CKB RPCs: https://docs.nervos.org/docs/getting-started/rpcs ; CCC transaction https://docs.ckbccc.com/en/docs/concepts/transaction

No external source establishes safety of this new kernel or adapter ABI. Source commits and runtime behavior need pinning and execution in the implementation phase.
