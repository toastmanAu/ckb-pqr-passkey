# Wire formats — v0.8.1 candidate

Normative candidate with CONSENSUS.md. All offsets decimal, byte lengths; integers unsigned LE, exact lengths, no padding. H256 = BLAKE2b-256 personalized `ckb-default-hash`, H512 = SHA-512. ASCII magic/domain strings have no NUL. A field described as reserved is zero. All version fields and flags not expressly allowed reject. Native CKB structures use canonical Molecule (pin upstream schema); no JSON hashing. Candidate limits require real VM and node tests.

## Scripts
- Lock args: offset 0 role `01`, offset 1 account ID 32 bytes. Total 33. Code hash K (data hash of shared immutable ELF), hash_type data2.
- State type args: offset 0 role `02`, offset 1 version `01`, offset 2 creation_id 32 bytes. Total 34. Same K/data2. Account ID H256(exact packed state type Script). Creation ID H256(packed first CellInput || state global output index u64). Network domain 32-byte genesis hash compiled into ELF. No self-hash embedded.

## AccountStateV2 — header 56 bytes
|Offset|Size|Field|
|---:|---:|---|
|0|4|CKAS|
|4|1|version 2|
|5|1|status (0 ACTIVE, 1 PENDING)|
|6|2|header length 56|
|8|8|sequence|
|16|4|flags: bit0 recovery enabled|
|20|2|authenticator count|
|22|2|policy count|
|24|2|floor length =16|
|26|2|digest profile =1|
|28|4|authenticator section length|
|32|4|policy section length|
|36|4|pending section length (0 or 96)|
|40|4|total length|
|44|4|reserved|
|48|8|recovery_delay_blocks|

Then floor, authenticator entries sorted by slot, policies sorted by op, pending record. Max total 65536, 1..16 authenticator entries, 4 or 7 policies, exact section lengths. Active pending section absent. Recovery disabled requires delay zero and only ops 1,2,6,7. Enabled delay 1..2^56−1 and all 7 ops. Sequence initial zero; checked +1.

## Floor — 16 bytes
|Offset|Size|Field|
|---:|---:|---|
|0|2|length 16|
|2|1|version 2|
|3|1|flags zero|
|4|2|min distinct PQ families 0..16|
|6|2|required family count zero (no following IDs)|
|8|4|protected op mask exactly enabled ops (bit op−1)|
|12|4|reserved|

## AuthenticatorEntryV2 — 120 byte header
|Offset|Size|Field|
|---:|---:|---|
|0|4|entry length incl header|
|4|2|slot (nonzero)|
|6|2|weight (nonzero)|
|8|4|algorithm ID|
|12|2|family ID|
|14|2|verifier profile|
|16|2|capabilities bit op−1 for ops 1..7|
|18|1|key mode (1 full, 2 SHA512 commitment)|
|19|1|ABI =2|
|20|2|key material length|
|22|2|aux length|
|24|32|ELF CKB data hash|
|56|64|ELF SHA512|

Then key material, aux. Key <=8192, aux <=4096. At least one enabled capability. Commitment = H512(`CKB_ACCOUNT_PUBLIC_KEY_V2` || algorithm u32 || canonical pk length u32 || pk). Known algorithms enforce key/aux lengths below. Duplicate (algorithm, key material) forbidden across slots; no mixing key modes. All entries authenticated by genesis or changed-entry enrollment.

## OperationPolicyV2 — 16 byte header
|Offset|Size|Field|
|---:|---:|---|
|0|2|entry length =16+8*n|
|2|1|op ID|
|3|1|flags zero|
|4|4|min total weight >=1|
|8|2|min distinct PQ families|
|10|2|explicit family requirement count n (0..16)|
|12|4|reserved|

Then n eight-byte requirements sorted unique family ID: offset0 u16 family, offset2 u16 zero, offset4 u32 minimum weight >=1. Every policy must be structurally satisfiable by all its eligible keys, distinct >= floor. Count only valid unique eligible slots. All supplied proofs must pass. All policy/family weight sums checked u32. Ops: 1 SPEND, 2 ROTATE, 3 RECOVERY_INIT, 4 RECOVERY_CANCEL, 5 RECOVERY_FINALIZE, 6 VERIFIER_UPGRADE, 7 POLICY_UPGRADE, 8 CREATE (type role only). See transition rules in CONSENSUS.md.

## Pending recovery — 96 bytes
|Offset|Size|Field|
|---:|---:|---|
|0|8|nonce = pending sequence|
|8|8|required_since = 0x8000000000000000 OR delay blocks|
|16|8|initiating predecessor sequence|
|24|64|H512(`CKB_ACCOUNT_RECOVERY_PROPOSAL_V2` || exact final ACTIVE state bytes)|
|88|8|reserved|

Final state seq=initiating predecessor+2. INIT preserves config, CANCEL restores prior active config, FINALIZE installs committed exact state; all sequence increments checked. Finalize state input since high byte 0x80 and lower56 >= configured delay; actual maturity enforced by node. Other management since=0. No pending mutations except cancellation/finalization, SPEND still reads pending state. No asset inputs in management group; successor capacity >= predecessor.

## AccountWitnessV2 — 32 byte header
|Offset|Size|Field|
|---:|---:|---|
|0|4|CKAW|
|4|1|version 2|
|5|1|operation|
|6|2|header length 32|
|8|8|current sequence (CREATE=0)|
|16|2|auth proof count|
|18|2|enrollment proof count|
|20|4|auth section length|
|24|4|enrollment section length|
|28|4|total length|

Then auth entries then enrollment entries, each section sorted unique slot. Proof entry header: slot u16, zero u16, proof length u32, proof bytes. Each count <=16; proof length 1..131072; envelope <=262144. No surplus proofs. CREATE auth empty, enrollment all slots. SPEND/INIT/CANCEL enrollment empty. Other changes enroll exactly new/changed entries. In first account group input WitnessArgs.lock; CREATE uses raw extra witness at input_count+global state output index.

## Authorization transcript
`FIELD(tag, x) = u16(tag) || u64(len(x)) || x`; all tags present once ascending, hash concatenated fields with SHA512.
|Tag|Bytes|
|---:|---|
|1|ASCII CKB_ACCOUNT_AUTHORIZATION_V2 (CREATE: CKB_ACCOUNT_CREATION_V2)|
|2|single byte 02|
|3|network domain 32|
|4|account ID 32|
|5|exact packed full account lock Script|
|6|operation byte|
|7|exact packed full state type Script|
|8|current sequence u64 (CREATE=0)|
|9|exact current state bytes (CREATE empty)|
|10|exact packed RawTransaction from native Transaction|
|11|group witness collection (CREATE u32 zero)|
|12|extra witness collection (CREATE u32 zero)|
|13|successor global output index u64, empty for SPEND|

Collection: u32 count then ascending global index u64, byte length u64, bytes. Require at least input_count witnesses for ordinary operations. First account group WitnessArgs.lock becomes Some(empty Bytes) preserving other fields; rest group witnesses exact. Extra witnesses all indices >=input_count. No non-group input witnesses. CREATE root excludes witnesses; produce creation PoP before fee signatures, finalize all extra witnesses before ordinary group signatures. Native CKB Molecule parsing and signing order must be verified. Raw tx binds output data and declared deps. State bytes and type committed separately.

Enrollment: SHA512 of FIELDs (1 ASCII CKB_ACCOUNT_ENROLLMENT_V2, 2 network32, 3 account32, 4 auth/creation root64, 5 successor seq u64, 6 exact successor state bytes, 7 slot u16). No signature bytes in enrollment root. Old auth uses old state; enrollment uses successor state.

## VerifierRequestV2 — 40 byte header
|Offset|Size|Field|
|---:|---:|---|
|0|4|CKVR|
|4|1|ABI 2|
|5|1|flags bit0 enrollment|
|6|2|header length 40|
|8|4|algorithm ID|
|12|2|slot|
|14|1|operation|
|15|1|key mode|
|16|2|verifier profile|
|18|2|digest profile 1|
|20|2|digest length (64 for profile1)|
|22|2|key length|
|24|4|aux length|
|28|4|proof length|
|32|4|total length|
|36|4|reserved|

Then digest, key material, aux, proof. Generic envelope limits digest <=128, key <=8192, aux <=4096, proof 1..131072, total <=143528; actual profile1 requires 64. Parent constructs all fields except proof from trusted context; no witness-defined algorithms. Unique resolved dep matching both ELF hashes; spawn whole bytes, transferred read FD, parent writes exact request and closes, child reads exact + EOF then validates; exit 0 only valid, any other exit or transport failure rejects. No memory_limit assumption; actual VM semantics gate. Suggested nonzero codes (not policy semantics): 1 invalid signature, 2 malformed, 3 unsupported algorithm, 4 unsupported profile, 5 key mismatch, 6 malformed key, 7 malformed proof, 8 digest mismatch, 9 aux mismatch, 10 internal/unimplemented.

## Algorithms and proof layouts
Known profile=1 and ABI=2. IDs/families: P256 1/1, MLDSA44 0x101/2, 65 0x102/2, 87 0x103/2, SLH 0x201/3. Reserved 0x301/302 reject. Custom IDs >=0x80000000, allowed family 1..6 or 0x8000..0xfffe, nonzero profile, SHA512 commitment exactly64, opaque aux <=4096; classification is account assertion, not verified independence. Family IDs 1 classical, 2 lattice, 3 stateless hash, 4 stateful hash, 5 code, 6 multivariate. All except 1 count as PQ for allowed labels. No experimental profile in default GUI.

- P256 key mode1, 65-byte canonical uncompressed SEC1, aux64 = SHA256(RP ID) || SHA256(origin). Proof = 01 || u16 origin len || origin || u16 authData len || authData || u16 JSON len || JSON || u16 DER len || DER. Origin1..200, authData exactly37, JSON1..2048, DER8..72. Exact JSON, strict UTF8/RFC8259, duplicate decoded keys reject, nesting <=8, type webauthn.get, unpadded base64url challenge of digest, exact origin, crossOrigin absent/false, topOrigin absent. UP/UV required, AT/ED/reserved reject, BE/BS consistent, signCount ignored, strict DER and curve point, high/low S allowed. ES256 over authData || SHA256(JSON). Browser fixture gate. No native extensions.
- MLDSA mode2, key64, aux empty. Proof = 01 || pklen u16 || siglen u16 || pk || sig. Sizes 44=1312/2420, 65=1952/3309, 87=2592/4627. Verify commitment then FIPS204 pure external API with empty context and digest64 as message; not HashML-DSA.
- SLH mode1, aux2 suite byte then zero. Proof = 01 || siglen u16 || signature. FIPS205 pure external API empty context, digest64 as message. Suites below; SHAKE IDs = SHA2 ID+0x10. IDs local, map upstream explicitly.
|SHA2 ID|Suite|PK bytes|Sig bytes|
|---|---|---:|---:|
|01|128s|32|7856|
|02|128f|32|17088|
|03|192s|48|16224|
|04|192f|48|35664|
|05|256s|64|29792|
|06|256f|64|49856|

Full canonical public key validated in enrollment. Cryptography adapters must use independent standardized KAT/cross-library tests; structural fixtures in package are NOT valid signatures or executable deps.
