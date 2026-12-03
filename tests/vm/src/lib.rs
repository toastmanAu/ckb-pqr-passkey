//! Real CKB-VM test harness (ckb-testtool). Runs the optimized RISC-V binaries from
//! `build/test/`, never a native re-implementation.
//!
//! What this harness can NOT show: ckb-testtool does not enforce cell liveness, `since`
//! maturity, capacity rules or pool policy. Those are full-node gates (tests/node).

use ckb_testtool::{
    builtin::ALWAYS_SUCCESS,
    ckb_error::Error as CkbError,
    ckb_types::{
        bytes::Bytes,
        core::{DepType, TransactionBuilder, TransactionView},
        packed::{CellDep, CellInput, CellOutput, OutPoint, Script},
        prelude::*,
    },
    context::Context,
};
use qa_host::{
    keys::Key,
    spec::{witness_args, witness_bytes, CodeRef, EntrySpec, PolicySpec, StateSpec},
    transcript::{authorization_root, creation_root, TxWitnesses},
};
use qa_protocol::{
    consts::*,
    script::{account_lock_script, creation_id, h256, state_type_script},
    transcript::{enrollment_digest, AuthPrefix, Digest64},
};
use std::{fs, path::PathBuf, time::SystemTime};

pub const MAX_CYCLES: u64 = 3_500_000_000;
/// Must equal the QA_NETWORK_DOMAIN used for build/test (scripts/build-contracts.sh).
pub const TEST_NETWORK: [u8; 32] = [
    0x7e, 0x57, 0x7e, 0x57, 0x7e, 0x57, 0x7e, 0x57, 0x7e, 0x57, 0x7e, 0x57, 0x7e, 0x57, 0x7e, 0x57,
    0x7e, 0x57, 0x7e, 0x57, 0x7e, 0x57, 0x7e, 0x57, 0x7e, 0x57, 0x7e, 0x57, 0x7e, 0x57, 0x7e, 0x57,
];
pub const REBUILD: &str =
    "scripts/build-contracts.sh test 7e577e577e577e577e577e577e577e577e577e577e577e577e577e577e577e57";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn newest_mtime(dir: &PathBuf) -> SystemTime {
    let mut newest = SystemTime::UNIX_EPOCH;
    let Ok(rd) = fs::read_dir(dir) else {
        return newest;
    };
    for e in rd.flatten() {
        let p = e.path();
        let t = if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            newest_mtime(&p)
        } else {
            e.metadata().and_then(|m| m.modified()).unwrap_or(newest)
        };
        newest = newest.max(t);
    }
    newest
}

/// Load a contract binary, refusing a binary older than any source that links into it.
/// `cargo test` does not rebuild RISC-V contracts, so without this a forgotten rebuild
/// silently tests the previous binary (and makes a mutation probe look like "guard not
/// pinned").
pub fn read_bin(name: &str) -> Bytes {
    read_bin_from("test", name)
}

/// As `read_bin`, from `build/<label>/`.
pub fn read_bin_from(label: &str, name: &str) -> Bytes {
    let path = root().join("build").join(label).join(name);
    let meta = fs::metadata(&path).unwrap_or_else(|_| panic!("missing {path:?}; run {REBUILD}"));
    let built = meta.modified().unwrap();
    let source_dir = if name.starts_with("verifier-mldsa") {
        "verifier-mldsa"
    } else if name.starts_with("verifier-slhdsa") {
        "verifier-slhdsa"
    } else {
        name
    };
    for src in [
        format!("contracts/{source_dir}"),
        "crates/protocol".into(),
        "crates/verifier-rt".into(),
    ] {
        assert!(
            newest_mtime(&root().join(&src)) <= built,
            "{name} is older than {src}; run {REBUILD}"
        );
    }
    Bytes::from(fs::read(path).unwrap())
}

#[derive(Clone)]
pub struct Deployed {
    pub out_point: OutPoint,
    pub code: CodeRef,
    pub len: usize,
}

impl Deployed {
    pub fn dep(&self) -> CellDep {
        CellDep::new_builder()
            .out_point(self.out_point.clone())
            .dep_type(DepType::Code)
            .build()
    }
}

pub struct Env {
    pub ctx: Context,
    pub kernel: Deployed,
    pub fixture: Deployed,
    /// Per-parameter-set adapters by build name, e.g. "verifier-mldsa65".
    pub verifiers: std::collections::BTreeMap<String, Deployed>,
    pub always: Deployed,
    pub always_lock: Script,
}

#[derive(Clone)]
pub struct Account {
    pub type_script: Script,
    pub lock: Script,
    pub account_id: [u8; 32],
    pub state: OutPoint,
    pub state_capacity: u64,
    pub spec: StateSpec,
    pub state_bytes: Vec<u8>,
}

pub fn script_from(bytes: &[u8]) -> Script {
    Script::from_slice(bytes).expect("canonical script")
}

pub fn ckb(n: u64) -> u64 {
    n * 100_000_000
}

pub fn output(capacity: u64, lock: &Script, type_: Option<&Script>) -> CellOutput {
    CellOutput::new_builder()
        .capacity(capacity)
        .lock(lock.clone())
        .type_(type_.cloned())
        .build()
}

/// Replace witness `index`, padding with empty witnesses if needed.
pub fn set_witness(tx: &TransactionView, index: usize, bytes: Vec<u8>) -> TransactionView {
    let mut w: Vec<Bytes> = tx.witnesses().into_iter().map(|b| b.raw_data()).collect();
    while w.len() <= index {
        w.push(Bytes::new());
    }
    w[index] = Bytes::from(bytes);
    tx.as_advanced_builder()
        .set_witnesses(w.into_iter().map(|b| b.pack()).collect())
        .build()
}

pub fn witnesses_of(tx: &TransactionView) -> Vec<Vec<u8>> {
    tx.witnesses()
        .into_iter()
        .map(|b| b.raw_data().to_vec())
        .collect()
}

pub fn raw_tx(tx: &TransactionView) -> Vec<u8> {
    tx.data().raw().as_slice().to_vec()
}

/// Script exit code from a failed verification, parsed from the CKB error text.
pub fn exit_code(err: &CkbError) -> Option<i8> {
    let s = format!("{err}");
    let i = s.find("error code ")? + "error code ".len();
    let tail: String = s[i..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    tail.parse().ok()
}

#[track_caller]
pub fn assert_rejected(result: Result<u64, CkbError>, want: qa_protocol::Error) {
    match result {
        Ok(c) => panic!("transaction ACCEPTED ({c} cycles), expected {want:?}"),
        Err(e) => assert_eq!(
            exit_code(&e),
            Some(want.code()),
            "expected {want:?} ({}), got: {e}",
            want.code()
        ),
    }
}

pub fn dual_policies(ops: &[u8], families: (u16, u16)) -> Vec<PolicySpec> {
    ops.iter()
        .map(|&op| PolicySpec {
            op,
            min_total_weight: 2,
            min_distinct_pq: 2,
            requirements: vec![(families.0, 1), (families.1, 1)],
        })
        .collect()
}

pub const VERIFIER_BUILDS: [&str; 6] = [
    "verifier-mldsa44",
    "verifier-mldsa65",
    "verifier-mldsa87",
    "verifier-slhdsa-sha2-128s",
    "verifier-slhdsa-sha2-192s",
    "verifier-slhdsa-sha2-256s",
];

/// Which per-parameter-set adapter build verifies this key.
pub fn verifier_build(key: &Key) -> &'static str {
    match key {
        Key::Mldsa { algorithm, .. } => match *algorithm {
            ALG_MLDSA44 => "verifier-mldsa44",
            ALG_MLDSA65 => "verifier-mldsa65",
            _ => "verifier-mldsa87",
        },
        Key::Slh { suite, .. } => match *suite {
            0x01 => "verifier-slhdsa-sha2-128s",
            0x03 => "verifier-slhdsa-sha2-192s",
            0x05 => "verifier-slhdsa-sha2-256s",
            other => panic!("suite {other:#x} not deployed in the test Env"),
        },
        Key::Fixture { .. } => "verifier-fixture",
    }
}

pub const OPS_NO_RECOVERY: [u8; 4] = [1, 2, 6, 7];
pub const OPS_RECOVERY: [u8; 7] = [1, 2, 3, 4, 5, 6, 7];

impl Env {
    pub fn new() -> Self {
        let mut ctx = Context::default();
        let deploy = |ctx: &mut Context, bytes: Bytes| Deployed {
            code: CodeRef::of(&bytes),
            len: bytes.len(),
            out_point: ctx.deploy_cell(bytes),
        };
        let kernel = deploy(&mut ctx, read_bin("account-kernel"));
        let fixture = deploy(&mut ctx, read_bin("verifier-fixture"));
        let mut verifiers = std::collections::BTreeMap::new();
        for name in VERIFIER_BUILDS {
            verifiers.insert(name.to_string(), deploy(&mut ctx, read_bin(name)));
        }
        let always = deploy(&mut ctx, ALWAYS_SUCCESS.clone());
        let always_lock = ctx
            .build_script(&always.out_point, Bytes::new())
            .expect("always success script");
        Env {
            ctx,
            kernel,
            fixture,
            verifiers,
            always,
            always_lock,
        }
    }

    pub fn code_for(&self, key: &Key) -> CodeRef {
        match key {
            Key::Fixture { .. } => self.fixture.code.clone(),
            other => self.verifiers[verifier_build(other)].code.clone(),
        }
    }

    pub fn entry(&self, slot: u16, key: Key, capabilities: u16) -> EntrySpec {
        EntrySpec {
            slot,
            weight: 1,
            capabilities,
            code: self.code_for(&key),
            key,
        }
    }

    /// Forgeable-fixture dual-family account: slot 1 lattice label, slot 2 hash label.
    pub fn fixture_dual_spec(&self) -> StateSpec {
        StateSpec {
            sequence: 0,
            recovery_delay: None,
            floor_min_pq: 2,
            entries: vec![
                self.entry(1, Key::fixture(1, FAMILY_LATTICE), 0x63),
                self.entry(2, Key::fixture(2, FAMILY_STATELESS_HASH), 0x63),
            ],
            policies: dual_policies(&OPS_NO_RECOVERY, (2, 3)),
            pending_commitment: None,
        }
    }

    /// Fixture account with opt-in recovery (demo delay 6 blocks): slots 1,2 are the
    /// everyday keys (spend, rotate, cancel, upgrades), slots 3,4 are independent
    /// recovery keys (init, finalize).
    pub fn fixture_recovery_spec(&self) -> StateSpec {
        StateSpec {
            sequence: 0,
            recovery_delay: Some(6),
            floor_min_pq: 2,
            entries: vec![
                self.entry(1, Key::fixture(1, FAMILY_LATTICE), 0x6b),
                self.entry(2, Key::fixture(2, FAMILY_STATELESS_HASH), 0x6b),
                self.entry(3, Key::fixture(3, FAMILY_LATTICE), 0x14),
                self.entry(4, Key::fixture(4, FAMILY_STATELESS_HASH), 0x14),
            ],
            policies: dual_policies(&OPS_RECOVERY, (2, 3)),
            pending_commitment: None,
        }
    }

    /// Fabricate a live state cell without running genesis (testtool lets a test
    /// invent cells). Only for exercising lock-role rules on states that genesis
    /// itself would refuse, e.g. an authenticator bound to a misbehaving verifier.
    pub fn plant_account(&mut self, spec: &StateSpec) -> Account {
        let seed = self.fund(ckb(1));
        let (type_script, lock, account_id) = self.identity(&CellInput::new(seed, 0), 0);
        let state_bytes = spec.to_bytes();
        let capacity = ckb(state_bytes.len() as u64 + 141);
        let state = self.ctx.create_cell(
            output(capacity, &lock, Some(&type_script)),
            Bytes::from(state_bytes.clone()),
        );
        Account {
            type_script,
            lock,
            account_id,
            state,
            state_capacity: capacity,
            spec: spec.clone(),
            state_bytes,
        }
    }

    /// A script that references the kernel ELF with arbitrary hash type and args.
    pub fn kernel_script(&self, hash_type: u8, args: &[u8]) -> Script {
        let mut buf = vec![0u8; SCRIPT_FIXED_LEN + args.len()];
        qa_protocol::script::write_script(&self.kernel_hash(), hash_type, args, &mut buf).unwrap();
        script_from(&buf)
    }

    pub fn state_dep(account: &Account) -> CellDep {
        CellDep::new_builder()
            .out_point(account.state.clone())
            .dep_type(DepType::Code)
            .build()
    }

    pub fn code_deps(&self) -> Vec<CellDep> {
        let mut deps = vec![self.kernel.dep(), self.fixture.dep(), self.always.dep()];
        deps.extend(self.verifiers.values().map(|d| d.dep()));
        deps
    }

    pub fn fund(&mut self, capacity: u64) -> OutPoint {
        let cell = output(capacity, &self.always_lock, None);
        self.ctx.create_cell(cell, Bytes::new())
    }

    pub fn asset(&mut self, account: &Account, capacity: u64) -> OutPoint {
        self.ctx
            .create_cell(output(capacity, &account.lock, None), Bytes::new())
    }

    pub fn verify(&self, tx: &TransactionView) -> Result<u64, CkbError> {
        self.ctx.verify_tx(tx, MAX_CYCLES)
    }

    /// Make a verified transaction's outputs available as live cells.
    pub fn commit(&mut self, tx: &TransactionView) {
        for (i, (cell, data)) in tx.outputs_with_data_iter().enumerate() {
            self.ctx
                .create_cell_with_out_point(OutPoint::new(tx.hash(), i as u32), cell, data);
        }
    }

    pub fn kernel_hash(&self) -> [u8; 32] {
        self.kernel.code.data_hash
    }

    pub fn signer(&self) -> Signer {
        Signer { network: TEST_NETWORK, kernel_hash: self.kernel_hash() }
    }

    pub fn identity(&self, first_input: &CellInput, output_index: u64) -> (Script, Script, [u8; 32]) {
        self.signer().identity(first_input, output_index)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn genesis_envelope(
        &self,
        tx: &TransactionView,
        type_script: &Script,
        lock: &Script,
        account_id: &[u8; 32],
        state_bytes: &[u8],
        output_index: u64,
        entries: &[EntrySpec],
    ) -> Vec<u8> {
        self.signer()
            .genesis_envelope(tx, type_script, lock, account_id, state_bytes, output_index, entries)
    }

    pub fn auth_root(
        &self,
        account: &Account,
        tx: &TransactionView,
        operation: u8,
        group: &[usize],
        successor_index: Option<u64>,
    ) -> Digest64 {
        self.signer().auth_root(account, tx, operation, group, successor_index)
    }

    pub fn sign_spend(&self, account: &Account, tx: &TransactionView, group: &[usize], slots: &[u16]) -> TransactionView {
        self.signer().sign_spend(account, tx, group, slots)
    }

    pub fn install_envelope(&self, tx: &TransactionView, index: usize, envelope: &[u8]) -> TransactionView {
        self.signer().install_envelope(tx, index, envelope)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_transition(
        &self,
        account: &Account,
        tx: &TransactionView,
        operation: u8,
        new_spec: &StateSpec,
        new_state: &[u8],
        auth_slots: &[u16],
        enroll_slots: &[u16],
    ) -> TransactionView {
        self.signer()
            .sign_transition(account, tx, operation, new_spec, new_state, auth_slots, enroll_slots)
    }



    /// A complete, correctly signed genesis transaction for `spec` (state at output 0).
    pub fn build_genesis(&mut self, spec: &StateSpec) -> (TransactionView, Account) {
        let funding = self.fund(ckb(5000));
        let input = CellInput::new(funding, 0);
        let (type_script, lock, account_id) = self.identity(&input, 0);
        let state_bytes = spec.to_bytes();
        let capacity = ckb(state_bytes.len() as u64 + 141);
        let tx = TransactionBuilder::default()
            .input(input)
            .output(output(capacity, &lock, Some(&type_script)))
            .output_data(Bytes::from(state_bytes.clone()).pack())
            .output(output(ckb(4000), &self.always_lock, None))
            .output_data(Bytes::new().pack())
            .cell_deps(self.code_deps())
            .build();
        let envelope = self.genesis_envelope(
            &tx,
            &type_script,
            &lock,
            &account_id,
            &state_bytes,
            0,
            &spec.entries,
        );
        // input_count (1) + state output index (0)
        let tx = set_witness(&tx, 1, envelope);
        let account = Account {
            state: OutPoint::new(tx.hash(), 0),
            type_script,
            lock,
            account_id,
            state_capacity: capacity,
            spec: spec.clone(),
            state_bytes,
        };
        (tx, account)
    }

    pub fn create_account(&mut self, spec: &StateSpec) -> (Account, u64) {
        let (tx, account) = self.build_genesis(spec);
        let cycles = self.verify(&tx).expect("genesis must verify");
        self.commit(&tx);
        (account, cycles)
    }


    pub fn auth_proofs(account: &Account, root: &Digest64, slots: &[u16]) -> Vec<(u16, Vec<u8>)> {
        slots
            .iter()
            .map(|slot| {
                let e = account
                    .spec
                    .entries
                    .iter()
                    .find(|e| e.slot == *slot)
                    .expect("signer slot exists");
                (*slot, e.key.prove(root, false).unwrap())
            })
            .collect()
    }

    /// Unsigned spend of `n_assets` fresh asset cells: inputs are the account's cells,
    /// witness 0 holds a WitnessArgs placeholder. Returns (tx, group indices).
    pub fn build_spend_unsigned(
        &mut self,
        account: &Account,
        n_assets: usize,
    ) -> (TransactionView, Vec<usize>) {
        let mut b = TransactionBuilder::default();
        for _ in 0..n_assets {
            let op = self.asset(account, ckb(200));
            b = b.input(CellInput::new(op, 0));
        }
        let state_dep = CellDep::new_builder()
            .out_point(account.state.clone())
            .dep_type(DepType::Code)
            .build();
        let tx = b
            .output(output(ckb(199 * n_assets as u64), &self.always_lock, None))
            .output_data(Bytes::new().pack())
            .cell_deps(self.code_deps())
            .cell_dep(state_dep)
            .build();
        let tx = set_witness(&tx, 0, witness_args(Some(&[0u8]), None, None));
        // One (possibly empty) witness per input before anything is signed.
        let tx = (1..n_assets).fold(tx, |tx, i| set_witness(&tx, i, Vec::new()));
        (tx, (0..n_assets).collect())
    }



    pub fn spend(&mut self, account: &Account, n_assets: usize, slots: &[u16]) -> Result<u64, CkbError> {
        let (tx, group) = self.build_spend_unsigned(account, n_assets);
        let tx = self.sign_spend(account, &tx, &group, slots);
        self.verify(&tx)
    }

    /// Slots of `new` that are absent from or differ in `old` (independent of the
    /// kernel's own computation).
    pub fn changed_slots(old: &StateSpec, new: &StateSpec) -> Vec<u16> {
        new.entries
            .iter()
            .filter(|n| {
                old.entries
                    .iter()
                    .find(|o| o.slot == n.slot)
                    .is_none_or(|o| o.to_bytes() != n.to_bytes())
            })
            .map(|n| n.slot)
            .collect()
    }

    /// Unsigned state transition: input 0 = state cell (with `since`), input 1 = fee
    /// cell, output 0 = successor state.
    pub fn build_transition_unsigned(
        &mut self,
        account: &Account,
        new_state: &[u8],
        since: u64,
    ) -> TransactionView {
        let fee = self.fund(ckb(1000));
        let tx = TransactionBuilder::default()
            .input(CellInput::new(account.state.clone(), since))
            .input(CellInput::new(fee, 0))
            .output(output(
                account.state_capacity.max(ckb(new_state.len() as u64 + 141)),
                &account.lock,
                Some(&account.type_script),
            ))
            .output_data(Bytes::from(new_state.to_vec()).pack())
            .output(output(ckb(900), &self.always_lock, None))
            .output_data(Bytes::new().pack())
            .cell_deps(self.code_deps())
            .build();
        let tx = set_witness(&tx, 0, witness_args(Some(&[0u8]), None, None));
        set_witness(&tx, 1, Vec::new())
    }


    /// Build, sign and verify a transition with the canonical enrollment set.
    pub fn transition(
        &mut self,
        account: &Account,
        operation: u8,
        new_spec: &StateSpec,
        auth_slots: &[u16],
        since: u64,
    ) -> (TransactionView, Result<u64, CkbError>) {
        let new_state = new_spec.to_bytes();
        let tx = self.build_transition_unsigned(account, &new_state, since);
        let enroll = Self::changed_slots(&account.spec, new_spec);
        let tx = self.sign_transition(
            account, &tx, operation, new_spec, &new_state, auth_slots, &enroll,
        );
        let result = self.verify(&tx);
        (tx, result)
    }

    /// Commit a verified transition and return the advanced account.
    pub fn advance(&mut self, account: &Account, tx: &TransactionView, new_spec: &StateSpec) -> Account {
        self.commit(tx);
        Account {
            state: OutPoint::new(tx.hash(), 0),
            state_capacity: tx.outputs().get(0).unwrap().capacity().unpack(),
            spec: new_spec.clone(),
            state_bytes: new_spec.to_bytes(),
            ..account.clone()
        }
    }
}

/// Everything needed to derive identities and produce proofs for one network: pure
/// functions of transaction bytes, shared by the VM harness and the full-node tests.
#[derive(Clone, Copy)]
pub struct Signer {
    pub network: [u8; 32],
    pub kernel_hash: [u8; 32],
}

impl Signer {
    /// Scripts and identity for an account created by `first_input` at `output_index`.
    pub fn identity(&self, first_input: &CellInput, output_index: u64) -> (Script, Script, [u8; 32]) {
        let cid = creation_id(first_input.as_slice(), output_index).unwrap();
        let type_bytes = state_type_script(&self.kernel_hash, &cid).unwrap();
        let account_id = h256(&[&type_bytes]);
        let lock_bytes = account_lock_script(&self.kernel_hash, &account_id).unwrap();
        (script_from(&type_bytes), script_from(&lock_bytes), account_id)
    }

    /// Creation envelope: every slot proves possession over the creation root.
    pub fn genesis_envelope(
        &self,
        tx: &TransactionView,
        type_script: &Script,
        lock: &Script,
        account_id: &[u8; 32],
        state_bytes: &[u8],
        output_index: u64,
        entries: &[EntrySpec],
    ) -> Vec<u8> {
        let root = creation_root(
            &AuthPrefix {
                network: &self.network,
                account_id,
                lock_script: lock.as_slice(),
                operation: OP_CREATE,
                type_script: type_script.as_slice(),
                sequence: 0,
                state: &[],
            },
            &raw_tx(tx),
            output_index,
        )
        .unwrap();
        let proofs: Vec<(u16, Vec<u8>)> = entries
            .iter()
            .map(|e| {
                let d =
                    enrollment_digest(&self.network, account_id, &root, 0, state_bytes, e.slot)
                        .unwrap();
                (e.slot, e.key.prove(&d, true).unwrap())
            })
            .collect();
        witness_bytes(OP_CREATE, 0, &[], &proofs)
    }

    /// Authorization root for `account`'s lock group over the witnesses currently in
    /// `tx`. The first group witness must already be a WitnessArgs with lock present.
    pub fn auth_root(
        &self,
        account: &Account,
        tx: &TransactionView,
        operation: u8,
        group: &[usize],
        successor_index: Option<u64>,
    ) -> Digest64 {
        let witnesses = witnesses_of(tx);
        let n_inputs = tx.inputs().len();
        let parts = TxWitnesses {
            group: group
                .iter()
                .map(|&i| (i as u64, witnesses[i].as_slice()))
                .collect(),
            extra: (n_inputs..witnesses.len())
                .map(|i| (i as u64, witnesses[i].as_slice()))
                .collect(),
        };
        authorization_root(
            &AuthPrefix {
                network: &self.network,
                account_id: &account.account_id,
                lock_script: account.lock.as_slice(),
                operation,
                type_script: account.type_script.as_slice(),
                sequence: account.spec.sequence,
                state: &account.state_bytes,
            },
            &raw_tx(tx),
            &parts,
            successor_index,
        )
        .unwrap()
    }

    /// Sign the lock group of a SPEND and install the envelope.
    pub fn sign_spend(
        &self,
        account: &Account,
        tx: &TransactionView,
        group: &[usize],
        slots: &[u16],
    ) -> TransactionView {
        let root = self.auth_root(account, tx, OP_SPEND, group, None);
        let envelope = witness_bytes(
            OP_SPEND,
            account.spec.sequence,
            &Env::auth_proofs(account, &root, slots),
            &[],
        );
        self.install_envelope(tx, group[0], &envelope)
    }

    /// Put `envelope` into the lock field of witness `index`, keeping its other fields.
    pub fn install_envelope(
        &self,
        tx: &TransactionView,
        index: usize,
        envelope: &[u8],
    ) -> TransactionView {
        let current = witnesses_of(tx)[index].clone();
        let view = qa_protocol::witness::WitnessArgsView::parse(&current).unwrap();
        // tail = raw input_type || output_type fields; rebuild with the new lock.
        let lock_field = [&(envelope.len() as u32).to_le_bytes()[..], envelope].concat();
        let input_type_len = u32::from_le_bytes(view.stripped_prefix()[12..16].try_into().unwrap())
            as usize
            - 20;
        let total = 16 + lock_field.len() + view.tail.len();
        let mut w = Vec::with_capacity(total);
        w.extend((total as u32).to_le_bytes());
        w.extend(16u32.to_le_bytes());
        w.extend((16 + lock_field.len() as u32).to_le_bytes());
        w.extend((16 + (lock_field.len() + input_type_len) as u32).to_le_bytes());
        w.extend(lock_field);
        w.extend(view.tail);
        set_witness(tx, index, w)
    }

    /// Sign a transition: authorization by `auth_slots` of the current state,
    /// enrollment by `enroll_slots` of `new_spec`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_transition(
        &self,
        account: &Account,
        tx: &TransactionView,
        operation: u8,
        new_spec: &StateSpec,
        new_state: &[u8],
        auth_slots: &[u16],
        enroll_slots: &[u16],
    ) -> TransactionView {
        let root = self.auth_root(account, tx, operation, &[0], Some(0));
        let enroll: Vec<(u16, Vec<u8>)> = enroll_slots
            .iter()
            .map(|slot| {
                let e = new_spec
                    .entries
                    .iter()
                    .find(|e| e.slot == *slot)
                    .expect("enrolling slot exists in successor");
                let d = enrollment_digest(
                    &self.network,
                    &account.account_id,
                    &root,
                    new_spec.sequence,
                    new_state,
                    *slot,
                )
                .unwrap();
                (*slot, e.key.prove(&d, true).unwrap())
            })
            .collect();
        let envelope = witness_bytes(
            operation,
            account.spec.sequence,
            &Env::auth_proofs(account, &root, auth_slots),
            &enroll,
        );
        self.install_envelope(tx, 0, &envelope)
    }
}

impl Default for Env {
    fn default() -> Self {
        Self::new()
    }
}
