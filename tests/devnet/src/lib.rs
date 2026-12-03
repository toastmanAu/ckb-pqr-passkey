//! Full-node harness: a real `ckb` process on a throwaway dev chain.
//!
//! This is where the rules ckb-testtool cannot show are exercised: cell liveness,
//! `since` maturity, capacity, pool admission (fee rate, `max_tx_verify_cycles`) and
//! chain reorganisation. Contracts come from `build/devnet/`, compiled with the dev
//! chain's genesis hash as NETWORK_DOMAIN.
//!
//! No key is hardcoded: each run mines to a freshly generated secp256k1 key and funds
//! everything from those block rewards.

use ckb_testtool::{
    ckb_crypto::secp::Privkey,
    ckb_hash::{blake2b_256, new_blake2b},
    ckb_jsonrpc_types as json,
    ckb_types::{
        bytes::Bytes,
        core::{DepType, ScriptHashType, TransactionView},
        packed::{self, CellDep, CellInput, OutPoint, Script},
        prelude::*,
        H256,
    },
};
use qa_host::{
    keys::Key,
    spec::{witness_args, CodeRef, EntrySpec, StateSpec},
};
use qa_vm_tests::{output, read_bin_from, set_witness, witnesses_of, Account, Deployed, Signer};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    net::TcpListener,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

pub const CKB_VERSION: &str = "0.210.0";
pub const SHANNONS: u64 = 100_000_000;
/// Flat fee per transaction. Far above the 1000 shannons/KB pool minimum for every
/// transaction here (the largest, the deployment, is ~240 KB => 240k shannons).
pub const FEE: u64 = SHANNONS;

/// Without a fixed message `ckb init` stamps the dev genesis with the current time,
/// giving every run a new genesis hash (and so a new NETWORK_DOMAIN).
/// scripts/devnet-tests.sh must use the same value.
pub const GENESIS_MESSAGE: &str = "ckb-quantum-account-devnet-v0.8.1";

/// `ckb init --chain dev` writes this argument into the chain spec, so it determines
/// the genesis hash the devnet kernel is compiled for. It is a public key hash only.
pub const SPEC_BA_ARG: &str = "0xc8328aabcd9b9e8e64fbc566c4385c3bdeb219d7";

pub fn ckb(n: u64) -> u64 {
    n * SHANNONS
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn ckb_bin() -> PathBuf {
    if let Ok(p) = std::env::var("CKB_BIN") {
        return PathBuf::from(p);
    }
    let home = std::env::var("HOME").expect("HOME");
    PathBuf::from(home)
        .join(".cache/qa-ckb")
        .join(format!("ckb_v{CKB_VERSION}_x86_64-unknown-linux-gnu/ckb"))
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    fs::File::open("/dev/urandom").unwrap().read_exact(&mut b).unwrap();
    b
}

/// What a transaction submission came back with.
pub type Submit = Result<H256, String>;

pub struct Chain {
    child: Child,
    dir: PathBuf,
    url: String,
    pub genesis: [u8; 32],
    key: Privkey,
    key_bytes: [u8; 32],
    pub funder_lock: Script,
    secp_dep: CellDep,
    /// Live cells owned by the funder key: (out point, capacity).
    wallet: Vec<(OutPoint, u64)>,
    scanned: u64,
    pub kernel: Deployed,
    pub verifiers: BTreeMap<String, Deployed>,
}

impl Drop for Chain {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::env::var("QA_KEEP_DEVNET").is_err() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

impl Chain {
    /// Start a node, mine funding, deploy `binaries` (names under build/devnet/).
    pub fn start(binaries: &[&str]) -> Self {
        let bin = ckb_bin();
        assert!(bin.exists(), "no ckb binary at {bin:?}; run scripts/fetch-ckb.sh or set CKB_BIN");
        let key_bytes = random32();
        let key = Privkey::from_slice(&key_bytes);
        let pubkey_hash = &blake2b_256(key.pubkey().unwrap().serialize())[..20];

        let dir = std::env::temp_dir().join(format!("qa-devnet-{}", hex::encode(&random32()[..6])));
        fs::create_dir_all(&dir).unwrap();
        let init = Command::new(&bin)
            .current_dir(&dir)
            .args(["init", "--chain", "dev", "--ba-arg", SPEC_BA_ARG, "--genesis-message", GENESIS_MESSAGE])
            .output()
            .expect("ckb init");
        assert!(init.status.success(), "ckb init: {}", String::from_utf8_lossy(&init.stderr));

        let rpc = std::env::var("QA_DEVNET_RPC_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or_else(free_port);
        let p2p = free_port();
        let toml_path = dir.join("ckb.toml");
        let toml = fs::read_to_string(&toml_path).unwrap();
        // Rewards go to this run's fresh key. Only ckb.toml changes: the chain spec
        // (and so the genesis hash) keeps the fixed SPEC_BA_ARG.
        let reward_arg = format!("0x{}", hex::encode(pubkey_hash));
        assert_eq!(toml.matches(SPEC_BA_ARG).count(), 1, "ckb.toml layout changed");
        let patched = toml
            .replace(SPEC_BA_ARG, &reward_arg)
            .replace("listen_address = \"127.0.0.1:8114\"", &format!("listen_address = \"127.0.0.1:{rpc}\""))
            .replace("/ip4/0.0.0.0/tcp/8115", &format!("/ip4/127.0.0.1/tcp/{p2p}"))
            .replace("\"Debug\", \"Terminal\"]", "\"Debug\", \"Terminal\", \"IntegrationTest\", \"Indexer\"]");
        assert!(patched.contains("IntegrationTest") && patched.contains(&rpc.to_string()), "ckb.toml layout changed");
        fs::write(&toml_path, patched).unwrap();

        let log = fs::File::create(dir.join("node.log")).unwrap();
        let child = Command::new(&bin)
            .current_dir(&dir)
            .args(["run", "--skip-spec-check"])
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .expect("ckb run");

        let funder_lock = Script::new_builder()
            .code_hash(packed::Byte32::default())
            .hash_type(ScriptHashType::Type)
            .args(Bytes::copy_from_slice(pubkey_hash).pack())
            .build();
        let mut chain = Chain {
            child,
            dir,
            url: format!("http://127.0.0.1:{rpc}"),
            genesis: [0; 32],
            key,
            key_bytes,
            funder_lock,
            secp_dep: CellDep::default(),
            wallet: Vec::new(),
            scanned: 0,
            kernel: Deployed { out_point: OutPoint::default(), code: CodeRef::of(b""), len: 0 },
            verifiers: BTreeMap::new(),
        };
        chain.wait_ready();
        chain.read_genesis();
        chain.check_build_matches_genesis();
        // Rewards are paid 11 blocks late on the dev chain; mine until funded.
        let need: usize = binaries.iter().map(|b| read_bin_from("devnet", b).len() + 200).sum();
        while chain.balance() < ckb(need as u64) + ckb(200_000) {
            chain.mine(5);
        }
        chain.deploy(binaries);
        chain
    }

    // ------------------------------------------------------------------ RPC

    pub fn rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({"id": 1, "jsonrpc": "2.0", "method": method, "params": params});
        let resp: Value = ureq::post(&self.url)
            .timeout(Duration::from_secs(120))
            .send_json(body)
            .map_err(|e| format!("transport: {e}"))?
            .into_json()
            .map_err(|e| format!("decode: {e}"))?;
        match resp.get("error") {
            Some(e) if !e.is_null() => Err(e.to_string()),
            _ => Ok(resp["result"].clone()),
        }
    }

    fn wait_ready(&mut self) {
        let start = Instant::now();
        loop {
            if self.rpc("get_tip_block_number", json!([])).is_ok() {
                return;
            }
            if let Ok(Some(status)) = self.child.try_wait() {
                panic!("ckb exited early ({status}); see {:?}", self.dir.join("node.log"));
            }
            assert!(start.elapsed() < Duration::from_secs(60), "node did not start");
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    pub fn tip(&self) -> u64 {
        let v = self.rpc("get_tip_block_number", json!([])).unwrap();
        u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    }

    fn block(&self, number: u64) -> json::BlockView {
        let v = self.rpc("get_block_by_number", json!([format!("{number:#x}")])).unwrap();
        serde_json::from_value(v).expect("block json")
    }

    fn read_genesis(&mut self) {
        let genesis = self.block(0);
        self.genesis.copy_from_slice(genesis.header.hash.as_bytes());
        // secp256k1_blake160_sighash_all: code cell is output 1 of tx 0 (its type-id
        // script hash is the lock code hash); the dep group is output 0 of tx 1.
        let code_cell = &genesis.transactions[0].inner.outputs[1];
        let type_script: Script = code_cell.type_.clone().expect("secp cell has type id").into();
        self.funder_lock = self
            .funder_lock
            .clone()
            .as_builder()
            .code_hash(type_script.calc_script_hash())
            .build();
        self.secp_dep = CellDep::new_builder()
            .out_point(OutPoint::new(genesis.transactions[1].hash.pack(), 0))
            .dep_type(DepType::DepGroup)
            .build();
    }

    fn check_build_matches_genesis(&self) {
        let recorded = fs::read_to_string(repo_root().join("build/devnet/NETWORK_DOMAIN"))
            .expect("build/devnet missing; run scripts/devnet-tests.sh");
        assert_eq!(
            recorded.trim(),
            hex::encode(self.genesis),
            "build/devnet was compiled for another genesis; run scripts/devnet-tests.sh"
        );
    }

    /// Mine `n` blocks and pick up any new funder-owned cellbase outputs.
    pub fn mine(&mut self, n: u64) {
        for _ in 0..n {
            self.rpc("generate_block", json!([])).expect("generate_block");
        }
        let tip = self.tip();
        for number in self.scanned + 1..=tip {
            let block = self.block(number);
            let cellbase = &block.transactions[0];
            for (i, out) in cellbase.inner.outputs.iter().enumerate() {
                let lock: Script = out.lock.clone().into();
                if lock == self.funder_lock {
                    let op = OutPoint::new(cellbase.hash.pack(), i as u32);
                    self.wallet.push((op, out.capacity.value()));
                }
            }
        }
        self.scanned = tip;
    }

    pub fn balance(&self) -> u64 {
        self.wallet.iter().map(|(_, c)| c).sum()
    }

    // ------------------------------------------------------------------ funding

    /// Choose funder cells worth at least `amount` (not removed until a tx is accepted).
    pub fn pick(&self, amount: u64) -> Vec<(OutPoint, u64)> {
        let mut picked = Vec::new();
        let mut total = 0u64;
        for cell in &self.wallet {
            if total >= amount {
                break;
            }
            total += cell.1;
            picked.push(cell.clone());
        }
        assert!(total >= amount, "funder has {total}, needs {amount}; mine more");
        picked
    }

    /// Append funder inputs and a change output so the transaction balances with FEE.
    /// `other_inputs_capacity` is the capacity of the inputs already present.
    /// Returns the tx and the indices of the funder (secp) inputs.
    pub fn fund(&self, tx: &TransactionView, other_inputs_capacity: u64) -> (TransactionView, Vec<usize>) {
        let outputs: u64 = tx.outputs().into_iter().map(|o| Unpack::<u64>::unpack(&o.capacity())).sum();
        // 62 CKB keeps the change cell above its own occupied capacity.
        let need = (outputs + FEE + ckb(62)).saturating_sub(other_inputs_capacity);
        let picked = self.pick(need);
        let picked_total: u64 = picked.iter().map(|(_, c)| c).sum();
        let change = picked_total + other_inputs_capacity - outputs - FEE;
        let first = tx.inputs().len();
        let mut b = tx.as_advanced_builder();
        for (op, _) in &picked {
            b = b.input(CellInput::new(op.clone(), 0));
        }
        let tx = b
            .output(output(change, &self.funder_lock, None))
            .output_data(Bytes::new().pack())
            .cell_dep(self.secp_dep.clone())
            .build();
        let group: Vec<usize> = (first..first + picked.len()).collect();
        // One witness slot per input, placed before any extra witness already present.
        let mut witnesses = witnesses_of(&tx);
        for i in &group {
            witnesses.insert(*i, Vec::new());
        }
        let tx = tx
            .as_advanced_builder()
            .set_witnesses(witnesses.into_iter().map(|w| Bytes::from(w).pack()).collect())
            .build();
        (tx, group)
    }

    /// secp256k1_blake160_sighash_all signature for the funder inputs `group`.
    /// Must run after every witness at index >= input count is final.
    pub fn sign_secp(&self, tx: &TransactionView, group: &[usize]) -> TransactionView {
        let placeholder = witness_args(Some(&[0u8; 65]), None, None);
        let tx = set_witness(tx, group[0], placeholder.clone());
        let witnesses = witnesses_of(&tx);
        let mut hasher = new_blake2b();
        hasher.update(tx.hash().as_slice());
        let mut feed = |w: &[u8]| {
            hasher.update(&(w.len() as u64).to_le_bytes());
            hasher.update(w);
        };
        feed(&placeholder);
        for i in &group[1..] {
            feed(&witnesses[*i]);
        }
        for w in witnesses.iter().skip(tx.inputs().len()) {
            feed(w);
        }
        let mut message = [0u8; 32];
        hasher.finalize(&mut message);
        let sig = self.key.sign_recoverable(&H256::from(message)).unwrap().serialize();
        set_witness(&tx, group[0], witness_args(Some(&sig), None, None))
    }

    // ------------------------------------------------------------------ submission

    fn tx_json(tx: &TransactionView) -> Value {
        serde_json::to_value(json::Transaction::from(tx.data())).unwrap()
    }

    /// Pool admission without inserting: Ok(cycles) or the node's rejection text.
    pub fn dry_run(&self, tx: &TransactionView) -> Result<u64, String> {
        let v = self.rpc("test_tx_pool_accept", json!([Self::tx_json(tx), "passthrough"]))?;
        Ok(u64::from_str_radix(v["cycles"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap())
    }

    /// Submit to the pool; on acceptance the funder wallet is updated.
    pub fn submit(&mut self, tx: &TransactionView) -> Submit {
        let v = self.rpc("send_transaction", json!([Self::tx_json(tx), "passthrough"]))?;
        let hash: H256 = serde_json::from_value(v).unwrap();
        assert_eq!(hash.as_bytes(), tx.hash().as_slice(), "node computed a different tx hash");
        let spent: Vec<OutPoint> = tx.inputs().into_iter().map(|i| i.previous_output()).collect();
        self.wallet.retain(|(op, _)| !spent.contains(op));
        for (i, out) in tx.outputs().into_iter().enumerate() {
            if out.lock() == self.funder_lock && out.type_().is_none() {
                self.wallet.push((OutPoint::new(tx.hash(), i as u32), out.capacity().unpack()));
            }
        }
        Ok(hash)
    }

    /// "pending" | "proposed" | "committed" | "rejected" | "unknown"
    pub fn status(&self, hash: &H256) -> String {
        let v = self.rpc("get_transaction", json!([hash])).unwrap();
        v["tx_status"]["status"].as_str().unwrap_or("unknown").to_string()
    }

    /// Block number a committed transaction is in.
    pub fn block_of(&self, hash: &H256) -> u64 {
        let v = self.rpc("get_transaction", json!([hash])).unwrap();
        let n = v["tx_status"]["block_number"].as_str().expect("committed");
        u64::from_str_radix(n.trim_start_matches("0x"), 16).unwrap()
    }

    pub fn reject_reason(&self, hash: &H256) -> String {
        let v = self.rpc("get_transaction", json!([hash])).unwrap();
        v["tx_status"]["reason"].to_string()
    }

    /// Mine until `hash` is committed (propose + commit takes a few blocks).
    pub fn commit(&mut self, hash: &H256) {
        for _ in 0..20 {
            if self.status(hash) == "committed" {
                return;
            }
            self.mine(1);
        }
        panic!("tx {hash:#x} not committed: {} {}", self.status(hash), self.reject_reason(hash));
    }

    /// Submit, expect acceptance, commit. Returns the cycles the node measured.
    pub fn send_ok(&mut self, tx: &TransactionView) -> u64 {
        let cycles = self.dry_run(tx).unwrap_or_else(|e| panic!("pool refused: {e}"));
        let hash = self.submit(tx).unwrap_or_else(|e| panic!("pool refused: {e}"));
        self.commit(&hash);
        cycles
    }

    // ------------------------------------------------------------------ contracts

    fn deploy(&mut self, binaries: &[&str]) {
        let mut b = TransactionView::new_advanced_builder();
        let blobs: Vec<Bytes> = binaries.iter().map(|n| read_bin_from("devnet", n)).collect();
        for blob in &blobs {
            // Locked by the funder: fine for a throwaway chain. A public deployment
            // must use an unspendable lock so the code cell stays live.
            b = b
                .output(output(ckb(blob.len() as u64 + 100), &self.funder_lock, None))
                .output_data(blob.pack());
        }
        let (tx, group) = self.fund(&b.build(), 0);
        let tx = self.sign_secp(&tx, &group);
        let size = tx.data().as_slice().len();
        self.send_ok(&tx);
        // Deployed code cells are not spendable funds.
        let hash = tx.hash();
        self.wallet.retain(|(op, _)| !(op.tx_hash() == hash && (Unpack::<u32>::unpack(&op.index()) as usize) < blobs.len()));
        for (i, (name, blob)) in binaries.iter().zip(&blobs).enumerate() {
            let deployed = Deployed {
                out_point: OutPoint::new(hash.clone(), i as u32),
                code: CodeRef::of(blob),
                len: blob.len(),
            };
            if *name == "account-kernel" {
                self.kernel = deployed;
            } else {
                self.verifiers.insert(name.to_string(), deployed);
            }
        }
        assert!(self.kernel.len > 0, "account-kernel must be deployed");
        println!("deployed {} binaries in one {size}-byte transaction", binaries.len());
    }

    /// Deployment manifest in the schema of deploy/testnet.template.json.
    pub fn manifest(&self) -> Value {
        let cell = |name: &str, d: &Deployed| {
            let (algorithm, suite) = verifier_meta(name);
            json!({
                "name": name,
                "out_point": {
                    "tx_hash": format!("{:#x}", d.out_point.tx_hash()),
                    "index": Unpack::<u32>::unpack(&d.out_point.index()),
                },
                "data_hash": format!("0x{}", hex::encode(d.code.data_hash)),
                "sha512": format!("0x{}", hex::encode(d.code.sha512)),
                "hash_type": "data2",
                "size": d.len,
                "abi": 2,
                "profile": 1,
                "algorithm": algorithm,
                "suite": suite,
            })
        };
        json!({
            "schema_version": 1,
            "network": "ckb-devnet",
            "status": "LIVE",
            "genesis_hash": format!("0x{}", hex::encode(self.genesis)),
            "kernel": cell("account-kernel", &self.kernel),
            "verifiers": self.verifiers.iter().map(|(n, d)| cell(n, d)).collect::<Vec<_>>(),
            "rpc_candidates": [self.url],
            "system": { "secp256k1_dep_group_tx": self.secp_dep_tx_hash() },
            "pages_url": null,
            "source_commit": null,
            "note": "Throwaway local dev chain."
        })
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    /// This run's throwaway funding key (dev chain only; never a real key).
    pub fn funder_key_hex(&self) -> String {
        hex::encode(self.key_bytes)
    }

    pub fn secp_dep_tx_hash(&self) -> String {
        format!("{:#x}", self.secp_dep.out_point().tx_hash())
    }

    pub fn signer(&self) -> Signer {
        Signer { network: self.genesis, kernel_hash: self.kernel.code.data_hash }
    }

    pub fn verifier_for(&self, key: &Key) -> &Deployed {
        &self.verifiers[qa_vm_tests::verifier_build(key)]
    }

    pub fn entry(&self, slot: u16, key: Key, capabilities: u16) -> EntrySpec {
        EntrySpec { slot, weight: 1, capabilities, code: self.verifier_for(&key).code.clone(), key }
    }

    /// Kernel + every deployed verifier + secp is added by `fund`.
    pub fn code_deps(&self) -> Vec<CellDep> {
        let mut deps = vec![self.kernel.dep()];
        deps.extend(self.verifiers.values().map(|d| d.dep()));
        deps
    }

    pub fn state_dep(account: &Account) -> CellDep {
        CellDep::new_builder().out_point(account.state.clone()).dep_type(DepType::Code).build()
    }

    // ------------------------------------------------------------------ account txs

    /// Signed account creation funded by the funder. State is output 0.
    pub fn build_create(&self, spec: &StateSpec) -> (TransactionView, Account) {
        let state_bytes = spec.to_bytes();
        let capacity = ckb(state_bytes.len() as u64 + 141);
        // The creation id needs the first input, so choose funding before the outputs.
        let picked = self.pick(capacity + FEE + ckb(62));
        let first = CellInput::new(picked[0].0.clone(), 0);
        let (type_script, lock, account_id) = self.signer().identity(&first, 0);
        let skeleton = TransactionView::new_advanced_builder()
            .output(output(capacity, &lock, Some(&type_script)))
            .output_data(Bytes::from(state_bytes.clone()).pack())
            .cell_deps(self.code_deps())
            .build();
        let (tx, group) = self.fund(&skeleton, 0);
        assert_eq!(tx.inputs().get(0).unwrap().as_slice(), first.as_slice(), "funding order changed");
        // Creation proofs first (they exclude witnesses), then the fee signature, which
        // covers the envelope as an extra witness.
        let envelope = self.signer().genesis_envelope(
            &tx, &type_script, &lock, &account_id, &state_bytes, 0, &spec.entries,
        );
        let tx = set_witness(&tx, tx.inputs().len(), envelope);
        let tx = self.sign_secp(&tx, &group);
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

    /// Pay `capacity` to the account lock; returns the committed asset cell.
    pub fn deposit(&mut self, account: &Account, capacity: u64) -> OutPoint {
        let skeleton = TransactionView::new_advanced_builder()
            .output(output(capacity, &account.lock, None))
            .output_data(Bytes::new().pack())
            .build();
        let (tx, group) = self.fund(&skeleton, 0);
        let tx = self.sign_secp(&tx, &group);
        self.send_ok(&tx);
        OutPoint::new(tx.hash(), 0)
    }

    /// Signed SPEND of one asset cell (capacity `asset_capacity`) back to the funder,
    /// reading the account state from `state_dep`. The account pays its own fee.
    pub fn build_spend(
        &self,
        account: &Account,
        asset: &OutPoint,
        asset_capacity: u64,
        slots: &[u16],
    ) -> TransactionView {
        let tx = TransactionView::new_advanced_builder()
            .input(CellInput::new(asset.clone(), 0))
            .output(output(asset_capacity - FEE, &self.funder_lock, None))
            .output_data(Bytes::new().pack())
            .cell_deps(self.code_deps())
            .cell_dep(Self::state_dep(account))
            .build();
        let tx = set_witness(&tx, 0, witness_args(Some(&[0u8]), None, None));
        self.signer().sign_spend(account, &tx, &[0], slots)
    }

    /// Signed state transition: input 0 = state (with `since`), funder pays the fee.
    #[allow(clippy::too_many_arguments)]
    pub fn build_transition(
        &self,
        account: &Account,
        operation: u8,
        new_spec: &StateSpec,
        auth_slots: &[u16],
        enroll_slots: &[u16],
        since: u64,
    ) -> TransactionView {
        let new_state = new_spec.to_bytes();
        let capacity = account.state_capacity.max(ckb(new_state.len() as u64 + 141));
        let skeleton = TransactionView::new_advanced_builder()
            .input(CellInput::new(account.state.clone(), since))
            .output(output(capacity, &account.lock, Some(&account.type_script)))
            .output_data(Bytes::from(new_state.clone()).pack())
            .cell_deps(self.code_deps())
            .build();
        let skeleton = set_witness(&skeleton, 0, witness_args(Some(&[0u8]), None, None));
        let (tx, group) = self.fund(&skeleton, account.state_capacity);
        // The account transcript ignores other parties' input witnesses, and the secp
        // digest covers only its own group plus extra witnesses, so order is free here.
        let tx = self.signer().sign_transition(
            account, &tx, operation, new_spec, &new_state, auth_slots, enroll_slots,
        );
        self.sign_secp(&tx, &group)
    }

    /// The account as it stands once `tx` (a transition with the state at output 0) commits.
    pub fn advanced(account: &Account, tx: &TransactionView, new_spec: &StateSpec) -> Account {
        Account {
            state: OutPoint::new(tx.hash(), 0),
            state_capacity: tx.outputs().get(0).unwrap().capacity().unpack(),
            spec: new_spec.clone(),
            state_bytes: new_spec.to_bytes(),
            ..account.clone()
        }
    }

    /// Roll the chain back to `number` (IntegrationTest RPC) to simulate a reorg.
    pub fn truncate_to(&mut self, number: u64) {
        let v = self.rpc("get_block_hash", json!([format!("{number:#x}")])).unwrap();
        self.rpc("truncate", json!([v])).expect("truncate");
        self.scanned = self.scanned.min(number);
    }
}

/// (algorithm id, SLH-DSA suite id) served by a per-parameter-set verifier build.
pub fn verifier_meta(name: &str) -> (Option<u32>, Option<u8>) {
    const SUITES: [(&str, u8); 12] = [
        ("sha2-128s", 0x01), ("sha2-128f", 0x02), ("sha2-192s", 0x03), ("sha2-192f", 0x04),
        ("sha2-256s", 0x05), ("sha2-256f", 0x06), ("shake-128s", 0x11), ("shake-128f", 0x12),
        ("shake-192s", 0x13), ("shake-192f", 0x14), ("shake-256s", 0x15), ("shake-256f", 0x16),
    ];
    match name {
        "verifier-mldsa44" => (Some(0x101), None),
        "verifier-mldsa65" => (Some(0x102), None),
        "verifier-mldsa87" => (Some(0x103), None),
        _ => match name.strip_prefix("verifier-slhdsa-") {
            Some(suite) => (Some(0x201), SUITES.iter().find(|(n, _)| *n == suite).map(|(_, id)| *id)),
            None => (None, None),
        },
    }
}

/// The node's rejection must name this kernel exit code.
pub fn assert_script_error<T: std::fmt::Debug>(result: Result<T, String>, want: qa_protocol::Error) {
    let err = result.expect_err("node must reject");
    assert!(
        err.contains(&format!("error code {} ", want.code())),
        "expected {want:?} ({}), node said: {err}",
        want.code()
    );
}

/// The node's rejection must contain `needle` (a consensus/pool rule, not a script).
pub fn assert_node_error<T: std::fmt::Debug>(result: Result<T, String>, needle: &str) {
    let err = result.expect_err("node must reject");
    assert!(err.contains(needle), "expected {needle:?}, node said: {err}");
}

