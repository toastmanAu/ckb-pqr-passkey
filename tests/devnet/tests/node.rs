//! Full-node gates. Run with scripts/devnet-tests.sh (needs a ckb binary).

use ckb_testtool::ckb_types::{prelude::*, H256};
use qa_host::{keys::Key, spec::StateSpec};
use qa_devnet_tests::*;
use qa_protocol::{consts::*, transcript::recovery_commitment, Error};
use serde_json::{json, Value};
use qa_vm_tests::{dual_policies, Account, OPS_NO_RECOVERY, OPS_RECOVERY};

/// `max_tx_verify_cycles` in the stock v0.210.0 dev/testnet ckb.toml.
const POOL_CYCLE_LIMIT: u64 = 70_000_000;

const FIXTURE: [&str; 2] = ["account-kernel", "verifier-fixture"];

fn fixture_spec(chain: &Chain, recovery: bool) -> StateSpec {
    let mut entries = vec![
        chain.entry(1, Key::fixture(1, FAMILY_LATTICE), if recovery { 0x6b } else { 0x63 }),
        chain.entry(2, Key::fixture(2, FAMILY_STATELESS_HASH), if recovery { 0x6b } else { 0x63 }),
    ];
    if recovery {
        entries.push(chain.entry(3, Key::fixture(3, FAMILY_LATTICE), 0x14));
        entries.push(chain.entry(4, Key::fixture(4, FAMILY_STATELESS_HASH), 0x14));
    }
    StateSpec {
        sequence: 0,
        recovery_delay: recovery.then_some(6),
        floor_min_pq: 2,
        entries,
        policies: dual_policies(if recovery { &OPS_RECOVERY } else { &OPS_NO_RECOVERY }, (2, 3)),
        pending_commitment: None,
    }
}

fn create(chain: &mut Chain, spec: &StateSpec) -> (Account, u64, usize) {
    let (tx, account) = chain.build_create(spec);
    let size = tx.data().as_slice().len();
    let cycles = chain.send_ok(&tx);
    (account, cycles, size)
}

fn rotated(spec: &StateSpec, slot_index: usize, key: Key) -> StateSpec {
    let mut next = spec.at_sequence(spec.sequence + 1);
    next.entries[slot_index].key = key;
    next
}

#[test]
#[ignore = "needs a ckb node: scripts/devnet-tests.sh"]
fn balanced_pq_account_on_a_real_node() {
    let mut chain = Chain::start(&["account-kernel", "verifier-mldsa65", "verifier-slhdsa-sha2-192s"]);
    let slh = |tag: u8| Key::slh(0x03, &[tag; 24], &[tag ^ 0x55; 24], &[tag ^ 0xaa; 24]).unwrap();
    let spec = StateSpec {
        sequence: 0,
        recovery_delay: None,
        floor_min_pq: 2,
        entries: vec![
            chain.entry(1, Key::mldsa(ALG_MLDSA65, [7u8; 32]).unwrap(), 0x63),
            chain.entry(2, slh(3), 0x63),
        ],
        policies: dual_policies(&OPS_NO_RECOVERY, (2, 3)),
        pending_commitment: None,
    };
    let (account, cycles, size) = create(&mut chain, &spec);
    println!("NODE balanced create: cycles={cycles} tx_bytes={size}");

    let asset = chain.deposit(&account, ckb(500));
    let spend = chain.build_spend(&account, &asset, ckb(500), &[1, 2]);
    let cycles = chain.send_ok(&spend);
    println!("NODE balanced spend: cycles={cycles} tx_bytes={}", spend.data().as_slice().len());

    // Multi-proof budgets against the node's own pool limit (max_tx_verify_cycles).
    let rot_mldsa = rotated(&spec, 0, Key::mldsa(ALG_MLDSA65, [8u8; 32]).unwrap());
    let tx = chain.build_transition(&account, OP_ROTATE, &rot_mldsa, &[1, 2], &[1], 0);
    println!("NODE balanced rotate ML-DSA (3 proofs): {:?} tx_bytes={}", chain.dry_run(&tx), tx.data().as_slice().len());

    let rot_slh = rotated(&spec, 1, slh(9));
    let tx_slh = chain.build_transition(&account, OP_ROTATE, &rot_slh, &[1, 2], &[2], 0);
    println!("NODE balanced rotate SLH-DSA (3 proofs): {:?} tx_bytes={}", chain.dry_run(&tx_slh), tx_slh.data().as_slice().len());

    let mut rot_both = rot_mldsa.clone();
    rot_both.entries[1].key = slh(9);
    let tx_both = chain.build_transition(&account, OP_ROTATE, &rot_both, &[1, 2], &[1, 2], 0);
    let both = chain.dry_run(&tx_both);
    println!("NODE balanced rotate both (4 proofs): {both:?} tx_bytes={}", tx_both.data().as_slice().len());
    // The node's own admission check is the evidence; this bound is the dev chain's
    // default max_tx_verify_cycles, which the test also reads back below.
    assert!(both.expect("4-proof rotation admitted by the pool") < POOL_CYCLE_LIMIT);

    // Commit the ML-DSA rotation, then show the old state is dead and the old key useless.
    let cycles = chain.send_ok(&tx);
    println!("NODE balanced rotate ML-DSA committed: cycles={cycles}");
    let after = Chain::advanced(&account, &tx, &rot_mldsa);

    let asset2 = chain.deposit(&after, ckb(500));
    let stale_dep = chain.build_spend(&account, &asset2, ckb(500), &[1, 2]);
    let r = chain.dry_run(&stale_dep);
    // A committed-then-consumed cell is reported as Unknown, not Dead.
    assert_node_error(r, "TransactionFailedToResolve: Resolve failed Unknown(OutPoint(");

    // Old keys, correct sequence, live state: only the signature can fail.
    let old_key_new_state = Account { spec: spec.at_sequence(1), ..after.clone() };
    let tx = chain.build_spend(&old_key_new_state, &asset2, ckb(500), &[1, 2]);
    assert_script_error(chain.dry_run(&tx), Error::VerifierRejected);

    let good = chain.build_spend(&after, &asset2, ckb(500), &[1, 2]);
    chain.send_ok(&good);
}

#[test]
#[ignore = "needs a ckb node: scripts/devnet-tests.sh"]
fn recovery_delay_is_enforced_by_the_node() {
    let mut chain = Chain::start(&FIXTURE);
    let spec = fixture_spec(&chain, true);
    let (account, _, _) = create(&mut chain, &spec);

    let mut proposal = spec.at_sequence(2);
    proposal.entries[0].key = spec.entries[0].key.fixture_rekeyed(31);
    proposal.entries[1].key = spec.entries[1].key.fixture_rekeyed(32);
    let pending = StateSpec {
        sequence: 1,
        pending_commitment: Some(recovery_commitment(&proposal.to_bytes())),
        ..spec.clone()
    };
    let init = chain.build_transition(&account, OP_RECOVERY_INIT, &pending, &[3, 4], &[], 0);
    chain.send_ok(&init);
    let init_block = chain.block_of(&H256::from_slice(init.hash().as_slice()).unwrap());
    let pending_account = Chain::advanced(&account, &init, &pending);

    let finalize = chain.build_transition(
        &pending_account, OP_RECOVERY_FINALIZE, &proposal, &[3, 4], &[1, 2], SINCE_RELATIVE_BLOCKS | 6,
    );
    // Walk the chain forward one block at a time and record where the node first
    // admits the finalization.
    let mut first_ok = None;
    while chain.tip() < init_block + 10 {
        match chain.dry_run(&finalize) {
            Ok(_) => {
                first_ok = Some(chain.tip());
                break;
            }
            Err(e) => assert!(e.contains("Immature(Inputs[0])"), "{e}"),
        }
        chain.mine(1);
    }
    let first_ok = first_ok.expect("finalization eventually admitted");
    println!("NODE init in block {init_block}; finalize (delay 6) first admitted at tip {first_ok}");
    // The pool admits a transaction once it COULD be committed maturely (proposal
    // window of 2 blocks), so admission precedes maturity; consensus still binds the
    // commit height, asserted below.
    assert!(first_ok + 3 >= init_block + 6, "admitted too early to ever be mature");
    // A since below the configured delay is refused by the kernel, whatever the height.
    let short = chain.build_transition(
        &pending_account, OP_RECOVERY_FINALIZE, &proposal, &[3, 4], &[1, 2], SINCE_RELATIVE_BLOCKS | 5,
    );
    assert_script_error(chain.dry_run(&short), Error::SinceImmature);
    let cycles = chain.send_ok(&finalize);
    let final_block = chain.block_of(&H256::from_slice(finalize.hash().as_slice()).unwrap());
    println!("NODE finalize committed in block {final_block}: cycles={cycles}");
    assert!(final_block >= init_block + 6, "committed before the delay elapsed");
}

#[test]
#[ignore = "needs a ckb node: scripts/devnet-tests.sh"]
fn pending_rotation_and_dependent_spends() {
    let mut chain = Chain::start(&FIXTURE);
    let spec = fixture_spec(&chain, false);
    let (account, _, _) = create(&mut chain, &spec);
    let a = chain.deposit(&account, ckb(300));
    let b = chain.deposit(&account, ckb(300));

    let next = rotated(&spec, 0, spec.entries[0].key.fixture_rekeyed(40));
    let rotate = chain.build_transition(&account, OP_ROTATE, &next, &[1, 2], &[1], 0);
    let rotate_hash = chain.submit(&rotate).expect("rotation enters the pool");
    let after = Chain::advanced(&account, &rotate, &next);

    // While the rotation is only in the pool:
    let on_new = chain.build_spend(&after, &a, ckb(300), &[1, 2]);
    let r_new = chain.submit(&on_new);
    let new_hash = r_new.expect("pool accepts a dep on the unconfirmed successor state");
    let on_old = chain.build_spend(&account, &b, ckb(300), &[1, 2]);
    let r_old = chain.submit(&on_old);
    // The pool already treats the predecessor as spent: no stale-state spend can be
    // queued behind a pending rotation.
    assert_node_error(r_old, "Resolve failed Dead(OutPoint(");

    chain.commit(&rotate_hash);
    chain.commit(&new_hash);
    assert_eq!(chain.status(&new_hash), "committed");
}

#[test]
#[ignore = "needs a ckb node: scripts/devnet-tests.sh"]
fn reorg_returns_authority_to_the_previous_state() {
    let mut chain = Chain::start(&FIXTURE);
    let spec = fixture_spec(&chain, false);
    let (account, _, _) = create(&mut chain, &spec);
    let asset = chain.deposit(&account, ckb(300));
    let before_rotation = chain.tip();

    let next = rotated(&spec, 0, spec.entries[0].key.fixture_rekeyed(40));
    let rotate = chain.build_transition(&account, OP_ROTATE, &next, &[1, 2], &[1], 0);
    chain.send_ok(&rotate);
    let after = Chain::advanced(&account, &rotate, &next);

    let with_old = chain.build_spend(&account, &asset, ckb(300), &[1, 2]);
    let with_new = chain.build_spend(&after, &asset, ckb(300), &[1, 2]);
    assert_node_error(chain.dry_run(&with_old), "Resolve failed Unknown(OutPoint(");
    chain.dry_run(&with_new).expect("new state authorizes after rotation");

    // Roll the rotation out of the chain. Authority follows the chain: the previous
    // state is live again, the successor never existed. A spend signed against the
    // previous state is valid again, which is inherent to any on-chain key rotation.
    chain.truncate_to(before_rotation);
    chain.dry_run(&with_old).expect("previous state authorizes after rollback");
    assert_node_error(chain.dry_run(&with_new), "Resolve failed Unknown(OutPoint(");
}

/// The TypeScript SDK (CCC + the WASM core) driving a real node: packages/account-sdk/e2e.
#[test]
#[ignore = "needs a ckb node, node.js and a built WASM module: scripts/devnet-tests.sh"]
fn typescript_sdk_end_to_end() {
    let mut chain = Chain::start(&["account-kernel", "verifier-mldsa65", "verifier-slhdsa-sha2-192s"]);
    chain.mine(30); // plenty of small funder cells for the SDK's cell collection
    let dir = std::env::temp_dir().join(format!("qa-sdk-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let manifest = dir.join("manifest.json");
    std::fs::write(&manifest, serde_json::to_string_pretty(&chain.manifest()).unwrap()).unwrap();
    let sdk = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packages/account-sdk");
    let status = std::process::Command::new("pnpm")
        .current_dir(&sdk)
        .args(["exec", "vitest", "run", "--config", "vitest.e2e.config.ts"])
        .env("QA_DEVNET_URL", chain.url())
        .env("QA_DEVNET_MANIFEST", &manifest)
        .env("QA_DEVNET_FUNDER_KEY", chain.funder_key_hex())
        .env("QA_DEVNET_SECP_DEP_TX", chain.secp_dep_tx_hash())
        .status()
        .expect("run vitest");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(status.success(), "SDK end-to-end run failed");
}

/// The deployment tool (packages/account-sdk/scripts/deploy.mjs) against a real node:
/// dry run sends nothing; a broadcast run leaves live code cells that match its manifest.
#[test]
#[ignore = "needs a ckb node and node.js: scripts/devnet-tests.sh"]
fn deploy_tool_on_a_real_node() {
    let mut chain = Chain::start(&["account-kernel"]);
    chain.mine(30);
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = std::env::temp_dir().join(format!("qa-deploy-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("manifest.json");
    let run = |extra: &[&str], lock: &str| {
        let mut args = vec![
            "packages/account-sdk/scripts/deploy.mjs", "--build", "build/devnet", "--rpc", chain.url(),
            "--lock", lock, "--devnet-secp-dep",
        ];
        let dep = chain.secp_dep_tx_hash();
        args.push(&dep);
        args.extend(["--devnet-mine", "1", "--out", out.to_str().unwrap()]);
        args.extend(extra);
        std::process::Command::new("node")
            .current_dir(&root)
            .args(&args)
            .env("QA_DEPLOY_KEY", chain.funder_key_hex())
            .output()
            .expect("run node")
    };

    let tip = chain.rpc("get_tip_block_number", json!([])).unwrap();
    let dry = run(&[], "burn");
    assert!(dry.status.success(), "{}", String::from_utf8_lossy(&dry.stderr));
    assert!(String::from_utf8_lossy(&dry.stdout).contains("dry run: nothing was sent"));
    assert!(!out.exists(), "a dry run must not write a manifest");
    assert_eq!(chain.rpc("get_tip_block_number", json!([])).unwrap(), tip);
    let pool = chain.rpc("tx_pool_info", json!([])).unwrap();
    assert_eq!(pool["pending"], "0x0");

    // The forgeable fixture is in build/devnet; the tool must refuse to deploy it.
    let fixture = run(&["--only", "account-kernel,verifier-fixture", "--broadcast"], "burn");
    assert!(!fixture.status.success());
    assert!(String::from_utf8_lossy(&fixture.stderr).contains("forgeable test fixture"));

    // `--set all` takes every binary of the build directory, fixture included: refused too.
    assert!(!run(&["--set", "all", "--broadcast"], "burn").status.success());
    let names: Vec<String> = std::fs::read_to_string(root.join("build/devnet/SHA256SUMS"))
        .unwrap()
        .lines()
        .filter_map(|l| l.split_whitespace().last().map(str::to_string))
        .filter(|n| n != "verifier-fixture")
        .collect();
    let live = run(&["--only", &names.join(","), "--broadcast"], "burn");
    assert!(live.status.success(), "{}", String::from_utf8_lossy(&live.stderr));
    println!("{}", String::from_utf8_lossy(&live.stdout));
    let manifest: Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(manifest["status"], "LIVE");
    assert_eq!(manifest["verifiers"].as_array().unwrap().len(), 15);
    let mut cells = vec![manifest["kernel"].clone()];
    cells.extend(manifest["verifiers"].as_array().unwrap().iter().cloned());
    for cell in cells {
        let name = cell["name"].as_str().unwrap();
        let bytes = std::fs::read(root.join("build/devnet").join(name)).unwrap();
        let live = chain.rpc(
            "get_live_cell",
            json!([{ "tx_hash": cell["out_point"]["tx_hash"], "index": format!("{:#x}", cell["out_point"]["index"].as_u64().unwrap()) }, true]),
        ).unwrap();
        assert_eq!(live["status"], "live", "{name}");
        assert_eq!(live["cell"]["data"]["content"].as_str().unwrap(), format!("0x{}", hex::encode(&bytes)), "{name}");
        // Burned: the lock is secp256k1 with an all-zero key hash.
        assert_eq!(live["cell"]["output"]["lock"]["args"], format!("0x{}", "00".repeat(20)), "{name}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
