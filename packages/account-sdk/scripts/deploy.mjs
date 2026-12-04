#!/usr/bin/env node
/**
 * Deploy the on-chain binaries of one build directory and write a deployment manifest.
 *
 *   node packages/account-sdk/scripts/deploy.mjs \
 *     --build build/testnet --rpc https://testnet.ckb.dev --lock burn|self \
 *     [--set default|deployed|all | --only name,name] [--commit <git sha>] \
 *     [--out deploy/testnet.json] [--broadcast]
 *
 * Without --broadcast nothing is sent: the transactions are built, checked and printed.
 * The funding key is read from the environment variable QA_DEPLOY_KEY (32-byte hex) and
 * from nowhere else. It is never written or logged.
 *
 * Refuses: mainnet; a build made for a different genesis hash; binaries that do not
 * match the build's SHA256SUMS; the forgeable test fixture on any public network.
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ccc } from "@ckb-ccc/core";
import { cccA } from "@ckb-ccc/core/advanced";

const FIXTURE_MARK = "QA_TEST_FIXTURE_FORGEABLE_NOT_A_SIGNATURE";
const SETS = {
  default: ["account-kernel", "verifier-mldsa65", "verifier-slhdsa-sha2-192s"],
  deployed: [
    "account-kernel", "verifier-mldsa44", "verifier-mldsa65", "verifier-mldsa87",
    "verifier-slhdsa-sha2-128s", "verifier-slhdsa-sha2-192s", "verifier-slhdsa-sha2-256s",
  ],
};
const SUITES = {
  "sha2-128s": 0x01, "sha2-128f": 0x02, "sha2-192s": 0x03, "sha2-192f": 0x04, "sha2-256s": 0x05, "sha2-256f": 0x06,
  "shake-128s": 0x11, "shake-128f": 0x12, "shake-192s": 0x13, "shake-192f": 0x14, "shake-256s": 0x15, "shake-256f": 0x16,
};
const MLDSA = { "verifier-mldsa44": 0x101, "verifier-mldsa65": 0x102, "verifier-mldsa87": 0x103 };
/** Keep each transaction well under the 597,000-byte block limit. */
const MAX_TX_DATA = 400_000;
const FEE_RATE = 1200n;
const MAX_FEE = 5n * 100_000_000n;

function fail(message) {
  console.error(`deploy: ${message}`);
  process.exit(1);
}

function args() {
  const out = {};
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) fail(`unexpected argument ${a}`);
    const key = a.slice(2);
    if (key === "broadcast") out.broadcast = true;
    else out[key] = argv[++i] ?? fail(`--${key} needs a value`);
  }
  return out;
}

const opt = args();
for (const need of ["build", "rpc", "lock"]) if (!opt[need]) fail(`--${need} is required`);
if (opt.lock !== "burn" && opt.lock !== "self") fail("--lock must be burn or self");
const keyHex = process.env.QA_DEPLOY_KEY;
if (!keyHex || !/^(0x)?[0-9a-fA-F]{64}$/.test(keyHex)) fail("set QA_DEPLOY_KEY to a 32-byte hex private key");

async function rpc(method, params = []) {
  const res = await fetch(opt.rpc, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ id: 1, jsonrpc: "2.0", method, params }),
  });
  const body = await res.json();
  if (body.error) throw new Error(`${method}: ${JSON.stringify(body.error)}`);
  return body.result;
}

const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const sha512 = (b) => createHash("sha512").update(b).digest("hex");

function meta(name) {
  if (name in MLDSA) return { algorithm: MLDSA[name], suite: null };
  const suite = SUITES[name.replace("verifier-slhdsa-", "")];
  if (name.startsWith("verifier-slhdsa-") && suite !== undefined) return { algorithm: 0x201, suite };
  if (name === "account-kernel") return { algorithm: null, suite: null };
  fail(`${name} is not a deployable binary`);
}

// ---- network ---------------------------------------------------------------------
const info = await rpc("get_blockchain_info");
const genesis = await rpc("get_block_hash", ["0x0"]);
let network;
if (info.chain === "ckb_testnet") network = "ckb-testnet";
else if (info.chain === "ckb_dev" && opt["devnet-secp-dep"]) network = "ckb-devnet";
else fail(`refusing chain "${info.chain}": only the public testnet (or a dev chain with --devnet-secp-dep) is supported`);

const domain = readFileSync(join(opt.build, "NETWORK_DOMAIN"), "utf8").trim().replace(/^0x/, "");
if (`0x${domain}` !== genesis) fail(`build is for genesis 0x${domain}, node reports ${genesis}`);

// ---- binaries --------------------------------------------------------------------
const sums = new Map(
  readFileSync(join(opt.build, "SHA256SUMS"), "utf8").trim().split("\n").map((l) => l.trim().split(/\s+/).reverse()),
);
const names = opt.only ? opt.only.split(",") : opt.set === "all" ? [...sums.keys()] : SETS[opt.set ?? "default"];
if (!names) fail(`unknown --set ${opt.set}`);
if (!names.includes("account-kernel")) fail("the kernel must be part of every deployment");
const binaries = names.map((name) => {
  const data = readFileSync(join(opt.build, name));
  if (sums.get(name) !== sha256(data)) fail(`${name} does not match ${opt.build}/SHA256SUMS`);
  if (data.includes(FIXTURE_MARK)) fail(`${name} contains the forgeable test fixture`);
  return { name, data, dataHash: ccc.hashCkb(data), sha512: `0x${sha512(data)}`, ...meta(name) };
});

// ---- client and locks ------------------------------------------------------------
const scripts =
  network === "ckb-devnet"
    ? {
        ...cccA.TESTNET_SCRIPTS,
        [ccc.KnownScript.Secp256k1Blake160]: {
          codeHash: "0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8",
          hashType: "type",
          cellDeps: [{ cellDep: { outPoint: { txHash: opt["devnet-secp-dep"], index: 0 }, depType: "depGroup" } }],
        },
      }
    : undefined;
const client = new ccc.ClientPublicTestnet({ url: opt.rpc, ...(scripts ? { scripts } : {}) });
const signer = new ccc.SignerCkbPrivateKey(client, keyHex.startsWith("0x") ? keyHex : `0x${keyHex}`);
const self = (await signer.getRecommendedAddressObj()).script;
// "burn": the system secp256k1 lock with an all-zero key hash. Nobody can ever spend the
// cell, so the code cannot disappear; the capacity is gone for good.
const codeLock =
  opt.lock === "self"
    ? self
    : await ccc.Script.fromKnownScript(client, ccc.KnownScript.Secp256k1Blake160, `0x${"00".repeat(20)}`);

// ---- transactions ----------------------------------------------------------------
const batches = [[]];
for (const b of binaries) {
  const last = batches[batches.length - 1];
  if (last.length && last.reduce((n, x) => n + x.data.length, 0) + b.data.length > MAX_TX_DATA) batches.push([b]);
  else last.push(b);
}

async function provenFee(tx) {
  let inputs = 0n;
  for (const input of tx.inputs) {
    const src = await client.getTransaction(input.previousOutput.txHash);
    if (!src || src.transaction.hash() !== input.previousOutput.txHash) fail("node returned a wrong source transaction");
    inputs += src.transaction.outputs[Number(input.previousOutput.index)].capacity;
  }
  return inputs - tx.getOutputsCapacity();
}

// The next transaction picks its inputs from the indexer, which trails the chain. Until
// the indexer has seen the committing block it still lists the cells just spent.
async function indexed(blockNumber) {
  for (let i = 0; i < 300; i++) {
    const tip = await rpc("get_indexer_tip");
    if (tip && BigInt(tip.block_number) >= BigInt(blockNumber)) return;
    await new Promise((r) => setTimeout(r, 200));
  }
  fail(`indexer has not reached block ${BigInt(blockNumber)}; rerun once it catches up`);
}

async function committed(hash) {
  for (let i = 0; i < 180; i++) {
    const s = await rpc("get_transaction", [hash]);
    if (s?.tx_status?.status === "committed") return indexed(s.tx_status.block_number);
    if (s?.tx_status?.status === "rejected") fail(`transaction ${hash} rejected: ${s.tx_status.reason}`);
    if (opt["devnet-mine"]) await rpc("generate_block");
    else await new Promise((r) => setTimeout(r, 5000));
  }
  fail(`transaction ${hash} not committed after 15 minutes; rerun once it settles`);
}

console.log(`network   ${network} (${genesis})`);
console.log(`deployer  ${(await signer.getRecommendedAddress())}`);
console.log(`code lock ${opt.lock === "burn" ? "burned (unspendable)" : "deployer (spendable by the deploy key)"}`);
let totalCapacity = 0n;
const placed = [];
for (const [n, batch] of batches.entries()) {
  const tx = ccc.Transaction.from({
    outputs: batch.map(() => ({ lock: codeLock })),
    outputsData: batch.map((b) => ccc.hexFrom(b.data)),
  });
  await tx.completeInputsByCapacity(signer);
  await tx.completeFeeBy(signer, FEE_RATE);
  batch.forEach((b, i) => {
    if (tx.outputsData[i] !== ccc.hexFrom(b.data) || !tx.outputs[i].lock.eq(codeLock)) fail("code output changed during fee completion");
  });
  const fee = await provenFee(tx);
  if (fee < 0n || fee > MAX_FEE) fail(`fee ${fee} shannons is outside the allowed range`);
  const capacity = batch.reduce((sum, _, i) => sum + tx.outputs[i].capacity, 0n);
  totalCapacity += capacity;
  const signed = await signer.signTransaction(tx);
  console.log(
    `tx ${n + 1}/${batches.length}: ${batch.map((b) => b.name).join(", ")}\n` +
      `   size ${signed.toBytes().length} bytes, locks ${ccc.fixedPointToString(capacity)} CKB in code cells, fee ${ccc.fixedPointToString(fee)} CKB`,
  );
  if (!opt.broadcast) continue;
  const hash = await client.sendTransaction(signed, "passthrough");
  console.log(`   sent ${hash}`);
  await committed(hash);
  await client.cache.clear();
  batch.forEach((b, index) => placed.push({ ...b, txHash: hash, index }));
}
console.log(`total capacity in code cells: ${ccc.fixedPointToString(totalCapacity)} CKB`);
if (!opt.broadcast) {
  console.log("dry run: nothing was sent. Add --broadcast to deploy.");
  process.exit(0);
}

// ---- verify on chain, then write the manifest ------------------------------------
for (const p of placed) {
  const live = await rpc("get_live_cell", [{ tx_hash: p.txHash, index: `0x${p.index.toString(16)}` }, true]);
  if (live.status !== "live" || live.cell.data.hash !== p.dataHash) fail(`${p.name} is not live with the expected data hash`);
  if (`0x${sha512(Buffer.from(live.cell.data.content.slice(2), "hex"))}` !== p.sha512) fail(`${p.name}: on-chain bytes differ`);
}
const cell = (p) => ({
  name: p.name,
  out_point: { tx_hash: p.txHash, index: p.index },
  data_hash: p.dataHash,
  sha512: p.sha512,
  hash_type: "data2",
  size: p.data.length,
  abi: 2,
  profile: 1,
  algorithm: p.algorithm,
  suite: p.suite,
});
const manifest = {
  schema_version: 1,
  network,
  status: "LIVE",
  genesis_hash: genesis,
  kernel: cell(placed.find((p) => p.name === "account-kernel")),
  verifiers: placed.filter((p) => p.name !== "account-kernel").map(cell),
  rpc_candidates: network === "ckb-testnet" ? ["https://testnet.ckb.dev", "https://testnet.ckbapp.dev"] : [opt.rpc],
  ...(network === "ckb-devnet" ? { system: { secp256k1_dep_group_tx: opt["devnet-secp-dep"] } } : {}),
  pages_url: null,
  source_commit: opt.commit ?? null,
  code_lock: opt.lock,
  deployed_at_tip: await rpc("get_tip_block_number"),
  note: "Testnet reference deployment. Unaudited. Not for mainnet or real funds.",
};
const out = opt.out ?? "deploy/testnet.json";
writeFileSync(out, JSON.stringify(manifest, null, 2) + "\n");
console.log(`verified ${placed.length} live code cells; manifest written to ${out}`);
