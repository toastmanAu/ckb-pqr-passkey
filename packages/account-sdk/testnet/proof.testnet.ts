/**
 * Proof on the public CKB testnet against the deployed code cells of deploy/testnet.json:
 * create a dual-PQ account, fund it, spend with both families, rotate the ML-DSA key,
 * show the node refuses the old key, sweep the rest back. Sends real transactions.
 *
 *   QA_TESTNET_KEY=<funded secp256k1 key> QA_TESTNET_KEYS_OUT=<file outside the repo> \
 *     pnpm exec vitest run --config vitest.testnet.config.ts
 *
 * Writes deploy/testnet-proof.json (public data only). The account's PQ seeds go to
 * QA_TESTNET_KEYS_OUT so the account stays usable; they are never logged.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { ccc } from "@ckb-ccc/core";
import { expect, it } from "vitest";
import {
  ALG, OP, buildCreate, buildSpend, buildTransition, entryFor, findState, listAssets, nextState,
  parseManifest, scriptFromPacked, uniformPolicies, verifyManifest,
  type IdentityJson, type KeyJson, type SlotKey, type StateJson,
} from "../src/index.js";
import { loadCoreNode } from "../src/node.js";

const env = (name: string): string => {
  const v = process.env[name];
  if (!v) throw new Error(`${name} not set`);
  return v;
};
const RPC = process.env.QA_TESTNET_RPC ?? "https://testnet.ckb.dev";
const ROOT = new URL("../../../", import.meta.url);
const CKB = 100_000_000n;
const client = new ccc.ClientPublicTestnet({ url: RPC });
const funder = new ccc.SignerCkbPrivateKey(client, env("QA_TESTNET_KEY"));
const keysOut = env("QA_TESTNET_KEYS_OUT");

async function rpc<T>(method: string, params: unknown[] = []): Promise<T> {
  const res = await fetch(RPC, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ id: 1, jsonrpc: "2.0", method, params }),
  });
  const body = (await res.json()) as { result?: T; error?: unknown };
  if (body.error) throw new Error(JSON.stringify(body.error));
  return body.result as T;
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

type Step = { step: string; tx_hash: string; block: number; cycles: number; bytes: number; fee_shannons: string };
const proof: { steps: Step[]; [k: string]: unknown } = { steps: [] };
const save = () => writeFileSync(new URL("deploy/testnet-proof.json", ROOT), JSON.stringify(proof, null, 2) + "\n");

/** Broadcast, wait for commitment, then for the indexer to pass the commit block. */
async function commit(step: string, tx: ccc.Transaction, fee: bigint): Promise<void> {
  const hash = await client.sendTransaction(tx, "passthrough");
  console.log(`${step}: sent ${hash}`);
  for (let i = 0; i < 240; i++) {
    await sleep(5000);
    const s = await rpc<{ cycles?: string; tx_status: { status: string; block_number?: string; reason?: string } }>(
      "get_transaction", [hash],
    );
    if (s.tx_status.status === "rejected") throw new Error(`${step} rejected: ${s.tx_status.reason}`);
    if (s.tx_status.status !== "committed") continue;
    const block = Number(s.tx_status.block_number);
    for (let j = 0; j < 120; j++) {
      const tip = await rpc<{ block_number: string } | null>("get_indexer_tip");
      if (tip && Number(tip.block_number) >= block) break;
      await sleep(1000);
    }
    await sleep(3000); // the public endpoint is load-balanced; let the other backends catch up
    await client.cache.clear();
    proof.steps.push({ step, tx_hash: hash, block, cycles: Number(s.cycles ?? 0), bytes: tx.toBytes().length, fee_shannons: fee.toString() });
    save();
    console.log(`${step}: committed in block ${block}, cycles ${Number(s.cycles ?? 0)}`);
    return;
  }
  throw new Error(`${step}: ${hash} not committed after 20 minutes`);
}

const seed = (n: number) => Buffer.from(crypto.getRandomValues(new Uint8Array(n))).toString("hex");
const mldsa = (): KeyJson => ({ type: "mldsa", algorithm: ALG.MLDSA65, seed: seed(32) });
const slh = (): KeyJson => ({ type: "slh", suite: 3, skSeed: seed(24), skPrf: seed(24), pkSeed: seed(24) });

it("create, fund, spend, rotate and sweep on the public testnet", async () => {
  const core = await loadCoreNode();
  const manifestJson = JSON.parse(readFileSync(new URL("deploy/testnet.json", ROOT), "utf8"));
  const manifest = parseManifest(manifestJson);
  const evidence = await verifyManifest(client, manifest);
  expect(evidence.cells.map((c) => c.name)).toEqual(["account-kernel", "verifier-mldsa65", "verifier-slhdsa-sha2-192s"]);
  proof.network = manifestJson.network;
  proof.genesis_hash = manifestJson.genesis_hash;
  proof.deployment_tx = manifestJson.kernel.out_point.tx_hash;
  proof.rpc = RPC;
  proof.started = new Date().toISOString();

  const keys: Record<number, KeyJson> = { 1: mldsa(), 2: slh() };
  const pick = (...slots: number[]): SlotKey[] => slots.map((slot) => ({ slot, key: keys[slot]! }));
  let identity: IdentityJson | null = null;
  const persist = () => writeFileSync(keysOut, JSON.stringify({ identity, keys }, null, 2), { mode: 0o600 });
  persist();
  const funderLock = (await funder.getRecommendedAddressObj()).script;

  // 1. CREATE
  let stateJson: StateJson = {
    sequence: "0",
    recoveryDelay: null,
    floorMinPq: 2,
    entries: [
      await entryFor(core, manifest, { slot: 1, weight: 1, capabilities: 0x63, key: keys[1]! }),
      await entryFor(core, manifest, { slot: 2, weight: 1, capabilities: 0x63, key: keys[2]! }),
    ],
    policies: uniformPolicies([1, 2, 6, 7], 2, [2, 3]),
    pendingCommitment: null,
  };
  const created = await buildCreate({ core, client, manifest, funder, state: stateJson, keys: pick(1, 2) });
  identity = created.identity;
  persist();
  proof.account = identity;
  await commit("create", created.tx, created.fee);
  let state = await findState(core, client, identity);
  expect(state.parsed.sequence).toBe("0");
  expect(state.bytes).toBe(created.state);

  // 2. FUND (ordinary secp256k1 wallet pays into the account lock)
  const dep = ccc.Transaction.from({ outputs: [{ lock: scriptFromPacked(identity.lockScript), capacity: 300n * CKB }] });
  await dep.completeInputsByCapacity(funder);
  await dep.completeFeeBy(funder, 1200n);
  await commit("fund", await funder.signTransaction(dep), await dep.getFee(client));

  // 3. SPEND: one family is refused, both families are accepted by the network
  let inputs = (await listAssets(client, identity)).map((c) => c.outPoint);
  expect(inputs.length).toBe(1);
  await expect(
    buildSpend({ core, client, manifest, identity, state, inputs, sweepTo: funderLock, keys: pick(1) }),
  ).rejects.toThrow("PolicyNotMet (64)");
  const spent = await buildSpend({
    core, client, manifest, identity, state, inputs,
    payments: [{ lock: funderLock, capacity: 100n * CKB }],
    keys: pick(1, 2),
  });
  await commit("spend", spent.tx, spent.fee);

  // 4. ROTATE the ML-DSA key
  state = await findState(core, client, identity);
  const oldKey = keys[1]!;
  const newKey = mldsa();
  const successor = nextState(stateJson);
  successor.entries[0] = await entryFor(core, manifest, { slot: 1, weight: 1, capabilities: 0x63, key: newKey });
  const rotated = await buildTransition({
    core, client, manifest, funder, identity, state, operation: OP.ROTATE, successor,
    authKeys: pick(1, 2), enrollKeys: [{ slot: 1, key: newKey }],
  });
  keys[3] = newKey; // keep both until the rotation is committed
  persist();
  await commit("rotate", rotated.tx, rotated.fee);
  keys[1] = newKey;
  delete keys[3];
  persist();
  stateJson = successor;
  state = await findState(core, client, identity);
  expect(state.parsed.sequence).toBe("1");

  // 5. The replaced key is refused by the network
  inputs = (await listAssets(client, identity)).map((c) => c.outPoint);
  expect(inputs.length).toBe(1);
  const stale = await buildSpend({
    core, client, manifest, identity, state, inputs, sweepTo: funderLock,
    keys: [{ slot: 1, key: oldKey }, { slot: 2, key: keys[2]! }],
  });
  let refusal = "";
  try {
    await client.sendTransaction(stale.tx, "passthrough");
  } catch (e) {
    refusal = String((e as Error).message ?? e);
  }
  expect(refusal).toMatch(/error code 87 /);
  proof.old_key_refusal = { tx_hash_never_accepted: stale.tx.hash(), node_error: refusal.slice(0, 400) };
  save();

  // 6. SWEEP the rest back with the new key
  const swept = await buildSpend({ core, client, manifest, identity, state, inputs, sweepTo: funderLock, keys: pick(1, 2) });
  await commit("sweep", swept.tx, swept.fee);
  expect((await listAssets(client, identity)).length).toBe(0);
  proof.finished = new Date().toISOString();
  proof.final_state_sequence = "1";
  save();
});
