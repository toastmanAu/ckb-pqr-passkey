/**
 * Recovery and upgrade operations on the public CKB testnet, against the deployed code
 * cells of deploy/testnet.json. Sends real transactions.
 *
 *   QA_TESTNET_KEY=<funded secp256k1 key> QA_TESTNET_KEYS_OUT=<file outside the repo> \
 *     pnpm exec vitest run --config vitest.testnet.config.ts testnet/upgrades.testnet.ts
 *
 * One fresh account goes through: CREATE, POLICY_UPGRADE (adds two recovery keys and a
 * delay), RECOVERY_INIT, RECOVERY_CANCEL, RECOVERY_INIT, an early RECOVERY_FINALIZE the
 * network refuses, RECOVERY_FINALIZE after the delay, VERIFIER_UPGRADE to a replacement
 * verifier, then a deposit and a SPEND checked by the replacement.
 *
 * The replacement verifier is NOT a new implementation. It is the deployed
 * SLH-DSA-SHA2-192s binary with REPLACEMENT_TRAILER appended, which gives it a different
 * code hash and the same behaviour. It exercises the upgrade mechanism only. Its cell is
 * locked to the funding key (spendable), unlike the burned reference cells.
 *
 * Writes deploy/testnet-upgrades-proof.json (public data only). PQ seeds go to
 * QA_TESTNET_KEYS_OUT and are never logged.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { ccc } from "@ckb-ccc/core";
import { expect, it } from "vitest";
import {
  ALG, OP, buildCreate, buildSpend, buildTransition, entryFor, finalizeSince, findState, listAssets,
  nextState, parseManifest, pendingState, scriptFromPacked, uniformPolicies, verifyManifest,
  type CodeCell, type IdentityJson, type KeyJson, type Manifest, type SlotKey, type StateJson,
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
/** Relative block delay between starting and finishing a recovery. */
const RECOVERY_DELAY = 12n;
const REPLACEMENT_BASE = "verifier-slhdsa-sha2-192s";
const REPLACEMENT_TRAILER =
  "\nckb-quantum-account replacement-test r2: verifier-slhdsa-sha2-192s plus this trailer; same code, different hash\n";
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
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

type Step = { step: string; tx_hash: string; block: number; cycles: number; bytes: number; fee_shannons: string };
const proof: { steps: Step[]; [k: string]: unknown } = { steps: [] };
const save = () =>
  writeFileSync(new URL("deploy/testnet-upgrades-proof.json", ROOT), JSON.stringify(proof, null, 2) + "\n");

/**
 * Broadcast, wait for commitment, then for the indexer to pass the commit block.
 * With `untilMature`, a transaction the node calls immature is sent again until accepted.
 */
async function commit(step: string, tx: ccc.Transaction, fee: bigint, untilMature = false): Promise<number> {
  let hash = "";
  for (let i = 0; ; i++) {
    try {
      hash = await client.sendTransaction(tx, "passthrough");
      break;
    } catch (e) {
      if (!untilMature || i > 120 || !/Immature/.test(String((e as Error).message ?? e))) throw e;
      await sleep(5000);
    }
  }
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
    return block;
  }
  throw new Error(`${step}: ${hash} not committed after 20 minutes`);
}

const seed = (n: number) => Buffer.from(crypto.getRandomValues(new Uint8Array(n))).toString("hex");
const mldsa = (): KeyJson => ({ type: "mldsa", algorithm: ALG.MLDSA65, seed: seed(32) });
const slh = (): KeyJson => ({ type: "slh", suite: 3, skSeed: seed(24), skPrf: seed(24), pkSeed: seed(24) });

it("policy upgrade, recovery and verifier replacement on the public testnet", async () => {
  const core = await loadCoreNode();
  const manifestJson = JSON.parse(readFileSync(new URL("deploy/testnet.json", ROOT), "utf8"));
  const manifest = parseManifest(manifestJson);
  await verifyManifest(client, manifest);
  proof.network = manifestJson.network;
  proof.genesis_hash = manifestJson.genesis_hash;
  proof.deployment_tx = manifestJson.kernel.out_point.tx_hash;
  proof.rpc = RPC;
  proof.recovery_delay_blocks = Number(RECOVERY_DELAY);
  proof.started = new Date().toISOString();

  // Everyday keys in slots 1 and 2; independent recovery keys in slots 3 and 4.
  const keys: Record<number, KeyJson> = { 1: mldsa(), 2: slh(), 3: mldsa(), 4: slh() };
  const spare: Record<string, KeyJson> = {};
  const pick = (...slots: number[]): SlotKey[] => slots.map((slot) => ({ slot, key: keys[slot]! }));
  const entry = (slot: number, capabilities: number, key = keys[slot]!) =>
    entryFor(core, manifest, { slot, weight: 1, capabilities, key });
  let identity: IdentityJson | null = null;
  const persist = () => writeFileSync(keysOut, JSON.stringify({ identity, keys, spare }, null, 2), { mode: 0o600 });
  persist();
  const funderLock = (await funder.getRecommendedAddressObj()).script;

  // 1. CREATE without recovery
  let stateJson: StateJson = {
    sequence: "0",
    recoveryDelay: null,
    floorMinPq: 2,
    entries: [await entry(1, 0x63), await entry(2, 0x63)],
    policies: uniformPolicies([1, 2, 6, 7], 2, [2, 3]),
    pendingCommitment: null,
  };
  const created = await buildCreate({ core, client, manifest, funder, state: stateJson, keys: pick(1, 2) });
  identity = created.identity;
  persist();
  proof.account = identity;
  await commit("create", created.tx, created.fee);
  let state = await findState(core, client, identity);
  expect(state.parsed.allowedOperations).toEqual([1, 2, 6, 7]);

  // 2. POLICY_UPGRADE: opt in to recovery with two new keys (four proofs)
  const enabled = nextState(stateJson);
  enabled.recoveryDelay = RECOVERY_DELAY.toString();
  enabled.entries.push(await entry(3, 0x1c), await entry(4, 0x1c));
  enabled.policies = uniformPolicies([1, 2, 3, 4, 5, 6, 7], 2, [2, 3]);
  const upgrade = await buildTransition({
    core, client, manifest, funder, identity, state, operation: OP.POLICY_UPGRADE, successor: enabled,
    authKeys: pick(1, 2), enrollKeys: pick(3, 4),
  });
  await commit("policy-upgrade", upgrade.tx, upgrade.fee);
  stateJson = enabled;
  state = await findState(core, client, identity);
  expect(state.parsed.sequence).toBe("1");
  expect(state.parsed.allowedOperations).toEqual([1, 2, 3, 6, 7]);

  // 3. RECOVERY_INIT with the recovery keys; the everyday keys may not start one
  const proposalFor = async (current: StateJson, fresh: Record<1 | 2, KeyJson>) => {
    const proposal = nextState(current, 2n);
    proposal.entries[0] = await entry(1, 0x63, fresh[1]);
    proposal.entries[1] = await entry(2, 0x63, fresh[2]);
    return proposal;
  };
  const abandoned = await proposalFor(stateJson, { 1: mldsa(), 2: slh() });
  let pending = await pendingState(core, stateJson, abandoned);
  await expect(
    buildTransition({
      core, client, manifest, funder, identity, state, operation: OP.RECOVERY_INIT, successor: pending,
      authKeys: pick(1, 2), enrollKeys: [],
    }),
  ).rejects.toThrow(/\(6[0-9]\)/);
  let init = await buildTransition({
    core, client, manifest, funder, identity, state, operation: OP.RECOVERY_INIT, successor: pending,
    authKeys: pick(3, 4), enrollKeys: [],
  });
  await commit("recovery-init-1", init.tx, init.fee);
  state = await findState(core, client, identity);
  expect(state.parsed.status).toBe(1);
  expect(state.parsed.allowedOperations).toEqual([1, 4, 5]);

  // 4. RECOVERY_CANCEL
  const restored = nextState(pending);
  const cancel = await buildTransition({
    core, client, manifest, funder, identity, state, operation: OP.RECOVERY_CANCEL, successor: restored,
    authKeys: pick(3, 4), enrollKeys: [],
  });
  await commit("recovery-cancel", cancel.tx, cancel.fee);
  stateJson = restored;
  state = await findState(core, client, identity);
  expect(state.parsed.status).toBe(0);
  expect(state.parsed.sequence).toBe("3");

  // 5. RECOVERY_INIT again, this time carried through
  const fresh = { 1: mldsa(), 2: slh() } as const;
  spare.recovered1 = fresh[1];
  spare.recovered2 = fresh[2];
  persist();
  const proposal = await proposalFor(stateJson, fresh);
  pending = await pendingState(core, stateJson, proposal);
  init = await buildTransition({
    core, client, manifest, funder, identity, state, operation: OP.RECOVERY_INIT, successor: pending,
    authKeys: pick(3, 4), enrollKeys: [],
  });
  const initBlock = await commit("recovery-init-2", init.tx, init.fee);
  state = await findState(core, client, identity);
  expect(state.parsed.status).toBe(1);

  // 6. RECOVERY_FINALIZE: refused before the delay, accepted after it
  const finalize = await buildTransition({
    core, client, manifest, funder, identity, state, operation: OP.RECOVERY_FINALIZE, successor: proposal,
    authKeys: pick(3, 4), enrollKeys: [{ slot: 1, key: fresh[1] }, { slot: 2, key: fresh[2] }],
    since: finalizeSince(RECOVERY_DELAY),
  });
  let early = "";
  try {
    await client.sendTransaction(finalize.tx, "passthrough");
  } catch (e) {
    early = String((e as Error).message ?? e);
  }
  expect(early).toMatch(/Immature/);
  proof.early_finalize_refusal = {
    tip_when_sent: Number(await rpc<string>("get_tip_block_number")),
    init_block: initBlock,
    node_error: early.slice(0, 400),
  };
  save();
  const finalBlock = await commit("recovery-finalize", finalize.tx, finalize.fee, true);
  expect(finalBlock).toBeGreaterThanOrEqual(initBlock + Number(RECOVERY_DELAY));
  const replaced = { 1: keys[1]!, 2: keys[2]! };
  keys[1] = fresh[1];
  keys[2] = fresh[2];
  persist();
  stateJson = proposal;
  state = await findState(core, client, identity);
  expect(state.parsed.status).toBe(0);
  expect(state.parsed.sequence).toBe("5");

  // 7. Deploy the replacement verifier (see the header: same code, different hash)
  const current = manifest.verifiers.find((v) => v.name === REPLACEMENT_BASE)!;
  const base = readFileSync(new URL(`build/testnet/${REPLACEMENT_BASE}`, ROOT));
  expect(hex(new Uint8Array(await crypto.subtle.digest("SHA-512", base)))).toBe(current.sha512);
  const code = new Uint8Array(Buffer.concat([base, Buffer.from(REPLACEMENT_TRAILER, "utf8")]));
  const deploy = ccc.Transaction.from({ outputs: [{ lock: funderLock }], outputsData: [ccc.hexFrom(code)] });
  await deploy.completeInputsByCapacity(funder);
  await deploy.completeFeeBy(funder, 1200n);
  expect(deploy.outputsData[0]).toBe(ccc.hexFrom(code));
  const deployFee = await deploy.getFee(client);
  expect(deployFee).toBeLessThan(CKB);
  const signedDeploy = await funder.signTransaction(deploy);
  const replacement: CodeCell = {
    name: `${REPLACEMENT_BASE}-r2`,
    outPoint: ccc.OutPoint.from({ txHash: signedDeploy.hash(), index: 0 }),
    dataHash: ccc.hashCkb(code).slice(2),
    sha512: hex(new Uint8Array(await crypto.subtle.digest("SHA-512", code))),
    size: code.length,
    algorithm: current.algorithm,
    suite: current.suite,
  };
  await commit("deploy-replacement-verifier", signedDeploy, deployFee);
  proof.replacement_verifier = {
    name: replacement.name,
    out_point: { tx_hash: signedDeploy.hash(), index: 0 },
    data_hash: `0x${replacement.dataHash}`,
    sha512: `0x${replacement.sha512}`,
    size: replacement.size,
    capacity_shannons: deploy.outputs[0]!.capacity.toString(),
    derived_from: REPLACEMENT_BASE,
    trailer: REPLACEMENT_TRAILER,
    lock: "deployer key (spendable); not part of the reference deployment",
  };
  save();
  const upgraded: Manifest = { ...manifest, verifiers: [...manifest.verifiers, replacement] };
  await verifyManifest(client, upgraded);

  // 8. VERIFIER_UPGRADE: slot 2 moves to the replacement code, key unchanged
  const moved = nextState(stateJson);
  moved.entries[1] = { ...moved.entries[1]!, codeDataHash: replacement.dataHash, codeSha512: replacement.sha512 };
  const smuggled = nextState(stateJson);
  smuggled.entries[1] = { ...(await entry(2, 0x63, slh())), codeDataHash: replacement.dataHash, codeSha512: replacement.sha512 };
  await expect(
    buildTransition({
      core, client, manifest, funder, identity, state, operation: OP.VERIFIER_UPGRADE, successor: smuggled,
      authKeys: pick(1, 2), enrollKeys: pick(2), extraCode: [replacement],
    }),
  ).rejects.toThrow(/\([0-9]+\)/);
  const swap = await buildTransition({
    core, client, manifest, funder, identity, state, operation: OP.VERIFIER_UPGRADE, successor: moved,
    authKeys: pick(1, 2), enrollKeys: pick(2), extraCode: [replacement],
  });
  await commit("verifier-upgrade", swap.tx, swap.fee);
  stateJson = moved;
  state = await findState(core, client, identity);
  expect(state.parsed.sequence).toBe("6");
  expect(state.parsed.entries[1]!.codeDataHash).toBe(replacement.dataHash);

  // 9. Deposit, then spend: the keys replaced by recovery are refused, the new ones pass
  const dep = ccc.Transaction.from({ outputs: [{ lock: scriptFromPacked(identity.lockScript), capacity: 200n * CKB }] });
  await dep.completeInputsByCapacity(funder);
  await dep.completeFeeBy(funder, 1200n);
  await commit("fund", await funder.signTransaction(dep), await dep.getFee(client));
  const inputs = (await listAssets(client, identity)).map((c) => c.outPoint);
  expect(inputs.length).toBe(1);
  const stale = await buildSpend({
    core, client, manifest: upgraded, identity, state, inputs, sweepTo: funderLock,
    keys: [{ slot: 1, key: replaced[1] }, { slot: 2, key: replaced[2] }],
  });
  let refusal = "";
  try {
    await client.sendTransaction(stale.tx, "passthrough");
  } catch (e) {
    refusal = String((e as Error).message ?? e);
  }
  expect(refusal).toMatch(/error code 8[0-9] /);
  proof.replaced_keys_refusal = { tx_hash_never_accepted: stale.tx.hash(), node_error: refusal.slice(0, 400) };
  save();
  const swept = await buildSpend({
    core, client, manifest: upgraded, identity, state, inputs, sweepTo: funderLock, keys: pick(1, 2),
  });
  expect(swept.tx.cellDeps.some((d) => d.outPoint.eq(replacement.outPoint))).toBe(true);
  expect(swept.tx.cellDeps.some((d) => d.outPoint.eq(current.outPoint))).toBe(false);
  await commit("spend-with-replacement-verifier", swept.tx, swept.fee);
  expect((await listAssets(client, identity)).length).toBe(0);
  proof.finished = new Date().toISOString();
  proof.final_state_sequence = "6";
  save();
});
