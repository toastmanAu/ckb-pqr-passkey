/**
 * A recovery cancelled by the everyday keys, on the public CKB testnet against the code
 * cells of deploy/testnet.json. Sends real transactions.
 *
 *   QA_TESTNET_KEY=<funded secp256k1 key> QA_TESTNET_KEYS_OUT=<file outside the repo> \
 *     pnpm exec vitest run --config vitest.testnet.config.ts testnet/cancel.testnet.ts
 *
 * One fresh account: CREATE, POLICY_UPGRADE (two recovery keys and a delay), a second
 * POLICY_UPGRADE that gives the everyday keys the RECOVERY_CANCEL capability,
 * RECOVERY_INIT by the recovery keys, RECOVERY_CANCEL signed by the everyday keys only.
 *
 * Writes deploy/testnet-cancel-proof.json (public data only). PQ seeds go to
 * QA_TESTNET_KEYS_OUT and are never logged.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { ccc } from "@ckb-ccc/core";
import { expect, it } from "vitest";
import {
  ALG, CAP_RECOVERY_CANCEL, CAPS_NO_RECOVERY, OP, buildCreate, buildTransition, entryFor, findState, nextState,
  inspectTransaction, parseManifest, pendingState, uniformPolicies, verifyManifest,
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
/** Relative block delay between starting and finishing a recovery. */
const RECOVERY_DELAY = 12n;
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
const save = () =>
  writeFileSync(new URL("deploy/testnet-cancel-proof.json", ROOT), JSON.stringify(proof, null, 2) + "\n");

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

it("everyday keys cancel a recovery on the public testnet", async () => {
  const core = await loadCoreNode();
  const manifestJson = JSON.parse(readFileSync(new URL("deploy/testnet.json", ROOT), "utf8"));
  const manifest = parseManifest(manifestJson);
  await verifyManifest(client, manifest);
  proof.network = manifestJson.network;
  proof.genesis_hash = manifestJson.genesis_hash;
  proof.deployment_tx = manifestJson.kernel.out_point.tx_hash;
  proof.rpc = RPC;
  proof.started = new Date().toISOString();

  const keys: Record<number, KeyJson> = { 1: mldsa(), 2: slh(), 3: mldsa(), 4: slh() };
  const pick = (...slots: number[]): SlotKey[] => slots.map((slot) => ({ slot, key: keys[slot]! }));
  const entry = (slot: number, capabilities: number, key = keys[slot]!) =>
    entryFor(core, manifest, { slot, weight: 1, capabilities, key });
  let identity: IdentityJson | null = null;
  const persist = () => writeFileSync(keysOut, JSON.stringify({ identity, keys }, null, 2), { mode: 0o600 });
  persist();
  const EVERYDAY = CAPS_NO_RECOVERY | CAP_RECOVERY_CANCEL;

  // 1. CREATE. The cancel capability is not valid yet: recovery is not enabled.
  const initial: StateJson = {
    sequence: "0",
    recoveryDelay: null,
    floorMinPq: 2,
    entries: [await entry(1, CAPS_NO_RECOVERY), await entry(2, CAPS_NO_RECOVERY)],
    policies: uniformPolicies([1, 2, 6, 7], 2, [2, 3]),
    pendingCommitment: null,
  };
  await expect(
    buildCreate({
      core, client, manifest, funder, keys: pick(1, 2),
      state: { ...initial, entries: [await entry(1, EVERYDAY), await entry(2, EVERYDAY)] },
    }),
  ).rejects.toThrow(/\(38\)/);
  const created = await buildCreate({ core, client, manifest, funder, state: initial, keys: pick(1, 2) });
  identity = created.identity;
  persist();
  proof.account = identity;
  await commit("create", created.tx, created.fee);
  let state = await findState(core, client, identity);

  // 2. POLICY_UPGRADE: enable recovery with two recovery keys
  const enabled = nextState(initial);
  enabled.recoveryDelay = RECOVERY_DELAY.toString();
  enabled.entries.push(await entry(3, 0x1c), await entry(4, 0x1c));
  enabled.policies = uniformPolicies([1, 2, 3, 4, 5, 6, 7], 2, [2, 3]);
  const upgrade = await buildTransition({
    core, client, manifest, funder, identity, state, operation: OP.POLICY_UPGRADE, successor: enabled,
    authKeys: pick(1, 2), enrollKeys: pick(3, 4),
  });
  await commit("policy-upgrade-enable-recovery", upgrade.tx, upgrade.fee);
  state = await findState(core, client, identity);

  // 3. POLICY_UPGRADE: the everyday keys gain RECOVERY_CANCEL and prove possession again
  const granted = nextState(enabled);
  granted.entries[0] = await entry(1, EVERYDAY);
  granted.entries[1] = await entry(2, EVERYDAY);
  const grant = await buildTransition({
    core, client, manifest, funder, identity, state, operation: OP.POLICY_UPGRADE, successor: granted,
    authKeys: pick(1, 2), enrollKeys: pick(1, 2),
  });
  await commit("policy-upgrade-grant-cancel", grant.tx, grant.fee);
  state = await findState(core, client, identity);
  expect(state.parsed.sequence).toBe("2");
  expect(state.parsed.entries.map((e) => e.capabilities)).toEqual([EVERYDAY, EVERYDAY, 0x1c, 0x1c]);

  // 4. RECOVERY_INIT by the recovery keys; the everyday keys still may not start one
  const proposal = nextState(granted, 2n);
  proposal.entries[0] = await entry(1, EVERYDAY, mldsa());
  proposal.entries[1] = await entry(2, EVERYDAY, slh());
  const pending = await pendingState(core, granted, proposal);
  await expect(
    buildTransition({
      core, client, manifest, funder, identity, state, operation: OP.RECOVERY_INIT, successor: pending,
      authKeys: pick(1, 2), enrollKeys: [],
    }),
  ).rejects.toThrow(/\(6[0-9]\)/);
  const init = await buildTransition({
    core, client, manifest, funder, identity, state, operation: OP.RECOVERY_INIT, successor: pending,
    authKeys: pick(3, 4), enrollKeys: [],
  });
  await commit("recovery-init", init.tx, init.fee);
  state = await findState(core, client, identity);
  expect(state.parsed.status).toBe(1);

  // 5. RECOVERY_CANCEL signed by the everyday keys only
  const cancel = await buildTransition({
    core, client, manifest, funder, identity, state, operation: OP.RECOVERY_CANCEL, successor: nextState(pending),
    authKeys: pick(1, 2), enrollKeys: [],
  });
  await commit("recovery-cancel-by-everyday-keys", cancel.tx, cancel.fee);
  const inspection = await inspectTransaction(core, client, manifest, proof.steps.at(-1)!.tx_hash);
  const action = inspection.actions.find((a) => a.accountId === identity!.accountId)!;
  expect(action.operation).toBe(OP.RECOVERY_CANCEL);
  expect(action.proofs.map((p) => p.slot).sort()).toEqual([1, 2]);
  expect(action.proofs.every((p) => p.valid)).toBe(true);
  proof.cancel_signed_by_slots = [1, 2];
  state = await findState(core, client, identity);
  expect(state.parsed.status).toBe(0);
  expect(state.parsed.sequence).toBe("4");
  proof.finished = new Date().toISOString();
  proof.final_state_sequence = "4";
  save();
});
