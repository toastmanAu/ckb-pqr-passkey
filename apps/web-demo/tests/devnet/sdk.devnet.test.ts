/**
 * The SDK modules added for the web app (history, inspector, verification transcripts)
 * and the flows the UI drives beyond packages/account-sdk/e2e (parameter upgrades one
 * key per transaction, recovery cancel), against a real local node.
 *
 *   QA_DEVNET_DIR=<qa-devnet out dir> pnpm --filter web-demo test:devnet
 */
import { readFileSync } from "node:fs";
import { ccc } from "@ckb-ccc/core";
import { cccA } from "@ckb-ccc/core/advanced";
import { beforeAll, describe, expect, it } from "vitest";
import {
  ALG, MLDSA_SETS, OP, SLH_SETS, buildCreate, buildSpend, buildTransition, entryFor, findAccount, findState,
  generateKey, inspectTransaction, listAssets, nextState, parseManifest, pendingState, scriptFromPacked,
  stateHistory, uniformPolicies, verifyManifest,
  type Core, type IdentityJson, type KeyJson, type Manifest, type SlotKey, type StateJson,
} from "@ckb-quantum-account/sdk";
// The SDK's node loader is not part of its browser entry point.
import { loadCoreNode } from "../../../../packages/account-sdk/src/node.js";

const dir = process.env.QA_DEVNET_DIR;
if (!dir) throw new Error("QA_DEVNET_DIR not set");
const manifestJson = JSON.parse(readFileSync(`${dir}/manifest.json`, "utf8"));
const url: string = manifestJson.rpc_candidates[0];
const CKB = 100_000_000n;

const client = new ccc.ClientPublicTestnet({
  url,
  fallbacks: [],
  scripts: {
    ...cccA.TESTNET_SCRIPTS,
    [ccc.KnownScript.Secp256k1Blake160]: {
      codeHash: "0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8",
      hashType: "type",
      cellDeps: [{ cellDep: { outPoint: { txHash: manifestJson.system.secp256k1_dep_group_tx, index: 0 }, depType: "depGroup" } }],
    },
  },
});
const funder = new ccc.SignerCkbPrivateKey(client, `0x${readFileSync(`${dir}/funder.key`, "utf8").trim()}`);

async function rpc<T>(method: string, params: unknown[] = []): Promise<T> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ id: 1, jsonrpc: "2.0", method, params }),
  });
  const body = (await res.json()) as { result?: T; error?: unknown };
  if (body.error) throw new Error(JSON.stringify(body.error));
  return body.result as T;
}

/** Broadcast and wait for the chain (which mines by itself) and the indexer. */
async function commit(tx: ccc.Transaction): Promise<string> {
  const cycles = await client.sendTransactionDry(tx, "passthrough");
  const hash = await client.sendTransaction(tx, "passthrough");
  for (let i = 0; i < 200; i++) {
    const s = await rpc<{ tx_status: { status: string; block_number?: string } }>("get_transaction", [hash]);
    if (s.tx_status.status === "committed") {
      const block = Number(s.tx_status.block_number);
      for (let j = 0; j < 200; j++) {
        const tip = await rpc<{ block_number: string } | null>("get_indexer_tip");
        if (tip && Number(tip.block_number) >= block) break;
        await new Promise((r) => setTimeout(r, 100));
      }
      await client.cache.clear();
      console.log(`  committed ${hash} bytes=${tx.toBytes().length} cycles=${cycles}`);
      return hash;
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`transaction ${hash} was not committed`);
}

const set = (name: string) => [...MLDSA_SETS, ...SLH_SETS].find((s) => s.name === name)!;
const mldsa65 = (): KeyJson => generateKey(set("ML-DSA-65"));
const slh192 = (): KeyJson => generateKey(set("SLH-DSA-SHA2-192s"));

let core: Core;
let manifest: Manifest;
let identity: IdentityJson;
let stateJson: StateJson;
const keys: Record<number, KeyJson> = { 1: mldsa65(), 2: slh192(), 3: mldsa65(), 4: slh192() };
const pick = (...slots: number[]): SlotKey[] => slots.map((slot) => ({ slot, key: keys[slot]! }));
const entry = (slot: number, capabilities: number, key = keys[slot]!) =>
  entryFor(core, manifest, { slot, weight: 1, capabilities, key });
const hashes: Record<string, string> = {};

async function expectAllValid(txHash: string, operation: number, proofs: number) {
  const inspection = await inspectTransaction(core, client, manifest, txHash);
  const action = inspection.actions.find((a) => a.accountId === identity.accountId)!;
  expect(action.problem).toBeUndefined();
  expect(action.operation).toBe(operation);
  expect(action.proofs.length).toBe(proofs);
  expect(action.proofs.map((p) => p.valid)).toEqual(action.proofs.map(() => true));
  return action;
}

beforeAll(async () => {
  core = await loadCoreNode();
  manifest = parseManifest(manifestJson);
  await verifyManifest(client, manifest);
});

describe("web-app SDK modules on a real node", () => {
  it("generates independent keys of the right shapes", () => {
    const a = mldsa65() as Extract<KeyJson, { type: "mldsa" }>;
    const b = mldsa65() as Extract<KeyJson, { type: "mldsa" }>;
    expect(a.algorithm).toBe(ALG.MLDSA65);
    expect(a.seed).toMatch(/^[0-9a-f]{64}$/);
    expect(a.seed).not.toBe(b.seed);
    const s = generateKey(set("SLH-DSA-SHA2-256s")) as Extract<KeyJson, { type: "slh" }>;
    expect([s.skSeed.length, s.skPrf.length, s.pkSeed.length]).toEqual([64, 64, 64]);
  });

  it("creates an account; the inspector verifies both creation proofs", async () => {
    stateJson = {
      sequence: "0", recoveryDelay: null, floorMinPq: 2,
      entries: [await entry(1, 0x63), await entry(2, 0x63)],
      policies: uniformPolicies([1, 2, 6, 7], 2, [2, 3]),
      pendingCommitment: null,
    };
    const built = await buildCreate({ core, client, manifest, funder, state: stateJson, keys: pick(1, 2) });
    identity = built.identity;
    expect(built.stateCapacity).toBe(695n * CKB);
    hashes.create = await commit(built.tx);
    const action = await expectAllValid(hashes.create, OP.CREATE, 2);
    expect(action.stateSource).toBe("created output");
  });

  it("finds the account from its id alone", async () => {
    const found = await findAccount(core, client, manifest, identity.accountId);
    expect(found.identity).toEqual(identity);
    expect(found.state.parsed.sequence).toBe("0");
    await expect(findAccount(core, client, manifest, "ab".repeat(32))).rejects.toThrow(/no live state cell/);
  });

  it("inspects a spend (state read from the cell dep)", async () => {
    const dep = ccc.Transaction.from({ outputs: [{ lock: scriptFromPacked(identity.lockScript), capacity: 300n * CKB }] });
    await dep.completeInputsByCapacity(funder);
    await dep.completeFeeBy(funder, 1200n);
    await commit(await funder.signTransaction(dep));
    const state = await findState(core, client, identity);
    const inputs = (await listAssets(client, identity)).map((c) => c.outPoint);
    const built = await buildSpend({
      core, client, manifest, identity, state, inputs,
      payments: [{ lock: (await funder.getRecommendedAddressObj()).script, capacity: 100n * CKB }], keys: pick(1, 2),
    });
    hashes.spend = await commit(built.tx);
    const action = await expectAllValid(hashes.spend, OP.SPEND, 2);
    expect(action.stateSource).toBe("state cell dep");
  });

  it("upgrades to stronger parameters one key per transaction", async () => {
    for (const [slot, name] of [[1, "ML-DSA-87"], [2, "SLH-DSA-SHA2-256s"]] as const) {
      const state = await findState(core, client, identity);
      const key = generateKey(set(name));
      const successor = nextState(stateJson);
      successor.entries[slot - 1] = await entry(slot, 0x63, key);
      const built = await buildTransition({
        core, client, manifest, funder, identity, state, operation: OP.POLICY_UPGRADE, successor,
        authKeys: pick(1, 2), enrollKeys: [{ slot, key }],
      });
      console.log(`  -> ${name}`);
      hashes[`upgrade${slot}`] = await commit(built.tx);
      await expectAllValid(hashes[`upgrade${slot}`]!, OP.POLICY_UPGRADE, 3);
      keys[slot] = key;
      stateJson = successor;
    }
  });

  it("spends under the upgraded policy", async () => {
    const state = await findState(core, client, identity);
    const inputs = (await listAssets(client, identity)).map((c) => c.outPoint);
    const built = await buildSpend({
      core, client, manifest, identity, state, inputs,
      sweepTo: (await funder.getRecommendedAddressObj()).script, keys: pick(1, 2),
    });
    console.log("  spend with ML-DSA-87 + SLH-DSA-SHA2-256s");
    await expectAllValid(await commit(built.tx), OP.SPEND, 2);
  });

  it("walks the full state history back to creation", async () => {
    const state = await findState(core, client, identity);
    const history = await stateHistory(core, client, identity, state.outPoint);
    expect(history.complete).toBe(true);
    expect(history.records.map((r) => r.operation)).toEqual([OP.POLICY_UPGRADE, OP.POLICY_UPGRADE, OP.CREATE]);
    expect(history.records.map((r) => r.parsed.sequence)).toEqual(["2", "1", "0"]);
    expect(history.records[2]!.outPoint.txHash).toBe(hashes.create);
  });

  it("refuses to lower the floor (a real local rule rejection)", async () => {
    const weaker = { ...nextState(stateJson), floorMinPq: 1, policies: uniformPolicies([1, 2, 6, 7], 1, [2]) };
    const { bytes: old } = await core.call<{ bytes: string }>("stateBuild", stateJson);
    const { bytes: next } = await core.call<{ bytes: string }>("stateBuild", weaker);
    await expect(core.call("checkTransition", { operation: OP.POLICY_UPGRADE, old, new: next })).rejects.toThrow(
      "FloorDecreased (69)",
    );
  });
});

describe("recovery start and cancel", () => {
  it("enables recovery, starts it, and cancels with the recovery keys", async () => {
    // Back to the measured default profile first: a fresh account.
    keys[1] = mldsa65();
    keys[2] = slh192();
    stateJson = {
      sequence: "0", recoveryDelay: null, floorMinPq: 2,
      entries: [await entry(1, 0x63), await entry(2, 0x63)],
      policies: uniformPolicies([1, 2, 6, 7], 2, [2, 3]),
      pendingCommitment: null,
    };
    const created = await buildCreate({ core, client, manifest, funder, state: stateJson, keys: pick(1, 2) });
    identity = created.identity;
    await commit(created.tx);

    let state = await findState(core, client, identity);
    const enabled = nextState(stateJson);
    enabled.recoveryDelay = "6";
    enabled.entries.push(await entry(3, 0x1c), await entry(4, 0x1c));
    enabled.policies = uniformPolicies([1, 2, 3, 4, 5, 6, 7], 2, [2, 3]);
    const upgrade = await buildTransition({
      core, client, manifest, funder, identity, state, operation: OP.POLICY_UPGRADE, successor: enabled,
      authKeys: pick(1, 2), enrollKeys: pick(3, 4),
    });
    await expectAllValid(await commit(upgrade.tx), OP.POLICY_UPGRADE, 4);
    stateJson = enabled;

    state = await findState(core, client, identity);
    const fresh = { 1: mldsa65(), 2: slh192() };
    const proposal = nextState(stateJson, 2n);
    proposal.entries[0] = await entry(1, 0x63, fresh[1]);
    proposal.entries[1] = await entry(2, 0x63, fresh[2]);
    const pending = await pendingState(core, stateJson, proposal);
    const init = await buildTransition({
      core, client, manifest, funder, identity, state, operation: OP.RECOVERY_INIT, successor: pending,
      authKeys: pick(3, 4), enrollKeys: [],
    });
    await expectAllValid(await commit(init.tx), OP.RECOVERY_INIT, 2);

    state = await findState(core, client, identity);
    expect(state.parsed.status).toBe(1);
    expect(state.parsed.allowedOperations).toEqual([1, 4, 5]);
    // The everyday keys cannot cancel in this layout (capabilities 0x63).
    const restored: StateJson = { ...nextState(state.parsed), pendingCommitment: null };
    await expect(
      buildTransition({
        core, client, manifest, funder, identity, state, operation: OP.RECOVERY_CANCEL, successor: restored,
        authKeys: pick(1, 2), enrollKeys: [],
      }),
    ).rejects.toThrow(/\(6[0-9]\)/);
    const cancel = await buildTransition({
      core, client, manifest, funder, identity, state, operation: OP.RECOVERY_CANCEL, successor: restored,
      authKeys: pick(3, 4), enrollKeys: [],
    });
    await expectAllValid(await commit(cancel.tx), OP.RECOVERY_CANCEL, 2);
    state = await findState(core, client, identity);
    expect(state.parsed.status).toBe(0);
    expect(state.parsed.sequence).toBe("3");
  });

  it("grants the everyday keys the cancel permission; they then cancel a recovery alone", async () => {
    let state = await findState(core, client, identity);
    const active: StateJson = { ...nextState(state.parsed, 0n), pendingCommitment: null };
    const granted = nextState(active);
    granted.entries[0] = await entry(1, 0x6b);
    granted.entries[1] = await entry(2, 0x6b);
    // The entries change, so the same keys prove possession again: 2 + 2 proofs.
    const grant = await buildTransition({
      core, client, manifest, funder, identity, state, operation: OP.POLICY_UPGRADE, successor: granted,
      authKeys: pick(1, 2), enrollKeys: pick(1, 2),
    });
    await expectAllValid(await commit(grant.tx), OP.POLICY_UPGRADE, 4);

    state = await findState(core, client, identity);
    const proposal = nextState(granted, 2n);
    proposal.entries[0] = await entry(1, 0x6b, mldsa65());
    proposal.entries[1] = await entry(2, 0x6b, slh192());
    const pending = await pendingState(core, granted, proposal);
    const init = await buildTransition({
      core, client, manifest, funder, identity, state, operation: OP.RECOVERY_INIT, successor: pending,
      authKeys: pick(3, 4), enrollKeys: [],
    });
    await expectAllValid(await commit(init.tx), OP.RECOVERY_INIT, 2);

    state = await findState(core, client, identity);
    expect(state.parsed.status).toBe(1);
    const cancel = await buildTransition({
      core, client, manifest, funder, identity, state, operation: OP.RECOVERY_CANCEL, successor: nextState(pending),
      authKeys: pick(1, 2), enrollKeys: [],
    });
    const action = await expectAllValid(await commit(cancel.tx), OP.RECOVERY_CANCEL, 2);
    expect(action.proofs.map((p) => p.slot).sort()).toEqual([1, 2]);
    state = await findState(core, client, identity);
    expect(state.parsed.status).toBe(0);
    expect(state.parsed.sequence).toBe("6");
    // The permission does not let the everyday keys start or finish a recovery.
    await expect(
      buildTransition({
        core, client, manifest, funder, identity, state, operation: OP.RECOVERY_INIT,
        successor: await pendingState(core, nextState(pending), nextState(nextState(pending), 2n)),
        authKeys: pick(1, 2), enrollKeys: [],
      }),
    ).rejects.toThrow(/\(6[0-9]\)/);
  });
});
