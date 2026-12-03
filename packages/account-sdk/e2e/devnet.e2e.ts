/**
 * The SDK against a real local CKB node (started by tests/devnet). Real ML-DSA-65 and
 * SLH-DSA-SHA2-192s keys, real pool admission, real block commitment.
 */
import { readFileSync } from "node:fs";
import { ccc } from "@ckb-ccc/core";
import { cccA } from "@ckb-ccc/core/advanced";
import { beforeAll, describe, expect, it } from "vitest";
import {
  ALG,
  OP,
  buildCreate,
  buildSpend,
  buildTransition,
  entryFor,
  finalizeSince,
  findState,
  listAssets,
  nextState,
  parseManifest,
  pendingState,
  scriptFromPacked,
  uniformPolicies,
  verifyManifest,
  type Core,
  type IdentityJson,
  type KeyJson,
  type Manifest,
  type ManifestJson,
  type SlotKey,
  type StateJson,
} from "../src/index.js";
import { loadCoreNode } from "../src/node.js";

const env = (name: string): string => {
  const v = process.env[name];
  if (!v) throw new Error(`${name} not set: run scripts/devnet-tests.sh`);
  return v;
};

const url = env("QA_DEVNET_URL");
const manifestJson: ManifestJson = JSON.parse(readFileSync(env("QA_DEVNET_MANIFEST"), "utf8"));
const CKB = 100_000_000n;

const client = new ccc.ClientPublicTestnet({
  url,
  scripts: {
    ...cccA.TESTNET_SCRIPTS,
    [ccc.KnownScript.Secp256k1Blake160]: {
      codeHash: "0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8",
      hashType: "type",
      cellDeps: [{ cellDep: { outPoint: { txHash: env("QA_DEVNET_SECP_DEP_TX"), index: 0 }, depType: "depGroup" } }],
    },
  },
});
const funder = new ccc.SignerCkbPrivateKey(client, `0x${env("QA_DEVNET_FUNDER_KEY")}`);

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

const tip = async () => Number(await rpc<string>("get_tip_block_number"));

async function mine(n: number) {
  for (let i = 0; i < n; i++) await rpc("generate_block");
}

/** Wait until the node's indexer has caught up with the chain tip. */
async function indexed() {
  for (let i = 0; i < 200; i++) {
    const it = await rpc<{ block_number: string } | null>("get_indexer_tip");
    if (it && Number(it.block_number) === (await tip())) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error("indexer did not catch up");
}

/** Broadcast, mine until committed, wait for the indexer. Returns the commit block. */
async function commit(tx: ccc.Transaction): Promise<number> {
  const hash = await client.sendTransaction(tx, "passthrough");
  for (let i = 0; i < 20; i++) {
    const s = await rpc<{ tx_status: { status: string; block_number?: string } }>("get_transaction", [hash]);
    if (s.tx_status.status === "committed") {
      await indexed();
      await client.cache.clear();
      return Number(s.tx_status.block_number);
    }
    await mine(1);
  }
  throw new Error(`transaction ${hash} was not committed`);
}

const seed = (n: number) => Buffer.from(crypto.getRandomValues(new Uint8Array(n))).toString("hex");
const mldsa = (): KeyJson => ({ type: "mldsa", algorithm: ALG.MLDSA65, seed: seed(32) });
const slh = (): KeyJson => ({ type: "slh", suite: 3, skSeed: seed(24), skPrf: seed(24), pkSeed: seed(24) });

let core: Core;
let manifest: Manifest;

// Everyday keys in slots 1, 2; independent recovery keys in slots 3, 4.
const keys: Record<number, KeyJson> = { 1: mldsa(), 2: slh(), 3: mldsa(), 4: slh() };
const pick = (...slots: number[]): SlotKey[] => slots.map((slot) => ({ slot, key: keys[slot]! }));
const RECOVERY_DELAY = 4n;
const ALL_OPS = [1, 2, 3, 4, 5, 6, 7];

let identity: IdentityJson;
let stateJson: StateJson;

async function deposit(capacity: bigint) {
  const tx = ccc.Transaction.from({ outputs: [{ lock: scriptFromPacked(identity.lockScript), capacity }] });
  await tx.completeInputsByCapacity(funder);
  await tx.completeFeeBy(funder, 1200n);
  await commit(await funder.signTransaction(tx));
}

beforeAll(async () => {
  core = await loadCoreNode();
  manifest = parseManifest(manifestJson);
  await indexed();
});

describe("deployment manifest", () => {
  it("verifies genesis and every code cell against the node", async () => {
    const evidence = await verifyManifest(client, manifest);
    expect(evidence.cells.map((c) => c.name)).toEqual([
      "account-kernel",
      "verifier-mldsa65",
      "verifier-slhdsa-sha2-192s",
    ]);
  });

  it("fails closed on a wrong hash, a wrong genesis or a non-live status", async () => {
    const wrongSha = structuredClone(manifestJson);
    wrongSha.verifiers[0]!.sha512 = "0x" + "11".repeat(64);
    await expect(verifyManifest(client, parseManifest(wrongSha))).rejects.toThrow(/do not match/);
    const wrongGenesis = structuredClone(manifestJson);
    wrongGenesis.genesis_hash = "0x" + "22".repeat(32);
    await expect(verifyManifest(client, parseManifest(wrongGenesis))).rejects.toThrow(/genesis/);
    expect(() => parseManifest({ ...manifestJson, status: "UNDEPLOYED_DO_NOT_USE" })).toThrow(/not live/);
    expect(() => parseManifest({ ...manifestJson, network: "ckb-mainnet" as never })).toThrow(/unsupported/);
  });
});

describe("dual-PQ account lifecycle through the SDK", () => {
  const entry = (slot: number, capabilities: number) =>
    entryFor(core, manifest, { slot, weight: 1, capabilities, key: keys[slot]! });

  it("refuses a creation whose proofs exceed the fee lock's 32 KiB witness limit", async () => {
    const state: StateJson = {
      sequence: "0",
      recoveryDelay: RECOVERY_DELAY.toString(),
      floorMinPq: 2,
      entries: [await entry(1, 0x63), await entry(2, 0x63), await entry(3, 0x1c), await entry(4, 0x1c)],
      policies: uniformPolicies(ALL_OPS, 2, [2, 3]),
      pendingCommitment: null,
    };
    await expect(
      buildCreate({ core, client, manifest, funder, state, keys: pick(1, 2, 3, 4) }),
    ).rejects.toThrow(/at most 32768 per witness/);
    // And the node agrees: forcing it through is refused by the secp256k1 lock itself.
    const forced = await buildCreate({
      core, client, manifest, funder, state, keys: pick(1, 2, 3, 4), allowLargeCreationWitness: true,
    });
    await expect(client.sendTransaction(forced.tx, "passthrough")).rejects.toThrow(/error code -22 /);
  });

  it("creates the default dual-PQ account (ML-DSA-65 and SLH-DSA-SHA2-192s)", async () => {
    stateJson = {
      sequence: "0",
      recoveryDelay: null,
      floorMinPq: 2,
      entries: [await entry(1, 0x63), await entry(2, 0x63)],
      policies: uniformPolicies([1, 2, 6, 7], 2, [2, 3]),
      pendingCommitment: null,
    };
    const built = await buildCreate({ core, client, manifest, funder, state: stateJson, keys: pick(1, 2) });
    identity = built.identity;
    console.log(`create: ${built.tx.toBytes().length} bytes, fee ${built.fee}, state capacity ${built.stateCapacity / CKB} CKB`);
    await commit(built.tx);
    const state = await findState(core, client, identity);
    expect(state.parsed.sequence).toBe("0");
    expect(state.bytes).toBe(built.state);
  });

  it("spends an asset cell with both families and refuses one family", async () => {
    await deposit(500n * CKB);
    const state = await findState(core, client, identity);
    const assets = await listAssets(client, identity);
    expect(assets.length).toBe(1);
    const inputs = assets.map((c) => c.outPoint);
    const funderLock = (await funder.getRecommendedAddressObj()).script;

    await expect(
      buildSpend({ core, client, manifest, identity, state, inputs, sweepTo: funderLock, keys: pick(1) }),
    ).rejects.toThrow("PolicyNotMet (64)");

    const built = await buildSpend({
      core, client, manifest, identity, state, inputs,
      payments: [{ lock: funderLock, capacity: 200n * CKB }],
      keys: pick(1, 2),
    });
    console.log(`spend: ${built.tx.toBytes().length} bytes, fee ${built.fee}`);
    await commit(built.tx);
    const left = await listAssets(client, identity);
    expect(left.length).toBe(1);
    expect(left[0]!.cellOutput.capacity).toBe(300n * CKB - built.fee);
  });

  it("rotates the ML-DSA key; the old key stops working on chain", async () => {
    const state = await findState(core, client, identity);
    const oldKey = keys[1]!;
    const newKey = mldsa();
    const successor = nextState(stateJson);
    successor.entries[0] = await entryFor(core, manifest, { slot: 1, weight: 1, capabilities: 0x63, key: newKey });

    // The SDK names the rule before any signature is made.
    await expect(
      buildTransition({
        core, client, manifest, funder, identity, state, operation: OP.ROTATE, successor,
        authKeys: pick(1, 2), enrollKeys: [],
      }),
    ).rejects.toThrow(/must enroll exactly slots \[1\]/);

    const built = await buildTransition({
      core, client, manifest, funder, identity, state, operation: OP.ROTATE, successor,
      authKeys: pick(1, 2), enrollKeys: [{ slot: 1, key: newKey }],
    });
    console.log(`rotate: ${built.tx.toBytes().length} bytes, fee ${built.fee}`);
    await commit(built.tx);
    keys[1] = newKey;
    stateJson = successor;

    const now = await findState(core, client, identity);
    expect(now.parsed.sequence).toBe("1");
    const inputs = (await listAssets(client, identity)).map((c) => c.outPoint);
    const funderLock = (await funder.getRecommendedAddressObj()).script;
    const stale = await buildSpend({
      core, client, manifest, identity, state: now, inputs, sweepTo: funderLock,
      keys: [{ slot: 1, key: oldKey }, { slot: 2, key: keys[2]! }],
    });
    // Locally well-formed; the deployed ML-DSA adapter refuses it (kernel exit 87).
    await expect(client.sendTransaction(stale.tx, "passthrough")).rejects.toThrow(/error code 87 /);
  });

  it("opts in to recovery by adding two independent recovery keys (policy upgrade)", async () => {
    const state = await findState(core, client, identity);
    const successor = nextState(stateJson);
    successor.recoveryDelay = RECOVERY_DELAY.toString();
    // Slots 1 and 2 are byte-identical, so only the new slots prove possession.
    successor.entries.push(await entry(3, 0x1c), await entry(4, 0x1c));
    successor.policies = uniformPolicies(ALL_OPS, 2, [2, 3]);
    const built = await buildTransition({
      core, client, manifest, funder, identity, state, operation: OP.POLICY_UPGRADE, successor,
      authKeys: pick(1, 2), enrollKeys: pick(3, 4),
    });
    console.log(`policy upgrade (4 proofs): ${built.tx.toBytes().length} bytes, fee ${built.fee}`);
    await commit(built.tx);
    stateJson = successor;
    const now = await findState(core, client, identity);
    // From ACTIVE, recovery can now be initiated (3); cancel/finalize need PENDING.
    expect(now.parsed.allowedOperations).toEqual([1, 2, 3, 6, 7]);
    expect(now.parsed.enabledMask).toBe(0x7f);
    expect(now.capacity).toBeGreaterThan(state.capacity);
  });

  it("recovers with the independent keys after the on-chain delay", async () => {
    const state = await findState(core, client, identity);
    const fresh = { 1: mldsa(), 2: slh() };
    const proposal = nextState(stateJson, 2n);
    proposal.entries[0] = await entryFor(core, manifest, { slot: 1, weight: 1, capabilities: 0x63, key: fresh[1] });
    proposal.entries[1] = await entryFor(core, manifest, { slot: 2, weight: 1, capabilities: 0x63, key: fresh[2] });
    const pending = await pendingState(core, stateJson, proposal);

    const init = await buildTransition({
      core, client, manifest, funder, identity, state, operation: OP.RECOVERY_INIT, successor: pending,
      authKeys: pick(3, 4), enrollKeys: [],
    });
    const initBlock = await commit(init.tx);
    const pendingCell = await findState(core, client, identity);
    expect(pendingCell.parsed.status).toBe(1);

    const finalize = await buildTransition({
      core, client, manifest, funder, identity, state: pendingCell, operation: OP.RECOVERY_FINALIZE,
      successor: proposal, authKeys: pick(3, 4),
      enrollKeys: [{ slot: 1, key: fresh[1] }, { slot: 2, key: fresh[2] }],
      since: finalizeSince(RECOVERY_DELAY),
    });
    console.log(`finalize: ${finalize.tx.toBytes().length} bytes, fee ${finalize.fee}`);
    // Too early: consensus refuses, whatever the proofs say.
    await expect(client.sendTransaction(finalize.tx, "passthrough")).rejects.toThrow(/Immature/);
    await mine(Number(RECOVERY_DELAY));
    const finalBlock = await commit(finalize.tx);
    expect(finalBlock).toBeGreaterThanOrEqual(initBlock + Number(RECOVERY_DELAY));

    keys[1] = fresh[1];
    keys[2] = fresh[2];
    stateJson = proposal;
    const recovered = await findState(core, client, identity);
    expect(recovered.parsed.sequence).toBe("4");
    const inputs = (await listAssets(client, identity)).map((c) => c.outPoint);
    const funderLock = (await funder.getRecommendedAddressObj()).script;
    const sweep = await buildSpend({
      core, client, manifest, identity, state: recovered, inputs, sweepTo: funderLock, keys: pick(1, 2),
    });
    await commit(sweep.tx);
    expect(await listAssets(client, identity)).toEqual([]);
  });
});
