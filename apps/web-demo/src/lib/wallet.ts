/**
 * Wallet operations: each builds a fully signed transaction with the SDK and returns a
 * `Proposal` for the approval screen. Nothing here broadcasts.
 *
 * Keys are matched to on-chain slots by their public key material, so staged (not yet
 * enrolled) and superseded keys can sit in the vault without ever being used by mistake.
 */
import { ccc } from "@ckb-ccc/core";
import {
  ALG, CAP_RECOVERY_CANCEL, CAPS_NO_RECOVERY, MLDSA_SETS, OP, SLH_SETS, algorithmInfo, buildCreate, buildSpend, buildTransition,
  entryFor, finalizeSince, findState, generateKey, listAssets, nextState, operationName, pendingState, provenFee,
  scriptFromPacked, stateCapacity, suiteOf, uniformPolicies,
  type AlgorithmInfo, type CodeCell, type EntryJson, type KeyPublic, type Manifest, type ReceiptStep, type SlotKey,
  type StateCell, type StateJson,
} from "@ckb-quantum-account/sdk";
import { core } from "./core";
import type { Live } from "./network";
import type { Confirmed, Proposal } from "./txflow";
import {
  mutate, newLocalId, updateAccount, vaultData,
  type AccountRecord, type LabProgress, type Staged, type StoredKey,
} from "../vault/session";

export const CKB = 100_000_000n;
export const CAPS_RECOVERY = 0x1c;
/** Demo-only recovery delay in blocks (RFC section 4). Not a production value. */
export const DEMO_RECOVERY_DELAY = 6n;
export const DEFAULT_SETS = { lattice: "ML-DSA-65", hash: "SLH-DSA-SHA2-192s" } as const;

export const setByName = (name: string): AlgorithmInfo => {
  const set = [...MLDSA_SETS, ...SLH_SETS].find((s) => s.name === name);
  if (!set) throw new Error(`unknown parameter set ${name}`);
  return set;
};

export const hasVerifier = (manifest: Manifest, set: AlgorithmInfo): boolean =>
  manifest.verifiers.some((v) => v.algorithm === set.algorithm && (set.suite === undefined || v.suite === set.suite));

export function feeSigner(live: Live): ccc.SignerCkbPrivateKey {
  return new ccc.SignerCkbPrivateKey(live.client, `0x${vaultData().feeKey}`);
}

export async function feeLock(live: Live): Promise<ccc.Script> {
  return (await feeSigner(live).getRecommendedAddressObj()).script;
}

/** Fee wallet address. Derivable without any network access. */
export async function feeAddress(client: ccc.Client): Promise<string> {
  return new ccc.SignerCkbPrivateKey(client, `0x${vaultData().feeKey}`).getRecommendedAddress();
}

export function record(localId: string): AccountRecord {
  const found = vaultData().accounts.find((a) => a.localId === localId);
  if (!found) throw new Error("account is not in this vault");
  return found;
}

async function newStoredKey(set: AlgorithmInfo, slot: number, role: StoredKey["role"]): Promise<StoredKey> {
  const key = generateKey(set);
  const pub = await core.call<KeyPublic>("keyPublic", key);
  return { slot, key, material: pub.keyMaterial, algorithm: pub.algorithm, suite: set.suite, role, createdAt: new Date().toISOString() };
}

const slotKey = (k: StoredKey): SlotKey => ({ slot: k.slot, key: k.key });

/** The vault's key for an on-chain entry, if it holds one. */
const keyForEntry = (rec: AccountRecord, e: EntryJson): StoredKey | undefined =>
  rec.keys.find((k) => k.slot === e.slot && k.algorithm === e.algorithm && k.material === e.keyMaterial);

/** Keys held for every entry of `state` that may authorize `operation`. */
export function authKeys(rec: AccountRecord, state: StateJson, operation: number): SlotKey[] {
  const eligible = state.entries.filter((e) => (e.capabilities >> (operation - 1)) & 1);
  const held = eligible.map((e) => keyForEntry(rec, e)).filter((k): k is StoredKey => !!k);
  if (held.length === 0) throw new Error(`this vault holds no key that may authorize ${operationName(operation)}`);
  return held.map(slotKey);
}

/**
 * The fewest held keys that still meet the operation's policy: one per family, lowest
 * slot first (everyday keys before recovery keys). Falls back to every held key when the
 * policy needs more. Each proof left out saves millions of cycles.
 */
async function leastAuthKeys(rec: AccountRecord, state: StateCell, operation: number): Promise<SlotKey[]> {
  const all = authKeys(rec, state.parsed, operation);
  const familyOf = (slot: number) => state.parsed.entries.find((e) => e.slot === slot)!.family;
  const seen = new Set<number>();
  const few = [...all].sort((a, b) => a.slot - b.slot).filter((k) => !seen.has(familyOf(k.slot)) && !!seen.add(familyOf(k.slot)));
  if (few.length === all.length) return all;
  try {
    await core.call("checkAuthorization", { state: state.bytes, operation, slots: few.map((k) => k.slot) });
    return few;
  } catch {
    return all;
  }
}

export const holdsAllKeys = (rec: AccountRecord, state: StateJson): boolean =>
  state.entries.every((e) => !!keyForEntry(rec, e));

/** Keys for exactly the slots the protocol says a transition must enroll. */
async function enrollKeys(rec: AccountRecord, state: StateCell, operation: number, successor: StateJson): Promise<SlotKey[]> {
  const { bytes } = await core.call<{ bytes: string }>("stateBuild", successor);
  const { enroll } = await core.call<{ enroll: number[] }>("checkTransition", { operation, old: state.bytes, new: bytes });
  return enroll.map((slot) => {
    const entry = successor.entries.find((e) => e.slot === slot);
    const key = entry && keyForEntry(rec, entry);
    if (!key) throw new Error(`this vault does not hold the new key for slot ${slot}`);
    return slotKey(key);
  });
}

const note = (operation: number, label: string, hash: string) => ({ operation, label, hash, at: new Date().toISOString() });

function labStep(label: string, operation: number, sequence: string, r: Confirmed): ReceiptStep {
  return {
    label, operation, txHash: r.txHash, stateOutPoint: { txHash: r.txHash, index: 0 }, sequence,
    blockNumber: r.blockNumber.toString(), blockHash: r.blockHash,
  };
}

const withLabStep = (a: AccountRecord, step: ReceiptStep): LabProgress | null =>
  a.lab ? { ...a.lab, steps: [...a.lab.steps, step] } : a.lab;

// ---------------------------------------------------------------- account creation

/** Generate the two independent default keys and store them as a draft account. */
export async function draftAccount(live: Live, kind: AccountRecord["kind"]): Promise<string> {
  const keys = [
    await newStoredKey(setByName(DEFAULT_SETS.lattice), 1, "everyday"),
    await newStoredKey(setByName(DEFAULT_SETS.hash), 2, "everyday"),
  ];
  const localId = newLocalId();
  const count = vaultData().accounts.filter((a) => a.kind === kind).length + 1;
  await mutate((d) => ({
    ...d,
    keyRevision: d.keyRevision + 1,
    accounts: [
      ...d.accounts,
      {
        localId, kind, label: kind === "lab" ? `Migration lab ${count}` : `Account ${count}`,
        network: live.manifest.genesisHash, identity: null, keys, staged: null, pendingCreate: null, recovery: null,
        txs: [], lab: kind === "lab" ? { asset: null, steps: [], finalSpend: null } : null,
      },
    ],
  }));
  return localId;
}

export async function discardDraft(localId: string): Promise<void> {
  if (record(localId).identity) throw new Error("only a draft can be discarded");
  await mutate((d) => ({ ...d, accounts: d.accounts.filter((a) => a.localId !== localId) }));
}

async function defaultState(live: Live, rec: AccountRecord): Promise<StateJson> {
  const entries: EntryJson[] = [];
  for (const k of [...rec.keys].sort((a, b) => a.slot - b.slot)) {
    entries.push(await entryFor(core, live.manifest, { slot: k.slot, weight: 1, capabilities: CAPS_NO_RECOVERY, key: k.key }));
  }
  return {
    sequence: "0", recoveryDelay: null, floorMinPq: 2, entries,
    policies: uniformPolicies([OP.SPEND, OP.ROTATE, OP.VERIFIER_UPGRADE, OP.POLICY_UPGRADE], 2, [2, 3]),
    pendingCommitment: null,
  };
}

/** Capacity the default dual-PQ state cell locks, computed from the real state bytes. */
export async function draftStateCapacity(live: Live, localId: string): Promise<bigint> {
  const { bytes } = await core.call<{ bytes: string }>("stateBuild", await defaultState(live, record(localId)));
  return stateCapacity(bytes);
}

export async function proposeCreate(live: Live, localId: string): Promise<Proposal> {
  const rec = record(localId);
  if (rec.identity && !rec.pendingCreate) throw new Error("this account already exists");
  const funder = feeSigner(live);
  const state = await defaultState(live, rec);
  const built = await buildCreate({
    core, client: live.client, manifest: live.manifest, funder, state, keys: rec.keys.map(slotKey),
  });
  return {
    title: rec.kind === "lab" ? "Create the lab account" : "Create dual-PQ account",
    operation: "CREATE (8)",
    explanation:
      "Creates the account's state cell. Its capacity stays locked in the state cell: version 1 of the protocol has no way to withdraw it or close the account.",
    tx: built.tx, fee: built.fee, feePayer: "fee wallet",
    stateCapacity: { after: built.stateCapacity, before: null },
    accountLock: scriptFromPacked(built.identity.lockScript), feeLock: await feeLock(live),
    beforeBroadcast: async (txHash) => {
      await updateAccount(localId, (a) => ({ ...a, identity: built.identity, pendingCreate: { txHash } }));
    },
    afterConfirmed: async (r) => {
      await updateAccount(localId, (a) => ({
        ...a, pendingCreate: null, txs: [...a.txs, note(OP.CREATE, "Account created", r.txHash)],
        lab: withLabStep(a, labStep("Create dual-PQ account (stage F2)", OP.CREATE, "0", r)),
      }));
    },
    afterFailed: async () => {
      await updateAccount(localId, (a) => ({ ...a, identity: null, pendingCreate: null }));
    },
  };
}

/** A creation that was broadcast but never confirmed (e.g. the page was closed) is resolved here. */
export async function settlePendingCreate(live: Live, localId: string): Promise<void> {
  const rec = record(localId);
  if (!rec.pendingCreate) return;
  const res = await live.client.getTransactionNoCache(rec.pendingCreate.txHash).catch(() => undefined);
  if (res?.status === "committed") {
    const txHash = rec.pendingCreate.txHash;
    await updateAccount(localId, (a) => ({ ...a, pendingCreate: null, txs: [...a.txs, note(OP.CREATE, "Account created", txHash)] }));
  } else if (!res || res.status === "unknown" || res.status === "rejected") {
    await updateAccount(localId, (a) => ({ ...a, identity: null, pendingCreate: null }));
  }
}

// ---------------------------------------------------------------- reading

export interface AccountView {
  state: StateCell;
  assets: ccc.Cell[];
  /** RPC-observed sum of plain cells under the account lock (state cell excluded) */
  balance: bigint;
  /** node-reported block of the transaction that produced the current state */
  stateBlock: bigint | null;
}

export async function loadAccount(live: Live, rec: AccountRecord): Promise<AccountView> {
  if (!rec.identity) throw new Error("account has not been created yet");
  const state = await findState(core, live.client, rec.identity);
  const assets = await listAssets(live.client, rec.identity);
  const source = await live.client.getTransactionNoCache(state.outPoint.txHash).catch(() => undefined);
  return {
    state, assets, balance: assets.reduce((sum, c) => sum + c.cellOutput.capacity, 0n),
    stateBlock: source?.blockNumber ?? null,
  };
}

// ---------------------------------------------------------------- transfers

/** A testnet address as a lock script. Mainnet addresses are refused. */
export async function parseTestnetAddress(live: Live, text: string): Promise<ccc.Script> {
  const value = text.trim();
  if (value.startsWith("ckb1")) throw new Error("that is a mainnet address; this application is testnet only");
  if (!value.startsWith("ckt1")) throw new Error("enter a CKB testnet address (starts with ckt1)");
  try {
    return (await ccc.Address.fromString(value, live.client)).script;
  } catch {
    throw new Error("that is not a valid CKB testnet address");
  }
}

const minCapacity = (lock: ccc.Script): bigint => BigInt(ccc.CellOutput.from({ capacity: 0n, lock }).occupiedSize) * CKB;

export async function proposeSend(
  live: Live, localId: string, view: AccountView, to: ccc.Script, amount: bigint | "all",
): Promise<Proposal> {
  const rec = record(localId);
  if (!rec.identity) throw new Error("account has not been created yet");
  if (view.assets.length === 0) throw new Error("the account has no spendable cells");
  if (amount !== "all" && amount < minCapacity(to)) {
    throw new Error(`a cell for that address must hold at least ${minCapacity(to) / CKB} CKB`);
  }
  const built = await buildSpend({
    core, client: live.client, manifest: live.manifest, identity: rec.identity, state: view.state,
    inputs: view.assets.slice(0, 16).map((c) => c.outPoint),
    ...(amount === "all" ? { sweepTo: to } : { payments: [{ lock: to, capacity: amount }] }),
    keys: authKeys(rec, view.state.parsed, OP.SPEND),
  });
  return {
    title: amount === "all" ? "Send everything" : "Send CKB",
    operation: "SPEND (1)",
    explanation: "Spends plain cells of the account. The account pays its own fee; the state cell is only read.",
    tx: built.tx, fee: built.fee, feePayer: "account",
    accountLock: scriptFromPacked(rec.identity.lockScript),
    afterConfirmed: async (r) => {
      await updateAccount(localId, (a) => ({ ...a, txs: [...a.txs, note(OP.SPEND, "Sent CKB", r.txHash)] }));
    },
  };
}

/** A plain transfer from the fee wallet (deposit to an account, or send elsewhere). */
export async function proposeFeeTransfer(
  live: Live, to: ccc.Script, amount: bigint, title: string, accountLock?: ccc.Script,
  afterConfirmed?: (r: Confirmed, tx: ccc.Transaction) => Promise<void>,
): Promise<Proposal> {
  if (amount < minCapacity(to)) throw new Error(`a cell for that address must hold at least ${minCapacity(to) / CKB} CKB`);
  const funder = feeSigner(live);
  const tx = ccc.Transaction.from({ outputs: [{ lock: to, capacity: amount }] });
  await tx.completeInputsByCapacity(funder);
  await tx.completeFeeBy(funder, 1200n);
  const signed = await funder.signTransaction(tx);
  const fee = await provenFee(live.client, signed);
  if (fee < 0n || fee > CKB) throw new Error(`refusing a fee of ${fee} shannons`);
  return {
    title, operation: "plain transfer (secp256k1 fee wallet)",
    explanation: "An ordinary CKB transfer signed by the built-in fee wallet. No account key is involved.",
    tx: signed, fee, feePayer: "fee wallet", accountLock, feeLock: await feeLock(live),
    afterConfirmed: afterConfirmed ? (r) => afterConfirmed(r, signed) : undefined,
  };
}

// ---------------------------------------------------------------- staged key changes

async function stage(localId: string, keys: StoredKey[], staged: Staged): Promise<void> {
  await mutate((d) => ({
    ...d,
    keyRevision: d.keyRevision + 1,
    accounts: d.accounts.map((a) => (a.localId === localId ? { ...a, keys: [...a.keys, ...keys], staged } : a)),
  }));
}

/** Drop a staged change and the never-enrolled keys generated for it. */
export async function unstage(localId: string): Promise<void> {
  await updateAccount(localId, (a) =>
    a.staged ? { ...a, staged: null, keys: a.keys.filter((k) => !a.staged!.materials.includes(k.material)) } : a,
  );
}

function setOfEntry(e: EntryJson): AlgorithmInfo {
  const info = algorithmInfo(e.algorithm, suiteOf(e));
  if (!info) throw new Error(`slot ${e.slot} uses an algorithm this build cannot generate keys for`);
  return info;
}

const entryAt = (state: StateJson, slot: number): EntryJson => {
  const e = state.entries.find((x) => x.slot === slot);
  if (!e) throw new Error(`the account has no slot ${slot}`);
  return e;
};

async function transition(
  live: Live, localId: string, view: AccountView, operation: number, successor: StateJson,
  meta: { title: string; explanation: string; label: string; since?: bigint; extraCode?: CodeCell[] },
  then?: (a: AccountRecord, r: Confirmed) => AccountRecord,
): Promise<Proposal> {
  const rec = record(localId);
  if (!rec.identity) throw new Error("account has not been created yet");
  const built = await buildTransition({
    core, client: live.client, manifest: live.manifest, funder: feeSigner(live), identity: rec.identity,
    state: view.state, operation, successor,
    authKeys: await leastAuthKeys(rec, view.state, operation),
    enrollKeys: await enrollKeys(rec, view.state, operation, successor),
    since: meta.since, extraCode: meta.extraCode,
  });
  return {
    title: meta.title,
    operation: `${operationName(operation)} (${operation})`,
    explanation: meta.explanation,
    tx: built.tx, fee: built.fee, feePayer: "fee wallet",
    stateCapacity: { after: built.tx.outputs[0]!.capacity, before: view.state.capacity },
    accountLock: scriptFromPacked(rec.identity.lockScript), feeLock: await feeLock(live),
    afterConfirmed: async (r) => {
      await updateAccount(localId, (a) => {
        const base: AccountRecord = {
          ...a, staged: null, txs: [...a.txs, note(operation, meta.label, r.txHash)],
          lab: withLabStep(a, labStep(meta.label, operation, successor.sequence, r)),
        };
        return then ? then(base, r) : base;
      });
    },
  };
}

// ---------------------------------------------------------------- rotation

/** Generate the replacement key for `slot` (same algorithm and parameters). */
export async function stageRotate(localId: string, view: AccountView, slot: number): Promise<void> {
  const current = entryAt(view.state.parsed, slot);
  const old = keyForEntry(record(localId), current);
  const key = await newStoredKey(setOfEntry(current), slot, old?.role ?? "everyday");
  await stage(localId, [key], { kind: "rotate", slot, materials: [key.material] });
}

function replaceEntries(state: StateJson, by: number, replacements: EntryJson[]): StateJson {
  const next = nextState(state, BigInt(by));
  next.entries = next.entries.map((e) => replacements.find((r) => r.slot === e.slot) ?? e);
  return next;
}

async function stagedEntries(live: Live, rec: AccountRecord, capabilities: (slot: number) => number): Promise<EntryJson[]> {
  const out: EntryJson[] = [];
  for (const k of rec.keys.filter((k) => rec.staged?.materials.includes(k.material))) {
    out.push(await entryFor(core, live.manifest, { slot: k.slot, weight: 1, capabilities: capabilities(k.slot), key: k.key }));
  }
  return out;
}

export async function proposeRotate(live: Live, localId: string, view: AccountView): Promise<Proposal> {
  const rec = record(localId);
  if (rec.staged?.kind !== "rotate") throw new Error("no key rotation is prepared");
  const current = entryAt(view.state.parsed, rec.staged.slot);
  const successor = replaceEntries(view.state.parsed, 1, await stagedEntries(live, rec, () => current.capabilities));
  return transition(live, localId, view, OP.ROTATE, successor, {
    title: `Rotate the key in slot ${rec.staged.slot}`,
    label: `Rotated slot ${rec.staged.slot}`,
    explanation:
      "Replaces one key with a new one of the same algorithm. Both current keys authorize the change and the new key proves possession. One key per transaction keeps the transaction under the node's cycle limit.",
  });
}

// ---------------------------------------------------------------- recovery

export async function stageRecoverySetup(localId: string, delay: bigint): Promise<void> {
  const keys = [
    await newStoredKey(setByName(DEFAULT_SETS.lattice), 3, "recovery"),
    await newStoredKey(setByName(DEFAULT_SETS.hash), 4, "recovery"),
  ];
  await stage(localId, keys, { kind: "recovery-setup", delay: delay.toString(), materials: keys.map((k) => k.material) });
}

export async function proposeRecoverySetup(live: Live, localId: string, view: AccountView): Promise<Proposal> {
  const rec = record(localId);
  if (rec.staged?.kind !== "recovery-setup") throw new Error("recovery setup is not prepared");
  const successor = nextState(view.state.parsed);
  successor.recoveryDelay = rec.staged.delay;
  successor.entries = [...successor.entries, ...(await stagedEntries(live, rec, () => CAPS_RECOVERY))].sort((a, b) => a.slot - b.slot);
  successor.policies = uniformPolicies([1, 2, 3, 4, 5, 6, 7], 2, [2, 3]);
  return transition(live, localId, view, OP.POLICY_UPGRADE, successor, {
    title: "Enable recovery",
    label: "Recovery enabled (2 independent recovery keys)",
    explanation:
      `Adds two independent recovery keys (slots 3 and 4) and a ${rec.staged.delay}-block recovery delay. The state cell grows, so more capacity is locked in it, paid by the fee wallet. Four proofs: this is the largest operation the node's cycle limit allows.`,
  });
}

/** True when every everyday key (one that may spend) may also cancel a pending recovery. */
export const everydayCanCancel = (state: StateJson): boolean =>
  state.entries.filter((e) => e.capabilities & 1).every((e) => (e.capabilities & CAP_RECOVERY_CANCEL) !== 0);

/**
 * Give the everyday keys the right to cancel a pending recovery. This is its own
 * transaction: an entry whose capabilities change must prove possession again, and doing
 * that together with enrolling the two recovery keys would be six proofs, more than the
 * node's cycle limit allows. The bit cannot be set at creation either, because a
 * capability is only valid for an operation the account has enabled.
 */
export async function proposeGrantCancel(live: Live, localId: string, view: AccountView): Promise<Proposal> {
  const parsed = view.state.parsed;
  if (parsed.recoveryDelay === null) throw new Error("recovery is not enabled on this account");
  if (everydayCanCancel(parsed)) throw new Error("the everyday keys can already cancel a recovery");
  const successor = nextState(parsed);
  successor.entries = successor.entries.map((e) =>
    e.capabilities & 1 ? { ...e, capabilities: e.capabilities | CAP_RECOVERY_CANCEL } : e,
  );
  return transition(live, localId, view, OP.POLICY_UPGRADE, successor, {
    title: "Let the everyday keys cancel a recovery",
    label: "Everyday keys may cancel a recovery",
    explanation:
      "Adds one permission to the everyday keys: cancelling a pending recovery. No key changes. The everyday keys authorize the change and prove possession again, because their entries change: four proofs.",
  });
}

/** Fresh everyday keys for the proposed post-recovery state. */
export async function stageRecoveryProposal(localId: string, view: AccountView): Promise<void> {
  const keys: StoredKey[] = [];
  for (const e of view.state.parsed.entries.filter((e) => (e.capabilities & 1) === 1)) {
    keys.push(await newStoredKey(setOfEntry(e), e.slot, "everyday"));
  }
  await stage(localId, keys, { kind: "recovery-proposal", materials: keys.map((k) => k.material) });
}

export async function proposeRecoveryInit(live: Live, localId: string, view: AccountView): Promise<Proposal> {
  const rec = record(localId);
  if (rec.staged?.kind !== "recovery-proposal") throw new Error("no recovery proposal is prepared");
  const caps = (slot: number) => entryAt(view.state.parsed, slot).capabilities;
  const proposal = replaceEntries(view.state.parsed, 2, await stagedEntries(live, rec, caps));
  const pending = await pendingState(core, view.state.parsed, proposal);
  const p = await transition(live, localId, view, OP.RECOVERY_INIT, pending, {
    title: "Start recovery",
    label: "Recovery started",
    explanation:
      "The recovery keys commit to an exact future state with new everyday keys. Nothing changes until the delay has passed and the recovery is finalized; it can be cancelled before that.",
  }, (a, r) => ({ ...a, staged: null, recovery: { proposal, initTx: r.txHash } }));
  return {
    ...p,
    // The proposed state must survive a crash: without it the recovery cannot be finalized.
    beforeBroadcast: async () => {
      await updateAccount(localId, (a) => ({ ...a, recovery: { proposal, initTx: null } }));
    },
    afterFailed: async () => {
      await updateAccount(localId, (a) => ({ ...a, recovery: null }));
    },
  };
}

export async function proposeRecoveryCancel(live: Live, localId: string, view: AccountView): Promise<Proposal> {
  const restored: StateJson = { ...nextState(view.state.parsed), pendingCommitment: null };
  return transition(live, localId, view, OP.RECOVERY_CANCEL, restored, {
    title: "Cancel recovery",
    label: "Recovery cancelled",
    explanation: "Restores the active configuration unchanged. Signed by the everyday keys when they hold the cancel permission and this vault has them, otherwise by the recovery keys.",
  }, (a) => ({ ...a, recovery: null, keys: a.keys }));
}

export async function proposeRecoveryFinalize(live: Live, localId: string, view: AccountView): Promise<Proposal> {
  const rec = record(localId);
  if (!rec.recovery) throw new Error("this vault does not hold the recovery proposal, which is required to finalize");
  const delay = BigInt(view.state.parsed.recoveryDelay ?? "0");
  return transition(live, localId, view, OP.RECOVERY_FINALIZE, rec.recovery.proposal, {
    title: "Finalize recovery",
    label: "Recovery finalized (new everyday keys)",
    since: finalizeSince(delay),
    explanation:
      "Installs the committed state. The node itself enforces the delay (a relative block lock on the state cell); the recovery keys authorize and the new everyday keys prove possession.",
  }, (a) => ({ ...a, recovery: null }));
}

// ---------------------------------------------------------------- migration lab

export async function stageLabUpgrade(localId: string, view: AccountView, slot: number, setName: string): Promise<void> {
  const set = setByName(setName);
  const current = entryAt(view.state.parsed, slot);
  if (current.family !== set.family) throw new Error("the lab replaces a key with a stronger one of the same family");
  const key = await newStoredKey(set, slot, "everyday");
  await stage(localId, [key], { kind: "lab-upgrade", slot, materials: [key.material], label: `Slot ${slot} → ${set.name}` });
}

export async function proposeLabUpgrade(live: Live, localId: string, view: AccountView): Promise<Proposal> {
  const rec = record(localId);
  if (rec.staged?.kind !== "lab-upgrade") throw new Error("no parameter upgrade is prepared");
  const current = entryAt(view.state.parsed, rec.staged.slot);
  const successor = replaceEntries(view.state.parsed, 1, await stagedEntries(live, rec, () => current.capabilities));
  return transition(live, localId, view, OP.POLICY_UPGRADE, successor, {
    title: `Stronger parameters: ${rec.staged.label}`,
    label: rec.staged.label,
    explanation:
      "Replaces one slot's algorithm parameters. The current policy authorizes it and the new key proves possession. The funded asset cell is not touched.",
  });
}

/** A second deployed build of the same algorithm, if the manifest lists one. */
export function alternateVerifier(manifest: Manifest, e: EntryJson): CodeCell | undefined {
  const suite = suiteOf(e);
  return manifest.verifiers.find(
    (v) => v.algorithm === e.algorithm && (e.algorithm !== ALG.SLHDSA || v.suite === suite) && v.dataHash !== e.codeDataHash,
  );
}

export async function proposeVerifierReplace(live: Live, localId: string, view: AccountView, slot: number): Promise<Proposal> {
  const current = entryAt(view.state.parsed, slot);
  const next = alternateVerifier(live.manifest, current);
  if (!next) throw new Error("the deployment lists no second verifier build for this algorithm");
  const successor = replaceEntries(view.state.parsed, 1, [{ ...current, codeDataHash: next.dataHash, codeSha512: next.sha512 }]);
  return transition(live, localId, view, OP.VERIFIER_UPGRADE, successor, {
    title: `Replace the verifier of slot ${slot}`,
    label: `Slot ${slot} verifier → ${next.name}`,
    explanation: "Re-pins the slot to another deployed verifier build of the same algorithm. Key and identity are unchanged.",
  });
}

export async function proposeLabFund(live: Live, localId: string, amount: bigint): Promise<Proposal> {
  const rec = record(localId);
  if (!rec.identity) throw new Error("create the lab account first");
  const lock = scriptFromPacked(rec.identity.lockScript);
  return proposeFeeTransfer(live, lock, amount, "Fund the lab asset cell", lock, async (r, tx) => {
    const index = tx.outputs.findIndex((o) => o.lock.eq(lock));
    await updateAccount(localId, (a) => ({
      ...a,
      txs: [...a.txs, note(0, "Funded asset cell", r.txHash)],
      lab: a.lab && { ...a.lab, asset: { txHash: r.txHash, index, capacity: amount.toString(), blockNumber: r.blockNumber.toString() } },
    }));
  });
}

export async function proposeLabFinalSpend(live: Live, localId: string, view: AccountView): Promise<Proposal> {
  const rec = record(localId);
  const asset = rec.lab?.asset;
  if (!rec.identity || !asset) throw new Error("the lab has no funded asset cell");
  const built = await buildSpend({
    core, client: live.client, manifest: live.manifest, identity: rec.identity, state: view.state,
    inputs: [{ txHash: asset.txHash, index: asset.index }], sweepTo: await feeLock(live),
    keys: authKeys(rec, view.state.parsed, OP.SPEND),
  });
  return {
    title: "Spend the original asset cell",
    operation: "SPEND (1)",
    explanation:
      "Spends the cell funded at the start of the lab, at its original out point, under the policy now in force. It returns to the fee wallet.",
    tx: built.tx, fee: built.fee, feePayer: "account", accountLock: scriptFromPacked(rec.identity.lockScript),
    afterConfirmed: async (r) => {
      await updateAccount(localId, (a) => ({
        ...a, txs: [...a.txs, note(OP.SPEND, "Spent original asset cell", r.txHash)],
        lab: a.lab && { ...a.lab, finalSpend: { txHash: r.txHash, blockNumber: r.blockNumber.toString(), blockHash: r.blockHash } },
      }));
    },
  };
}
