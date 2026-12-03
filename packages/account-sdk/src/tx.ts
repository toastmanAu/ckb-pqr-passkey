/**
 * Transaction builders. Each returns a fully signed `ccc.Transaction`; broadcasting is
 * the caller's decision (the UI shows capacity, fee and change first).
 *
 * Ordering rules these builders rely on (each asserted, not assumed):
 *  - CREATE: the creation id binds inputs[0] and the state output index, and the
 *    creation proofs cover the raw transaction, so they are made after fee completion
 *    and before the funder signs (the funder's sighash covers the envelope witness).
 *  - Transitions: the state cell is inputs[0], the successor outputs[0]; fees come from
 *    a different lock. The account transcript ignores other parties' input witnesses.
 *  - No wallet may change the raw transaction after the account proofs exist: the
 *    transaction hash is compared before and after the funder signs.
 */
import { ccc } from "@ckb-ccc/core";
import { prefix, strip, type Core } from "./core.js";
import { codeDep, verifierByHash, type CodeCell, type Manifest } from "./manifest.js";
import { provenFee, scriptFromPacked, proveCell } from "./chain.js";
import {
  OP,
  type EntryJson,
  type IdentityJson,
  type KeyPublic,
  type PolicyJson,
  type SlotKey,
  type StateCell,
  type StateJson,
} from "./types.js";

export class BuildError extends Error {}

const SHANNONS = 100_000_000n;
/** Occupied bytes of a state cell without its data: 8 + lock (32+1+33) + type (32+1+34). */
export const STATE_CELL_OVERHEAD = 141n;
/** Occupied bytes of a plain cell under the account lock: 8 + 32 + 1 + 33. */
export const ACCOUNT_CELL_MIN = 74n;
export const DEFAULT_FEE_RATE = 1200n;
/** Refuse to sign anything paying more than this in fees (lying-node guard). */
export const DEFAULT_MAX_FEE = 1n * SHANNONS;
/**
 * The genesis secp256k1_blake160 lock (and its multisig sibling) loads every witness it
 * signs into a 32,768-byte buffer and fails with -22 beyond that. A CREATE envelope is
 * an extra witness, which every co-signing lock covers, so with such a fee wallet the
 * envelope must fit. Measured on a v0.210.0 node. Larger authenticator sets are created
 * small and extended with POLICY_UPGRADE (whose proofs live in the account's own witness).
 */
export const SECP_WITNESS_LIMIT = 32_768;

export const stateCapacity = (stateHex: string): bigint =>
  (STATE_CELL_OVERHEAD + BigInt(strip(stateHex).length / 2)) * SHANNONS;

export interface DraftEntry {
  slot: number;
  weight: number;
  capabilities: number;
  key: SlotKey["key"];
}

/** Public entry for a key, bound to the deployed verifier for its algorithm. */
export async function entryFor(core: Core, manifest: Manifest, draft: DraftEntry): Promise<EntryJson> {
  const pub = await core.call<KeyPublic>("keyPublic", draft.key);
  const suite = draft.key.type === "slh" ? draft.key.suite : undefined;
  const verifier = manifest.verifiers.find(
    (v) => v.algorithm === pub.algorithm && (suite === undefined || v.suite === suite),
  );
  if (!verifier) throw new BuildError(`no deployed verifier for algorithm 0x${pub.algorithm.toString(16)}`);
  return {
    slot: draft.slot,
    weight: draft.weight,
    capabilities: draft.capabilities,
    algorithm: pub.algorithm,
    family: pub.family,
    profile: pub.profile,
    keyMode: pub.keyMode,
    keyMaterial: pub.keyMaterial,
    aux: pub.aux,
    codeDataHash: verifier.dataHash,
    codeSha512: verifier.sha512,
  };
}

/** Same policy for every listed operation: `families` each contribute weight >= 1. */
export function uniformPolicies(ops: number[], minDistinctPq: number, families: number[]): PolicyJson[] {
  const sorted = [...families].sort((a, b) => a - b);
  return ops.map((op) => ({
    op,
    minTotalWeight: Math.max(1, sorted.length),
    minDistinctPq,
    requirements: sorted.map((f) => [f, 1] as [number, number]),
  }));
}

function verifierDeps(manifest: Manifest, entries: EntryJson[], extra: CodeCell[] = []): ccc.CellDepLike[] {
  const seen = new Map<string, CodeCell>();
  for (const e of entries) {
    const known = extra.find((c) => c.dataHash === e.codeDataHash && c.sha512 === e.codeSha512);
    const cell = known ?? verifierByHash(manifest, e.codeDataHash, e.codeSha512);
    seen.set(cell.dataHash, cell);
  }
  return [...seen.values()].map(codeDep);
}

function entriesOf(state: StateJson, slots: number[]): EntryJson[] {
  return slots.map((slot) => {
    const e = state.entries.find((e) => e.slot === slot);
    if (!e) throw new BuildError(`state has no slot ${slot}`);
    return e;
  });
}

const slotsOf = (keys: SlotKey[]): number[] => keys.map((k) => k.slot).sort((a, b) => a - b);

function txView(tx: ccc.Transaction) {
  return {
    rawTx: strip(ccc.hexFrom(tx.rawToBytes())),
    witnesses: tx.witnesses.map(strip),
    inputCount: tx.inputs.length,
  };
}

function padWitnesses(tx: ccc.Transaction) {
  while (tx.witnesses.length < tx.inputs.length) tx.witnesses.push("0x");
}

const zeros = (n: number): `0x${string}` => `0x${"00".repeat(n)}`;

async function assertFee(client: ccc.Client, tx: ccc.Transaction, maxFee: bigint) {
  const fee = await provenFee(client, tx);
  if (fee < 0n) throw new BuildError("outputs exceed proven inputs");
  if (fee > maxFee) throw new BuildError(`fee ${fee} shannons exceeds the ${maxFee} limit`);
  return fee;
}

/** Let the fee payer sign, and refuse the result if it altered what the account signed. */
async function funderSign(
  funder: ccc.Signer,
  tx: ccc.Transaction,
  frozenWitness: number,
): Promise<ccc.Transaction> {
  const hash = tx.hash();
  const frozen = tx.witnesses[frozenWitness];
  const signed = await funder.signTransaction(tx);
  if (signed.hash() !== hash || signed.witnesses[frozenWitness] !== frozen) {
    throw new BuildError("the fee wallet changed the transaction after the account signed it");
  }
  return signed;
}

export interface BuiltCreate {
  tx: ccc.Transaction;
  identity: IdentityJson;
  /** exact state bytes, hex */
  state: string;
  stateCapacity: bigint;
  fee: bigint;
}

/**
 * Create an account: one new state cell at output 0, funded and fee-paid by `funder`.
 * `keys` must contain a key for every entry of `state` (genesis enrolls every slot).
 */
export async function buildCreate(p: {
  core: Core;
  client: ccc.Client;
  manifest: Manifest;
  funder: ccc.Signer;
  state: StateJson;
  keys: SlotKey[];
  feeRate?: bigint;
  maxFee?: bigint;
  /** Set only when the fee wallet's lock is known to accept extra witnesses over 32 KiB. */
  allowLargeCreationWitness?: boolean;
}): Promise<BuiltCreate> {
  const { core, client, manifest, funder } = p;
  const { bytes: state } = await core.call<{ bytes: string }>("stateBuild", p.state);
  const enrollment = (await core.call<{ genesisEnrollment: number[] }>("stateParse", { bytes: state }))
    .genesisEnrollment;
  if (JSON.stringify(slotsOf(p.keys)) !== JSON.stringify(enrollment)) {
    throw new BuildError("creation needs a key for every slot of the initial state");
  }
  const kernelHash = manifest.kernel.dataHash;
  const capacity = stateCapacity(state);

  // Placeholder scripts of the final byte lengths (33 / 34 byte args).
  const tx = ccc.Transaction.from({
    outputs: [
      {
        capacity,
        lock: { codeHash: prefix(kernelHash), hashType: "data2", args: zeros(33) },
        type: { codeHash: prefix(kernelHash), hashType: "data2", args: zeros(34) },
      },
    ],
    outputsData: [prefix(state)],
  });
  tx.addCellDeps(codeDep(manifest.kernel), ...verifierDeps(manifest, p.state.entries));
  await tx.completeInputsByCapacity(funder);

  const derive = () =>
    core.call<IdentityJson>("identityDerive", {
      kernelHash,
      firstInput: strip(ccc.hexFrom(tx.inputs[0]!.toBytes())),
      outputIndex: 0,
    });
  const identity = await derive();
  tx.outputs[0]!.lock = scriptFromPacked(identity.lockScript);
  tx.outputs[0]!.type = scriptFromPacked(identity.typeScript);

  const envelope = () =>
    core.call<{ envelope: string }>("creationEnvelope", {
      network: manifest.genesisHash,
      identity,
      rawTx: strip(ccc.hexFrom(tx.rawToBytes())),
      state,
      outputIndex: 0,
      keys: p.keys,
    });
  // Proof sizes are fixed per algorithm, so a dry run gives the exact envelope length
  // for fee estimation. It sits at index input_count + 0 and CCC keeps it there when
  // fee completion adds inputs.
  const length = (await envelope()).envelope.length / 2;
  if (length > SECP_WITNESS_LIMIT && !p.allowLargeCreationWitness) {
    throw new BuildError(
      `creation proofs total ${length} bytes; the fee wallet's lock accepts at most ${SECP_WITNESS_LIMIT} per witness. ` +
        "Create the account with fewer or smaller authenticators, then add the rest with a policy upgrade.",
    );
  }
  padWitnesses(tx);
  tx.witnesses.push(zeros(length));
  await tx.completeFeeBy(funder, p.feeRate ?? DEFAULT_FEE_RATE);

  if (JSON.stringify(await derive()) !== JSON.stringify(identity)) {
    throw new BuildError("first input changed during fee completion");
  }
  const slot = tx.inputs.length;
  if (tx.witnesses.length !== slot + 1 || tx.witnesses[slot] !== zeros(length)) {
    throw new BuildError("creation witness moved during fee completion");
  }
  const final = (await envelope()).envelope;
  if (final.length / 2 !== length) throw new BuildError("creation envelope length changed");
  tx.witnesses[slot] = prefix(final);

  const fee = await assertFee(client, tx, p.maxFee ?? DEFAULT_MAX_FEE);
  const signed = await funderSign(funder, tx, slot);
  return { tx: signed, identity, state, stateCapacity: capacity, fee };
}

export interface Payment {
  lock: ccc.ScriptLike;
  /** shannons */
  capacity: bigint;
}

export interface BuiltSpend {
  tx: ccc.Transaction;
  fee: bigint;
  /** shannons returned to the account, 0 when sweeping */
  change: bigint;
}

/**
 * Spend plain asset cells of the account. The account pays its own fee; change returns
 * to the account lock. With `sweepTo`, every input goes to that lock minus the fee.
 */
export async function buildSpend(p: {
  core: Core;
  client: ccc.Client;
  manifest: Manifest;
  identity: IdentityJson;
  state: StateCell;
  inputs: ccc.OutPointLike[];
  payments?: Payment[];
  sweepTo?: ccc.ScriptLike;
  keys: SlotKey[];
  feeRate?: bigint;
  maxFee?: bigint;
}): Promise<BuiltSpend> {
  const { core, client, manifest, identity, state } = p;
  if (p.inputs.length === 0) throw new BuildError("nothing to spend");
  await core.call("checkAuthorization", { state: state.bytes, operation: OP.SPEND, slots: slotsOf(p.keys) });

  const lock = scriptFromPacked(identity.lockScript);
  let inputTotal = 0n;
  for (const op of p.inputs) {
    const cell = await proveCell(client, op);
    if (!cell.cellOutput.lock.eq(lock) || cell.cellOutput.type) {
      throw new BuildError("input is not a plain asset cell of this account");
    }
    inputTotal += cell.cellOutput.capacity;
  }

  const tx = ccc.Transaction.from({
    inputs: p.inputs.map((previousOutput) => ({ previousOutput })),
    outputs: [],
    outputsData: [],
  });
  const payments = p.payments ?? [];
  for (const pay of payments) tx.addOutput({ lock: pay.lock, capacity: pay.capacity }, "0x");
  const changeIndex = tx.outputs.length;
  tx.addOutput({ lock: p.sweepTo ?? lock, capacity: 0n }, "0x");
  tx.outputs[changeIndex]!.capacity = 0n;
  tx.addCellDeps(
    codeDep(manifest.kernel),
    ...verifierDeps(manifest, entriesOf(state.parsed, slotsOf(p.keys))),
    { outPoint: state.outPoint, depType: "code" },
  );

  const request = () => ({
    network: manifest.genesisHash,
    identity,
    state: state.bytes,
    operation: OP.SPEND,
    ...txView(tx),
    group: p.inputs.map((_, i) => i),
    authKeys: p.keys,
  });
  // First group witness: WitnessArgs with a lock placeholder; the rest stay empty.
  tx.witnesses = [prefix((await core.call<{ witness: string }>("placeholderWitness")).witness)];
  padWitnesses(tx);
  const length = (await core.call<{ envelope: string }>("spendEnvelope", request())).envelope.length / 2;
  tx.witnesses[0] = ccc.hexFrom(ccc.WitnessArgs.from({ lock: zeros(length) }).toBytes());

  const fee = tx.estimateFee(p.feeRate ?? DEFAULT_FEE_RATE);
  const paid = payments.reduce((a, b) => a + b.capacity, 0n);
  const change = inputTotal - paid - fee;
  const floor = BigInt(tx.outputs[changeIndex]!.occupiedSize) * SHANNONS;
  if (change < floor) {
    throw new BuildError(
      `inputs leave ${change} shannons for the ${p.sweepTo ? "recipient" : "change"} cell, which needs ${floor}`,
    );
  }
  tx.outputs[changeIndex]!.capacity = change;

  const { envelope } = await core.call<{ envelope: string }>("spendEnvelope", request());
  if (envelope.length / 2 !== length) throw new BuildError("spend envelope length changed");
  const { witness } = await core.call<{ witness: string }>("installLock", {
    witness: strip(tx.witnesses[0]!),
    lock: envelope,
  });
  tx.witnesses[0] = prefix(witness);
  await assertFee(client, tx, p.maxFee ?? DEFAULT_MAX_FEE);
  return { tx, fee, change: p.sweepTo ? 0n : change };
}

export interface BuiltTransition {
  tx: ccc.Transaction;
  /** exact successor state bytes, hex */
  successor: string;
  fee: bigint;
  /** slots that proved possession */
  enrolled: number[];
}

/**
 * Any state transition (operations 2..=7). `authKeys` are keys of the CURRENT state,
 * `enrollKeys` keys of the successor for exactly the new or changed slots. Fees and any
 * extra state capacity come from `funder`, never from the account.
 */
export async function buildTransition(p: {
  core: Core;
  client: ccc.Client;
  manifest: Manifest;
  funder: ccc.Signer;
  identity: IdentityJson;
  state: StateCell;
  operation: number;
  successor: StateJson;
  authKeys: SlotKey[];
  enrollKeys: SlotKey[];
  /** required for RECOVERY_FINALIZE: relative blocks >= the configured delay */
  since?: bigint;
  /** code cells not (yet) in the manifest, e.g. a replacement verifier */
  extraCode?: CodeCell[];
  feeRate?: bigint;
  maxFee?: bigint;
}): Promise<BuiltTransition> {
  const { core, client, manifest, funder, identity, state } = p;
  const since = p.since ?? 0n;
  const { bytes: successor } = await core.call<{ bytes: string }>("stateBuild", p.successor);

  // Fail before any wallet interaction, naming the rule.
  const { enroll } = await core.call<{ enroll: number[] }>("checkTransition", {
    operation: p.operation,
    old: state.bytes,
    new: successor,
  });
  if (JSON.stringify(slotsOf(p.enrollKeys)) !== JSON.stringify(enroll)) {
    throw new BuildError(`this change must enroll exactly slots [${enroll.join(", ")}]`);
  }
  await core.call("checkAuthorization", { state: state.bytes, operation: p.operation, slots: slotsOf(p.authKeys) });
  await core.call("checkSince", { state: state.bytes, operation: p.operation, since: since.toString() });

  const lock = scriptFromPacked(identity.lockScript);
  const type = scriptFromPacked(identity.typeScript);
  const needed = stateCapacity(successor);
  const capacity = needed > state.capacity ? needed : state.capacity;
  const tx = ccc.Transaction.from({
    inputs: [{ previousOutput: state.outPoint, since }],
    outputs: [{ capacity, lock, type }],
    outputsData: [prefix(successor)],
  });
  tx.addCellDeps(
    codeDep(manifest.kernel),
    ...verifierDeps(
      manifest,
      [...entriesOf(state.parsed, slotsOf(p.authKeys)), ...entriesOf(p.successor, slotsOf(p.enrollKeys))],
      p.extraCode,
    ),
  );

  const request = () => ({
    network: manifest.genesisHash,
    identity,
    state: state.bytes,
    operation: p.operation,
    successorState: successor,
    successorIndex: 0,
    ...txView(tx),
    group: [0],
    authKeys: p.authKeys,
    enrollKeys: p.enrollKeys,
  });
  tx.witnesses = [prefix((await core.call<{ witness: string }>("placeholderWitness")).witness)];
  const length = (await core.call<{ envelope: string }>("transitionEnvelope", request())).envelope.length / 2;
  tx.witnesses[0] = ccc.hexFrom(ccc.WitnessArgs.from({ lock: zeros(length) }).toBytes());

  // +1 CKB of headroom so fee completion never has to add an input after layout.
  await tx.completeInputsByCapacity(funder, SHANNONS);
  await tx.completeFeeBy(funder, p.feeRate ?? DEFAULT_FEE_RATE);

  const first = tx.inputs[0]!;
  if (!first.previousOutput.eq(state.outPoint) || first.since !== since) {
    throw new BuildError("state input moved during fee completion");
  }
  const out = tx.outputs[0]!;
  if (!out.lock.eq(lock) || !out.type?.eq(type) || out.capacity !== capacity || tx.outputsData[0] !== prefix(successor)) {
    throw new BuildError("successor output changed during fee completion");
  }
  for (const input of tx.inputs.slice(1)) {
    const cell = await proveCell(client, input.previousOutput);
    if (cell.cellOutput.lock.eq(lock)) throw new BuildError("an account cell was added to a state transition");
  }
  padWitnesses(tx);
  if (tx.witnesses.length !== tx.inputs.length) throw new BuildError("unexpected extra witness");

  const { envelope } = await core.call<{ envelope: string }>("transitionEnvelope", request());
  if (envelope.length / 2 !== length) throw new BuildError("transition envelope length changed");
  const { witness } = await core.call<{ witness: string }>("installLock", {
    witness: strip(tx.witnesses[0]!),
    lock: envelope,
  });
  tx.witnesses[0] = prefix(witness);

  const fee = await assertFee(client, tx, p.maxFee ?? DEFAULT_MAX_FEE);
  const signed = await funderSign(funder, tx, 0);
  return { tx: signed, successor, fee, enrolled: enroll };
}

/** `since` value for RECOVERY_FINALIZE with the state's configured delay. */
export const finalizeSince = (delayBlocks: bigint): bigint => 0x8000_0000_0000_0000n | delayBlocks;

/** The successor of `state` with its sequence advanced and status ACTIVE. */
export function nextState(state: StateJson, by = 1n): StateJson {
  return {
    ...state,
    sequence: (BigInt(state.sequence) + by).toString(),
    pendingCommitment: null,
    entries: state.entries.map((e) => ({ ...e })),
    policies: state.policies.map((p) => ({ ...p, requirements: p.requirements.map((r) => [...r] as [number, number]) })),
  };
}

/** The PENDING state that commits to `proposal` (operation RECOVERY_INIT). */
export async function pendingState(core: Core, current: StateJson, proposal: StateJson): Promise<StateJson> {
  if (BigInt(proposal.sequence) !== BigInt(current.sequence) + 2n) {
    throw new BuildError("a recovery proposal's sequence must be the current sequence + 2");
  }
  const { bytes } = await core.call<{ bytes: string }>("stateBuild", proposal);
  const { commitment } = await core.call<{ commitment: string }>("recoveryCommitment", { bytes });
  return { ...nextState(current), pendingCommitment: commitment };
}
