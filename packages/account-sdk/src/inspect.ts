/**
 * Transaction inspector: decode every account action in a transaction and re-check its
 * proofs locally. Nothing here needs a key.
 *
 * Checked locally: the transaction hash, the hash of every transaction an input or state
 * dependency is read from, the authorization root (recomputed by the core from the raw
 * transaction and witnesses), enrollment digests (transcript.ts) and every signature
 * (`verifyProof`, the same libraries the on-chain adapters are built from).
 * Not checked locally: that the node's status/block is honest, and the on-chain
 * adapters themselves (consensus is decided by the deployed code, not by this file).
 */
import { ccc } from "@ckb-ccc/core";
import { prefix, strip, type Core } from "./core.js";
import { ChainError, proveCell } from "./chain.js";
import type { Manifest } from "./manifest.js";
import { suiteOf } from "./labels.js";
import { creationRoot, enrollmentDigest } from "./transcript.js";
import type { EntryJson, IdentityJson, ParsedState } from "./types.js";

export interface ProofCheck {
  slot: number;
  kind: "authorization" | "enrollment";
  /** proof length in bytes */
  bytes: number;
  algorithm?: number;
  suite?: number;
  family?: number;
  /** true/false = verified locally; null = could not be checked (see `note`) */
  valid: boolean | null;
  note?: string;
}

export interface AccountAction {
  accountId: string;
  identity: IdentityJson;
  operation: number;
  /** sequence carried by the envelope */
  sequence: string;
  witnessIndex: number;
  envelopeBytes: number;
  /** where the state used for verification was read from */
  stateSource: "state input" | "state cell dep" | "created output";
  /** recomputed authorization / creation root, hex; null when it could not be rebuilt */
  root: string | null;
  proofs: ProofCheck[];
  /** state after this action, when the transaction carries one */
  successor?: ParsedState;
  problem?: string;
}

export interface Inspection {
  txHash: string;
  /** node-reported */
  status: string;
  blockNumber?: bigint;
  blockHash?: string;
  /** serialized size in bytes (+4 for the block's offset entry is not included) */
  bytes: number;
  witnessBytes: number[];
  inputs: number;
  outputs: number;
  actions: AccountAction[];
}

interface ParsedWitness {
  operation: number;
  sequence: string;
  auth: { slot: number; proof: string }[];
  enroll: { slot: number; proof: string }[];
}

const packed = (script: ccc.Script): string => strip(ccc.hexFrom(script.toBytes()));

function isKernel(manifest: Manifest, script: ccc.Script | undefined, tag: string): script is ccc.Script {
  return (
    !!script &&
    strip(script.codeHash) === manifest.kernel.dataHash &&
    script.hashType === "data2" &&
    script.args.startsWith(tag)
  );
}

async function check(
  core: Core,
  kind: ProofCheck["kind"],
  entries: EntryJson[],
  proof: { slot: number; proof: string },
  digest: string | null,
): Promise<ProofCheck> {
  const entry = entries.find((e) => e.slot === proof.slot);
  const base = { slot: proof.slot, kind, bytes: proof.proof.length / 2 };
  if (!entry) return { ...base, valid: null, note: "slot not present in the state used for verification" };
  const described = { ...base, algorithm: entry.algorithm, suite: suiteOf(entry), family: entry.family };
  if (!digest) return { ...described, valid: null, note: "transcript could not be rebuilt" };
  try {
    const { valid } = await core.call<{ valid: boolean }>("verifyProof", {
      algorithm: entry.algorithm,
      keyMaterial: entry.keyMaterial,
      aux: entry.aux,
      digest,
      proof: proof.proof,
    });
    return { ...described, valid };
  } catch (e) {
    return { ...described, valid: null, note: `local verifier: ${(e as Error).message}` };
  }
}

export async function inspectTransaction(
  core: Core,
  client: ccc.Client,
  manifest: Manifest,
  txHash: string,
): Promise<Inspection> {
  const wanted = prefix(strip(txHash));
  const res = await client.getTransaction(wanted);
  if (!res) throw new ChainError(`transaction ${wanted} not found on this node`);
  const tx = res.transaction;
  if (tx.hash() !== wanted) throw new ChainError("node returned a transaction with a different hash");

  const network = manifest.genesisHash;
  const kernelHash = manifest.kernel.dataHash;
  const view = {
    rawTx: strip(ccc.hexFrom(tx.rawToBytes())),
    witnesses: tx.witnesses.map(strip),
    inputCount: tx.inputs.length,
  };
  const inputs: ccc.Cell[] = [];
  for (const input of tx.inputs) inputs.push(await proveCell(client, input.previousOutput));

  const parseWitness = (index: number) =>
    core.call<ParsedWitness>("witnessParse", { bytes: strip(tx.witnesses[index] ?? "") });
  const identityOf = (type: ccc.Script) =>
    core.call<IdentityJson>("identityFromType", { kernelHash, typeScript: packed(type) });
  const actions: AccountAction[] = [];

  // --- state transitions and creations: outputs carrying a state type script
  const handledLocks = new Set<string>();
  for (let o = 0; o < tx.outputs.length; o++) {
    const type = tx.outputs[o]!.type;
    if (!isKernel(manifest, type, "0x0201")) continue;
    const identity = await identityOf(type);
    const successorBytes = strip(tx.outputsData[o] ?? "");
    const inputIndex = inputs.findIndex((c) => c.cellOutput.type?.eq(type));
    const witnessIndex = inputIndex >= 0 ? inputIndex : tx.inputs.length + o;
    const action: AccountAction = {
      accountId: identity.accountId, identity, operation: inputIndex >= 0 ? 0 : 8, sequence: "0", witnessIndex,
      envelopeBytes: 0, stateSource: inputIndex >= 0 ? "state input" : "created output", root: null, proofs: [],
    };
    actions.push(action);
    handledLocks.add(identity.lockScript);
    try {
      const successor = await core.call<ParsedState>("stateParse", { bytes: successorBytes });
      action.successor = successor;
      const w = await parseWitness(witnessIndex);
      action.operation = w.operation;
      action.sequence = w.sequence;
      action.envelopeBytes = strip(tx.witnesses[witnessIndex] ?? "").length / 2;
      if (inputIndex < 0) {
        const derived = await core.call<IdentityJson>("identityDerive", {
          kernelHash, firstInput: strip(ccc.hexFrom(tx.inputs[0]!.toBytes())), outputIndex: o,
        });
        if (derived.typeScript !== identity.typeScript) throw new ChainError("creation id does not match input 0");
        action.root = await creationRoot({ network, identity, rawTx: view.rawTx, stateOutputIndex: o });
      } else {
        const old = strip(inputs[inputIndex]!.outputData);
        const oldParsed = await core.call<ParsedState>("stateParse", { bytes: old });
        action.root = (
          await core.call<{ root: string }>("authRoot", {
            network, identity, state: old, operation: w.operation, ...view, group: [inputIndex], successorIndex: o,
          })
        ).root;
        for (const p of w.auth) action.proofs.push(await check(core, "authorization", oldParsed.entries, p, action.root));
      }
      for (const p of w.enroll) {
        const digest = await enrollmentDigest({
          network, accountId: identity.accountId, root: action.root!, successorSequence: BigInt(successor.sequence),
          successorState: successorBytes, slot: p.slot,
        });
        action.proofs.push(await check(core, "enrollment", successor.entries, p, digest));
      }
    } catch (e) {
      action.problem = (e as Error).message;
    }
  }

  // --- spends: plain inputs under an account lock, state read from a cell dep
  const groups = new Map<string, number[]>();
  inputs.forEach((cell, i) => {
    const lock = cell.cellOutput.lock;
    if (!isKernel(manifest, lock, "0x01") || cell.cellOutput.type) return;
    const key = packed(lock);
    if (handledLocks.has(key)) return;
    groups.set(key, [...(groups.get(key) ?? []), i]);
  });
  for (const [lockPacked, group] of groups) {
    const accountId = strip(inputs[group[0]!]!.cellOutput.lock.args).slice(2);
    const action: AccountAction = {
      accountId, identity: { accountId, lockScript: lockPacked, typeScript: "" }, operation: 1, sequence: "0",
      witnessIndex: group[0]!, envelopeBytes: strip(tx.witnesses[group[0]!] ?? "").length / 2,
      stateSource: "state cell dep", root: null, proofs: [],
    };
    actions.push(action);
    try {
      const w = await parseWitness(group[0]!);
      action.operation = w.operation;
      action.sequence = w.sequence;
      let state: ccc.Cell | undefined;
      for (const dep of tx.cellDeps) {
        if (dep.depType !== "code") continue;
        const cell = await proveCell(client, dep.outPoint);
        if (isKernel(manifest, cell.cellOutput.type, "0x0201") && strip(cell.cellOutput.type.hash()) === accountId) {
          state = cell;
          break;
        }
      }
      if (!state) throw new ChainError("no state cell dependency for this account in the transaction");
      action.identity = await identityOf(state.cellOutput.type!);
      const bytes = strip(state.outputData);
      const parsed = await core.call<ParsedState>("stateParse", { bytes });
      action.root = (
        await core.call<{ root: string }>("authRoot", {
          network, identity: action.identity, state: bytes, operation: w.operation, ...view, group,
        })
      ).root;
      for (const p of w.auth) action.proofs.push(await check(core, "authorization", parsed.entries, p, action.root));
      for (const p of w.enroll) action.proofs.push(await check(core, "enrollment", parsed.entries, p, null));
    } catch (e) {
      action.problem = (e as Error).message;
    }
  }

  return {
    txHash: wanted,
    status: res.status,
    blockNumber: res.blockNumber,
    blockHash: res.blockHash,
    bytes: tx.toBytes().length,
    witnessBytes: tx.witnesses.map((w) => strip(w).length / 2),
    inputs: tx.inputs.length,
    outputs: tx.outputs.length,
    actions,
  };
}
