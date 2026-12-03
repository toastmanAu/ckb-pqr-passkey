/**
 * Read-only account discovery and state history, usable without any key or vault.
 *
 * What is proven locally: every cell is read from its source transaction, whose hash is
 * recomputed (`proveCell`); the account id is the hash of the state type script; state
 * bytes are parsed by the core. What is only observed: liveness, block numbers and the
 * indexer's answer to "which cell carries this lock" (it can omit cells, never forge one).
 */
import { ccc } from "@ckb-ccc/core";
import { prefix, strip, type Core } from "./core.js";
import { ChainError, proveCell, stateAt } from "./chain.js";
import type { Manifest } from "./manifest.js";
import type { IdentityJson, ParsedState, StateCell } from "./types.js";

const ACCOUNT_ID = /^(0x)?[0-9a-f]{64}$/;

/** The account lock for an id: kernel code, data2, args 0x01 || account id. */
export function accountLockScript(manifest: Manifest, accountId: string): ccc.Script {
  if (!ACCOUNT_ID.test(accountId)) throw new ChainError("account id must be 32 bytes of lowercase hex");
  return ccc.Script.from({
    codeHash: prefix(manifest.kernel.dataHash),
    hashType: "data2",
    args: `0x01${strip(accountId)}`,
  });
}

const packed = (script: ccc.Script): string => strip(ccc.hexFrom(script.toBytes()));

/** Is this a state type script of the manifest's kernel whose hash is `accountId`? */
function isStateTypeOf(manifest: Manifest, type: ccc.Script | undefined, accountId: string): type is ccc.Script {
  return (
    !!type &&
    strip(type.codeHash) === manifest.kernel.dataHash &&
    type.hashType === "data2" &&
    type.args.startsWith("0x0201") &&
    strip(type.hash()) === strip(accountId)
  );
}

export interface FoundAccount {
  identity: IdentityJson;
  state: StateCell;
}

/** Find an account's live state from its id alone (a public share link). */
export async function findAccount(
  core: Core,
  client: ccc.Client,
  manifest: Manifest,
  accountId: string,
): Promise<FoundAccount> {
  const lock = accountLockScript(manifest, accountId);
  const candidates: ccc.Cell[] = [];
  for await (const cell of client.findCells({
    script: lock,
    scriptType: "lock",
    scriptSearchMode: "exact",
    filter: { script: { codeHash: prefix(manifest.kernel.dataHash), hashType: "data2", args: "0x0201" } },
    withData: true,
  })) {
    if (isStateTypeOf(manifest, cell.cellOutput.type, accountId)) candidates.push(cell);
    if (candidates.length > 1) break;
  }
  if (candidates.length === 0) throw new ChainError("no live state cell found for this account id");
  if (candidates.length > 1) throw new ChainError("indexer reports more than one state cell");
  const type = candidates[0]!.cellOutput.type!;
  const identity = await core.call<IdentityJson>("identityFromType", {
    kernelHash: manifest.kernel.dataHash,
    typeScript: packed(type),
  });
  if (identity.accountId !== strip(accountId) || identity.lockScript !== packed(lock)) {
    throw new ChainError("derived identity does not match the requested account id");
  }
  return { identity, state: await stateAt(core, client, identity, candidates[0]!.outPoint) };
}

export interface HistoryRecord {
  outPoint: { txHash: string; index: number };
  /** operation that produced this state (8 = CREATE) */
  operation: number;
  parsed: ParsedState;
  capacity: bigint;
  /** node-reported; undefined while unconfirmed */
  blockNumber?: bigint;
  blockHash?: string;
  status: string;
}

export interface History {
  /** newest first */
  records: HistoryRecord[];
  /** true when the walk reached the creation transaction */
  complete: boolean;
}

/**
 * Walk the state chain backwards from `from` to creation. Each step re-hashes the
 * transaction it reads, so a record cannot be invented; a node can only withhold one
 * (then `complete` is false and the gap is visible).
 */
export async function stateHistory(
  core: Core,
  client: ccc.Client,
  identity: IdentityJson,
  from: ccc.OutPointLike,
  limit = 64,
): Promise<History> {
  const type = ccc.Script.fromBytes(prefix(identity.typeScript));
  const records: HistoryRecord[] = [];
  let at: ccc.OutPoint | undefined = ccc.OutPoint.from(from);
  while (at && records.length < limit) {
    const res = await client.getTransaction(at.txHash);
    if (!res || res.transaction.hash() !== at.txHash) return { records, complete: false };
    const tx = res.transaction;
    const index = Number(at.index);
    const out = tx.outputs[index];
    const data = tx.outputsData[index];
    if (!out?.type?.eq(type) || data === undefined) return { records, complete: false };
    const parsed = await core.call<ParsedState>("stateParse", { bytes: strip(data) });

    let previous: ccc.OutPoint | undefined;
    let operation = 8;
    for (let i = 0; i < tx.inputs.length && !previous; i++) {
      let cell: ccc.Cell;
      try {
        cell = await proveCell(client, tx.inputs[i]!.previousOutput);
      } catch {
        return { records, complete: false };
      }
      if (cell.cellOutput.type?.eq(type)) {
        previous = cell.outPoint;
        try {
          operation = (await core.call<{ operation: number }>("witnessParse", { bytes: strip(tx.witnesses[i] ?? "") }))
            .operation;
        } catch {
          operation = 0;
        }
      }
    }
    records.push({
      outPoint: { txHash: at.txHash, index },
      operation,
      parsed,
      capacity: out.capacity,
      blockNumber: res.blockNumber,
      blockHash: res.blockHash,
      status: res.status,
    });
    at = previous;
  }
  return { records, complete: at === undefined };
}
