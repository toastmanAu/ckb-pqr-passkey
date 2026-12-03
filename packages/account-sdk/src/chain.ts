import { ccc } from "@ckb-ccc/core";
import { prefix, strip, type Core } from "./core.js";
import type { IdentityJson, ParsedState, StateCell } from "./types.js";

export class ChainError extends Error {}

export const scriptFromPacked = (packedHex: string): ccc.Script => ccc.Script.fromBytes(prefix(packedHex));

/**
 * Read a cell from the transaction that created it and check that transaction's hash
 * locally. An indexer or node can misreport a cell's capacity or data; it cannot make
 * a different transaction hash to the requested value. (Liveness still comes from the
 * node: a spent cell proven this way is simply refused at broadcast.)
 */
export async function proveCell(client: ccc.Client, outPoint: ccc.OutPointLike): Promise<ccc.Cell> {
  const op = ccc.OutPoint.from(outPoint);
  const res = await client.getTransaction(op.txHash);
  if (!res) throw new ChainError(`source transaction ${op.txHash} not found`);
  const tx = res.transaction;
  if (tx.hash() !== op.txHash) throw new ChainError(`node returned a different transaction for ${op.txHash}`);
  const index = Number(op.index);
  const cellOutput = tx.outputs[index];
  const outputData = tx.outputsData[index];
  if (!cellOutput || outputData === undefined) throw new ChainError(`output ${index} missing in ${op.txHash}`);
  return ccc.Cell.from({ outPoint: op, cellOutput, outputData });
}

/** Sum of proven input capacities minus outputs: the fee this transaction really pays. */
export async function provenFee(client: ccc.Client, tx: ccc.Transaction): Promise<bigint> {
  let inputs = 0n;
  for (const input of tx.inputs) {
    inputs += (await proveCell(client, input.previousOutput)).cellOutput.capacity;
  }
  return inputs - tx.getOutputsCapacity();
}

/**
 * The account's single live state cell, proven from its source transaction and fully
 * parsed by the core. Throws if the indexer shows none or more than one.
 */
export async function findState(core: Core, client: ccc.Client, identity: IdentityJson): Promise<StateCell> {
  const type = scriptFromPacked(identity.typeScript);
  const found: ccc.Cell[] = [];
  for await (const cell of client.findCells(
    { script: type, scriptType: "type", scriptSearchMode: "exact", withData: true },
    "asc",
    3,
  )) {
    found.push(cell);
    if (found.length > 1) break;
  }
  if (found.length === 0) throw new ChainError("no live state cell found for this account");
  if (found.length > 1) throw new ChainError("indexer reports more than one state cell");
  return stateAt(core, client, identity, found[0]!.outPoint);
}

/** The state cell at a known out point, proven and parsed. */
export async function stateAt(
  core: Core,
  client: ccc.Client,
  identity: IdentityJson,
  outPoint: ccc.OutPointLike,
): Promise<StateCell> {
  const cell = await proveCell(client, outPoint);
  const lock = scriptFromPacked(identity.lockScript);
  const type = scriptFromPacked(identity.typeScript);
  if (!cell.cellOutput.lock.eq(lock) || !cell.cellOutput.type?.eq(type)) {
    throw new ChainError("cell is not this account's state");
  }
  const bytes = strip(cell.outputData);
  const parsed = await core.call<ParsedState>("stateParse", { bytes });
  return { outPoint: cell.outPoint, capacity: cell.cellOutput.capacity, bytes, parsed };
}

/** Plain asset cells of the account: account lock, no type script, no data. */
export async function listAssets(client: ccc.Client, identity: IdentityJson, limit = 200): Promise<ccc.Cell[]> {
  const lock = scriptFromPacked(identity.lockScript);
  const cells: ccc.Cell[] = [];
  for await (const cell of client.findCells({
    script: lock,
    scriptType: "lock",
    scriptSearchMode: "exact",
    filter: { scriptLenRange: [0, 1], outputDataLenRange: [0, 1] },
    withData: true,
  })) {
    if (cell.cellOutput.type || cell.outputData !== "0x") continue;
    cells.push(cell);
    if (cells.length >= limit) break;
  }
  return cells;
}

export function testnetAddress(packedLockHex: string, prefixHrp: "ckt" = "ckt"): string {
  return ccc.Address.from({ prefix: prefixHrp, script: scriptFromPacked(packedLockHex) }).toString();
}
