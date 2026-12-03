/**
 * From a built transaction to a confirmed one: describe, dry-run, broadcast, watch.
 * A transaction the node's dry run refuses is never broadcast.
 */
import { ccc } from "@ckb-ccc/core";
import { cccA } from "@ckb-ccc/core/advanced";
import { errorText } from "./format";
import { waitIndexed } from "./network";
import { createStore } from "./store";

export interface OutputRow {
  index: number;
  role: "state cell" | "recipient" | "change to fee wallet" | "back to the account" | "to the account" | "other";
  address: string;
  capacity: bigint;
}

export interface Confirmed {
  status: "confirmed";
  txHash: string;
  blockNumber: bigint;
  blockHash: string | null;
}
export type Outcome = Confirmed | { status: "cancelled" } | { status: "failed"; message: string; txHash?: string };

export interface Proposal {
  title: string;
  /** protocol operation, e.g. "CREATE (8)", or "plain transfer" */
  operation: string;
  explanation: string;
  tx: ccc.Transaction;
  /** inputs minus outputs, from locally proven input cells */
  fee: bigint;
  feePayer: "fee wallet" | "account";
  /** capacity locked in the state cell by this transaction, with the previous value */
  stateCapacity?: { after: bigint; before: bigint | null };
  accountLock?: ccc.Script;
  feeLock?: ccc.Script;
  /** persist whatever must survive a crash; runs after the dry run and before the send */
  beforeBroadcast?: (txHash: string) => Promise<void>;
  afterConfirmed?: (result: Confirmed) => Promise<void>;
  afterFailed?: () => Promise<void>;
}

export function describeOutputs(p: Proposal): OutputRow[] {
  const spend = p.feePayer === "account";
  return p.tx.outputs.map((out, index) => {
    const address = ccc.Address.from({ prefix: "ckt", script: out.lock }).toString();
    let role: OutputRow["role"] = "recipient";
    if (out.type && p.accountLock?.eq(out.lock)) role = "state cell";
    else if (p.accountLock?.eq(out.lock)) role = spend ? "back to the account" : "to the account";
    else if (p.feeLock?.eq(out.lock) && !spend && index === p.tx.outputs.length - 1) role = "change to fee wallet";
    else if (out.type) role = "other";
    return { index, role, address, capacity: out.capacity };
  });
}

export const rawTransactionJson = (tx: ccc.Transaction): string =>
  JSON.stringify(cccA.JsonRpcTransformers.transactionFrom(tx), null, 2);

/** Everything a screenshot needs to diagnose a failure. Public data only. */
export function debugContext(p: Proposal): string {
  const witnesses = p.tx.witnesses.map((w) => (w.length - 2) / 2).join("/");
  return `tx ${p.tx.toBytes().length} B, fee ${p.fee} shannons, inputs ${p.tx.inputs.length}, outputs ${p.tx.outputs.length}, witness bytes ${witnesses}, fee payer ${p.feePayer}, build ${__BUILD_ID__}`;
}

/** A node error with its detail string (CCC keeps the node's text in `data`). */
export function nodeErrorText(e: unknown): string {
  const base = errorText(e);
  const data = (e as { data?: unknown })?.data;
  return typeof data === "string" && data && !base.includes(data) ? `${base} — ${data}` : base;
}

export type FlowState =
  | { step: "checking" }
  | { step: "refused"; message: string }
  | { step: "ready"; cycles: bigint }
  | { step: "sending"; cycles: bigint }
  | { step: "pending"; txHash: string; status: string; since: number }
  | { step: "confirmed"; result: Confirmed }
  | { step: "failed"; message: string; txHash?: string };

export interface ActiveApproval {
  proposal: Proposal;
  client: ccc.Client;
  flow: FlowState;
  resolve: (outcome: Outcome) => void;
}

export const approval = createStore<ActiveApproval | null>(null);

const setFlow = (flow: FlowState) => approval.set((a) => (a ? { ...a, flow } : a));

/** Show the approval screen for a built transaction. Resolves when the flow ends. */
export function requestApproval(client: ccc.Client, proposal: Proposal): Promise<Outcome> {
  if (approval.get()) return Promise.resolve({ status: "failed", message: "another transaction is awaiting approval" });
  return new Promise<Outcome>((resolve) => {
    approval.set({ proposal, client, flow: { step: "checking" }, resolve });
    void dryRun();
  });
}

/** `test_tx_pool_accept`: the node runs every script and its pool rules, without broadcasting. */
async function dryRun(): Promise<void> {
  const a = approval.get();
  if (!a) return;
  try {
    const cycles = await a.client.sendTransactionDry(a.proposal.tx, "passthrough");
    setFlow({ step: "ready", cycles });
  } catch (e) {
    setFlow({ step: "refused", message: nodeErrorText(e) });
  }
}

export function dismiss(): void {
  const a = approval.get();
  if (!a) return;
  const f = a.flow;
  if (f.step === "sending" || f.step === "pending") return;
  approval.set(null);
  if (f.step === "confirmed") a.resolve(f.result);
  else if (f.step === "failed") a.resolve({ status: "failed", message: f.message, txHash: f.txHash });
  else a.resolve({ status: "cancelled" });
}

const POLL_MS = 1500;
const GIVE_UP_MS = 10 * 60 * 1000;

export async function approveAndBroadcast(): Promise<void> {
  const a = approval.get();
  if (!a || a.flow.step !== "ready") return;
  const { proposal, client } = a;
  const cycles = a.flow.cycles;
  setFlow({ step: "sending", cycles });
  const txHash = proposal.tx.hash();
  let sent = false;
  try {
    await proposal.beforeBroadcast?.(txHash);
    await client.sendTransaction(proposal.tx, "passthrough");
    sent = true;
    const since = Date.now();
    setFlow({ step: "pending", txHash, status: "sent", since });
    for (;;) {
      await new Promise((r) => setTimeout(r, POLL_MS));
      const res = await client.getTransactionNoCache(txHash).catch(() => undefined);
      const status = res?.status ?? "unknown";
      if (res && status === "committed" && res.blockNumber !== undefined) {
        await waitIndexed(client, res.blockNumber);
        await client.cache.clear();
        const result: Confirmed = { status: "confirmed", txHash, blockNumber: res.blockNumber, blockHash: res.blockHash ?? null };
        await proposal.afterConfirmed?.(result);
        return setFlow({ step: "confirmed", result });
      }
      if (status === "rejected") throw new Error(`the node rejected the transaction after accepting it: ${res?.reason ?? "no reason given"}`);
      if (Date.now() - since > GIVE_UP_MS) {
        throw new Error("no confirmation after 10 minutes; the transaction may still confirm. Check its status in the inspector.");
      }
      setFlow({ step: "pending", txHash, status, since });
    }
  } catch (e) {
    if (!sent) await proposal.afterFailed?.().catch(() => undefined);
    setFlow({ step: "failed", message: `${nodeErrorText(e)} [${debugContext(proposal)}]`, txHash: sent ? txHash : undefined });
  }
}
