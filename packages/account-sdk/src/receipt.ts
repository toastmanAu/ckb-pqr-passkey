/**
 * Portable migration receipt: public evidence that one funded cell kept its out point
 * and full lock across a sequence of state transitions. Contains no key material; the
 * builder refuses objects that carry secret-looking fields.
 */
export const RECEIPT_SCHEMA = "ckb-quantum-account/migration-receipt/v1";

export interface ReceiptStep {
  label: string;
  /** protocol operation id (8 CREATE, 7 POLICY_UPGRADE, ...) */
  operation: number;
  txHash: string;
  /** state cell produced by this step */
  stateOutPoint: { txHash: string; index: number };
  sequence: string;
  /** node-reported commit evidence, null while unconfirmed */
  blockNumber: string | null;
  blockHash: string | null;
}

export interface MigrationReceipt {
  schema: typeof RECEIPT_SCHEMA;
  network: string;
  genesisHash: string;
  accountId: string;
  /** exact packed account lock Script, hex */
  lockScript: string;
  /** exact packed state type Script, hex */
  typeScript: string;
  asset: {
    originalOutPoint: { txHash: string; index: number };
    capacityShannons: string;
    /** exact packed lock Script of the funded cell, hex (equals `lockScript`) */
    lockScript: string;
    fundingBlockNumber: string | null;
  } | null;
  steps: ReceiptStep[];
  finalSpend: { txHash: string; blockNumber: string | null; blockHash: string | null; spentOutPoint: { txHash: string; index: number } } | null;
  /** chain tip when exported, for confirmation counts */
  tipAtExport: string | null;
  complete: boolean;
  exportedAt: string;
  notes: string[];
}

const SECRET_KEYS = /seed|skprf|secret|private|password|feekey|mnemonic/i;

function assertNoSecrets(value: unknown, path = "receipt"): void {
  if (Array.isArray(value)) return value.forEach((v, i) => assertNoSecrets(v, `${path}[${i}]`));
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      if (SECRET_KEYS.test(k)) throw new Error(`${path}.${k}: receipts must not carry key material`);
      assertNoSecrets(v, `${path}.${k}`);
    }
  }
}

const HASH = /^0x[0-9a-f]{64}$/;

export function buildMigrationReceipt(
  input: Omit<MigrationReceipt, "schema" | "complete" | "exportedAt"> & { now?: Date },
): MigrationReceipt {
  const { now, ...rest } = input;
  assertNoSecrets(rest);
  for (const step of rest.steps) {
    if (!HASH.test(step.txHash) || !HASH.test(step.stateOutPoint.txHash)) {
      throw new Error(`step "${step.label}": transaction hashes must be 0x-prefixed 32-byte hex`);
    }
  }
  if (rest.asset && rest.asset.lockScript !== rest.lockScript) {
    throw new Error("the funded cell's lock must be the account lock, byte for byte");
  }
  if (rest.finalSpend && rest.asset) {
    const a = rest.asset.originalOutPoint;
    const s = rest.finalSpend.spentOutPoint;
    if (a.txHash !== s.txHash || a.index !== s.index) {
      throw new Error("the final spend must consume the original out point");
    }
  }
  const complete =
    !!rest.asset && !!rest.finalSpend && rest.finalSpend.blockNumber !== null &&
    rest.steps.length > 0 && rest.steps.every((s) => s.blockNumber !== null);
  return { schema: RECEIPT_SCHEMA, ...rest, complete, exportedAt: (now ?? new Date()).toISOString() };
}

/**
 * Confirmations of a block at a given tip (inclusive of the block itself). `null` when
 * either is unknown or the tip is older than the block (a stale tip is not "0").
 */
export function confirmations(blockNumber: string | bigint | null | undefined, tip: string | bigint | null | undefined): number | null {
  if (blockNumber == null || tip == null) return null;
  const n = BigInt(tip) - BigInt(blockNumber) + 1n;
  return n < 1n ? null : Number(n);
}
