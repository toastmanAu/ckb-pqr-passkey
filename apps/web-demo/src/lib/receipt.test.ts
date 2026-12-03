import { describe, expect, it } from "vitest";
import { RECEIPT_SCHEMA, buildMigrationReceipt, confirmations } from "@ckb-quantum-account/sdk";

const h = (c: string) => `0x${c.repeat(64)}`;
const base = {
  network: "ckb-testnet",
  genesisHash: h("1"),
  accountId: h("2"),
  lockScript: "aa",
  typeScript: "bb",
  asset: { originalOutPoint: { txHash: h("3"), index: 0 }, capacityShannons: "20000000000", lockScript: "aa", fundingBlockNumber: "10" },
  steps: [
    { label: "create", operation: 8, txHash: h("4"), stateOutPoint: { txHash: h("4"), index: 0 }, sequence: "0", blockNumber: "9", blockHash: h("5") },
    { label: "upgrade", operation: 7, txHash: h("6"), stateOutPoint: { txHash: h("6"), index: 0 }, sequence: "1", blockNumber: "12", blockHash: h("7") },
  ],
  finalSpend: null,
  tipAtExport: "20",
  notes: [],
};
const spend = { txHash: h("8"), blockNumber: "15", blockHash: h("9"), spentOutPoint: { txHash: h("3"), index: 0 } };

describe("migration receipt", () => {
  it("is incomplete until the original cell is spent", () => {
    const r = buildMigrationReceipt({ ...base, now: new Date(0) });
    expect(r.schema).toBe(RECEIPT_SCHEMA);
    expect(r.complete).toBe(false);
    expect(r.exportedAt).toBe("1970-01-01T00:00:00.000Z");
    expect(buildMigrationReceipt({ ...base, finalSpend: spend }).complete).toBe(true);
  });
  it("is not complete while a step or the spend is unconfirmed", () => {
    expect(buildMigrationReceipt({ ...base, finalSpend: { ...spend, blockNumber: null } }).complete).toBe(false);
    const steps = [base.steps[0]!, { ...base.steps[1]!, blockNumber: null }];
    expect(buildMigrationReceipt({ ...base, steps, finalSpend: spend }).complete).toBe(false);
  });
  it("refuses a final spend of a different out point", () => {
    expect(() => buildMigrationReceipt({ ...base, finalSpend: { ...spend, spentOutPoint: { txHash: h("3"), index: 1 } } })).toThrow(/original out point/);
  });
  it("refuses an asset under a different lock", () => {
    expect(() => buildMigrationReceipt({ ...base, asset: { ...base.asset, lockScript: "ab" } })).toThrow(/byte for byte/);
  });
  it("refuses malformed hashes and anything that looks like key material", () => {
    expect(() => buildMigrationReceipt({ ...base, steps: [{ ...base.steps[0]!, txHash: "0x12" }] })).toThrow(/32-byte hex/);
    const leaky = { ...base, steps: [{ ...base.steps[0]!, seed: "00" }] };
    expect(() => buildMigrationReceipt(leaky)).toThrow(/key material/);
  });
  it("round-trips through JSON unchanged", () => {
    const r = buildMigrationReceipt({ ...base, finalSpend: spend });
    expect(JSON.parse(JSON.stringify(r))).toEqual(r);
  });
});

describe("confirmations", () => {
  it("counts the including block as one and never invents a value", () => {
    expect(confirmations(10n, 10n)).toBe(1);
    expect(confirmations("10", 14n)).toBe(5);
    expect(confirmations(null, 14n)).toBeNull();
    expect(confirmations(10n, null)).toBeNull();
    expect(confirmations(15n, 14n)).toBeNull();
  });
});
