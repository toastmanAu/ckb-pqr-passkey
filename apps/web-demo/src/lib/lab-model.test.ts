import { describe, expect, it } from "vitest";
import { MODEL_POLICIES, pqFamilies, verdict } from "./lab-model";

const policy = (id: string) => MODEL_POLICIES.find((p) => p.id === id)!;

describe("abstract family-failure model", () => {
  it("a single-family policy falls with its family", () => {
    expect(verdict(policy("F0"), new Set([1]))).toBe("forgeable");
    expect(verdict(policy("F0"), new Set([2, 3]))).toBe("holds");
    expect(verdict(policy("L"), new Set([2]))).toBe("forgeable");
  });

  it("a two-family policy survives the failure of either one", () => {
    expect(verdict(policy("F2"), new Set([2]))).toBe("holds");
    expect(verdict(policy("F2"), new Set([3]))).toBe("holds");
    expect(verdict(policy("F2"), new Set([1]))).toBe("holds");
    expect(verdict(policy("F2"), new Set([2, 3]))).toBe("forgeable");
    expect(verdict(policy("F1"), new Set([1]))).toBe("holds");
    expect(verdict(policy("F1"), new Set([1, 2]))).toBe("forgeable");
  });

  it("nothing is forgeable when nothing is broken", () => {
    for (const p of MODEL_POLICIES) expect(verdict(p, new Set())).toBe("holds");
  });

  it("counts post-quantum families the way the floor does", () => {
    expect(MODEL_POLICIES.map(pqFamilies)).toEqual([0, 1, 2, 1]);
  });
});
