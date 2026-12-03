import { describe, expect, it } from "vitest";
import { formatBytes, formatCkb, formatCycles, parseCkb, shortHex } from "./format";

describe("amounts", () => {
  it("formats shannons for display", () => {
    expect(formatCkb(69_500_000_000n)).toBe("695");
    expect(formatCkb(123_456_789_012_345n)).toBe("1,234,567.89012345");
    expect(formatCkb(1n)).toBe("0.00000001");
    expect(formatCkb(-150_000_000n)).toBe("-1.5");
    expect(formatCkb(0n)).toBe("0");
  });

  it("parses typed amounts exactly or not at all", () => {
    expect(parseCkb("695")).toBe(69_500_000_000n);
    expect(parseCkb(" 0.00000001 ")).toBe(1n);
    expect(parseCkb("61.5")).toBe(6_150_000_000n);
    for (const bad of ["", "1,000", "1e3", "-5", "1.", ".5", "0.000000001", "abc", "1 000"]) {
      expect(parseCkb(bad)).toBeNull();
    }
  });

  it("the display form is not accepted as input (they are different roles)", () => {
    expect(parseCkb(formatCkb(100_000_000_000n))).toBeNull(); // "1,000"
    expect(parseCkb("1000")).toBe(100_000_000_000n);
  });

  it("formats sizes, cycles and hashes", () => {
    expect(formatBytes(554)).toBe("554 B");
    expect(formatBytes(22_800)).toBe("22.3 KB");
    expect(formatCycles(30_000_000n)).toBe("30.0M");
    expect(shortHex(`0x${"ab".repeat(32)}`)).toBe("0xabababab…ababab");
    expect(shortHex("0x1234")).toBe("0x1234");
  });
});
