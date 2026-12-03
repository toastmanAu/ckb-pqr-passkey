import { describe, expect, it } from "vitest";
import { MLDSA_SETS, SLH_SETS } from "@ckb-quantum-account/sdk";
import { loadCoreNode } from "../../../../packages/account-sdk/src/node.js";
import { ruleCases, runRuleCase, timeSet } from "./local-fixtures";

describe("local rule lab (real core, no chain)", () => {
  it("every attempt is refused by the rule it is meant to show", async () => {
    const core = await loadCoreNode();
    const cases = await ruleCases(core, null);
    const results: Record<string, string> = {};
    for (const c of cases) {
      const r = await runRuleCase(c);
      expect(r.refused, c.id).toBe(true);
      expect(r.rule, `${c.id}: ${r.message}`).not.toBeNull();
      results[c.id] = `${r.rule!.name} (${r.rule!.code})`;
    }
    expect(results).toEqual({
      floor: "FloorDecreased (69)",
      "one-family": "PolicyNotMet (64)",
      "rotate-algorithm": "TransitionMutation (68)",
      "below-floor": "PolicyBelowFloor (43)",
      "duplicate-key": "EntryDuplicateKey (39)",
      "skip-sequence": "TransitionSequence (66)",
    });
  });
});

describe("device benchmark", () => {
  it("signs and verifies a real proof for the default profile", async () => {
    const core = await loadCoreNode();
    for (const name of ["ML-DSA-65", "SLH-DSA-SHA2-192s"]) {
      const info = [...MLDSA_SETS, ...SLH_SETS].find((s) => s.name === name)!;
      const t = await timeSet(core, info);
      expect(t.verified, name).toBe(true);
      // proof framing: ML-DSA 1 + 2 + 2 + pk + sig; SLH-DSA 1 + 2 + sig
      const framing = info.standard === "FIPS 204" ? 5 + info.publicKeyBytes : 3;
      expect(t.proofBytes).toBe(framing + info.signatureBytes);
      expect(t.signMs).toBeGreaterThan(0);
    }
  });
});
