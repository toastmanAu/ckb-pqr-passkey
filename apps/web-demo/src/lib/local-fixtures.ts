/**
 * Locally generated states for the rule lab and the device benchmark. Real keys, real
 * state bytes, real core checks. Nothing here touches a chain, and the results are rule
 * decisions of the Rust core, not of a node or the on-chain VM.
 */
import { ccc } from "@ckb-ccc/core";
import {
  CAPS_NO_RECOVERY, MLDSA_SETS, OP, SLH_SETS, creationRoot, enrollmentDigest, generateKey, nextState, ruleOf,
  uniformPolicies,
  type AlgorithmInfo, type Core, type EntryJson, type IdentityJson, type KeyJson, type KeyPublic, type Manifest,
  type StateJson,
} from "@ckb-quantum-account/sdk";

const ZERO32 = "00".repeat(32);
const set = (name: string): AlgorithmInfo => [...MLDSA_SETS, ...SLH_SETS].find((s) => s.name === name)!;

/**
 * A state entry for a key. Verifier code hashes come from the manifest when one is
 * verified; otherwise they are a labelled placeholder (the rule checks below do not
 * depend on them).
 */
async function entry(core: Core, manifest: Manifest | null, slot: number, key: KeyJson): Promise<EntryJson> {
  const pub = await core.call<KeyPublic>("keyPublic", key);
  const suite = key.type === "slh" ? key.suite : undefined;
  const verifier = manifest?.verifiers.find((v) => v.algorithm === pub.algorithm && (suite === undefined || v.suite === suite));
  return {
    slot, weight: 1, capabilities: CAPS_NO_RECOVERY, algorithm: pub.algorithm, family: pub.family, profile: pub.profile,
    keyMode: pub.keyMode, keyMaterial: pub.keyMaterial, aux: pub.aux,
    codeDataHash: verifier?.dataHash ?? "ee".repeat(32),
    codeSha512: verifier?.sha512 ?? "ee".repeat(64),
  };
}

const BASE_OPS = [OP.SPEND, OP.ROTATE, OP.VERIFIER_UPGRADE, OP.POLICY_UPGRADE];

export interface RuleCase {
  id: string;
  title: string;
  /** what is attempted, in plain words */
  attempt: string;
  check: string;
  run: () => Promise<unknown>;
}

export interface RuleResult {
  refused: boolean;
  /** rule name and exit code when the core named one */
  rule: { name: string; code: number } | null;
  message: string;
}

/** Build the default dual-PQ state locally and the attempts against it. */
export async function ruleCases(core: Core, manifest: Manifest | null): Promise<RuleCase[]> {
  const k1 = generateKey(set("ML-DSA-65"));
  const k2 = generateKey(set("SLH-DSA-SHA2-192s"));
  const e1 = await entry(core, manifest, 1, k1);
  const e2 = await entry(core, manifest, 2, k2);
  const base: StateJson = {
    sequence: "0", recoveryDelay: null, floorMinPq: 2, entries: [e1, e2],
    policies: uniformPolicies(BASE_OPS, 2, [2, 3]), pendingCommitment: null,
  };
  const build = async (s: StateJson) => (await core.call<{ bytes: string }>("stateBuild", s)).bytes;
  const old = await build(base);
  return [
    {
      id: "floor",
      title: "Lower the security floor",
      attempt: "POLICY_UPGRADE from two required PQ families to one (ML-DSA only).",
      check: "checkTransition",
      run: async () => {
        const weaker: StateJson = { ...nextState(base), floorMinPq: 1, policies: uniformPolicies(BASE_OPS, 1, [2]) };
        return core.call("checkTransition", { operation: OP.POLICY_UPGRADE, old, new: await build(weaker) });
      },
    },
    {
      id: "one-family",
      title: "Spend with one family",
      attempt: "Authorize SPEND with only the ML-DSA key (slot 1).",
      check: "checkAuthorization",
      run: () => core.call("checkAuthorization", { state: old, operation: OP.SPEND, slots: [1] }),
    },
    {
      id: "rotate-algorithm",
      title: "Change algorithm through a rotation",
      attempt: "ROTATE slot 1 from ML-DSA-65 to ML-DSA-44 (a rotation may only change key material).",
      check: "checkTransition",
      run: async () => {
        const next = nextState(base);
        next.entries[0] = await entry(core, manifest, 1, generateKey(set("ML-DSA-44")));
        return core.call("checkTransition", { operation: OP.ROTATE, old, new: await build(next) });
      },
    },
    {
      id: "below-floor",
      title: "A policy weaker than the floor",
      attempt: "Build a state whose floor is 2 PQ families but whose SPEND policy asks for 1.",
      check: "stateBuild",
      run: () =>
        build({
          ...base,
          policies: base.policies.map((p) => (p.op === OP.SPEND ? { ...p, minDistinctPq: 1 } : p)),
        }),
    },
    {
      id: "duplicate-key",
      title: "The same key in two slots",
      attempt: "Build a state that enrolls one ML-DSA key in slots 1 and 3.",
      check: "stateBuild",
      run: () => build({ ...base, entries: [e1, e2, { ...e1, slot: 3 }] }),
    },
    {
      id: "skip-sequence",
      title: "Skip a sequence number",
      attempt: "ROTATE slot 1 but advance the sequence by 2.",
      check: "checkTransition",
      run: async () => {
        const next = nextState(base, 2n);
        next.entries[0] = await entry(core, manifest, 1, generateKey(set("ML-DSA-65")));
        return core.call("checkTransition", { operation: OP.ROTATE, old, new: await build(next) });
      },
    },
  ];
}

export async function runRuleCase(c: RuleCase): Promise<RuleResult> {
  try {
    await c.run();
    return { refused: false, rule: null, message: "accepted by the local check" };
  } catch (e) {
    return { refused: true, rule: ruleOf(e) ?? null, message: (e as Error).message };
  }
}

export interface DeviceTiming {
  name: string;
  keygenMs: number;
  signMs: number;
  verifyMs: number;
  /** did the freshly made proof verify locally? */
  verified: boolean;
  proofBytes: number;
}

/**
 * Time key generation, one signature and one verification for a parameter set on this
 * device, in the WASM core. The signature is a real enrollment proof over a locally
 * built single-key creation transcript; it is verified against a digest recomputed
 * independently in TypeScript.
 */
export async function timeSet(core: Core, info: AlgorithmInfo, now: () => number = () => performance.now()): Promise<DeviceTiming> {
  const key = generateKey(info);
  let t = now();
  const pub = await core.call<KeyPublic>("keyPublic", key);
  const keygenMs = now() - t;

  const e = await entry(core, null, 1, key);
  const state: StateJson = {
    sequence: "0", recoveryDelay: null, floorMinPq: 1, entries: [e],
    policies: uniformPolicies(BASE_OPS, 1, [pub.family]), pendingCommitment: null,
  };
  const { bytes } = await core.call<{ bytes: string }>("stateBuild", state);
  const identity = await core.call<IdentityJson>("identityDerive", { kernelHash: ZERO32, firstInput: "00".repeat(44), outputIndex: 0 });
  const rawTx = ccc.hexFrom(ccc.Transaction.from({}).rawToBytes()).slice(2);

  t = now();
  const { envelope } = await core.call<{ envelope: string }>("creationEnvelope", {
    network: ZERO32, identity, rawTx, state: bytes, outputIndex: 0, keys: [{ slot: 1, key }],
  });
  const signMs = now() - t;

  const parsed = await core.call<{ enroll: { slot: number; proof: string }[] }>("witnessParse", { bytes: envelope });
  const proof = parsed.enroll[0]!.proof;
  const root = await creationRoot({ network: ZERO32, identity, rawTx, stateOutputIndex: 0 });
  const digest = await enrollmentDigest({
    network: ZERO32, accountId: identity.accountId, root, successorSequence: 0n, successorState: bytes, slot: 1,
  });
  t = now();
  const { valid } = await core.call<{ valid: boolean }>("verifyProof", {
    algorithm: e.algorithm, keyMaterial: e.keyMaterial, aux: e.aux, digest, proof,
  });
  const verifyMs = now() - t;
  return { name: info.name, keygenMs, signMs, verifyMs, verified: valid, proofBytes: proof.length / 2 };
}
