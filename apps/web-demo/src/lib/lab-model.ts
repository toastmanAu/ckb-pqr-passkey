/**
 * ABSTRACT model of signature-family failure. It is arithmetic over labels, not an
 * attack and not a measurement: "a policy that requires every listed family is forged
 * only if every one of them is broken". It assumes independent keys, correct
 * implementations and an intact shared hash, kernel and VM.
 */
export interface ModelPolicy {
  id: string;
  label: string;
  /** families that must ALL sign */
  families: number[];
  note: string;
}

export const MODEL_FAMILIES = [
  { id: 1, label: "Classical elliptic curve (P-256)", note: "broken by a large fault-tolerant quantum computer (Shor)" },
  { id: 2, label: "Lattice (ML-DSA)", note: "no known quantum break; younger assumption" },
  { id: 3, label: "Stateless hash (SLH-DSA)", note: "rests only on hash-function security" },
] as const;

export const MODEL_POLICIES: ModelPolicy[] = [
  { id: "F0", label: "F0: P-256 only", families: [1], note: "the quantum-vulnerable starting point of the migration lab" },
  { id: "F1", label: "F1: P-256 AND ML-DSA", families: [1, 2], note: "transitional hybrid" },
  { id: "F2", label: "F2: ML-DSA AND SLH-DSA", families: [2, 3], note: "this application's default account" },
  { id: "L", label: "ML-DSA only", families: [2], note: "single post-quantum family" },
];

export type Verdict = "holds" | "forgeable";

/** A policy requiring all of `families` is forgeable only when all of them are broken. */
export function verdict(policy: Pick<ModelPolicy, "families">, broken: ReadonlySet<number>): Verdict {
  return policy.families.every((f) => broken.has(f)) ? "forgeable" : "holds";
}

/** Distinct post-quantum families (labels 2..6) a policy requires. */
export const pqFamilies = (policy: Pick<ModelPolicy, "families">): number =>
  new Set(policy.families.filter((f) => f >= 2 && f <= 6)).size;
