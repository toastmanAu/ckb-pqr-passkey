/**
 * Human-readable names and standardized sizes for the algorithms, families and
 * operations of the protocol. Display only: nothing here decides validity.
 */
import { ALG, FAMILY, type EntryJson, type KeyJson } from "./types.js";

export interface AlgorithmInfo {
  name: string;
  standard: "FIPS 204" | "FIPS 205";
  /** `mldsa` algorithm id or SLH-DSA suite id */
  algorithm: number;
  suite?: number;
  family: number;
  publicKeyBytes: number;
  signatureBytes: number;
  /** NIST security category claimed by the standard for the parameter set alone. */
  category: 1 | 2 | 3 | 5;
}

export const MLDSA_SETS: AlgorithmInfo[] = [
  { name: "ML-DSA-44", standard: "FIPS 204", algorithm: ALG.MLDSA44, family: FAMILY.LATTICE, publicKeyBytes: 1312, signatureBytes: 2420, category: 2 },
  { name: "ML-DSA-65", standard: "FIPS 204", algorithm: ALG.MLDSA65, family: FAMILY.LATTICE, publicKeyBytes: 1952, signatureBytes: 3309, category: 3 },
  { name: "ML-DSA-87", standard: "FIPS 204", algorithm: ALG.MLDSA87, family: FAMILY.LATTICE, publicKeyBytes: 2592, signatureBytes: 4627, category: 5 },
];

const slh = (suite: number, name: string, pk: number, sig: number, category: 1 | 3 | 5): AlgorithmInfo => ({
  name: `SLH-DSA-${name}`, standard: "FIPS 205", algorithm: ALG.SLHDSA, suite, family: FAMILY.STATELESS_HASH,
  publicKeyBytes: pk, signatureBytes: sig, category,
});

/** Suite ids are local to this protocol (spec/WIRE-FORMATS.md). */
export const SLH_SETS: AlgorithmInfo[] = [
  slh(0x01, "SHA2-128s", 32, 7856, 1), slh(0x02, "SHA2-128f", 32, 17088, 1),
  slh(0x03, "SHA2-192s", 48, 16224, 3), slh(0x04, "SHA2-192f", 48, 35664, 3),
  slh(0x05, "SHA2-256s", 64, 29792, 5), slh(0x06, "SHA2-256f", 64, 49856, 5),
  slh(0x11, "SHAKE-128s", 32, 7856, 1), slh(0x12, "SHAKE-128f", 32, 17088, 1),
  slh(0x13, "SHAKE-192s", 48, 16224, 3), slh(0x14, "SHAKE-192f", 48, 35664, 3),
  slh(0x15, "SHAKE-256s", 64, 29792, 5), slh(0x16, "SHAKE-256f", 64, 49856, 5),
];

export const ALGORITHM_SETS: AlgorithmInfo[] = [...MLDSA_SETS, ...SLH_SETS];

/** SLH-DSA suite id of an entry (first aux byte), undefined for other algorithms. */
export function suiteOf(entry: Pick<EntryJson, "algorithm" | "aux">): number | undefined {
  return entry.algorithm === ALG.SLHDSA && entry.aux.length >= 2 ? parseInt(entry.aux.slice(0, 2), 16) : undefined;
}

export function algorithmInfo(algorithm: number, suite?: number): AlgorithmInfo | undefined {
  return ALGORITHM_SETS.find((a) => a.algorithm === algorithm && (a.suite === undefined || a.suite === suite));
}

export function entryAlgorithm(entry: Pick<EntryJson, "algorithm" | "aux">): AlgorithmInfo | undefined {
  return algorithmInfo(entry.algorithm, suiteOf(entry));
}

export function algorithmName(algorithm: number, suite?: number | null): string {
  if (algorithm === ALG.P256) return "P-256 (WebAuthn)";
  return algorithmInfo(algorithm, suite ?? undefined)?.name ?? `unknown algorithm 0x${algorithm.toString(16)}`;
}

const FAMILY_NAMES: Record<number, string> = {
  1: "classical (elliptic curve)", 2: "lattice", 3: "stateless hash", 4: "stateful hash", 5: "code-based", 6: "multivariate",
};
export const familyName = (family: number): string => FAMILY_NAMES[family] ?? `custom family 0x${family.toString(16)} (unreviewed)`;
/** Families 2..6 count as post-quantum labels; a label is an assertion, not a proof of independence. */
export const familyIsPq = (family: number): boolean => family >= 2 && family <= 6;

const OP_NAMES: Record<number, string> = {
  1: "SPEND", 2: "ROTATE", 3: "RECOVERY_INIT", 4: "RECOVERY_CANCEL", 5: "RECOVERY_FINALIZE",
  6: "VERIFIER_UPGRADE", 7: "POLICY_UPGRADE", 8: "CREATE",
};
export const operationName = (op: number): string => OP_NAMES[op] ?? `unknown operation ${op}`;
export const capabilityOps = (capabilities: number): number[] =>
  [1, 2, 3, 4, 5, 6, 7].filter((op) => (capabilities >> (op - 1)) & 1);

const randomHex = (n: number): string =>
  Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => b.toString(16).padStart(2, "0")).join("");

/**
 * A new secret key from the platform CSPRNG. Every call draws fresh, independent
 * randomness; no key is ever derived from another.
 */
export function generateKey(info: Pick<AlgorithmInfo, "algorithm" | "suite" | "publicKeyBytes">): KeyJson {
  if (info.algorithm === ALG.SLHDSA) {
    if (info.suite === undefined) throw new Error("SLH-DSA needs a suite");
    const n = info.publicKeyBytes / 2;
    return { type: "slh", suite: info.suite, skSeed: randomHex(n), skPrf: randomHex(n), pkSeed: randomHex(n) };
  }
  return { type: "mldsa", algorithm: info.algorithm, seed: randomHex(32) };
}
