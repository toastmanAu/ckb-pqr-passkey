import type { ccc } from "@ckb-ccc/core";

/** Secret key material. Never serialize this anywhere but the encrypted vault. */
export type KeyJson =
  | { type: "mldsa"; algorithm: number; seed: string }
  | { type: "slh"; suite: number; skSeed: string; skPrf: string; pkSeed: string };

export interface SlotKey {
  slot: number;
  key: KeyJson;
}

export interface KeyPublic {
  algorithm: number;
  family: number;
  profile: number;
  keyMode: number;
  publicKey: string;
  keyMaterial: string;
  aux: string;
}

export interface EntryJson {
  slot: number;
  weight: number;
  capabilities: number;
  algorithm: number;
  family: number;
  profile: number;
  keyMode: number;
  keyMaterial: string;
  aux: string;
  codeDataHash: string;
  codeSha512: string;
}

export interface PolicyJson {
  op: number;
  minTotalWeight: number;
  minDistinctPq: number;
  /** [family, minimum weight], sorted by family */
  requirements: [number, number][];
}

export interface StateJson {
  /** decimal u64 */
  sequence: string;
  /** decimal u64 blocks, null = recovery disabled */
  recoveryDelay: string | null;
  floorMinPq: number;
  entries: EntryJson[];
  policies: PolicyJson[];
  pendingCommitment: string | null;
}

export interface ParsedState extends StateJson {
  status: number;
  enabledMask: number;
  genesisEnrollment: number[];
  allowedOperations: number[];
  pending?: { nonce: string; requiredSince: string; initiatingSequence: string };
}

export interface IdentityJson {
  /** packed state type Script, hex */
  typeScript: string;
  /** packed account lock Script, hex */
  lockScript: string;
  accountId: string;
}

/** A live state cell as read from chain. */
export interface StateCell {
  outPoint: ccc.OutPoint;
  capacity: bigint;
  /** exact cell data, hex without prefix */
  bytes: string;
  parsed: ParsedState;
}

export const OP = {
  SPEND: 1,
  ROTATE: 2,
  RECOVERY_INIT: 3,
  RECOVERY_CANCEL: 4,
  RECOVERY_FINALIZE: 5,
  VERIFIER_UPGRADE: 6,
  POLICY_UPGRADE: 7,
  CREATE: 8,
} as const;

export const ALG = { P256: 1, MLDSA44: 0x101, MLDSA65: 0x102, MLDSA87: 0x103, SLHDSA: 0x201 } as const;
export const FAMILY = { CLASSICAL: 1, LATTICE: 2, STATELESS_HASH: 3 } as const;

/** Relative-block `since` flag (high byte 0x80). */
export const SINCE_RELATIVE_BLOCKS = 0x8000_0000_0000_0000n;

/** Capability bits for the four always-enabled operations (1, 2, 6, 7). */
export const CAPS_NO_RECOVERY = 0x63;
/** Capability bit for RECOVERY_CANCEL (operation 4). Valid only once recovery is enabled. */
export const CAP_RECOVERY_CANCEL = 0x08;
