/**
 * Verification-side transcripts in TypeScript, written from spec/WIRE-FORMATS.md
 * independently of the Rust core. Used ONLY to re-check proofs that already exist
 * (inspector, benchmarks). Signing never goes through this file: every signature is
 * made by the core over a root the core computed. A proof that verifies here therefore
 * also shows the two implementations agree on the transcript bytes.
 */
import { ccc } from "@ckb-ccc/core";
import { strip } from "./core.js";
import type { IdentityJson } from "./types.js";

const ascii = (s: string): Uint8Array => new TextEncoder().encode(s);
const hexBytes = (hex: string): Uint8Array => ccc.bytesFrom(`0x${strip(hex)}`);

function u64(n: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, true);
  return b;
}

function field(tag: number, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(10 + data.length);
  const view = new DataView(out.buffer);
  view.setUint16(0, tag, true);
  view.setBigUint64(2, BigInt(data.length), true);
  out.set(data, 10);
  return out;
}

async function sha512(parts: Uint8Array[]): Promise<string> {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const all = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    all.set(p, at);
    at += p.length;
  }
  return strip(ccc.hexFrom(new Uint8Array(await crypto.subtle.digest("SHA-512", all))));
}

/** Creation root (operation 8): tags 1..13, no witness content. */
export async function creationRoot(p: {
  network: string;
  identity: IdentityJson;
  rawTx: string;
  stateOutputIndex: number;
}): Promise<string> {
  const zeroCount = new Uint8Array(4);
  return sha512([
    field(1, ascii("CKB_ACCOUNT_CREATION_V2")),
    field(2, Uint8Array.of(2)),
    field(3, hexBytes(p.network)),
    field(4, hexBytes(p.identity.accountId)),
    field(5, hexBytes(p.identity.lockScript)),
    field(6, Uint8Array.of(8)),
    field(7, hexBytes(p.identity.typeScript)),
    field(8, u64(0n)),
    field(9, new Uint8Array(0)),
    field(10, hexBytes(p.rawTx)),
    field(11, zeroCount),
    field(12, zeroCount),
    field(13, u64(BigInt(p.stateOutputIndex))),
  ]);
}

/** Enrollment digest: what the key in `slot` of the successor state signs. */
export async function enrollmentDigest(p: {
  network: string;
  accountId: string;
  /** authorization or creation root, 64 bytes hex */
  root: string;
  successorSequence: bigint;
  successorState: string;
  slot: number;
}): Promise<string> {
  const slot = new Uint8Array(2);
  new DataView(slot.buffer).setUint16(0, p.slot, true);
  return sha512([
    field(1, ascii("CKB_ACCOUNT_ENROLLMENT_V2")),
    field(2, hexBytes(p.network)),
    field(3, hexBytes(p.accountId)),
    field(4, hexBytes(p.root)),
    field(5, u64(p.successorSequence)),
    field(6, hexBytes(p.successorState)),
    field(7, slot),
  ]);
}
