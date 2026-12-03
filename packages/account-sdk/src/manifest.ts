import { ccc } from "@ckb-ccc/core";
import { prefix, strip } from "./core.js";

/**
 * Deployment manifest (deploy/*.json). Live mode must fail closed: nothing in the SDK
 * builds a transaction from a manifest that is not LIVE and verified against the chain.
 */
export interface CodeCellJson {
  name: string;
  out_point: { tx_hash: string; index: number };
  data_hash: string;
  sha512: string;
  size: number;
  /** verifiers only */
  algorithm?: number;
  /** SLH-DSA suite id, when the binary serves one suite */
  suite?: number | null;
  abi?: number;
  profile?: number;
}

export interface ManifestJson {
  schema_version: 1;
  network: "ckb-testnet" | "ckb-devnet";
  status: "LIVE" | "UNDEPLOYED_DO_NOT_USE";
  genesis_hash: string | null;
  kernel: CodeCellJson | null;
  verifiers: CodeCellJson[];
  rpc_candidates: string[];
  pages_url: string | null;
  source_commit: string | null;
  note?: string;
}

export interface CodeCell {
  name: string;
  outPoint: ccc.OutPoint;
  dataHash: string;
  sha512: string;
  size: number;
  algorithm?: number;
  suite?: number | null;
}

export interface Manifest {
  network: "ckb-testnet" | "ckb-devnet";
  genesisHash: string;
  kernel: CodeCell;
  verifiers: CodeCell[];
  sourceCommit: string | null;
}

export class ManifestError extends Error {}

const HEX32 = /^(0x)?[0-9a-f]{64}$/;
const HEX64 = /^(0x)?[0-9a-f]{128}$/;

function codeCell(j: CodeCellJson): CodeCell {
  if (!HEX32.test(j.data_hash) || !HEX64.test(j.sha512) || !HEX32.test(j.out_point?.tx_hash ?? "")) {
    throw new ManifestError(`manifest entry ${j.name}: malformed hash`);
  }
  if (!Number.isInteger(j.size) || j.size <= 0 || !Number.isInteger(j.out_point.index)) {
    throw new ManifestError(`manifest entry ${j.name}: malformed size or index`);
  }
  return {
    name: j.name,
    outPoint: ccc.OutPoint.from({ txHash: prefix(j.out_point.tx_hash), index: j.out_point.index }),
    dataHash: strip(j.data_hash),
    sha512: strip(j.sha512),
    size: j.size,
    algorithm: j.algorithm,
    suite: j.suite,
  };
}

/** Structural check only. `verifyManifest` must also pass before live use. */
export function parseManifest(j: ManifestJson): Manifest {
  if (j?.schema_version !== 1) throw new ManifestError("unknown manifest schema");
  if (j.network !== "ckb-testnet" && j.network !== "ckb-devnet") {
    // There is deliberately no mainnet value.
    throw new ManifestError(`unsupported network ${String(j.network)}`);
  }
  if (j.status !== "LIVE") throw new ManifestError("deployment is not live");
  if (!j.genesis_hash || !HEX32.test(j.genesis_hash)) throw new ManifestError("missing genesis hash");
  if (!j.kernel) throw new ManifestError("missing kernel");
  const verifiers = (j.verifiers ?? []).map(codeCell);
  if (new Set(verifiers.map((v) => v.dataHash)).size !== verifiers.length) {
    throw new ManifestError("duplicate verifier data hash");
  }
  return {
    network: j.network,
    genesisHash: strip(j.genesis_hash),
    kernel: codeCell(j.kernel),
    verifiers,
    sourceCommit: j.source_commit,
  };
}

async function sha512Hex(bytes: Uint8Array): Promise<string> {
  const d = await crypto.subtle.digest("SHA-512", bytes as unknown as ArrayBuffer);
  return strip(ccc.hexFrom(new Uint8Array(d)));
}

export interface ManifestEvidence {
  genesisHash: string;
  cells: { name: string; live: boolean; dataHash: string; sha512: string; size: number }[];
}

/**
 * Check the manifest against the chain the client is connected to: genesis hash, and
 * for every code cell that it is live and that its bytes hash to both committed values.
 * Throws on any mismatch. What this cannot show: that the RPC is honest about
 * liveness; the hashes of the returned bytes are checked locally.
 */
export async function verifyManifest(client: ccc.Client, manifest: Manifest): Promise<ManifestEvidence> {
  const genesis = await client.getHeaderByNumber(0);
  const genesisHash = strip(genesis?.hash ?? "");
  if (genesisHash !== manifest.genesisHash) {
    throw new ManifestError(`connected chain genesis ${genesisHash || "unknown"} is not the manifest's`);
  }
  const cells = [];
  for (const code of [manifest.kernel, ...manifest.verifiers]) {
    const cell = await client.getCellLive(code.outPoint, true);
    if (!cell) throw new ManifestError(`${code.name}: code cell is not live`);
    const data = ccc.bytesFrom(cell.outputData);
    const dataHash = strip(ccc.hashCkb(data));
    const sha512 = await sha512Hex(data);
    if (data.length !== code.size || dataHash !== code.dataHash || sha512 !== code.sha512) {
      throw new ManifestError(`${code.name}: on-chain bytes do not match the manifest`);
    }
    cells.push({ name: code.name, live: true, dataHash, sha512, size: data.length });
  }
  return { genesisHash, cells };
}

/** The deployed verifier whose code an entry commits to. */
export function verifierByHash(manifest: Manifest, dataHash: string, sha512: string): CodeCell {
  const v = manifest.verifiers.find((v) => v.dataHash === strip(dataHash));
  if (!v || v.sha512 !== strip(sha512)) {
    throw new ManifestError(`no deployed verifier with data hash ${dataHash}`);
  }
  return v;
}

/** The deployed verifier for an algorithm (and SLH-DSA suite). */
export function verifierFor(manifest: Manifest, algorithm: number, suite?: number): CodeCell {
  const v = manifest.verifiers.find(
    (v) => v.algorithm === algorithm && (suite === undefined || v.suite === suite),
  );
  if (!v) throw new ManifestError(`no deployed verifier for algorithm 0x${algorithm.toString(16)}`);
  return v;
}

export function codeDep(code: CodeCell): ccc.CellDepLike {
  return { outPoint: code.outPoint, depType: "code" };
}
