/**
 * LOCAL DEV CHAIN support. This module is imported only behind `__QA_DEVNET__`, which is
 * `false` in the default production build, so none of it ships there.
 */
import { ccc } from "@ckb-ccc/core";
import { cccA } from "@ckb-ccc/core/advanced";
import type { ManifestJson } from "@ckb-quantum-account/sdk";

type DevManifest = ManifestJson & { system?: { secp256k1_dep_group_tx?: string } };

const SECP_CODE_HASH = "0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8";

export async function loadDevnetManifest() {
  const url = import.meta.env.VITE_QA_DEVNET_MANIFEST_URL;
  if (!url) return null;
  const res = await fetch(url, { cache: "no-store" });
  if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
  const manifestJson = (await res.json()) as DevManifest;
  if (manifestJson.network !== "ckb-devnet") throw new Error("not a dev chain manifest");
  const depTx = manifestJson.system?.secp256k1_dep_group_tx;
  if (!depTx) throw new Error("dev chain manifest lacks system.secp256k1_dep_group_tx");
  const scripts = {
    ...cccA.TESTNET_SCRIPTS,
    [ccc.KnownScript.Secp256k1Blake160]: {
      codeHash: SECP_CODE_HASH,
      hashType: "type" as const,
      cellDeps: [{ cellDep: { outPoint: { txHash: depTx, index: 0 }, depType: "depGroup" as const } }],
    },
  };
  return { manifestJson: manifestJson as ManifestJson, scripts };
}

async function funderKey(): Promise<string> {
  const literal = import.meta.env.VITE_QA_DEVNET_FUNDER_KEY;
  if (literal) return literal.trim();
  const url = import.meta.env.VITE_QA_DEVNET_FUNDER_KEY_URL;
  if (!url) throw new Error("no dev chain funder key configured");
  const res = await fetch(url, { cache: "no-store" });
  if (!res.ok) throw new Error(`HTTP ${res.status} for the dev chain funder key`);
  return (await res.text()).trim();
}

export const devFaucetAvailable = (): boolean =>
  !!(import.meta.env.VITE_QA_DEVNET_FUNDER_KEY || import.meta.env.VITE_QA_DEVNET_FUNDER_KEY_URL);

let chain: Promise<unknown> = Promise.resolve();

/** Pay `shannons` from the throwaway dev-chain funder to `lock`. Returns the tx hash. */
export function devFaucet(client: ccc.Client, lock: ccc.ScriptLike, shannons: bigint): Promise<string> {
  // One at a time: concurrent requests would pick the same funder cells.
  const run = chain.then(async () => {
    const key = (await funderKey()).replace(/^0x/, "");
    const funder = new ccc.SignerCkbPrivateKey(client, `0x${key}`);
    const tx = ccc.Transaction.from({ outputs: [{ lock, capacity: shannons }] });
    await tx.completeInputsByCapacity(funder);
    await tx.completeFeeBy(funder, 1200n);
    return client.sendTransaction(await funder.signTransaction(tx), "passthrough");
  });
  chain = run.catch(() => undefined);
  return run;
}
