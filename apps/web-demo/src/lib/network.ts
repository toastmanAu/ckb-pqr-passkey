/**
 * Deployment and RPC selection. Live features are enabled only after the manifest's
 * genesis hash and every code cell have been verified against the connected node
 * (`verifyManifest`). Anything else is "unavailable" or "failed", never simulated.
 */
import { ccc } from "@ckb-ccc/core";
import {
  parseManifest, verifyManifest,
  type Manifest, type ManifestEvidence, type ManifestJson,
} from "@ckb-quantum-account/sdk";
import { errorText } from "./format";
import { createStore } from "./store";

export interface Probe {
  url: string;
  ok: boolean;
  /** node-reported tip, when reachable */
  tip?: bigint;
  ms?: number;
  error?: string;
}

interface Common {
  manifestJson: ManifestJson | null;
  probes: Probe[];
}

export type Deployment =
  | { phase: "loading" }
  | ({ phase: "unavailable"; reason: string } & Common)
  | ({ phase: "connecting" } & Common)
  | ({ phase: "failed"; reason: string } & Common)
  | ({
      phase: "live";
      manifestJson: ManifestJson;
      manifest: Manifest;
      client: ccc.Client;
      rpcUrl: string;
      evidence: ManifestEvidence;
      /** true only in development / devnet-enabled builds on the local dev chain */
      devnet: boolean;
    } & Common);

export type Live = Extract<Deployment, { phase: "live" }>;

export const deployment = createStore<Deployment>({ phase: "loading" });
/** Node-reported tip block number while live. */
export const chainTip = createStore<bigint | null>(null);

const RPC_KEY = "qa.customRpc";
const TIMEOUT_MS = 12_000;

/** Set by the devnet module (development / devnet-enabled builds only). */
let clientScripts: ConstructorParameters<typeof ccc.ClientPublicTestnet>[0] extends infer C
  ? C extends { scripts?: infer S } ? S : never
  : never;

export function customRpc(): string {
  try {
    return localStorage.getItem(RPC_KEY) ?? "";
  } catch {
    return "";
  }
}

/** A custom RPC must be HTTPS (the local dev chain is the only exception, in dev builds). */
export function checkRpcUrl(text: string): string | null {
  let url: URL;
  try {
    url = new URL(text.trim());
  } catch {
    return "Enter a full URL, for example https://testnet.ckb.dev";
  }
  const local = __QA_DEVNET__ && url.protocol === "http:" && ["127.0.0.1", "localhost"].includes(url.hostname);
  if (url.protocol !== "https:" && !local) return "The RPC endpoint must use HTTPS";
  if (url.username || url.password) return "Credentials in the URL are not supported";
  return null;
}

export function setCustomRpc(text: string): void {
  const value = text.trim();
  try {
    if (value) localStorage.setItem(RPC_KEY, value);
    else localStorage.removeItem(RPC_KEY);
  } catch {
    /* storage unavailable: the setting lasts for this page only */
  }
}

function makeClient(url: string): ccc.Client {
  return new ccc.ClientPublicTestnet({ url, fallbacks: [], timeout: TIMEOUT_MS, ...(clientScripts ? { scripts: clientScripts } : {}) });
}

/**
 * A client for purely local work (deriving the fee wallet address) when nothing is
 * verified. It is never asked to make a request.
 */
export const offlineClient = (): ccc.Client => makeClient("https://testnet.ckb.dev");

async function probe(url: string): Promise<{ probe: Probe; client: ccc.Client }> {
  const client = makeClient(url);
  const t0 = performance.now();
  try {
    const tip = await client.getTip();
    return { probe: { url, ok: true, tip, ms: Math.round(performance.now() - t0) }, client };
  } catch (e) {
    return { probe: { url, ok: false, error: errorText(e) }, client };
  }
}

function candidates(manifestJson: ManifestJson | null): string[] {
  const custom = customRpc();
  const list = [...(custom && !checkRpcUrl(custom) ? [custom] : []), ...(manifestJson?.rpc_candidates ?? [])];
  return [...new Set(list)].filter((u) => !checkRpcUrl(u));
}

/** Health-check the RPC candidates without enabling anything (read-only mode). */
export async function probeCandidates(): Promise<void> {
  const d = deployment.get();
  if (d.phase === "loading" || d.phase === "live") return;
  const probes: Probe[] = [];
  for (const url of candidates(d.manifestJson)) probes.push((await probe(url)).probe);
  const now = deployment.get();
  if (now.phase !== "loading" && now.phase !== "live") deployment.set({ ...now, probes });
}

let tipTimer: number | undefined;

function watchTip(client: ccc.Client, everyMs: number): void {
  window.clearInterval(tipTimer);
  const tick = async () => {
    if (document.hidden) return;
    try {
      chainTip.set(await client.getTip());
    } catch {
      /* keep the last observed tip; the next tick retries */
    }
  };
  void tick();
  let n = 0;
  tipTimer = window.setInterval(() => {
    void tick();
    // Balances and states follow the chain at a slower pace than the tip display.
    if (++n % 4 === 0 && !document.hidden) bumpRefresh();
  }, everyMs);
}

let generation = 0;

/** (Re)load the manifest and connect. Safe to call again after changing the custom RPC. */
export async function connect(): Promise<void> {
  const mine = ++generation;
  const publish = (d: Deployment) => {
    if (mine === generation) deployment.set(d);
  };
  window.clearInterval(tipTimer);
  chainTip.set(null);
  publish({ phase: "loading" });

  let manifestJson: ManifestJson | null = __QA_MANIFEST__;
  let devnet = false;
  if (__QA_DEVNET__) {
    const dev = await import("./devnet");
    try {
      const loaded = await dev.loadDevnetManifest();
      if (loaded) {
        manifestJson = loaded.manifestJson;
        clientScripts = loaded.scripts;
        devnet = true;
      }
    } catch (e) {
      return publish({ phase: "failed", reason: `dev chain manifest: ${errorText(e)}`, manifestJson: null, probes: [] });
    }
  }

  if (!manifestJson || manifestJson.status !== "LIVE") {
    return publish({
      phase: "unavailable",
      reason: "The protocol has not been deployed to the CKB testnet yet (the deployment manifest is marked UNDEPLOYED).",
      manifestJson,
      probes: [],
    });
  }

  let manifest: Manifest;
  try {
    manifest = parseManifest(manifestJson);
    if (manifest.network !== "ckb-testnet" && !devnet) throw new Error(`network ${manifest.network} is not supported by this build`);
  } catch (e) {
    return publish({ phase: "failed", reason: `Deployment manifest rejected: ${errorText(e)}`, manifestJson, probes: [] });
  }

  publish({ phase: "connecting", manifestJson, probes: [] });
  const probes: Probe[] = [];
  const reasons: string[] = [];
  for (const url of candidates(manifestJson)) {
    const { probe: p, client } = await probe(url);
    probes.push(p);
    if (!p.ok) {
      reasons.push(`${url}: ${p.error}`);
      continue;
    }
    try {
      const evidence = await verifyManifest(client, manifest);
      if (mine !== generation) return;
      deployment.set({ phase: "live", manifestJson, manifest, client, rpcUrl: url, evidence, devnet, probes });
      chainTip.set(p.tip ?? null);
      watchTip(client, devnet ? 1500 : 8000);
      return;
    } catch (e) {
      // Reachable but not the chain or code the manifest commits to: never used.
      p.ok = false;
      p.error = `verification failed: ${errorText(e)}`;
      reasons.push(`${url}: ${p.error}`);
    }
  }
  publish({
    phase: "failed",
    reason: reasons.length
      ? `No RPC endpoint passed verification. ${reasons.join(" | ")}`
      : "The manifest lists no usable RPC endpoint.",
    manifestJson,
    probes,
  });
}

/** Wait until the node's indexer has processed `blockNumber` (cells then show up in searches). */
export async function waitIndexed(client: ccc.Client, blockNumber: bigint, timeoutMs = 60_000): Promise<boolean> {
  const requestor = (client as ccc.ClientJsonRpc).requestor;
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    try {
      const tip = (await requestor.request("get_indexer_tip", [])) as { block_number: string } | null;
      if (tip && BigInt(tip.block_number) >= blockNumber) return true;
    } catch {
      /* retry until the deadline */
    }
    await new Promise((r) => setTimeout(r, 400));
  }
  return false;
}

/** Bumped whenever chain-derived views should refetch (after a transaction, and periodically). */
export const refreshTick = createStore(0);
export const bumpRefresh = (): void => refreshTick.set((n) => n + 1);

/** Wait for a broadcast transaction to be committed and indexed. */
export async function waitCommitted(client: ccc.Client, txHash: string, timeoutMs = 120_000): Promise<bigint> {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const res = await client.getTransactionNoCache(txHash).catch(() => undefined);
    if (res?.status === "committed" && res.blockNumber !== undefined) {
      await waitIndexed(client, res.blockNumber);
      await client.cache.clear();
      return res.blockNumber;
    }
    if (res?.status === "rejected") throw new Error(`transaction rejected: ${res.reason ?? "no reason given"}`);
    await new Promise((r) => setTimeout(r, 800));
  }
  throw new Error("timed out waiting for the transaction to confirm");
}
