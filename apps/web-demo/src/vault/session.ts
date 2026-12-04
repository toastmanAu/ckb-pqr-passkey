/**
 * The unlocked vault for this page: decrypted data in memory, re-encrypted with a fresh
 * nonce on every change. Locks on request and after inactivity. Secrets never leave
 * this module except to the signing worker and the encrypted blob.
 */
import type { IdentityJson, KeyJson, ReceiptStep, StateJson } from "@ckb-quantum-account/sdk";
import { createStore } from "../lib/store";
import {
  calibrateKdf, createKey, keyFromPrf, open, openWithKey, seal, unlockMethod, type VaultBlob, type VaultKey,
} from "./crypto";
import { deleteBlob, loadBlob, saveBlob } from "./idb";
import { createPasskey, passkeySecret } from "./passkey";

export type UnlockMethod = "password" | "passkey";

export interface StoredKey {
  slot: number;
  key: KeyJson;
  /** public: the key material committed on chain for this key */
  material: string;
  algorithm: number;
  suite?: number;
  role: "everyday" | "recovery";
  createdAt: string;
}

export interface TxNote {
  operation: number;
  label: string;
  hash: string;
  at: string;
}

export type Staged =
  | { kind: "rotate"; slot: number; materials: string[] }
  | { kind: "recovery-setup"; delay: string; materials: string[] }
  | { kind: "recovery-proposal"; materials: string[] }
  | { kind: "lab-upgrade"; slot: number; materials: string[]; label: string };

export interface LabProgress {
  asset: { txHash: string; index: number; capacity: string; blockNumber: string | null } | null;
  steps: ReceiptStep[];
  finalSpend: { txHash: string; blockNumber: string | null; blockHash: string | null } | null;
}

export interface AccountRecord {
  localId: string;
  label: string;
  kind: "standard" | "lab";
  /** genesis hash of the chain this account lives on */
  network: string;
  /** null until the creation transaction has been built */
  identity: IdentityJson | null;
  /** every key this vault holds for the account, current and staged; matched to slots by `material` */
  keys: StoredKey[];
  staged: Staged | null;
  pendingCreate: { txHash: string } | null;
  /** exact proposed final state of a recovery in progress (must be retained to finalize) */
  recovery: { proposal: StateJson; initTx: string | null } | null;
  txs: TxNote[];
  lab: LabProgress | null;
}

export interface VaultData {
  schema: 1;
  createdAt: string;
  /** secp256k1 private key of the built-in fee wallet, hex */
  feeKey: string;
  accounts: AccountRecord[];
  /** bumped whenever key material is added */
  keyRevision: number;
  /** the `keyRevision` contained in the last exported backup */
  backedUpRevision: number;
}

export type VaultState =
  | { status: "loading" }
  | { status: "none" }
  | { status: "locked"; method: UnlockMethod }
  | { status: "unlocked"; data: VaultData; method: UnlockMethod }
  | { status: "error"; message: string };

export const vault = createStore<VaultState>({ status: "loading" });

export const AUTO_LOCK_MS = 5 * 60 * 1000;

let key: VaultKey | null = null;
let lockTimer: number | undefined;
let queue: Promise<unknown> = Promise.resolve();

const randomHex = (n: number): string =>
  Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => b.toString(16).padStart(2, "0")).join("");

export const newLocalId = (): string => randomHex(8);

function touch(): void {
  window.clearTimeout(lockTimer);
  if (vault.get().status === "unlocked") lockTimer = window.setTimeout(lock, AUTO_LOCK_MS);
}

let listening = false;
function listen(): void {
  if (listening) return;
  listening = true;
  for (const type of ["pointerdown", "keydown", "visibilitychange"]) {
    window.addEventListener(type, touch, { passive: true, capture: true });
  }
}

export async function initVault(): Promise<void> {
  listen();
  try {
    const blob = await loadBlob();
    vault.set(blob ? { status: "locked", method: methodOf(blob) } : { status: "none" });
  } catch {
    vault.set({ status: "error", message: "This browser does not allow IndexedDB here, so a vault cannot be stored." });
  }
}

function methodOf(blob: unknown): UnlockMethod {
  try {
    return unlockMethod(blob).method;
  } catch {
    return "password"; // unreadable header: the password form reports what is wrong with it
  }
}

const currentMethod = (): UnlockMethod => (key?.kdf.name === "webauthn-prf" ? "passkey" : "password");

/** Open a passkey blob: one biometric prompt, then decrypt. */
async function openWithPasskey(blob: unknown): Promise<{ key: VaultKey; plaintext: Uint8Array }> {
  const m = unlockMethod(blob);
  if (m.method !== "passkey") throw new Error("this vault opens with a password, not a passkey");
  const secret = await passkeySecret(m.kdf);
  try {
    return await openWithKey(await keyFromPrf(secret, m.kdf), blob);
  } finally {
    secret.fill(0);
  }
}

function parseData(plaintext: Uint8Array): VaultData {
  const data = JSON.parse(new TextDecoder().decode(plaintext)) as VaultData;
  if (data?.schema !== 1 || typeof data.feeKey !== "string" || !Array.isArray(data.accounts)) {
    throw new Error("the vault decrypted but its contents are not a supported vault");
  }
  return data;
}

async function persist(data: VaultData): Promise<VaultBlob> {
  if (!key) throw new Error("the vault is locked");
  const plaintext = new TextEncoder().encode(JSON.stringify(data));
  try {
    const blob = await seal(key, plaintext);
    await saveBlob(blob);
    return blob;
  } finally {
    plaintext.fill(0);
  }
}

function unlocked(data: VaultData): void {
  vault.set({ status: "unlocked", data, method: currentMethod() });
  touch();
}

export async function createVault(password: string): Promise<void> {
  if (await loadBlob()) throw new Error("a vault already exists in this browser");
  const cost = await calibrateKdf();
  await startVault(await createKey(password, cost));
}

/** New vault whose key comes from a new passkey (biometrics or device PIN). */
export async function createVaultWithPasskey(): Promise<void> {
  if (await loadBlob()) throw new Error("a vault already exists in this browser");
  const { kdf, secret } = await createPasskey();
  try {
    await startVault(await keyFromPrf(secret, kdf));
  } finally {
    secret.fill(0);
  }
}

async function startVault(newKey: VaultKey): Promise<void> {
  key = newKey;
  const data: VaultData = {
    schema: 1,
    createdAt: new Date().toISOString(),
    feeKey: randomHex(32),
    accounts: [],
    keyRevision: 1,
    backedUpRevision: 0,
  };
  await persist(data);
  unlocked(data);
}

/** Unlock with the password, or with the passkey when `password` is null. */
export async function unlock(password: string | null): Promise<void> {
  const blob = await loadBlob();
  if (!blob) throw new Error("there is no vault in this browser");
  const opened = password === null ? await openWithPasskey(blob) : await open(password, blob);
  try {
    const data = parseData(opened.plaintext);
    key = opened.key;
    unlocked(data);
  } finally {
    opened.plaintext.fill(0);
  }
}

/** Forget the key and the decrypted data. (JavaScript strings cannot be overwritten: best effort.) */
export function lock(): void {
  window.clearTimeout(lockTimer);
  key = null;
  const s = vault.get();
  if (s.status === "unlocked") vault.set({ status: "locked", method: s.method });
}

/**
 * Delete the vault stored in this browser, locked or not. Nothing can bring it back
 * except a backup file and whatever opens that file. A passkey made for the vault stays
 * in the device's password manager; it is useless without the vault and can be deleted there.
 */
export async function resetVault(): Promise<void> {
  window.clearTimeout(lockTimer);
  key = null;
  await queue;
  await deleteBlob();
  vault.set({ status: "none" });
}

export function vaultData(): VaultData {
  const s = vault.get();
  if (s.status !== "unlocked") throw new Error("the vault is locked");
  return s.data;
}

/** Apply an immutable update and persist it before it becomes visible. Serialized. */
export function mutate(update: (data: VaultData) => VaultData): Promise<VaultData> {
  const run = queue.then(async () => {
    const next = update(vaultData());
    await persist(next);
    if (vault.get().status === "unlocked") vault.set({ status: "unlocked", data: next, method: currentMethod() });
    return next;
  });
  queue = run.catch(() => undefined);
  return run;
}

export const updateAccount = (localId: string, update: (a: AccountRecord) => AccountRecord): Promise<VaultData> =>
  mutate((d) => ({ ...d, accounts: d.accounts.map((a) => (a.localId === localId ? update(a) : a)) }));

/** The encrypted vault as a backup file. Marks the current key set as backed up. */
export async function exportBackup(): Promise<{ filename: string; json: string }> {
  const data = await mutate((d) => ({ ...d, backedUpRevision: d.keyRevision }));
  const blob = await persist(data);
  const day = new Date().toISOString().slice(0, 10);
  return { filename: `ckb-quantum-account-vault-${day}.json`, json: JSON.stringify(blob, null, 2) };
}

/**
 * A copy of the vault encrypted with a password instead of the passkey. It opens in any
 * browser on any site, and still opens if the passkey is lost or deleted.
 */
export async function exportPasswordBackup(password: string): Promise<{ filename: string; json: string }> {
  const data = await mutate((d) => ({ ...d, backedUpRevision: d.keyRevision }));
  const plaintext = new TextEncoder().encode(JSON.stringify(data));
  try {
    const blob = await seal(await createKey(password, await calibrateKdf()), plaintext);
    const day = new Date().toISOString().slice(0, 10);
    return { filename: `ckb-quantum-account-vault-${day}-password.json`, json: JSON.stringify(blob, null, 2) };
  } finally {
    plaintext.fill(0);
  }
}

/** How a backup file is opened, or null if it is not a vault backup. */
export function backupMethod(fileText: string): UnlockMethod | null {
  try {
    return unlockMethod(JSON.parse(fileText)).method;
  } catch {
    return null;
  }
}

/**
 * Restore a backup file. Replaces the stored vault. A password backup works on any
 * site or device; a passkey backup needs that passkey (`password` null).
 */
export async function importBackup(fileText: string, password: string | null): Promise<void> {
  let blob: unknown;
  try {
    blob = JSON.parse(fileText);
  } catch {
    throw new Error("the selected file is not a vault backup (not JSON)");
  }
  const opened = password === null ? await openWithPasskey(blob) : await open(password, blob);
  try {
    const data = parseData(opened.plaintext);
    key = opened.key;
    // The file just read is, by definition, a backup of everything in it.
    const restored = { ...data, backedUpRevision: data.keyRevision };
    await persist(restored);
    unlocked(restored);
  } finally {
    opened.plaintext.fill(0);
  }
}

export const backupCurrent = (d: VaultData): boolean => d.backedUpRevision === d.keyRevision;
