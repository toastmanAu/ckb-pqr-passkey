/** IndexedDB persistence for the encrypted vault blob. Only ciphertext is ever stored. */
import type { VaultBlob } from "./crypto";

const DB = "ckb-quantum-account";
const STORE = "vault";
const KEY = "current";

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("IndexedDB is unavailable"));
  });
}

async function run<T>(mode: IDBTransactionMode, op: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await openDb();
  try {
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction(STORE, mode);
      const req = op(tx.objectStore(STORE));
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = () => reject(tx.error ?? new Error("vault storage failed"));
      tx.onabort = () => reject(tx.error ?? new Error("vault storage aborted"));
    });
  } finally {
    db.close();
  }
}

export const loadBlob = (): Promise<VaultBlob | undefined> => run("readonly", (s) => s.get(KEY) as IDBRequest<VaultBlob | undefined>);
export const saveBlob = (blob: VaultBlob): Promise<unknown> => run("readwrite", (s) => s.put(blob, KEY));
export const deleteBlob = (): Promise<unknown> => run("readwrite", (s) => s.delete(KEY));
