/**
 * Vault encryption. No UI, no storage: bytes in, blob out.
 *
 *   password --Argon2id(salt, calibrated cost)--> 256-bit key --AES-256-GCM--> ciphertext
 *   passkey  --WebAuthn PRF(salt)--HKDF-SHA-256--> 256-bit key --AES-256-GCM--> ciphertext
 *
 * - A fresh random 96-bit nonce for every encryption.
 * - The whole header (format, version, KDF parameters, salt, nonce) is authenticated as
 *   AES-GCM additional data, so changing any of it makes decryption fail.
 * - The blob is self-contained: it is also the backup file. A password blob opens
 *   anywhere. A passkey blob opens only where that passkey exists and only on the site
 *   (WebAuthn relying party) it was made for.
 */
import { argon2id } from "hash-wasm";

export const VAULT_FORMAT = "ckb-quantum-account-vault";
export const VAULT_VERSION = 1;

export interface PasswordKdf {
  name: "argon2id";
  /** memory in KiB */
  memoryKiB: number;
  iterations: number;
  parallelism: 1;
  /** base64, 16 bytes */
  salt: string;
}

/**
 * Key from a passkey: the authenticator computes a secret from `salt` (WebAuthn PRF
 * extension) after verifying the user. Nothing here is secret.
 */
export interface PasskeyKdf {
  name: "webauthn-prf";
  /** base64 credential ID of the passkey */
  credentialId: string;
  /** base64, 32 bytes: PRF input and HKDF salt */
  salt: string;
  /** WebAuthn relying party ID (the site's host name) the passkey belongs to */
  rpId: string;
}

export type KdfParams = PasswordKdf | PasskeyKdf;

export interface VaultHeader {
  format: typeof VAULT_FORMAT;
  version: typeof VAULT_VERSION;
  kdf: KdfParams;
  cipher: "AES-256-GCM";
  /** base64, 12 bytes, unique per encryption */
  nonce: string;
}

export interface VaultBlob extends VaultHeader {
  /** base64 ciphertext || 16-byte tag */
  ciphertext: string;
}

export class VaultError extends Error {
  constructor(
    public readonly kind: "format" | "version" | "parameters" | "decrypt",
    message: string,
  ) {
    super(message);
  }
}

/** Lowest cost this app will create or accept (OWASP's Argon2id minimum). */
export const KDF_FLOOR = { memoryKiB: 19 * 1024, iterations: 2 } as const;
/** Upper bounds accepted from a file, so a hostile backup cannot exhaust the device. */
export const KDF_CEILING = { memoryKiB: 1024 * 1024, iterations: 16 } as const;
const CALIBRATION_MAX_KIB = 256 * 1024;

const b64 = (bytes: Uint8Array): string => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
};

function unb64(text: unknown, what: string, length?: number): Uint8Array {
  if (typeof text !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) {
    throw new VaultError("format", `${what} is not base64`);
  }
  let raw: string;
  try {
    raw = atob(text);
  } catch {
    throw new VaultError("format", `${what} is not base64`);
  }
  const out = Uint8Array.from(raw, (c) => c.charCodeAt(0));
  if (length !== undefined && out.length !== length) throw new VaultError("format", `${what} has the wrong length`);
  return out;
}

/** Canonical header bytes: fixed field order, no whitespace. This is the AES-GCM AAD. */
export function headerBytes(h: VaultHeader): Uint8Array {
  return new TextEncoder().encode(
    JSON.stringify(
      h.kdf.name === "argon2id"
        ? [h.format, h.version, h.kdf.name, h.kdf.memoryKiB, h.kdf.iterations, h.kdf.parallelism, h.kdf.salt, h.cipher, h.nonce]
        : [h.format, h.version, h.kdf.name, h.kdf.credentialId, h.kdf.salt, h.kdf.rpId, h.cipher, h.nonce],
    ),
  );
}

function checkedHeader(blob: unknown): VaultBlob {
  const b = blob as Partial<VaultBlob> | null;
  if (!b || typeof b !== "object" || b.format !== VAULT_FORMAT) {
    throw new VaultError("format", "this is not a CKB Quantum Account vault file");
  }
  if (b.version !== VAULT_VERSION) {
    throw new VaultError("version", `vault version ${String(b.version)} is not supported by this build`);
  }
  const k = b.kdf;
  if (!k || b.cipher !== "AES-256-GCM") throw new VaultError("format", "unsupported vault algorithms");
  if (k.name === "webauthn-prf") {
    const id = unb64(k.credentialId, "passkey ID");
    if (id.length < 1 || id.length > 1023) throw new VaultError("format", "passkey ID has the wrong length");
    unb64(k.salt, "salt", 32);
    if (typeof k.rpId !== "string" || k.rpId.length < 1 || k.rpId.length > 253) {
      throw new VaultError("format", "vault file names no site for its passkey");
    }
  } else if (k.name === "argon2id" && k.parallelism === 1) {
    if (
      !Number.isInteger(k.memoryKiB) || !Number.isInteger(k.iterations) ||
      k.memoryKiB < KDF_FLOOR.memoryKiB || k.iterations < KDF_FLOOR.iterations ||
      k.memoryKiB > KDF_CEILING.memoryKiB || k.iterations > KDF_CEILING.iterations
    ) {
      throw new VaultError("parameters", "vault key-derivation parameters are outside the accepted range");
    }
    unb64(k.salt, "salt", 16);
  } else {
    throw new VaultError("format", "unsupported vault algorithms");
  }
  unb64(b.nonce, "nonce", 12);
  if (typeof b.ciphertext !== "string") throw new VaultError("format", "vault file has no ciphertext");
  return b as VaultBlob;
}

/** An unlocked vault's key. The AES key is not extractable from WebCrypto. */
export interface VaultKey {
  aes: CryptoKey;
  kdf: KdfParams;
}

async function derive(password: string, kdf: PasswordKdf): Promise<VaultKey> {
  const raw = await argon2id({
    password: password.normalize("NFKC"),
    salt: unb64(kdf.salt, "salt", 16),
    parallelism: kdf.parallelism,
    iterations: kdf.iterations,
    memorySize: kdf.memoryKiB,
    hashLength: 32,
    outputType: "binary",
  });
  try {
    const aes = await crypto.subtle.importKey("raw", raw as BufferSource, "AES-GCM", false, ["encrypt", "decrypt"]);
    return { aes, kdf };
  } finally {
    raw.fill(0);
  }
}

export interface Calibration {
  memoryKiB: number;
  iterations: number;
  /** measured duration of the probe, ms */
  probeMs: number;
}

/**
 * Pick Argon2id costs for this device: measure one derivation at a fixed probe cost and
 * scale memory toward `targetMs`, never below the floor.
 */
export async function calibrateKdf(targetMs = 600, now: () => number = () => performance.now()): Promise<Calibration> {
  const probeKiB = 32 * 1024;
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const t0 = now();
  await argon2id({
    password: "calibration", salt, parallelism: 1, iterations: KDF_FLOOR.iterations, memorySize: probeKiB,
    hashLength: 32, outputType: "binary",
  });
  const probeMs = Math.max(1, now() - t0);
  return { ...scaleKdf(probeKiB, probeMs, targetMs), probeMs };
}

/** Pure part of calibration (unit-tested): cost to use given one probe measurement. */
export function scaleKdf(probeKiB: number, probeMs: number, targetMs: number): { memoryKiB: number; iterations: number } {
  const wanted = Math.floor((probeKiB * targetMs) / probeMs / 1024) * 1024;
  const memoryKiB = Math.min(CALIBRATION_MAX_KIB, Math.max(KDF_FLOOR.memoryKiB, wanted));
  // Time is roughly proportional to memory x iterations; spend what memory could not.
  const msAtMemory = (probeMs * memoryKiB) / probeKiB;
  const extra = Math.floor(targetMs / msAtMemory);
  const iterations = Math.min(6, Math.max(KDF_FLOOR.iterations, KDF_FLOOR.iterations * extra));
  return { memoryKiB, iterations };
}

/** Derive a new key with a fresh random salt. */
export async function createKey(password: string, cost: { memoryKiB: number; iterations: number }): Promise<VaultKey> {
  if (password.length === 0) throw new VaultError("parameters", "a password is required");
  if (cost.memoryKiB < KDF_FLOOR.memoryKiB || cost.iterations < KDF_FLOOR.iterations) {
    throw new VaultError("parameters", "key-derivation cost is below the floor");
  }
  return derive(password, {
    name: "argon2id",
    memoryKiB: cost.memoryKiB,
    iterations: cost.iterations,
    parallelism: 1,
    salt: b64(crypto.getRandomValues(new Uint8Array(16))),
  });
}

/** Encrypt with an unlocked key and a fresh nonce. */
export async function seal(key: VaultKey, plaintext: Uint8Array): Promise<VaultBlob> {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const header: VaultHeader = {
    format: VAULT_FORMAT, version: VAULT_VERSION, kdf: key.kdf, cipher: "AES-256-GCM", nonce: b64(nonce),
  };
  const sealed = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce as BufferSource, additionalData: headerBytes(header) as BufferSource, tagLength: 128 },
    key.aes,
    plaintext as BufferSource,
  );
  return { ...header, ciphertext: b64(new Uint8Array(sealed)) };
}

const PRF_INFO = new TextEncoder().encode("ckb-quantum-account-vault/webauthn-prf/v1");

/**
 * Vault key from a passkey's PRF output (32 bytes). HKDF separates this use of the
 * output from any other; the result is not extractable from WebCrypto.
 */
export async function keyFromPrf(prfOutput: Uint8Array, kdf: PasskeyKdf): Promise<VaultKey> {
  if (prfOutput.length !== 32) throw new VaultError("parameters", "the passkey returned an unexpected secret length");
  const ikm = await crypto.subtle.importKey("raw", prfOutput as BufferSource, "HKDF", false, ["deriveKey"]);
  const aes = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: unb64(kdf.salt, "salt", 32) as BufferSource, info: PRF_INFO as BufferSource },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
  return { aes, kdf: { ...kdf } };
}

/** How a vault file is opened, read from its (unauthenticated until opened) header. */
export function unlockMethod(blob: unknown): { method: "password" } | { method: "passkey"; kdf: PasskeyKdf } {
  const b = checkedHeader(blob);
  return b.kdf.name === "webauthn-prf" ? { method: "passkey", kdf: { ...b.kdf } } : { method: "password" };
}

/** Decrypt a blob with a password. Wrong password and tampering are indistinguishable. */
export async function open(password: string, blob: unknown): Promise<{ key: VaultKey; plaintext: Uint8Array }> {
  const b = checkedHeader(blob);
  if (b.kdf.name !== "argon2id") throw new VaultError("format", "this vault opens with a passkey, not a password");
  if (password.length === 0) throw new VaultError("decrypt", "wrong password, or the vault file was modified");
  return decrypt(await derive(password, { ...b.kdf }), b, "wrong password, or the vault file was modified");
}

/** Decrypt a passkey blob with the key derived from that passkey. */
export async function openWithKey(key: VaultKey, blob: unknown): Promise<{ key: VaultKey; plaintext: Uint8Array }> {
  const b = checkedHeader(blob);
  if (b.kdf.name !== "webauthn-prf" || key.kdf.name !== "webauthn-prf") {
    throw new VaultError("format", "this vault opens with a password, not a passkey");
  }
  return decrypt(key, b, "this passkey does not open the vault, or the vault file was modified");
}

async function decrypt(key: VaultKey, b: VaultBlob, failure: string): Promise<{ key: VaultKey; plaintext: Uint8Array }> {
  // The header as stored is the additional data: a key derived for other parameters fails.
  const header: VaultHeader = { format: b.format, version: b.version, kdf: b.kdf, cipher: b.cipher, nonce: b.nonce };
  try {
    const plain = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: unb64(b.nonce, "nonce", 12) as BufferSource,
        additionalData: headerBytes(header) as BufferSource,
        tagLength: 128,
      },
      key.aes,
      unb64(b.ciphertext, "ciphertext") as BufferSource,
    );
    return { key, plaintext: new Uint8Array(plain) };
  } catch (e) {
    if (e instanceof VaultError) throw e;
    throw new VaultError("decrypt", failure);
  }
}

/** Structural check without the password (file picker feedback). */
export function looksLikeVault(blob: unknown): blob is VaultBlob {
  try {
    checkedHeader(blob);
    return true;
  } catch {
    return false;
  }
}
