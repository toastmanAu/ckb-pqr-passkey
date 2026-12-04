import { describe, expect, it } from "vitest";
import {
  KDF_FLOOR, VAULT_FORMAT, VaultError, createKey, headerBytes, keyFromPrf, looksLikeVault, open, openWithKey, scaleKdf,
  seal, unlockMethod, type PasskeyKdf, type PasswordKdf, type VaultBlob,
} from "./crypto";

const text = (s: string) => new TextEncoder().encode(s);
const secret = text(JSON.stringify({ feeKey: "11".repeat(32), note: "unit test only" }));

/** Flip one bit inside a base64 field. */
function flip(b64: string, at = 0): string {
  const raw = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  raw[at]! ^= 1;
  return btoa(String.fromCharCode(...raw));
}

describe("vault encryption", () => {
  it("round-trips and can re-seal with the unlocked key", async () => {
    const key = await createKey("correct horse", KDF_FLOOR);
    const blob = await seal(key, secret);
    expect(blob.format).toBe(VAULT_FORMAT);
    expect((blob.kdf as PasswordKdf).memoryKiB).toBe(KDF_FLOOR.memoryKiB);
    const opened = await open("correct horse", JSON.parse(JSON.stringify(blob)));
    expect(opened.plaintext).toEqual(secret);
    // The key recovered by `open` encrypts something the same password opens again.
    const again = await seal(opened.key, text("second"));
    expect((await open("correct horse", again)).plaintext).toEqual(text("second"));
    // The plaintext never appears in the blob.
    expect(JSON.stringify(blob)).not.toContain("11".repeat(32));
  });

  it("rejects a wrong password", async () => {
    const blob = await seal(await createKey("correct horse", KDF_FLOOR), secret);
    await expect(open("correct horsf", blob)).rejects.toMatchObject({ kind: "decrypt" });
    await expect(open("", blob)).rejects.toMatchObject({ kind: "decrypt" });
  });

  it("detects a modified ciphertext and a modified tag", async () => {
    const blob = await seal(await createKey("pw", KDF_FLOOR), secret);
    await expect(open("pw", { ...blob, ciphertext: flip(blob.ciphertext, 3) })).rejects.toMatchObject({ kind: "decrypt" });
    const last = atob(blob.ciphertext).length - 1;
    await expect(open("pw", { ...blob, ciphertext: flip(blob.ciphertext, last) })).rejects.toMatchObject({ kind: "decrypt" });
    const truncated = btoa(atob(blob.ciphertext).slice(0, -1));
    await expect(open("pw", { ...blob, ciphertext: truncated })).rejects.toMatchObject({ kind: "decrypt" });
  });

  it("authenticates every header field", async () => {
    const key = await createKey("pw", KDF_FLOOR);
    const blob = await seal(key, secret);
    // Nonce: decrypts with a different IV and different AAD.
    await expect(open("pw", { ...blob, nonce: flip(blob.nonce) })).rejects.toMatchObject({ kind: "decrypt" });
    // Salt: a different key.
    await expect(open("pw", { ...blob, kdf: { ...(blob.kdf as PasswordKdf), salt: flip((blob.kdf as PasswordKdf).salt) } })).rejects.toMatchObject({ kind: "decrypt" });
    // Cost parameters: a different key, and they are in the AAD.
    await expect(open("pw", { ...blob, kdf: { ...(blob.kdf as PasswordKdf), iterations: (blob.kdf as PasswordKdf).iterations + 1 } })).rejects.toMatchObject({ kind: "decrypt" });
    await expect(open("pw", { ...blob, kdf: { ...(blob.kdf as PasswordKdf), memoryKiB: (blob.kdf as PasswordKdf).memoryKiB + 1024 } })).rejects.toMatchObject({ kind: "decrypt" });
  });

  it("binds the header as additional data independently of the key", async () => {
    // Same key, same nonce, same ciphertext: only the AAD differs. This isolates the
    // AAD check from the "different parameters derive a different key" effect above.
    const key = await createKey("pw", KDF_FLOOR);
    const blob = await seal(key, secret);
    const aad = (h: VaultBlob) => headerBytes(h) as BufferSource;
    const iv = Uint8Array.from(atob(blob.nonce), (c) => c.charCodeAt(0));
    const ct = Uint8Array.from(atob(blob.ciphertext), (c) => c.charCodeAt(0));
    const dec = (additionalData: BufferSource) =>
      crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData, tagLength: 128 }, key.aes, ct);
    expect(new Uint8Array(await dec(aad(blob)))).toEqual(secret);
    await expect(dec(aad({ ...blob, kdf: { ...(blob.kdf as PasswordKdf), iterations: 3 } }))).rejects.toThrow();
    await expect(dec(new Uint8Array(0))).rejects.toThrow();
  });

  it("uses a fresh nonce and salt every time", async () => {
    const key = await createKey("pw", KDF_FLOOR);
    const nonces = new Set<string>();
    const ciphertexts = new Set<string>();
    for (let i = 0; i < 64; i++) {
      const blob = await seal(key, secret);
      nonces.add(blob.nonce);
      ciphertexts.add(blob.ciphertext);
      expect(atob(blob.nonce).length).toBe(12);
    }
    expect(nonces.size).toBe(64);
    expect(ciphertexts.size).toBe(64);
    const other = await createKey("pw", KDF_FLOOR);
    expect((other.kdf as PasswordKdf).salt).not.toBe((key.kdf as PasswordKdf).salt);
  });

  it("rejects unknown versions and formats before deriving anything", async () => {
    const blob = await seal(await createKey("pw", KDF_FLOOR), secret);
    await expect(open("pw", { ...blob, version: 2 })).rejects.toMatchObject({ kind: "version" });
    await expect(open("pw", { ...blob, version: 0 })).rejects.toMatchObject({ kind: "version" });
    await expect(open("pw", { ...blob, format: "something-else" })).rejects.toMatchObject({ kind: "format" });
    await expect(open("pw", { ...blob, cipher: "AES-128-GCM" })).rejects.toMatchObject({ kind: "format" });
    await expect(open("pw", null)).rejects.toBeInstanceOf(VaultError);
    await expect(open("pw", "not json")).rejects.toMatchObject({ kind: "format" });
    expect(looksLikeVault(blob)).toBe(true);
    expect(looksLikeVault({ ...blob, version: 9 })).toBe(false);
  });

  it("refuses key-derivation costs below the floor or above the ceiling", async () => {
    const blob = await seal(await createKey("pw", KDF_FLOOR), secret);
    await expect(open("pw", { ...blob, kdf: { ...(blob.kdf as PasswordKdf), memoryKiB: 1024 } })).rejects.toMatchObject({ kind: "parameters" });
    await expect(open("pw", { ...blob, kdf: { ...(blob.kdf as PasswordKdf), iterations: 1 } })).rejects.toMatchObject({ kind: "parameters" });
    await expect(open("pw", { ...blob, kdf: { ...(blob.kdf as PasswordKdf), memoryKiB: 64 * 1024 * 1024 } })).rejects.toMatchObject({ kind: "parameters" });
    await expect(createKey("pw", { memoryKiB: 8, iterations: 1 })).rejects.toMatchObject({ kind: "parameters" });
    await expect(createKey("", KDF_FLOOR)).rejects.toMatchObject({ kind: "parameters" });
  });

  it("calibration scales memory toward the target and never goes below the floor", () => {
    // Slow device: the probe alone took 4x the target.
    expect(scaleKdf(32 * 1024, 2400, 600)).toEqual({ memoryKiB: KDF_FLOOR.memoryKiB, iterations: 2 });
    // Probe hit the target exactly.
    expect(scaleKdf(32 * 1024, 600, 600)).toEqual({ memoryKiB: 32 * 1024, iterations: 2 });
    // Fast device: memory is capped, the remainder goes to iterations (bounded).
    const fast = scaleKdf(32 * 1024, 20, 600);
    expect(fast.memoryKiB).toBe(256 * 1024);
    expect(fast.iterations).toBeGreaterThan(2);
    expect(fast.iterations).toBeLessThanOrEqual(6);
  });
});

describe("vault encryption with a passkey", () => {
  const b64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
  const kdf: PasskeyKdf = {
    name: "webauthn-prf",
    credentialId: b64(new Uint8Array(32).fill(7)),
    salt: b64(new Uint8Array(32).fill(9)),
    rpId: "example.test",
  };
  const prf = new Uint8Array(32).fill(0x42);

  it("round-trips with the key derived from the passkey secret", async () => {
    const blob = await seal(await keyFromPrf(prf, kdf), secret);
    expect(blob.kdf).toEqual(kdf);
    expect(unlockMethod(blob)).toEqual({ method: "passkey", kdf });
    const opened = await openWithKey(await keyFromPrf(prf, kdf), JSON.parse(JSON.stringify(blob)));
    expect(opened.plaintext).toEqual(secret);
    expect(JSON.stringify(blob)).not.toContain("11".repeat(32));
  });

  it("rejects another passkey secret, and a secret of the wrong length", async () => {
    const blob = await seal(await keyFromPrf(prf, kdf), secret);
    const other = new Uint8Array(32).fill(0x43);
    await expect(openWithKey(await keyFromPrf(other, kdf), blob)).rejects.toMatchObject({ kind: "decrypt" });
    await expect(keyFromPrf(new Uint8Array(31), kdf)).rejects.toMatchObject({ kind: "parameters" });
  });

  it("derives a different key for a different salt", async () => {
    const blob = await seal(await keyFromPrf(prf, kdf), secret);
    const salted = { ...kdf, salt: b64(new Uint8Array(32).fill(10)) };
    await expect(openWithKey(await keyFromPrf(prf, salted), blob)).rejects.toMatchObject({ kind: "decrypt" });
  });

  it("authenticates the passkey ID, the site and the nonce with the right key", async () => {
    const key = await keyFromPrf(prf, kdf);
    const blob = await seal(key, secret);
    const moved = { ...blob, kdf: { ...kdf, rpId: "evil.test" } };
    await expect(openWithKey(key, moved)).rejects.toMatchObject({ kind: "decrypt" });
    const swapped = { ...blob, kdf: { ...kdf, credentialId: b64(new Uint8Array(32).fill(8)) } };
    await expect(openWithKey(key, swapped)).rejects.toMatchObject({ kind: "decrypt" });
    await expect(openWithKey(key, { ...blob, nonce: flip(blob.nonce) })).rejects.toMatchObject({ kind: "decrypt" });
  });

  it("keeps the two methods apart", async () => {
    const passkeyBlob = await seal(await keyFromPrf(prf, kdf), secret);
    await expect(open("any password", passkeyBlob)).rejects.toMatchObject({ kind: "format" });
    const passwordBlob = await seal(await createKey("pw", KDF_FLOOR), secret);
    expect(unlockMethod(passwordBlob)).toEqual({ method: "password" });
    await expect(openWithKey(await keyFromPrf(prf, kdf), passwordBlob)).rejects.toMatchObject({ kind: "format" });
  });

  it("rejects malformed passkey headers", async () => {
    const blob = await seal(await keyFromPrf(prf, kdf), secret);
    expect(() => unlockMethod({ ...blob, kdf: { ...kdf, salt: b64(new Uint8Array(16)) } })).toThrow(VaultError);
    expect(() => unlockMethod({ ...blob, kdf: { ...kdf, rpId: "" } })).toThrow(VaultError);
    expect(() => unlockMethod({ ...blob, kdf: { ...kdf, credentialId: "" } })).toThrow(VaultError);
    expect(() => unlockMethod({ ...blob, kdf: { ...kdf, name: "something" } })).toThrow(VaultError);
  });
});
