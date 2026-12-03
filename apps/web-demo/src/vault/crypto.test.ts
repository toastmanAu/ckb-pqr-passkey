import { describe, expect, it } from "vitest";
import {
  KDF_FLOOR, VAULT_FORMAT, VaultError, createKey, headerBytes, looksLikeVault, open, scaleKdf, seal, type VaultBlob,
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
    expect(blob.kdf.memoryKiB).toBe(KDF_FLOOR.memoryKiB);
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
    await expect(open("pw", { ...blob, kdf: { ...blob.kdf, salt: flip(blob.kdf.salt) } })).rejects.toMatchObject({ kind: "decrypt" });
    // Cost parameters: a different key, and they are in the AAD.
    await expect(open("pw", { ...blob, kdf: { ...blob.kdf, iterations: blob.kdf.iterations + 1 } })).rejects.toMatchObject({ kind: "decrypt" });
    await expect(open("pw", { ...blob, kdf: { ...blob.kdf, memoryKiB: blob.kdf.memoryKiB + 1024 } })).rejects.toMatchObject({ kind: "decrypt" });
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
    await expect(dec(aad({ ...blob, kdf: { ...blob.kdf, iterations: 3 } }))).rejects.toThrow();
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
    expect(other.kdf.salt).not.toBe(key.kdf.salt);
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
    await expect(open("pw", { ...blob, kdf: { ...blob.kdf, memoryKiB: 1024 } })).rejects.toMatchObject({ kind: "parameters" });
    await expect(open("pw", { ...blob, kdf: { ...blob.kdf, iterations: 1 } })).rejects.toMatchObject({ kind: "parameters" });
    await expect(open("pw", { ...blob, kdf: { ...blob.kdf, memoryKiB: 64 * 1024 * 1024 } })).rejects.toMatchObject({ kind: "parameters" });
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
