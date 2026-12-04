/**
 * Passkey access to the vault key. WebAuthn is used for one thing only: the PRF
 * extension, which makes the authenticator compute a secret from a salt after it has
 * verified the user (fingerprint, face or device PIN). That secret becomes the vault key
 * (see crypto.ts). No server is involved and the assertion itself is not checked: an
 * attacker who cannot produce the secret cannot decrypt, whatever else they forge.
 *
 * The passkey does not sign CKB transactions. The post-quantum keys inside the vault do.
 */
import type { PasskeyKdf } from "./crypto";

const RP_NAME = "CKB Quantum Account";

const b64 = (bytes: Uint8Array): string => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
};
const unb64 = (text: string): Uint8Array => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
const random = (n: number): Uint8Array => crypto.getRandomValues(new Uint8Array(n));

type PrfResults = { prf?: { enabled?: boolean; results?: { first?: BufferSource } } };

function prfSecret(cred: PublicKeyCredential): Uint8Array | null {
  const first = (cred.getClientExtensionResults() as PrfResults).prf?.results?.first;
  if (!first) return null;
  const bytes = first instanceof ArrayBuffer ? new Uint8Array(first) : new Uint8Array(first.buffer, first.byteOffset, first.byteLength);
  return Uint8Array.from(bytes);
}

/** True when this device can verify the user itself (biometrics or device PIN). */
export async function passkeyAvailable(): Promise<boolean> {
  try {
    return (
      typeof PublicKeyCredential !== "undefined" &&
      typeof navigator.credentials?.create === "function" &&
      (await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable())
    );
  } catch {
    return false;
  }
}

function explain(e: unknown, doing: string): Error {
  const name = e instanceof DOMException ? e.name : "";
  if (name === "NotAllowedError") return new Error(`The passkey prompt was cancelled or timed out while ${doing}.`);
  if (name === "SecurityError") return new Error("Passkeys are not allowed on this address (it must be HTTPS or localhost).");
  return e instanceof Error ? e : new Error(String(e));
}

/** Ask the passkey for the vault secret. Prompts for biometrics or the device PIN. */
export async function passkeySecret(kdf: PasskeyKdf): Promise<Uint8Array> {
  if (kdf.rpId !== location.hostname) {
    throw new Error(`This vault's passkey belongs to ${kdf.rpId}. It can only be opened on that site.`);
  }
  let cred: Credential | null;
  try {
    cred = await navigator.credentials.get({
      publicKey: {
        challenge: random(32) as BufferSource,
        rpId: kdf.rpId,
        allowCredentials: [{ type: "public-key", id: unb64(kdf.credentialId) as BufferSource }],
        userVerification: "required",
        extensions: { prf: { eval: { first: unb64(kdf.salt) as BufferSource } } } as AuthenticationExtensionsClientInputs,
      },
    });
  } catch (e) {
    throw explain(e, "unlocking");
  }
  const secret = cred instanceof PublicKeyCredential ? prfSecret(cred) : null;
  if (!secret) throw new Error("The passkey answered without the vault secret (this device or browser lacks the WebAuthn PRF extension).");
  return secret;
}

/**
 * Create a passkey for a new vault and return its parameters and secret. Refuses a
 * passkey that cannot produce a secret, so no vault is ever sealed with a key that
 * cannot be derived again.
 */
export async function createPasskey(): Promise<{ kdf: PasskeyKdf; secret: Uint8Array }> {
  const salt = random(32);
  const label = `Vault ${new Date().toISOString().slice(0, 10)}`;
  let cred: Credential | null;
  try {
    cred = await navigator.credentials.create({
      publicKey: {
        rp: { name: RP_NAME, id: location.hostname },
        user: { id: random(16) as BufferSource, name: label, displayName: label },
        challenge: random(32) as BufferSource,
        pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
        attestation: "none",
        extensions: { prf: { eval: { first: salt as BufferSource } } } as AuthenticationExtensionsClientInputs,
      },
    });
  } catch (e) {
    throw explain(e, "creating the passkey");
  }
  if (!(cred instanceof PublicKeyCredential)) throw new Error("No passkey was created.");
  const kdf: PasskeyKdf = {
    name: "webauthn-prf",
    credentialId: b64(new Uint8Array(cred.rawId)),
    salt: b64(salt),
    rpId: location.hostname,
  };
  if ((cred.getClientExtensionResults() as PrfResults).prf?.enabled === false) {
    throw new Error("This device made a passkey that cannot protect a vault (no WebAuthn PRF support). Use a password instead; the unused passkey can be deleted in your device's password manager.");
  }
  // Some authenticators return the secret at creation; the rest need one more prompt.
  // Either way the secret used to seal is one the passkey has just produced.
  const secret = prfSecret(cred) ?? (await passkeySecret(kdf));
  return { kdf, secret };
}
