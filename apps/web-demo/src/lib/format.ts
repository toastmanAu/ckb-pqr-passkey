/** Pure formatting and parsing helpers. */
const SHANNONS = 100_000_000n;

/** Shannons as a CKB decimal string for people: thousands separators, trimmed zeros. */
export function formatCkb(shannons: bigint, maxDecimals = 8): string {
  const negative = shannons < 0n;
  const abs = negative ? -shannons : shannons;
  const whole = (abs / SHANNONS).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const frac = (abs % SHANNONS).toString().padStart(8, "0").slice(0, maxDecimals).replace(/0+$/, "");
  return `${negative ? "-" : ""}${whole}${frac ? `.${frac}` : ""}`;
}

/**
 * A typed CKB amount as shannons. Plain decimal only (no separators, signs or
 * exponents); null when it is not an amount. Never rounds: more than 8 decimals is
 * refused rather than truncated.
 */
export function parseCkb(text: string): bigint | null {
  const m = /^(\d{1,12})(?:\.(\d{1,8}))?$/.exec(text.trim());
  if (!m) return null;
  return BigInt(m[1]!) * SHANNONS + BigInt((m[2] ?? "").padEnd(8, "0") || "0");
}

export function shortHex(hex: string, head = 8, tail = 6): string {
  const body = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (body.length <= head + tail + 1) return hex;
  return `${hex.startsWith("0x") ? "0x" : ""}${body.slice(0, head)}…${body.slice(-tail)}`;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  return `${(n / 1024).toFixed(n < 10 * 1024 ? 2 : 1)} KB`;
}

export function formatCycles(cycles: bigint | number): string {
  const n = Number(cycles);
  return n >= 1_000_000 ? `${(n / 1_000_000).toFixed(1)}M` : n.toLocaleString("en-US");
}

export function formatMs(ms: number): string {
  if (ms < 1) return "<1 ms";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

/** An error as one line for the UI. Never includes a stack. */
export function errorText(e: unknown): string {
  if (e instanceof Error) return e.message || e.name;
  return typeof e === "string" ? e : "Unexpected error";
}

const EXPLORER = "https://testnet.explorer.nervos.org";
export const explorerTx = (hash: string): string => `${EXPLORER}/transaction/${hash}`;
export const explorerAddress = (address: string): string => `${EXPLORER}/address/${address}`;
export const explorerBlock = (n: bigint | string): string => `${EXPLORER}/block/${n.toString()}`;
