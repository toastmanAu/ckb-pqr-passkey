/**
 * The Rust core (crates/wasm), reached through one JSON call. The same wire logic,
 * transcripts and signing code runs in the on-chain tests, so nothing protocol-critical
 * is re-implemented in TypeScript.
 *
 * Byte strings cross this boundary as lowercase hex WITHOUT a 0x prefix.
 */
export interface Core {
  call<T = unknown>(method: string, request?: unknown): Promise<T>;
}

/** Wrap the raw `qa_call(method, json) -> json` export of the WASM module. */
export function coreFromQaCall(qaCall: (method: string, request: string) => string): Core {
  return {
    async call<T>(method: string, request: unknown = {}): Promise<T> {
      return JSON.parse(qaCall(method, JSON.stringify(request))) as T;
    },
  };
}

/** A protocol rule the core refused, e.g. `PolicyNotMet (64)`. */
export function ruleOf(error: unknown): { name: string; code: number } | undefined {
  const m = /^(?:Error: )?([A-Za-z]+) \((\d+)\)$/.exec(String((error as Error)?.message ?? error));
  return m ? { name: m[1]!, code: Number(m[2]) } : undefined;
}

export const strip = (hex: string): string => (hex.startsWith("0x") ? hex.slice(2) : hex);
export const prefix = (hex: string): `0x${string}` => (hex.startsWith("0x") ? hex : `0x${hex}`) as `0x${string}`;
