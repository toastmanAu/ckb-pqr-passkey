import type { Core } from "@ckb-quantum-account/sdk";

interface Reply {
  id: number;
  ok: boolean;
  result?: string;
  error?: string;
}

let worker: Worker | undefined;
let next = 1;
const waiting = new Map<number, { resolve: (v: string) => void; reject: (e: Error) => void }>();

function start(): Worker {
  const w = new Worker(new URL("./core.worker.ts", import.meta.url), { type: "module", name: "qa-core" });
  w.onmessage = (event: MessageEvent<Reply>) => {
    const entry = waiting.get(event.data.id);
    if (!entry) return;
    waiting.delete(event.data.id);
    if (event.data.ok) entry.resolve(event.data.result ?? "null");
    else entry.reject(new Error(event.data.error ?? "core call failed"));
  };
  w.onerror = () => {
    for (const entry of waiting.values()) entry.reject(new Error("the protocol core failed to load"));
    waiting.clear();
    worker = undefined;
  };
  return w;
}

/** The SDK's `Core`, backed by the worker. Calls are queued in order by the worker. */
export const core: Core = {
  call<T>(method: string, request: unknown = {}): Promise<T> {
    worker ??= start();
    const id = next++;
    return new Promise<string>((resolve, reject) => {
      waiting.set(id, { resolve, reject });
      worker!.postMessage({ id, method, request: JSON.stringify(request) });
    }).then((json) => JSON.parse(json) as T);
  },
};
