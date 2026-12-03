/// <reference lib="webworker" />
/**
 * The Rust protocol/crypto core in a dedicated single-threaded worker, so signing
 * (seconds for SLH-DSA) never blocks the page. No SharedArrayBuffer, no threads.
 * Secrets arrive by structured clone and are never logged or posted anywhere else.
 */
import init, { qa_call } from "@ckb-quantum-account/sdk/wasm/qa_wasm.js";
import wasmUrl from "@ckb-quantum-account/sdk/wasm/qa_wasm_bg.wasm?url";

interface Call {
  id: number;
  method: string;
  request: string;
}

const ready = init({ module_or_path: wasmUrl });

self.onmessage = async (event: MessageEvent<Call>) => {
  const { id, method, request } = event.data;
  try {
    await ready;
    self.postMessage({ id, ok: true, result: qa_call(method, request) });
  } catch (e) {
    self.postMessage({ id, ok: false, error: e instanceof Error ? e.message : String(e) });
  }
};
