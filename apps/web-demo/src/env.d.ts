/// <reference types="vite/client" />
declare const __BUILD_ID__: string;
declare const __QA_DEVNET__: boolean;
declare const __QA_MANIFEST__: import("@ckb-quantum-account/sdk").ManifestJson;

interface ImportMetaEnv {
  readonly VITE_QA_ALLOW_DEVNET?: string;
  readonly VITE_QA_DEVNET_MANIFEST_URL?: string;
  readonly VITE_QA_DEVNET_FUNDER_KEY?: string;
  readonly VITE_QA_DEVNET_FUNDER_KEY_URL?: string;
}

declare module "@ckb-quantum-account/sdk/wasm/qa_wasm.js" {
  export default function init(input?: { module_or_path: string | URL | Request | Response | BufferSource }): Promise<unknown>;
  export function qa_call(method: string, request: string): string;
}
