#!/usr/bin/env bash
# Build the browser WASM module into packages/account-sdk/wasm (ES module, no bundler
# assumptions, single-threaded).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root/crates/wasm"
wasm-pack build --release --target web --no-pack --out-dir "$root/packages/account-sdk/wasm" --out-name qa_wasm
rm -f "$root/packages/account-sdk/wasm/.gitignore"
( cd "$root/packages/account-sdk/wasm" && sha256sum qa_wasm_bg.wasm > qa_wasm_bg.wasm.sha256 && ls -l )
