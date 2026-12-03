#!/usr/bin/env bash
# Browser end-to-end tests: starts a local dev chain, builds both variants of the web
# app, runs the SDK and Playwright suites against it, stops the chain.
# Needs build/devnet (scripts/build-contracts.sh) and, once,
# `pnpm --filter web-demo exec playwright install chromium`.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="$(mktemp -d)"
cargo build --release -p qa-devnet-tests --bin qa-devnet
QA_DEVNET_RPC_PORT=18114 target/release/qa-devnet "$OUT" >"$OUT.log" 2>&1 &
trap 'touch "$OUT/stop"; wait || true; rm -rf "$OUT" "$OUT.log"' EXIT
for _ in $(seq 1 120); do [ -f "$OUT/manifest.json" ] && break; sleep 1; done
[ -f "$OUT/manifest.json" ] || { cat "$OUT.log"; exit 1; }
cd apps/web-demo
pnpm build
VITE_QA_DEVNET_MANIFEST_URL=./devnet/manifest.json \
  VITE_QA_DEVNET_FUNDER_KEY_URL=./devnet/funder.key pnpm build:devnet
mkdir -p dist-devnet/devnet
cp "$OUT/manifest.json" "$OUT/funder.key" dist-devnet/devnet/
QA_DEVNET_DIR="$OUT" pnpm test:devnet
pnpm exec playwright test "$@"
