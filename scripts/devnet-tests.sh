#!/usr/bin/env bash
# Full-node gates: build contracts for the dev chain's genesis and run tests/devnet
# against a real local ckb process. Extra args go to the test binary.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
"$root/scripts/fetch-ckb.sh" >/dev/null
ckb="${CKB_BIN:-$HOME/.cache/qa-ckb/ckb_v0.210.0_x86_64-unknown-linux-gnu/ckb}"
# The dev genesis hash depends on the --ba-arg and --genesis-message given to `ckb init`;
# the harness uses exactly these (tests/devnet/src/lib.rs).
probe="$(mktemp -d)"; trap 'rm -rf "$probe"' EXIT
( cd "$probe" && "$ckb" init --chain dev --ba-arg 0xc8328aabcd9b9e8e64fbc566c4385c3bdeb219d7 \
    --genesis-message ckb-quantum-account-devnet-v0.8.1 >/dev/null )
genesis="$(cd "$probe" && "$ckb" list-hashes | awk '/^\[ckb_dev\]/{f=1} f&&/^genesis/{gsub(/[" ]|0x/,"",$3); print $3; exit}')"
[ ${#genesis} -eq 64 ] || { echo "could not read dev genesis hash" >&2; exit 1; }
cd "$root"
if [ "$(cat build/devnet/NETWORK_DOMAIN 2>/dev/null)" != "$genesis" ] || \
   [ -n "$(find contracts crates/protocol crates/verifier-rt -newer build/devnet/NETWORK_DOMAIN -type f -not -path '*/target/*' | head -1)" ]; then
  scripts/build-contracts.sh devnet "$genesis" >/dev/null
fi
cargo test --release -p qa-devnet-tests -- --ignored --nocapture "$@"
