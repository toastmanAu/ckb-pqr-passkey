#!/usr/bin/env bash
# Build every on-chain binary for ONE network into build/<label>/.
#   scripts/build-contracts.sh <label> <genesis-hash-hex>
# Each contract is built with its own `-p` so cargo cannot unify features across
# binaries. The forgeable fixture verifier is only built for the `test` and `devnet`
# labels and is never copied into a release directory.
set -euo pipefail
label="${1:?label (test|devnet|testnet)}"
domain="${2:?32-byte genesis hash hex}"
root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/build/$label"
target=riscv64imac-unknown-none-elf
mkdir -p "$out"
cd "$root"
contracts=(account-kernel verifier-mldsa verifier-slhdsa)
case "$label" in test|devnet) contracts+=(verifier-fixture) ;; esac
for c in "${contracts[@]}"; do
  QA_NETWORK_DOMAIN="$domain" cargo build --locked --release --target "$target" -p "$c"
  cp "target/$target/release/$c" "$out/$c"
done
rm -f "$out/verifier-fixture.release-guard"
case "$label" in test|devnet) ;; *) [ ! -e "$out/verifier-fixture" ] || { echo "fixture in release dir" >&2; exit 1; } ;; esac
echo "$domain" > "$out/NETWORK_DOMAIN"
( cd "$out" && sha256sum "${contracts[@]}" > SHA256SUMS && sha512sum "${contracts[@]}" > SHA512SUMS )
cat "$out/SHA256SUMS"
