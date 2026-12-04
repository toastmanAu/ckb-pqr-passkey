#!/usr/bin/env bash
# Build every on-chain binary for ONE network into build/<label>/.
#   scripts/build-contracts.sh <label> <genesis-hash-hex>
# Each binary is its own cargo invocation so features cannot unify across binaries.
# Verifier adapters are built once per parameter set: an authenticator then commits to
# only the code it runs, and the kernel hashes far fewer bytes.
# The forgeable fixture verifier is built only for `test` and `devnet`.
set -euo pipefail
label="${1:?label (test|devnet|testnet)}"
domain="${2:?32-byte genesis hash hex}"
root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/build/$label"
target=riscv64imac-unknown-none-elf
# Panic locations embed source paths. Map the two host-specific prefixes to fixed names
# so the binaries, and therefore their code hashes, do not depend on who built them.
# (Appended to the flags in .cargo/config.toml: cargo joins array values.)
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
rm -rf "$out"; mkdir -p "$out"
cd "$root"

build() { # <package> <output name> [features]
  local pkg="$1" name="$2" feats="${3:-}"
  QA_NETWORK_DOMAIN="$domain" cargo build --locked --release --target "$target" -p "$pkg" \
    --config "target.$target.rustflags=['--remap-path-prefix=$cargo_home=/cargo','--remap-path-prefix=$root=/src']" \
    ${feats:+--no-default-features --features "$feats"}
  cp "${CARGO_TARGET_DIR:-target}/$target/release/$pkg" "$out/$name"
}

build account-kernel account-kernel
for p in mldsa44 mldsa65 mldsa87; do build verifier-mldsa "verifier-$p" "$p"; done
for s in sha2-128s sha2-128f sha2-192s sha2-192f sha2-256s sha2-256f \
         shake-128s shake-128f shake-192s shake-192f shake-256s shake-256f; do
  build verifier-slhdsa "verifier-slhdsa-$s" "$s"
done
case "$label" in
  test|devnet) build verifier-fixture verifier-fixture ;;
  *) [ ! -e "$out/verifier-fixture" ] || { echo "fixture verifier in a release dir" >&2; exit 1; } ;;
esac
echo "$domain" > "$out/NETWORK_DOMAIN"
( cd "$out" && sha256sum account-kernel verifier-* > SHA256SUMS && sha512sum account-kernel verifier-* > SHA512SUMS )
ls -l "$out" | awk 'NR>1{printf "%8d %s\n",$5,$9}'
