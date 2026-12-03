#!/usr/bin/env bash
# Regenerate benchmarks/raw/*.txt from real runs: CKB-VM (ckb-testtool), a real ckb
# node (dev chain), and native signing timings. benchmarks/README.md quotes these files.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"; cd "$root"
out=benchmarks/raw; mkdir -p "$out"
{
  echo "# $(date -u +%Y-%m-%dT%H:%M:%SZ) commit $(git rev-parse HEAD)$(git diff --quiet || echo ' (dirty)')"
  echo "# $(rustc --version); $(uname -srm); $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs)"
} > "$out/ENVIRONMENT.txt"
cargo test --release -p qa-vm-tests --test pq_real --test cost_probe --test lifecycle --test spawn -- --nocapture --test-threads=1 2>/dev/null \
  | grep -oE "(BENCH|PROBE|fixture (genesis|spend|rotate)|16-proof).*" > "$out/vm.txt"
scripts/devnet-tests.sh --test-threads=1 2>/dev/null | grep -E "^(NODE|deployed|create:|spend:|rotate:|policy upgrade|finalize:)" > "$out/node.txt"
cargo test --release -p qa-host --test timing -- --ignored --nocapture 2>/dev/null | grep "^TIMING" > "$out/native-timing.txt"
( cd build/devnet && ls -l account-kernel verifier-* | awk '{printf "%8d %s\n",$5,$9}' ) > "$out/binary-sizes.txt"
head -50 "$out"/*.txt
