#!/usr/bin/env bash
# Fetch the NIST ACVP ML-DSA / SLH-DSA vector files (about 84 MB, not committed) at a
# pinned commit of usnistgov/ACVP-Server and check their SHA-256.
#   scripts/fetch-acvp.sh            -> ~/.cache/qa-acvp (or $QA_ACVP_DIR)
set -euo pipefail
commit=c719d09ba78c58c8a2083f0967c23fafb2e088bc
dir="${QA_ACVP_DIR:-$HOME/.cache/qa-acvp}"
base="https://raw.githubusercontent.com/usnistgov/ACVP-Server/$commit/gen-val/json-files"
mkdir -p "$dir"; cd "$dir"
sums='d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c  ML-DSA-keyGen-FIPS204.json
ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6  ML-DSA-sigGen-FIPS204.json
4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a  ML-DSA-sigVer-FIPS204.json
37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592  SLH-DSA-keyGen-FIPS205.json
88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347  SLH-DSA-sigGen-FIPS205.json
fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0  SLH-DSA-sigVer-FIPS205.json'
while read -r _ name; do
  [ -s "$name" ] || curl -sfL --max-time 600 -o "$name" "$base/${name%.json}/internalProjection.json"
done <<<"$sums"
sha256sum -c <<<"$sums"
echo "$dir"
