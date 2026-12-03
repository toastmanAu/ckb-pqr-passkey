#!/usr/bin/env bash
# Download the pinned CKB release used by the full-node tests and verify its SHA-256.
set -euo pipefail
version=0.210.0
name="ckb_v${version}_x86_64-unknown-linux-gnu"
sha256=68a94c191109bae172f8dcb71828dbdf0383e2c314e0658743db217472b27bdf
dest="${HOME}/.cache/qa-ckb"
mkdir -p "$dest"; cd "$dest"
if [ ! -x "$name/ckb" ]; then
  curl -fsSL -o "$name.tar.gz" "https://github.com/nervosnetwork/ckb/releases/download/v${version}/${name}.tar.gz"
  echo "$sha256  $name.tar.gz" | sha256sum -c -
  tar -xzf "$name.tar.gz"
fi
"$dest/$name/ckb" --version
