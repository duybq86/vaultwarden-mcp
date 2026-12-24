#!/usr/bin/env bash
# Collects the license texts of all crates that are linked into the program, for whoever gets it as a binary.
#   scripts/licenses.sh <new directory> [<target>]
set -euo pipefail
cd "$(dirname "$0")/.."
out=$1
mkdir -p "$out"
sources=${CARGO_HOME:-$HOME/.cargo}/registry/src
cargo tree --locked --package vaultwarden-mcp --edges normal --prefix none --format '{p}|{l}' ${2:+--target "$2"} |
  sed 's/ (\*)$//' | sort -u | while IFS='|' read -r crate license; do
  case $crate in *" ("*) continue ;; esac # in this repository
  name=${crate/ v/-}
  found=0
  for f in "$sources"/*/"$name"/{LICENSE,LICENCE,COPYING,COPYRIGHT,NOTICE,UNLICENSE,license}*; do
    [ -f "$f" ] || continue
    mkdir -p "$out/$name"
    cp "$f" "$out/$name/"
    found=1
  done
  [ "$found" = 1 ] && files="" || files=" (the package has no license file)"
  echo "$name: $license$files"
done >"$out/LIST"
test -s "$out/LIST"
