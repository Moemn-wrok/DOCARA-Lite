#!/bin/sh
# DOCARA-Lite — Multi-Architecture Cross-Compiler (Linux / macOS)
# Copyright (c) 2026 Dr. Ahmed Reda Abdella (https://github.com/DrAhmedReda/DOCARA-Lite)
set -e

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/dist"
mkdir -p "$DIST"

build_pair() {
  TAG="$1"
  ARCH="$2"
  ARM="$3"
  MIPS="$4"
  echo " -> Building target: $TAG (linux/$ARCH)..."
  (cd "$ROOT/portal" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" GOARM="$ARM" GOMIPS="$MIPS" go build -trimpath -ldflags="-s -w" -o "$DIST/docara_portal_$TAG" .)
  (cd "$ROOT/vault"  && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" GOARM="$ARM" GOMIPS="$MIPS" go build -trimpath -ldflags="-s -w" -o "$DIST/docara_vault_$TAG" .)
}

echo "=== Building DOCARA-Lite v7.5.0-public ==="
build_pair "armv5"  "arm"    "5" ""
build_pair "armv7"  "arm"    "7" ""
build_pair "arm64"  "arm64"  ""  ""
build_pair "mips"   "mips"   ""  "softfloat"
build_pair "mipsle" "mipsle" ""  "softfloat"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$DIST" && sha256sum docara_* > SHA256SUMS.txt)
elif command -v shasum >/dev/null 2>&1; then
  (cd "$DIST" && shasum -a 256 docara_* > SHA256SUMS.txt)
else
  echo "WARNING: Neither sha256sum nor shasum found; skipping SHA256SUMS.txt" >&2
fi
echo "=== Done! Files saved in $DIST ==="
ls -lh "$DIST"
