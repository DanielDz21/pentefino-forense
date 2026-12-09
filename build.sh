#!/bin/sh
# Gera os binários de Windows e Linux em dist/ com os respectivos SHA-256.
set -eu
VERSION="${1:-$(git describe --tags --always 2>/dev/null || echo dev)}"
mkdir -p dist
for target in windows/amd64 windows/arm64 linux/amd64 linux/arm64; do
  os="${target%/*}"; arch="${target#*/}"
  ext=""; [ "$os" = windows ] && ext=".exe"
  out="dist/triagem_${os}_${arch}${ext}"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o "$out" ./cmd/triagem
  echo "gerado $out"
done
(cd dist && sha256sum triagem_* > SHA256SUMS)
cat dist/SHA256SUMS
