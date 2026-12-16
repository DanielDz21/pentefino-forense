#!/bin/sh
# Gera os binários de Windows e Linux em dist/, o SBOM, os pacotes de
# instalação e os SHA-256.
#
# O build é reproduzível: o mesmo commit, com a versão do Go fixada no go.mod
# (linha "toolchain"), gera binários idênticos byte a byte em qualquer máquina
# e em qualquer pasta. Para isso: sem cgo, sem caminhos locais (-trimpath), sem
# identificador de build (-buildid=) e sem os dados do git (-buildvcs=false),
# que mudariam com o estado da pasta de trabalho.
#
#   ./build.sh v1.0.0            # compila
#   ./build.sh v1.0.0 conferir   # compila e compara com dist/SHA256SUMS de outro build
set -eu
VERSION="${1:-$(git describe --tags --always 2>/dev/null || echo dev)}"
SAIDA="${SAIDA:-dist}"
export CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN="${GOTOOLCHAIN:-$(sed -n 's/^toolchain //p' go.mod | tr -d '\r')}"
mkdir -p "$SAIDA"
bins=""
for target in windows/amd64 windows/arm64 linux/amd64 linux/arm64; do
  os="${target%/*}"; arch="${target#*/}"
  ext=""; [ "$os" = windows ] && ext=".exe"
  out="$SAIDA/pentefino_${os}_${arch}${ext}"
  GOOS="$os" GOARCH="$arch" go build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X main.version=${VERSION}" -o "$out" ./cmd/pentefino
  echo "gerado $out"
  bins="$bins $out"
done
# SBOM (CycloneDX) com as dependências que de fato entraram em cada binário
GOOS= GOARCH= go run ./cmd/sbom -versao "$VERSION" $bins > "$SAIDA/pentefino-forense.cdx.json"
echo "gerado $SAIDA/pentefino-forense.cdx.json"
# Pacotes de instalação (.deb, .rpm, imagem da central) e manifestos do winget,
# do Scoop e do Homebrew, montados a partir dos binários acima
GOOS= GOARCH= go run ./cmd/pacotes -versao "$VERSION" -saida "$SAIDA"
# No Windows (Git Bash) o sha256sum marca o modo binário com "*": o arquivo sai igual nos dois sistemas.
(cd "$SAIDA" && sha256sum pentefino_* pentefino-forense.cdx.json pentefino-forense*.deb pentefino-forense*.rpm pentefino-central_* DanielDz21.PentefinoForense*.yaml scoop_pentefino.json homebrew_pentefino-forense.rb | sed 's/ \*/  /' > SHA256SUMS)
cat "$SAIDA/SHA256SUMS"
