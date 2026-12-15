#!/bin/sh
# Monta a pasta de entrada da conferência com as ferramentas de Eric Zimmerman.
#
#   lab/vm/preparar_conferencia.sh <pasta com os zips> <pasta de entrada>
#
# A pasta dos zips tem PECmd.zip, AppCompatCacheParser.zip, AmcacheParser.zip,
# EvtxECmd.zip, MFTECmd.zip, LECmd.zip, JLECmd.zip e SrumECmd.zip (de
# download.ericzimmermanstools.com/net9) e dotnet-runtime-win-x64.zip (runtime
# do .NET 10, da Microsoft: as ferramentas da pasta net9 passaram a pedir o 10). Os zips só são abertos dentro da máquina virtual.
set -eu
aqui="$(cd "$(dirname "$0")" && pwd)"
zips="$(cd "$1" && pwd)"
ent="$(mkdir -p "$2" && cd "$2" && pwd)"
mkdir -p "$ent/ez"
for t in PECmd AppCompatCacheParser AmcacheParser EvtxECmd MFTECmd LECmd JLECmd SrumECmd; do
  cp "$zips/$t.zip" "$ent/ez/"
done
cp "$zips/dotnet-runtime-win-x64.zip" "$ent/dotnet.zip"
cp "$aqui/tarefas/conferencia.cmd" "$ent/tarefa.cmd"
cp "$aqui/tarefas/conferencia.ps1" "$ent/"
(cd "$aqui/../.." && GOOS=windows GOARCH=amd64 go build -o "$ent/pentefino.exe" ./cmd/pentefino)
echo "entrada pronta em $ent"
