#!/bin/sh
# Monta a pasta de entrada para rodar os testes do Go dentro do Windows
# (lab/vm/tarefas/gotest.cmd): o código como está na árvore de trabalho, com as
# dependências em vendor/, num fonte.zip, mais o Go para Windows.
#
#   lab/vm/preparar_gotest.sh <go1.x.y.windows-amd64.zip> <pasta de entrada>
#   DESCARTAR=1 TECLAS=1 MEM_MB=4096 lab/vm/rodar.sh <trabalho> <pasta de entrada> <saída>
#
# O zip do Go vem de https://go.dev/dl/ (confira o SHA-256 publicado lá); a
# versão deve ser a da linha "toolchain" do go.mod.
set -eu
raiz="$(cd "$(dirname "$0")/../.." && pwd)"
gozip="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
entrada="$(mkdir -p "$2" && cd "$2" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
(cd "$raiz" && git ls-files -co --exclude-standard -z | tar --null -T - -cf - 2>/dev/null) | tar -xf - -C "$tmp"
(cd "$tmp" && go mod vendor)
rm -f "$entrada/fonte.zip"
(cd "$tmp" && python3 -c 'import shutil,sys; shutil.make_archive(sys.argv[1], "zip", ".")' "$entrada/fonte")
cp "$gozip" "$entrada/go.zip"
cp "$raiz/lab/vm/tarefas/gotest.cmd" "$entrada/tarefa.cmd"
ls -la "$entrada"
