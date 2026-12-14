#!/bin/sh
# Gera uma imagem de memória de teste do Windows, com processos conhecidos, para
# o leitor de memória (internal/artefatos/memoria). Precisa de Docker e de
# /dev/kvm.
#
#   lab/memoria/windows/gerar.sh <ISO do Windows Server 2022 de avaliação> <pasta de trabalho> <pasta de saída>
#
# O ISO vem do centro de avaliação da Microsoft (SERVER_EVAL_x64FRE_en-us.iso,
# 4,7 GB). Na primeira vez a instalação leva de 10 a 20 minutos e deixa na
# pasta de trabalho o disco.qcow2 (uns 8 GB), que serve para as próximas. Na
# pasta de saída ficam ram.bruta (2 GB), referencia.txt e tela.ppm.
set -eu
aqui="$(cd "$(dirname "$0")" && pwd)"
iso="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
trabalho="$(mkdir -p "$2" && cd "$2" && pwd)"
saida="$(mkdir -p "$3" && cd "$3" && pwd)"
docker build -q -t pentefino-memoria-win "$aqui" >/dev/null
docker run --rm --device /dev/kvm -e MEM_MB="${MEM_MB:-2048}" -v "$aqui:/lab:ro" -v "$iso:/iso/windows.iso:ro" \
  -v "$trabalho:/trabalho" -v "$saida:/saida" pentefino-memoria-win sh -euc '
  python3 /lab/vm.py
  chown -R '"$(id -u):$(id -g)"' /saida /trabalho'
ls -la "$saida"
