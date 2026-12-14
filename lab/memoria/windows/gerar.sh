#!/bin/sh
# Gera uma imagem de memória de teste do Windows, com processos conhecidos, para
# o leitor de memória (internal/artefatos/memoria). Precisa de Docker e de
# /dev/kvm.
#
#   lab/memoria/windows/gerar.sh <ISO de avaliação do Windows> <pasta de trabalho> <pasta de saída>
#
# O ISO vem do centro de avaliação da Microsoft. Para o Windows Server 2022
# (SERVER_EVAL_x64FRE_en-us.iso, 4,7 GB) não é preciso mais nada. Para o
# Windows 10 e o 11 Enterprise de avaliação (uns 5 GB cada), use
# SISTEMA=cliente, que troca o arquivo de resposta da instalação, e dê 4 GB de
# memória ao Windows 11 (MEM_MB=4096). Uma pasta de trabalho por sistema.
#
# Na primeira vez a instalação leva de 10 a 20 minutos e deixa na
# pasta de trabalho o disco.qcow2 (uns 8 GB), que serve para as próximas. Na
# pasta de saída ficam ram.bruta (do tamanho da memória), referencia.txt e tela.ppm.
set -eu
aqui="$(cd "$(dirname "$0")" && pwd)"
iso="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
trabalho="$(mkdir -p "$2" && cd "$2" && pwd)"
saida="$(mkdir -p "$3" && cd "$3" && pwd)"
docker build -q -t pentefino-memoria-win "$aqui" >/dev/null
resposta=autounattend.xml
[ "${SISTEMA:-servidor}" = cliente ] && resposta=autounattend_cliente.xml
docker run --rm --device /dev/kvm -e MEM_MB="${MEM_MB:-2048}" -e RESPOSTA="$resposta" -e DISCO_GB="${DISCO_GB:-24}" -v "$aqui:/lab:ro" -v "$iso:/iso/windows.iso:ro" \
  -v "$trabalho:/trabalho" -v "$saida:/saida" pentefino-memoria-win sh -euc '
  python3 /lab/vm.py
  chown -R '"$(id -u):$(id -g)"' /saida /trabalho'
ls -la "$saida"
