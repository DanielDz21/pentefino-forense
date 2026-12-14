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
# LIMPA=1 instala a máquina sem o roteiro do logon e não copia a memória: é a
# máquina limpa do roteiro do laboratório (lab/vm).
#
# Na primeira vez a instalação leva de 10 a 20 minutos e deixa na
# pasta de trabalho o disco.qcow2 (uns 8 GB), que serve para as próximas. Na
# pasta de saída ficam ram.bruta (do tamanho da memória), referencia.txt e tela.ppm.
set -eu
aqui="$(cd "$(dirname "$0")" && pwd)"
iso="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
trabalho="$(mkdir -p "$2" && cd "$2" && pwd)"
saida="$(mkdir -p "$3" && cd "$3" && pwd)"
# a imagem só é montada de novo se faltar ou se RECONSTRUIR=1: o "docker build"
# consulta o registro a cada vez e para tudo quando ele não responde
if [ -n "${RECONSTRUIR:-}" ] || ! docker image inspect pentefino-memoria-win >/dev/null 2>&1; then
  docker build -q -t pentefino-memoria-win "$aqui" >/dev/null
fi
resposta=autounattend.xml
[ "${SISTEMA:-servidor}" = cliente ] && resposta=autounattend_cliente.xml
docker run --rm --device /dev/kvm -e MEM_MB="${MEM_MB:-2048}" -e LIMPA="${LIMPA:-}" -e RESPOSTA="$resposta" -e DISCO_GB="${DISCO_GB:-24}" -v "$aqui:/lab:ro" -v "$iso:/iso/windows.iso:ro" \
  -v "$trabalho:/trabalho" -v "$saida:/saida" pentefino-memoria-win sh -euc '
  python3 /lab/vm.py
  chown -R '"$(id -u):$(id -g)"' /saida /trabalho'
ls -la "$saida"
