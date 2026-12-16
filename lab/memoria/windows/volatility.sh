#!/bin/sh
# Roda o Volatility 3 sobre uma imagem bruta de memória do Windows e deixa um
# JSON por plugin, para o lab/conferir_volatility.py.
#
# uso: volatility.sh <pasta do Volatility> <imagem (ram.bruta ou ram.raw)> <pasta de saída> [regras.yar]
#
# A pasta do Volatility guarda os pacotes baixados (wheels/), o ambiente
# instalado (venv/) e as tabelas de símbolos que ele monta. Na primeira vez
# baixa do pypi.org o volatility3 2.28.2, o pefile, o yara-python e o capstone
# (uns 6 MB) e, para cada kernel novo, o ntkrnlmp.pdb do servidor de símbolos
# da Microsoft (só a identificação do kernel é enviada). Tudo roda em
# contêiner (python:3.12-slim), com a imagem montada só para leitura.
set -eu
V=$(realpath "$1"); IMG=$(realpath "$2"); mkdir -p "$3"; S=$(realpath "$3"); REGRAS=${4:-}
C="docker run --rm -u $(id -u):$(id -g) -e HOME=/tmp"
mkdir -p "$V/wheels" "$V/venv"
if [ ! -x "$V/venv/bin/vol" ]; then
  $C -v "$V/wheels:/w" python:3.12-slim pip download -q --no-deps -d /w \
    volatility3==2.28.2 pefile==2024.8.26 yara-python==4.5.4 capstone==5.0.9
  $C --network none -v "$V/wheels:/w:ro" -v "$V/venv:/venv" python:3.12-slim sh -c \
    "python -I -m venv /venv && /venv/bin/pip install -q --no-index --find-links /w volatility3 pefile yara-python capstone"
fi
PLUGINS="windows.pslist windows.psscan windows.modules windows.modscan windows.vadinfo windows.malfind"
YARA=""
if [ -n "$REGRAS" ]; then
  cp "$REGRAS" "$S/regras.yar"
  YARA="windows.vadyarascan"
fi
# o venv fica gravável: é nele que o Volatility guarda as tabelas de símbolos
for p in $PLUGINS $YARA; do
  extra=""
  [ "$p" = windows.vadyarascan ] && extra="--yara-file /saida/regras.yar"
  $C -v "$V/venv:/venv" -v "$S:/saida" -v "$IMG:/img/ram:ro" python:3.12-slim \
    sh -c "/venv/bin/vol -q -r json -f /img/ram $p $extra > /saida/$p.json 2> /saida/$p.err" \
    && echo "$p: ok" || { echo "$p: falhou (veja $S/$p.err)"; exit 1; }
done
