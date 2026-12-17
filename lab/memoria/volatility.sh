#!/bin/sh
# Roda o Volatility 3 sobre uma imagem bruta de memória do Linux gerada por
# lab/memoria/gerar.sh e deixa um JSON por plugin, para o
# lab/conferir_volatility.py.
#
# uso: volatility.sh <pasta do Volatility> <pacote .ddeb do kernel> <ram.bruta> <pasta de saída>
#
# O Volatility não lê memória de Linux sem a tabela de símbolos do kernel
# exato. Ela é montada aqui a partir do pacote de depuração do Ubuntu
# (linux-image-unsigned-<versão>-dbgsym, de ddebs.ubuntu.com, 1 a 2 GB), do
# qual só o vmlinux é extraído, com o dwarf2json
# (github.com/volatilityfoundation/dwarf2json), que precisa estar compilado em
# <pasta do Volatility>/linux/dwarf2json (CGO_ENABLED=0 go build). A tabela
# fica em <pasta do Volatility>/linux/<versão>.json.xz e o vmlinux é apagado.
# Por isso a imagem tem de ser de um kernel com pacote de depuração publicado:
# gere com NUCLEO=<versão> (ver gerar.sh).
#
# A pasta do Volatility é a mesma de lab/memoria/windows/volatility.sh, que
# instala o ambiente (venv/). Tudo roda em contêiner, sem rede.
set -eu
V=$(realpath "$1"); DDEB=$(realpath "$2"); IMG=$(realpath "$3"); mkdir -p "$4"; S=$(realpath "$4")
[ -x "$V/venv/bin/vol" ] || { echo "falta o ambiente do Volatility: rode antes lab/memoria/windows/volatility.sh"; exit 1; }
[ -x "$V/linux/dwarf2json" ] || { echo "falta $V/linux/dwarf2json"; exit 1; }
versao=$(basename "$DDEB" | sed 's/^linux-image-unsigned-\(.*\)-dbgsym_.*/\1/')
C="docker run --rm --network none -u $(id -u):$(id -g) -e HOME=/tmp"
if [ ! -s "$V/linux/$versao.json.xz" ]; then
  mkdir -p "$V/linux/tmp"
  $C -v "$DDEB:/p.ddeb:ro" -v "$V/linux:/l" ubuntu:24.04 sh -euc '
    dpkg-deb --fsys-tarfile /p.ddeb | tar -x -C /l/tmp --wildcards "*/boot/vmlinux-*"
    f=$(find /l/tmp -name "vmlinux-*" | head -1)
    /l/dwarf2json linux --elf "$f" > /l/tmp/isf.json'
  $C -v "$V/linux:/l" python:3.12-slim sh -euc 'xz -T0 -c /l/tmp/isf.json > /l/'"$versao"'.json.xz' 2>/dev/null \
    || $C -v "$V/linux:/l" python:3.12-slim python3 -I -c 'import lzma,shutil,sys; shutil.copyfileobj(open("/l/tmp/isf.json","rb"), lzma.open("/l/'"$versao"'.json.xz","wb"))'
  $C -v "$V/linux:/l" ubuntu:24.04 rm -rf /l/tmp
fi
PLUGINS="linux.pslist linux.psscan linux.lsmod linux.hidden_modules linux.proc.Maps linux.sockstat linux.malfind"
for p in $PLUGINS; do
  $C -v "$V/venv:/venv:ro" -v "$V/linux:/simbolos:ro" -v "$S:/saida" -v "$IMG:/img/ram:ro" python:3.12-slim \
    sh -c "/venv/bin/vol -q -r json -s /simbolos -f /img/ram $p > /saida/$p.json 2> /saida/$p.err" \
    && echo "$p: ok" || echo "$p: falhou (veja $S/$p.err)"
done
