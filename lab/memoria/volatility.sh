#!/bin/sh
# Roda o Volatility 3 sobre uma imagem bruta de memória do Linux gerada por
# lab/memoria/gerar.sh e deixa um JSON por plugin, para o
# lab/conferir_volatility.py.
#
# uso: volatility.sh <pasta do Volatility> <pacote .ddeb do kernel> <ram.bruta> <pasta de saída> [regras.yar]
#
# Com o arquivo de regras roda também o linux.vmayarascan (YARA por processo).
# Se a tabela de símbolos da versão já existe, o pacote não é aberto: basta o
# nome dele.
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
# No kernel 7.0 os plugins de módulos do Volatility 2.28.2 param num campo que
# a struct taint_flag não tem mais; eles são rodados de novo com um remendo de
# uma linha (ver abaixo), e isso fica escrito em <plugin>.remendo.
#
# A pasta do Volatility é a mesma de lab/memoria/windows/volatility.sh, que
# instala o ambiente (venv/). Tudo roda em contêiner, sem rede.
set -eu
V=$(realpath "$1"); DDEB=$(realpath -m "$2"); IMG=$(realpath "$3"); mkdir -p "$4"; S=$(realpath "$4")
YAR=""; [ -n "${5:-}" ] && YAR=$(realpath "$5")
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
U=lib/python3.12/site-packages/volatility3/framework/symbols/linux/utilities/tainting.py
rm -f "$S"/*.remendo
if [ -n "$YAR" ]; then
  $C -v "$V/venv:/venv:ro" -v "$V/linux:/simbolos:ro" -v "$S:/saida" -v "$IMG:/img/ram:ro" -v "$YAR:/regras.yar:ro" python:3.12-slim \
    sh -c "/venv/bin/vol -q -r json -s /simbolos -f /img/ram linux.vmayarascan --yara-file /regras.yar > /saida/linux.vmayarascan.json 2> /saida/linux.vmayarascan.err" \
    && echo "linux.vmayarascan: ok" || echo "linux.vmayarascan: falhou (veja $S/linux.vmayarascan.err)"
fi
for p in $PLUGINS; do
  if $C -v "$V/venv:/venv:ro" -v "$V/linux:/simbolos:ro" -v "$S:/saida" -v "$IMG:/img/ram:ro" python:3.12-slim \
    sh -c "/venv/bin/vol -q -r json -s /simbolos -f /img/ram $p > /saida/$p.json 2> /saida/$p.err"; then
    echo "$p: ok"
  elif grep -q 'taint_flag.module' "$S/$p.err"; then
    # Kernel 7.0: a struct taint_flag perdeu o campo "module" e o Volatility
    # 2.28.2 para ao montar a coluna Taints. O remendo, de uma linha e só
    # nessa coluna, é montado por cima do arquivo no contêiner; o Volatility
    # instalado não muda. O uso fica registrado em <plugin>.remendo.
    sed '/def _module_flags_taint_post_4_10_rc1/,/return taints_string/ s/if is_module and not taint_flag.module:/if is_module and taint_flag.has_member("module") and not taint_flag.module:/' "$V/venv/$U" > "$S/tainting.py"
    $C -v "$V/venv:/venv:ro" -v "$S/tainting.py:/venv/${U}:ro" -v "$V/linux:/simbolos:ro" -v "$S:/saida" -v "$IMG:/img/ram:ro" python:3.12-slim \
      sh -c "/venv/bin/vol -q -r json -s /simbolos -f /img/ram $p > /saida/$p.json 2> /saida/$p.err" \
      && { echo "taint_flag.module" > "$S/$p.remendo"; echo "$p: ok, com o remendo da coluna Taints"; } \
      || echo "$p: falhou mesmo com o remendo (veja $S/$p.err)"
  else
    echo "$p: falhou (veja $S/$p.err)"
  fi
done
rm -f "$S/tainting.py"
