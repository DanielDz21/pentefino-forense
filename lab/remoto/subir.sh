#!/bin/sh
# Sobe N máquinas de laboratório (contêineres com SSH) para testar o
# "pentefino remoto" e grava a lista de alvos e a chave em lab/remoto/tmp/.
#
#   lab/remoto/subir.sh 5        sobe pentefino-alvo-1..5 nas portas 2201..2205
#   lab/remoto/subir.sh parar    remove as máquinas
set -eu
aqui="$(cd "$(dirname "$0")" && pwd)"
tmp="$aqui/tmp"
if [ "${1:-}" = parar ]; then
  docker ps -aq --filter name=pentefino-alvo- | xargs -r docker rm -f >/dev/null
  rm -rf "$tmp"
  echo "máquinas removidas"
  exit 0
fi
n="${1:-5}"
mkdir -p "$tmp"
[ -f "$tmp/chave" ] || ssh-keygen -q -t ed25519 -N "" -C pentefino-lab -f "$tmp/chave"
docker build -q -t pentefino-alvo "$aqui" >/dev/null
: > "$tmp/alvos.txt"
i=1
while [ "$i" -le "$n" ]; do
  docker rm -f "pentefino-alvo-$i" >/dev/null 2>&1 || true
  docker run -d --name "pentefino-alvo-$i" --hostname "alvo-$i" -p "127.0.0.1:$((2200 + i)):22" \
    -e CHAVE_PUBLICA="$(cat "$tmp/chave.pub")" pentefino-alvo >/dev/null
  echo "analista@127.0.0.1:$((2200 + i))   # alvo-$i" >> "$tmp/alvos.txt"
  i=$((i + 1))
done
# espera o SSH responder em todas
i=1
while [ "$i" -le "$n" ]; do
  t=0
  until ssh-keyscan -T 2 -p "$((2200 + i))" 127.0.0.1 2>/dev/null | grep -q ssh-; do
    t=$((t + 1)); [ "$t" -lt 30 ] || { echo "alvo-$i não respondeu"; exit 1; }
    sleep 1
  done
  i=$((i + 1))
done
echo "$n máquina(s) no ar; alvos em $tmp/alvos.txt, chave em $tmp/chave"
