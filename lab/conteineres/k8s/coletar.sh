#!/bin/sh
# Roda uma coleta de verdade dentro do nó do cluster de laboratório e traz o
# pacote e a análise.
#
# uso: coletar.sh <binário pentefino para Linux> <caso> <pasta de saída>
set -eu
BIN=$1; CASO=$2; SAIDA=$3
NO=${NOME:-pentefino-lab}-control-plane
docker cp "$BIN" "$NO:/usr/local/bin/pentefino" >/dev/null
docker exec "$NO" sh -c "rm -rf /coleta && pentefino coletar -caso $CASO -responsavel laboratorio -perfil ${PERFIL:-completo} -saida /coleta" | tail -n 4
rm -rf "$SAIDA"; mkdir -p "$(dirname "$SAIDA")"
docker cp "$NO:/coleta" "$SAIDA" >/dev/null
echo "coleta em $SAIDA"
