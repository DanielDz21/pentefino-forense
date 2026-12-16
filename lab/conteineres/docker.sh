#!/bin/sh
# Prova das regras de contêiner num Docker isolado (Docker dentro de um
# contêiner, sem rede): coleta com a máquina limpa, cenários, coleta de novo.
#
# uso: docker.sh <binário pentefino para Linux> <pasta de saída>
# Imagens usadas (têm de estar no Docker local): docker:29-dind,
# nginx:1.29-alpine e alpine:3.22.
#
#   D1  contêiner privilegiado, com os processos e a raiz da máquina (T1611)
#   D2  fuga: de dentro do D1, um processo entra no espaço de montagem da máquina (T1611)
#   D3  programa novo em pasta oculta de um contêiner comum (T1105)
#   D4  contêiner com o soquete do Docker montado (T1610)
#   D5  contêiner com a capacidade SYS_ADMIN (T1611)
set -eu
BIN=$1; SAIDA=$2
M=pentefino-lab-dind
d() { docker exec -i "$M" docker "$@"; }
coletar() {
  docker exec "$M" sh -c "rm -rf /coleta && /usr/local/bin/pentefino coletar -caso $1 -responsavel laboratorio -perfil ${PERFIL:-completo} -saida /coleta" | tail -n 3
  rm -rf "$SAIDA/$2"; docker cp "$M:/coleta" "$SAIDA/$2" >/dev/null
}
mkdir -p "$SAIDA"
docker rm -f "$M" >/dev/null 2>&1 || true
docker run -d --privileged --network none --name "$M" docker:29-dind >/dev/null
trap 'docker rm -f "$M" >/dev/null 2>&1 || true' EXIT
i=0; until d info >/dev/null 2>&1; do i=$((i+1)); [ $i -lt 60 ] || { echo "o Docker isolado não subiu"; exit 1; }; sleep 1; done
for img in nginx:1.29-alpine alpine:3.22; do docker save --platform linux/amd64 "$img" | d load >/dev/null; done
docker cp "$BIN" "$M:/usr/local/bin/pentefino" >/dev/null
# Na imagem docker:dind o cliente fica em /usr/local/bin, fora das pastas de
# sistema de onde o coletor aceita chamar programas; numa instalação comum
# ele fica em /usr/bin.
docker exec "$M" ln -sf /usr/local/bin/docker /usr/bin/docker

d run -d --name site nginx:1.29-alpine >/dev/null
sleep 2
coletar LAB-DOCKER-LIMPO limpo

d run -d --name pentefino-lab-priv --privileged --pid host -v /:/maquina alpine:3.22 sleep 86400 >/dev/null
echo "ok  D1 contêiner pentefino-lab-priv privilegiado, com --pid host e a raiz montada"
d exec -d pentefino-lab-priv nsenter -t 1 -m -- sleep 86399
echo "ok  D2 processo do contêiner rodando no espaço de montagem da máquina (nsenter -t 1 -m)"
d exec site sh -c 'mkdir -p /tmp/.cache && cp /bin/busybox /tmp/.cache/kworker && chmod 755 /tmp/.cache/kworker'
echo "ok  D3 programa /tmp/.cache/kworker criado no contêiner site"
d run -d --name pentefino-lab-painel -v /var/run/docker.sock:/var/run/docker.sock alpine:3.22 sleep 86400 >/dev/null
echo "ok  D4 contêiner pentefino-lab-painel com o soquete do Docker"
d run -d --name pentefino-lab-cap --cap-add SYS_ADMIN alpine:3.22 sleep 86400 >/dev/null
echo "ok  D5 contêiner pentefino-lab-cap com a capacidade SYS_ADMIN"
sleep 2
coletar LAB-DOCKER-ATAQUE ataque
