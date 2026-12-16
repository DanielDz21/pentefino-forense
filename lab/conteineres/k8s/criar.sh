#!/bin/sh
# Cria o cluster de laboratório (kind, um nó, auditoria ligada) e carrega as
# imagens dos cenários. Nada é exposto para fora da máquina.
#
# uso: criar.sh <caminho do binário kind>
# Imagens usadas (têm de estar no Docker local): kindest/node:v1.37.0,
# nginx:1.29-alpine e alpine:3.22.
set -eu
KIND=$1
AQUI=$(cd "$(dirname "$0")" && pwd)
NOME=${NOME:-pentefino-lab}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
sed "s|AUDITORIA|$AQUI/auditoria.yaml|" "$AQUI/kind.yaml" > "$TMP/kind.yaml"
"$KIND" create cluster --name "$NOME" --image kindest/node:v1.37.0 --config "$TMP/kind.yaml" --kubeconfig "$TMP/kubeconfig" --wait 180s
for img in nginx:1.29-alpine alpine:3.22; do
  docker save --platform linux/amd64 "$img" | docker exec -i "$NOME-control-plane" ctr -n k8s.io images import --platform linux/amd64 - >/dev/null
  echo "imagem carregada no nó: $img"
done
# Uma aplicação comum, para a coleta da máquina limpa ter o que olhar.
k() { docker exec -i "$NOME-control-plane" kubectl --kubeconfig /etc/kubernetes/admin.conf "$@"; }
k create namespace loja >/dev/null
k -n loja run site --image=nginx:1.29-alpine --image-pull-policy=Never >/dev/null
k -n loja wait --for=condition=Ready pod/site --timeout=120s >/dev/null
echo "pod loja/site no ar"
