#!/bin/sh
# Confere os pacotes de uma release com as ferramentas de verdade, em
# contêineres sem rede: instala, executa, verifica e remove o .deb (Ubuntu) e
# o .rpm (Rocky Linux), e carrega e executa a imagem da central.
#
# uso: conferir.sh <pasta do build.sh> <versão>      (ex.: conferir.sh dist v1.0.0)
# Imagens usadas (têm de estar no Docker local): ubuntu:24.04 e rockylinux:9-minimal.
set -eu
D=$(cd "$1" && pwd); V=$2; N=${V#v}
(cd "$D" && sha256sum -c SHA256SUMS --quiet) && echo "ok  SHA256SUMS confere"
soma=$(grep ' pentefino_linux_amd64$' "$D/SHA256SUMS" | cut -d' ' -f1)

docker run --rm --network none -v "$D":/p:ro ubuntu:24.04 sh -ec "
  dpkg -i /p/pentefino-forense_${N}_amd64.deb >/dev/null
  pentefino versao | grep -q '$V'
  echo '$soma  /usr/bin/pentefino' | sha256sum -c --quiet
  dpkg -r pentefino-forense >/dev/null
  test ! -e /usr/bin/pentefino"
echo "ok  .deb: instalado, executado, binário igual ao da release, removido"

docker run --rm --network none -v "$D":/p:ro rockylinux:9-minimal sh -ec "
  rpm -K /p/pentefino-forense-${N}-1.x86_64.rpm /p/pentefino-forense-${N}-1.aarch64.rpm >/dev/null
  rpm -i /p/pentefino-forense-${N}-1.x86_64.rpm
  pentefino versao | grep -q '$V'
  echo '$soma  /usr/bin/pentefino' | sha256sum -c --quiet
  rpm -V pentefino-forense
  rpm -e pentefino-forense
  test ! -e /usr/bin/pentefino"
echo "ok  .rpm: resumos conferidos, instalado, executado, verificado (rpm -V), removido"

docker load -q -i "$D/pentefino-central_${V}_linux_amd64.oci.tar" >/dev/null
trap 'docker rm -f pentefino-lab-central >/dev/null 2>&1; docker rmi "pentefino-central:$V" >/dev/null 2>&1' EXIT
docker run -d --name pentefino-lab-central --network none "pentefino-central:$V" >/dev/null
sleep 3
docker logs pentefino-lab-central 2>&1 | grep -q 'vigiando /srv/pentefino/entrada'
test "$(docker inspect pentefino-lab-central --format '{{.State.Status}} {{.Config.User}}')" = "running 65532:65532"
echo "ok  imagem da central: carregada, em execução com o usuário 65532"
echo APROVADO
