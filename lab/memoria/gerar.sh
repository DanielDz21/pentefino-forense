#!/bin/sh
# Gera uma imagem de memória de teste com processos conhecidos, para o leitor
# de memória (internal/artefatos/memoria). Precisa de Docker; usa /dev/kvm se
# houver.
#
#   lab/memoria/gerar.sh <pasta de saída> [MB de memória, padrão 256]
#
# Variáveis: BASE (imagem Ubuntu de onde vem o kernel, padrão ubuntu:24.04),
# SEM_KVM=1 (emula o processador, com paginação de 5 níveis; bem mais lento),
# KERNEL_ARGS (parâmetros a mais para o kernel), DISCO=ide (para kernel sem o
# driver virtio de disco embutido, como o 5.15 do Ubuntu 22.04).
#
# Na pasta de saída ficam: ram.bruta (memória física a partir do endereço 0),
# ref.tar (BTF, kallsyms, processos e mapas vistos de dentro da máquina, no
# mesmo instante) e kernel.txt.
set -eu
aqui="$(cd "$(dirname "$0")" && pwd)"
saida="$(mkdir -p "$1" && cd "$1" && pwd)"
base="${BASE:-ubuntu:24.04}"
imagem="pentefino-memoria-$(echo "$base" | tr -c 'a-z0-9\n' '-')"
docker build -q --build-arg BASE="$base" -t "$imagem" "$aqui" >/dev/null
kvm=""; [ -w /dev/kvm ] && [ -z "${SEM_KVM:-}" ] && kvm="--device /dev/kvm"
docker run --rm $kvm -e MEM_MB="${2:-256}" -e KERNEL_ARGS="${KERNEL_ARGS:-}" -e DISCO="${DISCO:-virtio}" -v "$aqui:/lab:ro" -v "$saida:/saida" "$imagem" sh -euc '
  mkdir -p /tmp/raiz/bin /tmp/raiz/proc /tmp/raiz/sys /tmp/raiz/dev /tmp/raiz/tmp
  cp /bin/busybox /tmp/raiz/bin/busybox
  gcc -static -O1 -o /tmp/raiz/bin/alvo /lab/alvo.c
  cp /lab/init /tmp/raiz/init && chmod +x /tmp/raiz/init
  (cd /tmp/raiz && find . | cpio -o -H newc 2>/dev/null | gzip > /tmp/initramfs.cpio.gz)
  python3 /lab/vm.py
  chown -R '"$(id -u):$(id -g)"' /saida'
ls -la "$saida"
