# Bancada para gerar uma imagem de memória de teste: QEMU, um kernel de
# distribuição (com BTF) e o que entra no initramfs da máquina virtual.
# Uso em lab/memoria/gerar.sh. Não use fora do laboratório.
# A imagem de base escolhe o kernel: ubuntu:22.04 traz o 5.15, ubuntu:24.04 o 6.8.
ARG BASE=ubuntu:24.04
FROM ${BASE}
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      qemu-system-x86 linux-image-virtual linux-headers-virtual busybox-static cpio gcc libc6-dev make zstd xz-utils python3 >/dev/null \
 && rm -rf /var/lib/apt/lists/*
