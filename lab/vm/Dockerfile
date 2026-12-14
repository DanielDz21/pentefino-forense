# Bancada das máquinas virtuais Windows do laboratório: QEMU, o que monta o
# disco de entrada (ISO) e o que cria e lê o disco de saída (FAT32).
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      qemu-system-x86 qemu-utils genisoimage dosfstools mtools python3 >/dev/null \
 && rm -rf /var/lib/apt/lists/*
