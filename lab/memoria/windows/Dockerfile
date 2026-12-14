# Bancada para gerar uma imagem de memória de teste do Windows: QEMU e o que
# monta o disco de resposta da instalação. Uso em lab/memoria/windows/gerar.sh.
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      qemu-system-x86 qemu-utils genisoimage python3 >/dev/null \
 && rm -rf /var/lib/apt/lists/*
