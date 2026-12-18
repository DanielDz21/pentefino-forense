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
# driver virtio de disco embutido, como o 5.15 do Ubuntu 22.04), NUCLEO (versão
# exata do kernel, como 6.8.0-149-generic: é instalada do repositório do Ubuntu
# só para esta execução; serve para usar um kernel que tenha pacote de
# depuração publicado, na comparação com o Volatility 3), MODULOS (nomes de
# módulos da distribuição a carregar além dos três de sempre, separados por
# espaço; as dependências entram junto. Serve para imitar uma máquina de
# verdade, que tem dezenas de módulos, como o executor do GitHub Actions).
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
docker run --rm $kvm -e MEM_MB="${2:-256}" -e KERNEL_ARGS="${KERNEL_ARGS:-}" -e DISCO="${DISCO:-virtio}" -e NUCLEO="${NUCLEO:-}" -e MODULOS="${MODULOS:-}" -v "$aqui:/lab:ro" -v "$saida:/saida" "$imagem" sh -euc '
  mkdir -p /tmp/raiz/bin /tmp/raiz/proc /tmp/raiz/sys /tmp/raiz/dev /tmp/raiz/tmp
  cp /bin/busybox /tmp/raiz/bin/busybox
  gcc -static -O1 -o /tmp/raiz/bin/alvo /lab/alvo.c
  # módulos do kernel: um da distribuição (dummy), um de fora visível e um que se esconde
  v=$(ls /lib/modules | sort -V | tail -1)
  if [ -n "$NUCLEO" ]; then
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends linux-image-$NUCLEO linux-headers-$NUCLEO >/dev/null
    v=$NUCLEO
  fi
  mkdir -p /tmp/raiz/modulos /tmp/modulo && cp /lab/modulo/Makefile /tmp/modulo/
  cp /lab/modulo/pentefino_lab.c /tmp/modulo/pentefino_lab_visivel.c && cp /lab/modulo/pentefino_lab.c /tmp/modulo/pentefino_lab_oculto.c
  make -s -C /lib/modules/$v/build M=/tmp/modulo modules >/tmp/modulo/make.log 2>&1 || { cat /tmp/modulo/make.log; exit 1; }
  cp /tmp/modulo/*.ko /tmp/raiz/modulos/
  d=$(find /lib/modules/$v -name "dummy.ko*" | head -1)
  case "$d" in *.zst) zstd -dqc "$d" > /tmp/raiz/modulos/dummy.ko;; *.xz) xz -dc "$d" > /tmp/raiz/modulos/dummy.ko;; "") echo "sem dummy.ko";; *) cp "$d" /tmp/raiz/modulos/dummy.ko;; esac
  # módulos a mais, com as dependências, na ordem em que o modprobe os carregaria
  mkdir -p /tmp/raiz/modulos/extras && n=100
  for m in $MODULOS; do
    modprobe -S $v --show-depends "$m" 2>/dev/null | while read -r tipo arq resto; do
      [ "$tipo" = insmod ] || continue
      nome=$(basename "$arq" | sed "s/\.ko.*//")
      ls /tmp/raiz/modulos/extras | grep -q "_$nome\.ko\$" && continue
      n=$(( $(ls /tmp/raiz/modulos/extras | wc -l) + 100 ))
      case "$arq" in *.zst) zstd -dqc "$arq" > /tmp/raiz/modulos/extras/${n}_$nome.ko;; *.xz) xz -dc "$arq" > /tmp/raiz/modulos/extras/${n}_$nome.ko;; *) cp "$arq" /tmp/raiz/modulos/extras/${n}_$nome.ko;; esac
    done
  done
  cp /lab/init /tmp/raiz/init && chmod +x /tmp/raiz/init
  (cd /tmp/raiz && find . | cpio -o -H newc 2>/dev/null | gzip > /tmp/initramfs.cpio.gz)
  python3 /lab/vm.py
  chown -R '"$(id -u):$(id -g)"' /saida'
ls -la "$saida"
