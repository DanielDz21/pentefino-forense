# Máquina de teste do comparativo no Linux: Ubuntu 24.04 com o mínimo que os
# cenários de lab/linux/simular.sh pedem (cron, python3, um syslog de verdade
# para o L9) e o `time` para medir tempo e memória. As ferramentas comparadas
# não entram na imagem: são montadas na hora, só para leitura.
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      cron python3 rsyslog iproute2 procps time unzip ca-certificates >/dev/null && rm -rf /var/lib/apt/lists/*
