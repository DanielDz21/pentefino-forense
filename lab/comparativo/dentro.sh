#!/bin/bash
# Roda dentro do contêiner do comparativo (sem rede): simula os cenários do
# laboratório e mede uma ferramenta. Uso: dentro.sh <ferramenta>
# Grava em /out: o que a ferramenta produziu (produto/), a saída dela
# (saida.txt), a medição de cada etapa (medida-<etapa>.txt) e o registro da
# simulação.
#
# Nada do laboratório pode ficar ao alcance da coleta: os roteiros (que citam
# os marcadores dos cenários) são apagados depois da simulação, e o registro
# dela só é gravado no fim. Sem isso, uma ferramenta que recolhe arquivos de
# todo o disco ganharia crédito por cenários que não viu.
set -u
f=$1
mkdir -p /out/produto /opt/f
rsyslogd 2>/dev/null; sleep 1
# o Pente-fino compara com a linha de base: ela é coletada antes do ataque,
# como a equipe faria, e fica fora da medição da coleta do incidente
case "$f" in pentefino-*)
  /t/pentefino coletar -caso BASE -responsavel Laboratorio -perfil "${f#pentefino-}" -saida /out/base -analisar=false -silencioso > /out/base.txt 2>&1 ;;
esac
registro=$(sh /opt/lab/linux/simular.sh --sim-estou-no-laboratorio 2>&1)
rm -rf /opt/lab
sleep 2; sync

# medir <etapa> <comando...>: tempo de relógio, tempo de CPU e pico de memória
medir() {
  local etapa=$1; shift
  /usr/bin/time -f 'segundos=%e\ncpu_usuario=%U\ncpu_sistema=%S\nmemoria_kb=%M\nsaida=%x' -o "/out/medida-$etapa.txt" "$@" >> /out/saida.txt 2>&1
}

case "$f" in
  pentefino-rapido|pentefino-completo)
    perfil=${f#pentefino-}
    medir coleta /t/pentefino coletar -caso COMPARATIVO -responsavel Laboratorio -perfil "$perfil" -saida /out/produto -analisar=false -silencioso
    pacote=$(ls /out/produto/*.zip | head -n 1)
    medir analise /t/pentefino analisar -saida /out/analise "$pacote"
    medir analise-base /t/pentefino analisar -saida /out/analise-base -base "$(ls /out/base/*.zip | head -n 1)" "$pacote"
    ;;
  uac-triagem|uac-completo)
    # o UAC roda da própria pasta; a cópia fica fora da medição
    cp -r /t/uac-3.5.0 /opt/f/uac && cd /opt/f/uac
    perfil=ir_triage; [ "$f" = uac-completo ] && perfil=full
    medir coleta ./uac -p "$perfil" /out/produto
    ;;
  velociraptor)
    # sem servidor: os artefatos do Linux que vêm na ferramenta, um a um
    medir coleta /t/velociraptor artifacts collect --nobanner --output /out/produto/coleta.zip \
      Linux.Sys.Pslist Linux.Network.Netstat Linux.Sys.Crontab Linux.Sys.Services Linux.Ssh.AuthorizedKeys \
      Linux.Sys.Users Linux.Sys.Groups Linux.Sys.SUID Linux.Sys.BashHistory Linux.Sys.LastUserLogin \
      Linux.Syslog.SSHLogin Linux.Detection.AnomalousFiles Linux.Mounts Linux.Proc.Modules Linux.Debian.Packages
    ;;
  cylr)
    cp -r /t/cylr /opt/f/cylr && chmod +x /opt/f/cylr/CyLR
    DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 medir coleta /opt/f/cylr/CyLR -od /out/produto
    ;;
  *) echo "ferramenta desconhecida: $f" >&2; exit 2 ;;
esac
printf '%s\n' "$registro" > /out/simulacao.log
# devolve os arquivos ao dono da pasta de saída, para poderem ser apagados depois
chown -R "$(stat -c %u:%g /out)" /out; chmod -R u+rwX /out
