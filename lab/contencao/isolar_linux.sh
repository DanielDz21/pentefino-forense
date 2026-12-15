#!/bin/sh
# Prova, no Linux, o isolamento de rede e a suspensão de processo do
# "pentefino conter", sem mexer na rede da máquina: tudo acontece num espaço
# de rede e de usuário separado, que some quando o script termina.
#
# Uso: lab/contencao/isolar_linux.sh <binário pentefino> <pasta de trabalho vazia>
# Precisa de: unshare, ip, nft, ping. Não precisa de root.
set -eu
PF=$(realpath "$1"); T=$(realpath "$2")
if [ "${DENTRO:-}" != 1 ]; then
  # A coleta é feita antes, fora do espaço separado: é o pacote selado que a contenção exige.
  "$PF" coletar -perfil volateis -caso LAB-CONTENCAO -responsavel laboratorio -saida "$T" -analisar=false -silencioso
  DENTRO=1 exec unshare -rnm "$0" "$PF" "$T"
fi
PACOTE=$(ls "$T"/*.zip | head -1)
mount -t tmpfs tmpfs /run && mkdir /run/netns
ip link set lo up
ip netns add par
ip link add v0 type veth peer name v1
ip link set v1 netns par
ip addr add 10.99.0.1/24 dev v0 && ip link set v0 up
ip -n par link set lo up
ip -n par addr add 10.99.0.2/24 dev v1 && ip -n par addr add 10.99.0.3/24 dev v1 && ip -n par link set v1 up
sleep 1

FALHAS=0
alcanca() { # texto, esperado (sim|nao), comando...
  texto=$1; esperado=$2; shift 2
  if "$@" >/dev/null 2>&1; then tem=sim; else tem=nao; fi
  if [ "$tem" = "$esperado" ]; then echo "  ok      $texto: $tem"; else echo "  FALHOU  $texto: $tem (esperado $esperado)"; FALHAS=$((FALHAS+1)); fi
}
rede() { # sufixo do texto, equipe, outro
  alcanca "máquina -> equipe (10.99.0.2) $1" "$2" ping -c1 -W1 10.99.0.2
  alcanca "máquina -> outro  (10.99.0.3) $1" "$3" ping -c1 -W1 10.99.0.3
  alcanca "equipe -> máquina $1" "$2" ip netns exec par ping -c1 -W1 -I 10.99.0.2 10.99.0.1
  alcanca "outro  -> máquina $1" "$3" ip netns exec par ping -c1 -W1 -I 10.99.0.3 10.99.0.1
}
estado_do() { awk '{print $3}' "/proc/$1/stat"; }

echo "== antes"
rede "antes" sim sim
sleep 300 & ALVO=$!
alcanca "processo $ALVO rodando" sim test "$(estado_do $ALVO)" = S

echo "== conter"
"$PF" conter -pacote "$PACOTE" -isolar -manter 10.99.0.2 -suspender "$ALVO" -operador laboratorio -sim
rede "isolada" sim nao
alcanca "processo $ALVO suspenso" sim test "$(estado_do $ALVO)" = T
alcanca "isolar de novo é recusado" nao "$PF" conter -pacote "$PACOTE" -isolar -manter 10.99.0.2 -sim
alcanca "suspender a própria sessão é recusado" nao "$PF" conter -pacote "$PACOTE" -suspender $$ -sim
"$PF" conter -pacote "$PACOTE" -estado

echo "== desfazer"
"$PF" conter -pacote "$PACOTE" -desfazer -sim
rede "depois de desfazer" sim sim
alcanca "processo $ALVO de volta" sim test "$(estado_do $ALVO)" = S
alcanca "tabela do nftables removida" nao nft list table inet pentefino_contencao
"$PF" conter -pacote "$PACOTE" -estado
kill $ALVO 2>/dev/null || true
alcanca "pacote continua íntegro" sim "$PF" verificar "$PACOTE"

echo "== sem endereço mantido"
alcanca "isolar sem -manter é recusado" nao "$PF" conter -pacote "$PACOTE" -isolar -sim
"$PF" conter -pacote "$PACOTE" -isolar -sem-acesso -sim >/dev/null
rede "sem acesso" nao nao
"$PF" conter -pacote "$PACOTE" -desfazer -sim >/dev/null
rede "liberada" sim sim

[ "$FALHAS" = 0 ] && echo "APROVADO" || { echo "REPROVADO: $FALHAS falha(s)"; exit 1; }
