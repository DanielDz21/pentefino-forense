#!/bin/sh
# Prova, no Linux, o bloqueio de conta do "pentefino conter" e o desfazer,
# dentro de um contêiner descartável e sem rede.
#
# Uso (na máquina de desenvolvimento):
#   docker run --rm --network none --hostname lab-conta -v <pasta com o binário>:/pf:ro ubuntu:24.04 \
#     sh /pf/conta_linux.sh
set -eu
PF=/pf/pentefino; T=$(mktemp -d)
useradd -m suporte && echo 'suporte:Lab-Contencao-1' | chpasswd && chage -E 2030-06-30 suporte
useradd -m antiga && echo 'antiga:Lab-Contencao-2' | chpasswd && usermod -L antiga
"$PF" coletar -perfil volateis -caso LAB-CONTA -responsavel laboratorio -saida "$T" -analisar=false -silencioso
PACOTE=$(ls "$T"/*.zip | head -1)
campo() { awk -F: -v u="$1" -v n="$2" '$1==u{print $n}' /etc/shadow; }
FALHAS=0
confere() { if [ "$2" = "$3" ]; then echo "  ok      $1: $2"; else echo "  FALHOU  $1: $2 (esperado $3)"; FALHAS=$((FALHAS+1)); fi; }
travada() { case "$(campo "$1" 2)" in '!'*) echo sim;; *) echo nao;; esac; }
EXPIRA=$(campo suporte 8)

confere "suporte travada antes" "$(travada suporte)" nao
"$PF" conter -pacote "$PACOTE" -bloquear-conta suporte,antiga -operador laboratorio -sim
confere "suporte travada" "$(travada suporte)" sim
confere "suporte expirada" "$(campo suporte 8)" 1
confere "antiga travada" "$(travada antiga)" sim
if "$PF" conter -pacote "$PACOTE" -bloquear-conta root -sim >/dev/null 2>&1; then confere "bloquear root é recusado" nao sim; else confere "bloquear root é recusado" sim sim; fi
if "$PF" conter -pacote "$PACOTE" -bloquear-conta fantasma -sim >/dev/null 2>&1; then confere "conta inexistente é recusada" nao sim; else confere "conta inexistente é recusada" sim sim; fi
"$PF" conter -pacote "$PACOTE" -desfazer -sim
confere "suporte destravada" "$(travada suporte)" nao
confere "expiração de volta" "$(campo suporte 8)" "$EXPIRA"
confere "antiga continua travada (já estava)" "$(travada antiga)" sim
confere "antiga sem expiração (como antes)" "$(campo antiga 8)" ""
"$PF" conter -pacote "$PACOTE" -estado
"$PF" verificar "$PACOTE" >/dev/null && confere "pacote continua íntegro" sim sim
[ "$FALHAS" = 0 ] && echo "APROVADO" || { echo "REPROVADO: $FALHAS falha(s)"; exit 1; }
