#!/bin/sh
# Simula o movimento lateral entre as máquinas do laboratório, para provar o
# mapa do incidente do "pentefino consolidar": a conta analista sai do alvo-1,
# entra no alvo-2 e, de lá, no alvo-3. Rode depois do subir.sh (pelo menos 3
# máquinas) e antes da coleta.
#
#   lab/remoto/saltar.sh
#
# Só mexe nos contêineres pentefino-alvo-1 a 3. Não use fora do laboratório.
set -eu
ip() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "pentefino-alvo-$1"; }
na() { n="$1"; shift; docker exec -u analista "pentefino-alvo-$n" sh -c "$*"; }

# a chave "roubada" nasce no alvo-1 e passa a valer no alvo-2 e no alvo-3
na 1 'test -f ~/.ssh/id_ed25519 || ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/id_ed25519'
publica="$(na 1 'cat ~/.ssh/id_ed25519.pub')"
for n in 2 3; do
  na "$n" "grep -qF '$publica' ~/.ssh/authorized_keys || echo '$publica' >> ~/.ssh/authorized_keys"
done
docker cp "pentefino-alvo-1:/home/analista/.ssh/id_ed25519" - | docker cp - "pentefino-alvo-2:/home/analista/.ssh/"
docker exec pentefino-alvo-2 chown analista:analista /home/analista/.ssh/id_ed25519

# o wtmp só recebe o login quando existe o arquivo e a sessão tem terminal (-tt)
for n in 2 3; do docker exec "pentefino-alvo-$n" sh -c 'touch /var/log/wtmp && chmod 664 /var/log/wtmp'; done
opcoes='-tt -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR'
na 1 "ssh $opcoes analista@$(ip 2) 'echo salto 1: alvo-1 para alvo-2'"
sleep 2
na 2 "ssh $opcoes analista@$(ip 3) 'echo salto 2: alvo-2 para alvo-3'"
echo "saltos feitos: alvo-1 ($(ip 1)) -> alvo-2 ($(ip 2)) -> alvo-3 ($(ip 3))"
