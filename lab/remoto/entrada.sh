#!/bin/sh
# Instala a chave pública recebida em CHAVE_PUBLICA e sobe o servidor SSH.
set -eu
# cada máquina com a sua chave de host, como máquinas de verdade
rm -f /etc/ssh/ssh_host_*
ssh-keygen -A >/dev/null
echo "$CHAVE_PUBLICA" > /home/analista/.ssh/authorized_keys
chown analista:analista /home/analista/.ssh/authorized_keys
chmod 600 /home/analista/.ssh/authorized_keys
exec /usr/sbin/sshd -D -e
