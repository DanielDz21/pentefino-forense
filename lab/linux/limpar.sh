#!/bin/sh
# Desfaz tudo o que simular.sh criou. Uso: sudo sh limpar.sh
set -u
[ "$(id -u)" -ne 0 ] && { echo "Execute como root."; exit 1; }

for f in /run/bemtevi-lab-l4.pid /run/bemtevi-lab-l5.pid; do
  [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; rm -f "$f"
done
rm -f /etc/cron.d/bemtevi-lab /etc/cron.d/bemtevi-lab-script /usr/local/bin/bemtevi-lab-atualiza.sh
if [ -f /etc/systemd/system/bemtevi-lab.service ]; then
  systemctl disable --now bemtevi-lab.service >/dev/null 2>&1
  rm -f /etc/systemd/system/bemtevi-lab.service
  systemctl daemon-reload
fi
if [ -f /root/.ssh/authorized_keys.bemtevi-lab.bak ]; then
  mv /root/.ssh/authorized_keys.bemtevi-lab.bak /root/.ssh/authorized_keys
elif [ -f /root/.ssh/authorized_keys ]; then
  sed -i '/BEMTEVI-LAB/d' /root/.ssh/authorized_keys
  [ -s /root/.ssh/authorized_keys ] || rm -f /root/.ssh/authorized_keys
fi
id labbemtevi >/dev/null 2>&1 && userdel -r labbemtevi 2>/dev/null
rm -rf /tmp/.bemtevi-lab /dev/shm/bemtevi-lab-implante
rm -f /var/tmp/bemtevi-lab-suid
rm -f /var/www/html/bemtevi-lab.php
if [ -f /var/www/html/.bemtevi-lab-criada ]; then
  rm -f /var/www/html/.bemtevi-lab-criada
  rmdir /var/www/html /var/www 2>/dev/null
fi
if command -v docker >/dev/null 2>&1; then
  docker rm -f bemtevi-lab >/dev/null 2>&1
  docker rmi bemtevi-lab:vazia >/dev/null 2>&1
fi
command -v auditctl >/dev/null 2>&1 && auditctl -d always,exit -F arch=b64 -S execve -k bemtevi-lab >/dev/null 2>&1
echo "Limpeza concluída. Os eventos de log (L9 e L12) permanecem no histórico de logs, como é esperado."
