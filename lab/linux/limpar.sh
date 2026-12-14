#!/bin/sh
# Desfaz tudo o que simular.sh criou. Uso: sudo sh limpar.sh
set -u
[ "$(id -u)" -ne 0 ] && { echo "Execute como root."; exit 1; }

for f in /run/pentefino-lab-l4.pid /run/pentefino-lab-l5.pid; do
  [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; rm -f "$f"
done
rm -f /etc/cron.d/pentefino-lab /etc/cron.d/pentefino-lab-script /usr/local/bin/pentefino-lab-atualiza.sh
if [ -f /etc/systemd/system/pentefino-lab.service ]; then
  systemctl disable --now pentefino-lab.service >/dev/null 2>&1
  rm -f /etc/systemd/system/pentefino-lab.service
  systemctl daemon-reload
fi
if [ -f /root/.ssh/authorized_keys.pentefino-lab.bak ]; then
  mv /root/.ssh/authorized_keys.pentefino-lab.bak /root/.ssh/authorized_keys
elif [ -f /root/.ssh/authorized_keys ]; then
  sed -i '/PENTEFINO-LAB/d' /root/.ssh/authorized_keys
  [ -s /root/.ssh/authorized_keys ] || rm -f /root/.ssh/authorized_keys
fi
id labpentefino >/dev/null 2>&1 && userdel -r labpentefino 2>/dev/null
rm -rf /tmp/.pentefino-lab /dev/shm/pentefino-lab-implante
rm -f /var/tmp/pentefino-lab-suid
rm -f /var/www/html/pentefino-lab.php
if [ -f /var/www/html/.pentefino-lab-criada ]; then
  rm -f /var/www/html/.pentefino-lab-criada
  rmdir /var/www/html /var/www 2>/dev/null
fi
if command -v docker >/dev/null 2>&1; then
  docker rm -f pentefino-lab >/dev/null 2>&1
  docker rmi pentefino-lab:vazia >/dev/null 2>&1
fi
command -v auditctl >/dev/null 2>&1 && auditctl -d always,exit -F arch=b64 -S execve -k pentefino-lab >/dev/null 2>&1
echo "Limpeza concluída. Os eventos de log (L9 e L12) permanecem no histórico de logs, como é esperado."
