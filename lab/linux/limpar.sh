#!/bin/sh
# Desfaz tudo o que simular.sh criou. Uso: sudo sh limpar.sh
set -u
[ "$(id -u)" -ne 0 ] && { echo "Execute como root."; exit 1; }

for f in /run/triagem-lab-l4.pid /run/triagem-lab-l5.pid; do
  [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; rm -f "$f"
done
rm -f /etc/cron.d/triagem-lab /etc/cron.d/triagem-lab-script /usr/local/bin/triagem-lab-atualiza.sh
if [ -f /etc/systemd/system/triagem-lab.service ]; then
  systemctl disable --now triagem-lab.service >/dev/null 2>&1
  rm -f /etc/systemd/system/triagem-lab.service
  systemctl daemon-reload
fi
if [ -f /root/.ssh/authorized_keys.triagem-lab.bak ]; then
  mv /root/.ssh/authorized_keys.triagem-lab.bak /root/.ssh/authorized_keys
elif [ -f /root/.ssh/authorized_keys ]; then
  sed -i '/TRIAGEM-LAB/d' /root/.ssh/authorized_keys
  [ -s /root/.ssh/authorized_keys ] || rm -f /root/.ssh/authorized_keys
fi
id labtriagem >/dev/null 2>&1 && userdel -r labtriagem 2>/dev/null
rm -rf /tmp/.triagem-lab /dev/shm/triagem-lab-implante
rm -f /var/tmp/triagem-lab-suid
rm -f /var/www/html/triagem-lab.php
if [ -f /var/www/html/.triagem-lab-criada ]; then
  rm -f /var/www/html/.triagem-lab-criada
  rmdir /var/www/html /var/www 2>/dev/null
fi
if command -v docker >/dev/null 2>&1; then
  docker rm -f triagem-lab >/dev/null 2>&1
  docker rmi triagem-lab:vazia >/dev/null 2>&1
fi
command -v auditctl >/dev/null 2>&1 && auditctl -d always,exit -F arch=b64 -S execve -k triagem-lab >/dev/null 2>&1
echo "Limpeza concluída. Os eventos de log (L9 e L12) permanecem no histórico de logs, como é esperado."
