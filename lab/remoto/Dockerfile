# Máquina de laboratório para o "pentefino remoto": Ubuntu com servidor SSH e um
# usuário comum com sudo sem senha (o python3 é para o teste do playbook Ansible). Não use fora do laboratório.
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-server sudo iproute2 procps python3 >/dev/null \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd \
 && useradd -m -s /bin/bash analista && echo 'analista ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/analista \
 && mkdir -p /home/analista/.ssh && chmod 700 /home/analista/.ssh && chown analista:analista /home/analista/.ssh \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
COPY entrada.sh /entrada.sh
ENTRYPOINT ["/bin/sh", "/entrada.sh"]
