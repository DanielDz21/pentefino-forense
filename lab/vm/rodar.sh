#!/bin/sh
# Roda uma tarefa dentro de uma máquina virtual Windows do laboratório, sem
# rede, e traz o resultado. Precisa de Docker e de /dev/kvm.
#
#   lab/vm/rodar.sh <pasta de trabalho da máquina> <pasta de entrada> <pasta de saída>
#
# A pasta de trabalho é a que lab/memoria/windows/gerar.sh deixou (disco.qcow2
# já instalado). A pasta de entrada vira um CD dentro da máquina e precisa ter
# um tarefa.ps1, que o roteiro do logon (preparar.ps1) executa, ou um tarefa.cmd
# para a máquina limpa (TECLAS=1). O que a tarefa
# gravar no volume de nome SAIDA volta para a pasta de saída, junto com
# console.txt (o que a tarefa escreveu) e tela.ppm.
#
# Variáveis: MEM_MB (2048), DESCARTAR=1 (o disco volta ao que era no fim: é o
# "voltar ao snapshot limpo"), SAIDA_MB (tamanho do volume de saída, 6000), SAIDA_LENTA=1 (volume de saída
# em USB 1.1, cerca de 1 MB/s, para medir destino lento),
# MINUTOS (limite, 60), REDE=isolada (placa de rede que não alcança nada fora da
# máquina; sem ela não há placa), TECLAS=1 (máquina instalada com LIMPA=1, sem
# roteiro de logon: o vm.py digita na caixa Executar o comando que roda o
# tarefa.cmd do CD), TECLAS=core (Windows Server sem área de trabalho: o
# comando é digitado no PowerShell, depois de sair do menu do sconfig), TECLAS=gancho (põe o roteiro novo do logon num disco
# instalado antes de ele saber rodar tarefas), MEMORIA=1 (copia a memória da
# máquina para ram.bruta quando a tarefa avisa; tarefas/memoria.cmd).
set -eu
aqui="$(cd "$(dirname "$0")" && pwd)"
trabalho="$(cd "$1" && pwd)"
entrada="$(cd "$2" && pwd)"
saida="$(mkdir -p "$3" && cd "$3" && pwd)"
# a imagem só é montada de novo se faltar ou se RECONSTRUIR=1: o "docker build"
# consulta o registro a cada vez e para tudo quando ele não responde
if [ -n "${RECONSTRUIR:-}" ] || ! docker image inspect pentefino-lab-vm >/dev/null 2>&1; then
  docker build -q -t pentefino-lab-vm "$aqui" >/dev/null
fi
docker run --rm --device /dev/kvm -e MEM_MB="${MEM_MB:-2048}" -e DESCARTAR="${DESCARTAR:-}" -e SAIDA_MB="${SAIDA_MB:-6000}" \
  -e MINUTOS="${MINUTOS:-60}" -e TECLAS="${TECLAS:-}" -e REDE="${REDE:-}" -e MEMORIA="${MEMORIA:-}" -e SAIDA_LENTA="${SAIDA_LENTA:-}" -v "$aqui:/lab:ro" -v "$entrada:/entrada:ro" \
  -v "$trabalho:/trabalho" -v "$saida:/saida" pentefino-lab-vm sh -uc '
  python3 /lab/vm.py; r=$?
  chown -R '"$(id -u):$(id -g)"' /saida /trabalho
  exit $r'
