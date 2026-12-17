#!/bin/bash
# Comparativo no Windows: os cenários de lab/windows/simular.ps1 numa máquina
# virtual limpa e sem rede (lab/vm), que volta ao estado inicial depois de
# cada ferramenta e de cada repetição.
#
# Uso: lab/comparativo/windows.sh <pasta da máquina limpa> <pasta das ferramentas> <pasta de saída>
# A pasta das ferramentas tem velociraptor.exe e CyLR.exe (ver LEIAME.md).
# REPETICOES (padrão 3) e FERRAMENTAS (padrão: todas) mudam o que roda;
# SAIDA_LENTA=1 põe o volume de saída em USB 1.1 (destino lento).
set -eu
aqui=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$aqui/../.." && pwd)
maquina=$(cd "$1" && pwd); ferramentas=$(cd "$2" && pwd); mkdir -p "$3"; saida=$(cd "$3" && pwd)
lista=${FERRAMENTAS:-pentefino-rapido pentefino-completo pentefino-direto velociraptor cylr}

entrada="$saida/entrada"; rm -rf "$entrada"; mkdir -p "$entrada/lab" "$saida/bin"
(cd "$repo" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -o "$entrada/pentefino.exe" ./cmd/pentefino)
(cd "$repo" && CGO_ENABLED=0 go build -trimpath -o "$saida/bin/pentefino" ./cmd/pentefino)
cp "$ferramentas/velociraptor.exe" "$ferramentas/CyLR.exe" "$entrada/"
cp -r "$repo/lab/windows" "$entrada/lab/"; cp "$repo/lab/gerar_historico.py" "$entrada/lab/"
cp "$aqui/windows.cmd" "$entrada/tarefa.cmd"; cp "$aqui/medir.ps1" "$entrada/"

for f in $lista; do
  for n in $(seq 1 "${REPETICOES:-3}"); do
    d="$saida/$f/$n"; rm -rf "$d"; mkdir -p "$d"
    printf '%s\r\n' "$f" > "$entrada/ferramenta.txt"
    DESCARTAR=1 TECLAS=1 REDE=isolada MEM_MB="${MEM_MB:-4096}" SAIDA_MB="${SAIDA_MB:-6000}" SAIDA_LENTA="${SAIDA_LENTA:-}" \
      "$repo/lab/vm/rodar.sh" "$maquina" "$entrada" "$d" > "$d/rodar.log" 2>&1 || echo "FALHOU: $f $n"
    # a análise do Pente-fino lê o pacote selado; aqui roda fora da máquina virtual
    if ls "$d"/produto/*.zip >/dev/null 2>&1 && [ "${f#pentefino}" != "$f" ]; then
      p=$(ls "$d"/produto/*.zip | head -n 1)
      t0=$(date +%s.%N); "$saida/bin/pentefino" analisar -saida "$d/analise" "$p" >/dev/null 2>&1 || true
      t1=$(date +%s.%N); "$saida/bin/pentefino" analisar -saida "$d/analise-base" -base "$(ls "$d"/base/*.zip | head -n 1)" "$p" >/dev/null 2>&1 || true
      t2=$(date +%s.%N)
      LC_ALL=C awk -v a="$t0" -v b="$t1" 'BEGIN{printf "segundos=%.2f\n", b-a}' > "$d/medida-analise.txt"
      LC_ALL=C awk -v a="$t1" -v b="$t2" 'BEGIN{printf "segundos=%.2f\n", b-a}' > "$d/medida-analise-base.txt"
    fi
    echo "== $f $n: $(tr '\n' ' ' < "$d/medida-coleta.txt" 2>/dev/null) $(du -sh "$d/produto" 2>/dev/null | cut -f1)"
  done
done
