#!/bin/bash
# Comparativo no Linux: os mesmos cenários de lab/linux/simular.sh, num
# contêiner novo e sem rede para cada ferramenta e cada repetição.
#
# Uso: lab/comparativo/linux.sh <pasta das ferramentas> <pasta de saída>
# A pasta das ferramentas tem velociraptor (binário do Linux), uac-3.5.0/ e
# cylr/ (ver LEIAME.md para as versões e os hashes). REPETICOES (padrão 3) e
# FERRAMENTAS (padrão: todas) mudam o que roda.
set -eu
aqui=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$aqui/../.." && pwd)
ferramentas=$(cd "$1" && pwd); mkdir -p "$2"; saida=$(cd "$2" && pwd)
lista=${FERRAMENTAS:-pentefino-rapido pentefino-completo uac-triagem uac-completo velociraptor cylr}

docker build -q -t pentefino-lab-comparativo "$aqui" >/dev/null
mkdir -p "$saida/bin"
(cd "$repo" && CGO_ENABLED=0 go build -trimpath -o "$saida/bin/pentefino" ./cmd/pentefino)

for f in $lista; do
  for n in $(seq 1 "${REPETICOES:-3}"); do
    d="$saida/$f/$n"; rm -rf "$d"; mkdir -p "$d"
    # os roteiros entram por cópia (e são apagados lá dentro antes da coleta);
    # a pasta do repositório não é montada
    c=$(docker create --network none --tmpfs /dev/shm:exec --hostname srv-comparativo \
      -v "$saida/bin/pentefino:/t/pentefino:ro" -v "$ferramentas/velociraptor:/t/velociraptor:ro" \
      -v "$ferramentas/uac-3.5.0:/t/uac-3.5.0:ro" -v "$ferramentas/cylr:/t/cylr:ro" \
      -v "$d:/out" pentefino-lab-comparativo bash /opt/lab/dentro.sh "$f")
    mkdir -p "$saida/lab" && rm -rf "$saida/lab"/* && cp -r "$repo/lab/linux" "$repo/lab/gerar_historico.py" "$aqui/dentro.sh" "$saida/lab/"
    docker cp -q "$saida/lab" "$c:/opt/lab"
    docker start -a "$c" >/dev/null || echo "FALHOU: $f $n"
    docker rm "$c" >/dev/null
    echo "== $f $n: $(tr '\n' ' ' < "$d/medida-coleta.txt" 2>/dev/null) $(du -sh "$d/produto" | cut -f1)"
  done
done
