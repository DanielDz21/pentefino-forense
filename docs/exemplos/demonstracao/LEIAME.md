# Demonstração de ponta a ponta

Material usado nas capturas do [manual](../../MANUAL.md).

| Caminho | O que é |
|---|---|
| `rodar.sh` | Roteiro que roda a ferramenta inteira num contêiner Ubuntu descartável e grava a saída de cada comando |
| `terminal/` | Saída de cada comando, em texto, na ordem em que rodou |
| `saida/` | Produtos da execução: `coleta.log`, cadeia de custódia, manifesto, relatório, PDF, CSVs, rascunho da ANPD, consolidado, índice da central e registro de contenção (`contencao.jsonl`) |
| `tela.py`, `imagens.py` | Geram as imagens de `docs/img/manual` a partir da saída do roteiro (pedem Google Chrome, `pdftoppm` e Pillow) |

Os nomes, o caso e os endereços são fictícios. Os cenários de ataque são os
inofensivos de `lab/linux/simular.sh`. Nunca rode o roteiro fora de um
contêiner ou de uma máquina de laboratório: ele cria conta, agendamentos e
arquivos de teste no sistema.

## Refazer

Na raiz do repositório:

```sh
D=docs/exemplos/demonstracao
mkdir -p $D/out /tmp/demo/src/repo/docs
CGO_ENABLED=0 go build -o /tmp/demo/src/pentefino ./cmd/pentefino
cp -r lab /tmp/demo/src/repo/ && cp -r docs/exemplos /tmp/demo/src/repo/docs/
cp $D/rodar.sh /tmp/demo/src/
docker run --rm --hostname srv-web01 -v /tmp/demo/src:/src:ro -v "$PWD/$D/out":/out ubuntu:24.04 bash /src/rodar.sh
python3 $D/imagens.py html pdf term      # grava em $D/img
```

Depois, copie `out/terminal/*.txt` para `terminal/`, os produtos para `saida/`
e as imagens para `docs/img/manual`. Antes de copiar, troque o token da central
por `<token>` nos textos. Os recortes do relatório em `imagens.py` usam
posições fixas: se o relatório mudar de tamanho, rode `python3 tela.py
out/produtos/analise-completa/relatorio.html` para ver onde cada seção começa e
ajuste os números.
