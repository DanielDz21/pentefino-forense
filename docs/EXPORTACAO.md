# Exportação para outras ferramentas

O `pentefino exportar` leva a linha do tempo e os achados de uma coleta para as
ferramentas que a equipe já usa. Ele lê o pacote selado (pasta ou `.zip`), como
o `analisar`, e não altera a evidência.

```sh
pentefino exportar COLETA.zip                        # todos os formatos, em COLETA_exportacao/
pentefino exportar -formato timesketch,ecs-bulk -saida exp COLETA.zip
pentefino exportar -ioc iocs.txt COLETA.zip          # os achados de IOC entram na linha do tempo
```

| Formato (`-formato`) | Arquivo | Para quê |
|---|---|---|
| `timesketch` | `timesketch.jsonl` | Importar no [Timesketch](https://timesketch.org) |
| `ecs` | `ecs.ndjson` | Elastic Common Schema 8.11, um documento por linha (Filebeat, Logstash, Wazuh) |
| `ecs-bulk` | `ecs_bulk.ndjson` | O mesmo, pronto para a API `_bulk` do Elasticsearch e do OpenSearch |
| `l2tcsv` | `linha_do_tempo_l2t.csv` | Super linha do tempo no formato `l2tcsv` do log2timeline (17 colunas), para Timeline Explorer, planilha ou junção com a saída do Plaso |
| `bodyfile` | `bodyfile.txt` | Datas dos arquivos no formato body 3.x do Sleuth Kit, para o `mactime` |

## Timesketch

Cada evento leva os três campos que o Timesketch exige (`message`, `datetime`,
`timestamp_desc`) e mais `data_type` (`pentefino:alerta`, `pentefino:processo`,
`pentefino:autenticacao`, `pentefino:navegador`, `pentefino:arquivo`, `pentefino:log`,
`pentefino:conteiner`, `pentefino:coleta`, `pentefino:sistema`, `pentefino:outro`), a máquina, o caso, a
fonte e os campos próprios de cada evento (usuário, IP de origem, linha de
comando, regra, técnica do ATT&CK).

```sh
timesketch_importer -u ana --host https://timesketch.exemplo --sketch_id 3 \
  --timeline_name "SRV-WEB01 INC-2027-001" COLETA_exportacao/timesketch.jsonl
```

Para ver só os alertas: `data_type:"pentefino:alerta"`.

## Elastic, OpenSearch e Wazuh

Os documentos seguem o ECS 8.11: `@timestamp`, `event.*` (`kind` é `alert` nos
achados e `event` no restante), `host.*`, `process.*`, `user.*`, `source.ip`,
`url.original`, `file.*`, `rule.*`, `threat.technique.*`, `observer.*` (a
ferramenta e a versão) e `labels.*` (caso, responsável e se o evento é destaque). Nenhum campo fora do esquema é criado: a CI importa a
exportação num Elasticsearch com o modelo oficial do ECS em modo estrito, que
recusa campo desconhecido.

```sh
curl -H 'Content-Type: application/x-ndjson' -XPOST 'https://elastic.exemplo:9200/_bulk' \
  --data-binary @COLETA_exportacao/ecs_bulk.ndjson
```

O índice é `pentefino-forense`. Para outro índice, use o `ecs.ndjson` com o
Filebeat, o Logstash ou o `elasticdump`. Alertas: `event.kind: alert`.

## Bodyfile e mactime

No Linux, o bodyfile é o que a coleta gravou (`arquivos/bodyfile.txt`). No
Windows, é gerado da `$MFT` (perfil `completo`): uma linha por arquivo e pasta,
com caminho, tamanho, as quatro datas do `$STANDARD_INFORMATION` e a marca
`(deleted)` nos registros fora de uso.

```sh
mactime -b COLETA_exportacao/bodyfile.txt -d -z UTC 2027-01-10..2027-01-16 > mactime.csv
```

Sem `$MFT` nem bodyfile na coleta, o comando avisa e não grava o arquivo.

## Como isto é conferido

O workflow [`interoperabilidade.yml`](../.github/workflows/interoperabilidade.yml)
simula um ataque na máquina da CI, coleta, exporta e:

- importa o `ecs_bulk.ndjson` num Elasticsearch com o modelo do ECS em modo
  estrito e num OpenSearch, e falha se um documento for recusado;
- importa o `timesketch.jsonl` num Timesketch de verdade e confere que todos os
  eventos ficaram pesquisáveis, por `data_type`;
- abre o bodyfile no `mactime` e confere as 17 colunas do `l2tcsv`.

No Windows, o [`conferencia.yml`](../.github/workflows/conferencia.yml) compara
o bodyfile da `$MFT` com o MFTECmd, registro a registro (datas, caminho,
tamanho, em uso). Quando o tamanho difere, o desempate é o próprio sistema de
arquivos.
