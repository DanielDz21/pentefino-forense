#!/usr/bin/env python3
"""Importa o ecs_bulk.ndjson num Elasticsearch ou OpenSearch e confere se o
servidor aceitou todos os documentos com o mapeamento oficial do Elastic
Common Schema em modo estrito: um campo fora do esquema, ou com o tipo errado,
faz o documento ser recusado.

    python3 lab/conferir_ecs.py http://127.0.0.1:9200 modelo_ecs.json ecs_bulk.ndjson
    python3 lab/conferir_ecs.py http://127.0.0.1:9200 - ecs_bulk.ndjson     (sem modelo)

O modelo é o generated/elasticsearch/legacy/template.json do repositório
elastic/ecs, na versão que a exportação declara em ecs.version.
"""
import json
import sys
import urllib.error
import urllib.request

INDICE = "pentefino-forense"


def chamar(metodo, url, corpo=None, tipo="application/json"):
    req = urllib.request.Request(url, data=corpo, method=metodo, headers={"Content-Type": tipo})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        sys.exit(f"{metodo} {url}: {e.code} {e.read()[:800].decode(errors='replace')}")


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    base, arq_modelo, arq_dados = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3]
    chamar("DELETE", f"{base}/{INDICE}?ignore_unavailable=true")
    if arq_modelo == "-":
        # sem modelo: mapeamento automático do servidor (aceitação do formato)
        chamar("PUT", f"{base}/{INDICE}", b"{}")
    else:
        modelo = json.load(open(arq_modelo, encoding="utf-8"))
        mapa = modelo["mappings"]
        mapa["dynamic"] = "strict"                          # campo desconhecido é erro
        mapa["properties"]["labels"]["dynamic"] = True      # labels é livre por definição do ECS
        chamar("PUT", f"{base}/{INDICE}", json.dumps({"mappings": mapa, "settings": {"index": {"mapping": {"total_fields": {"limit": 10000}}}}}).encode())

    linhas = open(arq_dados, "rb").read().splitlines(keepends=True)
    if len(linhas) % 2:
        sys.exit("ecs_bulk.ndjson com número ímpar de linhas")
    versoes = {json.loads(linhas[i])["ecs"]["version"] for i in range(1, min(len(linhas), 200), 2)}
    total = erros = 0
    for i in range(0, len(linhas), 10000):
        r = chamar("POST", f"{base}/_bulk?refresh=true", b"".join(linhas[i:i + 10000]), "application/x-ndjson")
        for item in r["items"]:
            total += 1
            if item["index"].get("error"):
                erros += 1
                if erros <= 5:
                    print("recusado:", json.dumps(item["index"]["error"], ensure_ascii=False)[:500])
    contagem = chamar("GET", f"{base}/{INDICE}/_count")["count"]
    alertas = chamar("POST", f"{base}/{INDICE}/_count", json.dumps({"query": {"term": {"event.kind": "alert"}}}).encode())["count"]
    info = chamar("GET", base)
    print(f"servidor: {info['version'].get('distribution', 'elasticsearch')} {info['version']['number']} | ECS {', '.join(sorted(versoes))}")
    print(f"documentos enviados: {total} | recusados: {erros} | no índice: {contagem} | alertas (event.kind=alert): {alertas}")
    if erros or contagem != total or total == 0:
        sys.exit("FALHOU: o servidor não aceitou todos os documentos")
    print("ECS: todos os documentos aceitos" + (" com o mapeamento estrito" if arq_modelo != "-" else " (mapeamento automático)"))


if __name__ == "__main__":
    main()
