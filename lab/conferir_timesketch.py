#!/usr/bin/env python3
"""Importa o timesketch.jsonl num Timesketch de verdade e confere se todos os
eventos ficaram pesquisáveis. Precisa de timesketch-api-client e
timesketch-import-client.

    python3 lab/conferir_timesketch.py http://127.0.0.1 usuario senha timesketch.jsonl
"""
import json
import sys
import time

from timesketch_api_client import client, search
from timesketch_import_client import importer


def main():
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    servidor, usuario, senha, arquivo = sys.argv[1:]
    linhas = [json.loads(l) for l in open(arquivo, encoding="utf-8") if l.strip()]
    for campo in ("message", "datetime", "timestamp_desc"):
        faltam = sum(1 for d in linhas if not d.get(campo))
        if faltam:
            sys.exit(f"{faltam} linha(s) sem o campo obrigatório {campo}")
    api = client.TimesketchApi(servidor, usuario, senha)
    sketch = api.create_sketch("pentefino-forense", "Importação de teste da exportação do pentefino-forense")
    with importer.ImportStreamer() as fluxo:
        fluxo.set_sketch(sketch)
        fluxo.set_timeline_name("pentefino")
        fluxo.set_provider("pentefino-forense")
        fluxo.add_file(arquivo)
        linha_do_tempo = fluxo.timeline
    estado = "?"
    for _ in range(180):
        if not linha_do_tempo:
            linha_do_tempo = fluxo.timeline
        if linha_do_tempo:
            linha_do_tempo.lazyload_data(refresh_cache=True)
            estado = linha_do_tempo.status
            if estado in ("ready", "fail"):
                break
        time.sleep(5)
    if estado != "ready":
        detalhe = ""
        try:
            detalhe = json.dumps(linha_do_tempo.data_sources, ensure_ascii=False)[:2000]
        except Exception as e:  # noqa: BLE001
            detalhe = repr(e)
        sys.exit(f"FALHOU: a linha do tempo ficou no estado {estado}: {detalhe}")

    def contar(consulta):
        b = search.Search(sketch)
        b.query_string = consulta
        b.max_entries = 10
        return b.expected_size

    total = contar("*")
    por_tipo = {t: contar(f'data_type:"{t}"') for t in sorted({d["data_type"] for d in linhas})}
    print(f"eventos no arquivo: {len(linhas)} | pesquisáveis no Timesketch: {total}")
    for t, n in por_tipo.items():
        esperado = sum(1 for d in linhas if d["data_type"] == t)
        print(f"  {t}: {n} de {esperado}")
        if n != esperado:
            sys.exit("FALHOU: contagem por tipo difere")
    if total != len(linhas):
        sys.exit("FALHOU: nem todos os eventos foram importados")
    print("Timesketch: todos os eventos importados e pesquisáveis")


if __name__ == "__main__":
    main()
