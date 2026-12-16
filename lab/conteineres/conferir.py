#!/usr/bin/env python3
"""Confere a prova das regras de contêiner e de Kubernetes.

uso: conferir.py <pasta da coleta limpa> <pasta da coleta com os cenários> docker|k8s

Cada pasta é a que o "pentefino coletar" deixou (tem a subpasta *_analise).
Reprova se a máquina limpa tiver achado alto ou crítico, ou se algum cenário
não tiver virado o achado esperado, com a severidade esperada.
"""
import glob
import json
import os
import sys

ESPERADO = {
    "docker": [
        ("D1", "lnx.conteiner.raiz_montada", "alta", "pentefino-lab-priv"),
        ("D2", "lnx.conteiner.fuga", "crítica", "pentefino-lab-priv"),
        ("D3", "lnx.conteiner.binario_novo", "alta", "site"),
        ("D4", "lnx.conteiner.soquete", "baixa", "pentefino-lab-painel"),
        ("D5", "lnx.conteiner.capacidade_perigosa", "média", "pentefino-lab-cap"),
    ],
    "k8s": [
        ("K1", "lnx.conteiner.raiz_montada", "alta", "loja/pentefino-lab-priv"),
        ("K1", "lnx.k8s.pod_perigoso_criado", "alta", "loja/pentefino-lab-priv"),
        ("K2", "lnx.conteiner.fuga", "crítica", "loja/pentefino-lab-priv"),
        ("K3", "lnx.conteiner.binario_novo", "alta", "loja/site"),
        ("K4", "lnx.k8s.pod_estatico", "alta", "pentefino-lab-estatico"),
        ("K5", "lnx.k8s.exec_em_pod", "média", "loja/site"),
        ("K6", "lnx.k8s.admin_concedido", "alta", "pentefino-lab-admin"),
        ("K7", "lnx.k8s.segredos_lidos", "média", "system:serviceaccount:loja:pentefino-lab"),
        ("K8", "lnx.k8s.kubelet_aberto", "alta", "sem autenticação"),
    ],
}


def achados(pasta):
    arqs = glob.glob(os.path.join(pasta, "*_analise", "achados.json"))
    if len(arqs) != 1:
        sys.exit(f"{pasta}: esperava uma análise, achei {len(arqs)}")
    with open(arqs[0], encoding="utf-8") as f:
        d = json.load(f)
    if not d.get("integridade_ok"):
        sys.exit(f"{pasta}: o pacote não passou na conferência de integridade")
    return d.get("achados") or []


def main():
    if len(sys.argv) != 4 or sys.argv[3] not in ESPERADO:
        sys.exit(__doc__)
    limpo, ataque = achados(sys.argv[1]), achados(sys.argv[2])
    falhas = 0
    graves = [a for a in limpo if a["severidade"] in ("alta", "crítica")]
    print(f"máquina limpa: {len(limpo)} achado(s), {len(graves)} alto(s) ou crítico(s)")
    for a in limpo:
        print(f"  {a['severidade']:8} {a['regra']}: {a['titulo'][:100]}")
    falhas += len(graves)
    for cen, regra, sev, trecho in ESPERADO[sys.argv[3]]:
        ok = [a for a in ataque if a["regra"] == regra and trecho in a["titulo"]]
        if ok and ok[0]["severidade"] == sev:
            print(f"ok       {cen} {regra} ({sev}): {ok[0]['titulo'][:90]}")
        else:
            falhas += 1
            tem = f"veio como {ok[0]['severidade']}" if ok else "não apareceu"
            print(f"FALHOU   {cen} {regra} ({sev}, com {trecho!r} no título): {tem}")
    if falhas:
        print(f"REPROVADO: {falhas} falha(s)")
        sys.exit(1)
    print("APROVADO")


if __name__ == "__main__":
    main()
