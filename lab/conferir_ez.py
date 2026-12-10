"""Confere a saída de `triagem interpretar` com a das ferramentas de Eric
Zimmerman (PECmd, AppCompatCacheParser, AmcacheParser e EvtxECmd) sobre os
mesmos arquivos. Usado pela CI do Windows (conferencia.yml).

uso: python conferir_ez.py <pasta com CSVs do EZ> <pasta com JSONL do triagem>
Termina com código 1 se alguma conferência divergir.
"""
import csv
import glob
import json
import os
import sys
from datetime import datetime, timezone

ez, nosso = sys.argv[1], sys.argv[2]
falhas = []


def jsonl(nome):
    p = os.path.join(nosso, nome)
    if not os.path.exists(p):
        return []
    with open(p, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def csv_com(coluna, padrao="*.csv"):
    """Linhas de todos os CSVs do EZ que têm a coluna indicada."""
    linhas = []
    for p in glob.glob(os.path.join(ez, "**", padrao), recursive=True):
        with open(p, encoding="utf-8-sig", newline="") as f:
            r = csv.DictReader(f)
            if r.fieldnames and coluna in r.fieldnames:
                linhas.extend(r)
    return linhas


def ts(s):
    """Normaliza horários para segundos UTC (os formatos variam entre ferramentas)."""
    if not s:
        return None
    s = s.strip().replace("T", " ").replace("Z", "")
    for corte in (19,):
        try:
            return datetime.strptime(s[:corte], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def confere(nome, ok, detalhe):
    print(("OK    " if ok else "FALHA ") + nome + ": " + detalhe)
    if not ok:
        falhas.append(nome)


# ---- Prefetch: PECmd ----
pe = csv_com("RunCount")  # o CSV de linha do tempo do PECmd também tem ExecutableName
pf = jsonl("prefetch.jsonl")
if not pf and not pe:
    print("AVISO Prefetch: nenhum arquivo .pf na coleta (prefetch desativado no runner?)")
else:
    deles = {os.path.basename(r["SourceFilename"]).upper(): r for r in pe}
    divergentes = []
    for p in pf:
        n = os.path.basename(p["arquivo_origem"]).upper()
        r = deles.get(n)
        if r is None:
            divergentes.append(n + " ausente no PECmd")
            continue
        ult = max((ts(x) for x in p["ultimas_execucoes_utc"]), default=None)
        if int(r["RunCount"]) != p["execucoes"] or ts(r["LastRun"]) != ult or r["ExecutableName"].upper() != p["executavel"].upper():
            divergentes.append(f"{n}: nós {p['executavel']} {p['execucoes']} {ult} | PECmd {r['ExecutableName']} {r['RunCount']} {r['LastRun']}")
    confere("Prefetch x PECmd", not divergentes and len(pf) == len(deles),
            f"{len(pf)} arquivos nossos, {len(deles)} do PECmd" + ("; " + "; ".join(divergentes[:5]) if divergentes else ""))

# ---- Shimcache: AppCompatCacheParser ----
ac = csv_com("CacheEntryPosition")
sc = jsonl("shimcache.jsonl")
if ac or sc:
    ac = [r for r in ac if r.get("FromSlack", "False") != "True"]

    def compara(linhas):
        linhas = sorted(linhas, key=lambda r: int(r["CacheEntryPosition"]))
        dif = []
        for a, b in zip(linhas, sc):
            if a["Path"] != b["caminho"] or ts(a["LastModifiedTimeUTC"]) != ts(b["modificado_utc"]) or \
                    (a["Executed"] == "Yes") != (b["executado"] == "sim"):
                dif.append(f"posição {a['CacheEntryPosition']}: {a['Path']} {a['LastModifiedTimeUTC']} {a['Executed']} | {b['caminho']} {b['modificado_utc']} {b['executado']}")
        if len(linhas) != len(sc):
            dif.insert(0, f"{len(linhas)} entradas do AppCompatCacheParser")
        return dif

    # O AppCompatCacheParser lista todos os ControlSets; o triagem lê só o
    # corrente (Select\Current). Confere contra cada um e aceita o que bater.
    grupos = {}
    for r in ac:
        grupos.setdefault(r.get("ControlSet", "?"), []).append(r)
    res = {cs: compara(ls) for cs, ls in sorted(grupos.items())}
    bate = [cs for cs, d in res.items() if not d]
    melhor = bate[0] if bate else min(res, key=lambda cs: len(res[cs]), default="?")
    dif = res.get(melhor, [])
    confere("Shimcache x AppCompatCacheParser", bool(bate),
            f"{len(sc)} entradas nossas; ControlSets do AppCompatCacheParser: " +
            ", ".join(f"{cs}={len(ls)}" for cs, ls in sorted(grupos.items())) +
            f"; comparado com {melhor}" + ("; " + "; ".join(dif[:5]) if dif else ""))

# ---- Amcache: AmcacheParser ----
am = [r for r in csv_com("SHA1") if r.get("FullPath") is not None]
na = jsonl("amcache.jsonl")
if am or na:
    # linhas sem SHA1 nem caminho (entradas vazias do AmcacheParser) não têm o que conferir
    deles = {(r["SHA1"] or "").lower() + "|" + (r["FullPath"] or "").lower() for r in am} - {"|"}
    nossos = {(x["sha1"] or "") + "|" + (x["caminho"] or "").lower() for x in na}
    so_eles, so_nos = deles - nossos, nossos - deles
    confere("Amcache x AmcacheParser", not so_eles and not so_nos,
            f"{len(nossos)} arquivos nossos, {len(deles)} do AmcacheParser; só deles {sorted(so_eles)[:3]}; só nossos {sorted(so_nos)[:3]}")

# ---- EVTX: EvtxECmd ----
for arq in sorted(glob.glob(os.path.join(nosso, "evtx_*.jsonl"))):
    canal = os.path.basename(arq)[5:-6]
    ev = jsonl(os.path.basename(arq))
    # "registro" é o número do cabeçalho do registro, que o EvtxECmd chama de
    # RecordNumber (EventRecordId vem do XML e muda em logs exportados).
    ec = [r for r in csv_com("RecordNumber", f"*{canal}*.csv")]
    deles = {int(r["RecordNumber"]): r for r in ec}
    dif = []
    for e in ev:
        r = deles.get(e["registro"])
        if r is None:
            dif.append(f"registro {e['registro']} ausente no EvtxECmd (exemplos deles: {sorted(deles)[:3]})")
        elif int(r["EventId"]) != e["event_id"] or ts(r["TimeCreated"]) != ts(e["horario_utc"]) or r["Computer"] != e["computador"]:
            dif.append(f"registro {e['registro']}: {r['EventId']} {r['TimeCreated']} {r['Computer']} | {e['event_id']} {e['horario_utc']} {e['computador']}")
    confere(f"EVTX {canal} x EvtxECmd", len(ev) == len(deles) and not dif,
            f"{len(ev)} eventos nossos, {len(deles)} do EvtxECmd" + ("; " + "; ".join(dif[:5]) if dif else ""))

if falhas:
    print("\nDivergências em: " + ", ".join(falhas))
    sys.exit(1)
print("\nTodas as conferências bateram.")
