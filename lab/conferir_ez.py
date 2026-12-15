"""Confere a saída de `pentefino interpretar` com a das ferramentas de Eric
Zimmerman (PECmd, AppCompatCacheParser, AmcacheParser, EvtxECmd, MFTECmd,
LECmd e JLECmd) sobre os
mesmos arquivos. Usado pela CI do Windows (conferencia.yml).

uso: python conferir_ez.py <pasta com CSVs do EZ> <pasta com JSONL do pentefino>
Termina com código 1 se alguma conferência divergir.
"""
import csv
import glob
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from despejar_mft import Bruto  # noqa: E402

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
    # data zerada: as ferramentas de referência deixam em branco, nós gravamos o ano 1
    if not s or s.startswith("0001-01-01"):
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
        # a mais recente de todas: o primeiro horário guardado no arquivo nem sempre é o
        # maior (execuções quase simultâneas ficam fora de ordem por frações de segundo)
        dele_ult = max((t for t in (ts(v) for k, v in r.items() if k == "LastRun" or k.startswith("PreviousRun")) if t), default=None)
        if int(r["RunCount"]) != p["execucoes"] or dele_ult != ult or r["ExecutableName"].upper() != p["executavel"].upper():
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

# ---- Diário USN: MFTECmd ----
nu = jsonl("usn.jsonl")
mu = csv_com("UpdateReasons")  # a coluna UpdateSequenceNumber também existe no CSV da $MFT
if nu or mu:
    deles = {int(r["UpdateSequenceNumber"]): r for r in mu}
    dif = []
    for x in nu:
        r = deles.get(x["usn"])
        if r is None:
            if len(dif) < 5:
                dif.append(f"USN {x['usn']} ({x['nome']}) ausente no MFTECmd")
            else:
                dif.append("")
        elif r["Name"] != x["nome"] or int(r["EntryNumber"]) != x["entrada_mft"] or \
                int(r["ParentEntryNumber"]) != x["entrada_mft_pai"] or ts(r["UpdateTimestamp"]) != ts(x["horario_utc"]):
            dif.append(f"USN {x['usn']}: {r['Name']} {r['EntryNumber']} {r['UpdateTimestamp']} | {x['nome']} {x['entrada_mft']} {x['horario_utc']}")
    confere("Diário USN x MFTECmd", len(nu) == len(deles) and not dif,
            f"{len(nu)} registros nossos, {len(deles)} do MFTECmd" + ("; " + "; ".join([d for d in dif if d][:5]) + f" ({len(dif)} divergências)" if dif else ""))

# ---- Atalhos: LECmd ----
nl = jsonl("lnk.jsonl")
# o CSV do JLECmd também tem TargetIDAbsolutePath; o do LECmd não tem AppId
ml = [r for r in csv_com("TargetIDAbsolutePath") if "AppId" not in r]
if nl or ml:
    deles = {os.path.basename(r["SourceFile"]).lower(): r for r in ml}
    dif = []
    for x in nl:
        n = os.path.basename(x["arquivo_origem"]).lower()
        r = deles.get(n)
        if r is None:
            dif.append(n + " ausente no LECmd")
            continue
        pares = [("LocalPath", x.get("caminho_local", "")), ("Arguments", x.get("argumentos", "")),
                 ("RelativePath", x.get("caminho_relativo", "")), ("WorkingDirectory", x.get("pasta_trabalho", "")),
                 ("MachineID", x.get("maquina", "")), ("VolumeSerialNumber", x.get("serie_volume", ""))]
        for col, nosso_valor in pares:
            if col in r and (r[col] or "").strip() != (nosso_valor or "").strip():
                dif.append(f"{n} {col}: LECmd {r[col]!r} | nós {nosso_valor!r}")
        if "TargetModified" in r and ts(r["TargetModified"]) != ts(x["modificacao_alvo_utc"]) and r["TargetModified"]:
            dif.append(f"{n} TargetModified: LECmd {r['TargetModified']} | nós {x['modificacao_alvo_utc']}")
    confere("Atalhos x LECmd", len(nl) == len(deles) and not dif,
            f"{len(nl)} atalhos nossos, {len(deles)} do LECmd" + ("; " + "; ".join(dif[:5]) if dif else ""))

# ---- Jump Lists: JLECmd ----
nj = jsonl("jumplist.jsonl")
# o CSV do MFTECmd para o $J também tem EntryNumber; o do JLECmd tem AppId
mj = [r for r in csv_com("EntryNumber") if "AppId" in r]
if nj or mj:
    def chave_jl(arq, numero):
        return os.path.basename(arq).lower() + "|" + str(numero).lower()
    deles = {chave_jl(r["SourceFile"], int(r["EntryNumber"], 16) if not r["EntryNumber"].isdigit() else int(r["EntryNumber"])): r for r in mj}
    nossos = {chave_jl(x["arquivo_origem"], x["numero"]): x for x in nj if x["artefato"] == "jumplist"}
    dif = []
    for k, x in nossos.items():
        r = deles.get(k)
        if r is None:
            dif.append(k + " ausente no JLECmd")
        elif "LastModified" in r and ts(r["LastModified"]) != ts(x["ultimo_uso_utc"]):
            dif.append(f"{k}: JLECmd {r['LastModified']} | nós {x['ultimo_uso_utc']}")
    confere("Jump Lists x JLECmd", len(nossos) == len(deles) and not dif,
            f"{len(nossos)} itens nossos, {len(deles)} do JLECmd" + ("; " + "; ".join(dif[:5]) if dif else ""))
else:
    print("AVISO Jump Lists: o usuário da CI não tem Jump Lists automáticas")

# ---- SRUM: SrumECmd ----
ns = jsonl("srum.jsonl")
sa, sr = csv_com("ForegroundBytesRead", "*AppResourceUseInfo*"), csv_com("BytesSent", "*NetworkUsages*")
if os.path.exists(os.path.join(nosso, "srum.jsonl")) and glob.glob(os.path.join(ez, "**", "*SrumECmd*.csv"), recursive=True):
    dif = []
    nossos = {x["id"]: (ts(x["horario_utc"]), x["usuario_sid"], x["bytes_lidos_primeiro_plano"], x["bytes_gravados_primeiro_plano"],
                        x["bytes_lidos_segundo_plano"], x["bytes_gravados_segundo_plano"]) for x in ns if x["artefato"] == "srum_aplicativo"}
    deles = {int(r["Id"]): (ts(r["Timestamp"]), r["Sid"], int(r["ForegroundBytesRead"]), int(r["ForegroundBytesWritten"]),
                            int(r["BackgroundBytesRead"]), int(r["BackgroundBytesWritten"])) for r in sa}
    dif += [f"aplicativo {k}: nós {nossos.get(k)} | SrumECmd {deles.get(k)}" for k in sorted(set(nossos) | set(deles)) if nossos.get(k) != deles.get(k)]
    rn = {x["id"]: (ts(x["horario_utc"]), x["usuario_sid"], x["bytes_enviados"], x["bytes_recebidos"]) for x in ns if x["artefato"] == "srum_rede"}
    rd = {int(r["Id"]): (ts(r["Timestamp"]), r["Sid"], int(r["BytesSent"]), int(r["BytesReceived"])) for r in sr}
    dif += [f"rede {k}: nós {rn.get(k)} | SrumECmd {rd.get(k)}" for k in sorted(set(rn) | set(rd)) if rn.get(k) != rd.get(k)]
    confere("SRUM x SrumECmd", not dif,
            f"{len(nossos)} amostras de aplicativo nossas, {len(deles)} do SrumECmd; {len(rn)} de rede nossas, {len(rd)} do SrumECmd"
            + ("; " + "; ".join(str(d) for d in dif[:5]) + f" ({len(dif)} divergências)" if dif else ""))
else:
    print("AVISO SRUM: SRUDB.dat não coletado ou SrumECmd sem saída")

# ---- Bodyfile exportado da $MFT: MFTECmd ----
corpo = os.path.join(nosso, "bodyfile.txt")
mm = [r for r in csv_com("LastRecordChange0x10") if r.get("IsAds", "False") != "True"]
if os.path.exists(corpo) and mm:
    deles = {}
    for r in mm:
        deles.setdefault((int(r["EntryNumber"]), int(r["SequenceNumber"])), []).append(r)

    def seg(s):
        t = ts(s)
        return int(t.timestamp()) if t else 0

    dif, vistos, desempate, desempate_bruto, bruto = [], set(), [], [], None
    with open(corpo, encoding="utf-8") as f:
        for linha in f:
            c = linha.rstrip("\n").split("|")
            ent, seq = (int(v) for v in c[2].split("-"))
            vistos.add((ent, seq))
            candidatos = deles.get((ent, seq))
            if not candidatos:
                dif.append(f"registro {ent}-{seq} ({c[1]}) ausente no MFTECmd")
                continue
            nosso_reg = (int(c[7]), int(c[8]), int(c[9]), int(c[10]))
            caminho = c[1].replace(" (deleted)", "")[2:].replace("/", "\\").lower()
            ok = False
            for r in candidatos:
                dele = (seg(r["LastAccess0x10"]), seg(r["LastModified0x10"]), seg(r["LastRecordChange0x10"]), seg(r["Created0x10"]))
                pai = r["ParentPath"].lstrip(".").lower()
                caminho_dele = (pai.rstrip("\\") + "\\" + r["FileName"]).lower()
                desconhecido = "pathunknown" in pai or caminho.startswith("\\?")
                if dele == nosso_reg and (desconhecido or caminho_dele == caminho or ent == 5) \
                        and (c[3].startswith("d") == (r["IsDirectory"] == "True")) \
                        and (c[3].startswith("d") or int(r["FileSize"] or 0) == int(c[6])) \
                        and (("(deleted)" in c[1]) == (r["InUse"] != "True")):
                    ok = True
                    break
            if not ok and not c[3].startswith("d") and "(deleted)" not in c[1]:
                # Só o tamanho difere? Em arquivo com vários fluxos espalhados por registros de
                # extensão (compactação WOF), o MFTECmd às vezes informa o tamanho do fluxo com
                # nome. O desempate é o próprio sistema de arquivos: vale quem bate com ele.
                sem_tam = False
                for r in candidatos:
                    dele = (seg(r["LastAccess0x10"]), seg(r["LastModified0x10"]), seg(r["LastRecordChange0x10"]), seg(r["Created0x10"]))
                    if dele == nosso_reg and r["FileName"].lower() == caminho.rsplit("\\", 1)[-1] and r["InUse"] == "True":
                        sem_tam = True
                try:
                    no_disco = os.path.getsize(c[1])
                except OSError:
                    no_disco = -1
                if sem_tam and no_disco == int(c[6]):
                    desempate.append(f"{c[1]}: {c[6]} bytes no disco e no nosso, {candidatos[0]['FileSize']} no MFTECmd")
                    ok = True
                elif sem_tam and no_disco != int(candidatos[0]["FileSize"] or 0):
                    # O disco não desempata: arquivo aberto pelo sistema (log de ETW em
                    # LogFiles\\WMI\\RtBackup), que a conta do teste não lê (-1) ou que continuou
                    # crescendo. O desempate passa a ser o dado bruto da $MFT, lido por um
                    # terceiro código: o tamanho real do fluxo $DATA sem nome, no trecho de VCN 0,
                    # esteja ele no registro base ou num de extensão.
                    # PENTEFINO_MFT: a $MFT trazida da máquina, quando a comparação roda fora dela
                    origem = os.environ.get("PENTEFINO_MFT") or candidatos[0].get("SourceFile", "")
                    if bruto is None and os.path.exists(origem):
                        bruto = Bruto(origem)
                    lido = bruto.tamanho(ent) if bruto else None
                    if lido == int(c[6]):
                        desempate_bruto.append(f"{c[1]}: {c[6]} bytes no nosso e no dado bruto da $MFT, {candidatos[0]['FileSize']} no MFTECmd")
                        ok = True
                    else:
                        no_disco = f"{no_disco} (dado bruto da $MFT: {lido})"
            if not ok:
                r = candidatos[0]
                dif.append(f"{ent}-{seq}: nós {linha.strip()} | MFTECmd {r['ParentPath']}\\{r['FileName']} tam {r['FileSize']} "
                           f"A {r['LastAccess0x10']} M {r['LastModified0x10']} C {r['LastRecordChange0x10']} B {r['Created0x10']} dir {r['IsDirectory']} uso {r['InUse']}"
                           + (f" | no disco agora: {no_disco} bytes" if not c[3].startswith("d") and "(deleted)" not in c[1] else ""))
    faltam = [k for k in deles if k not in vistos]
    confere("Bodyfile da $MFT x MFTECmd", not dif and not faltam,
            f"{len(vistos)} registros nossos, {len(deles)} do MFTECmd" + (f"; {len(faltam)} só no MFTECmd, ex.: {faltam[:3]}" if faltam else "")
            + (f"; {len(desempate)} tamanho(s) em que o MFTECmd difere de nós e do sistema de arquivos, ex.: {desempate[0]}" if desempate else "")
            + (f"; {len(desempate_bruto)} tamanho(s) em que o disco não desempata e o dado bruto da $MFT confirma o nosso: " + "; ".join(desempate_bruto[:3]) if desempate_bruto else "")
            + ("; " + "; ".join(dif[:6]) + f" (total {len(dif)})" if dif else ""))
else:
    print("AVISO Bodyfile: $MFT não coletada ou MFTECmd sem saída")

# ---- Datas do $FILE_NAME: MFTECmd ----
# O MFTECmd só preenche as colunas 0x30 quando elas diferem das 0x10.
nm = jsonl("mft.jsonl")
if nm and mm:
    deles = {}
    for r in mm:
        deles.setdefault((int(r["EntryNumber"]), int(r["SequenceNumber"])), []).append(r)
    # Quando o registro base só tem o nome curto (8.3) e o longo está num registro de
    # extensão, cada $FILE_NAME tem as suas datas. O MFTECmd mostra as do nome longo;
    # nós gravamos uma linha para cada nome, então a do nome longo também vale.
    do_longo = {}
    for x in nm:
        if x.get("nome_em_registro_de_extensao"):
            do_longo.setdefault((x["entrada"], x["sequencia"]), []).append((ts(x["criacao_nome_utc"]), ts(x["modificacao_nome_utc"])))
    dif, comparados, diferentes, pelo_longo = [], 0, 0, 0
    for x in nm:
        if x.get("nome_em_registro_de_extensao"):
            continue
        candidatos = deles.get((x["entrada"], x["sequencia"]))
        if not candidatos:
            continue  # ausência já é apontada na conferência do bodyfile
        comparados += 1
        nosso_reg = (ts(x["criacao_utc"]), ts(x["criacao_nome_utc"]), ts(x["modificacao_nome_utc"]))
        if nosso_reg[0] != nosso_reg[1]:
            diferentes += 1
        ok = False
        for r in candidatos:
            dele = (ts(r["Created0x10"]), ts(r["Created0x30"] or r["Created0x10"]), ts(r["LastModified0x30"] or r["LastModified0x10"]))
            if dele == nosso_reg:
                ok = True
                break
            if dele[0] == nosso_reg[0] and dele[1:] in do_longo.get((x["entrada"], x["sequencia"]), []):
                ok = True
                pelo_longo += 1
                break
        if not ok:
            r = candidatos[0]
            dif.append(f"{x['entrada']}-{x['sequencia']} {x['nome']}: nós {x['criacao_utc']} / {x['criacao_nome_utc']} / {x['modificacao_nome_utc']} | "
                       f"MFTECmd {r['Created0x10']} / {r['Created0x30']} / {r['LastModified0x30']}")
    confere("Datas do $FILE_NAME x MFTECmd", comparados > 0 and not dif,
            f"{comparados} registros comparados, {diferentes} com criação diferente entre $STANDARD_INFORMATION e $FILE_NAME"
            + (f"; {pelo_longo} conferido(s) pelas datas do nome longo, que está num registro de extensão" if pelo_longo else "")
            + ("; " + "; ".join(dif[:5]) + f" ({len(dif)} divergências)" if dif else ""))
else:
    print("AVISO Datas do $FILE_NAME: mft.jsonl ausente ou MFTECmd sem saída")

if falhas:
    print("\nDivergências em: " + ", ".join(falhas))
    sys.exit(1)
print("\nTodas as conferências bateram.")
