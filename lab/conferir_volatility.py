#!/usr/bin/env python3
"""Compara a leitura própria da memória (Windows ou Linux) com o Volatility 3.

uso: conferir_volatility.py <saída do Volatility> <pasta da análise do pentefino>

A primeira pasta tem um JSON por plugin (vol -r json): windows.pslist,
windows.psscan, windows.modules, windows.modscan, windows.vadinfo,
windows.malfind e, se houver, windows.vadyarascan (formato do Volatility 3
2.28). A segunda é a saída do
"pentefino analisar" sobre a mesma imagem (memoria_processos.csv,
memoria_modulos.csv, memoria_regioes.csv).

Com imagem do Linux a primeira pasta tem linux.pslist, linux.psscan,
linux.lsmod, linux.hidden_modules, linux.proc.Maps, linux.sockstat e
linux.malfind e, se houver, linux.vmayarascan (lab/memoria/volatility.sh), e a
segunda traz também o memoria_soquetes.csv e o achados.json. O sistema é reconhecido pelos arquivos da primeira pasta.

Plugin do Volatility que falhou (saída vazia) aparece como NÃO COMPARADO e não
reprova. No kernel 7.0 os de módulos do Volatility 2.28.2 só rodam com o
remendo que o volatility.sh aplica; o uso do remendo é avisado aqui.

Sai com 1 se a lista de processos, a lista de módulos ou as regiões de algum
processo divergirem. As varreduras (psscan, modscan) usam heurísticas
diferentes nas duas ferramentas: a diferença é mostrada, e só reprova se a
varredura do Volatility achar um processo vivo que a nossa não achou.
"""
import csv
import datetime
import json
import os
import re
import sys

M48 = (1 << 48) - 1


def vol(pasta, nome):
    arq = os.path.join(pasta, nome + ".json")
    if not os.path.exists(arq):
        return None
    with open(arq, encoding="utf-8") as f:
        try:
            return json.load(f)
        except ValueError:
            return None  # o plugin falhou e deixou a saída vazia


def nosso(pasta, nome):
    with open(os.path.join(pasta, nome), encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def fechar(erros):
    for e in erros[:40]:
        print("DIVERGE:", e)
    if erros:
        print(f"REPROVADO: {len(erros)} divergência(s)")
        sys.exit(1)
    print("APROVADO")


ESTADOS = {"LISTEN": "escuta", "ESTABLISHED": "estabelecida", "UNCONNECTED": ""}


def linux(pv, pn):
    erros = []
    procs = {int(p["pid"]): p for p in nosso(pn, "memoria_processos.csv")}
    na_lista = {pid: p for pid, p in procs.items() if p["fora_da_lista"] != "true"}

    # 1. lista de processos (o pslist traz um registro por processo, não por thread)
    pslist = [v for v in vol(pv, "linux.pslist") if v["PID"] == v["TID"]]
    if not pslist:
        # O Volatility 2.28.2 não traduz endereços com paginação de 5 níveis:
        # tudo o que anda pelas listas do kernel volta vazio. Resta a varredura
        # da memória física, que acha os processos mas não segue ponteiros (o
        # pai sai 0): compara-se PID e nome dos vivos.
        vivos = {v["PID"]: v["COMM"] for v in vol(pv, "linux.psscan") if v["PID"] == v["TID"] and v["EXIT_STATE"] == "TASK_RUNNING"}
        meus = {pid: p["nome"] for pid, p in na_lista.items()}
        print("o linux.pslist do Volatility voltou vazio nesta imagem (paginação de 5 níveis?): só a varredura física é comparada")
        print(f"varredura de processos: vivos no Volatility {len(vivos)}, nosso {len(meus)}, com PID e nome iguais {len(set(vivos.items()) & set(meus.items()))}")
        if vivos != meus:
            erros.append(f"psscan: diferem {sorted(set(vivos.items()) ^ set(meus.items()))[:10]}")
        print("NÃO COMPARADO: pai, usuário, módulos, regiões, soquetes, malfind e YARA")
        return fechar(erros)
    dif = 0
    for v in pslist:
        n = na_lista.get(v["PID"])
        if n is None:
            dif += 1
            erros.append(f"pslist: PID {v['PID']} {v['COMM']} não está na nossa lista")
            continue
        for rotulo, a, b in (("pai", int(n["ppid"]), v["PPID"]), ("nome", n["nome"], v["COMM"]), ("uid", int(n["uid"]), v["UID"])):
            if a != b:
                dif += 1
                erros.append(f"pslist: PID {v['PID']} {rotulo}: nosso {a!r}, Volatility {b!r}")
    for pid in sorted(set(na_lista) - {v["PID"] for v in pslist}):
        dif += 1
        erros.append(f"pslist: PID {pid} {na_lista[pid]['nome']} só na nossa lista")
    print(f"processos na lista do kernel: Volatility {len(pslist)}, nosso {len(na_lista)}, diferenças {dif}")

    # 1b. hora de início: a nossa é em segundos desde a inicialização e a dele é
    # data e hora; a diferença entre as duas tem de ser a mesma em todo processo
    bases = []
    for v in pslist:
        n = na_lista.get(v["PID"])
        if n is not None and v.get("CREATION TIME"):
            bases.append((datetime.datetime.fromisoformat(v["CREATION TIME"]).timestamp() - float(n["inicio_s_desde_o_boot"]), v["PID"]))
    if bases:
        meio = sorted(b for b, _ in bases)[len(bases) // 2]
        fora = [(pid, b - meio) for b, pid in bases if abs(b - meio) > 0.002]
        print(f"hora de início: {len(bases)} processos comparados, fora de 2 ms {len(fora)}")
        for pid, d in fora:
            erros.append(f"hora de início: PID {pid} difere {d:+.3f} s dos demais")
    else:
        print("hora de início: NÃO COMPARADO, o Volatility não deu a hora de criação nesta imagem")

    # 2. varredura de processos: a nossa leitura não varre; mostra o que só a dele acha
    psscan = [v for v in vol(pv, "linux.psscan") if v["PID"] == v["TID"]]
    so_vol = [v for v in psscan if v["PID"] not in procs]
    so_nos = sorted(set(procs) - {v["PID"] for v in psscan})
    print(f"varredura de processos: Volatility {len(psscan)}, nosso {len(procs)}; só no Volatility {len(so_vol)}, só no nosso {len(so_nos)}")
    for v in so_vol:
        print(f"  só no Volatility: PID {v['PID']} {v['COMM']} estado {v['EXIT_STATE']}")
        if v["EXIT_STATE"] == "TASK_RUNNING":
            erros.append(f"psscan: processo vivo PID {v['PID']} {v['COMM']} não está na nossa leitura")
    for pid in so_nos:
        print(f"  só no nosso: PID {pid} {procs[pid]['nome']}")

    for nome in ("linux.lsmod", "linux.hidden_modules"):
        if os.path.exists(os.path.join(pv, nome + ".remendo")):
            print(f"aviso: {nome} rodou com o remendo da coluna Taints (ver lab/memoria/volatility.sh)")

    # 3. módulos do kernel na lista
    mods = nosso(pn, "memoria_modulos.csv")
    nl = {m["nome"]: m for m in mods if m["na_lista_do_kernel"] == "true"}
    lsmod = vol(pv, "linux.lsmod")
    dif = 0
    if lsmod is None:
        print("módulos na lista do kernel: NÃO COMPARADO, o linux.lsmod do Volatility falhou nesta imagem")
        lsmod = []
        nl = {}
    for v in lsmod:
        n = nl.get(v["Module Name"])
        if n is None:
            dif += 1
            erros.append(f"lsmod: {v['Module Name']} não está na nossa lista")
        elif int(n["bytes"]) != v["Code Size"]:
            dif += 1
            erros.append(f"lsmod: {v['Module Name']} tamanho: nosso {n['bytes']}, Volatility {v['Code Size']}")
    for nome in sorted(set(nl) - {v["Module Name"] for v in lsmod}):
        dif += 1
        erros.append(f"lsmod: {nome} só na nossa lista")
    if lsmod:
        print(f"módulos na lista do kernel: Volatility {len(lsmod)}, nosso {len(nl)}, diferenças {dif}")

    # 4. módulos escondidos
    hm = vol(pv, "linux.hidden_modules")
    en = sorted(m["nome"] for m in mods if m["escondido"] == "true")
    if hm is None:
        print(f"módulos escondidos: NÃO COMPARADO, o linux.hidden_modules do Volatility falhou nesta imagem; nosso {en}")
    else:
        ev = sorted(v["Module Name"] for v in hm)
        print(f"módulos escondidos: Volatility {ev}, nosso {en}")
        if ev != en:
            erros.append(f"hidden_modules: Volatility {ev}, nosso {en}")

    # 5. regiões de memória por processo
    maps = vol(pv, "linux.proc.Maps")
    cont, rwx = {}, {}
    for v in maps:
        cont[v["PID"]] = cont.get(v["PID"], 0) + 1
        if v["Flags"] == "rwx" and v["File Path"] == "Anonymous Mapping":
            rwx[v["PID"]] = rwx.get(v["PID"], 0) + 1
    dif = 0
    for pid, n in na_lista.items():
        a, b = int(n["regioes"]), cont.get(pid, 0)
        ar, br = int(n["regioes_rwx_anonimas"]), rwx.get(pid, 0)
        if a != b or ar != br:
            dif += 1
            erros.append(f"proc.Maps: PID {pid} {n['nome']}: regiões nosso {a}, Volatility {b}; anônimas rwx nosso {ar}, Volatility {br}")
    print(f"regiões de memória: {len(na_lista)} processos comparados, {len(maps)} regiões no Volatility, processos diferentes {dif}")

    # 6. soquetes de rede (IPv4 e IPv6) por processo e descritor
    fam = {"AF_INET": "inet", "AF_INET6": "inet6"}
    sv = {}
    for v in vol(pv, "linux.sockstat"):
        if v["Family"] in fam and v["PID"] == v["TID"]:
            est = ESTADOS.get(v["State"], v["State"])
            ligado = est == "estabelecida"
            sv[(v["PID"], v["FD"])] = (fam[v["Family"]], v["Proto"].lower(), est if v["Proto"] == "TCP" else "",
                                       v["Source Addr"], int(v["Source Port"]),
                                       v["Destination Addr"] if ligado else "", int(v["Destination Port"]) if ligado else 0)
    sn = {}
    for r in nosso(pn, "memoria_soquetes.csv"):
        if r["familia"] in fam.values():
            ligado = r["estado"] == "estabelecida"
            sn[(int(r["pid"]), int(r["descritor"]))] = (r["familia"], r["tipo"], r["estado"] if r["tipo"] == "tcp" else "",
                                                        r["endereco_local"], int(r["porta_local"]),
                                                        r["endereco_remoto"] if ligado else "", int(r["porta_remota"]) if ligado else 0)
    dif = 0
    for k in sorted(set(sv) | set(sn)):
        if sv.get(k) != sn.get(k):
            dif += 1
            erros.append(f"sockstat: PID {k[0]} descritor {k[1]}: nosso {sn.get(k)}, Volatility {sv.get(k)}")
    print(f"soquetes de rede: Volatility {len(sv)}, nosso {len(sn)}, diferenças {dif}")

    # 7. malfind e o conteúdo da região extraída
    mal = vol(pv, "linux.malfind") or []
    pm = sorted({v["PID"] for v in mal})
    sem = [pid for pid in pm if pid in na_lista and int(na_lista[pid]["regioes_rwx_anonimas"]) == 0]
    print(f"malfind: {len(mal)} regiões em {len(pm)} processos; sem região anônima rwx na nossa leitura: {len(sem)}")
    for pid in sem:
        erros.append(f"malfind: PID {pid} apontado pelo Volatility e sem região rwx na nossa leitura")
    iguais = comparadas = 0
    for r in nosso(pn, "memoria_regioes.csv"):
        for v in mal:
            if v["PID"] == int(r["pid"]) and v["Start"] == int(r["inicio"], 16):
                esperado = bytes.fromhex(v["Hexdump"].replace(" ", ""))
                with open(os.path.join(pn, r["arquivo"]), "rb") as f:
                    lido = f.read(len(esperado))
                comparadas += 1
                if esperado and lido == esperado and v["End"] == int(r["fim"], 16):
                    iguais += 1
                else:
                    erros.append(f"conteúdo: PID {r['pid']} região {r['inicio']}: começo ou fim diferente do que o malfind mostra")
    print(f"conteúdo das regiões extraídas: {comparadas} comparadas com o malfind, {iguais} com o mesmo começo")
    if comparadas == 0 and mal:
        erros.append("conteúdo: nenhuma região do malfind entre as que extraímos")

    # 8. YARA por processo: mesmas regras e processos, e toda ocorrência dele
    # cai dentro de uma região que a nossa análise apontou
    yar = vol(pv, "linux.vmayarascan")
    if yar is not None:
        with open(os.path.join(pn, "achados.json"), encoding="utf-8") as f:
            ach = json.load(f)
        ach = ach if isinstance(ach, list) else ach["achados"]
        nossos = []
        for a in ach:
            m = re.search(r"na memória: (\S+), processo .* \(PID (\d+)\), região ([0-9a-f]+)-([0-9a-f]+)", a["titulo"]) if a.get("regra") == "yara.memoria" else None
            if m:
                nossos.append((m.group(1), int(m.group(2)), int(m.group(3), 16), int(m.group(4), 16)))
        pv_ = sorted({(v["Rule"], v["PID"]) for v in yar})
        pn_ = sorted({(r, p) for r, p, _, _ in nossos})
        dentro = sum(1 for v in yar if any(r == v["Rule"] and p == v["PID"] and i <= v["Offset"] < f for r, p, i, f in nossos))
        print(f"YARA por processo: Volatility {pv_} em {len(yar)} ocorrências, nosso {pn_}; ocorrências dentro das nossas regiões: {dentro}")
        if pv_ != pn_ or dentro != len(yar) or not yar:
            erros.append(f"vmayarascan: Volatility {pv_} ({len(yar)} ocorrências, {dentro} dentro), nosso {pn_}")
    fechar(erros)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    pv, pn = sys.argv[1], sys.argv[2]
    if os.path.exists(os.path.join(pv, "linux.pslist.json")):
        return linux(pv, pn)
    erros = []

    procs = nosso(pn, "memoria_processos.csv")
    na_lista = {int(p["pid"]): p for p in procs if p["na_lista_do_kernel"] == "true"}
    todos = {}
    for p in procs:
        todos.setdefault(int(p["pid"]), []).append(p)

    # 1. lista de processos
    pslist = vol(pv, "windows.pslist")
    dif = 0
    for v in pslist:
        n = na_lista.get(v["PID"])
        if n is None:
            dif += 1
            erros.append(f"pslist: PID {v['PID']} {v['ImageFileName']} não está na nossa lista")
            continue
        campos = [
            ("pai", int(n["ppid"]), v["PPID"]),
            ("nome", n["nome"], v["ImageFileName"]),
            ("criação", n["criacao_utc"][:19], (v["CreateTime"] or "")[:19]),
        ]
        # threads só se compara em processo vivo: o contador muda no encerramento
        if not n["saida_utc"]:
            campos.append(("threads", int(n["threads"]), v["Threads"]))
        for rotulo, a, b in campos:
            if a != b:
                dif += 1
                erros.append(f"pslist: PID {v['PID']} {rotulo}: nosso {a!r}, Volatility {b!r}")
    so_nossos = set(na_lista) - {v["PID"] for v in pslist}
    for pid in sorted(so_nossos):
        dif += 1
        erros.append(f"pslist: PID {pid} {na_lista[pid]['nome']} só na nossa lista")
    print(f"processos na lista do kernel: Volatility {len(pslist)}, nosso {len(na_lista)}, diferenças {dif}")

    # 2. varredura de processos
    psscan = vol(pv, "windows.psscan")
    so_vol = [v for v in psscan if v["PID"] not in todos]
    so_nos = sorted(set(todos) - {v["PID"] for v in psscan})
    print(f"varredura de processos: Volatility {len(psscan)}, nosso {len(procs)}; só no Volatility {len(so_vol)}, só no nosso {len(so_nos)}")
    for v in so_vol:
        vivo = not v["ExitTime"] and (v["Threads"] or 0) > 0
        print(f"  só no Volatility: PID {v['PID']} {v['ImageFileName']} threads {v['Threads']} saída {v['ExitTime']}")
        if vivo:
            erros.append(f"psscan: processo vivo PID {v['PID']} {v['ImageFileName']} não achado pela nossa varredura")
    for pid in so_nos:
        p = todos[pid][0]
        print(f"  só no nosso: PID {pid} {p['nome']} saída {p['saida_utc'] or '-'} {p['avisos']}")

    # 3. módulos do kernel
    mods = nosso(pn, "memoria_modulos.csv")
    nl = {int(m["base"], 16) & M48: m for m in mods if m["na_lista_do_kernel"] == "true"}
    modules = vol(pv, "windows.modules")
    dif = 0
    for v in modules:
        n = nl.get(v["Base"] & M48)
        if n is None:
            dif += 1
            erros.append(f"modules: {v['Name']} em {v['Base']:#x} não está na nossa lista")
            continue
        for rotulo, a, b in (("tamanho", int(n["bytes"]), v["Size"]), ("nome", n["nome"], v["Name"]), ("caminho", n["caminho"], v["Path"])):
            if a != b:
                dif += 1
                erros.append(f"modules: {v['Name']} {rotulo}: nosso {a!r}, Volatility {b!r}")
    for b in sorted(set(nl) - {v["Base"] & M48 for v in modules}):
        dif += 1
        erros.append(f"modules: {nl[b]['nome']} só na nossa lista")
    print(f"módulos na lista do kernel: Volatility {len(modules)}, nosso {len(nl)}, diferenças {dif}")

    # 4. varredura de módulos
    modscan = vol(pv, "windows.modscan")
    bn = {int(m["base"], 16) & M48 for m in mods}
    bv = {v["Base"] & M48 for v in modscan}
    print(f"varredura de módulos: Volatility {len(modscan)}, nosso {len(mods)}; só no Volatility {len(bv - bn)}, só no nosso {len(bn - bv)}")
    for v in modscan:
        if v["Base"] & M48 not in bn:
            print(f"  só no Volatility: {v['Name']} base {v['Base']:#x} tamanho {v['Size']}")
    for m in mods:
        if int(m["base"], 16) & M48 not in bv:
            print(f"  só no nosso: {m['nome']} base {m['base']} carregado {m['carregado']}")
    escondidos = [m for m in mods if m["escondido"] == "true"]

    # 5. regiões de memória por processo
    vad = vol(pv, "windows.vadinfo")
    cont, rwx = {}, {}
    for v in vad:
        cont[v["PID"]] = cont.get(v["PID"], 0) + 1
        if v["PrivateMemory"] == 1 and v["Protection"] == "PAGE_EXECUTE_READWRITE":
            rwx[v["PID"]] = rwx.get(v["PID"], 0) + 1
    dif = comparados = 0
    for pid, n in na_lista.items():
        if n["saida_utc"]:
            continue
        comparados += 1
        a, b = int(n["regioes"]), cont.get(pid, 0)
        ar, br = int(n["regioes_rwx_privadas"]), rwx.get(pid, 0)
        if a != b or ar != br:
            dif += 1
            erros.append(f"vadinfo: PID {pid} {n['nome']}: regiões nosso {a}, Volatility {b}; privadas rwx nosso {ar}, Volatility {br}")
    print(f"regiões de memória: {comparados} processos comparados, {len(vad)} regiões no Volatility, processos diferentes {dif}")

    # 6. malfind: todo processo que ele aponta tem região privada rwx na nossa leitura
    mal = vol(pv, "windows.malfind") or []
    pm = sorted({v["PID"] for v in mal})
    sem = [pid for pid in pm if pid in na_lista and int(na_lista[pid]["regioes_rwx_privadas"]) == 0]
    print(f"malfind: {len(mal)} regiões em {len(pm)} processos; sem região privada rwx na nossa leitura: {len(sem)}")
    for pid in sem:
        erros.append(f"malfind: PID {pid} apontado pelo Volatility e sem região rwx na nossa leitura")

    # o começo de cada região que extraímos é o mesmo que o malfind mostra
    iguais = comparadas = 0
    for r in nosso(pn, "memoria_regioes.csv"):
        for v in mal:
            if v["PID"] == int(r["pid"]) and v["Start VPN"] == int(r["inicio"], 16):
                esperado = bytes(int(x, 16) for x in v["Hexdump"].split() if len(x) == 2 and all(c in "0123456789abcdef" for c in x))
                with open(os.path.join(pn, r["arquivo"]), "rb") as f:
                    lido = f.read(len(esperado))
                comparadas += 1
                if esperado and lido == esperado:
                    iguais += 1
                else:
                    erros.append(f"conteúdo: PID {r['pid']} região {r['inicio']}: começo diferente do que o malfind mostra")
    print(f"conteúdo das regiões extraídas: {comparadas} comparadas com o malfind, {iguais} com o mesmo começo")

    # 7. YARA: o que o vadyarascan achou cai nas regiões que extraímos
    yar = vol(pv, "windows.vadyarascan")
    if yar is not None:
        regs = nosso(pn, "memoria_regioes.csv")
        faixas = [(int(r["pid"]), int(r["inicio"], 16), int(r["fim"], 16)) for r in regs]
        dentro = sum(1 for v in yar if any(p == v["PID"] and i <= v["Offset"] < f for p, i, f in faixas))
        pids = sorted({(v["PID"], v["ImageFileName"]) for v in yar})
        print(f"vadyarascan: {len(yar)} ocorrências em {pids}; dentro das regiões que extraímos: {dentro}")
        for pid, nome in pids:
            if not any(p == pid for p, _, _ in faixas):
                print(f"  PID {pid} {nome}: ocorrência fora das regiões extraídas (não é região privada rwx)")
    print(f"módulos escondidos na nossa leitura: {len(escondidos)}")
    fechar(erros)


if __name__ == "__main__":
    main()
