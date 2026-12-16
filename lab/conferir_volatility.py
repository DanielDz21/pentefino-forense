#!/usr/bin/env python3
"""Compara a leitura própria da memória do Windows com o Volatility 3.

uso: conferir_volatility.py <saída do Volatility> <pasta da análise do pentefino>

A primeira pasta tem um JSON por plugin (vol -r json): windows.pslist,
windows.psscan, windows.modules, windows.modscan, windows.vadinfo,
windows.malfind e, se houver, windows.vadyarascan (formato do Volatility 3
2.28). A segunda é a saída do
"pentefino analisar" sobre a mesma imagem (memoria_processos.csv,
memoria_modulos.csv, memoria_regioes.csv).

Sai com 1 se a lista de processos, a lista de módulos ou as regiões de algum
processo divergirem. As varreduras (psscan, modscan) usam heurísticas
diferentes nas duas ferramentas: a diferença é mostrada, e só reprova se a
varredura do Volatility achar um processo vivo que a nossa não achou.
"""
import csv
import json
import os
import sys

M48 = (1 << 48) - 1


def vol(pasta, nome):
    arq = os.path.join(pasta, nome + ".json")
    if not os.path.exists(arq):
        return None
    with open(arq, encoding="utf-8") as f:
        return json.load(f)


def nosso(pasta, nome):
    with open(os.path.join(pasta, nome), encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    pv, pn = sys.argv[1], sys.argv[2]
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

    for e in erros[:40]:
        print("DIVERGE:", e)
    if erros:
        print(f"REPROVADO: {len(erros)} divergência(s)")
        sys.exit(1)
    print("APROVADO")


if __name__ == "__main__":
    main()
