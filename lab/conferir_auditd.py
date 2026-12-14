#!/usr/bin/env python3
"""Confere a interpretação do audit.log com o ausearch, a ferramenta de referência do auditd.

Uso:
    pentefino interpretar -tipo auditd audit.log > auditd.jsonl
    python3 lab/conferir_auditd.py audit.log auditd.jsonl

Compara, evento a evento (pelo serial), a quantidade de eventos e a linha de
comando de cada execução (registro EXECVE) com o que "ausearch -i" mostra.
Divergência é defeito: o script sai com código 1.
"""
import json
import re
import subprocess
import sys
from collections import Counter

RE_MSG = re.compile(r"^type=(\S+) msg=audit\(([^)]*?):(\d+)\)\s*:\s?(.*)$")
RE_ARG = re.compile(r"(?:^| )(a\d+(?:\[\d+\])?|argc|a\d+_len)=")


def ausearch(log, *opcoes):
    r = subprocess.run(["ausearch", "-if", log, *opcoes], capture_output=True, text=True, errors="replace")
    return r.stdout.splitlines()


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    log, jsonl = sys.argv[1:]
    nossos, comandos = Counter(), {}
    with open(jsonl, encoding="utf-8") as f:
        for linha in f:
            e = json.loads(linha)
            nossos[e["serial"]] += 1
            if "EXECVE" in e.get("tipos", []):
                comandos.setdefault(e["serial"], []).append(e.get("comando", ""))

    seriais = set()
    for linha in ausearch(log, "--raw"):
        m = re.search(r"msg=audit\([\d.]+:(\d+)\)", linha)
        if m:
            seriais.add(int(m.group(1)))
    erros = []
    if set(nossos) != seriais:
        erros.append(f"eventos: {len(nossos)} seriais nossos, {len(seriais)} do ausearch; "
                     f"só nossos {sorted(set(nossos) - seriais)[:5]}, só do ausearch {sorted(seriais - set(nossos))[:5]}")

    comparados = pulados = 0
    for linha in ausearch(log, "-m", "EXECVE", "-i"):
        m = RE_MSG.match(linha)
        if not m or m.group(1) != "EXECVE":
            continue
        serial, resto = int(m.group(3)), m.group(4)
        pedacos = RE_ARG.split(resto)
        # pedacos: ['', 'argc', '3', 'a0', 'sh', ...]
        args = [(pedacos[i], pedacos[i + 1]) for i in range(1, len(pedacos) - 1, 2)]
        if any("[" in k or k.endswith("_len") for k, _ in args):
            pulados += 1  # argumento partido em pedaços: o ausearch mostra cada pedaço
            continue
        # o ausearch deixa um espaço (ou os campos do formato enriched) depois do último argumento
        esperado = " ".join(v for k, v in args if k != "argc").split("\x1d")[0].rstrip()
        candidatos = [c.rstrip() for c in comandos.get(serial, [])]
        comparados += 1
        if esperado not in candidatos and len(erros) < 10:
            erros.append(f"serial {serial}: ausearch {esperado!r}; nosso {candidatos!r}")

    print(f"auditd: {len(nossos)} evento(s), {comparados} execução(ões) comparada(s) com o ausearch, {pulados} pulada(s)")
    if erros:
        print("\n".join(erros))
        sys.exit(1)
    print("auditd: sem divergência")


if __name__ == "__main__":
    main()
