#!/usr/bin/env python3
"""Confere a leitura de um banco ESE (SRUDB.dat) feita pelo pentefino com a da
biblioteca dissect.esedb (Fox-IT, Apache 2.0), valor por valor.

Uso:
    pip install dissect.esedb
    pentefino interpretar -tipo ese -saida ese.jsonl SRUDB.dat
    python3 lab/conferir_ese.py SRUDB.dat ese.jsonl

Sai com código 1 se houver tabela, registro ou valor diferente.
"""
import json
import struct
import sys
from datetime import datetime, timedelta, timezone

from dissect.esedb import EseDB

banco, nosso_arq = sys.argv[1], sys.argv[2]

nosso = {}
with open(nosso_arq, encoding="utf-8") as f:
    for linha in f:
        x = json.loads(linha)
        nosso.setdefault(x["tabela"], []).append(x)


def data_ole(bruto):
    dias = struct.unpack("<d", struct.pack("<q", bruto))[0]
    return datetime(1899, 12, 30, tzinfo=timezone.utc) + timedelta(milliseconds=round(dias * 86400 * 1000))


def igual(tipo, deles, v):
    """Compara o valor da referência com o que o pentefino escreveu."""
    if deles is None:
        return v is None or v == ""
    if isinstance(deles, bool):
        return (v not in (0, None)) == deles
    if "DateTime" in tipo and isinstance(deles, int) and isinstance(v, str):
        return datetime.fromisoformat(v.replace("Z", "+00:00")) == data_ole(deles)
    if isinstance(deles, int):
        return v == deles
    if isinstance(deles, float):
        return isinstance(v, str) and struct.unpack("<d" if len(v) == 16 else "<f", bytes.fromhex(v))[0] == deles
    if isinstance(deles, bytes):
        return v == deles.hex()
    if isinstance(deles, str):
        return v == deles or v == deles.rstrip("\x00")
    return str(deles) == str(v)


falhas = valores = 0
with open(banco, "rb") as fh:
    db = EseDB(fh)
    tabelas = list(db.tables())
    for t in tabelas:
        nossas = nosso.get(t.name, [])
        deles = list(t.records())
        dif = []
        if len(deles) != len(nossas):
            dif.append(f"{len(deles)} registros na referência, {len(nossas)} nossos")
        for i, (r, n) in enumerate(zip(deles, nossas)):
            for c in t.columns:
                try:
                    v = r.get(c.name)
                except Exception as e:  # valor que a referência não soube ler
                    continue
                valores += 1
                if not igual(str(c.type), v, n.get(c.name)):
                    dif.append(f"registro {i}, coluna {c.name}: referência {str(v)[:60]!r}, nosso {str(n.get(c.name))[:60]!r}")
        print(("OK    " if not dif else "FALHA ") + f"{t.name}: {len(deles)} registros" + ("; " + "; ".join(dif[:4]) + f" ({len(dif)} diferenças)" if dif else ""))
        falhas += bool(dif)
    sobra = set(nosso) - {t.name for t in tabelas}
    if sobra:
        print("FALHA tabelas só nossas:", sorted(sobra))
        falhas += 1
print(f"{valores} valores comparados em {len(tabelas)} tabelas; {falhas} tabela(s) com diferença")
sys.exit(1 if falhas else 0)
