#!/usr/bin/env python3
"""Gera os bancos de teste e o resultado esperado, lido pelo próprio SQLite.

uso: python3 gerar.py [pasta com Windows-usn.db e Windows-usn.db-wal]

Os bancos saem comprimidos (.gz). esperado.json.gz traz, para cada banco e
tabela, as linhas na ordem do rowid, como o módulo sqlite3 do Python as lê.
"""
import gzip
import json
import os
import shutil
import sqlite3
import struct
import sys
import tempfile

AQUI = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp()
esperado = {}


def valor(v):
    if v is None:
        return "n"
    if isinstance(v, int):
        return f"i:{v}"
    if isinstance(v, float):
        return "f:" + struct.pack(">d", v).hex()
    if isinstance(v, bytes):
        return "b:" + v.hex()
    return "t:" + v


def despejar(caminho):
    con = sqlite3.connect(caminho)
    con.text_factory = lambda b: b.decode("utf-8", "surrogateescape")
    out = {}
    tabelas = [r[0] for r in con.execute("select name from sqlite_master where type='table' and name not like 'sqlite_%'")]
    for t in tabelas:
        cols = [r[1] for r in con.execute(f'pragma table_info("{t}")')]
        try:
            linhas = con.execute(f'select rowid, * from "{t}" order by rowid').fetchall()
        except sqlite3.OperationalError:
            continue  # tabela WITHOUT ROWID
        out[t] = [[r[0], {c: valor(v) for c, v in zip(cols, r[1:])}] for r in linhas]
    con.close()
    return out


def guardar(origem, nome):
    with open(origem, "rb") as f, gzip.GzipFile(os.path.join(AQUI, nome + ".gz"), "wb", mtime=0) as g:
        g.write(f.read())


def texto(i, n):
    return ("linha %d ação çãõ 说明 " % i) * n


def criar(nome, pagina, codificacao=None, linhas=1500):
    p = os.path.join(TMP, nome)
    con = sqlite3.connect(p)
    con.execute(f"pragma page_size={pagina}")
    if codificacao:
        con.execute(f"pragma encoding='{codificacao}'")
    con.execute('create table urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, "título com espaço" TEXT, visitas INTEGER DEFAULT 0 NOT NULL, nota REAL, dados BLOB, CONSTRAINT u UNIQUE (url))')
    con.execute("create table vazia(a, b)")
    con.execute("create table numeros(n INTEGER, f REAL)")
    for i in range(1, linhas + 1):
        con.execute("insert into urls values(?,?,?,?,?,?)", (i * 3, f"https://exemplo.test/pagina/{i}?q={'x' * (i % 90)}", texto(i, i % 7), i % 300 - 150, i / 7.0, bytes([i % 256]) * (i % 40)))
    con.execute("insert into urls values(?,?,?,?,?,?)", (10**12, "https://exemplo.test/grande", texto(0, 3000), 1, None, bytes(range(256)) * 300))
    con.execute("delete from urls where id % 30 = 0")
    for n in (0, 1, -1, 127, 128, -129, 32767, 32768, 2**23, -2**23 - 1, 2**31, 2**40, -2**47 - 5, 2**63 - 1, -2**63):
        con.execute("insert into numeros values(?,?)", (n, float(n) / 3))
    con.commit()
    con.execute("alter table urls add column acrescentada TEXT DEFAULT 'padrão'")
    con.execute("insert into urls(id, url, acrescentada) values(-5, 'https://exemplo.test/negativo', 'nova')")
    con.commit()
    con.close()
    guardar(p, nome)
    esperado[nome] = despejar(p)


criar("basico.db", 4096)
criar("pagina512.db", 512, linhas=300)
criar("pagina65536.db", 65536, linhas=300)
criar("utf16.db", 1024, "UTF-16le", linhas=200)

# Banco em modo WAL copiado com a conexão aberta: parte das linhas só existe no -wal.
p = os.path.join(TMP, "wal.db")
con = sqlite3.connect(p)
con.execute("pragma journal_mode=wal")
con.execute("pragma wal_autocheckpoint=0")
con.execute("create table downloads(id INTEGER PRIMARY KEY, destino TEXT, bytes INTEGER)")
con.executemany("insert into downloads values(?,?,?)", [(i, f"C:\\Users\\ana\\Downloads\\arquivo{i}.zip", i * 1000) for i in range(1, 201)])
con.commit()
con.execute("pragma wal_checkpoint(TRUNCATE)")
con.executemany("insert into downloads values(?,?,?)", [(i, f"C:\\Users\\ana\\Downloads\\novo{i}.exe", i) for i in range(201, 401)])
con.execute("update downloads set destino='alterado só no wal' where id=7")
con.commit()
for suf in ("", "-wal"):
    shutil.copy(p + suf, os.path.join(TMP, "copia.db" + suf))
    guardar(p + suf, "wal.db" + suf)
con.close()
esperado["wal.db"] = despejar(os.path.join(TMP, "copia.db"))

# Banco real do Windows (índice de pesquisa), com -wal, do DFIR Artifact Museum.
if len(sys.argv) > 1:
    for suf in ("", "-wal"):
        guardar(os.path.join(sys.argv[1], "Windows-usn.db" + suf), "Windows-usn.db" + suf)
        shutil.copy(os.path.join(sys.argv[1], "Windows-usn.db" + suf), os.path.join(TMP, "real.db" + suf))
    esperado["Windows-usn.db"] = despejar(os.path.join(TMP, "real.db"))

with gzip.GzipFile(os.path.join(AQUI, "esperado.json.gz"), "wb", mtime=0) as g:
    g.write(json.dumps(esperado, ensure_ascii=False, sort_keys=True).encode())
for nome, tabelas in esperado.items():
    print(nome, {t: len(l) for t, l in tabelas.items()})
shutil.rmtree(TMP)
