#!/usr/bin/env python3
"""Cria um histórico de navegador de laboratório com um download marcado.

Gera um banco "History" (Chrome, Edge e derivados) e/ou um "places.sqlite"
(Firefox) com o esquema dos navegadores, contendo algumas visitas e o download
de https://pentefino-lab.example.com/ferramenta-lab.exe. Nada é baixado de
verdade. Usado pelos cenários W14 e L10 e pelos testes da análise.

uso: python3 gerar_historico.py [--chrome CAMINHO] [--firefox CAMINHO]
                                [--destino ARQUIVO] [--quando EPOCH] [--wal]
"""
import argparse
import hashlib
import json
import os
import sqlite3
import time

URL = "https://pentefino-lab.example.com/ferramenta-lab.exe"
PAGINA = "https://pentefino-lab.example.com/baixar"

ESQUEMA_CHROME = """
CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,title LONGVARCHAR,visit_count INTEGER DEFAULT 0 NOT NULL,typed_count INTEGER DEFAULT 0 NOT NULL,last_visit_time INTEGER NOT NULL,hidden INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,visit_time INTEGER NOT NULL,from_visit INTEGER,external_referrer_url TEXT,transition INTEGER DEFAULT 0 NOT NULL,segment_id INTEGER,visit_duration INTEGER DEFAULT 0 NOT NULL,incremented_omnibox_typed_score BOOLEAN DEFAULT FALSE NOT NULL,opener_visit INTEGER,originator_cache_guid TEXT,originator_visit_id INTEGER,originator_from_visit INTEGER,originator_opener_visit INTEGER,is_known_to_sync BOOLEAN DEFAULT FALSE NOT NULL,consider_for_ntp_most_visited BOOLEAN DEFAULT FALSE NOT NULL,visited_link_id INTEGER DEFAULT 0 NOT NULL,app_id TEXT);
CREATE TABLE downloads (id INTEGER PRIMARY KEY,guid VARCHAR NOT NULL,current_path LONGVARCHAR NOT NULL,target_path LONGVARCHAR NOT NULL,start_time INTEGER NOT NULL,received_bytes INTEGER NOT NULL,total_bytes INTEGER NOT NULL,state INTEGER NOT NULL,danger_type INTEGER NOT NULL,interrupt_reason INTEGER NOT NULL,hash BLOB NOT NULL,end_time INTEGER NOT NULL,opened INTEGER NOT NULL,last_access_time INTEGER NOT NULL,transient INTEGER NOT NULL,referrer VARCHAR NOT NULL,site_url VARCHAR NOT NULL,embedder_download_data VARCHAR NOT NULL,tab_url VARCHAR NOT NULL,tab_referrer_url VARCHAR NOT NULL,http_method VARCHAR NOT NULL,by_ext_id VARCHAR NOT NULL,by_ext_name VARCHAR NOT NULL,by_web_app_id VARCHAR NOT NULL,etag VARCHAR NOT NULL,last_modified VARCHAR NOT NULL,mime_type VARCHAR(255) NOT NULL,original_mime_type VARCHAR(255) NOT NULL);
CREATE TABLE downloads_url_chains (id INTEGER NOT NULL,chain_index INTEGER NOT NULL,url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index) );
"""

ESQUEMA_FIREFOX = """
CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL, typed INTEGER DEFAULT 0 NOT NULL, frecency INTEGER DEFAULT -1 NOT NULL, last_visit_date INTEGER, guid TEXT, foreign_count INTEGER DEFAULT 0 NOT NULL, url_hash INTEGER DEFAULT 0 NOT NULL, description TEXT, preview_image_url TEXT, site_name TEXT, origin_id INTEGER, recalc_frecency INTEGER NOT NULL DEFAULT 0, alt_frecency INTEGER, recalc_alt_frecency INTEGER NOT NULL DEFAULT 0);
CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER, visit_type INTEGER, session INTEGER, source INTEGER DEFAULT 0 NOT NULL, triggeringPlaceId INTEGER);
CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name VARCHAR(32) UNIQUE NOT NULL);
CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL, anno_attribute_id INTEGER, content LONGVARCHAR, flags INTEGER DEFAULT 0, expiration INTEGER DEFAULT 0, type INTEGER DEFAULT 0, dateAdded INTEGER DEFAULT 0, lastModified INTEGER DEFAULT 0);
"""


def novo(caminho, esquema, wal):
    os.makedirs(os.path.dirname(os.path.abspath(caminho)), exist_ok=True)
    for suf in ("", "-wal", "-shm"):
        if os.path.exists(caminho + suf):
            os.remove(caminho + suf)
    con = sqlite3.connect(caminho)
    if wal:
        con.execute("pragma journal_mode=wal")
        con.execute("pragma wal_autocheckpoint=0")
    con.executescript(esquema)
    return con


def chrome(caminho, destino, quando, wal):
    con = novo(caminho, ESQUEMA_CHROME, wal)
    t = lambda s: int((s + 11644473600) * 1000000)  # microssegundos desde 1601
    paginas = [("https://www.example.org/", "Exemplo", quando - 600), (PAGINA, "PENTEFINO-LAB baixar ferramenta", quando - 30), (URL, "", quando)]
    for i, (u, titulo, s) in enumerate(paginas, 1):
        con.execute("insert into urls(id,url,title,visit_count,last_visit_time) values(?,?,?,1,?)", (i, u, titulo, t(s)))
        con.execute("insert into visits(id,url,visit_time,from_visit,transition) values(?,?,?,?,?)", (i, i, t(s), i - 1, 805306368))
    sha = hashlib.sha256(b"PENTEFINO-LAB").digest()
    con.execute("insert into downloads values(1,'9a3c0c0e-0000-4000-8000-747269616765',?,?,?,4096,4096,1,0,0,?,?,0,0,0,?,?,'',?,'','GET','','','','','','application/x-msdownload','application/x-msdownload')",
                (destino, destino, t(quando), sha, t(quando + 2), PAGINA, "https://pentefino-lab.example.com/", PAGINA))
    con.execute("insert into downloads_url_chains values(1,0,?)", ("https://pentefino-lab.example.com/redir?id=1",))
    con.execute("insert into downloads_url_chains values(1,1,?)", (URL,))
    con.commit()
    return con


def firefox(caminho, destino, quando, wal):
    con = novo(caminho, ESQUEMA_FIREFOX, wal)
    us = lambda s: int(s * 1000000)  # microssegundos desde 1970
    paginas = [("https://www.example.org/", "Exemplo", quando - 600), (PAGINA, "PENTEFINO-LAB baixar ferramenta", quando - 30), (URL, "ferramenta-lab.exe", quando)]
    for i, (u, titulo, s) in enumerate(paginas, 1):
        con.execute("insert into moz_places(id,url,title,visit_count,last_visit_date) values(?,?,?,1,?)", (i, u, titulo, us(s)))
        con.execute("insert into moz_historyvisits(id,from_visit,place_id,visit_date,visit_type) values(?,?,?,?,?)", (i, i - 1, i, us(s), 7 if u == URL else 1))
    con.execute("insert into moz_anno_attributes values(1,'downloads/destinationFileURI')")
    con.execute("insert into moz_anno_attributes values(2,'downloads/metaData')")
    uri = "file:///" + destino.replace("\\", "/").lstrip("/")
    con.execute("insert into moz_annos(place_id,anno_attribute_id,content,dateAdded,lastModified) values(3,1,?,?,?)", (uri, us(quando), us(quando)))
    meta = json.dumps({"state": 1, "deleted": False, "endTime": int((quando + 2) * 1000), "fileSize": 4096})
    con.execute("insert into moz_annos(place_id,anno_attribute_id,content,dateAdded,lastModified) values(3,2,?,?,?)", (meta, us(quando), us(quando + 2)))
    con.commit()
    return con


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--chrome", help="caminho do banco History a criar")
    ap.add_argument("--firefox", help="caminho do banco places.sqlite a criar")
    ap.add_argument("--destino", default=r"C:\Users\Public\pentefino-lab\ferramenta-lab.exe", help="arquivo que o download teria gravado")
    ap.add_argument("--quando", type=float, default=None, help="horário do download (segundos desde 1970; padrão: agora)")
    ap.add_argument("--wal", action="store_true", help="deixa os dados no arquivo -wal, como num navegador aberto")
    a = ap.parse_args()
    quando = a.quando if a.quando is not None else time.time()
    abertos = []
    if a.chrome:
        abertos.append((a.chrome, chrome(a.chrome, a.destino, quando, a.wal)))
    if a.firefox:
        abertos.append((a.firefox, firefox(a.firefox, a.destino, quando, a.wal)))
    if not abertos:
        ap.error("informe --chrome e/ou --firefox")
    for caminho, con in abertos:
        if a.wal:
            # copia o par banco + -wal antes de fechar, porque o fechamento incorpora o -wal ao banco
            for suf in ("", "-wal"):
                with open(caminho + suf, "rb") as f:
                    dados = f.read()
                with open(caminho + suf + ".tmp", "wb") as f:
                    f.write(dados)
            con.close()
            for suf in ("", "-wal"):
                os.replace(caminho + suf + ".tmp", caminho + suf)
            if os.path.exists(caminho + "-shm"):
                os.remove(caminho + "-shm")
        else:
            con.close()
        print("criado:", caminho)


if __name__ == "__main__":
    main()
