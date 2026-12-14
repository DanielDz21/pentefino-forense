#!/usr/bin/env python3
"""Confere quais cenários simulados do laboratório aparecem numa coleta do pentefino-forense.

Uso:
    python3 lab/conferir.py <coleta.zip ou pasta> [--markdown] [--json]

Só usa a biblioteca padrão do Python 3.8+. Detecta o sistema da coleta pelo
manifesto e procura, nos arquivos coletados, os vestígios de cada cenário
criado por lab/windows/simular.ps1 ou lab/linux/simular.sh.

Rode também sobre uma coleta de linha de base (antes da simulação): nenhum
cenário deve aparecer nela. Se aparecer, é falso positivo.
"""
import argparse
import fnmatch
import json
import re
import sys
import zipfile
from pathlib import Path

# (id, descrição, técnica ATT&CK, [(padrão de arquivo, regex, codificação)])
# codificação: "texto" (UTF-8/latin-1) ou "utf16" (EVTX e outros binários do Windows)
CENARIOS = {
    "windows": [
        ("W1", "Ferramenta deixada em pasta pública", "T1074.001",
         [("arquivos/temporarios.csv", r"pentefino-lab\\payload\.ps1", "texto")]),
        ("W2", "Persistência por chave Run", "T1547.001",
         [("persistencia/run_keys.csv", r"PentefinoLab", "texto")]),
        ("W3", "Persistência por tarefa agendada", "T1053.005",
         [("persistencia/tarefas.csv", r"PentefinoLab", "texto")]),
        ("W4", "Serviço novo fora do System32", "T1543.003",
         [("persistencia/servicos.csv", r"PentefinoLab", "texto"),
          ("logs/evtx/System.evtx", r"PentefinoLab", "utf16")]),
        ("W5", "PowerShell com comando codificado", "T1059.001",
         [("logs/evtx/Microsoft-Windows-PowerShell_Operational.evtx", r"PENTEFINO-LAB-W5", "utf16")]),
        ("W6", "Exclusão no Microsoft Defender", "T1562.001",
         [("sistema/defender.txt", r"C:\\PentefinoLab", "texto")]),
        ("W7", "Porta em escuta (backdoor)", "T1571",
         [("rede/netstat_ano.txt", r"127\.0\.0\.1:4444\s+0\.0\.0\.0:0", "texto")]),
        ("W8", "Persistência por assinatura WMI", "T1546.003",
         [("persistencia/wmi_subscriptions.txt", r"PentefinoLab", "texto")]),
        ("W9", "Conta local nova no grupo Administradores", "T1136.001",
         [("contas/administradores.csv", r"labpentefino", "texto"),
          ("contas/usuarios_locais.csv", r"labpentefino", "texto")]),
        ("W10", "Consulta DNS a domínio suspeito", "T1071.004",
         [("rede/dns_cache.txt", r"pentefino-lab\.example\.com", "texto")]),
        ("W11", "Tentativas de login com falha", "T1110",
         [("logs/evtx/Security.evtx", r"labpentefino-falso", "utf16")]),
        ("W12", "Programa executado e apagado (diário USN)", "T1070.004",
         [("arquivos/C/$Extend/$UsnJrnl%3A$J", r"pentefino-lab-apagado\.exe", "utf16")]),
        ("W13", "Documento aberto (atalho recente)", "T1005",
         [("arquivos/C/Users/*/AppData/Roaming/Microsoft/Windows/Recent/PENTEFINO-LAB*.lnk", r"documento-lab\.txt", "utf16"),
          ("arquivos/C/Users/*/AppData/Roaming/Microsoft/Windows/Recent/PENTEFINO-LAB*.lnk", r"documento-lab\.txt", "texto")]),
        ("W14", "Download de ferramenta pelo navegador", "T1105",
         [("arquivos/C/Users/*/AppData/Local/Google/Chrome/User Data/*/History", r"pentefino-lab\.example\.com/ferramenta-lab\.exe", "texto")]),
        ("W15", "Script deixado na pasta do site", "T1505.003",
         [("arquivos/web.csv", r"pentefino-lab\.aspx", "texto")]),
        ("W16", "Programa com datas adulteradas ($MFT)", "T1070.006",
         [("ntfs/MFT", r"pentefino-lab-datas\.exe", "utf16")]),
        ("W17", "Cifragem em massa e nota de resgate (diário USN)", "T1486",
         [("arquivos/C/$Extend/$UsnJrnl%3A$J", r"arquivo5\.docx\.pentefinolab", "utf16"),
          ("arquivos/C/$Extend/$UsnJrnl%3A$J", r"LEIA-ME-PENTEFINO-LAB\.txt", "utf16")]),
        ("W18", "Envio volumoso por programa em pasta pública (SRUM)", "T1041",
         [("arquivos/C/Windows/System32/sru/SRUDB.dat", r"pentefino-lab-envio\.exe", "utf16")]),
    ],
    "linux": [
        ("L1", "Persistência por cron", "T1053.003",
         [("arquivos/etc/cron.d/pentefino-lab", r"PENTEFINO-LAB", "texto")]),
        ("L2", "Persistência por serviço systemd", "T1543.002",
         [("arquivos/etc/systemd/system/pentefino-lab.service", r"PENTEFINO-LAB", "texto"),
          ("persistencia/systemd_units.txt", r"pentefino-lab", "texto")]),
        ("L3", "Chave SSH adicionada", "T1098.004",
         [("arquivos/root/.ssh/authorized_keys*", r"PENTEFINO-LAB", "texto")]),
        ("L4", "Processo com binário apagado do disco", "T1070.004",
         [("processos/processos_proc.csv", r"/dev/shm/pentefino-lab-implante \(deleted\),true,[0-9a-f]{64}", "texto")]),
        ("L5", "Porta em escuta (backdoor)", "T1571",
         [("rede/conexoes_proc.csv", r"127\.0\.0\.1,4444,0\.0\.0\.0,0,LISTEN", "texto"),
          ("rede/ss.txt", r"127\.0\.0\.1:4444", "texto")]),
        ("L6", "Conta local nova com privilégio", "T1136.001",
         [("arquivos/etc/passwd", r"^labpentefino:", "texto"),
          ("arquivos/etc/group", r"^(sudo|wheel):.*labpentefino", "texto")]),
        ("L7", "Ferramenta em diretório temporário oculto", "T1074.001",
         [("arquivos/temporarios.csv", r"/tmp/\.pentefino-lab/payload\.sh", "texto")]),
        ("L8", "Binário SUID plantado", "T1548.001",
         [("arquivos/suid_sgid.txt", r"pentefino-lab-suid", "texto")]),
        ("L9", "Falhas de login nos logs", "T1110",
         [("arquivos/var/log/auth.log*", r"PENTEFINO-LAB Failed password", "texto"),
          ("arquivos/var/log/secure*", r"PENTEFINO-LAB Failed password", "texto"),
          ("logs/journal_7d.txt", r"PENTEFINO-LAB Failed password", "texto")]),
        ("L10", "Download de ferramenta pelo navegador", "T1105",
         [("arquivos/home/*/.mozilla/firefox/*/places.sqlite*", r"pentefino-lab\.example\.com/ferramenta-lab\.exe", "texto")]),
        ("L11", "Contêiner privilegiado com a raiz montada", "T1611",
         [("docker/inspecao.json", r'"Name": "/pentefino-lab"', "texto")]),
        ("L12", "Comando suspeito registrado pelo auditd", "T1027",
         [("arquivos/var/log/audit/audit.log*", r'key="pentefino-lab"', "texto")]),
        ("L13", "Script deixado na pasta do site", "T1505.003",
         [("arquivos/web.csv", r"pentefino-lab\.php", "texto")]),
        ("L14", "Cron que chama script com comando suspeito", "T1053.003",
         [("persistencia/cron_alvos.jsonl", r'pentefino-lab-atualiza\.sh.*/dev/tcp/', "texto")]),
    ],
}


class Coleta:
    """Acesso uniforme a uma coleta em pasta ou em .zip."""

    def __init__(self, caminho):
        p = Path(caminho)
        self.zip = None
        if p.is_dir():
            self.raiz = p
            self.nomes = [str(f.relative_to(p)).replace("\\", "/") for f in p.rglob("*") if f.is_file()]
        else:
            self.zip = zipfile.ZipFile(p)
            todos = [n for n in self.zip.namelist() if not n.endswith("/")]
            prefixo = todos[0].split("/", 1)[0] + "/"
            self.prefixo = prefixo
            self.nomes = [n[len(prefixo):] for n in todos if n.startswith(prefixo)]

    def ler(self, nome):
        if self.zip:
            return self.zip.read(self.prefixo + nome)
        return (self.raiz / nome).read_bytes()

    def procurar(self, padrao):
        # sem distinguir maiúsculas: no Windows 11 a pasta do sistema vem como C/WINDOWS
        return sorted(n for n in self.nomes if fnmatch.fnmatchcase(n.lower(), padrao.lower()))


def decodificar(dados, codificacao):
    if codificacao == "utf16":
        # EVTX guarda as strings em UTF-16LE; testa os dois alinhamentos de byte.
        return dados.decode("utf-16-le", "ignore") + "\n" + dados[1:].decode("utf-16-le", "ignore")
    try:
        return dados.decode("utf-8")
    except UnicodeDecodeError:
        return dados.decode("latin-1")


def conferir(coleta, so):
    resultados = []
    for cid, desc, tecnica, checagens in CENARIOS[so]:
        achados, ausentes = [], []
        for padrao, regex, cod in checagens:
            arquivos = coleta.procurar(padrao)
            if not arquivos:
                ausentes.append(padrao)
            for nome in arquivos:
                texto = decodificar(coleta.ler(nome), cod)
                if re.search(regex, texto, re.MULTILINE):
                    achados.append(nome)
        resultados.append({"id": cid, "cenario": desc, "tecnica": tecnica,
                           "detectado": bool(achados), "evidencias": achados,
                           "arquivos_ausentes": ausentes})
    return resultados


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("coleta", help="pasta da coleta ou arquivo .zip")
    ap.add_argument("--markdown", action="store_true", help="saída em tabela Markdown (para o relatório)")
    ap.add_argument("--json", action="store_true", help="saída em JSON")
    ap.add_argument("--esperados", default="", help="cenários que precisam aparecer, separados por vírgula (ex.: W1,W4); sai com código 1 se faltar algum")
    args = ap.parse_args()

    coleta = Coleta(args.coleta)
    if "manifesto.json" not in coleta.nomes:
        sys.exit("manifesto.json não encontrado: isto não parece uma coleta do pentefino-forense")
    man = json.loads(coleta.ler("manifesto.json"))
    so = man.get("sistema_operacional")
    if so not in CENARIOS:
        sys.exit(f"sistema {so!r} sem cenários definidos")

    res = conferir(coleta, so)
    det = sum(r["detectado"] for r in res)
    esperados = [e.strip() for e in args.esperados.split(",") if e.strip()]
    if esperados:
        vistos = {r["id"] for r in res if r["detectado"]}
        faltam = [e for e in esperados if e not in vistos]
        print(f"perfil {man.get('perfil')} ({so}): {len(esperados) - len(faltam)} de {len(esperados)} cenários esperados"
              + (f"; faltam {', '.join(faltam)}" if faltam else ""))
        sys.exit(1 if faltam else 0)
    status = {}
    for a in man.get("artefatos", []):
        status[a["status"]] = status.get(a["status"], 0) + 1

    if args.json:
        print(json.dumps({"caso": man.get("caso"), "host": man.get("hostname"), "so": so,
                          "perfil": man.get("perfil"), "inicio_utc": man.get("inicio_utc"),
                          "fim_utc": man.get("fim_utc"), "status_artefatos": status,
                          "detectados": det, "total": len(res), "cenarios": res},
                         ensure_ascii=False, indent=2))
        return

    print(f"Caso {man.get('caso')} | host {man.get('hostname')} | {so} | perfil {man.get('perfil')}")
    print(f"Coleta de {man.get('inicio_utc')} a {man.get('fim_utc')} | artefatos: {status}")
    print()
    if args.markdown:
        print("| Cenário | Técnica | Descrição | Detectado | Evidência |")
        print("|---|---|---|---|---|")
        for r in res:
            ev = "<br>".join(f"`{e}`" for e in r["evidencias"]) or "-"
            print(f"| {r['id']} | {r['tecnica']} | {r['cenario']} | {'sim' if r['detectado'] else 'NÃO'} | {ev} |")
    else:
        for r in res:
            marca = "DETECTADO " if r["detectado"] else "não visto "
            print(f"{r['id']:<4} {marca} {r['tecnica']:<10} {r['cenario']}")
            for e in r["evidencias"]:
                print(f"{'':16}↳ {e}")
            if not r["detectado"] and r["arquivos_ausentes"]:
                print(f"{'':16}(arquivo não coletado: {', '.join(r['arquivos_ausentes'])})")
    print()
    print(f"Taxa de detecção: {det}/{len(res)} ({100 * det / len(res):.0f}%)")


if __name__ == "__main__":
    main()
