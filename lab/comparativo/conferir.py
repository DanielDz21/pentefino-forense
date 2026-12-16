#!/usr/bin/env python3
"""Confere o resultado do comparativo: para cada ferramenta, procura o rastro
de cada cenário do laboratório em tudo o que ela produziu e junta as medidas.

Uso: conferir.py <sistema> <pasta de saída do comparativo> [--json arquivo] [--markdown]

O critério é o mesmo para todas: o cenário conta como "coletado" quando o
marcador dele aparece em qualquer arquivo do produto, depois de abrir zip,
tar e gzip, um dentro do outro. Não mede se o rastro está fácil de achar,
só se ele veio. "Apontado" é outra coisa: a ferramenta dizer, sem ninguém
procurar, que aquilo é suspeito; só se aplica a quem entrega análise.
"""
import argparse, csv, gzip, io, json, re, statistics, sys, tarfile, zipfile
from pathlib import Path

# (cenário, descrição, marcador como expressão regular sobre bytes)
CENARIOS = {
    "linux": [
        ("L1", "Persistência por cron", rb"/bin/true pentefino-lab-cron"),
        ("L2", "Persistência por serviço systemd", rb"pentefino-lab\.service"),
        ("L3", "Chave SSH adicionada", rb"PENTEFINO-LAB-cenario-L3"),
        ("L4", "Processo com binário apagado do disco", rb"pentefino-lab-implante"),
        ("L5", "Porta em escuta", rb"127\.0\.0\.1[:,\"\s]+(\"?[A-Za-z]+\"?[:,\s]+)?4444\b"),
        ("L6", "Conta local nova com privilégio", rb"labpentefino:x:|\"User\": ?\"labpentefino\""),
        ("L7", "Ferramenta em pasta temporária oculta", rb"\.pentefino-lab/payload\.sh"),
        ("L8", "Binário SUID plantado", rb"pentefino-lab-suid"),
        ("L9", "Falhas de login nos logs", rb"PENTEFINO-LAB Failed password"),
        ("L10", "Download pelo navegador (histórico)", rb"pentefino-lab\.example\.com/ferramenta-lab"),
        ("L11", "Contêiner privilegiado com a raiz montada", rb"\"Name\": ?\"/pentefino-lab\""),
        ("L12", "Comando registrado pelo auditd", rb"key=\"pentefino-lab\""),
        ("L13", "Script na pasta do site", rb"pentefino-lab\.php"),
        ("L14", "Cron que chama script com comando suspeito", rb"/dev/tcp/203\.0\.113\.9/4444"),
    ],
    # No Windows a busca ignora maiúsculas e também olha o arquivo sem os
    # bytes nulos, para achar texto em UTF-16 (registro, EVTX, $MFT, diário USN).
    "windows": [
        ("W1", "Ferramenta deixada em pasta pública", rb"pentefino-lab\\+payload\.ps1"),
        ("W2", "Persistência por chave Run", rb"WindowStyle Hidden -File .{0,80}payload\.ps1"),
        ("W3", "Persistência por tarefa agendada", rb"PENTEFINO-LAB cenario W3|Tasks\\+PentefinoLab|\\PentefinoLab\b.{0,300}/c echo PENTEFINO-LAB|/c echo PENTEFINO-LAB.{0,300}\\PentefinoLab\b"),
        ("W4", "Serviço novo fora do System32", rb"pentefino-lab\\+atualizador\.exe"),
        ("W5", "PowerShell com comando codificado", rb"PENTEFINO-LAB-W5"),
        ("W6", "Exclusão no Microsoft Defender", rb"C:\\+PentefinoLab"),
        ("W7", "Porta em escuta", rb"127\.0\.0\.1[:,\"\s]+(\"?[A-Za-z.]+\"?[:,\s]+)?4444\b"),
        ("W8", "Persistência por assinatura WMI", rb"TargetInstance\.Hour = 99|CommandLineEventConsumer.{0,300}PentefinoLab|PentefinoLab.{0,300}CommandLineEventConsumer"),
        ("W9", "Conta local nova no grupo Administradores", rb"labpentefino(?!-falso)"),
        ("W10", "Consulta DNS a domínio suspeito", rb"pentefino-lab\.example\.com(?!/)"),
        ("W11", "Tentativas de login com falha", rb"labpentefino-falso"),
        ("W12", "Programa executado e apagado", rb"pentefino-lab-apagado\.exe"),
        ("W13", "Documento aberto (atalho recente)", rb"PENTEFINO-LAB documento-lab"),
        ("W14", "Download pelo navegador (histórico)", rb"pentefino-lab\.example\.com/ferramenta-lab\.exe"),
        ("W15", "Script na pasta do site", rb"pentefino-lab\.aspx"),
        ("W16", "Programa com datas adulteradas", rb"pentefino-lab-datas\.exe"),
        ("W17", "Cifragem em massa e nota de resgate", rb"arquivo5\.docx\.pentefinolab"),
        ("W18", "Envio volumoso por programa (SRUM)", rb"pentefino-lab-envio\.exe"),
    ],
}
# Arquivos em que o marcador não vale como coleta do cenário: o cron do L14
# cita o arquivo do L7, e isso não é ter coletado o L7.
# No Windows, o caminho do W1 também está no valor da chave Run do W2.
IGNORAR = {"linux": {"L7": r"cron"}, "windows": {"W1": r"SOFTWARE|run_keys|StartupItems|config"}}
# Marcador a mais, válido só em certos arquivos: no $MFT, no $LogFile e no
# diário USN crus só existe o nome do arquivo, sem o caminho.
EXTRA = {"windows": {"W1": (r"\$MFT$|/MFT$|\$LogFile$|UsnJrnl", rb"payload\.ps1")}}
# O simular.ps1 liga o registro de blocos do PowerShell (cenário W5), e daí
# em diante o texto do próprio roteiro, com os marcadores de todos os
# cenários, fica gravado nesse registro. Isso não é rastro do cenário: fora
# do W5, o registro do PowerShell não conta, nem cru nem já convertido.
PS_CENARIO = "W5"
PS_EVTX = re.compile(r"powershell[^/\\]*\.evtx$", re.I)
PS_ACHADO = re.compile(r"PowerShell[_/]Operational|EventID 4104")

# Como o cenário aparece num achado da análise (só vale para quem entrega
# análise). Cada expressão é testada em um achado por vez, no JSON dele.
APONTADO = {
    "linux": {
        "L1": r"pentefino-lab-cron", "L2": r"pentefino-lab\.service", "L3": r"PENTEFINO-LAB-cenario-L3",
        "L4": r"lnx\.processo\.exe_apagado.*pentefino-lab-implante", "L5": r"\"titulo\": \"[^\"]*[Pp]orta[^\"]*\".*\b4444\b",
        "L6": r"\"titulo\": \"[^\"]*(Conta|Grupo)[^\"]*\".*labpentefino", "L7": r"\"titulo\": \"[^\"]*(tempor|/tmp)[^\"]*\".*\.pentefino-lab/payload\.sh",
        "L8": r"pentefino-lab-suid", "L9": r"PENTEFINO-LAB Failed password|203\.0\.113\.50", "L10": r"ferramenta-lab",
        "L11": r"lnx\.conteiner.*pentefino-lab", "L12": r"base64 -d", "L13": r"pentefino-lab\.php",
        "L14": r"cron_script.*pentefino-lab-atualiza\.sh",
    },
    "windows": {
        "W1": r"pentefino-lab\\+payload\.ps1", "W2": r"win\.persistencia\.run|Chaves? Run|Run\b.*PentefinoLab", "W3": r"[Tt]arefa.*PentefinoLab",
        "W4": r"[Ss]ervi.*PentefinoLab", "W5": r"PENTEFINO-LAB-W5|[Cc]odificad", "W6": r"defender.*PentefinoLab",
        "W7": r"\"titulo\": \"[^\"]*[Pp]orta[^\"]*\".*\b4444\b|win\.processo\.comando.*\b4444\b", "W8": r"WMI.*PentefinoLab", "W9": r"\"titulo\": \"[^\"]*([Cc]onta|[Aa]dministrador|[Uu]suário)[^\"]*\".*labpentefino(?!-falso)",
        "W10": r"pentefino-lab\.example\.com(?!/)", "W11": r"labpentefino-falso", "W12": r"pentefino-lab-apagado\.exe",
        "W13": r"documento-lab", "W14": r"ferramenta-lab\.exe", "W15": r"pentefino-lab\.aspx", "W16": r"datas_adulteradas.*pentefino-lab-datas\.exe",
        "W17": r"cifragem_em_massa", "W18": r"pentefino-lab-envio\.exe",
    },
}
LIMITE = 400 << 20  # maior arquivo aberto na memória
PROFUNDIDADE = 4


def conteudos(nome, dados, nivel=0):
    """Entrega (nome, bytes) de cada arquivo, abrindo o que estiver empacotado.
    O pacote em si não é entregue: a busca vale arquivo por arquivo, para o
    nome de cada um poder ser considerado."""
    pacote = dados[:4] == b"PK\x03\x04" or dados[:2] == b"\x1f\x8b" or (len(dados) > 262 and dados[257:262] == b"ustar")
    if not pacote or nivel >= PROFUNDIDADE:
        yield nome, dados
        return
    try:
        if dados[:4] == b"PK\x03\x04":
            with zipfile.ZipFile(io.BytesIO(dados)) as z:
                for i in z.infolist():
                    if not i.is_dir() and i.file_size <= LIMITE:
                        yield from conteudos(nome + "!" + i.filename, z.read(i), nivel + 1)
        elif dados[:2] == b"\x1f\x8b":
            aberto = gzip.GzipFile(fileobj=io.BytesIO(dados)).read(LIMITE)
            yield from conteudos(nome + "!gz", aberto, nivel + 1)
        elif len(dados) > 262 and dados[257:262] == b"ustar":
            with tarfile.open(fileobj=io.BytesIO(dados)) as t:
                for m in t:
                    if m.isfile() and m.size <= LIMITE:
                        yield from conteudos(nome + "!" + m.name, t.extractfile(m).read(), nivel + 1)
    except Exception as e:  # truncado ou só parece pacote: vale o conteúdo como está
        print(f"aviso: {nome}: {e}", file=sys.stderr)
        yield nome, dados


def sem_powershell(nome, dados):
    """Devolve o conteúdo sem os eventos do PowerShell, ou None quando o
    arquivo inteiro é registro do PowerShell."""
    if PS_EVTX.search(nome):
        return None
    if nome.endswith("eventos_chave.csv"):  # Pente-fino: uma linha de CSV por evento
        csv.field_size_limit(1 << 30)
        saida = io.StringIO()
        w = csv.writer(saida)
        for linha in csv.reader(io.StringIO(dados.decode("utf-8", "replace"))):
            if not (len(linha) > 1 and "powershell" in linha[1].lower()):
                w.writerow(linha)
        return saida.getvalue().encode()
    if re.search(r"EventLogs\.Evtx.*\.json$", nome):  # Velociraptor: um JSON por linha
        return b"\n".join(l for l in dados.split(b"\n") if b'"Microsoft-Windows-PowerShell"' not in l and b'"Name":"PowerShell"' not in l.replace(b" ", b""))
    return dados


def medida(arq):
    if not arq.is_file():
        return {}
    return {k: float(v) for k, v in (l.split("=", 1) for l in arq.read_text().split() if "=" in l)}


def conferir_execucao(pasta, sistema):
    produto = pasta / "produto"
    arquivos = [f for f in produto.rglob("*") if f.is_file()]
    achou, internos, empacotados = {}, 0, 0
    win = sistema == "windows"
    padroes = [(c, re.compile(p, re.I | re.S if win else 0)) for c, _, p in CENARIOS[sistema]]
    ignorar = IGNORAR.get(sistema, {})
    extra = {c: (re.compile(n, re.I), re.compile(p, re.I)) for c, (n, p) in EXTRA.get(sistema, {}).items()}
    for f in arquivos:
        if f.stat().st_size > LIMITE:
            print(f"aviso: {f} passa do limite e não foi aberto", file=sys.stderr)
            continue
        for nome, dados in conteudos(str(f.relative_to(produto)), f.read_bytes()):
            internos += 1
            empacotados += "!" in nome
            limpo = sem_powershell(nome, dados) if win else dados
            if win and b"\x00" in dados[:4096]:
                dados = dados + b"\n" + dados.replace(b"\x00", b"")
                limpo = limpo and limpo + b"\n" + limpo.replace(b"\x00", b"")
            for c, rx in padroes:
                if c in achou or (c in ignorar and re.search(ignorar[c], nome, re.I)):
                    continue
                onde = dados if c == PS_CENARIO else limpo
                if onde is None:
                    continue
                if rx.search(onde) or (c in extra and extra[c][0].search(nome) and extra[c][1].search(onde)):
                    achou[c] = nome
    apontados = {}
    for nome in ("analise", "analise-base"):
        arq = pasta / nome / "achados.json"
        if arq.is_file():
            # só os achados, sem o cabeçalho, e com os acentos como estão
            achados = [json.dumps(x, ensure_ascii=False) for x in json.loads(arq.read_text()).get("achados") or []]
            # achado tirado do registro do PowerShell só vale para o W5 (ver PS_CENARIO)
            apontados[nome] = [c for c, rx in APONTADO[sistema].items()
                               if any(re.search(rx, x, re.S) and (c == PS_CENARIO or not PS_ACHADO.search(x)) for x in achados)]
    sim = (pasta / "simulacao.log").read_text(errors="replace") if (pasta / "simulacao.log").is_file() else ""
    simulados = [c for c, _, _ in CENARIOS[sistema] if re.search(rf"\[ok\]\s+{c}\b", sim)]
    return {
        "coleta": medida(pasta / "medida-coleta.txt"), "analise": medida(pasta / "medida-analise.txt"),
        "analise_base": medida(pasta / "medida-analise-base.txt"),
        # o pacote é o que se leva embora: os arquivos compactados, quando há;
        # o Pente-fino deixa também a pasta aberta ao lado do zip
        "bytes": sum(f.stat().st_size for f in arquivos if f.suffix in (".zip", ".gz")) or sum(f.stat().st_size for f in arquivos),
        "bytes_total": sum(f.stat().st_size for f in arquivos), # quem deixa a pasta aberta ao lado do pacote não conta em dobro
        "arquivos_no_produto": empacotados or internos,
        "coletados": achou, "apontados": apontados, "simulados": simulados,
    }


def mediana(xs):
    xs = [x for x in xs if x is not None]
    return round(statistics.median(xs), 2) if xs else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sistema", choices=sorted(CENARIOS))
    ap.add_argument("saida")
    ap.add_argument("--json")
    ap.add_argument("--markdown", action="store_true")
    a = ap.parse_args()
    resumo = {}
    for pasta in sorted(p for p in Path(a.saida).iterdir() if p.is_dir() and p.name not in ("bin", "entrada", "lab")):
        execs = [conferir_execucao(e, a.sistema) for e in sorted(pasta.iterdir()) if e.is_dir()]
        if not execs:
            continue
        simulados = execs[0]["simulados"]
        # cenário só conta se veio em todas as repetições
        coletados = [c for c in simulados if all(c in e["coletados"] for e in execs)]
        resumo[pasta.name] = {
            "repeticoes": len(execs), "simulados": simulados, "coletados": coletados,
            "onde": {c: execs[0]["coletados"][c] for c in coletados},
            "apontados": {k: [c for c in simulados if all(c in e["apontados"].get(k, []) for e in execs)] for k in execs[0]["apontados"]} or None,
            "analise_base_s": mediana([e["analise_base"].get("segundos") for e in execs]),
            "coleta_s": mediana([e["coleta"].get("segundos") for e in execs]),
            "coleta_s_todas": [e["coleta"].get("segundos") for e in execs],
            "coleta_cpu_s": mediana([e["coleta"].get("cpu_usuario", 0) + e["coleta"].get("cpu_sistema", 0) for e in execs]),
            "memoria_mb": mediana([e["coleta"].get("memoria_kb", 0) / 1024 for e in execs]),
            "analise_s": mediana([e["analise"].get("segundos") for e in execs]),
            "pacote_mb": mediana([e["bytes"] / 1e6 for e in execs]),
            "produto_mb": mediana([e["bytes_total"] / 1e6 for e in execs]),
            "arquivos_no_produto": int(statistics.median(e["arquivos_no_produto"] for e in execs)),
        }
    if a.json:
        Path(a.json).write_text(json.dumps(resumo, indent=1, ensure_ascii=False, sort_keys=True) + "\n")
    if a.markdown:
        nomes = list(resumo)
        print("| Cenário | " + " | ".join(nomes) + " |\n|---|" + "---|" * len(nomes))
        sim = resumo[nomes[0]]["simulados"]
        for c, desc, _ in CENARIOS[a.sistema]:
            if c in sim:
                print(f"| {c} {desc} | " + " | ".join("sim" if c in resumo[n]["coletados"] else "não" for n in nomes) + " |")
        print("| **Coletados** | " + " | ".join(f"**{len(resumo[n]['coletados'])} de {len(sim)}**" for n in nomes) + " |")
    else:
        for n, r in resumo.items():
            falta = [c for c in r["simulados"] if c not in r["coletados"]]
            print(f"{n:20} {len(r['coletados'])}/{len(r['simulados'])} coletados; apontados: {r['apontados']}; {r['coleta_s']} s; {r['pacote_mb']} MB; {r['memoria_mb']} MB de memória; falta: {' '.join(falta)}")


if __name__ == "__main__":
    main()
