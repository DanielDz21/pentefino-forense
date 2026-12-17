#!/bin/sh
# Confere, fora da máquina virtual, o que lab/vm/tarefas/laboratorio.cmd trouxe:
# integridade dos três pacotes, cenários vistos em cada coleta, análise da
# máquina limpa (não pode ter alerta alto) e análise com a linha de base.
#
#   lab/vm/conferir.sh <pentefino> <pasta de saída do rodar.sh>
set -eu
raiz="$(cd "$(dirname "$0")/../.." && pwd)"
pf="$1"; d="$(cd "$2" && pwd)"
base="$(ls "$d"/base/*.zip)"; rapido="$(ls "$d"/rapido/*.zip)"; completo="$(ls "$d"/completo/*.zip)"
for z in "$base" "$rapido" "$completo"; do "$pf" verificar "$z" | tail -1; done
echo "== cenários na linha de base (esperado: nenhum) =="
python3 "$raiz/lab/conferir.py" "$base" | tail -1
echo "== cenários na coleta rápida =="
python3 "$raiz/lab/conferir.py" "$rapido" | tail -1
echo "== cenários na coleta completa =="
python3 "$raiz/lab/conferir.py" "$completo" | grep -E "^W[0-9]+|Taxa"
rm -rf "$d/analise-base" "$d/analise-completo"
"$pf" analisar -saida "$d/analise-base" "$base" >/dev/null
"$pf" analisar -saida "$d/analise-completo" -base "$base" "$completo" >/dev/null
python3 - "$d" <<'PY'
import json, sys
d = sys.argv[1]
b = json.load(open(d + "/analise-base/achados.json", encoding="utf-8"))
c = json.load(open(d + "/analise-completo/achados.json", encoding="utf-8"))
print("== máquina limpa:", b["contagem_por_severidade"], "==")
altos = [a for a in b["achados"] if a["severidade"] in ("crítica", "alta")]
for a in b["achados"]:
    if a["severidade"] in ("crítica", "alta", "média"):
        print("  %-7s %s | %s" % (a["severidade"], a["regra"], a["titulo"][:110]))
print("== depois da simulação:", c["contagem_por_severidade"], "==")
regras = {a["regra"] for a in c["achados"]}
falta = [r for r in ("win.ransomware.cifragem_em_massa", "win.evasao.datas_adulteradas", "win.usn.executado_apagado",
                     "win.persistencia.run", "win.persistencia.servico_caminho", "win.evasao.defender_exclusao",
                     "win.evento.powershell_codificado") if r not in regras]
print("regras esperadas que não dispararam:", falta or "nenhuma")
if altos or falta:
    sys.exit("REPROVADO: %d alerta(s) alto(s) na máquina limpa, %d regra(s) esperada(s) ausente(s)" % (len(altos), len(falta)))
print("APROVADO: máquina limpa sem alerta alto e regras esperadas presentes")
PY
