# Gera as imagens do manual a partir da saída de rodar.sh (pasta out/). Ver LEIAME.md.
import os, re, html, subprocess, sys
from PIL import Image
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tela
S = tela.S; T = S + "/out/terminal"; P = S + "/out/produtos"; D = S + "/img"; os.makedirs(D, exist_ok=True)
def salvar(im, nome, cores=128):
    im = im.convert("RGB").quantize(cores, method=Image.MEDIANCUT, dither=Image.NONE)
    im.save(os.path.join(D, nome), optimize=True)
    print("%-34s %5dx%-5d %4d KB" % (nome, im.size[0], im.size[1], os.path.getsize(os.path.join(D, nome)) // 1024))
def corte(png, nome, y0, y1, x0=0, x1=None):
    im = Image.open(png); salvar(im.crop((x0, max(0, y0), x1 or im.size[0], min(im.size[1], y1))), nome)
CSS = "body{margin:0;background:#16181d}.j{font:13px/1.5 'DejaVu Sans Mono','Liberation Mono',monospace;color:#d6d9df;padding:14px 18px;white-space:pre-wrap;word-break:break-all}.c{color:#8fd18f;font-weight:bold}.o{color:#7c8494}.cr{color:#ff7b72;font-weight:bold}.al{color:#f0a45d}.ok{color:#8fd18f}"
def terminal(prefixo, nome, cabeca=None, cauda=None, largura=1100, filtro=None, max_col=0):
    arq = [f for f in sorted(os.listdir(T)) if f.startswith(prefixo)][0]
    ls = open(os.path.join(T, arq), encoding="utf-8").read().rstrip("\n").split("\n")
    ls = [l for l in ls if not l.startswith("[código de saída: 0]")]
    if filtro: ls = [ls[0]] + [l for l in ls[1:] if filtro(l)]
    if cabeca is not None and len(ls) > cabeca + (cauda or 0) + 1:
        ls = ls[:cabeca] + ["\x00"] + (ls[-cauda:] if cauda else [])
    out = []
    for i, l in enumerate(ls):
        if max_col and len(l) > max_col: l = l[:max_col] + "…"
        e = html.escape(l)
        if l == "\x00": e = '<span class="o">[...]</span>'
        elif i == 0 and l.startswith("$ "): e = '<span class="c">' + e + "</span>"
        elif "[crítica]" in l or "QUARENTENA" in l or l.startswith("erro:") or "divergente" in l or "não consta" in l: e = '<span class="cr">' + e + "</span>"
        elif "[alta]" in l: e = '<span class="al">' + e + "</span>"
        elif l.startswith("RESULTADO: íntegro") or l.startswith("ANÁLISE:"): e = "<b>" + e + "</b>"
        e = re.sub(r"^(\d{4}-\d\d-\d\dT[\d:.]+Z|\d{4}/\d\d/\d\d [\d:]+)", r'<span class="o">\1</span>', e)
        out.append(e)
    h = os.path.join(S, "tela", nome + ".html")
    open(h, "w", encoding="utf-8").write('<!doctype html><meta charset="utf-8"><style>%s</style><div class="j">%s</div>' % (CSS, "\n".join(out)))
    png, info = tela.pagina(h, largura)
    im = Image.open(png).convert("RGB")
    caixa = Image.eval(im.convert("L"), lambda v: 255 if v > 60 else 0).getbbox()
    salvar(im.crop((0, 0, im.size[0], min(im.size[1], caixa[3] + 16))), nome)
if "html" in sys.argv:
    r, i = tela.pagina(P + "/analise-completa/relatorio.html")
    # Recortes pelas seções medidas na página (tela.py), não por posição fixa:
    # o relatório muda de altura quando a saída muda.
    sec = {o[1]: (o[4], o[5]) for o in i["o"] if o[0] == "SECTION" and o[1]}
    fim = max(o[5] for o in i["o"] if o[0] == "FOOTER")
    corte(r, "relatorio-1-conclusao.png", 0, sec["historia"][0] - 15)
    corte(r, "relatorio-2-historia.png", sec["historia"][0] - 10, sec["achados"][0] - 44)
    corte(r, "relatorio-3-achados.png", sec["achados"][0] - 10, sec["achados"][0] + 1505)
    corte(r, "relatorio-4-linha-de-base.png", sec["mudancas"][0] - 10, sec["mudancas"][1] + 13)
    corte(r, "relatorio-5-navegadores.png", sec["linux"][0] - 10, sec["downloads"][1] + 13)
    corte(r, "relatorio-6-linha-do-tempo.png", sec["linha"][0] - 10, sec["linha"][1] + 13)
    corte(r, "relatorio-7-dados-da-coleta.png", sec["coleta"][0] - 10, fim + 10)
    c, i = tela.pagina(P + "/consolidado/consolidado.html"); corte(c, "consolidado.png", 0, i["h"])
    c, i = tela.pagina(P + "/central-saida/index.html"); corte(c, "central-indice.png", 0, i["h"])
    c, i = tela.pagina(P + "/central-saida/casos/INC-2027-001/index.html"); corte(c, "central-caso.png", 0, i["h"])
    c, i = tela.pagina(P + "/analise-completa/comunicado_anpd_rascunho.html"); corte(c, "anpd-rascunho.png", 0, 1600)
if "pdf" in sys.argv:
    subprocess.run(["pdftoppm", "-r", "80", "-png", P + "/analise-completa/relatorio_tecnico.pdf", S + "/tela/pdf"], check=True)
    for n in (1, 3):
        salvar(Image.open(S + "/tela/pdf-%d.png" % n), "pdf-pagina-%d.png" % n, 64)
if "term" in sys.argv:
    terminal("01", "terminal-ajuda.png")
    terminal("03", "terminal-perfis.png", cabeca=30)
    terminal("04", "terminal-listar.png", cabeca=24, cauda=4, max_col=130)
    terminal("05", "terminal-chaves.png", cabeca=8)
    terminal("08", "terminal-assistente.png", cabeca=36, cauda=20, max_col=132)
    terminal("24", "terminal-conter.png", max_col=132)
    terminal("25", "terminal-conter-desfazer.png", max_col=132)
    terminal("09", "terminal-coleta.png", cabeca=13, cauda=24, max_col=132)
    terminal("10", "terminal-arquivos.png", max_col=132)
    terminal("11", "terminal-verificar.png", max_col=140)
    terminal("12", "terminal-verificar-adulterada.png")
    terminal("13", "terminal-regras.png", max_col=132)
    terminal("14", "terminal-excecoes.png", max_col=132)
    terminal("07", "terminal-hashes.png", max_col=132)
    terminal("15", "terminal-analisar.png", max_col=132)
    terminal("16", "terminal-exportar.png", max_col=132)
    terminal("17", "terminal-amostras.png", cabeca=34, max_col=132)
    terminal("18", "terminal-disco-montado.png", cabeca=12, cauda=12, max_col=132)
    terminal("19", "terminal-consolidar.png", max_col=132)
    terminal("20", "terminal-central-envio.png", max_col=132)
    terminal("21", "terminal-central-log.png", max_col=132)
    terminal("22", "terminal-central-pastas.png")
    terminal("23", "terminal-central-aviso.png", cabeca=27, max_col=132)
