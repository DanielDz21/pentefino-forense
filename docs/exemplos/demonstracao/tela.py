# Tira captura de página inteira de um HTML e devolve os deslocamentos das seções.
import subprocess, sys, json, re, os, html
from PIL import Image
S = os.path.dirname(os.path.abspath(__file__))
CH = ["google-chrome", "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1",
      "--user-data-dir=" + S + "/chrome", "--no-first-run", "--disable-extensions"]
SONDA = """<script>window.addEventListener('load',function(){setTimeout(function(){var o=[];document.querySelectorAll('section,header,h2,footer').forEach(function(e){var r=e.getBoundingClientRect();o.push([e.tagName,e.id||'',e.className||'',(e.tagName=='H2'?e.textContent.slice(0,40):''),Math.round(r.top+scrollY),Math.round(r.bottom+scrollY)])});var d=document.createElement('pre');d.id='sonda';d.style.display='none';d.textContent=JSON.stringify({h:document.documentElement.scrollHeight,o:o});document.body.appendChild(d)},800)})</script>"""
def pagina(arq, largura=1280):
    os.makedirs(os.path.join(S, "tela"), exist_ok=True)
    src = open(arq, encoding="utf-8").read()
    tmp = os.path.join(os.path.dirname(arq), "_sonda_" + os.path.basename(arq))
    open(tmp, "w", encoding="utf-8").write(src + "<style>*{content-visibility:visible !important}</style>" + SONDA)
    alt = 900
    for _ in range(3):
        dom = subprocess.run(CH + ["--window-size=%d,%d" % (largura, alt), "--virtual-time-budget=3000", "--dump-dom", "file://" + tmp],
                             capture_output=True, text=True, timeout=120).stdout
        m = re.search(r'<pre id="sonda"[^>]*>(.*?)</pre>', dom, re.S)
        info = json.loads(html.unescape(m.group(1)))
        if alt == info["h"] + 10: break
        alt = info["h"] + 10
    png = os.path.join(S, "tela", os.path.basename(arq) + ".png")
    subprocess.run(CH + ["--window-size=%d,%d" % (largura, alt), "--virtual-time-budget=3000",
                         "--screenshot=" + png, "file://" + tmp], capture_output=True, timeout=180)
    os.remove(tmp)
    return png, info
if __name__ == "__main__":
    for a in sys.argv[1:]:
        png, info = pagina(os.path.abspath(a))
        print(png, Image.open(png).size, info["h"])
        for o in info["o"]: print("  ", o)
