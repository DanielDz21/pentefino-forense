package analysis

// Identidade visual dos HTML gerados (relatório, consolidado e rascunho da
// ANPD). Tem de continuar leve: abre em máquina fraca, sem internet, e o peso
// do arquivo é dos dados, não do estilo. Por isso: só fontes do sistema, sem
// imagem, sem sombra, sem animação, sem biblioteca. O que dá a cara própria:
//
//   - papel e tinta (fundo creme, texto quase preto) com verde-petróleo de marca;
//   - título em serifa, rótulos e dados em fonte de largura fixa, como numa ficha;
//   - a régua de escala das fotos periciais (faixa de blocos alternados) sob o
//     cabeçalho e no medidor de risco;
//   - a marca de três barras decrescentes: a ordem de volatilidade;
//   - cantos retos e fios finos em vez de caixas arredondadas.

// marcaSVG é a marca: três barras, do que se perde primeiro ao que persiste.
const marcaSVG = `<svg viewBox="0 0 26 20" width="26" height="20" aria-hidden="true"><path fill="currentColor" d="M0 0h26v4H0zM0 8h17v4H0zM0 16h8v4H0z"/></svg>`

// iconeHTML é a mesma marca como ícone da aba do navegador.
const iconeHTML = `<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 26 26'%3E%3Cpath fill='%230e4a47' d='M0 3h26v4H0zM0 11h17v4H0zM0 19h8v4H0z'/%3E%3C/svg%3E">`

const cssIdentidade = `
:root{--papel:#f3f0e8;--folha:#fbfaf6;--tinta:#15191c;--mut:#5d645e;--regua:#d6d1c3;--marca:#0e4a47;--topo:#10201f;--menta:#8fdcc0;
--critica:#a3211b;--alta:#c2501a;--media:#96700a;--baixa:#2c6590;--info:#666d67;--ok:#1b7446;
--sans:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
--mono:ui-monospace,"Cascadia Mono",Consolas,"DejaVu Sans Mono","Liberation Mono",Menlo,monospace;
--serif:"Iowan Old Style","Palatino Linotype",Palatino,"Book Antiqua",Georgia,"DejaVu Serif",serif}
@media (prefers-color-scheme:dark){:root{--papel:#0f1413;--folha:#161c1b;--tinta:#e3e6e0;--mut:#8f9791;--regua:#2b3432;--marca:#8fdcc0;
--critica:#ea6a61;--alta:#f08d52;--media:#d8b040;--baixa:#72abd6;--info:#8d958f;--ok:#5cc08d}}
*{box-sizing:border-box}
body{margin:0;font:15px/1.55 var(--sans);background:var(--papel);color:var(--tinta);overflow-wrap:break-word}
a{color:var(--marca)}
header{background:var(--topo);color:#eef0ea}
.topo,main{max-width:1120px;margin:0 auto;padding:0 24px}
.topo{padding-top:22px;padding-bottom:18px}
.marca{display:flex;align-items:center;gap:10px;color:var(--menta);font:600 13px var(--mono);letter-spacing:.04em}
h1{font:600 34px/1.15 var(--serif);margin:14px 0 16px;letter-spacing:-.01em}
.ficha{display:flex;flex-wrap:wrap;margin:0;border-top:1px solid rgba(255,255,255,.22)}
.ficha div{padding:9px 22px 2px 0;margin-right:22px;border-right:1px solid rgba(255,255,255,.22)}
.ficha div:last-child{border:0}
.ficha dt,.rot,.lbl,th,.grid span{font:600 11px var(--mono);text-transform:uppercase;letter-spacing:.08em;color:var(--mut)}
.ficha dt{color:#9fb0aa}.ficha dd{margin:1px 0 0;font:15px var(--mono)}
nav{margin-top:14px;font:12.5px var(--mono)}nav a{color:#eef0ea;margin-right:18px;text-underline-offset:3px}
.escala{height:8px;background:repeating-linear-gradient(90deg,var(--tinta) 0 14px,var(--papel) 14px 28px);border-bottom:1px solid var(--tinta)}
main{padding-bottom:24px}
.card{border-top:2px solid var(--tinta);padding:14px 0 4px;margin:30px 0 0}
h2{font:600 22px/1.25 var(--serif);margin:0 0 10px}
h3{font:600 15.5px/1.35 var(--sans);margin:0}
.sev{font:700 11px var(--mono);text-transform:uppercase;letter-spacing:.07em;color:var(--c);white-space:nowrap;margin-right:10px}
.sev::before{content:"";display:inline-block;width:8px;height:8px;background:currentColor;margin-right:6px}
.critica{--c:var(--critica)}.alta{--c:var(--alta)}.media{--c:var(--media)}.baixa{--c:var(--baixa)}.info{--c:var(--info)}.ok{--c:var(--ok)}
table{width:100%;border-collapse:collapse;font-size:13px;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--regua);vertical-align:top}
th{border-bottom:1px solid var(--tinta);white-space:nowrap;background:var(--folha)}
code,pre,small{font-family:var(--mono)}code{font-size:12.5px;word-break:break-all}
.ajuda,.mut{color:var(--mut);font-size:13.5px}
ul{margin:4px 0;padding-left:20px}
footer{max-width:1120px;margin:0 auto;padding:10px 24px 28px;color:var(--mut);font:11.5px var(--mono)}
`

// EstiloHTML devolve o ícone e a folha de estilo da identidade visual, para
// as páginas geradas fora deste pacote (o índice da central).
func EstiloHTML() string { return iconeHTML + "<style>" + cssIdentidade + "</style>" }

// MarcaHTML devolve a marca (as três barras e o nome), já em HTML.
func MarcaHTML() string { return `<div class="marca">` + marcaSVG + `pentefino-forense</div>` }
