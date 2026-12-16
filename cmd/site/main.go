// Comando site gera o site de documentação: HTML estático feito do README e
// dos arquivos de docs/, com a mesma identidade visual do relatório.
//
//	go run ./cmd/site -saida site
//
// O site não usa biblioteca, fonte nem imagem de fora, e não tem JavaScript:
// abre de uma pasta, sem servidor e sem internet. A saída depende só dos
// arquivos do repositório, então dois builds do mesmo commit dão o mesmo site.
package main

import (
	"flag"
	"fmt"
	"html"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/DanielDz21/pentefino-forense/internal/analysis"
)

const repositorio = "https://github.com/DanielDz21/pentefino-forense"

// pagina é uma página do site.
type pagina struct {
	Fonte  string // caminho no repositório, com barras
	Saida  string // caminho no site, com barras
	Titulo string // nome no menu
	Grupo  string
}

// As páginas e a ordem do menu. Documento novo em docs/ precisa entrar aqui:
// o teste reclama se faltar.
var paginas = []pagina{
	{"README.md", "index.html", "Visão geral", "Começar"},
	{"docs/INICIO_RAPIDO.md", "inicio-rapido.html", "Início rápido", "Começar"},
	{"docs/MANUAL.md", "manual.html", "Manual", "Começar"},
	{"docs/PLAYBOOKS.md", "playbooks.html", "Playbooks por cenário", "Começar"},
	{"docs/PERFIS.md", "perfis.html", "Perfis de coleta", "Coleta"},
	{"docs/DISCO_E_AMOSTRAS.md", "disco-e-amostras.html", "Disco montado e amostras", "Coleta"},
	{"docs/ASSINATURA.md", "assinatura.html", "Assinatura e carimbo do tempo", "Coleta"},
	{"docs/ENVIO.md", "envio.html", "Envio do pacote", "Coleta"},
	{"docs/CONTER.md", "conter.html", "Contenção", "Coleta"},
	{"docs/ANALISE.md", "analise.html", "Análise", "Análise"},
	{"docs/REGRAS.md", "regras.html", "Regras da equipe", "Análise"},
	{"docs/REPUTACAO.md", "reputacao.html", "Exceções e reputação", "Análise"},
	{"docs/EXPLICAR.md", "explicar.html", "Explicação por IA", "Análise"},
	{"docs/EXPORTACAO.md", "exportacao.html", "Exportação", "Análise"},
	{"docs/GUIA_EQUIPES.md", "guia-equipes.html", "Guia para equipes", "Várias máquinas"},
	{"docs/REMOTO.md", "remoto.html", "Coleta remota", "Várias máquinas"},
	{"docs/DISPARO.md", "disparo.html", "Disparo em massa", "Várias máquinas"},
	{"docs/CENTRAL.md", "central.html", "Central", "Várias máquinas"},
	{"docs/DEFINICOES.md", "definicoes.html", "Definições de artefatos", "Referência"},
	{"docs/DESENHO.md", "desenho.html", "Arquitetura", "Referência"},
	{"docs/RELEASE.md", "release.html", "Releases e pacotes", "Referência"},
	{"docs/COMPARATIVO.md", "comparativo.html", "Comparativo medido", "Referência"},
	{"README.en.md", "en/index.html", "English", "Referência"},
}

// foraDoSite são os documentos de docs/ que não viram página (uso interno).
var foraDoSite = map[string]bool{"docs/PLANO.md": true}

func main() {
	raiz := flag.String("raiz", ".", "pasta do repositório")
	saida := flag.String("saida", "site", "pasta onde o site é gravado")
	versao := flag.String("versao", "", "versão mostrada no rodapé e usada nos links para o código (padrão: main)")
	flag.Parse()
	n, err := gerar(*raiz, *saida, *versao)
	if err != nil {
		fmt.Fprintln(os.Stderr, "site:", err)
		os.Exit(1)
	}
	fmt.Printf("site gerado em %s: %d páginas\n", *saida, n)
}

func gerar(raiz, saida, versao string) (int, error) {
	ramo := versao
	if ramo == "" {
		ramo = "main"
	}
	porFonte := map[string]pagina{}
	for _, p := range paginas {
		porFonte[p.Fonte] = p
	}
	copiar := map[string]string{} // arquivo do repositório -> caminho no site
	for _, p := range paginas {
		md, err := os.ReadFile(filepath.Join(raiz, filepath.FromSlash(p.Fonte)))
		if err != nil {
			return 0, err
		}
		paraRaiz := strings.Repeat("../", strings.Count(p.Saida, "/"))
		c := &conversor{}
		c.link = func(dest string, imagem bool) string {
			if strings.Contains(dest, "://") || strings.HasPrefix(dest, "mailto:") {
				if imagem {
					return "" // nada é carregado de fora
				}
				return dest
			}
			if strings.HasPrefix(dest, "#") {
				return dest
			}
			alvo, ancora, _ := strings.Cut(dest, "#")
			if ancora != "" {
				ancora = "#" + ancora
			}
			alvo = path.Clean(path.Join(path.Dir(p.Fonte), alvo))
			if strings.HasPrefix(alvo, "..") {
				// link relativo à página do GitHub (../../releases)
				return repositorio + "/" + strings.TrimLeft(strings.ReplaceAll(alvo, "../", ""), "/")
			}
			if q, ok := porFonte[alvo]; ok && !imagem {
				return paraRaiz + q.Saida + ancora
			}
			if imagem {
				if _, err := os.Stat(filepath.Join(raiz, filepath.FromSlash(alvo))); err != nil {
					return ""
				}
				no := "img/" + strings.TrimPrefix(strings.TrimPrefix(alvo, "docs/"), "img/")
				copiar[alvo] = no
				return paraRaiz + no
			}
			tipo := "blob"
			if st, err := os.Stat(filepath.Join(raiz, filepath.FromSlash(alvo))); err == nil && st.IsDir() {
				tipo = "tree"
			}
			return repositorio + "/" + tipo + "/" + ramo + "/" + alvo + ancora
		}
		corpo := c.html(string(md))
		h := montar(p, corpo, c.titulos, paraRaiz, versao)
		dest := filepath.Join(saida, filepath.FromSlash(p.Saida))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return 0, err
		}
		if err := os.WriteFile(dest, []byte(h), 0o644); err != nil {
			return 0, err
		}
	}
	var fontes []string
	for f := range copiar {
		fontes = append(fontes, f)
	}
	sort.Strings(fontes)
	for _, f := range fontes {
		b, err := os.ReadFile(filepath.Join(raiz, filepath.FromSlash(f)))
		if err != nil {
			return 0, err
		}
		dest := filepath.Join(saida, filepath.FromSlash(copiar[f]))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return 0, err
		}
		if err := os.WriteFile(dest, b, 0o644); err != nil {
			return 0, err
		}
	}
	// o GitHub Pages não deve passar o site pelo Jekyll
	if err := os.WriteFile(filepath.Join(saida, ".nojekyll"), nil, 0o644); err != nil {
		return 0, err
	}
	return len(paginas), nil
}

const cssSite = `
html{scroll-behavior:auto;scroll-padding-top:16px}
.topo{display:flex;align-items:baseline;justify-content:space-between;flex-wrap:wrap;gap:8px 24px;max-width:1280px;padding-top:16px;padding-bottom:14px}
.topo .marca{font-size:14px;text-decoration:none}
.topo nav{margin:0}
.pg{display:grid;grid-template-columns:230px minmax(0,1fr);gap:0 44px;max-width:1280px;margin:0 auto;padding:0 24px}
.menu{padding:26px 0 30px;font-size:13.5px;align-self:start;position:sticky;top:0;max-height:100vh;overflow-y:auto}
.menu h2{font:600 11px var(--mono);text-transform:uppercase;letter-spacing:.08em;color:var(--mut);margin:18px 0 4px}
.menu h2:first-child{margin-top:0}
.menu a{display:block;padding:3px 0 3px 10px;border-left:2px solid var(--regua);color:var(--tinta);text-decoration:none}
.menu a:hover{border-color:var(--marca);color:var(--marca)}
.menu a.aqui{border-color:var(--marca);color:var(--marca);font-weight:600}
main{max-width:none;margin:0;padding:22px 0 40px;min-width:0}
main>h1:first-child,main>div:first-child h1{margin-top:6px}
main h1{font:600 34px/1.15 var(--serif);margin:26px 0 14px}
main h2{font:600 23px/1.25 var(--serif);margin:36px 0 10px;padding-top:12px;border-top:2px solid var(--tinta)}
main h3{font:600 16.5px/1.35 var(--sans);margin:24px 0 6px}
main h4,main h5,main h6{font:600 14px var(--sans);margin:18px 0 4px}
main p,main li{max-width:78ch}
main p{margin:9px 0}
main li{margin:3px 0}
main img{max-width:100%;height:auto;border:1px solid var(--regua);display:block;margin:12px 0}
main pre{background:var(--folha);border:1px solid var(--regua);border-left:3px solid var(--marca);padding:11px 14px;overflow-x:auto;font-size:12.5px;line-height:1.5;margin:12px 0}
main pre code{word-break:normal;white-space:pre;font-size:inherit}
main :not(pre)>code{background:var(--folha);border:1px solid var(--regua);padding:0 4px;word-break:normal;overflow-wrap:anywhere}
main blockquote{margin:14px 0;padding:2px 16px;border-left:3px solid var(--marca);background:var(--folha)}
main hr{border:0;border-top:1px solid var(--regua);margin:26px 0}
.tabela{overflow-x:auto;margin:12px 0}
main details{margin:12px 0;border:1px solid var(--regua);padding:6px 14px;background:var(--folha)}
main summary{cursor:pointer;font-weight:600}
main div[align=center]{text-align:center}
main div[align=center] p{max-width:none}
main input[type=checkbox]{margin-right:4px}
.nesta{font-size:13px;border:1px solid var(--regua);background:var(--folha);padding:10px 16px;margin:14px 0 6px;max-width:78ch}
.nesta b{font:600 11px var(--mono);text-transform:uppercase;letter-spacing:.08em;color:var(--mut)}
.nesta a{color:var(--marca);margin:0}
.nesta ol{margin:6px 0 2px;padding-left:20px;columns:2;column-gap:28px}
footer{max-width:1280px}
@media (max-width:860px){.pg{display:block}.menu{position:static;max-height:none;border-bottom:2px solid var(--tinta);padding:16px 0}
.menu div{columns:2;column-gap:20px}.menu h2{break-after:avoid}.nesta ol{columns:1}}
@media print{.menu,.topo nav{display:none}.pg{display:block}}
`

// montar põe o corpo convertido dentro da moldura do site.
func montar(p pagina, corpo string, ts []titulo, paraRaiz, versao string) string {
	var b strings.Builder
	lingua := "pt-BR"
	if strings.HasPrefix(p.Saida, "en/") {
		lingua = "en"
	}
	nome := p.Titulo
	for _, t := range ts {
		if t.Nivel == 1 {
			nome = t.Texto
			break
		}
	}
	tituloAba := nome + " · Pente-fino Forense"
	if p.Saida == "index.html" {
		tituloAba = "Pente-fino Forense: coletor e analisador de triagem forense"
	}
	fmt.Fprintf(&b, "<!DOCTYPE html>\n<html lang=\"%s\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>%s</title>\n", lingua, html.EscapeString(tituloAba))
	b.WriteString(analysis.EstiloHTML())
	b.WriteString("<style>" + cssSite + "</style></head>\n<body>\n")
	fmt.Fprintf(&b, "<header><div class=\"topo\"><a class=\"marca\" href=\"%sindex.html\">%s</a><nav><a href=\"%sinicio-rapido.html\">Início rápido</a><a href=\"%smanual.html\">Manual</a><a href=\"%s/releases\">Baixar</a><a href=\"%s\">Código</a><a href=\"%sen/index.html\">English</a></nav></div></header>\n<div class=\"escala\"></div>\n",
		paraRaiz, strings.TrimSuffix(strings.TrimPrefix(analysis.MarcaHTML(), `<div class="marca">`), "</div>"), paraRaiz, paraRaiz, repositorio, repositorio, paraRaiz)
	b.WriteString("<div class=\"pg\">\n<nav class=\"menu\" aria-label=\"Documentação\"><div>\n")
	grupo := ""
	for _, q := range paginas {
		if q.Grupo != grupo {
			grupo = q.Grupo
			fmt.Fprintf(&b, "<h2>%s</h2>\n", html.EscapeString(grupo))
		}
		aqui := ""
		if q.Saida == p.Saida {
			aqui = ` class="aqui" aria-current="page"`
		}
		fmt.Fprintf(&b, "<a href=\"%s%s\"%s>%s</a>\n", paraRaiz, q.Saida, aqui, html.EscapeString(q.Titulo))
	}
	b.WriteString("</div></nav>\n<main>\n")
	// índice da página, quando ela é longa: entra logo depois do primeiro título
	var secoes []titulo
	for _, t := range ts {
		if t.Nivel == 2 {
			secoes = append(secoes, t)
		}
	}
	// página que já traz o próprio sumário não ganha outro
	temSumario := false
	for _, t := range secoes {
		switch strings.ToLower(t.Texto) {
		case "sumário", "índice", "contents":
			temSumario = true
		}
	}
	if len(secoes) >= 4 && !temSumario {
		var n strings.Builder
		rotulo := "Nesta página"
		if lingua == "en" {
			rotulo = "On this page"
		}
		n.WriteString("<nav class=\"nesta\" aria-label=\"" + rotulo + "\"><b>" + rotulo + "</b><ol>\n")
		for _, t := range secoes {
			fmt.Fprintf(&n, "<li><a href=\"#%s\">%s</a></li>\n", html.EscapeString(t.ID), html.EscapeString(t.Texto))
		}
		n.WriteString("</ol></nav>\n")
		if i := strings.Index(corpo, "<h2 "); i >= 0 {
			corpo = corpo[:i] + n.String() + corpo[i:]
		}
	}
	b.WriteString(corpo)
	b.WriteString("</main>\n</div>\n")
	rodape := "Pente-fino Forense"
	if versao != "" {
		rodape += " " + versao
	}
	fmt.Fprintf(&b, "<footer>%s · licença Apache 2.0 · página gerada de <a href=\"%s/blob/%s/%s\">%s</a></footer>\n</body></html>\n",
		html.EscapeString(rodape), repositorio, func() string {
			if versao != "" {
				return versao
			}
			return "main"
		}(), p.Fonte, p.Fonte)
	return b.String()
}
