package main

import (
	"fmt"
	"html"
	"regexp"
	"strings"
)

// Conversor de Markdown para HTML, só com o que a documentação do projeto usa:
// títulos, parágrafos, listas (com aninhamento e caixas de marcar), tabelas,
// blocos de código, citações, réguas, imagens, links, negrito, itálico e um
// punhado de marcas HTML. Não busca nada fora: imagem de endereço externo
// (selos do README) é descartada.

const maxProfundidade = 12

// titulo é um título encontrado na página, para o índice.
type titulo struct {
	Nivel int
	Texto string
	ID    string
}

type conversor struct {
	// link reescreve o destino de um link ou de uma imagem; imagem=true para imagem.
	// Devolver "" descarta a imagem ou deixa o texto do link sem link.
	link    func(destino string, imagem bool) string
	titulos []titulo
	ids     map[string]int
}

var (
	reTitulo    = regexp.MustCompile(`^(#{1,6})\s+(.*?)\s*#*\s*$`)
	reItem      = regexp.MustCompile(`^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$`)
	reCerca     = regexp.MustCompile("^\\s{0,3}(```+|~~~+)\\s*([A-Za-z0-9_+-]*)\\s*$")
	reRegua     = regexp.MustCompile(`^\s{0,3}([-*_])(\s*[-*_]){2,}\s*$`)
	reSeparador = regexp.MustCompile(`^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)*\|?\s*$`)
	reHTMLBloco = regexp.MustCompile(`^\s{0,3}(</?(div|details|summary|p|br)\b[^>]*>|<img\s[^>]*>)\s*$`)
	reMarcaHTML = regexp.MustCompile(`</?(div|details|summary|p|b|i|em|strong|br|sub|sup|kbd|code)(\s+(align|id|class|open)="[A-Za-z0-9 _-]*")*\s*/?>`)
	reImagem    = regexp.MustCompile(`!\[([^\]]*)\]\(((?:[^()\s]|\([^()\s]*\))+)(?:\s+"[^"]*")?\)`)
	reLinkVazio = regexp.MustCompile(`\[\s*\]\((?:[^()\s]|\([^()\s]*\))+\)`)
	reImgHTML   = regexp.MustCompile(`<img\s[^>]*>`)
	reAHTML     = regexp.MustCompile(`<a\s+href="([^"]*)"\s*>`)
	reAtributo  = regexp.MustCompile(`\b(src|alt)="([^"]*)"`)
	reAlerta    = regexp.MustCompile(`^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*`)
	reLink      = regexp.MustCompile(`\[([^\]]+)\]\(([^)\s]+)(?:\s+"[^"]*")?\)`)
	reNegrito   = regexp.MustCompile(`\*\*([^*\s](?:[^*]*[^*\s])?)\*\*`)
	reItalico   = regexp.MustCompile(`(^|[^*\w])\*([^*\s](?:[^*]*[^*\s])?)\*`)
	reItalico2  = regexp.MustCompile(`(^|[^\w])_([^_\s](?:[^_]*[^_\s])?)_($|[^\w])`)
	reAutoLink  = regexp.MustCompile(`(^|[\s(])(https?://[^\s<>)]+[^\s<>).,;:])`)
	reNaoSlug   = regexp.MustCompile(`[^\p{L}\p{N} _-]+`)
)

// slug imita a âncora que o GitHub dá a um título, para os links entre páginas valerem.
func (c *conversor) slug(texto string) string {
	s := strings.ToLower(reNaoSlug.ReplaceAllString(texto, ""))
	s = strings.ReplaceAll(strings.TrimSpace(s), " ", "-")
	if c.ids == nil {
		c.ids = map[string]int{}
	}
	n := c.ids[s]
	c.ids[s] = n + 1
	if n > 0 {
		return fmt.Sprintf("%s-%d", s, n)
	}
	return s
}

// textoPuro tira a marcação de um título, para o índice e para a âncora.
func textoPuro(s string) string {
	s = reImagem.ReplaceAllString(s, "")
	s = reLink.ReplaceAllString(s, "$1")
	s = reMarcaHTML.ReplaceAllString(s, "")
	return strings.TrimSpace(strings.NewReplacer("`", "", "**", "", "*", "").Replace(s))
}

// linha converte a marcação dentro de uma linha.
func (c *conversor) linha(s string) string {
	var out strings.Builder
	for len(s) > 0 {
		i := strings.IndexByte(s, '`')
		if i < 0 {
			out.WriteString(c.semCodigo(s))
			break
		}
		n := 1
		for i+n < len(s) && s[i+n] == '`' {
			n++
		}
		fim := strings.Index(s[i+n:], strings.Repeat("`", n))
		if fim < 0 {
			out.WriteString(c.semCodigo(s))
			break
		}
		out.WriteString(c.semCodigo(s[:i]))
		out.WriteString("<code>" + html.EscapeString(strings.TrimSpace(s[i+n:i+n+fim])) + "</code>")
		s = s[i+n+fim+n:]
	}
	return out.String()
}

func (c *conversor) semCodigo(s string) string {
	// guarda o que já é HTML final e devolve no fim, para não ser escapado nem reprocessado
	var guardados []string
	guardar := func(h string) string {
		guardados = append(guardados, h)
		return fmt.Sprintf("\x00%d\x01", len(guardados)-1)
	}
	s = strings.NewReplacer("\x00", "", "\x01", "").Replace(s)
	s = reMarcaHTML.ReplaceAllStringFunc(s, guardar)
	// <img> e <a href> escritos em HTML valem como os do Markdown
	s = reImgHTML.ReplaceAllStringFunc(s, func(m string) string {
		at := map[string]string{}
		for _, p := range reAtributo.FindAllStringSubmatch(m, -1) {
			at[p[1]] = html.UnescapeString(p[2])
		}
		dest := c.destino(at["src"], true)
		if dest == "" {
			return ""
		}
		return guardar(`<img src="` + html.EscapeString(dest) + `" alt="` + html.EscapeString(at["alt"]) + `" loading="lazy">`)
	})
	s = reAHTML.ReplaceAllStringFunc(s, func(m string) string {
		dest := c.destino(html.UnescapeString(reAHTML.FindStringSubmatch(m)[1]), false)
		if dest == "" {
			return guardar("<span>")
		}
		return guardar(`<a href="` + html.EscapeString(dest) + `">`)
	})
	s = strings.ReplaceAll(s, "</a>", guardar("</a>"))
	s = reImagem.ReplaceAllStringFunc(s, func(m string) string {
		p := reImagem.FindStringSubmatch(m)
		dest := c.destino(p[2], true)
		if dest == "" {
			return ""
		}
		return guardar(`<img src="` + html.EscapeString(dest) + `" alt="` + html.EscapeString(p[1]) + `" loading="lazy">`)
	})
	s = reLinkVazio.ReplaceAllString(s, "") // link que só tinha um selo de fora
	s = reLink.ReplaceAllStringFunc(s, func(m string) string {
		p := reLink.FindStringSubmatch(m)
		dest := c.destino(p[2], false)
		if dest == "" {
			return p[1]
		}
		return guardar(`<a href="`+html.EscapeString(dest)+`">`) + p[1] + guardar("</a>")
	})
	s = reAutoLink.ReplaceAllStringFunc(s, func(m string) string {
		p := reAutoLink.FindStringSubmatch(m)
		return p[1] + guardar(`<a href="`+html.EscapeString(p[2])+`">`+html.EscapeString(p[2])+"</a>")
	})
	s = html.EscapeString(s)
	s = reNegrito.ReplaceAllString(s, "<strong>$1</strong>")
	s = reItalico.ReplaceAllString(s, "$1<em>$2</em>")
	s = reItalico2.ReplaceAllString(s, "$1<em>$2</em>$3")
	for i := len(guardados) - 1; i >= 0; i-- {
		s = strings.ReplaceAll(s, fmt.Sprintf("\x00%d\x01", i), guardados[i])
	}
	return s
}

func (c *conversor) destino(d string, imagem bool) string {
	low := strings.ToLower(d)
	if d == "" || strings.HasPrefix(low, "javascript:") || strings.HasPrefix(low, "data:") || strings.HasPrefix(low, "vbscript:") {
		return ""
	}
	if imagem && strings.Contains(d, "://") {
		return "" // nada é carregado de fora
	}
	if c.link != nil {
		return c.link(d, imagem)
	}
	return d
}

func recuo(l string) int {
	n := 0
	for _, r := range l {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 4
		} else {
			break
		}
	}
	return n
}

// celulas parte uma linha de tabela, respeitando "\|" e barras dentro de código.
func celulas(l string) []string {
	l = strings.TrimSpace(l)
	l = strings.TrimPrefix(l, "|")
	var out []string
	var cel strings.Builder
	emCodigo := false
	for i := 0; i < len(l); i++ {
		ch := l[i]
		switch {
		case ch == '\\' && i+1 < len(l) && l[i+1] == '|':
			cel.WriteByte('|')
			i++
		case ch == '`':
			emCodigo = !emCodigo
			cel.WriteByte(ch)
		case ch == '|' && !emCodigo:
			out = append(out, strings.TrimSpace(cel.String()))
			cel.Reset()
		default:
			cel.WriteByte(ch)
		}
	}
	if strings.TrimSpace(cel.String()) != "" {
		out = append(out, strings.TrimSpace(cel.String()))
	}
	return out
}

// html converte um documento inteiro.
func (c *conversor) html(md string) string {
	md = strings.NewReplacer("\r\n", "\n", "\x00", "", "\x01", "").Replace(md)
	var out strings.Builder
	c.blocos(&out, strings.Split(md, "\n"), 0)
	return out.String()
}

func (c *conversor) blocos(out *strings.Builder, ls []string, prof int) {
	if prof > maxProfundidade {
		out.WriteString("<pre>" + html.EscapeString(strings.Join(ls, "\n")) + "</pre>\n")
		return
	}
	var par []string
	fecharPar := func() {
		if len(par) > 0 {
			out.WriteString("<p>" + c.linha(strings.Join(par, "\n")) + "</p>\n")
			par = nil
		}
	}
	for i := 0; i < len(ls); i++ {
		l := ls[i]
		if strings.TrimSpace(l) == "" {
			fecharPar()
			continue
		}
		if m := reCerca.FindStringSubmatch(l); m != nil {
			fecharPar()
			var corpo []string
			tira := recuo(l)
			for i++; i < len(ls); i++ {
				if f := reCerca.FindStringSubmatch(ls[i]); f != nil && f[2] == "" && strings.HasPrefix(f[1], m[1][:3]) && len(f[1]) >= len(m[1]) {
					break
				}
				x := ls[i]
				for k := 0; k < tira && strings.HasPrefix(x, " "); k++ {
					x = x[1:]
				}
				corpo = append(corpo, x)
			}
			classe := ""
			if m[2] != "" {
				classe = ` class="l-` + m[2] + `"`
			}
			out.WriteString("<pre" + classe + "><code>" + html.EscapeString(strings.Join(corpo, "\n")) + "</code></pre>\n")
			continue
		}
		if m := reTitulo.FindStringSubmatch(l); m != nil {
			fecharPar()
			n := len(m[1])
			puro := textoPuro(m[2])
			id := c.slug(puro)
			c.titulos = append(c.titulos, titulo{n, puro, id})
			fmt.Fprintf(out, "<h%d id=\"%s\">%s</h%d>\n", n, html.EscapeString(id), c.linha(m[2]), n)
			continue
		}
		if reRegua.MatchString(l) {
			fecharPar()
			out.WriteString("<hr>\n")
			continue
		}
		if reHTMLBloco.MatchString(l) {
			fecharPar()
			out.WriteString(c.linha(strings.TrimSpace(l)) + "\n")
			continue
		}
		if strings.HasPrefix(strings.TrimLeft(l, " "), ">") && recuo(l) < 4 {
			fecharPar()
			var dentro []string
			for ; i < len(ls) && strings.TrimSpace(ls[i]) != ""; i++ {
				x := strings.TrimLeft(ls[i], " ")
				x = strings.TrimPrefix(strings.TrimPrefix(x, ">"), " ")
				dentro = append(dentro, x)
			}
			i--
			if m := reAlerta.FindStringSubmatch(dentro[0]); m != nil {
				rotulo := map[string]string{"NOTE": "Nota", "TIP": "Dica", "IMPORTANT": "Importante", "WARNING": "Atenção", "CAUTION": "Cuidado"}[m[1]]
				dentro[0] = "**" + rotulo + ".** " + dentro[0][len(m[0]):]
			}
			out.WriteString("<blockquote>\n")
			c.blocos(out, dentro, prof+1)
			out.WriteString("</blockquote>\n")
			continue
		}
		if strings.Contains(l, "|") && i+1 < len(ls) && reSeparador.MatchString(ls[i+1]) && strings.Contains(ls[i+1], "-") && len(par) == 0 {
			cab := celulas(l)
			out.WriteString("<div class=\"tabela\"><table><thead><tr>")
			for _, x := range cab {
				out.WriteString("<th>" + c.linha(x) + "</th>")
			}
			out.WriteString("</tr></thead><tbody>\n")
			for i += 2; i < len(ls) && strings.Contains(ls[i], "|") && strings.TrimSpace(ls[i]) != ""; i++ {
				out.WriteString("<tr>")
				cs := celulas(ls[i])
				for k := range cab {
					x := ""
					if k < len(cs) {
						x = cs[k]
					}
					out.WriteString("<td>" + c.linha(x) + "</td>")
				}
				out.WriteString("</tr>\n")
			}
			i--
			out.WriteString("</tbody></table></div>\n")
			continue
		}
		if m := reItem.FindStringSubmatch(l); m != nil && recuo(l) < 4 {
			fecharPar()
			i = c.lista(out, ls, i, prof) - 1
			continue
		}
		par = append(par, strings.TrimSpace(l))
	}
	fecharPar()
}

// lista converte a lista que começa em ls[i] e devolve o índice da linha seguinte.
func (c *conversor) lista(out *strings.Builder, ls []string, i, prof int) int {
	m := reItem.FindStringSubmatch(ls[i])
	base := recuo(ls[i])
	ordenada := m[2][0] >= '0' && m[2][0] <= '9'
	marca := "ul"
	if ordenada {
		marca = "ol"
	}
	out.WriteString("<" + marca + ">\n")
	for i < len(ls) {
		m := reItem.FindStringSubmatch(ls[i])
		if m == nil || recuo(ls[i]) != base || (m[2][0] >= '0' && m[2][0] <= '9') != ordenada {
			break
		}
		conteudo := len(ls[i]) - len(m[3])
		corpo := []string{m[3]}
		for i++; i < len(ls); i++ {
			x := ls[i]
			if strings.TrimSpace(x) == "" {
				// linha em branco só continua o item se a próxima linha com texto estiver recuada
				k := i + 1
				for k < len(ls) && strings.TrimSpace(ls[k]) == "" {
					k++
				}
				if k >= len(ls) || recuo(ls[k]) <= base {
					break
				}
				corpo = append(corpo, "")
				continue
			}
			if recuo(x) <= base {
				if reItem.MatchString(x) || reTitulo.MatchString(x) || reCerca.MatchString(x) || strings.Contains(x, "|") {
					break
				}
				corpo = append(corpo, strings.TrimSpace(x)) // continuação preguiçosa do parágrafo
				continue
			}
			tira := conteudo
			if r := recuo(x); r < tira {
				tira = r
			}
			corpo = append(corpo, x[min(tira, len(x)):])
		}
		caixa := ""
		if strings.HasPrefix(corpo[0], "[ ] ") {
			caixa, corpo[0] = `<input type="checkbox" disabled> `, corpo[0][4:]
		} else if strings.HasPrefix(corpo[0], "[x] ") || strings.HasPrefix(corpo[0], "[X] ") {
			caixa, corpo[0] = `<input type="checkbox" disabled checked> `, corpo[0][4:]
		}
		var dentro strings.Builder
		c.blocos(&dentro, corpo, prof+1)
		h := strings.TrimSpace(dentro.String())
		// item de um parágrafo só não leva <p>
		if strings.HasPrefix(h, "<p>") && strings.Count(h, "<p>") == 1 && strings.HasSuffix(h, "</p>") {
			h = h[3 : len(h)-4]
		} else if strings.HasPrefix(h, "<p>") {
			if k := strings.Index(h, "</p>"); k > 0 {
				h = h[3:k] + h[k+4:]
			}
		}
		out.WriteString("<li>" + caixa + h + "</li>\n")
	}
	out.WriteString("</" + marca + ">\n")
	return i
}
