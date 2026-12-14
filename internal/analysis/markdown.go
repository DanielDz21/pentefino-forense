package analysis

import (
	"html"
	"io"
	"regexp"
	"strings"
)

var (
	reNegrito = regexp.MustCompile(`\*\*(.+?)\*\*`)
	reCodigo  = regexp.MustCompile("`([^`]+)`")
)

func mdInline(s string) string {
	s = html.EscapeString(s)
	s = reNegrito.ReplaceAllString(s, "<b>$1</b>")
	return reCodigo.ReplaceAllString(s, "<code>$1</code>")
}

// mdParaHTML converte o subconjunto de Markdown usado nos rascunhos gerados
// (títulos, parágrafos, listas, caixas de seleção, tabelas e citações).
func mdParaHTML(w io.Writer, titulo, md string) error {
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><title>` + html.EscapeString(titulo) + `</title>` + iconeHTML + `<style>` + cssIdentidade + `
body{background:var(--folha)}
.doc{max-width:860px;margin:0 auto;padding:8px 24px 30px}
.doc h1{font-size:28px;margin:22px 0 10px}.doc h2{margin-top:28px;border-top:2px solid var(--tinta);padding-top:10px}
td,th{border:1px solid var(--regua)}
blockquote{border-left:4px solid var(--media);margin:12px 0;padding:6px 14px;background:var(--papel)}b{font-weight:600}
li.chk{list-style:none;margin-left:-20px}
.selo{max-width:860px;margin:0 auto;padding:16px 24px 12px;color:var(--marca)}
@media print{.escala{display:none}}
</style></head><body><div class="selo marca">` + marcaSVG + `pentefino-forense</div><div class="escala"></div><div class="doc">`)
	linhas := strings.Split(md, "\n")
	emLista, emTabela := false, false
	fecha := func() {
		if emLista {
			b.WriteString("</ul>")
			emLista = false
		}
		if emTabela {
			b.WriteString("</table>")
			emTabela = false
		}
	}
	for _, l := range linhas {
		t := strings.TrimSpace(l)
		switch {
		case t == "":
			fecha()
		case strings.HasPrefix(t, "# "):
			fecha()
			b.WriteString("<h1>" + mdInline(t[2:]) + "</h1>")
		case strings.HasPrefix(t, "## "):
			fecha()
			b.WriteString("<h2>" + mdInline(t[3:]) + "</h2>")
		case strings.HasPrefix(t, "> "):
			fecha()
			b.WriteString("<blockquote>" + mdInline(t[2:]) + "</blockquote>")
		case t == "---":
			fecha()
			b.WriteString("<hr>")
		case strings.HasPrefix(t, "|"):
			if strings.Trim(t, "|-: ") == "" {
				continue
			}
			cel := strings.Split(strings.Trim(t, "|"), "|")
			tag := "td"
			if !emTabela {
				fecha()
				b.WriteString("<table>")
				emTabela, tag = true, "th"
			}
			b.WriteString("<tr>")
			for _, c := range cel {
				b.WriteString("<" + tag + ">" + mdInline(strings.TrimSpace(c)) + "</" + tag + ">")
			}
			b.WriteString("</tr>")
		case strings.HasPrefix(t, "- "):
			if !emLista {
				fecha()
				b.WriteString("<ul>")
				emLista = true
			}
			item := t[2:]
			if strings.HasPrefix(item, "[x] ") || strings.HasPrefix(item, "[ ] ") {
				marc := ""
				if item[1] == 'x' {
					marc = " checked"
				}
				b.WriteString(`<li class="chk"><input type="checkbox"` + marc + `> ` + mdInline(item[4:]) + "</li>")
			} else {
				b.WriteString("<li>" + mdInline(item) + "</li>")
			}
		default:
			fecha()
			b.WriteString("<p>" + mdInline(t) + "</p>")
		}
	}
	fecha()
	b.WriteString("</div></body></html>")
	_, err := io.WriteString(w, b.String())
	return err
}
