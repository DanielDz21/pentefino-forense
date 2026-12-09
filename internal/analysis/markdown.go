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
	b.WriteString(`<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><title>` + html.EscapeString(titulo) + `</title><style>
body{font:15px/1.6 system-ui,"Segoe UI",Roboto,sans-serif;max-width:900px;margin:30px auto;padding:0 20px;color:#1d2330}
h1{font-size:24px}h2{font-size:18px;margin-top:28px;border-bottom:1px solid #e2e5ea;padding-bottom:4px}
table{border-collapse:collapse;width:100%;margin:8px 0}td,th{border:1px solid #d5d9e0;padding:6px 10px;text-align:left;vertical-align:top}th{background:#f2f4f7}
blockquote{border-left:5px solid #c99a06;background:#fff8e1;margin:12px 0;padding:8px 14px}b{font-weight:600}
code{background:#f2f4f7;padding:1px 4px;border-radius:4px}ul{padding-left:22px}li.chk{list-style:none;margin-left:-20px}
@media print{body{margin:0}}</style></head><body>`)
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
	b.WriteString("</body></html>")
	_, err := io.WriteString(w, b.String())
	return err
}
