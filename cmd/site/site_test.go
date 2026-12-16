package main

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func converter(md string) string { return (&conversor{}).html(md) }

func TestMarkdown(t *testing.T) {
	casos := []struct{ nome, md, quer string }{
		{"título com âncora do GitHub", "## Início rápido: 5 minutos", `<h2 id="início-rápido-5-minutos">Início rápido: 5 minutos</h2>`},
		{"parágrafo com negrito, itálico e código", "um **forte** e *leve* com `a < b`", "<p>um <strong>forte</strong> e <em>leve</em> com <code>a &lt; b</code></p>"},
		{"asterisco dentro de código fica como está", "rode `ls *.zip` e **pronto**", "<code>ls *.zip</code> e <strong>pronto</strong>"},
		{"marca desconhecida é texto", "use <pasta> aqui", "use &lt;pasta&gt; aqui"},
		{"marca permitida passa", "linha<br>outra <b>x</b>", "linha<br>outra <b>x</b>"},
		{"script nunca passa", "<script>alert(1)</script>", "&lt;script&gt;alert(1)&lt;/script&gt;"},
		{"link com javascript perde o destino", "[clique](javascript:alert(1))", "<p>clique"},
		{"imagem de fora é descartada", "![selo](https://img.shields.io/x.svg) texto", "<p> texto</p>"},
		{"selo com parênteses no endereço e link em volta", "![a](https://x/y-(z)-ok) [![CI](https://x/b.svg)](https://x/ci) fim", "<p>  fim</p>"},
		{"img em HTML", `<img src="docs/img/a.png" alt="Tela" width="820">`, `<img src="docs/img/a.png" alt="Tela" loading="lazy">`},
		{"link em HTML", `veja o <a href="docs/MANUAL.md">manual</a>.`, `veja o <a href="docs/MANUAL.md">manual</a>.`},
		{"alerta do GitHub", "> [!IMPORTANT]\n> Ferramenta defensiva", "<strong>Importante.</strong>"},
		{"link com número no texto", "[2](00) e [3](b)", `<a href="00">2</a> e <a href="b">3</a>`},
		{"lista com caixa", "- [x] feito\n- [ ] por fazer", `<li><input type="checkbox" disabled checked> feito</li>`},
		{"lista aninhada", "- a\n  - b\n- c", "<li>a\n<ul>\n<li>b</li>\n</ul></li>\n<li>c</li>"},
		{"lista numerada com bloco de código", "1. passo\n\n   ```sh\n   ls\n   ```\n2. outro", "<pre class=\"l-sh\"><code>ls</code></pre>"},
		{"tabela com barra em código", "| a | b |\n|---|---|\n| `x|y` | z |", "<td><code>x|y</code></td><td>z</td>"},
		{"bloco de código não é interpretado", "```\n# não é título\n**nem negrito**\n```", "<pre><code># não é título\n**nem negrito**</code></pre>"},
		{"citação", "> **Atenção:** cuidado", "<blockquote>\n<p><strong>Atenção:</strong> cuidado</p>\n</blockquote>"},
		{"régua", "a\n\n---\n\nb", "<hr>"},
	}
	for _, c := range casos {
		if g := converter(c.md); !strings.Contains(g, c.quer) {
			t.Errorf("%s:\n%s\n-- não contém --\n%s", c.nome, g, c.quer)
		}
	}
	c := &conversor{}
	c.html("## Igual\n\n## Igual\n")
	if len(c.titulos) != 2 || c.titulos[0].ID != "igual" || c.titulos[1].ID != "igual-1" {
		t.Errorf("títulos repetidos: %+v", c.titulos)
	}
}

// Todo documento de docs/ está no menu ou na lista dos que ficam de fora.
func TestTodosOsDocumentos(t *testing.T) {
	no := map[string]bool{}
	for _, p := range paginas {
		if no[p.Saida] {
			t.Errorf("duas páginas com a saída %s", p.Saida)
		}
		no[p.Saida] = true
		no[p.Fonte] = true
	}
	arqs, err := filepath.Glob(filepath.Join("..", "..", "docs", "*.md"))
	if err != nil || len(arqs) == 0 {
		t.Fatal("docs/ não encontrado")
	}
	for _, a := range arqs {
		f := "docs/" + filepath.Base(a)
		if !no[f] && !foraDoSite[f] {
			t.Errorf("%s não está em paginas nem em foraDoSite (cmd/site/main.go)", f)
		}
	}
}

var (
	reHref = regexp.MustCompile(`(?:href|src)="([^"]*)"`)
	reID   = regexp.MustCompile(` id="([^"]*)"`)
)

// O site gerado do repositório não tem link interno quebrado, âncora que não
// existe nem nada carregado de fora.
func TestSiteDoRepositorio(t *testing.T) {
	saida := t.TempDir()
	if _, err := gerar(filepath.Join("..", ".."), saida, "v9.9.9"); err != nil {
		t.Fatal(err)
	}
	ids := map[string]map[string]bool{}
	corpo := map[string]string{}
	for _, p := range paginas {
		b, err := os.ReadFile(filepath.Join(saida, filepath.FromSlash(p.Saida)))
		if err != nil {
			t.Fatal(err)
		}
		corpo[p.Saida] = string(b)
		ids[p.Saida] = map[string]bool{}
		for _, m := range reID.FindAllStringSubmatch(string(b), -1) {
			ids[p.Saida][m[1]] = true
		}
	}
	for _, p := range paginas {
		h := corpo[p.Saida]
		for _, ruim := range []string{"<script", "<link rel=\"stylesheet\"", "@import", "url(http"} {
			if strings.Contains(h, ruim) {
				t.Errorf("%s: contém %q", p.Saida, ruim)
			}
		}
		for _, m := range regexp.MustCompile(`<img[^>]* src="([^"]*)"`).FindAllStringSubmatch(h, -1) {
			if strings.Contains(m[1], "://") {
				t.Errorf("%s: imagem de fora: %s", p.Saida, m[1])
			}
		}
		for _, m := range reHref.FindAllStringSubmatch(h, -1) {
			d := strings.ReplaceAll(m[1], "&amp;", "&")
			if strings.Contains(d, "://") || strings.HasPrefix(d, "data:") || strings.HasPrefix(d, "mailto:") {
				continue
			}
			alvo, ancora, _ := strings.Cut(d, "#")
			pag := p.Saida
			if alvo != "" {
				pag = path.Clean(path.Join(path.Dir(p.Saida), alvo))
				if _, err := os.Stat(filepath.Join(saida, filepath.FromSlash(pag))); err != nil {
					t.Errorf("%s: link para arquivo que não existe: %s", p.Saida, d)
					continue
				}
			}
			if ancora != "" && ids[pag] != nil && !ids[pag][ancora] {
				t.Errorf("%s (%s): âncora que não existe: %s", p.Saida, p.Fonte, d)
			}
		}
	}
	// reproduzível
	outra := t.TempDir()
	if _, err := gerar(filepath.Join("..", ".."), outra, "v9.9.9"); err != nil {
		t.Fatal(err)
	}
	for _, p := range paginas {
		b, _ := os.ReadFile(filepath.Join(outra, filepath.FromSlash(p.Saida)))
		if string(b) != corpo[p.Saida] {
			t.Errorf("%s difere entre duas gerações", p.Saida)
		}
	}
}

func FuzzMarkdown(f *testing.F) {
	for _, s := range []string{"# t\n\n- a\n  - b\n\n| a |\n|---|\n| b |\n", "> > > x", "```\nabc", "[a](b) ![c](d) **e** *f* `g`", "1. a\n   1. b\n      1. c", "<div align=\"center\">\n\nx\n</div>", "- [x] \x00a\n\t- b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, md string) {
		h := converter(md)
		if strings.Contains(strings.ToLower(h), "<script") || strings.ContainsAny(h, "\x00\x01") {
			t.Errorf("saída perigosa para %q: %q", md, h)
		}
	})
}
