// Package pdf escreve documentos PDF de texto: títulos, parágrafos com quebra
// de linha, listas, pares rótulo/valor e tabelas, com cabeçalho, rodapé e
// numeração de páginas. Usa só as fontes padrão do PDF (Helvetica e Courier),
// que todo leitor tem, e por isso não embute fonte nem depende de biblioteca.
package pdf

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"strings"
	"time"
)

// Página A4 em pontos.
const (
	largura   = 595.28
	altura    = 841.89
	margemEsq = 56.0
	margemDir = 56.0
	margemSup = 64.0
	margemInf = 60.0
	util      = largura - margemEsq - margemDir
)

// Fonte é uma das fontes padrão.
type Fonte int

const (
	Normal Fonte = iota
	Negrito
	Mono
	Italico
)

var nomesFonte = [...]string{"Helvetica", "Helvetica-Bold", "Courier", "Helvetica-Oblique"}

// larguraHelvetica traz a largura (em milésimos do corpo) dos caracteres 32 a 126.
var larguraHelvetica = [...]int{278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
	1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
	667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
	333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
	556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584}

// semAcento devolve a letra base de um caractere acentuado do Latin-1, para medir.
func semAcento(b byte) byte {
	const de = "\xC0\xC1\xC2\xC3\xC4\xC5\xC7\xC8\xC9\xCA\xCB\xCC\xCD\xCE\xCF\xD1\xD2\xD3\xD4\xD5\xD6\xD9\xDA\xDB\xDC\xE0\xE1\xE2\xE3\xE4\xE5\xE7\xE8\xE9\xEA\xEB\xEC\xED\xEE\xEF\xF1\xF2\xF3\xF4\xF5\xF6\xF9\xFA\xFB\xFC"
	const para = "AAAAAACEEEEIIIINOOOOOUUUUaaaaaaceeeeiiiinooooouuuu"
	if i := strings.IndexByte(de, b); i >= 0 {
		return para[i]
	}
	return 'n'
}

// larguraTexto mede o texto (já em WinAnsi) em pontos.
func larguraTexto(s string, f Fonte, corpo float64) float64 {
	if f == Mono {
		return float64(len(s)) * 0.6 * corpo
	}
	t := 0
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= 0x80 {
			b = semAcento(b)
		}
		if b >= 32 && b <= 126 {
			t += larguraHelvetica[b-32]
		} else {
			t += 556
		}
	}
	l := float64(t) / 1000 * corpo
	if f == Negrito {
		l *= 1.07 // a Helvetica-Bold é um pouco mais larga
	}
	return l
}

// winAnsi converte UTF-8 para a codificação WinAnsi (Windows-1252) do PDF.
func winAnsi(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteString("    ")
		case r < 32:
			b.WriteByte(' ')
		case r < 127, r >= 0xA0 && r <= 0xFF:
			b.WriteByte(byte(r))
		default:
			if c, ok := extras[r]; ok {
				b.WriteString(c)
			} else {
				b.WriteByte('?')
			}
		}
	}
	return b.String()
}

var extras = map[rune]string{'–': "\x96", '—': "\x97", '‘': "\x91", '’': "\x92", '“': "\x93", '”': "\x94", '•': "\x95", '…': "\x85", '€': "\x80",
	'→': "->", '←': "<-", '≥': ">=", '≤': "<=", '×': "\xD7", '✓': "ok", ' ': " "}

func escapar(s string) string {
	return strings.NewReplacer(`\`, `\\`, "(", `\(`, ")", `\)`).Replace(s)
}

// Documento acumula as páginas.
type Documento struct {
	Titulo, Autor, Assunto string
	Cabecalho              string // texto no alto de cada página, a partir da segunda
	Rodape                 string // texto à esquerda do rodapé; a numeração fica à direita
	Criado                 time.Time

	paginas []*bytes.Buffer
	y       float64
}

// Novo cria um documento vazio.
func Novo() *Documento { return &Documento{} }

func (d *Documento) pagina() *bytes.Buffer {
	if len(d.paginas) == 0 {
		d.NovaPagina()
	}
	return d.paginas[len(d.paginas)-1]
}

// NovaPagina começa uma página.
func (d *Documento) NovaPagina() {
	d.paginas = append(d.paginas, &bytes.Buffer{})
	d.y = altura - margemSup
}

// espaco garante h pontos livres na página, abrindo outra se preciso.
func (d *Documento) espaco(h float64) {
	if len(d.paginas) == 0 || d.y-h < margemInf {
		d.NovaPagina()
	}
}

// Pular desce v pontos.
func (d *Documento) Pular(v float64) {
	if len(d.paginas) > 0 {
		d.y -= v
	}
}

func (d *Documento) texto(x, y float64, f Fonte, corpo float64, cinza float64, s string) {
	fmt.Fprintf(d.pagina(), "BT /F%d %.1f Tf %.2f g %.2f %.2f Td (%s) Tj ET\n", int(f)+1, corpo, cinza, x, y, escapar(s))
}

func (d *Documento) linha(x1, y1, x2, y2, espessura, cinza float64) {
	fmt.Fprintf(d.pagina(), "%.2f w %.2f G %.2f %.2f m %.2f %.2f l S\n", espessura, cinza, x1, y1, x2, y2)
}

func (d *Documento) fundo(x, y, w, h, cinza float64) {
	fmt.Fprintf(d.pagina(), "%.2f g %.2f %.2f %.2f %.2f re f\n", cinza, x, y, w, h)
}

// quebrar divide o texto (WinAnsi) em linhas que cabem em w. Palavra maior
// que a linha (hash, caminho) é cortada.
func quebrar(s string, f Fonte, corpo, w float64) []string {
	var out []string
	for _, par := range strings.Split(s, "\n") {
		atual := ""
		for _, p := range strings.Fields(par) {
			for larguraTexto(p, f, corpo) > w {
				n := len(p)
				for n > 1 && larguraTexto(p[:n], f, corpo) > w-larguraTexto(atual+" ", f, corpo) {
					n--
				}
				if atual != "" && n <= 1 {
					out, atual = append(out, atual), ""
					continue
				}
				if atual != "" {
					atual += " "
				}
				out, atual, p = append(out, atual+p[:n]), "", p[n:]
			}
			switch {
			case atual == "":
				atual = p
			case larguraTexto(atual+" "+p, f, corpo) <= w:
				atual += " " + p
			default:
				out, atual = append(out, atual), p
			}
		}
		out = append(out, atual)
	}
	return out
}

// bloco escreve texto com quebra, a partir de x, em largura w.
func (d *Documento) bloco(x, w float64, f Fonte, corpo, cinza float64, s string) {
	entrelinha := corpo * 1.38
	for _, l := range quebrar(winAnsi(s), f, corpo, w) {
		d.espaco(entrelinha)
		d.y -= entrelinha
		if l != "" {
			d.texto(x, d.y+corpo*0.28, f, corpo, cinza, l)
		}
	}
}

// Capa escreve o título do documento.
func (d *Documento) Capa(titulo, subtitulo string) {
	d.espaco(120)
	d.bloco(margemEsq, util, Negrito, 20, 0.1, titulo)
	d.Pular(4)
	d.bloco(margemEsq, util, Normal, 11, 0.35, subtitulo)
	d.Pular(10)
	d.linha(margemEsq, d.y, largura-margemDir, d.y, 1.2, 0.1)
	d.Pular(12)
}

// Secao escreve um título de seção, sem deixá-lo sozinho no pé da página.
func (d *Documento) Secao(titulo string) {
	d.espaco(70)
	d.Pular(12)
	d.bloco(margemEsq, util, Negrito, 13.5, 0.1, titulo)
	d.Pular(2)
	d.linha(margemEsq, d.y, largura-margemDir, d.y, 0.6, 0.55)
	d.Pular(6)
}

// Subsecao escreve um título menor.
func (d *Documento) Subsecao(titulo string) {
	d.espaco(46)
	d.Pular(7)
	d.bloco(margemEsq, util, Negrito, 10.5, 0.15, titulo)
	d.Pular(2)
}

// Paragrafo escreve um parágrafo.
func (d *Documento) Paragrafo(s string) {
	d.bloco(margemEsq, util, Normal, 10, 0.1, s)
	d.Pular(5)
}

// Nota escreve um parágrafo menor, em itálico (ressalvas, legendas).
func (d *Documento) Nota(s string) {
	d.bloco(margemEsq, util, Italico, 8.8, 0.35, s)
	d.Pular(4)
}

// Item escreve um item de lista.
func (d *Documento) Item(s string) {
	d.espaco(14)
	d.texto(margemEsq+4, d.y-10*1.38+2.8, Normal, 10, 0.1, "\x95")
	d.bloco(margemEsq+16, util-16, Normal, 10, 0.1, s)
	d.Pular(1.5)
}

// Campo escreve um par rótulo/valor.
func (d *Documento) Campo(rotulo, valor string) {
	const col = 150.0
	if strings.TrimSpace(valor) == "" {
		valor = "não registrado"
	}
	// um valor de uma palavra só (hash, impressão digital) encolhe até caber na linha
	corpo := 10.0
	if v := winAnsi(valor); !strings.ContainsAny(v, " \n") {
		for corpo > 8 && larguraTexto(v, Normal, corpo) > util-col {
			corpo -= 0.5
		}
	}
	linhas := quebrar(winAnsi(valor), Normal, corpo, util-col)
	d.espaco(float64(len(linhas)) * 13.8)
	d.texto(margemEsq, d.y-13.8+2.8, Negrito, 9.5, 0.25, winAnsi(rotulo))
	for _, l := range linhas {
		d.y -= 13.8
		d.texto(margemEsq+col, d.y+2.8, Normal, corpo, 0.1, l)
	}
	d.Pular(1)
}

// Codigo escreve texto em fonte de largura fixa (hashes, trechos de evidência).
func (d *Documento) Codigo(s string) {
	d.bloco(margemEsq+8, util-8, Mono, 8, 0.2, s)
	d.Pular(3)
}

// Coluna descreve uma coluna de tabela: título, fração da largura e se usa
// fonte de largura fixa.
type Coluna struct {
	Titulo  string
	Fracao  float64
	Mono    bool
	Direita bool
}

// Tabela escreve uma tabela; o cabeçalho se repete a cada página.
func (d *Documento) Tabela(cols []Coluna, linhas [][]string) {
	const corpo, pad = 8.2, 4.0
	entre := corpo * 1.32
	soma := 0.0
	for _, c := range cols {
		soma += c.Fracao
	}
	x := make([]float64, len(cols)+1)
	x[0] = margemEsq
	for i, c := range cols {
		x[i+1] = x[i] + util*c.Fracao/soma
	}
	// a fonte de largura fixa é mais larga: um pouco menor, um SHA-256 cabe numa linha
	tamanho := func(f Fonte) float64 {
		if f == Mono {
			return corpo * 0.9
		}
		return corpo
	}
	cabecalho := func() {
		d.espaco(entre*3 + 8)
		d.fundo(margemEsq, d.y-entre-4, util, entre+4, 0.9)
		for i, c := range cols {
			d.texto(x[i]+pad, d.y-entre+0.5, Negrito, corpo, 0.1, winAnsi(c.Titulo))
		}
		d.y -= entre + 4
	}
	cabecalho()
	for _, l := range linhas {
		celulas := make([][]string, len(cols))
		maior := 1
		for i := range cols {
			f := Normal
			if cols[i].Mono {
				f = Mono
			}
			v := ""
			if i < len(l) {
				v = l[i]
			}
			celulas[i] = quebrar(winAnsi(v), f, tamanho(f), x[i+1]-x[i]-2*pad)
			if len(celulas[i]) > maior {
				maior = len(celulas[i])
			}
		}
		h := float64(maior)*entre + 4
		if d.y-h < margemInf {
			d.NovaPagina()
			cabecalho()
		}
		for i, cel := range celulas {
			f := Normal
			if cols[i].Mono {
				f = Mono
			}
			for j, t := range cel {
				px := x[i] + pad
				if cols[i].Direita {
					px = x[i+1] - pad - larguraTexto(t, f, tamanho(f))
				}
				d.texto(px, d.y-float64(j+1)*entre+0.5, f, tamanho(f), 0.1, t)
			}
		}
		d.y -= h
		d.linha(margemEsq, d.y, largura-margemDir, d.y, 0.3, 0.8)
	}
	d.Pular(8)
}

// Assinatura deixa o espaço e a linha para assinar.
func (d *Documento) Assinatura(nome, papel string) {
	d.espaco(90)
	d.Pular(46)
	d.linha(margemEsq, d.y, margemEsq+260, d.y, 0.6, 0.2)
	d.bloco(margemEsq, 260, Normal, 10, 0.1, nome)
	d.bloco(margemEsq, 260, Normal, 9, 0.35, papel)
}

// Paginas diz quantas páginas o documento tem até aqui.
func (d *Documento) Paginas() int { return len(d.paginas) }

func dataPDF(t time.Time) string { return t.UTC().Format("D:20060102150405Z") }

// textoInfo codifica um texto dos metadados em UTF-16BE, que aceita qualquer caractere.
func textoInfo(s string) string {
	var b strings.Builder
	b.WriteString("<FEFF")
	for _, r := range s {
		if r > 0xFFFF {
			r = '?'
		}
		fmt.Fprintf(&b, "%04X", r)
	}
	b.WriteString(">")
	return b.String()
}

// Gravar escreve o PDF. A saída é a mesma para o mesmo conteúdo e a mesma
// data de criação.
func (d *Documento) Gravar(w io.Writer) error {
	if len(d.paginas) == 0 {
		d.NovaPagina()
	}
	total := len(d.paginas)
	for i, p := range d.paginas {
		// cabeçalho e rodapé entram depois, quando o total de páginas é conhecido
		var b bytes.Buffer
		if i > 0 && d.Cabecalho != "" {
			fmt.Fprintf(&b, "BT /F1 8 Tf 0.45 g %.2f %.2f Td (%s) Tj ET\n", margemEsq, altura-40, escapar(winAnsi(d.Cabecalho)))
			fmt.Fprintf(&b, "0.4 w 0.75 G %.2f %.2f m %.2f %.2f l S\n", margemEsq, altura-46, largura-margemDir, altura-46)
		}
		num := winAnsi(fmt.Sprintf("Página %d de %d", i+1, total))
		fmt.Fprintf(&b, "0.4 w 0.75 G %.2f %.2f m %.2f %.2f l S\n", margemEsq, 44.0, largura-margemDir, 44.0)
		fmt.Fprintf(&b, "BT /F1 8 Tf 0.45 g %.2f 32 Td (%s) Tj ET\n", margemEsq, escapar(winAnsi(d.Rodape)))
		fmt.Fprintf(&b, "BT /F1 8 Tf 0.45 g %.2f 32 Td (%s) Tj ET\n", largura-margemDir-larguraTexto(num, Normal, 8), escapar(num))
		p.Write(b.Bytes())
	}

	var out bytes.Buffer
	var offsets []int
	obj := func(corpo string) int {
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", len(offsets), corpo)
		return len(offsets)
	}
	out.WriteString("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
	// 1 catálogo, 2 árvore de páginas, 3 a 6 fontes, 7 informações; depois, 2 objetos por página
	const primeiros = 7
	var filhos []string
	for i := range d.paginas {
		filhos = append(filhos, fmt.Sprintf("%d 0 R", primeiros+1+2*i))
	}
	obj("<< /Type /Catalog /Pages 2 0 R /Lang (pt-BR) >>")
	obj(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(filhos, " "), total))
	for _, n := range nomesFonte {
		obj(fmt.Sprintf("<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>", n))
	}
	criado := d.Criado
	if criado.IsZero() {
		criado = time.Now()
	}
	obj(fmt.Sprintf("<< /Title %s /Author %s /Subject %s /Creator %s /Producer %s /CreationDate (%s) >>",
		textoInfo(d.Titulo), textoInfo(d.Autor), textoInfo(d.Assunto), textoInfo("pentefino-forense"), textoInfo("pentefino-forense"), dataPDF(criado)))
	for _, p := range d.paginas {
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		zw.Write(p.Bytes())
		zw.Close()
		n := len(offsets) + 1
		obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Contents %d 0 R /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >> >> >>",
			largura, altura, n+1))
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n", len(offsets), z.Len())
		out.Write(z.Bytes())
		out.WriteString("\nendstream\nendobj\n")
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info 7 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	_, err := w.Write(out.Bytes())
	return err
}
