package pdf

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestDocumento(t *testing.T) {
	d := Novo()
	d.Titulo, d.Autor, d.Cabecalho, d.Rodape = "Relatório (teste) — ação", "Ana", "cabeçalho", "rodapé"
	d.Criado = time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	d.Capa("Título com acentuação", "subtítulo")
	d.Secao("1. Seção")
	d.Paragrafo(strings.Repeat("Parágrafo com (parênteses), barra \\ e símbolos → “aspas” 漢字. ", 40))
	d.Campo("Rótulo", "")
	d.Item("item")
	d.Codigo(strings.Repeat("a1b2c3d4", 40))
	var linhas [][]string
	for i := 0; i < 200; i++ {
		linhas = append(linhas, []string{"arquivo/com/caminho/" + strings.Repeat("x", i%50), "123", strings.Repeat("ab", 32)})
	}
	d.Tabela([]Coluna{{Titulo: "Arquivo", Fracao: 30}, {Titulo: "Bytes", Fracao: 9, Direita: true}, {Titulo: "SHA-256", Fracao: 61, Mono: true}}, linhas)
	d.Assinatura("Ana", "Responsável")
	var a, b bytes.Buffer
	if err := d.Gravar(&a); err != nil {
		t.Fatal(err)
	}
	out := a.String()
	if !strings.HasPrefix(out, "%PDF-1.4\n") || !strings.HasSuffix(out, "%%EOF\n") || d.Paginas() < 4 {
		t.Fatalf("PDF malformado ou curto: %d páginas", d.Paginas())
	}
	if n := strings.Count(out, "/Type /Page "); n != d.Paginas() {
		t.Errorf("%d objetos de página para %d páginas", n, d.Paginas())
	}
	// a tabela de referências aponta para o início de cada objeto
	i := strings.LastIndex(out, "startxref\n")
	var pos int
	for _, c := range out[i+10:] {
		if c < '0' || c > '9' {
			break
		}
		pos = pos*10 + int(c-'0')
	}
	if !strings.HasPrefix(out[pos:], "xref\n") {
		t.Fatal("startxref não aponta para a tabela")
	}
	entradas := strings.Split(out[pos:i], "\n")[3:]
	for n, e := range entradas {
		if len(e) < 10 || !strings.HasSuffix(strings.TrimSpace(e), "n") {
			continue
		}
		var off int
		for _, c := range e[:10] {
			off = off*10 + int(c-'0')
		}
		quer := itoa(n+1) + " 0 obj\n"
		if !strings.HasPrefix(out[off:], quer) {
			t.Fatalf("objeto %d não está na posição %d", n+1, off)
		}
	}
	_ = b
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}

func TestQuebraEMedida(t *testing.T) {
	for _, l := range quebrar(winAnsi(strings.Repeat("palavra ", 60)+strings.Repeat("x", 500)), Normal, 10, 200) {
		if larguraTexto(l, Normal, 10) > 200.01 {
			t.Fatalf("linha passou da largura: %q", l)
		}
	}
	if larguraTexto(winAnsi("ação"), Normal, 10) != larguraTexto("acao", Normal, 10) || larguraTexto("ab", Mono, 10) != 12 {
		t.Error("medida de texto")
	}
	if winAnsi("ç–漢\t") != "\xE7\x96?    " {
		t.Errorf("winAnsi: %q", winAnsi("ç–漢\t"))
	}
}
