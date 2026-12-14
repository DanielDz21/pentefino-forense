package assinatura

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DanielDz21/pentefino-forense/internal/pdf"
)

func pdfDeTeste(t testing.TB) []byte {
	d := pdf.Novo()
	d.Titulo, d.Autor = "Relatório técnico de teste", "Fulano"
	d.Criado = time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	d.Capa("Relatório técnico", "documento de teste")
	d.Secao("1. Identificação")
	d.Paragrafo(strings.Repeat("Texto do relatório, com acentuação. ", 200))
	d.NovaPagina()
	d.Paragrafo("Segunda página.")
	var b bytes.Buffer
	if err := d.Gravar(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestAssinarEVerificarPDF(t *testing.T) {
	c := novaCadeia(t, false)
	original := pdfDeTeste(t)
	if _, _, err := VerificarPDF(original, c.pool); !errors.Is(err, ErrSemAssinatura) {
		t.Errorf("PDF sem assinatura: %v", err)
	}
	assinado, err := AssinarPDF(original, c.titular, "Responsável pelo relatório", OpcoesICP{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(assinado, original) {
		t.Error("a assinatura tem de ser um acréscimo: o PDF original fica intacto no começo")
	}
	r, tudo, err := VerificarPDF(assinado, c.pool)
	if err != nil || !r.Valida() || !tudo || r.Titular != "FULANO DE TESTE:00000000191" || r.Politica != "2.16.76.1.7.1.11.1.1" {
		t.Fatalf("PDF assinado: %+v tudo=%v %v", r, tudo, err)
	}
	// um byte do texto trocado
	ruim := append([]byte{}, assinado...)
	ruim[len(original)/2] ^= 1
	if r, _, err := VerificarPDF(ruim, c.pool); err != nil || r.ResumoOK || r.Valida() {
		t.Errorf("PDF alterado foi aceito: %+v %v", r, err)
	}
	// conteúdo acrescentado depois da assinatura
	if r, tudo, err := VerificarPDF(append(append([]byte{}, assinado...), "\n% acrescentado\n"...), c.pool); err != nil || tudo || !r.ResumoOK {
		t.Errorf("acréscimo depois da assinatura devia ser apontado: %+v tudo=%v %v", r, tudo, err)
	}
	if _, err := AssinarPDF(assinado, c.titular, "", OpcoesICP{}); err == nil {
		t.Error("assinar duas vezes devia ser recusado")
	}
	if _, err := AssinarPDF([]byte("não é PDF"), c.titular, "", OpcoesICP{}); err == nil {
		t.Error("arquivo que não é PDF devia ser recusado")
	}
	if dir := os.Getenv("PENTEFINO_GUARDAR_RELATORIO"); dir != "" {
		os.WriteFile(filepath.Join(dir, "assinado.pdf"), assinado, 0o644)
	}

	// Referências: o pdfsig (poppler) confere a assinatura e o qpdf, a estrutura.
	arq := filepath.Join(t.TempDir(), "assinado.pdf")
	os.WriteFile(arq, assinado, 0o644)
	if _, err := exec.LookPath("pdfsig"); err == nil {
		out, _ := exec.Command("pdfsig", "-nocert", arq).CombinedOutput()
		s := string(out)
		if !strings.Contains(s, "Signature is Valid") || !strings.Contains(s, "Total document signed") || !strings.Contains(s, "ETSI.CAdES.detached") {
			t.Errorf("o pdfsig não validou a assinatura:\n%s", s)
		}
		t.Logf("pdfsig:\n%s", s)
	} else {
		t.Log("pdfsig não instalado: conferência com o poppler pulada")
	}
	if _, err := exec.LookPath("qpdf"); err == nil {
		if out, err := exec.Command("qpdf", "--check", arq).CombinedOutput(); err != nil {
			t.Errorf("o qpdf apontou problema na estrutura: %v\n%s", err, out)
		}
	}
}

func FuzzLerAssinaturaPDF(f *testing.F) {
	c := novaCadeia(f, false)
	assinado, _ := AssinarPDF(pdfDeTeste(f), c.titular, "", OpcoesICP{})
	f.Add(assinado[len(assinado)-30000:])
	f.Add([]byte("%PDF-1.4 /ByteRange [0 5 9 1] <00>"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, _ = VerificarPDF(b, c.pool)
		_, _ = pdf.Assinar(b, pdf.OpcoesAssinatura{}, func([]byte) ([]byte, error) { return []byte{0x30, 0x00}, nil })
	})
}
