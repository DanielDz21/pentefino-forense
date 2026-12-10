package analysis

import (
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func evtxAmostra(t *testing.T, nome string) string {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "artefatos", "evtx", "testdata", nome+".evtx.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSigmaSobreEVTX(t *testing.T) {
	col := coletaFalsaSO(t, "windows", "win", map[string]string{
		"logs/evtx/Security.evtx": evtxAmostra(t, "new-user-security"),
	})
	regras := t.TempDir()
	os.WriteFile(filepath.Join(regras, "conta.yml"), []byte(`
title: Conta local criada (teste)
id: 00000000-0000-0000-0000-000000000001
status: test
author: equipe de teste
level: high
tags: [attack.persistence, attack.t1136.001]
logsource: {product: windows, service: security}
detection:
  selection: {EventID: 4720}
  condition: selection
`), 0o644)
	os.WriteFile(filepath.Join(regras, "quebrada.yml"), []byte("title: x\nlogsource: {product: windows}\ndetection: {s: {a|naoexiste: 1}, condition: s}\n"), 0o644)

	r, err := Analisar(col, Opcoes{Sigma: regras}, "teste")
	if err != nil {
		t.Fatal(err)
	}
	if r.Sigma == nil || r.Sigma.Eventos != 4 || len(r.Sigma.Arquivos) != 1 || r.Sigma.Regras < 1500 {
		t.Fatalf("resumo Sigma inesperado: %+v", r.Sigma)
	}
	var achado *Achado
	for i := range r.Achados {
		if r.Achados[i].Regra == "sigma.00000000-0000-0000-0000-000000000001" {
			achado = &r.Achados[i]
		}
	}
	if achado == nil {
		t.Fatalf("regra personalizada não disparou: %+v", r.Achados)
	}
	if achado.Severidade != Alta || achado.Tecnica != "T1136.001" || achado.Categoria != "persistencia" ||
		achado.Sigma.Autor != "equipe de teste" || len(achado.Evidencias) != 1 || achado.Horario == nil {
		t.Errorf("achado incompleto: %+v %+v", achado, achado.Sigma)
	}
	if !strings.Contains(achado.Evidencias[0].Trecho, "EventID 4720") {
		t.Errorf("evidência: %s", achado.Evidencias[0].Trecho)
	}
	aviso := false
	for _, a := range r.Avisos {
		aviso = aviso || strings.Contains(a, "naoexiste")
	}
	if !aviso {
		t.Errorf("regra quebrada deveria gerar aviso: %v", r.Avisos)
	}
	out := t.TempDir()
	if _, err := r.Gravar(out, col); err != nil {
		t.Fatal(err)
	}
	html, _ := os.ReadFile(filepath.Join(out, "relatorio.html"))
	for _, s := range []string{"Detection Rule License 1.1", "equipe de teste", "Conta local criada"} {
		if !strings.Contains(string(html), s) {
			t.Errorf("relatório sem %q", s)
		}
	}
	r2, err := Analisar(col, Opcoes{SemSigma: true}, "teste")
	if err != nil || r2.Sigma != nil {
		t.Errorf("-sem-sigma: %v %+v", err, r2.Sigma)
	}
}
