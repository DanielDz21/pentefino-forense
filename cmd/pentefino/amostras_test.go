package main

import (
	"archive/zip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DanielDz21/pentefino-forense/internal/analysis"
	"github.com/DanielDz21/pentefino-forense/internal/cifra"
	"github.com/DanielDz21/pentefino-forense/internal/collector"
	"github.com/DanielDz21/pentefino-forense/internal/evidence"
)

// O pacote de amostras sai cifrado, sem cópia em claro, com o manifesto
// batendo com o conteúdo; achado baixo ou da linha de base não gera amostra.
func TestPacoteDeAmostras(t *testing.T) {
	disco := t.TempDir()
	os.MkdirAll(filepath.Join(disco, "tmp"), 0o755)
	os.WriteFile(filepath.Join(disco, "tmp", "payload"), []byte("#!/bin/sh\necho malicioso\n"), 0o755)
	os.WriteFile(filepath.Join(disco, "tmp", "baixo"), []byte("x"), 0o644)
	trab := t.TempDir()
	pasta := filepath.Join(trab, "coleta")
	os.Mkdir(pasta, 0o750)
	pacote := pasta + ".zip"
	os.WriteFile(pacote, []byte("pacote"), 0o640)
	priv, pub, err := cifra.GerarChaves(filepath.Join(trab, "chaves"))
	if err != nil {
		t.Fatal(err)
	}
	rs, _, err := cifra.Destinatarios(pub)
	if err != nil {
		t.Fatal(err)
	}
	r := &analysis.Resultado{Achados: []analysis.Achado{
		{Regra: "lnx.a", Severidade: analysis.Critica, Arquivos: []string{"/tmp/payload", "/tmp/sumiu"}},
		{Regra: "lnx.b", Severidade: analysis.Alta, Arquivos: []string{"/tmp/payload"}},
		{Regra: "lnx.c", Severidade: analysis.Baixa, Arquivos: []string{"/tmp/baixo"}},
		{Regra: "lnx.d", Severidade: analysis.Alta, NaLinhaBase: true, Arquivos: []string{"/tmp/baixo"}},
	}}
	env := collector.Env{OS: "linux", Raiz: disco}
	cifrado, err := coletarAmostras(r, env, pasta, pacote, rs, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cifrado != pasta+"_amostras.zip.age" || !cifra.Cifrado(cifrado) {
		t.Fatalf("pacote: %q", cifrado)
	}
	for _, resto := range []string{pasta + "_amostras", pasta + "_amostras.zip"} {
		if _, err := os.Stat(resto); err == nil {
			t.Errorf("cópia em claro ficou em %s", resto)
		}
	}
	ids, err := cifra.Identidades(priv)
	if err != nil {
		t.Fatal(err)
	}
	claro := filepath.Join(trab, "claro.zip")
	if _, err := cifra.Decifrar(cifrado, claro, ids); err != nil {
		t.Fatal(err)
	}
	z, err := zip.OpenReader(claro)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	conteudo := map[string][]byte{}
	for _, f := range z.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		conteudo[f.Name[strings.Index(f.Name, "/")+1:]] = b
		if f.Mode()&0o111 != 0 {
			t.Errorf("%s saiu com permissão de execução", f.Name)
		}
	}
	var man manifestoAmostras
	if err := json.Unmarshal(conteudo["amostras.json"], &man); err != nil {
		t.Fatalf("manifesto: %v (%v)", err, len(conteudo))
	}
	if len(man.Amostras) != 2 || man.SHA256Pacote == "" {
		t.Fatalf("manifesto: %+v", man)
	}
	for _, a := range man.Amostras {
		switch a.Caminho {
		case "/tmp/payload":
			h := evidence.NewHashingWriter(io.Discard)
			h.Write(conteudo[a.Arquivo])
			if a.Status != "ok" || a.SHA256 != h.Sum() || len(a.Achados) != 2 || !strings.Contains(string(conteudo[a.Arquivo]), "malicioso") {
				t.Errorf("payload: %+v", a)
			}
		case "/tmp/sumiu":
			if a.Status != "ausente" {
				t.Errorf("sumiu: %+v", a)
			}
		default:
			t.Errorf("amostra inesperada: %+v", a)
		}
	}
	// sem achado que aponte arquivo, não há pacote
	if c, err := coletarAmostras(&analysis.Resultado{}, env, filepath.Join(trab, "limpa"), pacote, rs, io.Discard); c != "" || err != nil {
		t.Errorf("máquina limpa gerou %q %v", c, err)
	}
}
