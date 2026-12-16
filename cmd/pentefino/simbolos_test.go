package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DanielDz21/pentefino-forense/internal/artefatos/memoria"
)

// O caminho inteiro do "pentefino simbolos": acha o kernel na imagem, busca o
// PDB no servidor (aqui, um servidor local com o PDB de teste), grava o perfil
// e recusa PDB de outro kernel. A imagem e o PDB são os recortes reais de
// internal/artefatos/memoria/testdata, com a identificação trocada para a de
// um kernel que o binário não traz embutido.
func TestSimbolos(t *testing.T) {
	dir := filepath.Join("..", "..", "internal", "artefatos", "memoria", "testdata", "windows_2022_20348")
	gz := func(nome string) []byte {
		f, err := os.Open(filepath.Join(dir, nome))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		z, _ := gzip.NewReader(f)
		b, _ := io.ReadAll(z)
		return b
	}
	de, para := []byte{0xAF, 0xA9, 0x01, 0xD8, 0xFB, 0xC0, 0x61, 0x77}, []byte{0xAF, 0xA9, 0x01, 0xD9, 0xFB, 0xC0, 0x61, 0x77}
	const outro = "D901A9AFC0FB7761380800F708633DEA1"
	pdbOriginal := gz("ntkrnlmp_recorte.pdb.gz")
	pdb := bytes.ReplaceAll(pdbOriginal, de, para)
	imagem := filepath.Join(t.TempDir(), "ram.raw")
	if err := os.WriteFile(imagem, bytes.ReplaceAll(gz("ram.lime.gz"), de, para), 0o644); err != nil {
		t.Fatal(err)
	}
	servir := pdb
	var pedidos []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pedidos = append(pedidos, r.URL.Path)
		if r.URL.Path != "/ntkrnlmp.pdb/"+outro+"/ntkrnlmp.pdb" {
			http.NotFound(w, r)
			return
		}
		w.Write(servir)
	}))
	defer srv.Close()

	saida := filepath.Join(t.TempDir(), "simbolos")
	if err := cmdSimbolos([]string{"-saida", saida, "-servidor", srv.URL, imagem}); err != nil {
		t.Fatal(err)
	}
	pf, err := memoria.BuscarPerfilWindows(outro, saida)
	if err != nil || len(pf.Campos) < 24 || pf.Simbolos["PsActiveProcessHead"] == 0 {
		t.Fatalf("perfil gravado: %+v %v", pf, err)
	}
	// o recorte tem também restos de outro kernel, pedido antes e não achado
	if len(pedidos) == 0 || !strings.Contains(pedidos[len(pedidos)-1], outro) {
		t.Errorf("pedidos ao servidor: %v", pedidos)
	}
	// segunda vez: o perfil já existe, nada é pedido
	pedidos = nil
	if err := cmdSimbolos([]string{"-saida", saida, "-servidor", srv.URL, imagem}); err != nil || len(pedidos) != 0 {
		t.Errorf("com o perfil pronto não devia baixar de novo: %v %v", err, pedidos)
	}
	// o servidor entrega o PDB de outro kernel: recusado, e o comando falha
	servir = pdbOriginal
	saida2 := filepath.Join(t.TempDir(), "simbolos")
	if err := cmdSimbolos([]string{"-saida", saida2, "-servidor", srv.URL, imagem}); err == nil {
		t.Error("PDB de outro kernel devia ser recusado")
	}
	if _, err := os.Stat(filepath.Join(saida2, outro+".json")); err == nil {
		t.Error("não devia gravar perfil a partir de PDB de outro kernel")
	}
	// sem internet: o PDB vem de um arquivo
	arq := filepath.Join(t.TempDir(), "ntkrnlmp.pdb")
	os.WriteFile(arq, pdb, 0o644)
	if err := cmdSimbolos([]string{"-saida", saida2, "-pdb", arq}); err != nil {
		t.Fatal(err)
	}
	if _, err := memoria.BuscarPerfilWindows(outro, saida2); err != nil {
		t.Error(err)
	}
	if err := cmdSimbolos([]string{"-saida", saida2, "-pdb", imagem}); err == nil {
		t.Error("arquivo que não é PDB devia ser recusado")
	}
}
